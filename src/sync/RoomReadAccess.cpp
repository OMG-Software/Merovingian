// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/RoomReadAccess.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/sync/RoomReadKind.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>

namespace merovingian::sync
{

namespace
{

    constexpr auto member_type = std::string_view{"m.room.member"};
    // A user's chain of m.room.member events is one entry per membership change. The bound only
    // has to stop a cycle in corrupt data; a real room does not approach it.
    constexpr auto max_membership_chain = std::size_t{4096U};

    [[nodiscard]] auto membership_of_json(std::string_view event_json) -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(event_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (event == nullptr)
        {
            return std::nullopt;
        }
        for (auto const& member : *event)
        {
            if (member.key != "content")
            {
                continue;
            }
            auto const* content = std::get_if<canonicaljson::Object>(&member.value->storage());
            if (content == nullptr)
            {
                return std::nullopt;
            }
            for (auto const& field : *content)
            {
                if (field.key == "membership")
                {
                    auto const* text = std::get_if<std::string>(&field.value->storage());
                    return text == nullptr ? std::nullopt : std::optional<std::string>{*text};
                }
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    [[nodiscard]] auto event_is_withheld(database::PersistentEvent const& event) noexcept -> bool
    {
        return event.status == "rejected" || event.status == "soft_failed";
    }

    // The room's current `m.room.member` state event for the user, if any.
    [[nodiscard]] auto current_member_event_id(database::PersistentStore const& store, std::string_view room_id,
                                               std::string_view user_id) -> std::optional<std::string>
    {
        // The state index (ADR-0344): one lookup, no scan of every room's state.
        return database::find_current_state_event_id(store, room_id, member_type, user_id);
    }

    // The event that ended the user's most recent join, found by walking the chain of the
    // user's m.room.member events back from their current one (`ending_event_id`) until a
    // join. nullopt when there was no join in the chain or the chain is broken.
    struct JoinEnding final
    {
        database::PersistentEvent const* boundary{nullptr};
        std::uint64_t join_ordering{0U};
    };

    [[nodiscard]] auto find_join_ending_event(database::PersistentStore const& store, std::string_view room_id,
                                              std::string_view user_id, std::string_view ending_event_id)
        -> std::optional<JoinEnding>
    {
        auto const find = [&store](std::string_view id) -> database::PersistentEvent const* {
            auto const found = store.events.find(id);
            return found == store.events.end() ? nullptr : &*found;
        };

        auto child = std::string_view{};
        auto current = ending_event_id;
        for (auto step = std::size_t{0U}; step < max_membership_chain; ++step)
        {
            auto const* event = find(current);
            if (event == nullptr || event->room_id != room_id)
            {
                return std::nullopt;
            }
            auto const membership = membership_of_json(event->json);
            if (!membership.has_value())
            {
                return std::nullopt;
            }
            if (step > 0U && *membership == "join" && !event_is_withheld(*event))
            {
                return JoinEnding{find(child), event->stream_ordering};
            }
            if (step == 0U && *membership == "join")
            {
                return std::nullopt; // the projection says left but the state says joined
            }
            child = current;
            auto const* transition = database::find_state_transition(store, room_id, member_type, user_id, current);
            if (transition == nullptr || transition->previous_event_id.empty())
            {
                return std::nullopt;
            }
            current = transition->previous_event_id;
        }
        return std::nullopt;
    }

    // The access a user's membership projection row grants: `row_membership` is that row's, or absent when the user
    // has no row in the room.
    [[nodiscard]] auto access_from_membership(database::PersistentStore const& store, std::string_view room_id,
                                              std::string_view user_id, std::optional<std::string_view> row_membership)
        -> RoomReadAccess
    {
        auto const found_row = row_membership.has_value();
        auto const membership = row_membership.value_or(std::string_view{});
        auto const member_event_id = current_member_event_id(store, room_id, user_id);
        if (!found_row)
        {
            // The projection row is gone: `/forget` deletes it, and some tests clear it. Only a
            // current join in the room's state still counts; a forgotten room grants nothing.
            if (!member_event_id.has_value())
            {
                return {};
            }
            auto const event = store.events.find(*member_event_id);
            if (event != store.events.end() && !event_is_withheld(*event) &&
                membership_of_json(event->json) == std::optional<std::string>{"join"})
            {
                return {RoomReadKind::current, {}, 0U};
            }
            return {};
        }

        if (membership == "join")
        {
            return {RoomReadKind::current, {}, 0U};
        }
        if ((membership != "leave" && membership != "ban") || !member_event_id.has_value())
        {
            return {};
        }
        auto const boundary = find_join_ending_event(store, room_id, user_id, *member_event_id);
        if (!boundary.has_value() || boundary->boundary == nullptr)
        {
            return {};
        }
        return {RoomReadKind::as_of, boundary->boundary->event_id, boundary->boundary->stream_ordering,
                boundary->join_ordering};
    }

} // namespace

auto room_read_access_for(database::PersistentStore const& store, std::string_view room_id, std::string_view user_id)
    -> RoomReadAccess
{
    auto found_row = false;
    auto newest_ordering = std::uint64_t{0U};
    auto membership = std::string_view{};
    // Only this room's rows, in storage order (ADR-0437); the user's newest row decides.
    database::for_each_room_membership_row(store, room_id, [&](database::PersistentMembership const& row) {
        if (row.user_id != user_id)
        {
            return;
        }
        if (!found_row || row.stream_ordering >= newest_ordering)
        {
            found_row = true;
            newest_ordering = row.stream_ordering;
            membership = std::string_view{row.membership};
        }
    });
    return access_from_membership(store, room_id, user_id,
                                  found_row ? std::optional<std::string_view>{membership} : std::nullopt);
}

auto room_read_access_for(database::PersistentStore const& store, database::PersistentMembership const& own_row)
    -> RoomReadAccess
{
    return access_from_membership(store, own_row.room_id, own_row.user_id, std::string_view{own_row.membership});
}

auto state_anchor_event(database::PersistentStore const& store, std::string_view room_id, RoomReadAccess const& access,
                        std::optional<std::uint64_t> at) -> database::PersistentEvent const*
{
    if (access.kind == RoomReadKind::none)
    {
        return nullptr;
    }
    auto limit = at.value_or(std::numeric_limits<std::uint64_t>::max());
    if (access.kind == RoomReadKind::as_of)
    {
        limit = std::min(limit, access.boundary_ordering);
    }
    // The room's rows at or below `limit`, newest first (ADR-0435): the seek skips every row above it without
    // visiting one, so the cost is the rows stepped over past the limit, not the rows a long absence missed. The
    // first one that is not withheld has the highest stream ordering. Among rows sharing it, the one added first
    // wins, as when every row was compared.
    database::PersistentEvent const* newest = nullptr;
    for (auto const& event : store.events.room_in_stream_order_up_to(room_id, limit) | std::views::reverse)
    {
        if (newest != nullptr && event.stream_ordering != newest->stream_ordering)
        {
            break;
        }
        store.state_anchor_rows_examined.add(1U);
        if (event_is_withheld(event))
        {
            continue;
        }
        newest = &event;
    }
    return newest;
}

auto room_state_event_ids(database::PersistentStore const& store, std::string_view room_id,
                          RoomReadAccess const& access, std::optional<std::uint64_t> at)
    -> std::optional<std::vector<std::string>>
{
    if (access.kind == RoomReadKind::none)
    {
        return std::nullopt;
    }
    if (access.kind == RoomReadKind::current && !at.has_value())
    {
        auto ids = std::vector<std::string>{};
        database::for_each_room_state_row(store, room_id, [&ids](database::PersistentStateEvent const& state) {
            ids.push_back(state.event_id);
        });
        return ids;
    }

    auto const* const newest = state_anchor_event(store, room_id, access, at);
    if (newest == nullptr)
    {
        return std::vector<std::string>{}; // before the room's first event there is no state
    }
    return state_event_ids_after(store, *newest);
}

auto room_state_event_id(database::PersistentStore const& store, std::string_view room_id, RoomReadAccess const& access,
                         std::string_view event_type, std::string_view state_key) -> std::optional<std::string>
{
    if (access.kind == RoomReadKind::none)
    {
        return std::nullopt;
    }
    if (access.kind == RoomReadKind::current)
    {
        return database::find_current_state_event_id(store, room_id, event_type, state_key);
    }
    // The anchor `room_state_event_ids` reads, and one key of its recorded group, by the group's own index.
    auto const* const anchor = state_anchor_event(store, room_id, access, std::nullopt);
    if (anchor == nullptr)
    {
        return std::nullopt;
    }
    auto const group_id = database::find_event_state_group(store, anchor->event_id);
    if (!group_id.has_value())
    {
        return std::nullopt;
    }
    // nullopt is a broken chain and an empty view a sound one without the key: both are "no such event" here.
    auto const found = database::find_state_group_state_event_id(store, *group_id, event_type, state_key);
    if (!found.has_value() || found->empty())
    {
        return std::nullopt;
    }
    return std::string{*found};
}

auto state_entries_after(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<database::PersistentStateGroupStateEntry>>
{
    auto const group_id = database::find_event_state_group(store, event.event_id);
    if (!group_id.has_value())
    {
        return std::nullopt;
    }
    return database::read_state_group_full_state(store, *group_id);
}

auto state_event_ids_after(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<std::string>>
{
    auto const full_state = state_entries_after(store, event);
    if (!full_state.has_value())
    {
        return std::nullopt;
    }
    auto ids = std::vector<std::string>{};
    ids.reserve(full_state->size());
    for (auto const& entry : *full_state)
    {
        ids.push_back(entry.event_id);
    }
    return ids;
}

} // namespace merovingian::sync
