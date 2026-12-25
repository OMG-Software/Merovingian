// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/SendJoinDependencies.hpp"

#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/events/EventId.hpp"

#include <algorithm>
#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto member_of(canonicaljson::Value const& event, std::string_view key) noexcept
        -> canonicaljson::Value const*
    {
        auto const* object = std::get_if<canonicaljson::Object>(&event.storage());
        if (object == nullptr)
        {
            return nullptr;
        }
        auto const member = std::ranges::find_if(*object, [key](canonicaljson::ObjectMember const& candidate) {
            return candidate.key == key;
        });
        return member != object->end() ? member->value.get() : nullptr;
    }

    [[nodiscard]] auto string_of(canonicaljson::Value const& event, std::string_view key) noexcept -> std::string const*
    {
        auto const* value = member_of(event, key);
        return value != nullptr ? std::get_if<std::string>(&value->storage()) : nullptr;
    }

    // Adds the IDs `event` names in `auth_events` to `names`, as views into `event`.
    auto append_auth_event_ids(canonicaljson::Value const& event, std::vector<std::string_view>& names) -> void
    {
        auto const* named = member_of(event, "auth_events");
        auto const* list = named != nullptr ? std::get_if<canonicaljson::Array>(&named->storage()) : nullptr;
        if (list == nullptr)
        {
            return;
        }
        for (auto const& name : *list)
        {
            if (auto const* id = std::get_if<std::string>(&name.storage()); id != nullptr)
            {
                names.push_back(*id);
            }
        }
    }

    [[nodiscard]] auto is_protecting_setting(canonicaljson::Value const& event) noexcept -> bool
    {
        auto const* type = string_of(event, "type");
        auto const* state_key = string_of(event, "state_key");
        return type != nullptr && state_key != nullptr && state_key->empty() &&
               (*type == "m.room.encryption" || *type == "m.room.server_acl" || *type == "m.room.history_visibility");
    }

    // The state that decides who may do what in the room, and the joining user's own membership.
    [[nodiscard]] auto is_room_rule_or_own_membership(canonicaljson::Value const& event,
                                                      std::string_view user_id) noexcept -> bool
    {
        auto const* type = string_of(event, "type");
        auto const* state_key = string_of(event, "state_key");
        if (type == nullptr || state_key == nullptr)
        {
            return false;
        }
        if (*type == "m.room.member")
        {
            return *state_key == user_id;
        }
        return state_key->empty() &&
               (*type == "m.room.create" || *type == "m.room.power_levels" || *type == "m.room.join_rules");
    }

    // The turn of an event of `state` that nothing else names.
    [[nodiscard]] auto turn_of_state(canonicaljson::Value const& event) noexcept -> JoinKeyTurn
    {
        auto const* type = string_of(event, "type");
        if (type != nullptr && *type == "m.room.member")
        {
            return JoinKeyTurn::members_and_history;
        }
        auto const* state_key = string_of(event, "state_key");
        return state_key != nullptr && state_key->empty() ? JoinKeyTurn::room_settings : JoinKeyTurn::other_state;
    }

    struct EventPosition final
    {
        std::string id{};
        std::size_t position{0U};
    };

} // namespace

auto protecting_settings(canonicaljson::Array const& state) -> std::map<std::string, std::string>
{
    auto settings = std::map<std::string, std::string>{};
    for (auto const& event : state)
    {
        if (!is_protecting_setting(event))
        {
            continue;
        }
        auto const* sender = string_of(event, "sender");
        auto const colon = sender != nullptr ? sender->find(':') : std::string::npos;
        settings.try_emplace(*string_of(event, "type"),
                             colon != std::string::npos ? sender->substr(colon + 1U) : std::string{});
    }
    return settings;
}

auto send_join_key_turns(canonicaljson::Array const& state, canonicaljson::Array const& auth_chain,
                         canonicaljson::Value const& join_event, rooms::RoomVersionPolicy const& policy)
    -> std::vector<JoinKeyTurn>
{
    auto const event_at = [&](std::size_t const position) -> canonicaljson::Value const& {
        return position < state.size() ? state[position] : auth_chain[position - state.size()];
    };
    auto const count = state.size() + auth_chain.size();
    auto turns = std::vector<JoinKeyTurn>(count, JoinKeyTurn::members_and_history);
    std::ranges::transform(state, turns.begin(), turn_of_state);
    // Sorted, not hashed: the resident chooses the events, so it could choose IDs that share a bucket.
    auto index = std::vector<EventPosition>{};
    index.reserve(count);
    for (auto position = std::size_t{0U}; position < count; ++position)
    {
        if (auto id = events::make_reference_hash_event_id(event_at(position), policy);
            id.error.empty() && !id.event_id.empty())
        {
            index.push_back({std::move(id.event_id), position});
        }
    }
    std::ranges::sort(index, {}, &EventPosition::id);

    // Gives the events in `to_visit`, and all they name, `turn` where theirs is a later one.
    auto const bring_forward = [&](std::vector<std::string_view> to_visit, JoinKeyTurn const turn) {
        while (!to_visit.empty())
        {
            auto const id = to_visit.back();
            to_visit.pop_back();
            auto const copies =
                std::ranges::equal_range(index, id, std::ranges::less{}, [](EventPosition const& entry) {
                    return std::string_view{entry.id};
                });
            // A copy in `auth_chain` can start with a later turn than the one in `state`.
            if (std::ranges::all_of(copies, [&](EventPosition const& copy) {
                    return turns[copy.position] <= turn;
                }))
            {
                continue;
            }
            for (auto const& copy : copies)
            {
                turns[copy.position] = std::min(turns[copy.position], turn);
            }
            // The ID covers `auth_events`, so every copy names the same.
            append_auth_event_ids(event_at(copies.front().position), to_visit);
        }
    };

    auto needed = std::vector<std::string_view>{};
    append_auth_event_ids(join_event, needed);
    auto const* user_id = string_of(join_event, "state_key");
    for (auto const& entry : index)
    {
        if (entry.position < state.size() &&
            (is_protecting_setting(event_at(entry.position)) ||
             is_room_rule_or_own_membership(event_at(entry.position),
                                            user_id != nullptr ? std::string_view{*user_id} : std::string_view{})))
        {
            needed.push_back(entry.id);
        }
    }
    bring_forward(std::move(needed), JoinKeyTurn::needed_by_the_join);

    auto behind_settings = std::vector<std::string_view>{};
    for (auto position = std::size_t{0U}; position < state.size(); ++position)
    {
        if (turns[position] == JoinKeyTurn::room_settings)
        {
            append_auth_event_ids(state[position], behind_settings);
        }
    }
    bring_forward(std::move(behind_settings), JoinKeyTurn::behind_room_settings);
    return turns;
}

} // namespace merovingian::homeserver
