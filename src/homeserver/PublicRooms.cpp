// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PublicRooms.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/core/FoldedSubstringMatcher.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/PublicRoomField.hpp"
#include "merovingian/homeserver/PublicRoomReadCost.hpp"
#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"
#include "merovingian/homeserver/PublicRoomsScope.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace merovingian::homeserver
{

namespace
{

    // What a request may still read (C24). Charged with the cost of the texts before they are read.
    struct ReadBudget final
    {
        // NOLINTNEXTLINE(misc-non-private-member-variables-in-classes): the request sets it when it starts.
        std::uint64_t bytes{0U};
        // NOLINTNEXTLINE(misc-non-private-member-variables-in-classes): as `bytes`.
        std::uint64_t values{max_public_rooms_parsed_values};
        bool exhausted{false};

        [[nodiscard]] auto charge(PublicRoomReadCost cost) noexcept -> bool
        {
            // The first parse of a request is always allowed: a room that alone holds more values than the budget would
            // otherwise stop every search at itself. It costs values only once.
            auto const first_parse = values == max_public_rooms_parsed_values;
            if (cost.bytes > bytes || (cost.values > values && !first_parse))
            {
                exhausted = true;
                return false;
            }
            bytes -= cost.bytes;
            values -= std::min(cost.values, values);
            return true;
        }
    };

    // What a filter on room types reads, what a search reads, and what an entry is made from. A new text in the entry
    // is added here.
    constexpr auto type_fields = std::array{PublicRoomField::room_type};
    constexpr auto search_fields =
        std::array{PublicRoomField::name, PublicRoomField::topic, PublicRoomField::canonical_alias};
    constexpr auto entry_fields =
        std::array{PublicRoomField::room_type,       PublicRoomField::name,      PublicRoomField::topic,
                   PublicRoomField::canonical_alias, PublicRoomField::join_rule, PublicRoomField::history_visibility,
                   PublicRoomField::guest_access,    PublicRoomField::avatar_url};
    static_assert(entry_fields.size() == public_room_field_count);

    // An empty name, alias, type or avatar URL is a room without one: the response omits a field the room does not
    // have, and its types do not allow an empty alias or URI.
    [[nodiscard]] auto unless_empty(std::optional<std::string> value) -> std::optional<std::string>
    {
        return value.has_value() && value->empty() ? std::nullopt : std::move(value);
    }

    struct RoomText final
    {
        std::optional<std::string> name{};
        std::optional<std::string> topic{};
        std::optional<std::string> alias{};
    };

    [[nodiscard]] auto read_room_text(PublicRoomSummaryCache& summaries, database::PersistentStore const& store,
                                      std::string_view room_id) -> RoomText
    {
        return {
            unless_empty(summaries.read(store, room_id, PublicRoomField::name)),
            summaries.read(store, room_id, PublicRoomField::topic),
            unless_empty(summaries.read(store, room_id, PublicRoomField::canonical_alias)),
        };
    }

    // Spec, PublishedRoomsChunk: `guest_can_join`, `num_joined_members`, `room_id` and `world_readable` are
    // required; the others are present when the room has them.
    [[nodiscard]] auto room_entry_json(PublicRoomSummaryCache& summaries, database::PersistentStore const& store,
                                       LocalRoom const& room, RoomText const& text,
                                       std::optional<std::string> const& room_type) -> std::optional<std::string>
    {
        auto entry = canonicaljson::Object{};
        auto const add_text = [&entry](std::string_view name, std::optional<std::string> const& value) {
            if (value.has_value())
            {
                entry.push_back(canonicaljson::make_member(std::string{name}, canonicaljson::Value{*value}));
            }
        };
        entry.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{room.room_id}));
        entry.push_back(canonicaljson::make_member(
            "num_joined_members", canonicaljson::Value{static_cast<std::int64_t>(room.members.size())}));
        add_text("join_rule", summaries.read(store, room.room_id, PublicRoomField::join_rule));
        entry.push_back(canonicaljson::make_member(
            "world_readable",
            canonicaljson::Value{summaries.read(store, room.room_id, PublicRoomField::history_visibility) ==
                                 "world_readable"}));
        entry.push_back(canonicaljson::make_member(
            "guest_can_join",
            canonicaljson::Value{summaries.read(store, room.room_id, PublicRoomField::guest_access) == "can_join"}));
        add_text("name", text.name);
        add_text("topic", text.topic);
        add_text("canonical_alias", text.alias);
        add_text("avatar_url", unless_empty(summaries.read(store, room.room_id, PublicRoomField::avatar_url)));
        add_text("room_type", room_type);

        auto serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(entry)});
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return std::nullopt;
        }
        return std::move(serialized.output);
    }

} // namespace

auto thirdparty_instance_id_prefix(std::string_view registration_id, std::string_view protocol) -> std::string
{
    return core::percent_encode_path_component(registration_id) + ":" + core::percent_encode_path_component(protocol) +
           ":";
}

auto public_rooms_scope(appservice::AppserviceRegistry const& registry, bool include_all_networks,
                        std::string_view third_party_instance_id) -> PublicRoomsScope
{
    auto scope = PublicRoomsScope{};
    scope.include_all_networks = include_all_networks;
    if (third_party_instance_id.empty())
    {
        return scope;
    }
    scope.network = std::pair<std::string, std::string>{};
    for (auto const& registration : registry.all())
    {
        for (auto const& protocol : registration.protocols)
        {
            auto const prefix = thirdparty_instance_id_prefix(registration.id, protocol);
            if (!third_party_instance_id.starts_with(prefix))
            {
                continue;
            }
            auto const index = third_party_instance_id.substr(prefix.size());
            if (!index.empty() && std::ranges::all_of(index, [](char const digit) {
                    return digit >= '0' && digit <= '9';
                }))
            {
                scope.network = std::pair{registration.id, protocol};
                return scope;
            }
        }
    }
    return scope;
}

// NOLINTBEGIN(bugprone-easily-swappable-parameters): three limits, each named by the constant its caller passes.
auto public_rooms_response_json(LocalDatabase const& database, PublicRoomSummaryCache& summaries,
                                federation::PublicRoomsFilter const& filter, std::size_t limit,
                                std::size_t since_offset, PublicRoomsScope const& scope, std::size_t max_page_bytes,
                                std::uint64_t max_examined_bytes, std::uint64_t max_page_state_bytes) -> std::string
// NOLINTEND(bugprone-easily-swappable-parameters)
{
    auto const& store = database.persistent_store;
    auto const page_size = std::max(limit, std::size_t{1U});

    // One linear-time matcher for the request (ADR-0330): a room name or topic can be 64 KiB.
    auto matcher = core::FoldedSubstringMatcher{filter.generic_search_term};
    auto const searching = !filter.generic_search_term.empty();

    // The wanted types as a set: a list of any length costs one lookup per room.
    auto const filtering_types = filter.room_types.has_value();
    auto wanted_types = std::unordered_set<std::string_view>{};
    auto wants_untyped = false;
    if (filtering_types)
    {
        for (auto const& type : *filter.room_types)
        {
            if (type.has_value())
            {
                wanted_types.insert(*type);
            }
            else
            {
                wants_untyped = true;
            }
        }
    }

    // Rooms an appservice published to the networks in scope, found once rather than per room.
    auto network_rooms = std::unordered_set<std::string_view>{};
    for (auto const& entry : store.appservice_directory)
    {
        if (scope.include_all_networks || (scope.network.has_value() && entry.appservice_id == scope.network->first &&
                                           entry.network_id == scope.network->second))
        {
            network_rooms.insert(entry.room_id);
        }
    }

    // C24: the state a filter or search reads is bounded in bytes for the whole request; the rooms past that point are
    // counted as published but not examined.
    auto examination = ReadBudget{.bytes = max_examined_bytes};
    // ADR-0976: what the entries of this page are made from is bounded too, apart from its first room.
    auto page_state = ReadBudget{.bytes = max_page_state_bytes};
    auto page_started = false;
    auto chunk = std::string{};
    auto taken = std::size_t{0U};
    auto page_closed = false;
    // How far the page reached: where the next one starts.
    auto next_offset = since_offset;
    // Every room the scope and filter select, in or out of this page: what the paging offsets count.
    auto selected = std::size_t{0U};
    // Every room in scope, whatever the filter: the spec's "total number of published rooms".
    auto published = std::size_t{0U};
    for (auto const& room : database.rooms)
    {
        // A request naming one network lists only that network's rooms ("Can only be used if
        // include_all_networks is false"); otherwise the homeserver's own directory is listed, with every
        // network's rooms added for include_all_networks. Nothing else is ever listed.
        auto const listed =
            (!scope.network.has_value() && room.directory_public) || network_rooms.contains(room.room_id);
        if (!listed)
        {
            continue;
        }
        ++published;
        if ((filtering_types || searching) && examination.exhausted)
        {
            continue;
        }

        // Only what the filter or this page needs is read: past the page, an unfiltered room costs a count.
        auto room_type = std::optional<std::string>{};
        if (filtering_types)
        {
            if (!examination.charge(summaries.cost_of(store, room.room_id, type_fields)))
            {
                continue; // the type is not read: the room is not examined
            }
            room_type = unless_empty(summaries.read(store, room.room_id, PublicRoomField::room_type));
            if (!(room_type.has_value() ? wanted_types.contains(*room_type) : wants_untyped))
            {
                continue;
            }
        }

        auto text = RoomText{};
        if (searching)
        {
            if (!examination.charge(summaries.cost_of(store, room.room_id, search_fields)))
            {
                continue; // the text is not read: the room is not examined
            }
            text = read_room_text(summaries, store, room.room_id);
            auto const matches = matcher.contains(room.room_id) ||
                                 (text.name.has_value() && matcher.contains(*text.name)) ||
                                 (text.topic.has_value() && matcher.contains(*text.topic)) ||
                                 (text.alias.has_value() && matcher.contains(*text.alias));
            if (!matches)
            {
                continue;
            }
        }

        auto const offset = selected++;
        if (page_closed || offset < since_offset)
        {
            continue;
        }
        // The page ends before a room whose state does not fit. The first room is served whatever it costs, or the
        // next page would start at the same room again.
        if (taken == page_size ||
            (!page_state.charge(summaries.cost_of(store, room.room_id, entry_fields)) && page_started))
        {
            page_closed = true;
            continue;
        }
        page_started = true;
        if (!filtering_types)
        {
            room_type = unless_empty(summaries.read(store, room.room_id, PublicRoomField::room_type));
        }
        if (!searching)
        {
            text = read_room_text(summaries, store, room.room_id);
        }
        auto entry = room_entry_json(summaries, store, room, text, room_type);
        if (!entry.has_value())
        {
            next_offset = offset + 1U;
            continue;
        }
        if (taken > 0U && chunk.size() + entry->size() + 1U > max_page_bytes)
        {
            page_closed = true;
            continue;
        }
        if (taken > 0U)
        {
            chunk += ',';
        }
        chunk += *entry;
        ++taken;
        next_offset = offset + 1U;
    }

    // Keys in canonical order. The paging tokens are decimal digits and need no escaping.
    auto body = std::string{R"({"chunk":[)"};
    body += chunk;
    body += ']';
    if (next_offset < selected)
    {
        // Spec: "The absence of this token means there are no more results to fetch".
        body += R"(,"next_batch":")" + std::to_string(next_offset) + '"';
    }
    // Spec: "The absence of this token means there are no results before this batch, i.e. this is the
    // first batch." A `since` past the end has the last page before it.
    auto const start = std::min(since_offset, selected);
    if (start > 0U)
    {
        body += R"(,"prev_batch":")" + std::to_string(start > page_size ? start - page_size : 0U) + '"';
    }
    body += R"(,"total_room_count_estimate":)" + std::to_string(published) + '}';
    return body;
}

auto serve_federation_public_rooms(HomeserverRuntime& runtime, federation::PublicRoomsRequest const& request)
    -> std::string
{
    auto const guard = RuntimeLock{runtime.mutex};
    auto const max_page_size = static_cast<std::size_t>(runtime.config.server().client_api.max_public_rooms_page_size);
    auto const scope =
        public_rooms_scope(runtime.appservices, request.include_all_networks, request.third_party_instance_id);
    return public_rooms_response_json(runtime.database, runtime.public_room_summaries, request.filter,
                                      std::min(request.limit.value_or(max_page_size), max_page_size),
                                      request.since_offset, scope);
}

} // namespace merovingian::homeserver
