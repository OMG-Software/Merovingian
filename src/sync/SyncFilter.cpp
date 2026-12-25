// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/SyncFilter.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/sync/EventTypeFilter.hpp"
#include "merovingian/sync/RoomFilter.hpp"
#include "merovingian/sync/TypePattern.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace merovingian::sync
{
namespace
{

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("sync_filter", event, fields, severity);
    }

    [[nodiscard]] auto find_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Value const*
    {
        for (auto const& member : object)
        {
            if (member.key == key)
            {
                return member.value.get();
            }
        }
        return nullptr;
    }

    [[nodiscard]] auto as_object(canonicaljson::Value const& value) noexcept -> canonicaljson::Object const*
    {
        return std::get_if<canonicaljson::Object>(&value.storage());
    }

    [[nodiscard]] auto as_string(canonicaljson::Value const& value) noexcept -> std::string const*
    {
        return std::get_if<std::string>(&value.storage());
    }

    [[nodiscard]] auto as_integer(canonicaljson::Value const& value) noexcept -> std::int64_t const*
    {
        return std::get_if<std::int64_t>(&value.storage());
    }

    [[nodiscard]] auto as_boolean(canonicaljson::Value const& value) noexcept -> bool const*
    {
        return std::get_if<bool>(&value.storage());
    }

    [[nodiscard]] auto extract_strings(canonicaljson::Value const& value) -> std::vector<std::string>
    {
        auto out = std::vector<std::string>{};
        auto const* array = std::get_if<canonicaljson::Array>(&value.storage());
        if (array == nullptr)
        {
            return out;
        }
        for (auto const& entry : *array)
        {
            if (auto const* text = as_string(entry); text != nullptr && !text->empty())
            {
                out.push_back(*text);
            }
        }
        return out;
    }

    // The entries of a `types` or `not_types` list, each in the form whose cost is bounded (ADR-0922).
    [[nodiscard]] auto extract_type_patterns(canonicaljson::Value const& value) -> std::vector<std::string>
    {
        auto patterns = extract_strings(value);
        for (auto& pattern : patterns)
        {
            pattern = normalised_type_pattern(pattern);
        }
        return patterns;
    }

    auto populate_event_filter(EventTypeFilter& target, canonicaljson::Object const& source) -> void
    {
        if (auto const* types = find_member(source, "types"); types != nullptr)
        {
            target.types = extract_type_patterns(*types);
        }
        if (auto const* not_types = find_member(source, "not_types"); not_types != nullptr)
        {
            target.not_types = extract_type_patterns(*not_types);
        }
        if (auto const* senders = find_member(source, "senders"); senders != nullptr)
        {
            target.senders = extract_strings(*senders);
        }
        if (auto const* not_senders = find_member(source, "not_senders"); not_senders != nullptr)
        {
            target.not_senders = extract_strings(*not_senders);
        }
        if (auto const* lazy = find_member(source, "lazy_load_members"); lazy != nullptr)
        {
            if (auto const* flag = std::get_if<bool>(&lazy->storage()); flag != nullptr)
            {
                target.lazy_load_members = *flag;
            }
        }
        if (auto const* thread_counts = find_member(source, "unread_thread_notifications"); thread_counts != nullptr)
        {
            if (auto const* flag = std::get_if<bool>(&thread_counts->storage()); flag != nullptr)
            {
                target.unread_thread_notifications = *flag;
            }
        }
        if (auto const* contains_url = find_member(source, "contains_url"); contains_url != nullptr)
        {
            if (auto const* flag = std::get_if<bool>(&contains_url->storage()); flag != nullptr)
            {
                target.contains_url = *flag;
            }
        }
        if (auto const* redundant = find_member(source, "include_redundant_members"); redundant != nullptr)
        {
            if (auto const* flag = std::get_if<bool>(&redundant->storage()); flag != nullptr)
            {
                target.include_redundant_members = *flag;
            }
        }
        if (auto const* limit = find_member(source, "limit"); limit != nullptr)
        {
            if (auto const* value = as_integer(*limit); value != nullptr && *value >= 0)
            {
                target.limit = static_cast<std::size_t>(*value);
                target.limit_given = true;
            }
        }
    }

    auto populate_room_filter(RoomFilter& target, canonicaljson::Object const& source) -> void
    {
        if (auto const* rooms = find_member(source, "rooms"); rooms != nullptr)
        {
            target.rooms = extract_strings(*rooms);
        }
        if (auto const* not_rooms = find_member(source, "not_rooms"); not_rooms != nullptr)
        {
            target.not_rooms = extract_strings(*not_rooms);
        }
        if (auto const* include_leave = find_member(source, "include_leave"); include_leave != nullptr)
        {
            if (auto const* value = as_boolean(*include_leave); value != nullptr)
            {
                target.include_leave = *value;
            }
        }
        if (auto const* timeline = find_member(source, "timeline"); timeline != nullptr)
        {
            if (auto const* obj = as_object(*timeline); obj != nullptr)
            {
                populate_event_filter(target.timeline, *obj);
            }
        }
        if (auto const* state = find_member(source, "state"); state != nullptr)
        {
            if (auto const* obj = as_object(*state); obj != nullptr)
            {
                populate_event_filter(target.state, *obj);
            }
        }
        if (auto const* ephemeral = find_member(source, "ephemeral"); ephemeral != nullptr)
        {
            if (auto const* obj = as_object(*ephemeral); obj != nullptr)
            {
                populate_event_filter(target.ephemeral, *obj);
            }
        }
        if (auto const* account_data = find_member(source, "account_data"); account_data != nullptr)
        {
            if (auto const* obj = as_object(*account_data); obj != nullptr)
            {
                populate_event_filter(target.account_data, *obj);
            }
        }
    }

} // namespace

auto parse_filter_argument(std::string_view filter_argument) -> SyncFilter
{
    auto out = SyncFilter{};
    if (filter_argument.empty())
    {
        return out;
    }
    // A non-JSON token is a filter ID. The caller (sync handler) resolves
    // filter IDs to their stored JSON before calling this function, so any
    // remaining non-JSON token here indicates an unresolved ID — treat it
    // as no filter rather than failing (defensive fallback only).
    if (filter_argument.front() != '{')
    {
        return out;
    }
    auto const parsed = canonicaljson::parse_lossless(filter_argument);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return out;
    }
    auto const* root = as_object(parsed.value);
    if (root == nullptr)
    {
        return out;
    }
    if (auto const* room = find_member(*root, "room"); room != nullptr)
    {
        if (auto const* obj = as_object(*room); obj != nullptr)
        {
            populate_room_filter(out.room, *obj);
        }
    }
    if (auto const* presence = find_member(*root, "presence"); presence != nullptr)
    {
        if (auto const* obj = as_object(*presence); obj != nullptr)
        {
            populate_event_filter(out.presence, *obj);
        }
    }
    if (auto const* account_data = find_member(*root, "account_data"); account_data != nullptr)
    {
        if (auto const* obj = as_object(*account_data); obj != nullptr)
        {
            populate_event_filter(out.account_data, *obj);
        }
    }
    out.present = true;
    log_diagnostic("filter.parsed", {
                                        {"has_room_filter",     out.room.rooms.empty() ? "false" : "true",     false},
                                        {"has_presence_filter", out.presence.types.empty() ? "false" : "true", false}
    });
    return out;
}

auto parse_room_event_filter_argument(std::string_view filter_argument) -> std::optional<RoomFilter>
{
    auto out = RoomFilter{};
    if (filter_argument.empty())
    {
        return out;
    }
    auto const parsed = canonicaljson::parse_lossless(filter_argument);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return std::nullopt;
    }
    auto const* root = as_object(parsed.value);
    if (root == nullptr)
    {
        return std::nullopt;
    }
    // RoomEventFilter is flat: types/not_types/senders/not_senders sit at the
    // top level rather than nested under "timeline", so populate `timeline`
    // directly from the root object.
    populate_event_filter(out.timeline, *root);
    if (auto const* rooms = find_member(*root, "rooms"); rooms != nullptr)
    {
        out.rooms = extract_strings(*rooms);
    }
    if (auto const* not_rooms = find_member(*root, "not_rooms"); not_rooms != nullptr)
    {
        out.not_rooms = extract_strings(*not_rooms);
    }
    return out;
}

namespace
{

    // Spec: Appendices, "Identifier Grammar". A filter lists IDs, and a list entry that cannot be an
    // ID of its kind can only be a mistake, so it is refused. The check is the shape of an ID, not
    // that the room or user exists: a filter may name a room the user has yet to join.
    [[nodiscard]] auto has_no_blank_or_control(std::string_view text) noexcept -> bool
    {
        return std::ranges::none_of(text, [](char character) noexcept {
            auto const byte = static_cast<unsigned char>(character);
            return byte <= 0x20U || byte == 0x7FU;
        });
    }

    // `@localpart:server_name`: the first colon ends the localpart (the server name may carry a port).
    [[nodiscard]] auto looks_like_user_id(std::string_view id) noexcept -> bool
    {
        if (id.size() > 255U || id.size() < 4U || id.front() != '@' || !has_no_blank_or_control(id))
        {
            return false;
        }
        auto const colon = id.find(':');
        return colon != std::string_view::npos && colon >= 2U && colon + 1U < id.size();
    }

    // `!opaque_id:server_name`, or `!opaque_id` alone for a version 12 room.
    [[nodiscard]] auto looks_like_room_id(std::string_view id) noexcept -> bool
    {
        return id.size() >= 2U && id.size() <= 255U && id.front() == '!' && has_no_blank_or_control(id);
    }

    enum class ListOf : std::uint8_t
    {
        strings,
        user_ids,
        room_ids,
    };

    [[nodiscard]] auto list_problem(canonicaljson::Object const& source, std::string_view key, std::string_view where,
                                    ListOf kind) -> std::optional<std::string>
    {
        auto const* member = find_member(source, key);
        if (member == nullptr)
        {
            return std::nullopt;
        }
        auto const name = std::string{where} + std::string{key};
        auto const* array = std::get_if<canonicaljson::Array>(&member->storage());
        if (array == nullptr)
        {
            return name + " must be a list";
        }
        if (array->size() > max_filter_list_entries)
        {
            return name + " must hold at most " + std::to_string(max_filter_list_entries) + " entries";
        }
        for (auto const& entry : *array)
        {
            auto const* text = as_string(entry);
            if (text == nullptr)
            {
                return name + " must contain only strings";
            }
            if (kind == ListOf::user_ids && !looks_like_user_id(*text))
            {
                return name + " must contain only user IDs";
            }
            if (kind == ListOf::room_ids && !looks_like_room_id(*text))
            {
                return name + " must contain only room IDs";
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] auto flag_problem(canonicaljson::Object const& source, std::string_view key, std::string_view where)
        -> std::optional<std::string>
    {
        auto const* member = find_member(source, key);
        if (member != nullptr && as_boolean(*member) == nullptr)
        {
            return std::string{where} + std::string{key} + " must be a boolean";
        }
        return std::nullopt;
    }

    // A RoomEventFilter, or the `presence` / `account_data` event filter.
    [[nodiscard]] auto event_filter_problem(canonicaljson::Object const& filter, std::string_view where)
        -> std::optional<std::string>
    {
        for (auto const* key : {"types", "not_types"})
        {
            if (auto problem = list_problem(filter, key, where, ListOf::strings); problem.has_value())
            {
                return problem;
            }
        }
        for (auto const* key : {"senders", "not_senders"})
        {
            if (auto problem = list_problem(filter, key, where, ListOf::user_ids); problem.has_value())
            {
                return problem;
            }
        }
        for (auto const* key : {"rooms", "not_rooms"})
        {
            if (auto problem = list_problem(filter, key, where, ListOf::room_ids); problem.has_value())
            {
                return problem;
            }
        }
        for (auto const* key :
             {"contains_url", "include_redundant_members", "lazy_load_members", "unread_thread_notifications"})
        {
            if (auto problem = flag_problem(filter, key, where); problem.has_value())
            {
                return problem;
            }
        }
        if (auto const* limit = find_member(filter, "limit"); limit != nullptr && as_integer(*limit) == nullptr)
        {
            return std::string{where} + "limit must be an integer";
        }
        return std::nullopt;
    }

    // `parent[key]`, when present, is an event filter object.
    [[nodiscard]] auto sub_filter_problem(canonicaljson::Object const& parent, std::string_view key,
                                          std::string_view where) -> std::optional<std::string>
    {
        auto const* member = find_member(parent, key);
        if (member == nullptr)
        {
            return std::nullopt;
        }
        auto const* object = as_object(*member);
        if (object == nullptr)
        {
            return std::string{where} + std::string{key} + " must be an object";
        }
        return event_filter_problem(*object, std::string{where} + std::string{key} + ".");
    }

    [[nodiscard]] auto room_filter_problem(canonicaljson::Object const& room) -> std::optional<std::string>
    {
        for (auto const* key : {"rooms", "not_rooms"})
        {
            if (auto problem = list_problem(room, key, "room.", ListOf::room_ids); problem.has_value())
            {
                return problem;
            }
        }
        if (auto problem = flag_problem(room, "include_leave", "room."); problem.has_value())
        {
            return problem;
        }
        for (auto const* key : {"timeline", "state", "ephemeral", "account_data"})
        {
            if (auto problem = sub_filter_problem(room, key, "room."); problem.has_value())
            {
                return problem;
            }
        }
        return std::nullopt;
    }

} // namespace

namespace
{

    // How many entries of the list `object[key]` have a `*` that something other than a `*` follows.
    [[nodiscard]] auto inner_wildcard_patterns(canonicaljson::Object const& object, std::string_view key) -> std::size_t
    {
        auto const* member = find_member(object, key);
        auto const* array = member == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&member->storage());
        if (array == nullptr)
        {
            return 0U;
        }
        return static_cast<std::size_t>(std::ranges::count_if(*array, [](canonicaljson::Value const& entry) {
            auto const* text = as_string(entry);
            auto const star = text == nullptr ? std::string::npos : text->find('*');
            return star != std::string::npos && text->find_first_not_of('*', star) != std::string::npos;
        }));
    }

    // Names the first of `keys` in `object` that is a list over the cap, or the patterns that are too many.
    [[nodiscard]] auto oversize_list(canonicaljson::Object const& object, std::string_view where)
        -> std::optional<std::string>
    {
        for (auto const* key : {"types", "not_types", "senders", "not_senders", "rooms", "not_rooms", "event_fields"})
        {
            auto const* member = find_member(object, key);
            auto const* array = member == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&member->storage());
            if (array != nullptr && array->size() > max_filter_list_entries)
            {
                return std::string{where} + key + " must hold at most " + std::to_string(max_filter_list_entries) +
                       " entries";
            }
        }
        if (inner_wildcard_patterns(object, "types") + inner_wildcard_patterns(object, "not_types") >
            max_inner_wildcard_patterns)
        {
            return std::string{where} + "types and not_types may hold at most " +
                   std::to_string(max_inner_wildcard_patterns) + " patterns with a '*' before their last character";
        }
        return std::nullopt;
    }

    // Applies oversize_list to `parent[key]` when it is an object.
    [[nodiscard]] auto oversize_list_in(canonicaljson::Object const& parent, std::string_view key,
                                        std::string_view where) -> std::optional<std::string>
    {
        auto const* member = find_member(parent, key);
        auto const* object = member == nullptr ? nullptr : as_object(*member);
        if (object == nullptr)
        {
            return std::nullopt;
        }
        return oversize_list(*object, std::string{where} + std::string{key} + ".");
    }

} // namespace

auto filter_list_cap_problem(std::string_view filter_json) -> std::optional<std::string>
{
    auto const parsed = canonicaljson::parse_lossless(filter_json);
    auto const* root = parsed.error == canonicaljson::ParseError::none ? as_object(parsed.value) : nullptr;
    if (root == nullptr)
    {
        return std::nullopt;
    }
    // The flat RoomEventFilter shape puts the lists at the top; a Filter has them one or two levels down.
    if (auto problem = oversize_list(*root, {}); problem.has_value())
    {
        return problem;
    }
    for (auto const* key : {"presence", "account_data"})
    {
        if (auto problem = oversize_list_in(*root, key, {}); problem.has_value())
        {
            return problem;
        }
    }
    auto const* room_member = find_member(*root, "room");
    auto const* room = room_member == nullptr ? nullptr : as_object(*room_member);
    if (room == nullptr)
    {
        return std::nullopt;
    }
    if (auto problem = oversize_list(*room, "room."); problem.has_value())
    {
        return problem;
    }
    for (auto const* key : {"timeline", "state", "ephemeral", "account_data"})
    {
        if (auto problem = oversize_list_in(*room, key, "room."); problem.has_value())
        {
            return problem;
        }
    }
    return std::nullopt;
}

auto validate_filter_definition(std::string_view filter_json) -> std::optional<std::string>
{
    auto const parsed = canonicaljson::parse_lossless(filter_json);
    auto const* root = parsed.error == canonicaljson::ParseError::none ? as_object(parsed.value) : nullptr;
    if (root == nullptr)
    {
        return std::string{"a filter must be a JSON object"};
    }
    for (auto const* key : {"presence", "account_data"})
    {
        if (auto problem = sub_filter_problem(*root, key, {}); problem.has_value())
        {
            return problem;
        }
    }
    if (auto const* room = find_member(*root, "room"); room != nullptr)
    {
        auto const* room_object = as_object(*room);
        if (room_object == nullptr)
        {
            return std::string{"room must be an object"};
        }
        if (auto problem = room_filter_problem(*room_object); problem.has_value())
        {
            return problem;
        }
    }
    if (auto problem = list_problem(*root, "event_fields", {}, ListOf::strings); problem.has_value())
    {
        return problem;
    }
    if (auto const* format = find_member(*root, "event_format"); format != nullptr)
    {
        auto const* text = as_string(*format);
        if (text == nullptr || (*text != "client" && *text != "federation"))
        {
            return std::string{"event_format must be \"client\" or \"federation\""};
        }
    }
    return std::nullopt;
}

// Spec: Matrix CS API v1.19 § Filtering
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#filtering
//
// Type entries in types/not_types are matched by type_pattern_matches: `*` anywhere in an entry stands for
// any run of characters; an entry without `*` is an exact match.
[[nodiscard]] auto type_matches_list(std::vector<std::string> const& list, std::string_view event_type) noexcept -> bool
{
    return std::ranges::any_of(list, [event_type](std::string const& pattern) {
        return type_pattern_matches(pattern, event_type);
    });
}

auto event_passes_filter(EventTypeFilter const& filter, std::string_view event_type, std::string_view sender) noexcept
    -> bool
{
    // Senders use exact string matching (no wildcard support per spec).
    auto const sender_in_list = [](std::vector<std::string> const& list, std::string_view value) noexcept -> bool {
        return std::ranges::any_of(list, [value](std::string const& candidate) {
            return candidate == value;
        });
    };
    // Skip type predicates entirely when the caller hasn't supplied the
    // event type. The timeline walker currently passes an empty type for
    // stored PersistentEvent rows whose JSON we don't re-parse, and
    // applying types/not_types in that case would reject every event.
    if (!event_type.empty())
    {
        // Spec MUST: types/not_types support wildcard patterns (`*` anywhere in a pattern).
        if (!filter.types.empty() && !type_matches_list(filter.types, event_type))
        {
            return false;
        }
        if (!filter.not_types.empty() && type_matches_list(filter.not_types, event_type))
        {
            return false;
        }
    }
    if (!filter.senders.empty() && !sender_in_list(filter.senders, sender))
    {
        return false;
    }
    if (!filter.not_senders.empty() && sender_in_list(filter.not_senders, sender))
    {
        return false;
    }
    return true;
}

auto event_passes_room_event_filter(EventTypeFilter const& filter, std::string_view event_type, std::string_view sender,
                                    bool content_has_url) noexcept -> bool
{
    if (filter.contains_url.has_value() && *filter.contains_url != content_has_url)
    {
        return false;
    }
    return event_passes_filter(filter, event_type, sender);
}

auto room_passes_filter(RoomFilter const& filter, std::string_view room_id) noexcept -> bool
{
    auto const contains = [](std::vector<std::string> const& list, std::string_view value) noexcept -> bool {
        return std::ranges::any_of(list, [value](std::string const& candidate) {
            return candidate == value;
        });
    };
    if (!filter.rooms.empty() && !contains(filter.rooms, room_id))
    {
        return false;
    }
    if (!filter.not_rooms.empty() && contains(filter.not_rooms, room_id))
    {
        return false;
    }
    return true;
}

} // namespace merovingian::sync
