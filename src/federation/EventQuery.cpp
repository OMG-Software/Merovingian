// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/EventQuery.hpp"

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializedArrayWriter.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStickyEvent.hpp"
#include "merovingian/database/StickyEventView.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/events/Redaction.hpp"
#include "merovingian/federation/ServerAcl.hpp"
#include "merovingian/federation/StateAtEvent.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::federation
{
namespace
{

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("event_query", event, fields, severity);
    }

    auto log_state_auth_chain_too_large(std::string_view event, std::string_view room_id, std::string_view event_id)
        -> void
    {
        log_diagnostic(event,
                       {
                           {"room_id",  std::string{room_id},                        false},
                           {"event_id", std::string{event_id},                       false},
                           {"bound",    std::to_string(max_state_auth_chain_events), false}
        },
                       observability::LogEventSeverity::warning);
    }

    [[nodiscard]] auto parsed_value(std::string_view json) -> std::optional<canonicaljson::Value>
    {
        auto parsed = canonicaljson::parse_lossless(json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        return std::move(parsed.value);
    }

    [[nodiscard]] auto serialize(canonicaljson::Object object) -> std::string
    {
        auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(object)});
        return serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output : std::string{};
    }

    [[nodiscard]] auto now_ms() -> std::int64_t
    {
        return static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
    }

    [[nodiscard]] auto member_value(canonicaljson::Object const& object, std::string_view key)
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

    [[nodiscard]] auto find_event(database::PersistentStore const& store, std::string_view event_id)
        -> database::PersistentEvent const*
    {
        auto const it = store.events.find(event_id);
        return it == store.events.end() ? nullptr : &*it;
    }

    // The server name of a `@localpart:server_name` user ID: everything after the
    // FIRST colon, so a server name that carries a port ("@u:host:8448") stays
    // whole. Empty when the ID has no server part.
    [[nodiscard]] auto user_id_server_name(std::string_view user_id) -> std::string_view
    {
        if (user_id.size() < 2U || user_id.front() != '@')
        {
            return {};
        }
        auto const colon = user_id.find(':');
        if (colon == std::string_view::npos || colon + 1U >= user_id.size())
        {
            return {};
        }
        return user_id.substr(colon + 1U);
    }

    // The string at `content.<key>` of a stored event's JSON, when present.
    [[nodiscard]] auto content_string(std::string_view event_json, std::string_view key) -> std::optional<std::string>
    {
        auto const value = parsed_value(event_json);
        if (!value.has_value())
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&value->storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const* content_value = member_value(*object, "content");
        auto const* content =
            content_value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&content_value->storage());
        if (content == nullptr)
        {
            return std::nullopt;
        }
        auto const* field = member_value(*content, key);
        auto const* text = field == nullptr ? nullptr : std::get_if<std::string>(&field->storage());
        return text == nullptr ? std::nullopt : std::optional<std::string>{*text};
    }

    // True when the room's CURRENT state has a `join` m.room.member event for a
    // user on `origin`. Reads the current-state table, not the memberships
    // projection, so the answer is the room's state and nothing derived from it.
    [[nodiscard]] auto origin_has_joined_user(database::PersistentStore const& store, std::string_view room_id,
                                              std::string_view origin) -> bool
    {
        auto candidate_event_ids = std::unordered_set<std::string>{};
        database::for_each_room_state_row(store, room_id, [&](database::PersistentStateEvent const& state) {
            if (state.event_type == "m.room.member" && user_id_server_name(state.state_key) == origin)
            {
                candidate_event_ids.insert(state.event_id);
            }
        });
        if (candidate_event_ids.empty())
        {
            return false;
        }
        for (auto const& candidate : candidate_event_ids)
        {
            auto const* event = find_event(store, candidate);
            if (event != nullptr && event->room_id == room_id && content_string(event->json, "membership") == "join")
            {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] auto room_is_world_readable(database::PersistentStore const& store, std::string_view room_id) -> bool
    {
        auto const visibility_id =
            database::find_current_state_event_id(store, room_id, "m.room.history_visibility", "");
        if (!visibility_id.has_value())
        {
            return false;
        }
        auto const* event = find_event(store, *visibility_id);
        return event != nullptr && content_string(event->json, "history_visibility") == "world_readable";
    }

    constexpr auto forbidden_body =
        std::string_view{R"({"errcode":"M_FORBIDDEN","error":"The requesting server is not in the room"})"};

    [[nodiscard]] auto forbidden_result() -> RoomReadResult
    {
        return {RoomReadStatus::forbidden, {}};
    }

    [[nodiscard]] auto not_found_result() -> RoomReadResult
    {
        return {RoomReadStatus::not_found, {}};
    }

    // Room for the object around the arrays of a `/state` or `/event_auth` answer: braces, keys and brackets.
    constexpr auto state_answer_frame_bytes = std::size_t{64U};

    using StoredEvents = std::vector<database::PersistentEvent const*>;

    // The stored JSON of `events` in bytes.
    [[nodiscard]] auto stored_bytes(StoredEvents const& events) -> std::size_t
    {
        return std::accumulate(events.begin(), events.end(), std::size_t{0U},
                               [](std::size_t sum, database::PersistentEvent const* event) {
                                   return sum + event->json.size();
                               });
    }

    // Refuses an answer whose events are over `max_state_answer_event_bytes`, before any of them is parsed.
    [[nodiscard]] auto state_answer_too_large(std::string_view log_event, std::string_view room_id,
                                              std::string_view event_id, std::size_t bytes) -> bool
    {
        if (bytes <= max_state_answer_event_bytes)
        {
            return false;
        }
        log_diagnostic(log_event,
                       {
                           {"room_id",     std::string{room_id},                         false},
                           {"event_id",    std::string{event_id},                        false},
                           {"bytes",       std::to_string(bytes),                        false},
                           {"bound_bytes", std::to_string(max_state_answer_event_bytes), false}
        },
                       observability::LogEventSeverity::warning);
        return true;
    }

    // Leave to make an answer from `bytes` of stored JSON: its events as text, and the body. Other servers ask for it,
    // so it counts in the budget of what they send (ADR-0910) and never in the one for this server's own users
    // (ADR-0932).
    [[nodiscard]] auto acquire_state_answer_memory(std::string_view log_event, std::string_view room_id,
                                                   std::size_t bytes) -> std::optional<core::ParseMemoryPermit>
    {
        auto memory = core::ParseMemoryGate::process_wide().try_acquire(std::uint64_t{bytes} * 2U);
        if (!memory.has_value())
        {
            log_diagnostic(log_event,
                           {
                               {"room_id", std::string{room_id},  false},
                               {"bytes",   std::to_string(bytes), false}
            },
                           observability::LogEventSeverity::warning);
        }
        return memory;
    }

    // Adds one stored event whole. False when it does not parse. Its tree is gone on return: the trees of a whole
    // state cost 23 to 64 times its text (ADR-0935).
    [[nodiscard]] auto append_stored_event(canonicaljson::SerializedArrayWriter& events,
                                           database::PersistentEvent const& event) -> bool
    {
        auto const value = parsed_value(event.json);
        return value.has_value() && events.append(*value);
    }

    // The answer `response`, whose events are already text. `bytes` is about its size.
    [[nodiscard]] auto state_answer(canonicaljson::Object response, std::size_t bytes) -> RoomReadResult
    {
        auto body = canonicaljson::serialize_response(canonicaljson::Value{std::move(response)}, bytes);
        return body.error == canonicaljson::CanonicalJsonError::none
                   ? RoomReadResult{RoomReadStatus::ok, std::move(body.output)}
                   : not_found_result();
    }

    [[nodiscard]] auto malformed_result() -> RoomReadResult
    {
        return {RoomReadStatus::malformed, {}};
    }

    // Reads `key` as a list of strings. Absent, not a list, or any non-string
    // element gives nullopt.
    [[nodiscard]] auto string_list_member(canonicaljson::Object const& object, std::string_view key)
        -> std::optional<std::vector<std::string>>
    {
        auto const* value = member_value(object, key);
        auto const* array = value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&value->storage());
        if (array == nullptr)
        {
            return std::nullopt;
        }
        auto strings = std::vector<std::string>{};
        strings.reserve(array->size());
        for (auto const& element : *array)
        {
            auto const* text = std::get_if<std::string>(&element.storage());
            if (text == nullptr)
            {
                return std::nullopt;
            }
            strings.push_back(*text);
        }
        return strings;
    }

    // Reads the optional integer `key`: `fallback` when absent, nullopt when present
    // but not an integer.
    [[nodiscard]] auto optional_integer_member(canonicaljson::Object const& object, std::string_view key,
                                               std::int64_t fallback) -> std::optional<std::int64_t>
    {
        auto const* value = member_value(object, key);
        if (value == nullptr)
        {
            return fallback;
        }
        auto const* number = std::get_if<std::int64_t>(&value->storage());
        return number == nullptr ? std::nullopt : std::optional<std::int64_t>{*number};
    }

    [[nodiscard]] auto event_is_rejected(database::PersistentEvent const& event) noexcept -> bool
    {
        return event.status == "rejected";
    }

    // Computes the transitive closure of auth events reachable from `seed_ids`
    // by following PersistentEvent::auth_event_ids. The traversal is breadth
    // first from the seed order so the result is deterministic, and every ID is
    // emitted at most once. Seeds (and references) that do not resolve to a
    // stored event are skipped rather than emitted, so callers never surface a
    // dangling ID for which no PDU body exists. With `to_serve`, a rejected event is skipped like one that is not
    // held: what it names is only its sender's word (ADR-0960).
    [[nodiscard]] auto collect_auth_chain(database::PersistentStore const& store,
                                          std::vector<std::string> const& seed_ids, std::size_t limit, bool to_serve)
        -> std::vector<std::string>
    {
        auto ordered = std::vector<std::string>{};
        auto seen = std::unordered_set<std::string>{};
        auto queue = std::deque<std::string>{};
        for (auto const& id : seed_ids)
        {
            if (seen.insert(id).second)
            {
                queue.push_back(id);
            }
        }
        while (!queue.empty() && ordered.size() <= limit)
        {
            auto const id = std::move(queue.front());
            queue.pop_front();
            auto const* event = find_event(store, id);
            if (event == nullptr || (to_serve && event_is_rejected(*event)))
            {
                continue;
            }
            ordered.push_back(id);
            for (auto const& auth_id : event->auth_event_ids)
            {
                if (seen.insert(auth_id).second)
                {
                    queue.push_back(auth_id);
                }
            }
        }
        return ordered;
    }

    // The ID of the room's m.room.create event when the room's version implies it from the room ID
    // (create_event_is_room_id, room version 12 and up) and this server holds it; nullopt for an
    // earlier version, or a room whose create event is not held or was rejected (ADR-0960).
    //
    // From that version no event lists the create event in `auth_events` (rooms/v12.md: "The
    // `room_id` ... implies this instead"), so walking `auth_events` never reaches it, yet a peer needs
    // it to apply the auth rules. The owner chose to put it in every auth chain this server serves
    // (ADR-0286). Serving only: state resolution's own auth-chain computation does not use this.
    [[nodiscard]] auto implied_create_event_id(database::PersistentStore const& store, std::string_view room_id)
        -> std::optional<std::string>
    {
        auto const* policy = homeserver::stored_room_version_policy(store, room_id);
        if (policy == nullptr || !policy->create_event_is_room_id)
        {
            return std::nullopt;
        }
        auto const create_id = database::find_current_state_event_id(store, room_id, "m.room.create", "");
        if (!create_id.has_value())
        {
            return std::nullopt;
        }
        auto const* event = find_event(store, *create_id);
        if (event == nullptr || event->room_id != room_id || event->json.empty() || event_is_rejected(*event))
        {
            return std::nullopt;
        }
        return event->event_id;
    }

    // Adds the room's implied create event to `chain` unless it is already there (or is `exclude`,
    // the event whose chain this is: an event is not in its own auth chain).
    auto append_implied_create_event(database::PersistentStore const& store, std::string_view room_id,
                                     std::vector<std::string>& chain, std::string_view exclude = {}) -> void
    {
        auto const create_id = implied_create_event_id(store, room_id);
        if (create_id.has_value() && *create_id != exclude && std::ranges::find(chain, *create_id) == chain.end())
        {
            chain.push_back(*create_id);
        }
    }

    // Appends to `chain` the auth events of `room_id` that `seed_ids` lead to, whole, and the room's implied create
    // event unless it is `exclude`. An auth chain is not filtered by history visibility, because auth events are state
    // events. So nothing else may be in it: an event that is rejected or has no `state_key` is neither appended nor
    // followed, whatever names it (ADR-0960). One that does not parse counts as one this server does not hold.
    //
    // It parses each event, so call it only for a chain that collect_auth_chain has shown to be within its bound and
    // whose bytes have their memory permit: this walk reaches no event that that one did not.
    auto append_auth_chain(canonicaljson::SerializedArrayWriter& chain, database::PersistentStore const& store,
                           std::string_view room_id, std::vector<std::string> const& seed_ids,
                           std::string_view exclude = {}) -> void
    {
        auto seen = std::unordered_set<std::string_view>{};
        auto queue = std::deque<std::string_view>{};
        auto const queue_all = [&seen, &queue](std::vector<std::string> const& ids) {
            for (auto const& id : ids)
            {
                if (seen.insert(id).second)
                {
                    queue.push_back(id);
                }
            }
        };
        queue_all(seed_ids);
        while (!queue.empty())
        {
            auto const* const event = find_event(store, queue.front());
            queue.pop_front();
            if (event == nullptr || event->room_id != room_id || event_is_rejected(*event))
            {
                continue;
            }
            auto const value = parsed_value(event->json);
            if (!value.has_value())
            {
                continue;
            }
            auto const* const object = std::get_if<canonicaljson::Object>(&value->storage());
            auto const* const state_key = object == nullptr ? nullptr : member_value(*object, "state_key");
            if (state_key == nullptr || std::get_if<std::string>(&state_key->storage()) == nullptr)
            {
                continue;
            }
            std::ignore = chain.append(*value);
            queue_all(event->auth_event_ids);
        }
        auto const create_id = implied_create_event_id(store, room_id);
        if (create_id.has_value() && *create_id != exclude && !seen.contains(*create_id))
        {
            std::ignore = append_stored_event(chain, *find_event(store, *create_id));
        }
    }

    // The (type, state_key) identity of a stored event, derived from its JSON.
    // `is_state` is true only when the event carries a `state_key` member, which
    // is what distinguishes a state event from a message event per the spec.
    struct StateIdentity final
    {
        std::string type{};
        std::string state_key{};
        bool is_state{false};
    };

    [[nodiscard]] auto state_identity(std::string_view json) -> StateIdentity
    {
        auto value = parsed_value(json);
        if (!value.has_value())
        {
            return {};
        }
        auto const* object = std::get_if<canonicaljson::Object>(&value->storage());
        if (object == nullptr)
        {
            return {};
        }
        auto identity = StateIdentity{};
        if (auto const* state_key = member_value(*object, "state_key"); state_key != nullptr)
        {
            if (auto const* text = std::get_if<std::string>(&state_key->storage()); text != nullptr)
            {
                identity.state_key = *text;
                identity.is_state = true;
            }
        }
        if (auto const* type = member_value(*object, "type"); type != nullptr)
        {
            if (auto const* text = std::get_if<std::string>(&type->storage()); text != nullptr)
            {
                identity.type = *text;
            }
        }
        return identity;
    }

    // The most auth events a state answer's resolution may walk when a state event has several
    // prev_events and its state before has to be resolved (ADR-0363). The same bound
    // `/event_auth` answers with; a longer walk makes the state "unknown" (404), which the spec allows.
    constexpr auto max_state_read_auth_walk_events = std::size_t{10000U};

    // The event IDs a recorded state names, or nullopt when the state cannot be served whole. It fails
    // closed (ADR-0363): an entry that names an event this store lacks, holds under another room, or has
    // no body is not skipped, since a state with a hole in it is not the room's state; and an entry that
    // names a REJECTED event is a bookkeeping error, never state ("not updating with the rejected
    // event", SS API "Rejection").
    [[nodiscard]] auto state_entries_event_ids(database::PersistentStore const& store, std::string_view room_id,
                                               std::vector<database::PersistentStateGroupStateEntry> const& entries)
        -> std::optional<std::vector<std::string>>
    {
        auto ids = std::vector<std::string>{};
        ids.reserve(entries.size());
        for (auto const& entry : entries)
        {
            auto const* event = find_event(store, entry.event_id);
            if (event == nullptr || event->room_id != room_id || event->json.empty() || event->status == "rejected")
            {
                return std::nullopt;
            }
            ids.push_back(entry.event_id);
        }
        return ids;
    }

    // The event IDs of the full state of the group `group_id`: nullopt when the chain is broken
    // (read_state_group_full_state is bounded and cycle-checked) or an entry fails
    // state_entries_event_ids.
    [[nodiscard]] auto group_state_event_ids(database::PersistentStore const& store, std::string_view room_id,
                                             std::string_view group_id) -> std::optional<std::vector<std::string>>
    {
        auto const full_state = database::read_state_group_full_state(store, group_id);
        if (!full_state.has_value())
        {
            return std::nullopt;
        }
        return state_entries_event_ids(store, room_id, *full_state);
    }

    // The state before a state event with one prev_event: its own group, whose entry at the event's
    // own key is the event, with that entry taken from the prev_event's group. For an ordinary event
    // the own group is the prev_event's group plus the event, so this is the prev_event's group. For
    // one stored through the fallback it is the current state that was recorded (ADR-0373), which the
    // cited fork may not hold. Either group that cannot be read leaves the state unknown.
    [[nodiscard]] auto state_before_recorded_state_event(database::PersistentStore const& store,
                                                         std::string_view room_id, StateIdentity const& identity,
                                                         std::string_view own_group, std::string_view prev_group)
        -> std::optional<std::vector<std::string>>
    {
        auto entries = database::read_state_group_full_state(store, own_group);
        auto const prev_entries = database::read_state_group_full_state(store, prev_group);
        if (!entries.has_value() || !prev_entries.has_value())
        {
            return std::nullopt;
        }
        auto const at_own_key = [&identity](database::PersistentStateGroupStateEntry const& entry) {
            return entry.event_type == identity.type && entry.state_key == identity.state_key;
        };
        std::erase_if(*entries, at_own_key);
        if (auto const replaced = std::ranges::find_if(*prev_entries, at_own_key); replaced != prev_entries->end())
        {
            entries->push_back(*replaced);
        }
        return state_entries_event_ids(store, room_id, *entries);
    }

    // What the tree of an event takes for each byte of its text, at worst (ADR-0935).
    constexpr auto tree_bytes_per_text_byte = std::uint64_t{64U};
    // How many trees of each event a resolution holds at its peak besides one for each state that has it: the parsed
    // one, and those in the unconflicted and in the resolved state. Measured: 5 for two states of 11 MB (ADR-0936).
    constexpr auto trees_besides_states = std::uint64_t{3U};

    // Leave to resolve the states after `prev_event_ids`. That parses every event they hold and every event of their
    // auth chains, up to the walk's limit, and keeps the trees until it is done. Given back before the memory for the
    // answer is asked for, so nobody holds the one while asking for the other.
    [[nodiscard]] auto acquire_resolution_memory(database::PersistentStore const& store, std::string_view room_id,
                                                 std::vector<std::string> const& prev_event_ids)
        -> std::optional<core::ParseMemoryPermit>
    {
        auto groups = std::unordered_set<std::string>{};
        auto held = std::unordered_set<std::string>{};
        for (auto const& prev_event_id : prev_event_ids)
        {
            auto const group = database::find_event_state_group(store, prev_event_id);
            if (!group.has_value() || !groups.insert(*group).second)
            {
                continue;
            }
            auto const state = database::read_state_group_full_state(store, *group);
            for (auto const& entry : state.value_or(std::vector<database::PersistentStateGroupStateEntry>{}))
            {
                held.insert(entry.event_id);
            }
        }
        auto bytes = std::uint64_t{0U};
        for (auto const& id : collect_auth_chain(store, {held.begin(), held.end()},
                                                 held.size() + max_state_read_auth_walk_events, false))
        {
            if (auto const* const event = find_event(store, id); event != nullptr)
            {
                bytes += event->json.size();
            }
        }
        auto memory = core::ParseMemoryGate::process_wide().try_acquire(bytes * tree_bytes_per_text_byte *
                                                                        (groups.size() + trees_besides_states));
        if (!memory.has_value())
        {
            log_diagnostic("state_at_event.busy",
                           {
                               {"room_id", std::string{room_id},  false},
                               {"bytes",   std::to_string(bytes), false}
            },
                           observability::LogEventSeverity::warning);
        }
        return memory;
    }

    // The room's current recorded state -- the fallback
    // `resolve_state_entries_at` (client-server context) uses when no event to
    // reconstruct against is given. The federation /state and /state_ids
    // responses never fall back to it.
    [[nodiscard]] auto current_state_entries(database::PersistentStore const& store, std::string_view room_id)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
        database::for_each_room_state_row(store, room_id, [&entries](database::PersistentStateEvent const& row) {
            entries.push_back({{}, row.event_type, row.state_key, row.event_id});
        });
        return entries;
    }

    enum class ServerVisibility : unsigned char
    {
        world_readable,
        shared,
        invited,
        joined,
    };

    // The four values of `m.room.history_visibility`'s `history_visibility`. Anything else, and an
    // event with no such field, is `shared` (CS API "Room History Visibility": "if no
    // `history_visibility` is set, or if the value is not understood, the visibility is assumed to
    // be `shared`").
    [[nodiscard]] auto parse_server_visibility(std::string_view value) noexcept -> ServerVisibility
    {
        if (value == "world_readable")
        {
            return ServerVisibility::world_readable;
        }
        if (value == "invited")
        {
            return ServerVisibility::invited;
        }
        if (value == "joined")
        {
            return ServerVisibility::joined;
        }
        return ServerVisibility::shared;
    }

    // Decides, for one requesting server, which room events it may read in full, and redacts the
    // rest. One instance serves one request. It holds no index of its own: the event -> group, group
    // and group-entries lookups are the store's hash indexes (ADR-0325), so a request costs the rows
    // of the groups on the chains it reads and never a pass over the server's tables. It caches the
    // verdict per state group, so a page of events costs one group lookup per event and one
    // membership scan per DISTINCT group, never a walk of the room. Not thread-safe; it must not
    // outlive the store reference, and the store must not change while it is in use.
    //
    // The rule is the client-server "Room History Visibility" rule applied to the server `origin`
    // (owner decision 2026-10-29), against the state group recorded for the event (ADR-0064): the
    // room's state immediately after it, so the event's own state change counts.
    //   world_readable  visible;
    //   shared          visible when a user of `origin` is joined in that state or joined now (ADR-0585);
    //   invited         visible when a user of `origin` is invited or joined in that state;
    //   joined          visible when a user of `origin` is joined in that state.
    // It fails closed: an event with no state group, a broken group chain, or a group naming an
    // event the store lacks is not visible.
    //
    // One exception comes first (MSC4354, ADR-0858): an accepted event with an unexpired sticky row of its own room is
    // visible to an origin with a user joined to that room now, whatever the visibility. A federation worker holds the
    // rows its room snapshots carry.
    class ServerEventFilter final
    {
    public:
        ServerEventFilter(database::PersistentStore const& store, std::string_view origin)
            : store_{store}
            , origin_{origin}
        {
        }

        [[nodiscard]] auto can_see(database::PersistentEvent const& event) -> bool
        {
            if (origin_.empty())
            {
                return false;
            }
            // MSC4354: "Any joined user or server is authorised to see unexpired sticky events for the duration they
            // remain sticky."
            if (is_sticky_for_joined_origin(event))
            {
                return true;
            }
            auto const group_id = group_of(event.event_id);
            if (!group_id.has_value())
            {
                return false;
            }
            auto const& view = view_of_group(*group_id, event.room_id);
            if (!view.valid)
            {
                return false;
            }
            switch (view.visibility)
            {
            case ServerVisibility::world_readable:
                return true;
            case ServerVisibility::shared:
                return view.origin_joined || origin_joined_now(event.room_id);
            case ServerVisibility::invited:
                return view.origin_invited_or_joined;
            case ServerVisibility::joined:
                return view.origin_joined;
            }
            return false;
        }

        // The event as a JSON value for `origin`: as stored when visible, otherwise the room
        // version's redaction of it (signatures, hashes, `prev_events`, `auth_events` and so the event
        // ID are kept, so the receiver can verify it and place it in the graph). nullopt when the
        // stored JSON does not parse, or the event is invisible and cannot be redacted (the room's
        // version is unknown or unsupported): the caller then leaves the event out rather than send
        // it in full.
        [[nodiscard]] auto value_for(database::PersistentEvent const& event) -> std::optional<canonicaljson::Value>
        {
            auto parsed = parsed_value(event.json);
            if (!parsed.has_value() || can_see(event))
            {
                return parsed;
            }
            auto const* policy = policy_for(event.room_id);
            if (policy == nullptr)
            {
                log_diagnostic("event_query.redaction_unavailable",
                               {
                                   {"event_id", event.event_id, false}
                },
                               observability::LogEventSeverity::warning);
                return std::nullopt;
            }
            auto redaction = events::redact_event(*parsed, *policy);
            if (!redaction.error.empty())
            {
                return std::nullopt;
            }
            log_diagnostic("event_query.redacted_for_server",
                           {
                               {"event_id", event.event_id,       false},
                               {"origin",   std::string{origin_}, false}
            });
            return std::move(redaction.event);
        }

        // As `value_for`, serialised: the stored JSON itself when visible.
        [[nodiscard]] auto json_for(database::PersistentEvent const& event) -> std::optional<std::string>
        {
            if (can_see(event))
            {
                return event.json;
            }
            auto const redacted = value_for(event);
            if (!redacted.has_value())
            {
                return std::nullopt;
            }
            auto const serialized = canonicaljson::serialize_canonical(*redacted);
            if (serialized.error != canonicaljson::CanonicalJsonError::none)
            {
                return std::nullopt;
            }
            return serialized.output;
        }

    private:
        struct GroupView final
        {
            bool valid{false};
            ServerVisibility visibility{ServerVisibility::shared};
            // Computed when the setting asks: `invited` and `joined` always, and `shared` for an origin
            // with no joined user now, which only an event sent while it had one is visible to.
            bool origin_joined{false};
            bool origin_invited_or_joined{false};
        };

        // The state group recorded for the event: one hash lookup in the store's index (ADR-0325).
        [[nodiscard]] auto group_of(std::string_view event_id) const -> std::optional<std::string_view>
        {
            return store_.event_state_groups.state_group_of(event_id);
        }

        // Whether `event` is accepted, has an unexpired sticky row of its own room, and `origin` has a joined user in
        // that room now. The clock is read once per filter, so a page of events is judged at one instant.
        [[nodiscard]] auto is_sticky_for_joined_origin(database::PersistentEvent const& event) -> bool
        {
            if (event.status != "accepted" || store_.sticky_events.size() == 0U)
            {
                return false;
            }
            if (!sticky_now_ms_.has_value())
            {
                sticky_now_ms_ = database::sticky_clock_now_ms(store_);
            }
            auto const* row = store_.sticky_events.find(event.event_id, *sticky_now_ms_);
            return row != nullptr && row->room_id == event.room_id && origin_joined_now(event.room_id);
        }

        // Whether `origin` has a joined user in the room now. A filter serves one request, so this reads the
        // room's state rows at most once per room for it.
        [[nodiscard]] auto origin_joined_now(std::string const& room_id) -> bool
        {
            if (auto const cached = origin_joined_rooms_.find(room_id); cached != origin_joined_rooms_.end())
            {
                return cached->second;
            }
            auto const joined = origin_has_joined_user(store_, room_id, origin_);
            origin_joined_rooms_.emplace(room_id, joined);
            return joined;
        }

        // Fills `origin_joined` and `origin_invited_or_joined` from every `m.room.member` entry of
        // `group_id`'s full state whose user is on `origin`. A key set by a newer group on the chain
        // shadows the same key in an older one. False when the chain is broken or names a member
        // event the store lacks.
        [[nodiscard]] auto scan_origin_membership(std::string_view group_id, GroupView& view) -> bool
        {
            auto visited = std::unordered_set<std::string_view>{};
            auto shadowed = std::unordered_set<std::string_view>{};
            auto current = group_id;
            for (auto hops = std::size_t{0U};; ++hops)
            {
                if (!visited.insert(current).second || hops > events::max_state_group_delta_depth)
                {
                    return false;
                }
                auto const group = store_.state_groups.find(current);
                if (group == store_.state_groups.end())
                {
                    return false;
                }
                for (auto const& entry : store_.state_group_state.entries_of(current))
                {
                    if (entry.event_type != "m.room.member" || user_id_server_name(entry.state_key) != origin_ ||
                        !shadowed.insert(entry.state_key).second)
                    {
                        continue;
                    }
                    auto const* member_event = find_event(store_, entry.event_id);
                    if (member_event == nullptr)
                    {
                        return false;
                    }
                    auto const membership = content_string(member_event->json, "membership");
                    if (membership == std::optional<std::string>{"join"})
                    {
                        view.origin_joined = true;
                        view.origin_invited_or_joined = true;
                        return true;
                    }
                    if (membership == std::optional<std::string>{"invite"})
                    {
                        view.origin_invited_or_joined = true;
                    }
                }
                if (!group->parent_state_group_id.has_value())
                {
                    return true;
                }
                current = *group->parent_state_group_id;
            }
        }

        [[nodiscard]] auto view_of_group(std::string_view group_id, std::string const& room_id) -> GroupView const&
        {
            auto const key = std::string{group_id};
            if (auto const cached = group_views_.find(key); cached != group_views_.end())
            {
                return cached->second;
            }
            auto view = GroupView{};
            auto const visibility_event =
                database::find_state_group_state_event_id(store_, group_id, "m.room.history_visibility", "");
            if (visibility_event.has_value())
            {
                view.valid = true;
                if (!visibility_event->empty())
                {
                    auto const* event = find_event(store_, *visibility_event);
                    if (event == nullptr)
                    {
                        view.valid = false; // the group names an event this store does not hold
                    }
                    else if (auto const value = content_string(event->json, "history_visibility"); value.has_value())
                    {
                        view.visibility = parse_server_visibility(*value);
                    }
                }
                // An origin with a joined user now sees every `shared` event, so its groups are not walked.
                if (view.valid &&
                    (view.visibility == ServerVisibility::invited || view.visibility == ServerVisibility::joined ||
                     (view.visibility == ServerVisibility::shared && !origin_joined_now(room_id))))
                {
                    view.valid = scan_origin_membership(group_id, view);
                }
            }
            return group_views_.emplace(key, view).first->second;
        }

        [[nodiscard]] auto policy_for(std::string const& room_id) -> rooms::RoomVersionPolicy const*
        {
            if (auto const cached = policies_.find(room_id); cached != policies_.end())
            {
                return cached->second;
            }
            auto const* policy = homeserver::stored_room_version_policy(store_, room_id);
            policies_.emplace(room_id, policy);
            return policy;
        }

        database::PersistentStore const& store_;
        std::string_view origin_;
        std::unordered_map<std::string, GroupView> group_views_{};
        std::unordered_map<std::string, rooms::RoomVersionPolicy const*> policies_{};
        std::unordered_map<std::string, bool> origin_joined_rooms_{};
        std::optional<std::int64_t> sticky_now_ms_{};
    };

} // namespace

auto state_read_resolution_limits() -> events::StateResolutionLimits
{
    auto limits = events::StateResolutionLimits{};
    limits.max_auth_chain_walk_events = max_state_read_auth_walk_events;
    return limits;
}

auto state_before_event(database::PersistentStore const& store, std::string_view room_id, std::string_view at_event_id)
    -> StateAtEvent
{
    auto result = StateAtEvent{};
    auto const* at = find_event(store, at_event_id);
    if (at == nullptr || at->room_id != room_id || at->json.empty())
    {
        return result;
    }
    auto const adopt = [&result](std::optional<std::vector<std::string>> ids) {
        if (ids.has_value())
        {
            result.known = true;
            result.event_ids = std::move(*ids);
        }
    };
    ++result.events_parsed;
    auto const identity = state_identity(at->json);
    // A message's state before it is its state after, and a rejected event is recorded with the state
    // before it (SS API "Rejection"), so for both the event's own group is the answer. If that group
    // cannot be served the state is unknown; the prev_events are not tried instead.
    if (!identity.is_state || at->status == "rejected")
    {
        if (auto const group = store.event_state_groups.state_group_of(at->event_id); group.has_value())
        {
            adopt(group_state_event_ids(store, room_id, *group));
            return result;
        }
    }
    auto const& prev_event_ids = at->prev_event_ids;
    if (prev_event_ids.empty())
    {
        result.known = true; // nothing precedes the room's first event
        return result;
    }
    if (prev_event_ids.size() == 1U)
    {
        auto const prev_group = store.event_state_groups.state_group_of(prev_event_ids.front());
        if (!prev_group.has_value())
        {
            return result;
        }
        // No group of its own (an outlier) leaves the prev_event's. A group it has is what was recorded
        // for it, and if that cannot be read the state is unknown, as above.
        auto const own_group = store.event_state_groups.state_group_of(at->event_id);
        adopt(own_group.has_value()
                  ? state_before_recorded_state_event(store, room_id, identity, *own_group, *prev_group)
                  : group_state_event_ids(store, room_id, *prev_group));
        return result;
    }
    if (auto const recorded = homeserver::recorded_state_before(store, *at); recorded.has_value())
    {
        adopt(state_entries_event_ids(store, room_id, *recorded));
        return result;
    }
    auto const* policy = homeserver::stored_room_version_policy(store, room_id);
    if (policy == nullptr)
    {
        return result;
    }
    auto const memory = acquire_resolution_memory(store, room_id, prev_event_ids);
    if (!memory.has_value())
    {
        result.busy = true;
        return result;
    }
    result.resolved = true;
    auto const before =
        homeserver::compute_state_before(store, room_id, *policy, prev_event_ids, state_read_resolution_limits());
    if (!before.ok)
    {
        log_diagnostic("state_at_event.unresolved",
                       {
                           {"event_id", std::string{at_event_id}, false},
                           {"reason",   before.reason,            false}
        });
        return result;
    }
    adopt(state_entries_event_ids(store, room_id, before.state));
    return result;
}

auto origin_has_joined_user_in_room(database::PersistentStore const& store, std::string_view room_id,
                                    std::string_view origin) -> bool
{
    if (origin.empty() || room_id.empty())
    {
        return false;
    }
    return origin_has_joined_user(store, room_id, origin);
}

auto origin_may_read_room(database::PersistentStore const& store, std::string_view room_id, std::string_view origin)
    -> bool
{
    if (origin.empty() || room_id.empty())
    {
        return false;
    }
    return origin_has_joined_user(store, room_id, origin) || room_is_world_readable(store, room_id);
}

auto build_event_response(database::PersistentStore const& store, std::string_view event_id,
                          std::string_view local_server_name, std::string_view origin) -> RoomReadResult
{
    auto const* event = find_event(store, event_id);
    if (event == nullptr || event->json.empty())
    {
        log_diagnostic("event_query.not_found", {
                                                    {"event_id", std::string{event_id}, false}
        });
        return not_found_result();
    }
    if (!room_server_acl_allows(store, event->room_id, origin) || !origin_may_read_room(store, event->room_id, origin))
    {
        log_diagnostic("event_query.forbidden",
                       {
                           {"event_id", std::string{event_id}, false},
                           {"origin",   std::string{origin},   false}
        });
        return forbidden_result();
    }
    // A visible event goes out as stored; one none of the origin's users could see goes out
    // redacted (server-level history visibility, see ServerEventFilter).
    auto filter = ServerEventFilter{store, origin};
    auto event_value = filter.value_for(*event);
    if (!event_value.has_value())
    {
        log_diagnostic("event_query.parse_failed", {
                                                       {"event_id", std::string{event_id}, false}
        });
        return not_found_result();
    }
    auto pdus = canonicaljson::Array{};
    pdus.push_back(std::move(*event_value));
    auto response = canonicaljson::Object{};
    response.push_back(canonicaljson::make_member("origin", canonicaljson::Value{std::string{local_server_name}}));
    response.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{now_ms()}));
    response.push_back(canonicaljson::make_member("pdus", canonicaljson::Value{std::move(pdus)}));
    log_diagnostic("event_query.accepted", {
                                               {"event_id", std::string{event_id}, false}
    });
    auto body = serialize(std::move(response));
    return body.empty() ? not_found_result() : RoomReadResult{RoomReadStatus::ok, std::move(body)};
}

auto build_state_response(database::PersistentStore const& store, std::string_view room_id,
                          std::string_view at_event_id, std::string_view origin) -> RoomReadResult
{
    if (!origin_may_read_room(store, room_id, origin))
    {
        log_diagnostic("state_query.forbidden",
                       {
                           {"room_id", std::string{room_id}, false},
                           {"origin",  std::string{origin},  false}
        });
        return forbidden_result();
    }
    // The event must be one this server stored in this room, with state this server recorded for it:
    // there is no fallback to the room's current state, or to a walk of the graph (ADR-0363).
    auto const state = state_before_event(store, room_id, at_event_id);
    if (!state.known)
    {
        return state.busy ? RoomReadResult{RoomReadStatus::busy, {}} : not_found_result();
    }
    // Deliberately NOT filtered by server-level history visibility (unlike /event, /backfill and
    // /get_missing_events): state events are part of the room's authorisation, and a joining or
    // catching-up server computes state and authorises events from them, so they are sent whole.
    // The origin_may_read_room gate above still applies. Filtering state would need an ADR.
    auto state_events = StoredEvents{};
    state_events.reserve(state.event_ids.size());
    // Seed IDs for the auth chain: every auth event named by a returned state
    // event. The transitive closure is computed once after the state is gathered.
    auto auth_seed_ids = std::vector<std::string>{};
    for (auto const& state_event_id : state.event_ids)
    {
        // state_before_event checked that the event is held, in this room and has a body.
        auto const* event = find_event(store, state_event_id);
        if (event == nullptr)
        {
            return not_found_result();
        }
        auth_seed_ids.insert(auth_seed_ids.end(), event->auth_event_ids.begin(), event->auth_event_ids.end());
        state_events.push_back(event);
    }
    if (state_events.empty())
    {
        log_diagnostic("state_query.not_found", {
                                                    {"room_id", std::string{room_id}, false}
        });
        return not_found_result();
    }
    // auth_chain carries the full event bodies for the transitive auth closure
    // so a receiving server can authorize the returned state. Spec: SS API
    // GET /_matrix/federation/v1/state/{roomId}.
    auto auth_ids = collect_auth_chain(store, auth_seed_ids, max_state_auth_chain_events, true);
    append_implied_create_event(store, room_id, auth_ids);
    if (auth_ids.size() > max_state_auth_chain_events)
    {
        log_state_auth_chain_too_large("state_query.too_large", room_id, at_event_id);
        return RoomReadResult{RoomReadStatus::too_large, {}};
    }
    auto auth_events = StoredEvents{};
    auth_events.reserve(auth_ids.size());
    for (auto const& auth_id : auth_ids)
    {
        if (auto const* event = find_event(store, auth_id); event != nullptr && !event->json.empty())
        {
            auth_events.push_back(event);
        }
    }
    auto const state_bytes = stored_bytes(state_events);
    auto const auth_bytes = stored_bytes(auth_events);
    if (state_answer_too_large("state_query.too_large", room_id, at_event_id, state_bytes + auth_bytes))
    {
        return RoomReadResult{RoomReadStatus::too_large, {}};
    }
    auto const memory = acquire_state_answer_memory("state_query.busy", room_id, state_bytes + auth_bytes);
    if (!memory.has_value())
    {
        return RoomReadResult{RoomReadStatus::busy, {}};
    }
    // One comma or bracket for each event, and one for the end.
    auto pdus = canonicaljson::SerializedArrayWriter{state_bytes + state_events.size() + 1U};
    for (auto const* event : state_events)
    {
        // An event that does not parse makes the state unknown: a state with a hole in it is not served.
        if (!append_stored_event(pdus, *event))
        {
            return not_found_result();
        }
    }
    auto auth_chain = canonicaljson::SerializedArrayWriter{auth_bytes + auth_events.size() + 1U};
    append_auth_chain(auth_chain, store, room_id, auth_seed_ids);
    auto const pdu_count = pdus.size();
    auto const auth_chain_count = auth_chain.size();
    auto response = canonicaljson::Object{};
    response.push_back(canonicaljson::make_member("auth_chain", canonicaljson::Value{auth_chain.finish()}));
    response.push_back(canonicaljson::make_member("pdus", canonicaljson::Value{pdus.finish()}));
    log_diagnostic("state_query.accepted", {
                                               {"room_id",    std::string{room_id},             false},
                                               {"pdus",       std::to_string(pdu_count),        false},
                                               {"auth_chain", std::to_string(auth_chain_count), false}
    });
    return state_answer(std::move(response),
                        state_bytes + auth_bytes + pdu_count + auth_chain_count + state_answer_frame_bytes);
}

auto build_event_auth_response(database::PersistentStore const& store, std::string_view room_id,
                               std::string_view event_id, std::string_view origin) -> RoomReadResult
{
    if (!origin_may_read_room(store, room_id, origin))
    {
        log_diagnostic("event_auth_query.forbidden",
                       {
                           {"room_id", std::string{room_id}, false},
                           {"origin",  std::string{origin},  false}
        });
        return forbidden_result();
    }
    // A rejected event has no auth chain to serve: its `auth_events` are what its sender chose to name (ADR-0960).
    auto const* event = event_id.empty() ? nullptr : find_event(store, event_id);
    if (event == nullptr || event->room_id != room_id || event_is_rejected(*event))
    {
        return not_found_result();
    }
    // Like /state, the auth chain is NOT filtered by server-level history visibility: auth events are
    // state events, part of the room's authorisation, and the receiver needs them whole to authorise
    // the event. append_auth_chain makes sure that they are. The origin_may_read_room gate above still applies.
    // The chain is the closure of the event's auth events, not the event itself.
    // The walk is bounded so one request cannot read an unbounded part of the
    // store. The spec promises "the complete auth chain", so a chain longer than
    // the bound is refused, never answered with part of it (ADR-0284). The walk
    // collects one past the bound, which is how a longer chain is told apart.
    auto auth_ids = collect_auth_chain(store, event->auth_event_ids, max_event_auth_chain_events, true);
    // The implied create event is part of the chain, so it counts toward the bound (ADR-0286).
    append_implied_create_event(store, room_id, auth_ids, event_id);
    if (auth_ids.size() > max_event_auth_chain_events)
    {
        log_diagnostic("event_auth_query.too_large",
                       {
                           {"room_id",  std::string{room_id},                        false},
                           {"event_id", std::string{event_id},                       false},
                           {"bound",    std::to_string(max_event_auth_chain_events), false}
        },
                       observability::LogEventSeverity::warning);
        return RoomReadResult{RoomReadStatus::too_large, {}};
    }
    auto auth_events = StoredEvents{};
    auth_events.reserve(auth_ids.size());
    for (auto const& auth_id : auth_ids)
    {
        auto const* auth_event = find_event(store, auth_id);
        if (auth_event != nullptr && auth_event->room_id == room_id && !auth_event->json.empty())
        {
            auth_events.push_back(auth_event);
        }
    }
    auto const auth_bytes = stored_bytes(auth_events);
    if (state_answer_too_large("event_auth_query.too_large", room_id, event_id, auth_bytes))
    {
        return RoomReadResult{RoomReadStatus::too_large, {}};
    }
    auto const memory = acquire_state_answer_memory("event_auth_query.busy", room_id, auth_bytes);
    if (!memory.has_value())
    {
        return RoomReadResult{RoomReadStatus::busy, {}};
    }
    auto chain = canonicaljson::SerializedArrayWriter{auth_bytes + auth_events.size() + 1U};
    append_auth_chain(chain, store, room_id, event->auth_event_ids, event_id);
    auto const chain_count = chain.size();
    auto response = canonicaljson::Object{};
    response.push_back(canonicaljson::make_member("auth_chain", canonicaljson::Value{chain.finish()}));
    log_diagnostic("event_auth_query.accepted",
                   {
                       {"room_id",    std::string{room_id},        false},
                       {"auth_chain", std::to_string(chain_count), false}
    });
    return state_answer(std::move(response), auth_bytes + chain_count + state_answer_frame_bytes);
}

auto build_state_ids_response(database::PersistentStore const& store, std::string_view room_id,
                              std::string_view at_event_id, std::string_view origin) -> RoomReadResult
{
    if (!origin_may_read_room(store, room_id, origin))
    {
        log_diagnostic("state_ids_query.forbidden",
                       {
                           {"room_id", std::string{room_id}, false},
                           {"origin",  std::string{origin},  false}
        });
        return forbidden_result();
    }
    auto const state = state_before_event(store, room_id, at_event_id);
    if (!state.known)
    {
        return state.busy ? RoomReadResult{RoomReadStatus::busy, {}} : not_found_result();
    }
    // IDs only, and unfiltered for the same reason as /state: state is the room's authorisation record.
    auto pdu_ids = canonicaljson::Array{};
    auto auth_seed_ids = std::vector<std::string>{};
    for (auto const& state_event_id : state.event_ids)
    {
        if (auto const* event = find_event(store, state_event_id); event != nullptr)
        {
            auth_seed_ids.insert(auth_seed_ids.end(), event->auth_event_ids.begin(), event->auth_event_ids.end());
        }
        pdu_ids.push_back(canonicaljson::Value{state_event_id});
    }
    if (pdu_ids.empty())
    {
        log_diagnostic("state_ids_query.not_found", {
                                                        {"room_id", std::string{room_id}, false}
        });
        return not_found_result();
    }
    auto auth_chain_ids = canonicaljson::Array{};
    auto auth_ids = collect_auth_chain(store, auth_seed_ids, max_state_auth_chain_events, true);
    append_implied_create_event(store, room_id, auth_ids);
    if (auth_ids.size() > max_state_auth_chain_events)
    {
        log_state_auth_chain_too_large("state_ids_query.too_large", room_id, at_event_id);
        return RoomReadResult{RoomReadStatus::too_large, {}};
    }
    for (auto const& auth_id : auth_ids)
    {
        auth_chain_ids.push_back(canonicaljson::Value{auth_id});
    }
    auto const pdu_id_count = pdu_ids.size();
    auto const auth_chain_id_count = auth_chain_ids.size();
    auto response = canonicaljson::Object{};
    response.push_back(canonicaljson::make_member("auth_chain_ids", canonicaljson::Value{std::move(auth_chain_ids)}));
    response.push_back(canonicaljson::make_member("pdu_ids", canonicaljson::Value{std::move(pdu_ids)}));
    log_diagnostic("state_ids_query.accepted", {
                                                   {"room_id",        std::string{room_id},                false},
                                                   {"pdu_ids",        std::to_string(pdu_id_count),        false},
                                                   {"auth_chain_ids", std::to_string(auth_chain_id_count), false}
    });
    auto body = serialize(std::move(response));
    return body.empty() ? not_found_result() : RoomReadResult{RoomReadStatus::ok, std::move(body)};
}

auto resolve_state_entries_at(database::PersistentStore const& store, std::string_view room_id,
                              std::string_view at_event_id) -> std::vector<database::PersistentStateGroupStateEntry>
{
    if (at_event_id.empty())
    {
        return current_state_entries(store, room_id);
    }
    auto const* at = find_event(store, at_event_id);
    if (at == nullptr || at->room_id != room_id)
    {
        return current_state_entries(store, room_id);
    }
    // The state AFTER the event is the group recorded for it (ADR-0363): a state event's own change is
    // in it, a rejected event's is not. No group, or one that cannot be served whole, is no state.
    auto const group = store.event_state_groups.state_group_of(at->event_id);
    if (!group.has_value())
    {
        return {};
    }
    auto entries = database::read_state_group_full_state(store, *group);
    return entries.has_value() && state_entries_event_ids(store, room_id, *entries).has_value()
               ? *std::move(entries)
               : std::vector<database::PersistentStateGroupStateEntry>{};
}

auto event_visible_to_server(database::PersistentStore const& store, std::string_view event_id, std::string_view origin)
    -> bool
{
    auto const* event = find_event(store, event_id);
    if (event == nullptr)
    {
        return false;
    }
    auto filter = ServerEventFilter{store, origin};
    return filter.can_see(*event);
}

auto build_backfill_pdus(database::PersistentStore const& store, std::string_view room_id,
                         std::vector<std::string> const& event_ids, std::size_t limit, std::string_view origin)
    -> std::vector<std::string>
{
    if (limit == 0U)
    {
        return {};
    }
    // Server-level history visibility: an event none of the origin's users could see is sent
    // redacted, not dropped, and the walk continues through its prev_events either way.
    auto filter = ServerEventFilter{store, origin};
    auto pdus = std::vector<std::string>{};
    auto seen = std::unordered_set<std::string>{};
    auto queue = std::deque<std::string>{};
    for (auto const& event_id : event_ids)
    {
        if (seen.insert(event_id).second)
        {
            queue.push_back(event_id);
        }
    }
    while (!queue.empty() && pdus.size() < limit)
    {
        auto const event_id = std::move(queue.front());
        queue.pop_front();
        auto const* event = find_event(store, event_id);
        if (event == nullptr || event->room_id != room_id || event->json.empty())
        {
            continue;
        }
        if (auto pdu = filter.json_for(*event); pdu.has_value())
        {
            pdus.push_back(std::move(*pdu));
        }
        for (auto const& prev_event_id : event->prev_event_ids)
        {
            if (seen.insert(prev_event_id).second)
            {
                queue.push_back(prev_event_id);
            }
        }
    }
    log_diagnostic("backfill_query.accepted", {
                                                  {"room_id",   std::string{room_id},             false},
                                                  {"requested", std::to_string(event_ids.size()), false},
                                                  {"pdus",      std::to_string(pdus.size()),      false}
    });
    return pdus;
}

auto build_backfill_response(database::PersistentStore const& store, BackfillRequest const& request,
                             FederationQueryPolicy const& policy) -> BackfillResult
{
    if (!origin_may_read_room(store, request.room_id, request.origin))
    {
        log_diagnostic("backfill_query.forbidden",
                       {
                           {"room_id", request.room_id, false},
                           {"origin",  request.origin,  false}
        });
        return {false, 403U, std::string{forbidden_body}, {}};
    }
    return {true,
            200U,
            {},
            build_backfill_pdus(store, request.room_id, request.event_ids,
                                std::min(request.limit, policy.max_backfill_pdus), request.origin)};
}

auto build_get_missing_events_response(database::PersistentStore const& store, std::string_view room_id,
                                       std::string_view request_body, std::string_view origin,
                                       FederationQueryPolicy const& policy) -> RoomReadResult
{
    // Membership first: a server outside the room learns nothing, not even
    // whether its request body was well formed.
    if (!origin_may_read_room(store, room_id, origin))
    {
        log_diagnostic("get_missing_events.forbidden",
                       {
                           {"room_id", std::string{room_id}, false},
                           {"origin",  std::string{origin},  false}
        });
        return forbidden_result();
    }
    auto request = parsed_value(request_body);
    if (!request.has_value())
    {
        return malformed_result();
    }
    auto const* root = std::get_if<canonicaljson::Object>(&request->storage());
    if (root == nullptr)
    {
        return malformed_result();
    }
    auto const latest_events = string_list_member(*root, "latest_events");
    auto const earliest_events = string_list_member(*root, "earliest_events");
    auto const requested_limit =
        optional_integer_member(*root, "limit", static_cast<std::int64_t>(default_missing_events_limit));
    auto const min_depth = optional_integer_member(*root, "min_depth", 0);
    if (!latest_events.has_value() || !earliest_events.has_value() || !requested_limit.has_value() ||
        !min_depth.has_value() || latest_events->size() > policy.max_missing_events_latest)
    {
        return malformed_result();
    }
    auto const limit = static_cast<std::size_t>(
        std::clamp(*requested_limit, std::int64_t{0}, static_cast<std::int64_t>(policy.max_missing_events_pdus)));

    // Breadth-first walk of prev_events from latest_events. Everything the
    // requester already has (earliest_events) and the latest events themselves
    // are pre-marked seen, so they are never returned and, because a walk only
    // extends through returned or root events, never walked past. Events in
    // another room, unknown events and events below min_depth are dropped
    // without being followed.
    auto seen = std::unordered_set<std::string>{earliest_events->begin(), earliest_events->end()};
    auto queue = std::deque<std::string>{};
    auto roots = std::unordered_set<std::string>{};
    for (auto const& id : *latest_events)
    {
        if (!seen.contains(id))
        {
            roots.insert(id);
            queue.push_back(id);
        }
    }
    seen.insert(roots.begin(), roots.end());
    auto collected = std::vector<database::PersistentEvent const*>{};
    auto lookups = std::size_t{0U};
    while (!queue.empty() && collected.size() < limit && lookups < policy.max_missing_events_traversal)
    {
        auto const id = std::move(queue.front());
        queue.pop_front();
        ++lookups;
        auto const* event = find_event(store, id);
        if (event == nullptr || event->room_id != room_id || event->json.empty() ||
            static_cast<std::int64_t>(event->depth) < *min_depth)
        {
            continue;
        }
        if (!roots.contains(id))
        {
            collected.push_back(event);
        }
        for (auto const& prev_id : event->prev_event_ids)
        {
            if (seen.insert(prev_id).second)
            {
                queue.push_back(prev_id);
            }
        }
    }
    // The walk runs newest to oldest; hand the requester the oldest first.
    // Server-level history visibility: an event none of the origin's users could see comes back
    // redacted, not dropped (the walk above is unchanged, so the graph stays whole).
    auto filter = ServerEventFilter{store, origin};
    auto events = canonicaljson::Array{};
    for (auto it = collected.rbegin(); it != collected.rend(); ++it)
    {
        auto value = filter.value_for(**it);
        if (value.has_value())
        {
            events.push_back(std::move(*value));
        }
    }
    auto response = canonicaljson::Object{};
    response.push_back(canonicaljson::make_member("events", canonicaljson::Value{std::move(events)}));
    auto body = serialize(std::move(response));
    return body.empty() ? malformed_result() : RoomReadResult{RoomReadStatus::ok, std::move(body)};
}

auto build_timestamp_to_event_response(database::PersistentStore const& store, std::string_view room_id,
                                       std::int64_t ts, database::TimeDirection direction, std::string_view origin)
    -> RoomReadResult
{
    // FED-2: a stranger learns nothing about the room, not even that it has no such event.
    if (!origin_may_read_room(store, room_id, origin))
    {
        return forbidden_result();
    }
    auto filter = ServerEventFilter{store, origin};
    auto const found = store.events.nearest_by_time(
        room_id, ts, direction,
        [&filter](database::PersistentEvent const& event) {
            return filter.can_see(event);
        },
        database::max_time_search_examined);
    if (found.event == store.events.end())
    {
        return not_found_result();
    }
    auto const parsed = canonicaljson::parse_lossless(found.event->json);
    auto const* object = parsed.error == canonicaljson::ParseError::none
                             ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                             : nullptr;
    if (object == nullptr)
    {
        return not_found_result();
    }
    for (auto const& member : *object)
    {
        if (member.key != "origin_server_ts")
        {
            continue;
        }
        auto const* event_ts = std::get_if<std::int64_t>(&member.value->storage());
        if (event_ts == nullptr)
        {
            break;
        }
        auto response = canonicaljson::Object{};
        response.push_back(canonicaljson::make_member("event_id", canonicaljson::Value{found.event->event_id}));
        response.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{*event_ts}));
        auto body = serialize(std::move(response));
        return body.empty() ? malformed_result() : RoomReadResult{RoomReadStatus::ok, std::move(body)};
    }
    return not_found_result();
}

} // namespace merovingian::federation
