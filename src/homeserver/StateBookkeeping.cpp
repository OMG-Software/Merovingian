// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/StateBookkeeping.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/FederationStateResolutionConfig.hpp"
#include "merovingian/database/PreparedStateGroup.hpp"
#include "merovingian/database/PreparedStateUpdate.hpp"
#include "merovingian/database/ResolvedStateMemo.hpp"
#include "merovingian/events/AuthChainEvents.hpp"
#include "merovingian/events/AuthChainFacts.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/events/StateEventReference.hpp"
#include "merovingian/events/StateKey.hpp"
#include "merovingian/events/StateKeyHash.hpp"
#include "merovingian/events/StateResolution.hpp"
#include "merovingian/events/StateResolutionRequest.hpp"
#include "merovingian/homeserver/CurrentStateRecompute.hpp"
#include "merovingian/homeserver/CurrentStateRecomputeStatus.hpp"
#include "merovingian/homeserver/EventBookkeeping.hpp"
#include "merovingian/homeserver/NewEventBasis.hpp"
#include "merovingian/homeserver/ReceivedEvent.hpp"
#include "merovingian/homeserver/ReceivedEventOutcome.hpp"
#include "merovingian/homeserver/RoomPowerJudge.hpp"
#include "merovingian/homeserver/StateBeforeResult.hpp"
#include "merovingian/homeserver/StoredReceivedEvent.hpp"
#include "merovingian/homeserver/StoredWithBookkeeping.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace merovingian::homeserver
{

auto state_resolution_limits(config::FederationStateResolutionConfig const& config) -> events::StateResolutionLimits
{
    auto limits = events::StateResolutionLimits{};
    limits.max_state_groups = static_cast<std::size_t>(config.max_state_groups);
    limits.max_events_per_state_group = static_cast<std::size_t>(config.max_events_per_state_group);
    limits.max_conflicted_state_keys = static_cast<std::size_t>(config.max_conflicted_state_keys);
    limits.max_mainline_auth_chain_depth = static_cast<std::size_t>(config.max_mainline_auth_chain_depth);
    limits.max_auth_chain_walk_events = static_cast<std::size_t>(config.max_auth_chain_walk_events);
    limits.max_total_state_events = static_cast<std::size_t>(config.max_total_state_events);
    limits.max_state_tips_per_server = static_cast<std::size_t>(config.max_state_tips_per_server);
    limits.max_unprivileged_state_tips = static_cast<std::size_t>(config.max_unprivileged_state_tips);
    return limits;
}

namespace
{

    [[nodiscard]] auto find_string_member(canonicaljson::Object const& object, std::string_view key)
        -> std::string const*
    {
        for (auto const& member : object)
        {
            if (member.key == key)
            {
                return std::get_if<std::string>(&member.value->storage());
            }
        }
        return nullptr;
    }

    // Builds the events::StateEventReference the state-res v2 auth-chain walk expects; nullopt for no state event.
    [[nodiscard]] auto state_event_reference(std::string_view event_id, canonicaljson::Value event,
                                             std::uint64_t depth) -> std::optional<events::StateEventReference>
    {
        auto const* obj = std::get_if<canonicaljson::Object>(&event.storage());
        if (obj == nullptr)
        {
            return std::nullopt;
        }
        auto const* type = find_string_member(*obj, "type");
        auto const* state_key = find_string_member(*obj, "state_key");
        if (type == nullptr || state_key == nullptr)
        {
            return std::nullopt; // not a state event
        }
        auto const* sender = find_string_member(*obj, "sender");

        auto ref = events::StateEventReference{};
        ref.key = events::StateKey{*type, *state_key};
        ref.event_id = std::string{event_id};
        ref.sender = sender != nullptr ? *sender : std::string{};
        ref.origin_server_ts = 0;
        for (auto const& member : *obj)
        {
            if (member.key == "origin_server_ts")
            {
                if (auto const* ts = std::get_if<std::int64_t>(&member.value->storage()); ts != nullptr)
                {
                    ref.origin_server_ts = *ts;
                }
                break;
            }
        }
        ref.depth = depth;
        ref.event_json = std::move(event);
        return ref;
    }

    // The same, from the event's stored JSON.
    [[nodiscard]] auto parse_state_event_reference(std::string_view event_id, std::string_view json,
                                                   std::uint64_t depth) -> std::optional<events::StateEventReference>
    {
        auto parsed = canonicaljson::parse_lossless(json);
        return parsed.error == canonicaljson::ParseError::none
                   ? state_event_reference(event_id, std::move(parsed.value), depth)
                   : std::nullopt;
    }

    // Converts a state group's stored entries (event_type/state_key -> event_id
    // rows) into the events::StateEventReference list resolve_state_v2 expects,
    // using `lookup` to fetch each referenced event's own JSON. Fails closed
    // (nullopt) if any entry's event cannot be resolved: a partial state group
    // must never be handed to the resolver as if it were complete.
    [[nodiscard]] auto to_state_event_references(std::vector<database::PersistentStateGroupStateEntry> const& entries,
                                                 events::EventLookupFn const& lookup)
        -> std::optional<std::vector<events::StateEventReference>>
    {
        auto refs = std::vector<events::StateEventReference>{};
        refs.reserve(entries.size());
        for (auto const& entry : entries)
        {
            auto ref = lookup(entry.event_id);
            if (!ref.has_value())
            {
                return std::nullopt;
            }
            refs.push_back(std::move(*ref));
        }
        return refs;
    }

    using ParsedEvents = std::unordered_map<std::string, std::optional<events::StateEventReference>>;

    // `lookup`, parsing each event at most once however many state groups name it. The result refers to `parsed`,
    // which must outlive it: one resolution, never longer, since a stored event can be redacted between resolutions.
    [[nodiscard]] auto parse_once(events::EventLookupFn lookup, ParsedEvents& parsed) -> events::EventLookupFn
    {
        return
            [lookup = std::move(lookup), &parsed](std::string_view id) -> std::optional<events::StateEventReference> {
                auto const key = std::string{id};
                if (auto const held = parsed.find(key); held != parsed.end())
                {
                    return held->second;
                }
                return parsed.emplace(key, lookup(id)).first->second;
            };
    }

    [[nodiscard]] auto to_state_group_entries(std::vector<events::StateEventReference> const& refs)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
        entries.reserve(refs.size());
        for (auto const& ref : refs)
        {
            entries.push_back({{}, ref.key.event_type, ref.key.state_key, ref.event_id});
        }
        return entries;
    }

    // Defined below, with the extremity memo it was first written for.
    [[nodiscard]] auto resolution_context(rooms::RoomVersionPolicy const& policy,
                                          events::StateResolutionLimits const& limits) -> std::string;

    [[nodiscard]] auto add_state_group_budget(std::size_t state_size, events::StateResolutionLimits const& limits,
                                              std::size_t& total_state_events) -> bool
    {
        if (state_size > limits.max_events_per_state_group || total_state_events > limits.max_total_state_events ||
            state_size > limits.max_total_state_events - total_state_events)
        {
            return false;
        }
        total_state_events += state_size;
        return true;
    }

    using EventIdsByKey = std::unordered_map<events::StateKey, std::string, events::StateKeyHash>;

    [[nodiscard]] auto event_ids_by_key(std::vector<database::PersistentStateGroupStateEntry> const& entries)
        -> EventIdsByKey
    {
        auto by_key = EventIdsByKey{};
        by_key.reserve(entries.size());
        for (auto const& entry : entries)
        {
            by_key.insert_or_assign(events::StateKey{entry.event_type, entry.state_key}, entry.event_id);
        }
        return by_key;
    }

    // Before the ID a group would have: its state rests on a list one peer gave (ADR-0917).
    constexpr auto asserted_group_prefix = std::string_view{"sa:"};
    // Before the ID of an unmarked group: the marked group that holds the same state.
    constexpr auto asserted_copy_prefix = std::string_view{"sa:copy:"};

    // Before the event ID: the group of the state after that event, and the group of the state before it as resolved
    // from the states after its prev_events (ADR-0694).
    constexpr auto after_event_prefix = std::string_view{"sg:"};
    constexpr auto resolved_before_prefix = std::string_view{"sb:"};

    // `wanted`, or the first free ID after it. An event recorded as an outlier can be placed again on another state
    // when its own server delivers it; its first group stays, because later groups may be deltas of it.
    [[nodiscard]] auto unused_state_group_id(database::PersistentStore const& store,
                                             std::string const& wanted) -> std::string
    {
        auto candidate = wanted;
        for (auto number = std::size_t{2U}; store.state_groups.contains(candidate); ++number)
        {
            candidate = wanted + '#' + std::to_string(number);
        }
        return candidate;
    }

    // The group a new one is a delta of.
    struct ParentGroup final
    {
        // nullopt for none: the new group is a snapshot.
        std::optional<std::string> id{};
        // The group's row and full state when it is only prepared, to be stored in the same transaction (ADR-0952).
        std::optional<database::PersistentStateGroup> unstored{};
        std::vector<database::PersistentStateGroupStateEntry> unstored_state{};
    };

    // database::prepare_state_group, which reuses the parent when nothing changed, except that a state one peer
    // asserted always comes to a marked group: where the unmarked parent holds the same state, its one marked copy.
    [[nodiscard]] auto prepare_group(database::PersistentStore const& store, std::string_view room_id,
                                     std::string const& group_id, ParentGroup const& parent,
                                     std::vector<database::PersistentStateGroupStateEntry> const& state, bool asserted)
        -> std::optional<database::PreparedStateGroup>
    {
        auto const on_parent = [&](std::string const& wanted) -> std::optional<database::PreparedStateGroup> {
            auto const new_id = unused_state_group_id(store, wanted);
            if (parent.unstored.has_value())
            {
                return database::prepare_state_group(*parent.unstored, parent.unstored_state, new_id, state);
            }
            return database::prepare_state_group(store, room_id, new_id, parent.id, state);
        };
        if (!asserted)
        {
            return on_parent(group_id);
        }
        auto prepared = on_parent(std::string{asserted_group_prefix} + group_id);
        if (!prepared.has_value() || prepared->group.has_value() ||
            state_group_is_asserted(store, prepared->state_group_id))
        {
            return prepared;
        }
        auto copy_id = std::string{asserted_copy_prefix} + prepared->state_group_id;
        if (store.state_groups.contains(copy_id))
        {
            auto reused = database::PreparedStateGroup{};
            reused.state_group_id = std::move(copy_id);
            return reused;
        }
        return database::prepare_state_group(store, room_id, copy_id, std::nullopt, state);
    }

} // namespace

auto state_group_is_asserted(database::PersistentStore const& store, std::string_view state_group_id) -> bool
{
    auto current = state_group_id;
    for (auto hops = std::size_t{0U}; hops <= events::max_state_group_delta_depth; ++hops)
    {
        if (current.starts_with(asserted_group_prefix))
        {
            return true;
        }
        auto const group = store.state_groups.find(current);
        if (group == store.state_groups.end())
        {
            return false;
        }
        auto const& parent = group->parent_state_group_id;
        if (!parent.has_value())
        {
            return false;
        }
        current = *parent;
    }
    return false;
}

auto make_store_event_lookup(database::PersistentStore const& store) -> events::EventLookupFn
{
    // EventTable::find is a hash lookup (ADR-0215), so nothing is built per resolution: the lookup
    // costs the events it is asked for, however many the server stores. It reads `store` on every
    // call, so the store must outlive it.
    return [&store](std::string_view event_id) -> std::optional<events::StateEventReference> {
        auto const found = store.events.find(event_id);
        if (found == store.events.end())
        {
            return std::nullopt;
        }
        store.state_events_parsed.add(1U);
        auto ref = parse_state_event_reference(found->event_id, found->json, found->depth);
        if (ref.has_value())
        {
            ref->rejected = found->status == "rejected";
        }
        return ref;
    };
}

namespace
{

    // The states after an event's prev_events, by the ID of the group that holds each.
    struct PrevStates final
    {
        std::unordered_map<std::string, std::vector<database::PersistentStateGroupStateEntry>> by_group{};
        // The distinct IDs in the order the prev_events name them.
        std::vector<std::string> group_ids{};
        // What of the state-resolution budget they take.
        std::size_t total_state_events{0U};
    };

    // Reads them, each group once however many prev_events name it. The budget is still charged once per prev_event,
    // as resolving every copy was, so what is refused does not change (ADR-0694). Why it failed, or nullopt.
    [[nodiscard]] auto read_prev_states(database::PersistentStore const& store,
                                        std::vector<std::string> const& prev_event_ids,
                                        events::StateResolutionLimits const& limits, PrevStates& states)
        -> std::optional<std::string>
    {
        for (auto const& prev_event_id : prev_event_ids)
        {
            auto const group_id = database::find_event_state_group(store, prev_event_id);
            if (!group_id.has_value())
            {
                return "prev_event " + prev_event_id + " has no recorded state";
            }
            auto held = states.by_group.find(*group_id);
            if (held == states.by_group.end())
            {
                auto full_state = database::read_state_group_full_state(store, *group_id);
                if (!full_state.has_value())
                {
                    return "state group " + *group_id + " could not be read";
                }
                held = states.by_group.emplace(*group_id, std::move(*full_state)).first;
                states.group_ids.push_back(*group_id);
            }
            if (!add_state_group_budget(held->second.size(), limits, states.total_state_events))
            {
                return "state groups exceed the state-resolution budget";
            }
        }
        return std::nullopt;
    }

    // Why the prev_events, or the groups of their states, cannot lend their state to this room; nullopt when they can.
    // An event builds on its own room only (ADR-0583). Every path that resolves state before an event comes through
    // here, so a foreign prev_event or group cannot do that whatever a caller checked.
    [[nodiscard]] auto foreign_prev_state(database::PersistentStore const& store, std::string_view room_id,
                                          std::vector<std::string> const& prev_event_ids) -> std::optional<std::string>
    {
        if (auto const foreign = database::find_event_in_other_room(store, room_id, prev_event_ids);
            foreign.has_value())
        {
            return "prev_event " + *foreign + " belongs to another room";
        }
        for (auto const& prev_event_id : prev_event_ids)
        {
            auto const group_id = database::find_event_state_group(store, prev_event_id);
            auto const group = group_id.has_value() ? database::find_state_group(store, *group_id) : std::nullopt;
            if (group.has_value() && group->room_id != room_id)
            {
                return "state group " + *group_id + " belongs to another room";
            }
        }
        return std::nullopt;
    }

    // `listed`, with an event of the known states for each key it has none for. A key that has a value keeps one, so a
    // list without it is incomplete, or its server resolved the key away. It must not count as a branch of the room
    // that never had the key: the event would then be judged again by the auth rules, and a member who joined before
    // the room was closed is not allowed in again (ADR-0956).
    [[nodiscard]] auto with_what_it_leaves_out(std::vector<database::PersistentStateGroupStateEntry> listed,
                                               PrevStates const& known)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto keys = std::unordered_set<events::StateKey, events::StateKeyHash>{};
        for (auto const& entry : listed)
        {
            keys.insert(events::StateKey{entry.event_type, entry.state_key});
        }
        for (auto const& group_id : known.group_ids)
        {
            for (auto const& entry : known.by_group.at(group_id))
            {
                if (keys.insert(events::StateKey{entry.event_type, entry.state_key}).second)
                {
                    listed.push_back(entry);
                }
            }
        }
        return listed;
    }

    // Resolves the states. The result has `ok`, `state` and `reason` only.
    [[nodiscard]] auto resolve_states(database::PersistentStore const& store, std::string_view room_id,
                                      rooms::RoomVersionPolicy const& policy,
                                      events::StateResolutionLimits const& limits, PrevStates const& states)
        -> StateBeforeResult
    {
        auto parsed = ParsedEvents{};
        auto const lookup = parse_once(make_store_event_lookup(store), parsed);
        auto groups = std::vector<events::StateGroup>{};
        groups.reserve(states.group_ids.size());
        for (auto const& group_id : states.group_ids)
        {
            auto refs = to_state_event_references(states.by_group.at(group_id), lookup);
            if (!refs.has_value())
            {
                return {false, {}, "state group " + group_id + " names an event missing from the store"};
            }
            groups.push_back(events::StateGroup{group_id, std::move(*refs)});
        }

        auto request = events::StateResolutionRequest{};
        request.room_version = std::string{policy.id};
        request.state_groups = std::move(groups);
        request.event_lookup = lookup;
        request.room_id = std::string{room_id};
        request.limits = limits;

        auto const result = events::resolve_state_v2(request, policy);
        if (!result.resolved)
        {
            return {false, {}, "state resolution failed: " + result.reason};
        }
        return {true, to_state_group_entries(result.resolved_state)};
    }

} // namespace

auto compute_state_before(database::PersistentStore const& store, std::string_view room_id,
                          rooms::RoomVersionPolicy const& policy, std::vector<std::string> const& prev_event_ids,
                          events::StateResolutionLimits const& limits) -> StateBeforeResult
{
    if (prev_event_ids.empty())
    {
        return {true, {}};
    }
    if (prev_event_ids.size() > 1U && prev_event_ids.size() > limits.max_state_groups)
    {
        return {false, {}, "more prev_events than the state-resolution budget allows"};
    }
    if (auto foreign = foreign_prev_state(store, room_id, prev_event_ids); foreign.has_value())
    {
        return {false, {}, std::move(*foreign)};
    }
    auto const asserted = std::ranges::any_of(prev_event_ids, [&store](std::string const& prev_event_id) {
        auto const group_id = database::find_event_state_group(store, prev_event_id);
        return group_id.has_value() && state_group_is_asserted(store, *group_id);
    });

    if (prev_event_ids.size() == 1U)
    {
        auto const group_id = database::find_event_state_group(store, prev_event_ids.front());
        if (!group_id.has_value())
        {
            return {false, {}, "prev_event " + prev_event_ids.front() + " has no recorded state"};
        }
        auto full_state = database::read_state_group_full_state(store, *group_id);
        if (!full_state.has_value())
        {
            return {false, {}, "state group " + *group_id + " could not be read"};
        }
        auto result = StateBeforeResult{true, std::move(*full_state)};
        result.asserted = asserted;
        return result;
    }

    auto states = PrevStates{};
    if (auto failure = read_prev_states(store, prev_event_ids, limits, states); failure.has_value())
    {
        return {false, {}, std::move(*failure)};
    }
    std::ranges::sort(states.group_ids);

    // Every prev_event names one group: resolving copies of one state set gives that set back (nothing conflicts and
    // the auth difference is empty), so it is the state before, as with one prev_event.
    if (states.group_ids.size() == 1U)
    {
        auto only = std::move(states.by_group.begin()->second);
        auto result = StateBeforeResult{true, std::move(only), {}, states.group_ids.front()};
        result.asserted = asserted;
        return result;
    }

    // An earlier event named exactly these groups, and the group it stored its state before in holds what resolving
    // them gives: groups are immutable, and anything that changes an event they name forgets the room (ADR-0694).
    auto context = resolution_context(policy, limits);
    if (auto const* remembered = store.state_before_memo.find(room_id, context, states.group_ids);
        remembered != nullptr)
    {
        if (auto state = database::read_state_group_full_state(store, *remembered); state.has_value())
        {
            auto result = StateBeforeResult{true, std::move(*state), {}, *remembered};
            result.asserted = asserted;
            return result;
        }
    }

    auto result = resolve_states(store, room_id, policy, limits, states);
    if (result.ok)
    {
        result.resolved_group_ids = std::move(states.group_ids);
        result.resolution_context = std::move(context);
        result.asserted = asserted;
    }
    return result;
}

auto compute_state_before_with_list(database::PersistentStore const& store, std::string_view room_id,
                                    rooms::RoomVersionPolicy const& policy,
                                    std::vector<std::string> const& prev_event_ids,
                                    std::vector<database::PersistentStateGroupStateEntry> const& listed,
                                    events::StateResolutionLimits const& limits) -> StateBeforeResult
{
    auto known = std::vector<std::string>{};
    for (auto const& prev_event_id : prev_event_ids)
    {
        if (store.event_state_groups.contains(prev_event_id))
        {
            known.push_back(prev_event_id);
        }
        else if (store.forward_extremities.contains(room_id, prev_event_id))
        {
            // The event would take its place, and nothing would be left of a state this server cannot read.
            return {false, {}, "forward extremity " + prev_event_id + " has no recorded state"};
        }
    }
    if (known.size() == prev_event_ids.size())
    {
        return compute_state_before(store, room_id, policy, prev_event_ids, limits);
    }
    if (auto foreign = foreign_prev_state(store, room_id, prev_event_ids); foreign.has_value())
    {
        return {false, {}, std::move(*foreign)};
    }

    // Also a list that is used alone: the state it gives is stored, and later resolved, like any other.
    if (auto total = std::size_t{0U}; !add_state_group_budget(listed.size(), limits, total))
    {
        return {false, {}, "the listed state exceeds the state-resolution budget"};
    }
    auto result = StateBeforeResult{true, listed};
    if (!known.empty())
    {
        auto states = PrevStates{};
        if (auto failure = read_prev_states(store, known, limits, states); failure.has_value())
        {
            return {false, {}, std::move(*failure)};
        }
        auto nearest = states.group_ids.front();
        auto list = with_what_it_leaves_out(listed, states);
        auto const list_size = list.size();
        auto const list_id = std::string{"the listed state"};
        states.by_group.emplace(list_id, std::move(list));
        states.group_ids.push_back(list_id);
        if (states.group_ids.size() > limits.max_state_groups ||
            !add_state_group_budget(list_size, limits, states.total_state_events))
        {
            return {false, {}, "state groups exceed the state-resolution budget"};
        }
        result = resolve_states(store, room_id, policy, limits, states);
        // `resolved_group_ids` stays empty: this is not the resolution of the known groups alone, and must not be
        // remembered as that (ADR-0694).
        result.nearest_group_id = std::move(nearest);
    }
    result.asserted = true;
    return result;
}

namespace
{

    // Whether the state of `parent_group`, the delta parent of `own_group`, is for certain the state before `event`.
    // Another parent only lies near it: a local event's is the state after its first prev_event, which may be an `sb:`
    // group of an older event. For groups without the mark of a listed state only.
    [[nodiscard]] auto parent_is_state_before(std::string const& event_id, std::string const& own_group,
                                              std::string const& parent_group,
                                              std::vector<std::string> const& prev_groups) -> bool
    {
        return own_group == std::string{after_event_prefix} + event_id &&
               parent_group.starts_with(resolved_before_prefix) &&
               std::ranges::find(prev_groups, parent_group) == prev_groups.end();
    }

    // The event ID that the state before `event` holds for the key `event` sets, empty for none; nullopt when the
    // recorded groups do not tell it for certain.
    [[nodiscard]] auto recorded_value_before(
        database::PersistentStore const& store, database::PersistentEvent const& event, std::string const& own_group,
        database::PersistentStateGroupStateEntry const& own) -> std::optional<std::string>
    {
        auto prev_groups = std::vector<std::string>{};
        auto values = std::unordered_set<std::string_view>{};
        for (auto const& prev_event_id : event.prev_event_ids)
        {
            auto group = database::find_event_state_group(store, prev_event_id);
            if (!group.has_value())
            {
                return std::nullopt;
            }
            if (std::ranges::find(prev_groups, *group) != prev_groups.end())
            {
                continue;
            }
            auto const value = database::find_state_group_state_event_id(store, *group, own.event_type, own.state_key);
            if (!value.has_value())
            {
                return std::nullopt;
            }
            values.insert(*value);
            prev_groups.push_back(std::move(*group));
        }
        // One state is the state before. Of several, an event that all of them hold for a key stays its value ("the
        // unconflicted state map", rooms/v10.md and rooms/v12.md, "Algorithm", last step).
        if (values.size() == 1U && (prev_groups.size() == 1U || !values.begin()->empty()))
        {
            return std::string{*values.begin()};
        }
        auto const group = database::find_state_group(store, own_group);
        if (!group.has_value() || !group->parent_state_group_id.has_value() ||
            !parent_is_state_before(event.event_id, own_group, *group->parent_state_group_id, prev_groups))
        {
            return std::nullopt;
        }
        auto const value = database::find_state_group_state_event_id(store, *group->parent_state_group_id,
                                                                     own.event_type, own.state_key);
        return value.has_value() ? std::optional<std::string>{*value} : std::nullopt;
    }

} // namespace

auto recorded_state_before(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<database::PersistentStateGroupStateEntry>>
{
    auto const own_group = database::find_event_state_group(store, event.event_id);
    if (!own_group.has_value())
    {
        return std::nullopt;
    }
    if (state_group_is_asserted(store, *own_group))
    {
        // The event may have been placed on a state that one server listed, or on the one held here in its place, and
        // not on the state after its prev_events. Only the stored result of resolving those is that state.
        auto const resolved = std::string{asserted_group_prefix} + std::string{resolved_before_prefix} + event.event_id;
        auto const group = database::find_state_group(store, *own_group);
        return *own_group == resolved || (group.has_value() && group->parent_state_group_id == resolved)
                   ? database::read_state_group_full_state(store, resolved)
                   : std::nullopt;
    }
    auto state = database::read_state_group_full_state(store, *own_group);
    if (!state.has_value())
    {
        return std::nullopt;
    }
    auto const own = std::ranges::find(*state, event.event_id, &database::PersistentStateGroupStateEntry::event_id);
    if (own == state->end())
    {
        return state;
    }
    auto replaced = recorded_value_before(store, event, *own_group, *own);
    if (!replaced.has_value())
    {
        return std::nullopt;
    }
    if (replaced->empty())
    {
        state->erase(own);
    }
    else
    {
        own->event_id = std::move(*replaced);
    }
    return state;
}

auto compute_state_after(std::vector<database::PersistentStateGroupStateEntry> const& state_before,
                         std::string_view event_id, std::string_view event_type,
                         std::optional<std::string> const& state_key)
    -> std::vector<database::PersistentStateGroupStateEntry>
{
    auto after = state_before;
    if (!state_key.has_value())
    {
        return after;
    }
    auto const existing = std::ranges::find_if(after, [&](database::PersistentStateGroupStateEntry const& entry) {
        return entry.event_type == event_type && entry.state_key == *state_key;
    });
    if (existing != after.end())
    {
        existing->event_id = std::string{event_id};
    }
    else
    {
        after.push_back({{}, std::string{event_type}, *state_key, std::string{event_id}});
    }
    return after;
}

namespace
{

    // The group `event_id` already has, when it holds exactly `state` with the same mark: an outlier placed again.
    [[nodiscard]] auto recorded_group_with_state(database::PersistentStore const& store, std::string_view event_id,
                                                 std::vector<database::PersistentStateGroupStateEntry> const& state,
                                                 bool asserted) -> std::optional<std::string>
    {
        auto group_id = database::find_event_state_group(store, event_id);
        if (!group_id.has_value() || state_group_is_asserted(store, *group_id) != asserted)
        {
            return std::nullopt;
        }
        auto const recorded = database::read_state_group_full_state(store, *group_id);
        if (!recorded.has_value() || recorded->size() != state.size())
        {
            return std::nullopt;
        }
        auto const by_key = event_ids_by_key(*recorded);
        auto const same = std::ranges::all_of(state, [&by_key](database::PersistentStateGroupStateEntry const& entry) {
            auto const found = by_key.find(events::StateKey{entry.event_type, entry.state_key});
            return found != by_key.end() && found->second == entry.event_id;
        });
        return same ? group_id : std::nullopt;
    }

} // namespace

namespace
{

    // What records the state before and after an event, prepared.
    struct EventGroups final
    {
        // The new groups in the order they are stored: a delta comes after its parent.
        std::vector<database::PreparedStateGroup> groups{};
        std::string state_after_group_id{};
        // Unset when the event is mapped to that group already.
        std::optional<database::PreparedStatement> mapping{};
        // The group that holds a freshly resolved state before, to be remembered once stored (ADR-0694).
        std::optional<std::string> state_before_group_id{};
    };

    // Adds the group of the state after the event, on `parent`. False when the parent cannot be read.
    [[nodiscard]] auto prepare_state_after(database::PersistentStore const& store, std::string_view room_id,
                                           std::string const& event_id, ParentGroup const& parent,
                                           std::vector<database::PersistentStateGroupStateEntry> const& state_after,
                                           bool asserted, EventGroups& result) -> bool
    {
        if (auto recorded = recorded_group_with_state(store, event_id, state_after, asserted); recorded.has_value())
        {
            result.state_after_group_id = std::move(*recorded);
            return true;
        }
        auto after =
            prepare_group(store, room_id, std::string{after_event_prefix} + event_id, parent, state_after, asserted);
        if (!after.has_value())
        {
            return false;
        }
        result.state_after_group_id = after->state_group_id;
        result.mapping = database::prepare_event_state_group(event_id, after->state_group_id);
        result.groups.push_back(std::move(*after));
        return result.mapping.has_value();
    }

    [[nodiscard]] auto statements_of(EventGroups const& groups) -> std::vector<database::PreparedStatement>
    {
        auto statements = std::vector<database::PreparedStatement>{};
        for (auto const& group : groups.groups)
        {
            statements.insert(statements.end(), group.statements.begin(), group.statements.end());
        }
        if (groups.mapping.has_value())
        {
            statements.push_back(*groups.mapping);
        }
        return statements;
    }

    // Mirrors committed groups and the mapping in memory.
    auto apply_groups(database::PersistentStore& store, std::string const& event_id, EventGroups const& groups) -> void
    {
        for (auto const& group : groups.groups)
        {
            database::apply_state_group(store, group);
        }
        if (groups.mapping.has_value())
        {
            database::apply_event_state_group(store, event_id, groups.state_after_group_id);
        }
    }

    // Commits the groups and, for an accepted event, its place among the forward extremities, in one transaction.
    [[nodiscard]] auto store_groups(database::PersistentStore& store, std::string_view room_id,
                                    std::string const& event_id, std::vector<std::string> const& prev_event_ids,
                                    EventGroups const& groups, bool accepted) -> bool
    {
        auto statements = statements_of(groups);
        if (accepted)
        {
            auto extremity = database::prepare_forward_extremities_update(room_id, event_id, prev_event_ids);
            statements.insert(statements.end(), std::make_move_iterator(extremity.begin()),
                              std::make_move_iterator(extremity.end()));
        }
        if (!database::commit_persistent_transaction(store, statements))
        {
            return false;
        }
        apply_groups(store, event_id, groups);
        if (accepted)
        {
            database::apply_forward_extremities_update(store, room_id, event_id, prev_event_ids);
        }
        return true;
    }

} // namespace

auto record_event_state_with_parent(database::PersistentStore& store, std::string_view room_id,
                                    std::string_view event_id,
                                    std::vector<std::string> const& prev_event_ids_for_extremities,
                                    std::optional<std::string> const& parent_group_id,
                                    std::vector<database::PersistentStateGroupStateEntry> const& state_after,
                                    bool accepted, bool asserted) -> std::optional<std::string>
{
    auto const id = std::string{event_id};
    auto groups = EventGroups{};
    if (!prepare_state_after(store, room_id, id, ParentGroup{parent_group_id, {}, {}}, state_after, asserted, groups) ||
        !store_groups(store, room_id, id, prev_event_ids_for_extremities, groups, accepted))
    {
        return std::nullopt;
    }
    return groups.state_after_group_id;
}

auto record_event_state(database::PersistentStore& store, std::string_view room_id, std::string_view event_id,
                        std::vector<std::string> const& prev_event_ids,
                        std::vector<database::PersistentStateGroupStateEntry> const& state_after, bool accepted)
    -> std::optional<std::string>
{
    // By the time this is called, compute_state_before has already
    // succeeded for every id in prev_event_ids, so the first one (if any)
    // is guaranteed to have a state group — this is just picking a delta
    // chain parent, not re-validating.
    auto const parent = prev_event_ids.empty() ? std::optional<std::string>{}
                                               : database::find_event_state_group(store, prev_event_ids.front());
    return record_event_state_with_parent(store, room_id, event_id, prev_event_ids, parent, state_after, accepted);
}

namespace
{

    // The delta parent for a freshly resolved state before: the first resolved group that holds no key the resolution
    // dropped, since a delta cannot record a deletion and a dropped key would force a full snapshot; else the first
    // resolved group. Each group is read once.
    [[nodiscard]] auto state_before_parent(database::PersistentStore const& store, StateBeforeResult const& before)
        -> std::optional<std::string>
    {
        auto keys = std::unordered_set<std::string>{};
        keys.reserve(before.state.size());
        for (auto const& entry : before.state)
        {
            keys.insert(entry.event_type + '\0' + entry.state_key);
        }
        for (auto const& group_id : before.resolved_group_ids)
        {
            auto const full_state = database::read_state_group_full_state(store, group_id);
            if (full_state.has_value() &&
                std::ranges::all_of(*full_state, [&keys](database::PersistentStateGroupStateEntry const& entry) {
                    return keys.contains(entry.event_type + '\0' + entry.state_key);
                }))
            {
                return group_id;
            }
        }
        return before.resolved_group_ids.empty() ? std::optional<std::string>{}
                                                 : std::optional<std::string>{before.resolved_group_ids.front()};
    }

    // The groups of an event whose state before is `before`. nullopt when a group they build on cannot be read.
    [[nodiscard]] auto prepare_event_groups(database::PersistentStore const& store, std::string_view room_id,
                                            std::string const& event_id, std::vector<std::string> const& prev_event_ids,
                                            StateBeforeResult const& before,
                                            std::vector<database::PersistentStateGroupStateEntry> const& state_after)
        -> std::optional<EventGroups>
    {
        auto result = EventGroups{};
        auto parent = ParentGroup{before.state_group_id, {}, {}};
        if (!parent.id.has_value() && !before.resolved_group_ids.empty())
        {
            // A fresh resolution: keep its result as a group of its own, once, and remember it for the groups resolved,
            // so the next event naming them reads it rather than resolving and storing it again.
            auto prepared =
                prepare_group(store, room_id, std::string{resolved_before_prefix} + event_id,
                              ParentGroup{state_before_parent(store, before), {}, {}}, before.state, before.asserted);
            if (!prepared.has_value())
            {
                return std::nullopt;
            }
            result.state_before_group_id = prepared->state_group_id;
            parent = ParentGroup{prepared->state_group_id, prepared->group, before.state};
            result.groups.push_back(std::move(*prepared));
        }
        if (!parent.id.has_value())
        {
            parent.id = before.nearest_group_id;
        }
        if (!parent.id.has_value() && !prev_event_ids.empty())
        {
            parent.id = database::find_event_state_group(store, prev_event_ids.front());
        }

        return prepare_state_after(store, room_id, event_id, parent, state_after, before.asserted, result)
                   ? std::optional{std::move(result)}
                   : std::nullopt;
    }

    // Remembers the group that holds a freshly resolved state before (ADR-0694).
    auto remember_state_before(database::PersistentStore& store, std::string_view room_id,
                               StateBeforeResult const& before, EventGroups const& groups) -> void
    {
        if (groups.state_before_group_id.has_value())
        {
            store.state_before_memo.remember(room_id, before.resolution_context, before.resolved_group_ids,
                                             *groups.state_before_group_id);
        }
    }

} // namespace

auto record_event_state(database::PersistentStore& store, std::string_view room_id, std::string_view event_id,
                        std::vector<std::string> const& prev_event_ids, StateBeforeResult const& state_before,
                        std::vector<database::PersistentStateGroupStateEntry> const& state_after, bool accepted)
    -> std::optional<std::string>
{
    auto const id = std::string{event_id};
    auto const groups = prepare_event_groups(store, room_id, id, prev_event_ids, state_before, state_after);
    if (!groups.has_value() || !store_groups(store, room_id, id, prev_event_ids, *groups, accepted))
    {
        return std::nullopt;
    }
    remember_state_before(store, room_id, state_before, *groups);
    return groups->state_after_group_id;
}

namespace
{

    // An extremity's after-state, and the group that holds it.
    struct ExtremityState final
    {
        std::string state_group_id{};
        std::vector<database::PersistentStateGroupStateEntry> entries{};
    };

    // An event whose transaction is being prepared, with what that transaction records of it.
    struct PendingEvent final
    {
        database::PersistentEvent const& event;
        std::string const& state_group_id;
        std::vector<database::PersistentStateGroupStateEntry> const& state_after;
        // Its own current-state row and membership, when the transaction writes them.
        std::optional<database::PersistentStateEvent> const& row;
        std::optional<database::MembershipProjection> const& membership;
    };

    // The store as it will be once the transaction of `pending` is applied, for what is computed from it before the
    // commit: the event and all that follows from it are one transaction (ADR-0228, ADR-0952). Without a pending event
    // it is the store as it is. Refers to both, which must outlive it.
    class StoreAfter final
    {
    public:
        explicit StoreAfter(database::PersistentStore const& store, PendingEvent const* pending = nullptr)
            : m_store{store}
            , m_pending{pending}
        {
        }

        [[nodiscard]] auto event(std::string_view event_id) const -> database::PersistentEvent const*
        {
            if (is_pending(event_id))
            {
                return &m_pending->event;
            }
            auto const found = m_store.events.find(event_id);
            return found == m_store.events.end() ? nullptr : &*found;
        }

        [[nodiscard]] auto is_pending(std::string_view event_id) const -> bool
        {
            return m_pending != nullptr && m_pending->event.event_id == event_id;
        }

        // The ID of the group that holds the state after the event: a lookup, no state read.
        [[nodiscard]] auto group_of(std::string_view event_id) const -> std::optional<std::string>
        {
            return is_pending(event_id) ? std::optional{m_pending->state_group_id}
                                        : database::find_event_state_group(m_store, event_id);
        }

        [[nodiscard]] auto state_after(std::string_view event_id) const -> std::optional<ExtremityState>
        {
            auto group_id = group_of(event_id);
            if (!group_id.has_value())
            {
                return std::nullopt;
            }
            auto state = is_pending(event_id) ? std::optional{m_pending->state_after}
                                              : database::read_state_group_full_state(m_store, *group_id);
            return state.has_value() ? std::optional{ExtremityState{std::move(*group_id), std::move(*state)}}
                                     : std::nullopt;
        }

        // The rows of the room's current state.
        [[nodiscard]] auto state_rows(std::string_view room_id) const -> std::vector<database::PersistentStateEvent>
        {
            auto rows = std::vector<database::PersistentStateEvent>{};
            database::for_each_room_state_row(m_store, room_id, [&rows](database::PersistentStateEvent const& row) {
                rows.push_back(row);
            });
            if (m_pending == nullptr || !m_pending->row.has_value())
            {
                return rows;
            }
            auto const& own = *m_pending->row;
            auto const replaced = std::ranges::find_if(rows, [&own](database::PersistentStateEvent const& row) {
                return row.event_type == own.event_type && row.state_key == own.state_key;
            });
            if (replaced == rows.end())
            {
                rows.push_back(own);
            }
            else
            {
                replaced->event_id = own.event_id;
            }
            return rows;
        }

        // The user's membership row, or nullopt.
        [[nodiscard]] auto membership(std::string_view room_id, std::string_view user_id) const
            -> std::optional<database::MembershipProjection>
        {
            if (m_pending != nullptr && m_pending->membership.has_value() && m_pending->membership->user_id == user_id)
            {
                return m_pending->membership;
            }
            auto const* row = database::find_membership_row(m_store, room_id, user_id);
            return row == nullptr ? std::nullopt
                                  : std::optional{
                                        database::MembershipProjection{row->user_id, row->membership,
                                                                       row->stream_ordering, std::nullopt}
            };
        }

        // The events state resolution asks for.
        [[nodiscard]] auto event_lookup() const -> events::EventLookupFn
        {
            auto base = make_store_event_lookup(m_store);
            if (m_pending == nullptr)
            {
                return base;
            }
            return [base = std::move(base),
                    &pending = m_pending->event](std::string_view id) -> std::optional<events::StateEventReference> {
                if (id != pending.event_id)
                {
                    return base(id);
                }
                auto reference = parse_state_event_reference(pending.event_id, pending.json, pending.depth);
                if (reference.has_value())
                {
                    reference->rejected = pending.status == "rejected";
                }
                return reference;
            };
        }

    private:
        database::PersistentStore const& m_store;
        PendingEvent const* m_pending;
    };

    // What resolving a room's forward extremities came to.
    struct ExtremityResolution final
    {
        // The resolved state; empty when there is nothing to resolve or the resolution was refused.
        std::vector<database::PersistentStateGroupStateEntry> entries{};
        // Why the extremities could not be resolved (F-49); nullopt when they were, or when there
        // were none.
        std::optional<std::string> refusal{};
        // What a fresh resolution is to be remembered under (ADR-0600); empty when nothing was resolved, or when
        // the result came from the memo. The caller remembers it once what it resolved is what the store holds.
        std::vector<std::string> sorted_group_ids{};
    };

    [[nodiscard]] auto refused_resolution(std::string reason) -> ExtremityResolution
    {
        return {{}, std::move(reason), {}};
    }

    // Everything besides the state groups that can change what a resolution comes to (ADR-0600).
    [[nodiscard]] auto resolution_context(rooms::RoomVersionPolicy const& policy,
                                          events::StateResolutionLimits const& limits) -> std::string
    {
        auto context = std::string{policy.id};
        for (auto const limit :
             {limits.max_state_groups, limits.max_events_per_state_group, limits.max_conflicted_state_keys,
              limits.max_mainline_auth_chain_depth, limits.max_auth_chain_walk_events, limits.max_total_state_events})
        {
            context.push_back('|');
            context.append(std::to_string(limit));
        }
        return context;
    }

    // The resolution of the extremities' after-states, which current state is a
    // cache of. A refusal (F-49) means leave the cache as it is: an extremity with
    // no readable state, more distinct states than the limit, the work budget, or a
    // resolution that fails closed. No extremity is not a refusal: nothing to
    // resolve.
    //
    // Extremities held in one state group are one state (ADR-0374): a message adds
    // no state, so it shares its prev_event's group, and a thousand forks of
    // messages resolve as one state, not a thousand.
    //
    // State groups are immutable, so the same distinct groups come to the same result, and `memo` answers
    // for them (ADR-0600). Only a success is ever remembered.
    [[nodiscard]] auto resolve_extremity_states(database::ResolvedStateMemo& memo, std::string_view room_id,
                                                rooms::RoomVersionPolicy const& policy,
                                                events::StateResolutionLimits const& limits,
                                                std::vector<std::string> const& extremities, StoreAfter const& after)
        -> ExtremityResolution
    {
        auto distinct = std::vector<std::string>{};
        auto seen_groups = std::unordered_set<std::string>{};
        for (auto const& extremity : extremities)
        {
            auto group_id = after.group_of(extremity);
            if (!group_id.has_value())
            {
                return refused_resolution("extremity " + extremity + " has no readable state");
            }
            if (seen_groups.insert(std::move(*group_id)).second)
            {
                distinct.push_back(extremity);
            }
        }
        if (distinct.empty())
        {
            return {};
        }
        if (distinct.size() == 1U)
        {
            auto state = after.state_after(distinct.front());
            if (!state.has_value())
            {
                return refused_resolution("extremity " + distinct.front() + " has no readable state");
            }
            return {std::move(state->entries), std::nullopt, {}};
        }
        if (distinct.size() > limits.max_state_groups)
        {
            return refused_resolution(std::to_string(distinct.size()) + " distinct extremity states, more than the " +
                                      std::to_string(limits.max_state_groups) + " that can be resolved");
        }
        auto sorted_group_ids = std::vector<std::string>(seen_groups.begin(), seen_groups.end());
        std::ranges::sort(sorted_group_ids);
        if (auto const* remembered = memo.find(room_id, resolution_context(policy, limits), sorted_group_ids);
            remembered != nullptr)
        {
            return {*remembered, std::nullopt, {}};
        }
        auto parsed = ParsedEvents{};
        auto const lookup = parse_once(after.event_lookup(), parsed);
        auto total_state_events = std::size_t{0U};
        auto groups = std::vector<events::StateGroup>{};
        groups.reserve(distinct.size());
        for (auto const& extremity : distinct)
        {
            auto state = after.state_after(extremity);
            if (!state.has_value())
            {
                return refused_resolution("extremity " + extremity + " has no readable state");
            }
            if (!add_state_group_budget(state->entries.size(), limits, total_state_events))
            {
                return refused_resolution("the extremities' states exceed the state-resolution budget");
            }
            auto refs = to_state_event_references(state->entries, lookup);
            if (!refs.has_value())
            {
                return refused_resolution("the state of extremity " + extremity +
                                          " names an event missing from the store");
            }
            groups.push_back(events::StateGroup{state->state_group_id, std::move(*refs)});
        }

        auto request = events::StateResolutionRequest{};
        request.room_version = std::string{policy.id};
        request.state_groups = std::move(groups);
        request.event_lookup = lookup;
        request.room_id = std::string{room_id};
        request.limits = limits;
        auto const result = events::resolve_state_v2(request, policy);
        if (!result.resolved)
        {
            return refused_resolution("state resolution failed: " + result.reason);
        }
        return {to_state_group_entries(result.resolved_state), std::nullopt, std::move(sorted_group_ids)};
    }

    void log_refused_resolution(std::string_view room_id, std::string_view reason)
    {
        observability::log_diagnostic(
            "rooms", "state.current.refused",
            {
                {"room_id", std::string{room_id}, false},
                {"reason",  std::string{reason},  false}
        },
            observability::LogEventSeverity::warning);
    }

    // The room's cached current state as state-group entries, in one pass over the room's rows.
    [[nodiscard]] auto current_state_entries(database::PersistentStore const& store, std::string_view room_id)
        -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
        database::for_each_room_state_row(store, room_id, [&entries](database::PersistentStateEvent const& row) {
            entries.push_back({{}, row.event_type, row.state_key, row.event_id});
        });
        return entries;
    }

    [[nodiscard]] auto state_entry_key(std::string_view event_type, std::string_view state_key) -> std::string
    {
        auto key = std::string{event_type};
        key.push_back('\0');
        key.append(state_key);
        return key;
    }

    // The rows of `room_id` whose key the resolution does not hold and that came from the room's graph (ADR-0615). A
    // row whose event has no state group came from the graph only if a tip's state names it, as a snapshot's events do;
    // otherwise it is an outlier invite or leave the resolution cannot speak to.
    [[nodiscard]] auto rows_the_resolution_dropped(StoreAfter const& after,
                                                   std::vector<database::PersistentStateEvent> const& rows,
                                                   std::vector<std::string> const& extremities,
                                                   std::unordered_set<std::string> const& resolved_keys)
        -> std::vector<database::PersistentStateEvent>
    {
        auto dropped = std::vector<database::PersistentStateEvent>{};
        auto without_group = std::vector<database::PersistentStateEvent>{};
        if (extremities.empty())
        {
            return dropped;
        }
        for (auto const& row : rows)
        {
            if (!resolved_keys.contains(state_entry_key(row.event_type, row.state_key)))
            {
                (after.group_of(row.event_id).has_value() ? dropped : without_group).push_back(row);
            }
        }
        if (without_group.empty())
        {
            return dropped;
        }

        auto unnamed = std::unordered_set<std::string>{};
        for (auto const& row : without_group)
        {
            unnamed.insert(row.event_id);
        }
        auto named = std::unordered_set<std::string>{};
        auto groups_read = std::unordered_set<std::string>{};
        for (auto const& extremity : extremities)
        {
            auto const group = after.group_of(extremity);
            if (!group.has_value() || !groups_read.insert(*group).second)
            {
                continue;
            }
            auto const state = after.state_after(extremity);
            if (!state.has_value())
            {
                continue;
            }
            for (auto const& entry : state->entries)
            {
                if (unnamed.erase(entry.event_id) != 0U)
                {
                    named.insert(entry.event_id);
                }
            }
            if (unnamed.empty())
            {
                break;
            }
        }
        std::ranges::copy_if(without_group, std::back_inserter(dropped),
                             [&named](database::PersistentStateEvent const& row) {
                                 return named.contains(row.event_id);
                             });
        return dropped;
    }

    // The stored event's content.membership, or nullopt.
    [[nodiscard]] auto membership_of_stored_event(database::PersistentEvent const& event) -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(event.json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto membership = events::extract_content_membership(parsed.value);
        return membership.empty() ? std::nullopt : std::optional<std::string>{std::move(membership)};
    }

    // What the row of a member key this recomputation moved from `previous_event_id` to `resolved_event_id` becomes, if
    // anything; an empty `resolved_event_id` is a key removed. A row that says other than `join` and is newer than both
    // events was written with no state behind it (an invite, a federated leave) and stays, as in
    // reconcile_memberships_with_current_state.
    [[nodiscard]] auto membership_correction(StoreAfter const& after, std::string_view room_id,
                                             std::string const& user_id, std::string_view previous_event_id,
                                             std::string_view resolved_event_id, std::uint64_t causing_stream_ordering)
        -> std::optional<database::MembershipProjection>
    {
        auto const row = after.membership(room_id, user_id);
        auto membership = std::optional<std::string>{"leave"};
        auto newest_event = std::uint64_t{0U};
        if (resolved_event_id.empty())
        {
            if (!row.has_value())
            {
                return std::nullopt;
            }
        }
        else
        {
            auto const* resolved = after.event(resolved_event_id);
            if (resolved == nullptr)
            {
                return std::nullopt;
            }
            membership = membership_of_stored_event(*resolved);
            newest_event = resolved->stream_ordering;
        }
        if (!membership.has_value())
        {
            return std::nullopt;
        }
        if (auto const* previous = after.event(previous_event_id); previous != nullptr)
        {
            newest_event = std::max(newest_event, previous->stream_ordering);
        }
        if (row.has_value() &&
            (row->membership == *membership || (row->membership != "join" && row->stream_ordering > newest_event)))
        {
            return std::nullopt;
        }
        auto const row_ordering = row.has_value() ? row->stream_ordering : newest_event;
        return database::MembershipProjection{user_id, std::move(*membership),
                                              std::max(row_ordering, causing_stream_ordering), std::nullopt};
    }

    [[nodiscard]] auto stored_auth_event_ids(database::PersistentStore const& store, std::string_view event_id)
        -> std::span<std::string const>
    {
        auto const event = store.events.find(event_id);
        return event == store.events.end() ? std::span<std::string const>{}
                                           : std::span<std::string const>{event->auth_event_ids};
    }

    [[nodiscard]] auto state_key_of(canonicaljson::Value const& event) -> std::optional<events::StateKey>
    {
        auto const* object = std::get_if<canonicaljson::Object>(&event.storage());
        auto const* type = object == nullptr ? nullptr : find_string_member(*object, "type");
        auto const* state_key = object == nullptr ? nullptr : find_string_member(*object, "state_key");
        return type == nullptr || state_key == nullptr ? std::nullopt
                                                       : std::optional{
                                                             events::StateKey{*type, *state_key}
        };
    }

    // The keys of the state events the auth rules read for `event`.
    [[nodiscard]] auto keys_judged_on(canonicaljson::Value const& event, rooms::RoomVersionPolicy const& policy)
        -> std::vector<events::StateKey>
    {
        auto keys = std::vector<events::StateKey>{};
        auto const* object = std::get_if<canonicaljson::Object>(&event.storage());
        auto const* type = object == nullptr ? nullptr : find_string_member(*object, "type");
        auto const* sender = object == nullptr ? nullptr : find_string_member(*object, "sender");
        if (type == nullptr || sender == nullptr)
        {
            return keys;
        }
        auto const* state_key = find_string_member(*object, "state_key");
        for (auto& [event_type, key] : events::permitted_auth_event_keys(
                 event, policy, *type, *sender, state_key == nullptr ? std::nullopt : std::optional{*state_key},
                 events::third_party_invite_token(event)))
        {
            keys.push_back({std::move(event_type), std::move(key)});
        }
        return keys;
    }

    // Puts each of `events` in the place of the entry for its key, or beside the others, in one pass over `entries`.
    auto replace_entries(std::vector<database::PersistentStateGroupStateEntry>& entries, EventIdsByKey events) -> void
    {
        if (events.empty())
        {
            return;
        }
        for (auto& entry : entries)
        {
            if (auto replacement = events.extract({entry.event_type, entry.state_key}); !replacement.empty())
            {
                entry.event_id = std::move(replacement.mapped());
            }
        }
        for (auto& [key, event_id] : events)
        {
            entries.push_back({{}, key.event_type, key.state_key, std::move(event_id)});
        }
    }

    // Whether the stored event `event_id` has `ancestor` in its auth chain; nullopt when that chain is too long to
    // tell.
    [[nodiscard]] auto descends_from(database::PersistentStore const& store, std::string_view event_id,
                                     std::string_view ancestor) -> std::optional<bool>
    {
        return events::auth_chain_has(stored_auth_event_ids(store, event_id), ancestor, [&store](std::string_view id) {
            return stored_auth_event_ids(store, id);
        });
    }

    // Whether the auth chain of `event` can hold a newer fact for a key it is judged on: one for which nothing is held,
    // or whose held event the chain leads down to without `event` naming it. Reads which events name which and parses
    // none, so an event that only its sender's own history could help, such as a message of a banned user, costs
    // little.
    [[nodiscard]] auto chain_may_have_newer_facts(database::PersistentStore const& store,
                                                  rooms::RoomVersionPolicy const& policy,
                                                  canonicaljson::Value const& event,
                                                  std::vector<std::string> const& auth_event_ids,
                                                  events::HeldStateFn const& held) -> bool
    {
        return std::ranges::any_of(keys_judged_on(event, policy), [&](events::StateKey const& key) {
            if (!events::names_what_it_replaces(key))
            {
                return false;
            }
            auto const held_event = held(key);
            return !held_event.has_value() ||
                   (std::ranges::find(auth_event_ids, *held_event) == auth_event_ids.end() &&
                    events::auth_chain_has(auth_event_ids, *held_event, [&store](std::string_view id) {
                        return stored_auth_event_ids(store, id);
                    }).value_or(true));
        });
    }

    // Events walked back from the room's forward extremities, at most, to find the one a held value came with.
    constexpr auto max_events_walked_back = std::size_t{1000U};

    // Whether the room's forward extremities descend from the state event `held`, and not only one peer's list says so:
    // it was accepted, and so placed among them when it was judged, or it is among their ancestors, or in a state this
    // server computed for one of those.
    [[nodiscard]] auto tips_descend_from(database::PersistentStore const& store, std::string_view room_id,
                                         events::StateKey const& key, std::string const& held) -> bool
    {
        if (auto const event = store.events.find(held); event != store.events.end() && event->status == "accepted")
        {
            return true;
        }
        auto queue = database::find_forward_extremities(store, room_id);
        auto seen = std::unordered_set<std::string>{queue.begin(), queue.end()};
        for (auto next = std::size_t{0U}; next < queue.size() && next < max_events_walked_back; ++next)
        {
            if (queue[next] == held)
            {
                return true;
            }
            if (auto const group = database::find_event_state_group(store, queue[next]);
                group.has_value() && !state_group_is_asserted(store, *group))
            {
                if (database::find_state_group_state_event_id(store, *group, key.event_type, key.state_key) == held)
                {
                    return true;
                }
                continue;
            }
            auto const event = store.events.find(queue[next]);
            if (event == store.events.end())
            {
                continue;
            }
            for (auto const& prev : event->prev_event_ids)
            {
                if (seen.insert(prev).second)
                {
                    queue.push_back(prev);
                }
            }
        }
        return false;
    }

    // Whether `event_id`, an event for `key`, may be older than the one held there, and must then not replace it.
    // A membership or power-levels event is when the held one descends from it. For any other key the events do not
    // tell (events::names_what_it_replaces), but the room does: where its forward extremities descend from the held
    // event, the new one either comes after them or is resolved with them. A held event that only a list named is not
    // covered so.
    [[nodiscard]] auto may_be_older_than_held(database::PersistentStore const& store, std::string_view room_id,
                                              events::StateKey const& key, std::string const& event_id,
                                              std::string const& held) -> bool
    {
        if (held == event_id)
        {
            return false;
        }
        if (events::names_what_it_replaces(key))
        {
            return descends_from(store, held, event_id).value_or(true);
        }
        return !tips_descend_from(store, room_id, key, held);
    }

} // namespace

auto held_state_with_newer_facts(database::PersistentStore const& store, std::string_view room_id,
                                 rooms::RoomVersionPolicy const& policy, canonicaljson::Value const& event,
                                 std::string const& event_id, std::vector<std::string> const& auth_event_ids)
    -> std::optional<StateBeforeResult>
{
    auto entries = current_state_entries(store, room_id);
    auto held = event_ids_by_key(entries);
    auto const held_event = [&held](events::StateKey const& key) {
        auto const found = held.find(key);
        return found == held.end() ? std::nullopt : std::optional<std::string>{found->second};
    };
    if (chain_may_have_newer_facts(store, policy, event, auth_event_ids, held_event))
    {
        auto const json_size = [&store](std::string const& id) {
            auto const stored = store.events.find(id);
            return stored == store.events.end() ? std::size_t{0U} : stored->json.size();
        };
        auto chain =
            events::AuthChainEvents{make_store_event_lookup(store), json_size, events::power_level_encoding(policy)};
        auto facts = EventIdsByKey{};
        for (auto& [key, id] : events::newer_facts_of_auth_chain(auth_event_ids, held_event, chain, policy))
        {
            held.insert_or_assign(key, id);
            facts.insert_or_assign(std::move(key), std::move(id));
        }
        replace_entries(entries, std::move(facts));
    }
    if (auto const own = state_key_of(event); own.has_value())
    {
        if (auto const placed = held_event(*own);
            placed.has_value() && may_be_older_than_held(store, room_id, *own, event_id, *placed))
        {
            return std::nullopt;
        }
    }
    auto result = StateBeforeResult{true, std::move(entries)};
    result.asserted = true;
    for (auto const& tip : database::find_forward_extremities(store, room_id))
    {
        result.nearest_group_id = database::find_event_state_group(store, tip);
        if (result.nearest_group_id.has_value())
        {
            break;
        }
    }
    return result;
}

auto with_listed_auth_events(database::PersistentStore const& store, rooms::RoomVersionPolicy const& policy,
                             canonicaljson::Value const& event,
                             std::vector<database::PersistentStateGroupStateEntry> const& listed,
                             std::vector<database::PersistentStateGroupStateEntry> held)
    -> std::vector<database::PersistentStateGroupStateEntry>
{
    auto const listed_ids = event_ids_by_key(listed);
    auto const held_ids = event_ids_by_key(held);
    auto added = EventIdsByKey{};
    for (auto& key : keys_judged_on(event, policy))
    {
        auto const known = listed_ids.find(key);
        if (key.event_type == "m.room.create" || known == listed_ids.end())
        {
            continue;
        }
        auto const here = held_ids.find(key);
        auto const is_older = here != held_ids.end() && events::names_what_it_replaces(key) &&
                              descends_from(store, here->second, known->second).value_or(false);
        if (!is_older)
        {
            added.insert_or_assign(std::move(key), known->second);
        }
    }
    replace_entries(held, std::move(added));
    return held;
}

namespace
{

    // What brings a room's current state to the resolution of its forward extremities, prepared.
    struct CurrentStatePlan final
    {
        std::vector<database::PreparedCurrentState> changes{};
        std::vector<std::pair<std::string, std::string>> removed_keys{};
        std::vector<database::MembershipProjection> memberships{};
        std::vector<database::PreparedStatement> statements{};
        // Why the extremities could not be resolved (F-49); there is then nothing to write.
        std::optional<std::string> refusal{};
        // What a fresh resolution came to and the groups to remember it under (ADR-0600).
        std::vector<std::string> sorted_group_ids{};
        std::vector<database::PersistentStateGroupStateEntry> entries{};
    };

    // Resolves `extremities` and compares the result with the room's rows, both as `after` shows them. Each changed key
    // costs one lookup, and all of them are one transaction with whatever the caller adds to it (ADR-0952).
    [[nodiscard]] auto plan_current_state(database::PersistentStore& store, StoreAfter const& after,
                                          std::string_view room_id, rooms::RoomVersionPolicy const& policy,
                                          events::StateResolutionLimits const& limits,
                                          std::vector<std::string> const& extremities,
                                          std::uint64_t causing_stream_ordering) -> CurrentStatePlan
    {
        auto plan = CurrentStatePlan{};
        auto resolution =
            resolve_extremity_states(store.resolved_state_memo, room_id, policy, limits, extremities, after);
        if (resolution.refusal.has_value())
        {
            plan.refusal = std::move(resolution.refusal);
            return plan;
        }

        auto const rows = after.state_rows(room_id);
        auto current = std::unordered_map<std::string, std::string_view>{};
        current.reserve(rows.size());
        for (auto const& row : rows)
        {
            current.insert_or_assign(state_entry_key(row.event_type, row.state_key), row.event_id);
        }
        auto const correct_membership = [&](std::string const& user_id, std::string_view previous_event_id,
                                            std::string_view resolved_event_id) {
            auto correction = membership_correction(after, room_id, user_id, previous_event_id, resolved_event_id,
                                                    causing_stream_ordering);
            // One that cannot be stored must not keep the rest from being stored.
            if (correction.has_value() &&
                database::prepare_current_state_removal(room_id, {}, {*correction}).has_value())
            {
                plan.memberships.push_back(std::move(*correction));
            }
        };
        auto resolved_keys = std::unordered_set<std::string>{};
        resolved_keys.reserve(resolution.entries.size());
        for (auto const& entry : resolution.entries)
        {
            auto key = state_entry_key(entry.event_type, entry.state_key);
            auto const held = current.find(key);
            auto const previous = held == current.end() ? std::string_view{} : held->second;
            if (previous != entry.event_id)
            {
                auto row = database::PersistentStateEvent{std::string{room_id}, entry.event_type, entry.state_key,
                                                          entry.event_id};
                if (!after.is_pending(entry.event_id) && !database::state_matches_stored_event(store, row))
                {
                    auto refused = CurrentStatePlan{};
                    refused.refusal = "the resolved state names " + entry.event_id + ", which is not stored";
                    return refused;
                }
                plan.changes.push_back(database::prepare_current_state(std::move(row), std::string{previous}));
                if (entry.event_type == "m.room.member")
                {
                    correct_membership(entry.state_key, previous, entry.event_id);
                }
            }
            resolved_keys.insert(std::move(key));
        }
        for (auto& row : rows_the_resolution_dropped(after, rows, extremities, resolved_keys))
        {
            if (row.event_type == "m.room.member")
            {
                correct_membership(row.state_key, row.event_id, {});
            }
            plan.removed_keys.emplace_back(std::move(row.event_type), std::move(row.state_key));
        }

        for (auto const& change : plan.changes)
        {
            plan.statements.insert(plan.statements.end(), change.statements.begin(), change.statements.end());
        }
        auto removal = database::prepare_current_state_removal(room_id, plan.removed_keys, plan.memberships)
                           .value_or(std::vector<database::PreparedStatement>{});
        plan.statements.insert(plan.statements.end(), std::make_move_iterator(removal.begin()),
                               std::make_move_iterator(removal.end()));
        plan.sorted_group_ids = std::move(resolution.sorted_group_ids);
        plan.entries = std::move(resolution.entries);
        return plan;
    }

    // Remembers what the plan resolved, once what it resolved is in the store.
    auto remember_resolution(database::PersistentStore& store, std::string_view room_id,
                             rooms::RoomVersionPolicy const& policy, events::StateResolutionLimits const& limits,
                             CurrentStatePlan& plan) -> void
    {
        if (!plan.sorted_group_ids.empty())
        {
            store.resolved_state_memo.remember(room_id, resolution_context(policy, limits),
                                               std::move(plan.sorted_group_ids), std::move(plan.entries));
        }
    }

    // Mirrors a committed plan in memory, and says how the recomputation ended.
    [[nodiscard]] auto apply_plan(database::PersistentStore& store, std::string_view room_id, CurrentStatePlan plan,
                                  std::uint64_t causing_stream_ordering) -> CurrentStateRecompute
    {
        if (plan.refusal.has_value())
        {
            // F-49: leave the cached current state untouched, and say so.
            log_refused_resolution(room_id, *plan.refusal);
            return {CurrentStateRecomputeStatus::refused, std::move(*plan.refusal), {}};
        }
        for (auto const& change : plan.changes)
        {
            database::apply_current_state(store, change, causing_stream_ordering);
        }
        database::apply_current_state_removal(store, room_id, plan.removed_keys, plan.memberships,
                                              causing_stream_ordering);
        return {CurrentStateRecomputeStatus::resolved, {}, std::move(plan.memberships)};
    }

} // namespace

auto recompute_current_state(database::PersistentStore& store, std::string_view room_id,
                             rooms::RoomVersionPolicy const& policy, events::StateResolutionLimits const& limits,
                             std::uint64_t causing_stream_ordering) -> CurrentStateRecompute
{
    auto plan = plan_current_state(store, StoreAfter{store}, room_id, policy, limits,
                                   database::find_forward_extremities(store, room_id), causing_stream_ordering);
    if (!plan.refusal.has_value())
    {
        remember_resolution(store, room_id, policy, limits, plan);
        if (!database::commit_persistent_transaction(store, plan.statements))
        {
            return {CurrentStateRecomputeStatus::write_failed, {}, {}};
        }
    }
    return apply_plan(store, room_id, std::move(plan), causing_stream_ordering);
}

auto forward_extremities_stay_bounded(database::PersistentStore const& store, std::string_view room_id,
                                      std::vector<std::string> const& prev_event_ids,
                                      events::StateResolutionLimits const& limits) -> bool
{
    // An event that cites a tip takes its place and the set does not grow.
    return std::ranges::any_of(prev_event_ids,
                               [&store, room_id](std::string const& prev_event_id) {
                                   return store.forward_extremities.contains(room_id, prev_event_id);
                               }) ||
           store.forward_extremities.count_for_room(room_id) < limits.max_state_groups;
}

namespace
{

    // The room's tips whose sender holds no power by current state; a tip whose event is not stored counts as one.
    // Each distinct sender is judged once.
    [[nodiscard]] auto unprivileged_tip_count(database::PersistentStore const& store, std::string_view room_id,
                                              RoomPowerJudge const& judge) -> std::size_t
    {
        auto holds_power = std::unordered_map<std::string, bool>{};
        auto count = std::size_t{0U};
        for (auto const& tip : store.forward_extremities.tips_of_room(room_id))
        {
            auto const event = store.events.find(tip);
            if (event == store.events.end())
            {
                ++count;
                continue;
            }
            auto known = holds_power.find(event->sender_user_id);
            if (known == holds_power.end())
            {
                known = holds_power.emplace(event->sender_user_id, judge.holds_room_power(event->sender_user_id)).first;
            }
            if (!known->second)
            {
                ++count;
            }
        }
        return count;
    }

} // namespace

auto event_may_become_forward_extremity(database::PersistentStore const& store, std::string_view room_id,
                                        std::string_view sender_user_id, std::vector<std::string> const& prev_event_ids,
                                        bool is_state_event, events::StateResolutionLimits const& limits) -> bool
{
    auto const& tips = store.forward_extremities;
    if (std::ranges::any_of(prev_event_ids, [&tips, room_id](std::string const& prev_event_id) {
            return tips.contains(room_id, prev_event_id);
        }))
    {
        return true; // It replaces a tip, and the set does not grow.
    }
    if (!is_state_event && !forward_extremities_stay_bounded(store, room_id, prev_event_ids, limits))
    {
        return false;
    }
    // Two caps. Each server's own: only its own events fill it, so it never keeps out another server's ban or demotion
    // (ADR-0602). And one for the room's tips from senders without power, whatever their servers, since one operator
    // runs as many server names as it likes: a sender who may ban or change the power levels is exempt from it, so
    // what others fill never refuses a moderator (ADR-0695).
    if (tips.count_for_sender_server(room_id, sender_user_id) < limits.max_state_tips_per_server)
    {
        if (tips.count_for_room(room_id) < limits.max_unprivileged_state_tips)
        {
            return true; // Fewer tips than the joint cap, whoever holds them: nothing to judge.
        }
        auto const judge = RoomPowerJudge{store, room_id};
        if (judge.holds_room_power(sender_user_id) ||
            unprivileged_tip_count(store, room_id, judge) < limits.max_unprivileged_state_tips)
        {
            return true;
        }
    }
    if (is_state_event || prev_event_ids.size() != 1U)
    {
        return false;
    }
    // A message past the cap stays a tip only in a state group a tip already holds: then it adds nothing to resolve,
    // and it cannot be the way round the cap (ADR-0602). Hash lookups, and only on this path.
    auto const group = store.event_state_groups.state_group_of(prev_event_ids.front());
    return group.has_value() &&
           std::ranges::any_of(tips.tips_of_room(room_id), [&store, group](std::string const& tip) {
               return store.event_state_groups.state_group_of(tip) == group;
           });
}

auto forward_extremities_for_new_event(database::PersistentStore const& store, std::string_view room_id)
    -> std::vector<std::string>
{
    auto extremities = database::find_forward_extremities(store, room_id);
    if (extremities.size() <= events::max_prev_events_per_event)
    {
        return extremities;
    }
    // Cap at the spec limit, keeping the highest-depth extremities (the
    // most recent tips). PersistentForwardExtremity does not itself carry
    // depth, so look each one up in store.events.
    auto with_depth = std::vector<std::pair<std::uint64_t, std::string>>{};
    with_depth.reserve(extremities.size());
    for (auto& id : extremities)
    {
        auto const it = store.events.find(id);
        auto const depth = it != store.events.end() ? it->depth : 0U;
        with_depth.emplace_back(depth, std::move(id));
    }
    std::ranges::sort(with_depth, std::greater{}, [](auto const& pair) {
        return pair.first;
    });
    with_depth.resize(events::max_prev_events_per_event);
    auto result = std::vector<std::string>{};
    result.reserve(with_depth.size());
    for (auto& entry : with_depth)
    {
        result.push_back(std::move(entry.second));
    }
    return result;
}

auto depth_after_prev_events(database::PersistentStore const& store, std::vector<std::string> const& prev_event_ids)
    -> std::uint64_t
{
    auto deepest = std::uint64_t{0U};
    for (auto const& prev_event_id : prev_event_ids)
    {
        if (auto const prev_event = store.events.find(prev_event_id); prev_event != store.events.end())
        {
            deepest = std::max(deepest, prev_event->depth);
        }
    }
    return deepest >= events::max_event_depth ? events::max_event_depth : deepest + 1U;
}

auto basis_for_new_event(database::PersistentStore const& store, std::string_view room_id,
                         rooms::RoomVersionPolicy const& policy, events::StateResolutionLimits const& limits)
    -> NewEventBasis
{
    auto extremities = forward_extremities_for_new_event(store, room_id);
    auto all = compute_state_before(store, room_id, policy, extremities, limits);
    if (all.ok)
    {
        return {true, std::move(extremities), std::move(all.state), {}, {}, all.asserted};
    }

    // ADR-0225: the state across every extremity cannot be computed, so cite
    // one alone, the newest this server stored, and retire the rest. Every
    // later local event would otherwise fail on the same resolution.
    //
    // ADR-0373 (F-40): the event's state before is the room's cached current
    // state, not that extremity's own. The extremity is chosen by stream order,
    // which the sender of a fork influences, and a fork that predates a ban or a
    // demotion has the old state; the retired tips may hold the revocation, and
    // current state still does. The state group recorded for the event, and
    // every recompute of a single extremity after it, then keep the revocation.
    if (extremities.size() > 1U)
    {
        auto newest_first = std::vector<std::pair<std::uint64_t, std::string>>{};
        newest_first.reserve(extremities.size());
        for (auto const& extremity : extremities)
        {
            auto const event = store.events.find(extremity);
            newest_first.emplace_back(event == store.events.end() ? 0U : event->stream_ordering, extremity);
        }
        std::ranges::sort(newest_first, std::greater{}, [](auto const& entry) {
            return entry.first;
        });
        for (auto const& entry : newest_first)
        {
            auto const& candidate = entry.second;
            auto alone = compute_state_before(store, room_id, policy, {candidate}, limits);
            if (!alone.ok)
            {
                continue;
            }
            auto retired = database::find_forward_extremities(store, room_id);
            // Current state is what the tips came to, so it rests on a peer's list when any of them does.
            auto const asserted = std::ranges::any_of(retired, [&store](std::string const& tip) {
                auto const group = database::find_event_state_group(store, tip);
                return group.has_value() && state_group_is_asserted(store, *group);
            });
            std::erase(retired, candidate);
            // A room with no current state row is degenerate (every room has its create event);
            // the extremity's own state is all there is to build on.
            auto state_before = current_state_entries(store, room_id);
            auto const from_current_state = !state_before.empty();
            if (!from_current_state)
            {
                state_before = std::move(alone.state);
            }
            observability::log_diagnostic(
                "rooms", "event.prev_events.fallback",
                {
                    {"room_id",      std::string{room_id},                                false},
                    {"extremities",  std::to_string(extremities.size()),                  false},
                    {"prev_event",   candidate,                                           false},
                    {"retired",      std::to_string(retired.size()),                      false},
                    {"state_before", from_current_state ? "current_state" : "prev_event", false},
                    {"reason",       all.reason,                                          false}
            },
                observability::LogEventSeverity::warning);
            return {true, {candidate}, std::move(state_before), std::move(retired), {}, asserted};
        }
    }

    observability::log_diagnostic("rooms", "event.prev_events.unresolvable",
                                  {
                                      {"room_id",     std::string{room_id},               false},
                                      {"extremities", std::to_string(extremities.size()), false},
                                      {"reason",      all.reason,                         false}
    },
                                  observability::LogEventSeverity::warning);
    return {false, std::move(extremities), {}, {}, std::move(all.reason)};
}

namespace
{

    // The room's forward extremities once `event_id` has replaced `replaced`.
    [[nodiscard]] auto extremities_with(database::PersistentStore const& store, std::string_view room_id,
                                        std::string const& event_id, std::vector<std::string> const& replaced)
        -> std::vector<std::string>
    {
        auto extremities = database::find_forward_extremities(store, room_id);
        std::erase_if(extremities, [&replaced](std::string const& extremity) {
            return std::ranges::find(replaced, extremity) != replaced.end();
        });
        if (std::ranges::find(extremities, event_id) == extremities.end())
        {
            extremities.push_back(event_id);
        }
        return extremities;
    }

} // namespace

auto store_event_with_bookkeeping(database::PersistentStore& store, rooms::RoomVersionPolicy const& policy,
                                  database::PersistentEvent event, std::optional<database::PersistentStateEvent> state,
                                  std::optional<database::MembershipProjection> membership,
                                  EventBookkeeping const& bookkeeping, events::StateResolutionLimits const& limits)
    -> StoredWithBookkeeping
{
    auto const room_id = event.room_id;
    auto const event_id = event.event_id;

    // ADR-0228: every write below is prepared first and committed in one
    // transaction, then mirrored in memory. A failure at any point leaves the
    // store as it was: no event, no membership, no state group, no tip.
    auto prepared_event =
        database::prepare_store_event_with_state(store, std::move(event), std::move(state), std::move(membership));
    if (!prepared_event.has_value())
    {
        return {false, "event", "the event, its state row or its membership was refused"};
    }
    auto const prepared_group = prepare_group(store, room_id, std::string{after_event_prefix} + event_id,
                                              ParentGroup{bookkeeping.parent_state_group_id, {}, {}},
                                              bookkeeping.state_after, bookkeeping.state_is_asserted);
    if (!prepared_group.has_value())
    {
        return {false, "state_group", "the parent of the event's after-state group could not be read"};
    }
    auto mapping = database::prepare_event_state_group(event_id, prepared_group->state_group_id);
    if (!mapping.has_value())
    {
        return {false, "state_group", "the event could not be mapped to its after-state group"};
    }

    // The room's forward extremities once the event is stored, and the
    // resolution of their states, with the event standing in for itself: it
    // is in neither store.events nor any recorded group until the commit.
    auto const extremities_after = extremities_with(store, room_id, event_id, bookkeeping.replaced_extremities);
    auto const pending = PendingEvent{prepared_event->event, prepared_group->state_group_id, bookkeeping.state_after,
                                      prepared_event->state, prepared_event->membership};
    auto resolution = resolve_extremity_states(store.resolved_state_memo, room_id, policy, limits, extremities_after,
                                               StoreAfter{store, &pending});

    // Current state as it will be once the event's own row is written, so the
    // diff below writes only what the resolution changes beyond it.
    auto current = std::unordered_map<std::string, std::string>{};
    database::for_each_room_state_row(store, room_id, [&current](database::PersistentStateEvent const& row) {
        current[state_entry_key(row.event_type, row.state_key)] = row.event_id;
    });
    if (prepared_event->state.has_value())
    {
        current[state_entry_key(prepared_event->state->event_type, prepared_event->state->state_key)] = event_id;
    }
    auto current_state_changes = std::vector<database::PreparedCurrentState>{};
    for (auto const& entry : resolution.entries)
    {
        auto const key = state_entry_key(entry.event_type, entry.state_key);
        auto const existing = current.find(key);
        if (existing != current.end() && existing->second == entry.event_id)
        {
            continue;
        }
        auto row = database::PersistentStateEvent{room_id, entry.event_type, entry.state_key, entry.event_id};
        if (entry.event_id != event_id && !database::state_matches_stored_event(store, row))
        {
            return {false, "current_state", "the resolved state names " + entry.event_id + ", which is not stored"};
        }
        current_state_changes.push_back(database::prepare_current_state(
            std::move(row), existing == current.end() ? std::string{} : existing->second));
        current[key] = entry.event_id;
    }

    auto statements = prepared_event->statements;
    statements.insert(statements.end(), prepared_group->statements.begin(), prepared_group->statements.end());
    statements.push_back(*mapping);
    auto extremity_statements =
        database::prepare_forward_extremities_update(room_id, event_id, bookkeeping.replaced_extremities);
    statements.insert(statements.end(), extremity_statements.begin(), extremity_statements.end());
    for (auto const& change : current_state_changes)
    {
        statements.insert(statements.end(), change.statements.begin(), change.statements.end());
    }
    if (!database::commit_persistent_transaction(store, statements))
    {
        return {false, "commit", "the event and its bookkeeping were not committed"};
    }

    // Before the event is applied: applying a redaction overwrites its target and forgets the room, and what was
    // resolved here read the target as it was (ADR-0600).
    if (!resolution.sorted_group_ids.empty())
    {
        store.resolved_state_memo.remember(room_id, resolution_context(policy, limits),
                                           std::move(resolution.sorted_group_ids), std::move(resolution.entries));
    }

    // The event's own current_state row first, then what the resolution
    // changes beyond it.
    database::apply_store_event_with_state(store, *prepared_event);
    database::apply_state_group(store, *prepared_group);
    database::apply_event_state_group(store, event_id, prepared_group->state_group_id);
    database::apply_forward_extremities_update(store, room_id, event_id, bookkeeping.replaced_extremities);
    for (auto const& change : current_state_changes)
    {
        database::apply_current_state(store, change, prepared_event->event.stream_ordering);
    }
    if (resolution.refusal.has_value())
    {
        // F-49: the event is stored, and current state holds only its own row beyond what it held.
        log_refused_resolution(room_id, *resolution.refusal);
        return {true, {}, {}, true, *resolution.refusal};
    }
    return {true, {}, {}, false, {}};
}

namespace
{

    // Whether the commit writes a row that a local send, which takes runtime.mutex but no room stripe, writes too
    // (ADR-0696): current state, a membership, the status of a stored event, or the one marked copy of a group, which
    // every event with that state shares.
    [[nodiscard]] auto writes_shared_rows(std::optional<database::PreparedStateUpdate> const& update,
                                          EventGroups const& groups, CurrentStatePlan const& plan) -> bool
    {
        return !update.has_value() || update->state.has_value() || update->membership.has_value() ||
               !plan.statements.empty() ||
               std::ranges::any_of(groups.groups, [](database::PreparedStateGroup const& group) {
                   return group.group.has_value() && group.state_group_id.starts_with(asserted_copy_prefix);
               });
    }

} // namespace

auto store_received_event(database::PersistentStore& store, rooms::RoomVersionPolicy const& policy,
                          ReceivedEvent received, events::StateResolutionLimits const& limits,
                          std::uint64_t causing_stream_ordering, CommitReceivedEventFn const& commit)
    -> StoredReceivedEvent
{
    auto const room_id = received.event.room_id;
    auto const event_id = received.event.event_id;
    auto const prev_event_ids = received.event.prev_event_ids;
    auto const status = received.event.status;

    // The event itself, or the new status of one that is stored already.
    auto statements = std::vector<database::PreparedStatement>{};
    auto update = std::optional<database::PreparedStateUpdate>{};
    auto event = database::PersistentEvent{};
    auto status_changes = false;
    if (auto const stored = store.events.find(event_id); stored == store.events.end())
    {
        update = database::prepare_store_event_with_state(store, std::move(received.event), std::move(received.state),
                                                          std::move(received.membership));
        if (!update.has_value())
        {
            return {ReceivedEventOutcome::refused, {}};
        }
        statements = update->statements;
        event = update->event;
    }
    else
    {
        event = *stored;
        status_changes = event.status != status;
        if (status_changes)
        {
            auto statement = database::prepare_event_status(store, event_id, status);
            if (!statement.has_value())
            {
                return {ReceivedEventOutcome::refused, {}};
            }
            statements.push_back(std::move(*statement));
            event.status = status;
        }
    }

    auto groups = EventGroups{};
    if (received.state_before.has_value())
    {
        auto prepared = prepare_event_groups(store, room_id, event_id, prev_event_ids, *received.state_before,
                                             received.state_after);
        if (!prepared.has_value())
        {
            return {ReceivedEventOutcome::refused, {}};
        }
        groups = std::move(*prepared);
        auto of_groups = statements_of(groups);
        statements.insert(statements.end(), std::make_move_iterator(of_groups.begin()),
                          std::make_move_iterator(of_groups.end()));
    }

    auto const tips_before = database::find_forward_extremities(store, room_id);
    if (received.becomes_extremity)
    {
        auto extremity = database::prepare_forward_extremities_update(room_id, event_id, prev_event_ids);
        statements.insert(statements.end(), std::make_move_iterator(extremity.begin()),
                          std::make_move_iterator(extremity.end()));
    }

    auto plan = CurrentStatePlan{};
    if (received.recomputes_current_state)
    {
        auto const no_row = std::optional<database::PersistentStateEvent>{};
        auto const no_membership = std::optional<database::MembershipProjection>{};
        auto const pending = PendingEvent{event, groups.state_after_group_id, received.state_after,
                                          update.has_value() ? update->state : no_row,
                                          update.has_value() ? update->membership : no_membership};
        plan = plan_current_state(
            store, StoreAfter{store, &pending}, room_id, policy, limits,
            received.becomes_extremity ? extremities_with(store, room_id, event_id, prev_event_ids) : tips_before,
            causing_stream_ordering);
        statements.insert(statements.end(), plan.statements.begin(), plan.statements.end());
    }

    auto const revision_before = database::room_state_revision(store, room_id);
    if (!commit(statements, writes_shared_rows(update, groups, plan)))
    {
        return {ReceivedEventOutcome::not_committed, {}};
    }
    // A local send may have come in between when the commit let go of runtime.mutex. What was resolved here is then not
    // what the room's extremities come to.
    auto const room_changed = database::room_state_revision(store, room_id) != revision_before ||
                              database::find_forward_extremities(store, room_id) != tips_before;

    if (status_changes)
    {
        database::apply_event_status(store, event_id, status);
    }
    // Before the event is applied: applying a redaction overwrites its target and forgets the room, and what was
    // resolved here read the target as it was (ADR-0600).
    if (!room_changed)
    {
        remember_resolution(store, room_id, policy, limits, plan);
        if (received.state_before.has_value())
        {
            remember_state_before(store, room_id, *received.state_before, groups);
        }
    }
    if (update.has_value())
    {
        database::apply_store_event_with_state(store, *update);
    }
    apply_groups(store, event_id, groups);
    if (received.becomes_extremity)
    {
        database::apply_forward_extremities_update(store, room_id, event_id, prev_event_ids);
    }
    auto recomputed = apply_plan(store, room_id, std::move(plan), causing_stream_ordering);
    if (room_changed && received.recomputes_current_state)
    {
        recomputed = recompute_current_state(store, room_id, policy, limits, causing_stream_ordering);
        if (recomputed.status == CurrentStateRecomputeStatus::write_failed)
        {
            // The event and its place are stored, so the next event of the room brings its state up to date.
            log_refused_resolution(room_id, "the database did not take the recomputed state");
        }
    }
    return {ReceivedEventOutcome::stored, std::move(recomputed.membership_changes)};
}

auto store_local_event(database::PersistentStore& store, rooms::RoomVersionPolicy const& policy,
                       database::PersistentEvent event, std::optional<database::PersistentStateEvent> state,
                       NewEventBasis const& basis, events::StateResolutionLimits const& limits,
                       std::optional<database::MembershipProjection> membership) -> bool
{
    auto const room_id = event.room_id;
    auto const event_id = event.event_id;
    auto const failed = [&room_id, &event_id](std::string_view step, std::string reason) {
        observability::log_diagnostic("rooms", "event.store.failed",
                                      {
                                          {"room_id",  room_id,           false},
                                          {"event_id", event_id,          false},
                                          {"step",     std::string{step}, false},
                                          {"reason",   std::move(reason), false}
        },
                                      observability::LogEventSeverity::warning);
        return false;
    };

    // A local event's state before was resolved while its prev_events were
    // chosen (basis_for_new_event); without one it is never stored.
    if (!basis.ok)
    {
        return failed("state_before", basis.reason);
    }
    if (event.prev_event_ids != basis.prev_event_ids)
    {
        return failed("state_before", "prev_events differ from the ones the state before was resolved for");
    }

    auto const event_type = state.has_value() ? state->event_type : std::string{};
    auto const state_key =
        state.has_value() ? std::optional<std::string>{state->state_key} : std::optional<std::string>{};

    auto bookkeeping = EventBookkeeping{};
    bookkeeping.state_after = compute_state_after(basis.state_before, event_id, event_type, state_key);
    bookkeeping.parent_state_group_id = basis.prev_event_ids.empty()
                                            ? std::optional<std::string>{}
                                            : database::find_event_state_group(store, basis.prev_event_ids.front());
    bookkeeping.replaced_extremities = basis.prev_event_ids;
    bookkeeping.replaced_extremities.insert(bookkeeping.replaced_extremities.end(), basis.retired_extremities.begin(),
                                            basis.retired_extremities.end());
    bookkeeping.state_is_asserted = basis.asserted;
    auto const stored = store_event_with_bookkeeping(store, policy, std::move(event), std::move(state),
                                                     std::move(membership), bookkeeping, limits);
    if (!stored.ok)
    {
        return failed(stored.step, stored.reason);
    }
    return true;
}

} // namespace merovingian::homeserver
