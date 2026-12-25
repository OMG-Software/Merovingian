// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/UnfinishedEvents.hpp"

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/homeserver/ReceivedEvent.hpp"
#include "merovingian/homeserver/ReceivedEventOutcome.hpp"
#include "merovingian/homeserver/StateBeforeResult.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // Events read to see whether the room's history already builds on an event, at most. Only events deeper than it
    // are read, so an ordinary late delivery reads the few that came after it.
    constexpr auto max_later_events_read = std::size_t{1000U};

    // Events worked on at one start, at most. A stop leaves no more of them than commits were under way, so this only
    // bounds what a damaged store can cost; the next start goes on.
    constexpr auto max_tried_at_start = std::size_t{1000U};

    [[nodiscard]] auto cites_a_tip(database::PersistentStore const& store, database::PersistentEvent const& event)
        -> bool
    {
        return std::ranges::any_of(event.prev_event_ids, [&](std::string const& prev) {
            return store.forward_extremities.contains(event.room_id, prev);
        });
    }

    // Whether each prev_event is stored in the event's room; with `placed`, with its state too.
    [[nodiscard]] auto has_prev_events(database::PersistentStore const& store, database::PersistentEvent const& event,
                                       bool placed) -> bool
    {
        return !event.prev_event_ids.empty() && std::ranges::all_of(event.prev_event_ids, [&](std::string const& prev) {
            return store.events.find_in_room(event.room_id, prev) != store.events.end() &&
                   (!placed || store.event_state_groups.contains(prev));
        });
    }

    // Whether the event may be unfinished: what event_is_unfinished asks, without the walk of the room's history, and
    // counting prev_events that have no state yet because they are unfinished themselves.
    [[nodiscard]] auto may_be_unfinished(database::PersistentStore const& store, database::PersistentEvent const& event)
        -> bool
    {
        if (event.status != "accepted")
        {
            return false;
        }
        return store.event_state_groups.contains(event.event_id)
                   ? !store.forward_extremities.contains(event.room_id, event.event_id) && cites_a_tip(store, event)
                   : has_prev_events(store, event, false);
    }

    // The prev_events whose place an event with the state group `group` takes when it is made a tip here. None for a
    // group that rests on a peer's list: the list can leave out what the event cites, so that stays a tip too.
    [[nodiscard]] auto prev_events_it_replaces(database::PersistentStore const& store,
                                               database::PersistentEvent const& event, std::string_view group)
        -> std::vector<std::string>
    {
        return state_group_is_asserted(store, group) ? std::vector<std::string>{} : event.prev_event_ids;
    }

    // Whether the limits on the room's tips let an event that has its state group become one. An event they refused on
    // receipt looks unfinished once what it cites has become a tip (ADR-0602, ADR-0695).
    [[nodiscard]] auto may_still_become_a_tip(database::PersistentStore const& store,
                                              database::PersistentEvent const& event, std::string_view group,
                                              events::StateResolutionLimits const& limits) -> bool
    {
        auto const reference = make_store_event_lookup(store)(event.event_id);
        return event_may_become_forward_extremity(store, event.room_id, event.sender_user_id,
                                                  prev_events_it_replaces(store, event, group), reference.has_value(),
                                                  limits);
    }

} // namespace

auto room_builds_on(database::PersistentStore const& store, std::string_view room_id, std::string_view event_id,
                    std::uint64_t depth) -> bool
{
    auto queue = database::find_forward_extremities(store, room_id);
    auto seen = std::unordered_set<std::string>{queue.begin(), queue.end()};
    for (auto next = std::size_t{0U}; next < queue.size() && next < max_later_events_read; ++next)
    {
        if (queue[next] == event_id)
        {
            return true;
        }
        auto const event = store.events.find(queue[next]);
        if (event == store.events.end() || event->depth <= depth)
        {
            continue;
        }
        auto const group = database::find_event_state_group(store, event->event_id);
        if (!group.has_value() || state_group_is_asserted(store, *group))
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

auto event_is_unfinished(database::PersistentStore const& store, std::string_view event_id,
                         events::StateResolutionLimits const& limits) -> bool
{
    auto const event = store.events.find(event_id);
    if (event == store.events.end() || !may_be_unfinished(store, *event))
    {
        return false;
    }
    auto const group = database::find_event_state_group(store, event_id);
    if (!group.has_value())
    {
        return has_prev_events(store, *event, true);
    }
    return may_still_become_a_tip(store, *event, *group, limits) &&
           !room_builds_on(store, event->room_id, event_id, event->depth);
}

auto finish_event(database::PersistentStore& store, std::string_view event_id, rooms::RoomVersionPolicy const& policy,
                  events::StateResolutionLimits const& limits, std::uint64_t causing_stream_ordering)
    -> StoredReceivedEvent
{
    auto const stored = store.events.find(event_id);
    if (stored == store.events.end())
    {
        return {ReceivedEventOutcome::refused, {}};
    }
    auto received = ReceivedEvent{};
    received.event = *stored;
    received.recomputes_current_state = true;
    if (auto const group = database::find_event_state_group(store, event_id); group.has_value())
    {
        // Its state is recorded and only its place among the forward extremities is missing.
        auto state = database::read_state_group_full_state(store, *group);
        if (!state.has_value())
        {
            return {ReceivedEventOutcome::refused, {}};
        }
        received.state_after = *state;
        received.state_before = StateBeforeResult{true, std::move(*state), {}, group};
        received.state_before->asserted = state_group_is_asserted(store, *group);
        received.becomes_extremity = true;
        received.event.prev_event_ids = prev_events_it_replaces(store, *stored, *group);
    }
    else
    {
        auto before = compute_state_before(store, stored->room_id, policy, stored->prev_event_ids, limits);
        auto const reference = make_store_event_lookup(store)(event_id);
        if (!before.ok)
        {
            return {ReceivedEventOutcome::refused, {}};
        }
        received.state_after =
            reference.has_value()
                ? compute_state_after(before.state, event_id, reference->key.event_type, reference->key.state_key)
                : before.state;
        received.state_before = std::move(before);
        received.becomes_extremity =
            !room_builds_on(store, stored->room_id, event_id, stored->depth) &&
            event_may_become_forward_extremity(store, stored->room_id, stored->sender_user_id, stored->prev_event_ids,
                                               reference.has_value(), limits);
    }
    return store_received_event(store, policy, std::move(received), limits, causing_stream_ordering,
                                [&store](std::vector<database::PreparedStatement> const& statements, bool) {
                                    return database::commit_persistent_transaction(store, statements);
                                });
}

auto finish_unfinished_events(database::PersistentStore& store, events::StateResolutionLimits const& limits,
                              std::function<std::uint64_t()> const& allocate_stream_ordering) -> std::size_t
{
    auto candidates = std::vector<std::pair<std::uint64_t, std::string>>{};
    for (auto const& event : store.events)
    {
        if (may_be_unfinished(store, event))
        {
            candidates.emplace_back(event.stream_ordering, event.event_id);
        }
    }
    // An event comes after the ones it cites, whose state it needs.
    std::ranges::sort(candidates);

    auto tried = std::size_t{0U};
    auto finished = std::size_t{0U};
    for (auto const& [stream_ordering, event_id] : candidates)
    {
        if (tried == max_tried_at_start)
        {
            break;
        }
        if (!event_is_unfinished(store, event_id, limits))
        {
            continue;
        }
        ++tried;
        auto const room_id = store.events.find(event_id)->room_id;
        auto const* policy = stored_room_version_policy(store, room_id);
        auto const done =
            policy != nullptr && finish_event(store, event_id, *policy, limits, allocate_stream_ordering());
        finished += done ? 1U : 0U;
        observability::log_diagnostic("rooms", done ? "event.bookkeeping.finished" : "event.bookkeeping.unfinished",
                                      {
                                          {"room_id",  room_id,  false},
                                          {"event_id", event_id, false}
        },
                                      observability::LogEventSeverity::warning);
    }
    return finished;
}

} // namespace merovingian::homeserver
