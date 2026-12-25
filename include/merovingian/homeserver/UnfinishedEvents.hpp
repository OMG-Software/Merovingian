// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/StateResolutionLimits.hpp"
#include "merovingian/homeserver/StoredReceivedEvent.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string_view>

// ADR-0953: accepted events that a release before ADR-0952 stored without all of their bookkeeping, because the process
// stopped or a commit failed in between. Such an event has no effect, and the next resolution of the room undoes the
// current-state row it wrote: a ban is lifted.
namespace merovingian::homeserver
{

// Whether a forward extremity of the room descends from the event through states this server computed. The event is
// then no tip: what builds on it already holds its state. One whose state rests on a peer's list says nothing, since
// that list can leave the event out, so the walk does not go below it (ADR-0919). False as well when more events than a
// fixed limit would have to be read: an extra tip is resolved with the others, while an event wrongly kept from being
// one would not take effect. `runtime.mutex` must be held.
[[nodiscard]] auto room_builds_on(database::PersistentStore const& store, std::string_view room_id,
                                  std::string_view event_id, std::uint64_t depth) -> bool;

// Whether the stored event `event_id` was accepted and its bookkeeping is unfinished: the state after it is not
// recorded although the state after each of its prev_events is, or it cites a forward extremity of the room and has not
// taken its place although the limits on the room's extremities allow it to. One they refuse is complete: it was kept
// from being a tip on receipt, and neither a resend nor a start is a way round them (ADR-0602). A few lookups, except
// for an event of the second kind, for which room_builds_on is asked. `runtime.mutex` must be held.
[[nodiscard]] auto event_is_unfinished(database::PersistentStore const& store, std::string_view event_id,
                                       events::StateResolutionLimits const& limits) -> bool;

// Records what is missing of an event that event_is_unfinished names, and recomputes the room's current state, in one
// transaction. Takes `causing_stream_ordering` for the memberships that change. `runtime.mutex` must be held.
[[nodiscard]] auto finish_event(database::PersistentStore& store, std::string_view event_id,
                                rooms::RoomVersionPolicy const& policy, events::StateResolutionLimits const& limits,
                                std::uint64_t causing_stream_ordering) -> StoredReceivedEvent;

// Finishes every unfinished event of the store, for the start of the main process before it serves anything. Reads
// each stored event a fixed number of times, whatever the number of rooms and state rows (ADR-0957). Returns how many
// it finished.
//
// An event that has its state group, that nothing cites and that cites no forward extremity of today is left alone: it
// may be unfinished, or one that was never to be a forward extremity (ADR-0225, ADR-0602), and nothing tells which.
[[nodiscard]] auto finish_unfinished_events(database::PersistentStore& store,
                                            events::StateResolutionLimits const& limits,
                                            std::function<std::uint64_t()> const& allocate_stream_ordering)
    -> std::size_t;

} // namespace merovingian::homeserver
