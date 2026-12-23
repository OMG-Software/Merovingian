// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentStateGroupStateEntry.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/sync/RoomReadKind.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::sync
{

struct RoomReadAccess final
{
    RoomReadKind kind{RoomReadKind::none};
    // `as_of` only: the `m.room.member` event that ended the user's most recent join, and its
    // stream ordering.
    std::string boundary_event_id{};
    std::uint64_t boundary_ordering{0U};
    // `as_of` only: the stream ordering of the join that `boundary_event_id` ended, found by the walk that found the
    // boundary (no extra read). A client whose `since` is below it held nothing of the room from this stay.
    std::uint64_t join_ordering{0U};
};

// The one predicate behind `initialSync`, `/members`, `/state` and `/state/{type}/{key}`.
//
// Spec (client-server-api.md): `/members` "If you are joined to the room then this will be the
// current members of the room. If you have left the room then this will be the members of the
// room when you left." `403`: "You aren't a member of the room and weren't previously a
// member of the room." Room History Visibility: "After a user has left a room, they may see any
// events which they were allowed to see before they left the room, but no events received after
// they left."
//
// The current membership is the membership projection row, or, when the row has been forgotten
// (`/forget`) or is absent, the current `m.room.member` state event, which only ever grants
// `current` (a forgotten room grants nothing). A user whose current membership is leave or ban
// gets `as_of` only when the chain of their `m.room.member` events (`state_transitions`) shows
// a join before it, so a declined invite or a knock that was withdrawn is `none`. Every doubt
// (a broken chain, an inconsistent projection) is `none`.
[[nodiscard]] auto room_read_access_for(database::PersistentStore const& store, std::string_view room_id,
                                        std::string_view user_id) -> RoomReadAccess;

// The same answer for a caller that already holds the user's membership projection row of the room (`own_row`, found
// through the per-user index), so the room's own rows are never walked: a request that judges many rooms pays for the
// user's rows and member-event chain only, never for the size of each room.
[[nodiscard]] auto room_read_access_for(database::PersistentStore const& store,
                                        database::PersistentMembership const& own_row) -> RoomReadAccess;

// The event whose recorded state `room_state_event_ids` returns for `access` and `at`: the newest
// accepted event of the room whose stream ordering is at or before `at`, and for `as_of` never later
// than the boundary event. Null when `access` is `none` or the room has no such event (the position is
// before its first event). One scan of the store, not one per member.
//
// The state at an event is state the user may read only if they may see the event itself, so a caller
// that takes `at` from a client judges this event with `HistoryVisibility::can_see` (ADR-0414).
[[nodiscard]] auto state_anchor_event(database::PersistentStore const& store, std::string_view room_id,
                                      RoomReadAccess const& access, std::optional<std::uint64_t> at)
    -> database::PersistentEvent const*;

// The state recorded (ADR-0064 state group) for `event`, one entry for each (type, state key), or nullopt when it has
// no state group or the group cannot be read (fail closed). The caller has decided the user may read it. The entries
// say what each event is, so a reader that wants a few of them parses only those: a room's state has no byte limit.
[[nodiscard]] auto state_entries_after(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<database::PersistentStateGroupStateEntry>>;

// The IDs of the state events recorded (ADR-0064 state group) for `event`, or nullopt when it has no
// state group or the group cannot be read (fail closed). The caller has decided the user may read it.
[[nodiscard]] auto state_event_ids_after(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> std::optional<std::vector<std::string>>;

// The IDs of the state events `access` entitles the user to read, or nullopt when `access` is
// `none` or the state cannot be determined (fail closed).
//
// `current` without `at` is the room's current state. Otherwise the state is the one recorded
// (ADR-0064 state group) for the newest accepted event whose stream ordering is at or before
// `at`, and for `as_of` never later than the boundary event, so a departed user's `at` is
// capped at their leave.
[[nodiscard]] auto room_state_event_ids(database::PersistentStore const& store, std::string_view room_id,
                                        RoomReadAccess const& access,
                                        std::optional<std::uint64_t> at) -> std::optional<std::vector<std::string>>;

// One key of the state `room_state_event_ids` returns for `access` with no `at`: the current state's by its index for
// `current`, the departure anchor's recorded group's for `as_of`, nullopt for `none`, when the key is unset, or when
// the group cannot be read (fail closed). Never later than the boundary, and never the whole state.
[[nodiscard]] auto room_state_event_id(database::PersistentStore const& store, std::string_view room_id,
                                       RoomReadAccess const& access, std::string_view event_type,
                                       std::string_view state_key) -> std::optional<std::string>;

} // namespace merovingian::sync
