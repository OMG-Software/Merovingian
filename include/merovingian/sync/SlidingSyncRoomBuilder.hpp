// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/ReadMarkers.hpp"
#include "merovingian/sync/RoomReadAccess.hpp"
#include "merovingian/sync/SlidingSyncConnectionState.hpp"
#include "merovingian/sync/SlidingSyncList.hpp"
#include "merovingian/sync/SlidingSyncRequestLookups.hpp"
#include "merovingian/sync/SlidingSyncRoomResponse.hpp"
#include "merovingian/sync/SlidingSyncRoomSubscription.hpp"
#include "merovingian/sync/ThreadNotificationCounts.hpp"
#include "merovingian/sync/TimelineExpansion.hpp"
#include "merovingian/sync/UnreadEventClassifier.hpp"
#include "merovingian/sync/ViewerEventUnsigned.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>

namespace merovingian::sync
{

// True when `room_id` has been sent on this connection and `timeline_limit` is larger than the
// limit it was last built with, or no limit was recorded for it ("If the server does not know if
// it has sent down all events it SHOULD send down the latest `N` events"). A room never sent is
// initial, not expanded.
[[nodiscard]] auto timeline_limit_expands(SlidingSyncConnectionState const& conn, std::string_view room_id,
                                          std::uint64_t timeline_limit) -> bool;

// Build the per-room response for one room that appears in a windowed list or
// a room subscription.
//
// `sub`        — the required_state / timeline_limit / include_heroes requested
//                for this room (from a list or room_subscription entry).
// `room_since_event_ordering` — stream_ordering floor for this specific room.
//                0 on the room's first appearance (return full timeline up to
//                limit).  Callers pass max(request pos, last ordering returned
//                for this room on the connection) so already-sent events are
//                not re-delivered when the global pos lags.
// `is_initial` — true when room_id has not appeared in any prior response for
//                this connection (caller checks rooms_seen).
// `lazy_members_already_sent` — member user_ids already delivered to this
//                connection for this room via required_state's "$LAZY"
//                sentinel (caller's committed SlidingSyncConnectionState::
//                lazy_members_sent[room_id], or empty if never used). Members
//                not in this set that are newly relevant this call (see
//                SlidingSyncRoomResponse::lazy_members_included) bypass the
//                normal since-floor so a genuinely new-to-this-connection
//                member is always delivered at least once.
// `ignored_senders` — the requesting user's resolved m.ignored_user_list
// (see trust_safety::resolve_ignored_users), resolved ONCE by the caller for
// the whole sliding sync request and passed down here per room rather than
// re-resolved per call. Applied to the room's timeline: non-state events
// from an ignored sender are withheld; state events are still delivered per
// spec ("Servers must still send state events sent by ignored users to
// clients").
// `expansion` — TimelineExpansion::expand resends the room's latest
//                timeline_limit events instead of only those after the floor;
//                required_state keeps the floor. Ignored for an initial room.
// `room_last_sent_ordering` — the ordering at which the connection last sent
//                this room. `expanded_timeline` is set when a returned event
//                predates it (MSC4186: events that "predate the last time the room
//                was sent"), while `num_live` counts events after the floor ("since
//                the previous sync request"). The floor can be later, when the
//                request's pos is; absent means the two are the same.
//
// `timeline_upper_bound`, when given, is the event position the response's pos
// names (ADR-0247): the timeline holds nothing above it.
//
// `device_id` — the requesting device. Every timeline and required_state event's `unsigned` is built
//                from what the server computes for this viewer (ADR-0402): never the stored copy, and
//                `transaction_id` only when this device sent the event (sync::ViewerEventUnsigned).
//
// The timeline is the newest timeline_limit visible events. `limited` is set when
// older visible events exist that it does not hold (after the floor, or at all for
// an initial or expanded room), and `prev_batch` names the position /messages
// pages back from.
[[nodiscard]] auto build_room_response(homeserver::HomeserverRuntime const& rt, std::string_view room_id,
                                       std::string_view user, SlidingSyncRoomSubscription const& sub,
                                       std::uint64_t room_since_event_ordering, bool is_initial,
                                       database::PersistentStore const& store,
                                       std::unordered_set<std::string> const& lazy_members_already_sent = {},
                                       std::unordered_set<std::string> const& ignored_senders = {},
                                       TimelineExpansion expansion = TimelineExpansion::none,
                                       std::optional<std::uint64_t> room_last_sent_ordering = std::nullopt,
                                       std::optional<std::uint64_t> timeline_upper_bound = std::nullopt,
                                       std::string_view device_id = {}) -> SlidingSyncRoomResponse;

// As above, with the request's shared `visibility` filter (CSAZ-3). A sliding sync request
// serves many rooms for one user, so the caller builds ONE HistoryVisibility for the whole
// request and passes it to every room: its indexes over the store are built once, not per room.
// The timeline only ever contains events `visibility` lets the user see. `unread` is the
// request's one classifier of unread events (R15), shared across rooms in the same way. The
// overload above builds a filter and a classifier of its own for a single room. `lookups`, when given, is the request's
// one SlidingSyncRequestLookups (ADR-0665), which answers the room's unread counts and `is_dm` from what the request
// already learned; without it the room builds its own.
[[nodiscard]] auto build_room_response(
    homeserver::HomeserverRuntime const& rt, std::string_view room_id, std::string_view user,
    SlidingSyncRoomSubscription const& sub, std::uint64_t room_since_event_ordering, bool is_initial,
    database::PersistentStore const& store, std::unordered_set<std::string> const& lazy_members_already_sent,
    std::unordered_set<std::string> const& ignored_senders, HistoryVisibility& visibility,
    UnreadEventClassifier& unread, TimelineExpansion expansion = TimelineExpansion::none,
    std::optional<std::uint64_t> room_last_sent_ordering = std::nullopt,
    std::optional<std::uint64_t> timeline_upper_bound = std::nullopt, std::string_view device_id = {},
    SlidingSyncRequestLookups* lookups = nullptr) -> SlidingSyncRoomResponse;

// MSC4480: "the senders of sticky events returned for that room in this extension count as senders of `timeline`
// events for the purposes of the lazy-loaded memberships". For a room built with lazy-loaded members
// (`room.lazy_load_members`), adds to `room.required_state_json` the current m.room.member event of each of `senders`
// that the connection has not been sent (`lazy_members_already_sent`) and `room` does not already carry, and records
// it in `room.lazy_members_included`, so the connection does not send it again. Senders are taken in sorted order. A
// member event whose sender `ignored_senders` holds is withheld only where build_room_response withholds it (an
// invite of the user). Returns how many it added: a caller sends a room with any, even one with no other update.
[[nodiscard]] auto add_sticky_sender_members(database::PersistentStore const& store, std::string_view room_id,
                                             std::string_view user, std::unordered_set<std::string> const& senders,
                                             std::unordered_set<std::string> const& lazy_members_already_sent,
                                             std::unordered_set<std::string> const& ignored_senders,
                                             ViewerEventUnsigned& viewer, SlidingSyncRoomResponse& room) -> std::size_t;

// Combine a list's room-config fields with a room_subscription's, per MSC4186
// room-config combination: when a room matches both a list and a
// room_subscription, required_state is the superset (union with exact-duplicate
// dedup and wildcard-aware pruning of subsumed pairs), timeline_limit is the
// maximum of the two, and include_heroes is OR'd.
[[nodiscard]] auto combine_room_configs(SlidingSyncList const& list, SlidingSyncRoomSubscription const& sub)
    -> SlidingSyncRoomSubscription;

// Where the user has read up to in the room, from their m.read and
// m.read.private receipts (unthreaded and per thread). notification_count /
// highlight_count and the by_notification_count room-list sort count the
// events these markers do not cover — "events the user has not read", not
// "events the client has not synced" (#417).
[[nodiscard]] auto read_receipt_markers(homeserver::HomeserverRuntime const& rt, database::PersistentStore const& store,
                                        std::string_view room_id, std::string_view user) -> ReadMarkers;

// As above, drawing on the `budget` that every room of the request shares (ADR-0904). A request that reads more than
// one room uses this form.
[[nodiscard]] auto read_receipt_markers(homeserver::HomeserverRuntime const& rt, database::PersistentStore const& store,
                                        std::string_view room_id, std::string_view user, EventReadBudget& budget)
    -> ReadMarkers;

// The room's unread counts per thread: the events `markers` do not cover, after
// `unread.counted_after(room_id)` and not sent by `user`, that `unread` classifies as
// notifications, and of those the highlights (R15, ADR-0205). Spec: "Notifications are
// determined by the push rules which apply to an event". `/sync` reports them split by thread
// when the filter sets `unread_thread_notifications`, and summed otherwise.
[[nodiscard]] auto count_unread_by_thread(database::PersistentStore const& store, std::string_view room_id,
                                          std::string_view user, ReadMarkers const& markers,
                                          UnreadEventClassifier& unread) -> ThreadNotificationCounts;

// As above, drawing on the `budget` that every room of the request shares (ADR-0904). Where the budget ends the walk
// the count is a lower bound: the newest events are counted and nothing older is. A request that counts more than one
// room uses this form.
[[nodiscard]] auto count_unread_by_thread(database::PersistentStore const& store, std::string_view room_id,
                                          std::string_view user, ReadMarkers const& markers,
                                          UnreadEventClassifier& unread, EventReadBudget& budget)
    -> ThreadNotificationCounts;

// count_unread_by_thread()'s notifications, summed over threads. Used for both sliding sync
// and the legacy /sync `unread_notifications.notification_count`.
[[nodiscard]] auto count_notifications(database::PersistentStore const& store, std::string_view room_id,
                                       std::string_view user, ReadMarkers const& markers, UnreadEventClassifier& unread)
    -> std::uint64_t;

// MSC4186: a room the user left, or was kicked or banned from, that a list holds (ADR-0867). Nothing after the
// departure is the user's: `access` is `room_read_access_for` of the room. A room the user was joined to (`as_of`) is
// sent the name, avatar and `required_state` of the state as of the departure, matched by `sub` as a joined room's,
// and a timeline of the user's own membership events from the departure on, `limited` with a `prev_batch`, so
// `/messages` pages back through what they could see. A room they never joined (`none`: a rejected or withdrawn
// invite, a retracted knock) is sent only stripped state (MSC4186 "Invite/knock/rejections"): their own current
// m.room.member event, stripped. No counts, heroes or unread counts: those would be read from the room as it is now.
// Every response is `initial`, since it is sent once per change of membership.
[[nodiscard]] auto build_departed_room_response(database::PersistentStore const& store, std::string_view room_id,
                                                std::string_view user, SlidingSyncRoomSubscription const& sub,
                                                RoomReadAccess const& access, HistoryVisibility& visibility,
                                                std::string_view device_id) -> SlidingSyncRoomResponse;

// count_unread_by_thread()'s highlights, summed over threads. Used for both sliding sync and
// the legacy /sync `unread_notifications.highlight_count`.
[[nodiscard]] auto count_highlights(database::PersistentStore const& store, std::string_view room_id,
                                    std::string_view user, ReadMarkers const& markers, UnreadEventClassifier& unread)
    -> std::uint64_t;

} // namespace merovingian::sync
