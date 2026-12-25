// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/sync/EventReadBudget.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::sync
{

// The thread ID of the main timeline (Client-Server API, "Threaded read receipts"): "When
// referring to the main timeline as a thread (e.g. in receipts and notifications counts) a
// special thread ID of `main` is used."
inline constexpr auto main_thread_id = database::main_receipt_thread_id;

// The rows of a room one unread count, or one reading of the user's own events for read markers, looks at, newest
// first (ADR-0617). Past it a count is a lower bound: it counts no event /sync would not.
inline constexpr std::size_t max_unread_rows_examined{1000U};

// The bytes of event JSON one unread count of one room, or one reading of its read markers, may parse (ADR-0655,
// ADR-0904): the events it reads and the parents it follows to find a thread. A row is up to 64 KiB, so the row budget
// alone allows tens of megabytes; past this the count stops and, as at the row budget, is a lower bound. Events of
// ordinary size (a few hundred bytes) never reach it.
inline constexpr std::size_t max_unread_bytes_parsed{512U * 1024U};

// Where one user has read up to in one room, from their m.read and m.read.private receipts.
//
// Spec (Client-Server API, "Marking notifications as read"): notifications up to and including
// the receipted event are read, the more recent of m.read and m.read.private counts, and "When
// handling threaded read receipts, the server is to partition the notification count to each
// thread (with the main timeline being its own thread)". An unthreaded receipt covers every
// event up to it, in a thread or not ("An unthreaded read receipt on D would mark A, B, C, and D
// as read"); a threaded one covers only its own thread's events up to it.
struct ReadMarkers final
{
    // Stream ordering of the latest event an unthreaded receipt covers; 0 when there is none.
    std::uint64_t unthreaded{0U};
    // Per thread (`main` or a thread root's event ID): stream ordering of the latest event a
    // threaded receipt covers.
    std::map<std::string, std::uint64_t, std::less<>> threads{};
    // The stream ordering of the newest event read_markers_for did not read because a budget ended its walk; 0 when it
    // read all it had to. An own event at or below it may have read events that `threads` does not show as read, so a
    // count goes no further back: an unread count is never too high (ADR-0904).
    std::uint64_t incomplete_up_to{0U};

    // True when the event at `stream_ordering`, in thread `thread_id`, is known to have been read.
    [[nodiscard]] auto covers(std::uint64_t stream_ordering, std::string_view thread_id) const noexcept -> bool;
};

// The user's read markers in `room_id`, from the user's receipt rows in it (read through the store's receipt index),
// with stream orderings looked up in `store`. A receipt naming an event `store` does not hold covers nothing. Each
// non-state event the user sent in the room also reads its own thread up to itself (spec: the read receipt is updated
// "either by using the API or by sending an event"; ADR-0170).
//
// The walk of the user's own events is bounded as one room's unread count is: by max_unread_rows_examined and
// max_unread_bytes_parsed. Where it stopped is `incomplete_up_to`.
[[nodiscard]] auto read_markers_for(database::PersistentStore const& store, std::string_view room_id,
                                    std::string_view user) -> ReadMarkers;

// As above, drawing on the `budget` that every room of the request shares (ADR-0904).
[[nodiscard]] auto read_markers_for(database::PersistentStore const& store, std::string_view room_id,
                                    std::string_view user, EventReadBudget& budget) -> ReadMarkers;

// The thread an event the user sent reads up to itself (ADR-0170), or nullopt for a state event, which reads nothing.
// Also nullopt when `budget` refused the read (`budget.refused()`): the caller then does not know what the event reads.
[[nodiscard]] auto thread_read_by_own_event(database::PersistentStore const& store,
                                            database::PersistentEvent const& event, EventReadBudget& budget)
    -> std::optional<std::string>;

// The thread `event` belongs to: the root's event ID, or `main`. Spec (Client-Server API,
// "Threaded read receipts"): an event is in a thread if "It has a rel_type of m.thread, or
// Following the event relationships, it has a parent event which references the thread root
// with a rel_type of m.thread"; "a maximum of 3 hops is recommended". Thread roots, and events
// related to them by other relations, are in the main timeline. Parents are looked up in
// `store`; a parent it does not hold ends the search in the main timeline.
//
// This form parses up to three parents of any size. It is for one or two events of a request; a reader of many events
// passes a budget to the form below.
[[nodiscard]] auto event_thread_id(database::PersistentStore const& store, canonicaljson::Object const& event)
    -> std::string;

// As above, charging `budget` for each parent before it is parsed, once per parent. nullopt when it refused: the thread
// is then not known, and the caller must not take the event for one of the main timeline (ADR-0904). The view lives as
// long as both `event` and `budget`.
[[nodiscard]] auto event_thread_id(database::PersistentStore const& store, canonicaljson::Object const& event,
                                   EventReadBudget& budget) -> std::optional<std::string_view>;

// Whether `event` is one of the main timeline that `markers` cover, told from its text without a parse. A room read
// with receipts for the thread `main` has no unthreaded marker, so its events would otherwise each cost a parse of the
// budget that all rooms share (ADR-0943). False when only a parse can tell, and when `budget` refused the search.
[[nodiscard]] auto read_in_main_timeline(ReadMarkers const& markers, database::PersistentEvent const& event,
                                         EventReadBudget& budget) -> bool;

// Whether `event` relates to `target_event_id` through its `m.relates_to` chain, of any `rel_type`, within the same
// 3 hops as `event_thread_id`: its own relation, its parent's and its grandparent's. Parents are looked up in
// `room_id` only; one this store does not hold ends the chain. An event has one relation, so the chain is a single
// path and an event relates to at most three events. Spec (POST /receipt, 400): "The event_id is not related to the
// thread_id" (ADR-0746).
[[nodiscard]] auto event_relates_to(database::PersistentStore const& store, std::string_view room_id,
                                    canonicaljson::Object const& event, std::string_view target_event_id) -> bool;

} // namespace merovingian::sync
