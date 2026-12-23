// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/PushEvaluationBudget.hpp"
#include "merovingian/sync/EventReadBudget.hpp"

#include <cstddef>
#include <cstdint>

namespace merovingian::homeserver
{

// The event rows every badge one event causes may visit between them (ADR-0608). Push delivery
// computes a badge per recipient with an http pusher, under runtime.mutex, so a per-recipient
// budget made one event cost recipients times that budget.
inline constexpr auto push_badge_event_row_budget = std::uint64_t{10000U};

// The badges one event computes at all. A recipient past it, or past the rows above, is given no count
// and no walk: its notification omits `unread` (ADR-0608).
inline constexpr auto push_badge_calls_per_event = std::uint32_t{16U};

// The bytes of event JSON the badges of one event may parse between them (ADR-0904). A row is up to 64 KiB and follows
// up to three parents as large, so the rows above allow about 2.5 GB. Event JSON parses at about 40 MB/s: this is about
// 50 ms of runtime.mutex.
inline constexpr auto push_badge_event_byte_budget = std::size_t{2U * 1024U * 1024U};

// The recipients of one event mostly count the same events, so the parsed form of the first of them, up to this much
// JSON, is kept until the last badge of the event: each is parsed once, and costs a search for each further recipient.
// So all sixteen badges above are exact for recipients with five hundred unread events of 1.3 KB in one room (1.3 MiB
// spent), and nine for recipients with a thousand, where the rows above end at ten. The parsed form of the densest JSON
// is about twenty times as large: 30 MiB, freed with the budget.
inline constexpr auto push_badge_kept_event_bytes = std::size_t{1536U * 1024U};

// What the badges of one event may spend, shared by all its recipients. Build one per event, under
// runtime.mutex, and pass it to every push_badge_unread_count for that event. An operation that sends several events
// in one hold of runtime.mutex builds one for all of them (ADR-0904).
struct PushBadgeBudget final
{
    std::uint64_t rows_left{push_badge_event_row_budget};
    std::uint32_t calls_left{push_badge_calls_per_event};
    // The glob steps every classification of the event's badges shares (C15, ADR-0722): the row budget bounds rows, and
    // each row costs a rule evaluation, so the rule work needs a bound of its own.
    push::PushEvaluationBudget glob{};
    // The event JSON those badges parse, the events kept parsed for the next recipient, and the relations of the thread
    // parents (ADR-0904). No walk of these badges asks it for rows.
    sync::EventReadBudget reads{push_badge_event_byte_budget, sync::request_unread_base_rows,
                                push_badge_kept_event_bytes};
};

// Where in a recipient list an event starts drawing on its PushBadgeBudget: its stream ordering modulo the
// recipient count, so when the budget is short the same members are not always the ones left without a
// count (ADR-0608). Recipients are visited from this index, wrapping. Zero for an empty list.
[[nodiscard]] constexpr auto push_badge_draw_start(std::uint64_t stream_ordering, std::size_t recipient_count) noexcept
    -> std::size_t
{
    return recipient_count == 0U ? std::size_t{0U} : static_cast<std::size_t>(stream_ordering % recipient_count);
}

} // namespace merovingian::homeserver
