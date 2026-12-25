// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/PushBadgeBudget.hpp"
#include "merovingian/push/PushEvaluationBudget.hpp"
#include "merovingian/push/PushRuleset.hpp"
#include "merovingian/sync/EventReadBudget.hpp"

#include <cstdint>
#include <optional>
#include <string_view>

namespace merovingian::homeserver
{

struct PushRecipientRules;

struct HomeserverRuntime;

// The Push Gateway API's `counts.unread` ("the number of unread messages a user has across all of
// the rooms they are a member of") for one recipient (ADR-0207). Push delivery computes it under
// runtime.mutex for every recipient of every notifying event, so its work must not grow with the
// store: one walk of the events, newest first in stream order (ADR-0215), that stops once every
// joined room is settled and visits at most push_badge_row_budget rows. The count saturates at
// push_badge_unread_cap: it is a badge, and clients do not show counts that large in full.
inline constexpr auto push_badge_unread_cap = std::uint32_t{1000U};
inline constexpr auto push_badge_row_budget = std::uint64_t{10000U};

struct PushBadgeCount final
{
    // The badge, at most push_badge_unread_cap.
    std::uint32_t unread{0U};
    // Event rows the walk visited. Thread-parent lookups are hash lookups and are not counted.
    std::uint64_t rows_visited{0U};
    // Whole store tables walked outside the event walk to set it up: the memberships, the read
    // receipts, and the classifier's (PushRuleUnreadClassifier::table_walks). Each once per badge,
    // however many rooms the user is in.
    std::uint64_t table_walks{0U};
    // The walk ran out of rows, glob steps or bytes before every room was settled. `unread` is then a lower bound: an
    // unsettled room counts only events above the lowest row visited.
    bool capped{false};
    // Every event above this stream ordering has been counted, or is known not to count; one at it may not have been.
    // 0 when the walk was not capped. So with a capped `unread` of 0 only an event at or below it can be unread.
    std::uint64_t counted_above{0U};
};

// The badge for `user_id` by `ruleset` (the rules delivery already loaded for them), over at most
// `row_budget` rows. Before the walk it reads the joined rooms and each read receipt's position.
// The walk meets every row newest first, so by the time it reaches a candidate event it has met
// every own event (which reads its thread) above it. A room is settled, and its rows below are
// skipped, once nothing below can change its count: before the walk when it is read up to its newest
// event, else when the walk is at or below its unthreaded read marker or the start of the user's
// current join (PushRuleUnreadClassifier::counted_after, asked at the room's first unread row). The
// walk stops when every joined room is settled. Its rules are sync::count_unread_by_thread's over
// read_markers_for, so an uncapped badge equals the sum of those exact per-room counts.
//
// Capped, it never counts more than the exact count: an unsettled room counts only candidates
// above the lowest row visited.
//
// Call with runtime.mutex held.
[[nodiscard]] auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id,
                                    push::PushRuleset const& ruleset, std::uint64_t row_budget = push_badge_row_budget)
    -> PushBadgeCount;

// count_push_badge(runtime, user_id, ruleset, row_budget), with every rule evaluation drawing its glob steps from
// `glob` (C15, ADR-0722), and every parse of an event or a thread parent charged to `reads` first (ADR-0904). When
// `glob` is spent, or `reads` refuses, the walk stops there, `capped`, and that row is not counted, so the badge stays
// a lower bound. Call with runtime.mutex held.
[[nodiscard]] auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id,
                                    push::PushRuleset const& ruleset, std::uint64_t row_budget,
                                    push::PushEvaluationBudget& glob, sync::EventReadBudget& reads) -> PushBadgeCount;

// The badge for one recipient of an event whose recipients share `budget` (ADR-0608). With a call
// and rows left it is count_push_badge over at most min(budget.rows_left, push_badge_row_budget)
// rows, and the budget is charged what the walk used; exact whenever it ends uncapped. With
// either spent, or its bytes refused to an earlier walk (ADR-0904), it walks nothing and returns nullopt: there is no
// count to send. Call with
// runtime.mutex held.
[[nodiscard]] auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id,
                                    push::PushRuleset const& ruleset, PushBadgeBudget& budget)
    -> std::optional<PushBadgeCount>;

// The unread of the same count, with the user's rules and ignore list already parsed: every message is counted for each
// recipient with a pusher, so nothing they stored is read for it (ADR-0979). nullopt when the budget was spent.
[[nodiscard]] auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                                           PushRecipientRules const& rules, PushBadgeBudget& budget)
    -> std::optional<std::uint32_t>;

// count_push_badge(runtime, user_id, ruleset, budget)'s unread, or nullopt when the budget was spent.
[[nodiscard]] auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                                           push::PushRuleset const& ruleset, PushBadgeBudget& budget)
    -> std::optional<std::uint32_t>;

// count_push_badge(...).unread with the default budget.
[[nodiscard]] auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                                           push::PushRuleset const& ruleset) -> std::uint32_t;

} // namespace merovingian::homeserver
