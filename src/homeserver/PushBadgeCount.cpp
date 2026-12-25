// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PushBadgeCount.hpp"

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/PushRecipientRules.hpp"
#include "merovingian/homeserver/PushRuleUnreadClassifier.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/ReadMarkers.hpp"

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // What the walk has learnt about one joined room.
    struct BadgeRoom final
    {
        // Receipt positions, resolved before the walk; the user's own events add to `threads` as
        // the walk meets them.
        sync::ReadMarkers markers{};
        // The visited events the user's rules notify for, by thread. Each thread ID is held once: it is as long as its
        // sender likes, and thousands of events can share it.
        std::map<std::string, std::vector<std::uint64_t>, std::less<>> candidates{};
        // Nothing at or below this counts: the unthreaded marker and, once `start_known`, the start of the user's join.
        std::uint64_t floor{0U};
        bool start_known{false};
        std::uint64_t membership_row_ordering{0U};
        // Nothing the walk has still to visit can change the room's count.
        bool settled{false};
    };

    [[nodiscard]] auto count_with(HomeserverRuntime const& runtime, std::string_view user_id,
                                  PushRuleUnreadClassifier& classifier, std::uint64_t row_budget,
                                  sync::EventReadBudget& reads) -> PushBadgeCount;

    // One counted call of `budget`, or nullopt when nothing of it is left. `Rules` is a ruleset or a user's
    // PushRecipientRules: what PushRuleUnreadClassifier takes.
    template <typename Rules>
    [[nodiscard]] auto count_within(HomeserverRuntime const& runtime, std::string_view user_id, Rules const& rules,
                                    PushBadgeBudget& budget) -> std::optional<PushBadgeCount>
    {
        if (budget.calls_left == 0U || budget.rows_left == 0U || budget.reads.refused())
        {
            return std::nullopt;
        }
        --budget.calls_left;
        auto classifier = PushRuleUnreadClassifier{runtime.database.persistent_store, user_id, rules};
        classifier.use_evaluation_budget(budget.glob);
        auto const result = count_with(runtime, user_id, classifier,
                                       std::min<std::uint64_t>(budget.rows_left, push_badge_row_budget), budget.reads);
        budget.rows_left -= std::min(budget.rows_left, result.rows_visited);
        return result;
    }

    auto count_with(HomeserverRuntime const& runtime, std::string_view user_id, PushRuleUnreadClassifier& classifier,
                    std::uint64_t row_budget, sync::EventReadBudget& reads) -> PushBadgeCount
    {
        auto const& store = runtime.database.persistent_store;
        auto result = PushBadgeCount{};

        // Before the walk: the joined rooms, and each one's receipt positions. read_markers_for reads
        // m.read and m.read.private, at the stream ordering of the event each names in the room; a
        // receipt whose event is not stored there moves nothing.
        auto rooms = std::map<std::string, BadgeRoom, std::less<>>{};
        database::for_each_user_membership_row(
            store, user_id, [&rooms](database::PersistentMembership const& membership) {
                if (membership.membership == "join")
                {
                    rooms.try_emplace(membership.room_id).first->second.membership_row_ordering =
                        membership.stream_ordering;
                }
            });
        ++result.table_walks;
        for (auto& [room_id, room] : rooms)
        {
            // This user's rows in this room, through the receipt index (ADR-0737), never the whole table.
            for (auto const* receipt : database::receipts_of_user_in_room(store, room_id, user_id))
            {
                if (receipt->receipt_type != "m.read" && receipt->receipt_type != "m.read.private")
                {
                    continue;
                }
                auto const event = store.events.find_in_room(receipt->room_id, receipt->event_id);
                if (event == store.events.end())
                {
                    continue;
                }
                auto& position =
                    receipt->thread_id.empty() ? room.markers.unthreaded : room.markers.threads[receipt->thread_id];
                position = std::max(position, event->stream_ordering);
            }
        }
        ++result.table_walks;

        auto unsettled = rooms.size();
        auto const settle = [&unsettled](BadgeRoom& room) {
            if (!room.settled)
            {
                room.settled = true;
                --unsettled;
            }
        };
        for (auto& [room_id, room] : rooms)
        {
            room.floor = room.markers.unthreaded;
            // A room read up to its newest event has nothing to count, however large its events are.
            auto const room_rows = store.events.room_in_stream_order(room_id);
            if (room_rows.empty() || (*std::ranges::prev(room_rows.end())).stream_ordering <= room.floor)
            {
                settle(room);
            }
        }

        auto rows_left = row_budget;
        // The stream ordering of the last row visited. Every row above it has been visited; rows equal
        // to it may not all have been (stream_ordering is not unique).
        auto lowest_visited = std::numeric_limits<std::uint64_t>::max();
        for (auto const& row : store.events.in_stream_order() | std::views::reverse)
        {
            if (unsettled == 0U)
            {
                break;
            }
            if (rows_left == 0U)
            {
                result.capped = true;
                break;
            }
            --rows_left;
            lowest_visited = row.stream_ordering;

            auto const found = rooms.find(row.room_id);
            if (found == rooms.end() || found->second.settled)
            {
                continue;
            }
            auto& room = found->second;
            if (!room.start_known && row.stream_ordering > room.floor)
            {
                auto start = classifier.counted_after(row.room_id, room.floor, reads);
                if (reads.refused())
                {
                    // ADR-0904: the bytes are spent. Nothing is known of this row, so nothing at or below it is
                    // counted.
                    result.capped = true;
                    break;
                }
                if (!start.has_value() && room.membership_row_ordering != 0U &&
                    !database::find_current_state_event_id(store, row.room_id, "m.room.member", user_id).has_value())
                {
                    // A room stored without its state, whose join is below the rows the classifier searches: the
                    // membership row names the user's last change, which is no older than the start of the join.
                    start = room.membership_row_ordering;
                }
                if (!start.has_value())
                {
                    settle(room);
                    continue;
                }
                room.start_known = true;
                room.floor = std::max(room.floor, *start);
            }
            if (row.stream_ordering <= room.floor)
            {
                settle(room);
                continue;
            }

            if (row.sender_user_id == user_id)
            {
                // read_markers_for: a non-state event the user sent reads its own thread up to itself.
                // Walking newest first, every such event above a candidate is met before it.
                auto const thread_id = sync::thread_read_by_own_event(store, row, reads);
                if (reads.refused())
                {
                    result.capped = true;
                    break;
                }
                if (thread_id.has_value())
                {
                    auto& position = room.markers.threads[*thread_id];
                    position = std::max(position, row.stream_ordering);
                }
                continue;
            }

            // sync::count_unread_by_thread's filters; thread coverage is applied once the walk has met the events that
            // decide it.
            if (row.status != "accepted")
            {
                continue;
            }
            auto const read = sync::read_in_main_timeline(room.markers, row, reads);
            if (reads.refused())
            {
                result.capped = true;
                break;
            }
            if (read)
            {
                continue;
            }
            auto const visible = classifier.visible(row, reads);
            if (reads.refused())
            {
                result.capped = true;
                break;
            }
            if (!visible)
            {
                continue;
            }
            auto const parsed = reads.parse(row);
            if (!parsed.has_value())
            {
                result.capped = true;
                break;
            }
            auto const* object = std::get_if<canonicaljson::Object>(&parsed.value().storage());
            if (object == nullptr)
            {
                continue;
            }
            auto const outcome = classifier.classify(row.room_id, parsed.value(), reads);
            if (reads.refused() || classifier.evaluation_budget_exhausted())
            {
                // C15: the rule work for this event is spent. This row's outcome is not trusted (a glob that could not
                // be afforded did not match), so it is not counted, and the walk ends here with a lower bound.
                result.capped = true;
                break;
            }
            if (!outcome.notify)
            {
                continue;
            }
            auto const thread_id = sync::event_thread_id(store, *object, reads);
            if (!thread_id.has_value())
            {
                // Not known to be unread: in the wrong thread it could be counted although the user has read it.
                result.capped = true;
                break;
            }
            auto thread = room.candidates.find(*thread_id);
            if (thread == room.candidates.end())
            {
                thread = room.candidates.try_emplace(std::string{*thread_id}).first;
            }
            thread->second.push_back(row.stream_ordering);
        }
        result.counted_above = result.capped ? lowest_visited : 0U;
        result.rows_visited = row_budget - rows_left;
        result.table_walks += classifier.table_walks();

        auto total = std::uint64_t{0U};
        for (auto const& [room_id, room] : rooms)
        {
            // An unsettled room in a capped walk knows only the rows above `lowest_visited`: its own
            // events there are all known, so counting only candidates above it never counts an event
            // /sync would not. Otherwise the room is exact.
            auto const partial = result.capped && !room.settled;
            for (auto const& [thread_id, orderings] : room.candidates)
            {
                total += static_cast<std::uint64_t>(std::ranges::count_if(orderings, [&](std::uint64_t ordering) {
                    // Strictly above: a row at `lowest_visited` may share its ordering with an unvisited row.
                    return (!partial || ordering > lowest_visited) && !room.markers.covers(ordering, thread_id);
                }));
            }
        }
        result.unread = static_cast<std::uint32_t>(std::min<std::uint64_t>(total, push_badge_unread_cap));
        return result;
    }

} // namespace

auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id, push::PushRuleset const& ruleset,
                      std::uint64_t row_budget) -> PushBadgeCount
{
    auto budget = PushBadgeBudget{};
    return count_push_badge(runtime, user_id, ruleset, row_budget, budget.glob, budget.reads);
}

auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id, push::PushRuleset const& ruleset,
                      std::uint64_t row_budget, push::PushEvaluationBudget& glob, sync::EventReadBudget& reads)
    -> PushBadgeCount
{
    auto classifier = PushRuleUnreadClassifier{runtime.database.persistent_store, user_id, ruleset};
    classifier.use_evaluation_budget(glob);
    return count_with(runtime, user_id, classifier, row_budget, reads);
}

auto count_push_badge(HomeserverRuntime const& runtime, std::string_view user_id, push::PushRuleset const& ruleset,
                      PushBadgeBudget& budget) -> std::optional<PushBadgeCount>
{
    return count_within(runtime, user_id, ruleset, budget);
}

auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                             PushRecipientRules const& rules, PushBadgeBudget& budget) -> std::optional<std::uint32_t>
{
    auto const count = count_within(runtime, user_id, rules, budget);
    return count.has_value() ? std::optional<std::uint32_t>{count->unread} : std::nullopt;
}

auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                             push::PushRuleset const& ruleset, PushBadgeBudget& budget) -> std::optional<std::uint32_t>
{
    auto const count = count_push_badge(runtime, user_id, ruleset, budget);
    return count.has_value() ? std::optional<std::uint32_t>{count->unread} : std::nullopt;
}

auto push_badge_unread_count(HomeserverRuntime const& runtime, std::string_view user_id,
                             push::PushRuleset const& ruleset) -> std::uint32_t
{
    return count_push_badge(runtime, user_id, ruleset).unread;
}

} // namespace merovingian::homeserver
