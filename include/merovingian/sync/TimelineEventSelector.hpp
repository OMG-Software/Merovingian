// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/PreparedRoomEventFilter.hpp"
#include "merovingian/sync/RoomFilter.hpp"

#include <optional>
#include <string>
#include <unordered_set>

namespace merovingian::sync
{

// Whether an event of a room's timeline is for this user: the request's RoomEventFilter, the user's ignore list and
// Room History Visibility, in that order (ADR-0977). The sender chose the size of the event, so each parse is charged
// to the request's budget before it is made. An event is parsed only when the filter names types or `contains_url`, or
// when its sender is ignored and its text has a `state_key`: state events of an ignored user are still sent.
//
// One request, or one walk of it, owns one. What it borrows must outlive it. It is not thread-safe.
class TimelineEventSelector final
{
public:
    enum class Verdict
    {
        shown,
        withheld,
        // The budget refused a read, so the walk must stop before this event: it is neither shown nor withheld.
        unread,
    };

    TimelineEventSelector(RoomFilter const& filter, std::unordered_set<std::string> const& ignored_senders,
                          HistoryVisibility& visibility, EventReadBudget& reads);

    [[nodiscard]] auto judge(database::PersistentEvent const& event) -> Verdict;
    // The filter alone, for the event that ended the user's own stay in the room, which is theirs to see.
    [[nodiscard]] auto judge_own_leave(database::PersistentEvent const& event) -> Verdict;

private:
    // The filter, and with `apply_ignored` the ignore list.
    [[nodiscard]] auto passes_lists(database::PersistentEvent const& event, bool apply_ignored) -> Verdict;

    PreparedRoomEventFilter m_filter;
    bool m_names_types;
    std::optional<bool> m_contains_url;
    std::unordered_set<std::string> const& m_ignored;
    HistoryVisibility& m_visibility;
    EventReadBudget& m_reads;
};

} // namespace merovingian::sync
