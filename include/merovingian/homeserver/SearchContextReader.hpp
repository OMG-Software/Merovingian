// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/PreparedRoomEventFilter.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace merovingian::homeserver
{

// What the context walks of all results of one POST /search may read between them (ADR-0922). A page of 100 results
// with the most context a default configuration allows, 100 events on each side, returns 20,000 rows, so the rows leave
// room for as many again that the filter or the history visibility takes out. The bytes hold a page of 100 results with
// the default context (5 on each side) of 2 KB events, and take about 70 ms to parse.
inline constexpr std::size_t search_context_rows{40000U};
inline constexpr std::size_t search_context_bytes{4U * 1024U * 1024U};

// Finds the context of the results of one POST /search: the events next to a match that the request's filter, the
// caller's ignore list and the history visibility let through. It charges every row it looks at, every event it parses
// and every event it returns to one EventReadBudget for the whole request, and it judges each event once, however many
// matches have it as a neighbour. When the budget ends, the walk stops and its token says where the client goes on.
//
// Use it within one request with runtime.mutex held; what it is given must outlive it.
class SearchContextReader final
{
public:
    // The events on one side of a match, nearest first.
    struct Side final
    {
        std::vector<std::reference_wrapper<database::PersistentEvent const>> events{};
        // Where GET /messages goes on in the same direction: the stream ordering of the last event returned, or of the
        // last row looked at when the budget ended the walk. The match's own when neither exists.
        std::uint64_t token{0U};
    };

    SearchContextReader(sync::PreparedRoomEventFilter const& filter, std::unordered_set<std::string> const& ignored,
                        sync::HistoryVisibility& visibility, std::size_t rows = search_context_rows,
                        std::size_t bytes = search_context_bytes);

    // At most `limit` events before, or after, the match at `position` of its room's `timeline` (SearchRoomIndex).
    [[nodiscard]] auto before(std::span<database::PersistentEvent const* const> timeline, std::size_t position,
                              std::size_t limit) -> Side;
    [[nodiscard]] auto after(std::span<database::PersistentEvent const* const> timeline, std::size_t position,
                             std::size_t limit) -> Side;

    // Rows looked at, events judged and bytes charged so far: a test proves the bound by count, not by time.
    [[nodiscard]] auto rows_examined() const noexcept -> std::size_t;
    [[nodiscard]] auto events_judged() const noexcept -> std::size_t;
    [[nodiscard]] auto bytes_spent() const noexcept -> std::size_t;

private:
    enum class Verdict : std::uint8_t
    {
        shown,
        withheld,
        // The budget could not pay for the answer.
        unread,
    };

    // Adds `row` to `side` when it is shown. False when the budget ended before the row was dealt with.
    [[nodiscard]] auto take(database::PersistentEvent const& row, Side& side) -> bool;
    [[nodiscard]] auto verdict_on(database::PersistentEvent const& row) -> Verdict;
    [[nodiscard]] auto judge(database::PersistentEvent const& row) -> Verdict;

    sync::PreparedRoomEventFilter const& m_filter;
    std::unordered_set<std::string> const& m_ignored;
    sync::HistoryVisibility& m_visibility;
    sync::EventReadBudget m_reads;
    std::unordered_map<database::PersistentEvent const*, Verdict> m_verdicts{};
    std::size_t m_rows_examined{0U};
};

} // namespace merovingian::homeserver
