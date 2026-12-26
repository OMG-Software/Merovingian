// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/TimelineEventSelector.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>

namespace merovingian::sync
{

class HistoryVisibility;
struct RoomFilter;

// The event JSON one page of a room's history may parse under runtime.mutex, to choose its events and to return them
// (ADR-0977): the amount GET /notifications has (ADR-0923). It takes about 40 ms.
inline constexpr std::size_t room_page_event_bytes{2U * 1024U * 1024U};

// One walk along a room's rows that fills a page: GET /messages, a side of GET /context, GET /initialSync. It ends when
// it has looked at `rows` rows or parsed `bytes` of JSON, and the page's token then names last_examined(), from where
// the next page goes on.
//
// The first row of a walk is always dealt with: one that a whole budget cannot pay for is passed over, not shown.
// Otherwise each page would end where it began, and paging would never get further.
class RoomPageWalk final
{
public:
    RoomPageWalk(RoomFilter const& filter, std::unordered_set<std::string> const& ignored_senders,
                 HistoryVisibility& visibility, std::size_t rows, std::size_t bytes = room_page_event_bytes);
    RoomPageWalk(RoomPageWalk const&) = delete;
    RoomPageWalk(RoomPageWalk&&) = delete;
    auto operator=(RoomPageWalk const&) -> RoomPageWalk& = delete;
    auto operator=(RoomPageWalk&&) -> RoomPageWalk& = delete;
    ~RoomPageWalk() = default;

    // Whether the page shows `event`, which is then charged for once more, for the answer. nullopt when the walk ends
    // before it: it belongs to the next page.
    [[nodiscard]] auto examine(database::PersistentEvent const& event) -> std::optional<bool>;

    // True once examine() has answered nullopt.
    [[nodiscard]] auto ended() const noexcept -> bool;
    // The stream ordering of the last row dealt with; nullopt before the first.
    [[nodiscard]] auto last_examined() const noexcept -> std::optional<std::uint64_t>;
    // Bytes charged: a test proves the bound by count, not by time.
    [[nodiscard]] auto bytes_spent() const noexcept -> std::size_t;

private:
    [[nodiscard]] auto judge(database::PersistentEvent const& event) -> TimelineEventSelector::Verdict;

    // The selector borrows the budget, so this cannot move.
    EventReadBudget m_reads;
    TimelineEventSelector m_selector;
    std::optional<std::uint64_t> m_last_examined{};
    bool m_ended{false};
};

} // namespace merovingian::sync
