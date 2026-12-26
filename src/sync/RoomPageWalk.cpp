// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/RoomPageWalk.hpp"

#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RoomFilter.hpp"

namespace merovingian::sync
{

RoomPageWalk::RoomPageWalk(RoomFilter const& filter, std::unordered_set<std::string> const& ignored_senders,
                           HistoryVisibility& visibility, std::size_t rows, std::size_t bytes)
    : m_reads{bytes, rows}
    , m_selector{filter, ignored_senders, visibility, m_reads}
{
}

auto RoomPageWalk::judge(database::PersistentEvent const& event) -> TimelineEventSelector::Verdict
{
    using enum TimelineEventSelector::Verdict;
    // ADR-0064 phase B2: a rejected or soft-failed event is never relayed to clients.
    if (event.status == "rejected" || event.status == "soft_failed")
    {
        return withheld;
    }
    auto const verdict = m_selector.judge(event);
    // The answer parses the event again and holds it.
    return verdict == shown && !m_reads.spend_parse(event.json.size()) ? unread : verdict;
}

auto RoomPageWalk::examine(database::PersistentEvent const& event) -> std::optional<bool>
{
    m_ended = m_ended || m_reads.refused() || !m_reads.spend_row();
    if (m_ended)
    {
        return std::nullopt;
    }
    auto const verdict = judge(event);
    if (verdict == TimelineEventSelector::Verdict::unread && m_last_examined.has_value())
    {
        m_ended = true;
        return std::nullopt;
    }
    m_last_examined = event.stream_ordering;
    return verdict == TimelineEventSelector::Verdict::shown;
}

auto RoomPageWalk::ended() const noexcept -> bool
{
    return m_ended;
}

auto RoomPageWalk::last_examined() const noexcept -> std::optional<std::uint64_t>
{
    return m_last_examined;
}

auto RoomPageWalk::bytes_spent() const noexcept -> std::size_t
{
    return m_reads.bytes_spent();
}

} // namespace merovingian::sync
