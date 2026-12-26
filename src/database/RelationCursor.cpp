// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RelationCursor.hpp"

#include <algorithm>

namespace merovingian::database
{

RelationCursor::RelationCursor(std::span<PersistentEvent const> rows, Lists lists, bool oldest_first,
                               std::optional<std::uint64_t> from) noexcept
    : m_rows{rows}
    , m_left{lists}
    , m_oldest_first{oldest_first}
{
    if (!from.has_value())
    {
        return;
    }
    for (auto& list : m_left)
    {
        auto const start = std::ranges::partition_point(list, [&](std::size_t position) {
            auto const ordering = m_rows[position].stream_ordering;
            return m_oldest_first ? ordering < *from : ordering <= *from;
        });
        auto const before = static_cast<std::size_t>(start - list.begin());
        list = m_oldest_first ? list.subspan(before) : list.first(before);
    }
}

auto RelationCursor::next() noexcept -> PersistentEvent const*
{
    std::span<std::size_t const>* nearest = nullptr;
    PersistentEvent const* row = nullptr;
    for (auto& list : m_left)
    {
        if (list.empty())
        {
            continue;
        }
        auto const& candidate = m_rows[m_oldest_first ? list.front() : list.back()];
        if (row == nullptr || (m_oldest_first ? candidate.stream_ordering < row->stream_ordering
                                              : candidate.stream_ordering > row->stream_ordering))
        {
            nearest = &list;
            row = &candidate;
        }
    }
    if (nearest != nullptr)
    {
        *nearest = m_oldest_first ? nearest->subspan(1U) : nearest->first(nearest->size() - 1U);
    }
    return row;
}

} // namespace merovingian::database
