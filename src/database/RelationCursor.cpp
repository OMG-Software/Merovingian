// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RelationCursor.hpp"

#include <algorithm>
#include <utility>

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
    // Its stream ordering, then its position: rows with an equal ordering come in the order they were added.
    auto nearest_place = std::pair{std::uint64_t{0U}, std::size_t{0U}};
    for (auto& list : m_left)
    {
        if (list.empty())
        {
            continue;
        }
        auto const position = m_oldest_first ? list.front() : list.back();
        auto const place = std::pair{m_rows[position].stream_ordering, position};
        if (nearest == nullptr || (m_oldest_first ? place < nearest_place : place > nearest_place))
        {
            nearest = &list;
            nearest_place = place;
        }
    }
    if (nearest == nullptr)
    {
        return nullptr;
    }
    *nearest = m_oldest_first ? nearest->subspan(1U) : nearest->first(nearest->size() - 1U);
    return &m_rows[nearest_place.second];
}

} // namespace merovingian::database
