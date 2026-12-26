// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/RelationKind.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace merovingian::database
{

// Gives the rows that relate to one event one at a time, by stream ordering, from a position on; rows with an equal
// one come in the order they were added, whatever their kinds. It copies no list and
// finds its start by binary search, so a reader pays for the rows it takes, however many relate to the event
// (ADR-0990). EventTable::relation_children() makes it. Valid until the table is next changed.
class RelationCursor final
{
public:
    // For each kind, the positions in `rows` of its rows, by ascending stream ordering and then position.
    using Lists = std::array<std::span<std::size_t const>, relation_kind_count>;

    // Without rows.
    RelationCursor() noexcept = default;
    // Oldest first from the first row at or after `from`, or newest first from the last one at or before it.
    RelationCursor(std::span<PersistentEvent const> rows, Lists lists, bool oldest_first,
                   std::optional<std::uint64_t> from) noexcept;

    // The next row, whatever its status or room; nullptr after the last.
    [[nodiscard]] auto next() noexcept -> PersistentEvent const*;

private:
    std::span<PersistentEvent const> m_rows{};
    // What is left of each kind.
    Lists m_left{};
    bool m_oldest_first{true};
};

} // namespace merovingian::database
