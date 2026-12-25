// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/sync/RoomListResult.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace merovingian::sync
{

// The window of each list in a sliding sync response: the room IDs it held, in their order. Each room ID is stored
// once, and a window is a row of 32-bit places in that record, so a connection with many lists over many rooms keeps
// the rooms once and four bytes for each place (ADR-0975).
class SlidingSyncWindows final
{
public:
    SlidingSyncWindows() = default;

    // The windows of `results`, by list name.
    explicit SlidingSyncWindows(std::map<std::string, RoomListResult> const& results);

    [[nodiscard]] auto contains(std::string const& list_name) const -> bool;

    // The window of a list, empty for a list that is not held.
    [[nodiscard]] auto rooms_of(std::string const& list_name) const -> std::vector<std::string>;

    // What this keeps in memory (ADR-0663, ADR-0975).
    [[nodiscard]] auto retained_bytes() const noexcept -> std::uint64_t;

private:
    std::vector<std::string> m_rooms{};
    std::map<std::string, std::vector<std::uint32_t>> m_places{};
};

} // namespace merovingian::sync
