// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <cstdint>
#include <string_view>

namespace merovingian::homeserver
{

// What it costs to read state of a room for the directory, a hierarchy or a summary (ADR-0981). The bytes alone do not
// say it: an event of 64 KiB takes some 30 times longer to parse as thousands of small members than as one string.
struct PublicRoomReadCost final
{
    std::uint64_t bytes{0U};
    std::uint64_t values{0U};
};

// What it costs to parse this JSON. The values are the most it can hold: every value but the first follows one of these
// characters, and those inside strings are counted too, which spares telling them apart.
[[nodiscard]] inline auto parse_cost_of(std::string_view json) noexcept -> PublicRoomReadCost
{
    return {json.size(), 1U + static_cast<std::uint64_t>(std::ranges::count_if(json, [](char character) {
                             return character == ',' || character == ':' || character == '[' || character == '{';
                         }))};
}

} // namespace merovingian::homeserver
