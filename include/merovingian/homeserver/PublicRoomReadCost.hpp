// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::homeserver
{

// What it costs to read texts of a room for the directory (ADR-0981). The bytes alone do not say it: an event of
// 64 KiB takes some 30 times longer to parse as thousands of small members than as one string.
struct PublicRoomReadCost final
{
    std::uint64_t bytes{0U};
    std::uint64_t values{0U};
};

} // namespace merovingian::homeserver
