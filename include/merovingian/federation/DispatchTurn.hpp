// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

namespace merovingian::federation
{

// The classes of queued transactions, in the order they go while none of them has waited long (ADR-0720, ADR-0891).
enum class DispatchTurn : std::uint8_t
{
    proven,     // the destination answered last time
    answered,   // it has answered before: a retry, or an invite to it
    untried,    // it never answered, and this is the first try
    unanswered, // it never answered, and this is a retry
    slow,       // it answers, but slowly (C20): it must not keep every thread busy while others wait
};

inline constexpr auto dispatch_turn_count = std::size_t{5U};

} // namespace merovingian::federation
