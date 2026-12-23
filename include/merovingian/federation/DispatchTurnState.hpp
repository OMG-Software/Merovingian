// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::federation
{

// What the dispatch worker remembers of the turns of one class of transactions (ADR-0891).
struct DispatchTurnState final
{
    std::uint64_t last_ms{0U};
    // Whether the next one is the domain that has waited longest, or the destination that answered most recently.
    bool longest_wait_next{false};
};

} // namespace merovingian::federation
