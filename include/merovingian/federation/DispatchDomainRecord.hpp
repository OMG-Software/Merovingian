// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

namespace merovingian::federation
{

// What the destinations of one domain (destination_domain) hold of the dispatch queue between them (ADR-0891).
struct DispatchDomainRecord final
{
    std::size_t slots{0U};
    // Those of them that count against the share of the destinations that are not proven.
    std::size_t limited_slots{0U};
    // When a transaction to one of them last went.
    std::uint64_t last_turn_ms{0U};
};

} // namespace merovingian::federation
