// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/KeyResolutionAskers.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <string>

namespace merovingian::federation
{

// Per-source-IP window for pre-authentication remote-key resolution.
struct KeyResolutionBucket final
{
    std::string source{};
    std::uint32_t resolutions_seen{0U};
    std::chrono::steady_clock::time_point window_start{};
    // Of the resolutions seen in this window, those made for recoveries, by the domain that delivers the history. No
    // more entries than resolutions, because each has at least one.
    std::map<std::string, std::uint32_t> by_deliverer{};
    // The domains that asked in this window and in the one directly before it.
    KeyResolutionAskers askers{};
    KeyResolutionAskers askers_before{};
    // Of the resolutions seen, those that a server caused outside a recovery (KeyLookupCause::Kind::server), by its
    // domain, and their sum (ADR-0966). No more entries than resolutions.
    std::map<std::string, std::uint32_t> by_causing_domain{};
    std::uint32_t caused_by_servers{0U};
};

} // namespace merovingian::federation
