// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>

namespace merovingian::federation
{

// Which other server made this one look for a signing key, and so whose share of the lookups it uses (ADR-0966).
struct KeyLookupCause final
{
    enum class Kind : std::uint8_t
    {
        address,  // a request from a network address, whose budget it uses
        recovery, // the recovery of missing PDU history that `server` delivers (ADR-0949)
        server,   // something else that `server` sent or was asked for: an event that a worker relayed, say
    };

    Kind kind{Kind::address};
    // Empty for an address, and when main could not tell which server it was.
    std::string server{};
    // The registered domain of the server: what the share belongs to, because names under one are free.
    std::string domain{};
};

} // namespace merovingian::federation
