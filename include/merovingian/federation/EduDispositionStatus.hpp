// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::federation
{

enum class EduDispositionStatus : std::uint8_t
{
    accepted,
    rejected_invalid,
    dropped_unknown_type,
    // This server cannot take it now, for want of memory or because main is at its in-flight cap (ADR-0910). The
    // transaction is answered 503, so the sender tries again.
    memory_unavailable,
    // The origin has used up what it may ask for in this time (ADR-0961). The transaction is answered 429, so the
    // sender waits and tries again.
    rate_limited,
};

} // namespace merovingian::federation
