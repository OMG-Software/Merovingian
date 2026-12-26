// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::homeserver
{

// How store_received_event ended (ADR-0952).
enum class ReceivedEventOutcome : std::uint8_t
{
    // The event and all of its bookkeeping are stored.
    stored,
    // The store does not take this event. Nothing was written.
    refused,
    // The database did not commit. Nothing was written, and another try may succeed.
    not_committed,
};

} // namespace merovingian::homeserver
