// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/homeserver/ReceivedEventOutcome.hpp"

#include <vector>

namespace merovingian::homeserver
{

// What store_received_event did.
struct StoredReceivedEvent final
{
    ReceivedEventOutcome outcome{ReceivedEventOutcome::refused};
    // Membership rows that the room's new current state corrected, already stored (ADR-0615), beyond the event's own.
    // The caller applies each to the live roster.
    std::vector<database::MembershipProjection> membership_changes{};

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return outcome == ReceivedEventOutcome::stored;
    }
};

} // namespace merovingian::homeserver
