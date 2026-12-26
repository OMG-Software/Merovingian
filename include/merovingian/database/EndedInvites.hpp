// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace merovingian::database
{

// The room and the user of a stored invite.
using InviteKey = std::pair<std::string, std::string>;

// Stored invites that end (ADR-0965): on their own, or in the transaction that stores the invite they make room for.
struct EndedInvites final
{
    // Their users have left afterwards: membership `leave` at `stream_ordering`, which /sync reports.
    std::vector<InviteKey> left{};
    // Only the record goes: the room's own state says that the user is invited.
    std::vector<InviteKey> records_only{};
    std::uint64_t stream_ordering{0U};
};

} // namespace merovingian::database
