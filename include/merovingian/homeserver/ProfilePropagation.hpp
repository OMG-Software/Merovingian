// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>

namespace merovingian::homeserver
{

// What the "profile-propagation" job still owes the rooms of one user (ADR-0353, ADR-0980).
struct ProfilePropagation final
{
    // The index in database.rooms to resume from.
    std::size_t next_room{0U};
    // Whether the user's m.presence update is owed too: the request that changed the profile sent nothing itself.
    bool presence_owed{false};
};

} // namespace merovingian::homeserver
