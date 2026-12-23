// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::homeserver
{

// When the signing keys of an event in a send_join answer are asked for, first to last (ADR-0927). What comes late may
// not be reached before the join's deadline, and an event without its key is left out of the room.
enum class JoinKeyTurn : std::uint8_t
{
    // Without these the join is refused, or the room is stored with rules it does not have.
    needed_by_the_join,
    // State with an empty state key: encryption, server ACL, history visibility and the like.
    room_settings,
    // What a setting names through `auth_events`. It counts only if these do.
    behind_room_settings,
    // State any member may be allowed to set under a key of its own.
    other_state,
    members_and_history,
};

} // namespace merovingian::homeserver
