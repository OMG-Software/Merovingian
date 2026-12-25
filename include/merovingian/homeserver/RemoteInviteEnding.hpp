// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"

#include <vector>

namespace merovingian::homeserver
{

// Ends stored invites of other servers without asking those servers (ADR-0965): to make room for another invite, or
// because the invited account was closed. The user has left each room afterwards, and the next /sync says so. Where
// this server is in the room and the room's own state says that the user is invited, by this invite or another, only
// the stored copy goes: only an event could end that. False if nothing could be written. Call with `runtime.mutex`
// held.
[[nodiscard]] auto end_remote_invites(HomeserverRuntime& runtime, std::vector<database::InviteKey> const& invites)
    -> bool;

} // namespace merovingian::homeserver
