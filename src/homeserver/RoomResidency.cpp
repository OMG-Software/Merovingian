// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/RoomResidency.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"

namespace merovingian::homeserver
{

auto room_state_is_current(database::PersistentStore const& store, std::string_view room_id,
                           std::string_view local_server) -> bool
{
    if (!stored_room_version(store, room_id).has_value())
    {
        return false;
    }
    auto joined = false;
    database::for_each_room_membership_row(store, room_id, [&](database::PersistentMembership const& membership) {
        joined = joined ||
                 (membership.membership == "join" && auth::user_id_server_name(membership.user_id) == local_server);
    });
    return joined;
}

} // namespace merovingian::homeserver
