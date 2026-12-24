// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/homeserver/JoinKeyTurn.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <map>
#include <string>
#include <vector>

namespace merovingian::homeserver
{

// The settings in `state` that protect what is said in a room: its encryption, its server ACL and its history
// visibility. Each type that is there, with the server of the member who set it (empty when that cannot be read).
//
// A room stored without one of them is open where its members closed it, and nobody is told. So a join is refused when
// the answer held one and the checks did not keep it (ADR-0942).
[[nodiscard]] auto protecting_settings(canonicaljson::Array const& state) -> std::map<std::string, std::string>;

// When the keys of each event of a send_join answer are to be asked for (ADR-0927): one turn for each event of `state`,
// then one for each of `auth_chain`.
//
// The join needs what `authorize_send_join_answer` needs to accept it: the events `join_event` names in `auth_events`,
// and the `m.room.create` of `state`. Also the `protecting_settings`, for want of which it is refused as well. Also the
// power levels, the join rules and the joining user's own membership in `state`, without which the room would be stored
// with rules it does not have. And everything these name through `auth_events`, because an event counts only if all it
// names do. For the same reason what a room setting names comes before the rest.
//
// Nothing in the answer has been verified yet. An ID that is not in the answer is ignored, every copy of an ID gets the
// same turn, and no event is followed more than twice, so a cycle would end. The cost is n log n in the size of the
// answer, whatever its events name.
[[nodiscard]] auto send_join_key_turns(canonicaljson::Array const& state, canonicaljson::Array const& auth_chain,
                                       canonicaljson::Value const& join_event, rooms::RoomVersionPolicy const& policy)
    -> std::vector<JoinKeyTurn>;

} // namespace merovingian::homeserver
