// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"

#include <string_view>

namespace merovingian::sync
{

// The user's current `m.room.member` event in the state held of `room_id`, if it is an invite; nullptr otherwise. What
// an invite is judged by and shown from when its stored record has given way to another (ADR-0965): the room's own
// state still says that the user is invited. The pointer is into the store: valid while the caller holds
// `runtime.mutex`.
[[nodiscard]] auto invite_in_room_state(database::PersistentStore const& store, std::string_view room_id,
                                        std::string_view user_id) -> database::PersistentEvent const*;

} // namespace merovingian::sync
