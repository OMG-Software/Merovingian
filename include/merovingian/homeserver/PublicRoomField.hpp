// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

namespace merovingian::homeserver
{

// The texts from a room's state that its directory entry is made from. Each is one member of the content of one state
// event with an empty state key; PublicRoomSummaryCache.cpp says which.
enum class PublicRoomField : std::uint8_t
{
    room_type,
    name,
    topic,
    canonical_alias,
    join_rule,
    history_visibility,
    guest_access,
    avatar_url,
    // These two are not in a directory entry; a room summary shows them.
    room_version,
    encryption,
};

inline constexpr auto public_room_field_count = static_cast<std::size_t>(PublicRoomField::encryption) + 1U;

} // namespace merovingian::homeserver
