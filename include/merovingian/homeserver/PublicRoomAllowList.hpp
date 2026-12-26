// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace merovingian::homeserver
{

// The rooms that the `allow` list of a room's join rule names, and the event they were read from.
struct PublicRoomAllowList final
{
    // As in PublicRoomText.
    std::string event_id{};
    std::array<std::uint64_t, 2U> event_digest{};
    // In the order of the list, with its repeats.
    std::vector<std::string> room_ids{};
    // How many of them the first `max_restricted_join_conditions` entries name: a join is judged by those (ADR-0185).
    std::size_t judged{0U};
};

} // namespace merovingian::homeserver
