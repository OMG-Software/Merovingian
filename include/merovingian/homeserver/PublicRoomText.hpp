// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string>

namespace merovingian::homeserver
{

// What PublicRoomSummaryCache keeps of one state event: a short text itself, and of a long one only its place in the
// event, so that no room takes much of the cache.
struct PublicRoomText final
{
    // The event the text was read from, and the size of its JSON then. A redaction keeps the ID and makes the JSON
    // smaller. Empty when the room has no such state.
    std::string event_id{};
    std::size_t event_bytes{0U};
    // False when the content has no such string.
    bool present{false};
    std::string text{};
    // The JSON string of a long text, quotes included. 0 bytes when `text` holds it.
    std::size_t token_offset{0U};
    std::size_t token_bytes{0U};
};

} // namespace merovingian::homeserver
