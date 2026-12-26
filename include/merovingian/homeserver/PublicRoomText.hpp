// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace merovingian::homeserver
{

// What PublicRoomSummaryCache keeps of one state event: a short text itself, and of a long one only its place in the
// event, so that no room takes much of the cache.
struct PublicRoomText final
{
    // The event the text was read from, and a digest of its JSON then: a redaction, or the whole copy of an event held
    // redacted, changes the JSON under the same ID. Empty when the room has no such state.
    std::string event_id{};
    std::array<std::uint64_t, 2U> event_digest{};
    // False when the content has no such string.
    bool present{false};
    std::string text{};
    // The JSON string of a long text, quotes included. 0 bytes when `text` holds it.
    std::size_t token_offset{0U};
    std::size_t token_bytes{0U};
};

} // namespace merovingian::homeserver
