// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace merovingian::homeserver
{

// All that the client form of one stored event is made of, copied from the store so that the JSON can be read and
// written without `runtime.mutex` (ADR-0936).
struct StoredClientEvent final
{
    std::string event_id{};
    std::string room_id{};
    std::string json{};
    std::string replaces_state{};
    // The redaction applied to the event, both empty when there is none.
    std::string redaction_event_id{};
    std::string redaction_json{};
    // How long the event stays sticky (MSC4354), nullopt when it is not.
    std::optional<std::int64_t> sticky_remaining_ms{};
};

} // namespace merovingian::homeserver
