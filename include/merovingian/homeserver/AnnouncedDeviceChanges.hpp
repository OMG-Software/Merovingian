// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::homeserver
{

// The last device keys, signatures and names of local users that were announced to everybody who tracks them, so that a
// request which stores what is stored already need not announce it again (ADR-0962).
//
// "Stored" alone does not say that. The announcement follows the commit, and when it fails the client is told to send
// the same request again (ADR-0319), which must then announce. So a caller asks `is_repeat` as well as the store, and
// calls `note` only after everybody was told. A restart forgets all of it, which costs one more announcement each.
//
// Not thread-safe: the runtime lock serialises access. Bounded: at most `max_entries`.
class AnnouncedDeviceChanges final
{
public:
    static constexpr auto max_entries = std::size_t{4096U};

    // Whether `content` is what was announced last as `subject` of `user_id`. `subject` names one thing that is
    // replaced as a whole, such as the keys of one device.
    [[nodiscard]] auto is_repeat(std::string_view user_id, std::string_view subject, std::string_view content) const
        -> bool;

    auto note(std::string_view user_id, std::string_view subject, std::string_view content) -> void;

    [[nodiscard]] auto entries() const noexcept -> std::size_t;

private:
    // User and subject, with the BLAKE2b digest of the content: the user chooses the content, so two that share a
    // weaker hash could be made, and the second would never be announced.
    std::map<std::pair<std::string, std::string>, std::string> m_announced{};
};

} // namespace merovingian::homeserver
