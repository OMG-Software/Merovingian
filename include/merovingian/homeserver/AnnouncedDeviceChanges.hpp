// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

// The last device keys, signatures and names of local users that were announced to everybody who tracks them, so that a
// request which stores what is stored already need not announce it again (ADR-0962).
//
// "Stored" alone does not say that. The announcement follows the commit, and when it fails the client is told to send
// the same request again (ADR-0319), which must then announce. So a caller asks `is_repeat` as well as the store, and
// calls `note` only after everybody was told. A restart forgets all of it, which costs one more announcement each.
//
// "Everybody" is the servers that share a room with the user at that time. A server that comes later is told by the
// join, but the outbound queue may refuse that. So a change is a repeat only while the servers are the same ones: both
// functions take their `audience`, made by `audience_of`.
//
// Not thread-safe: the runtime lock serialises access. Bounded: at most `max_entries`.
class AnnouncedDeviceChanges final
{
public:
    static constexpr auto max_entries = std::size_t{4096U};

    // One short text for a set of servers, whatever their order. Empty when libsodium fails: then nothing is a repeat.
    [[nodiscard]] static auto audience_of(std::vector<std::string> servers) -> std::string;

    // Whether `content` is what was announced last as `subject` of `user_id`, and to this audience. `subject` names one
    // thing that is replaced as a whole, such as the keys of one device.
    [[nodiscard]] auto is_repeat(std::string_view user_id, std::string_view subject, std::string_view content,
                                 std::string_view audience) const -> bool;

    auto note(std::string_view user_id, std::string_view subject, std::string_view content, std::string_view audience)
        -> void;

    [[nodiscard]] auto entries() const noexcept -> std::size_t;

private:
    // User and subject, with the BLAKE2b digest of the audience and the content: the user chooses the content, so two
    // that share a weaker hash could be made, and the second would never be announced.
    std::map<std::pair<std::string, std::string>, std::string> m_announced{};
};

} // namespace merovingian::homeserver
