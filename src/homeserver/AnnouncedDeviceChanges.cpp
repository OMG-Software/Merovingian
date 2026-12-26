// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/AnnouncedDeviceChanges.hpp"

#include "merovingian/crypto/GenericHash.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // Absent when it cannot be made. An audience is a digest, so it always has the same length and the two parts of
    // the hashed text cannot be shifted against each other.
    [[nodiscard]] auto digest_of(std::string_view audience, std::string_view content) -> std::optional<std::string>
    {
        if (audience.empty())
        {
            return std::nullopt;
        }
        auto text = std::string{audience};
        text += content;
        return crypto::hash_bytes_to_hex(text);
    }

} // namespace

auto AnnouncedDeviceChanges::audience_of(std::vector<std::string> servers) -> std::string
{
    std::ranges::sort(servers);
    auto text = std::string{};
    for (auto const& server : servers)
    {
        // No server name holds a line break.
        text += server;
        text += '\n';
    }
    return crypto::hash_bytes_to_hex(text).value_or(std::string{});
}

auto AnnouncedDeviceChanges::is_repeat(std::string_view user_id, std::string_view subject, std::string_view content,
                                       std::string_view audience) const -> bool
{
    auto const found = m_announced.find({std::string{user_id}, std::string{subject}});
    if (found == m_announced.end())
    {
        return false;
    }
    auto const digest = digest_of(audience, content);
    return digest.has_value() && found->second == *digest;
}

auto AnnouncedDeviceChanges::note(std::string_view user_id, std::string_view subject, std::string_view content,
                                  std::string_view audience) -> void
{
    auto digest = digest_of(audience, content);
    if (!digest.has_value())
    {
        // Not known to be a repeat, so it is announced again. What was announced before it is no longer the last.
        m_announced.erase({std::string{user_id}, std::string{subject}});
        return;
    }
    m_announced.insert_or_assign({std::string{user_id}, std::string{subject}}, std::move(*digest));
    if (m_announced.size() > max_entries)
    {
        // Any but the new one. What is forgotten is announced once more when it is repeated.
        auto victim = m_announced.begin();
        if (victim->first.first == user_id && victim->first.second == subject)
        {
            ++victim;
        }
        m_announced.erase(victim);
    }
}

auto AnnouncedDeviceChanges::entries() const noexcept -> std::size_t
{
    return m_announced.size();
}

} // namespace merovingian::homeserver
