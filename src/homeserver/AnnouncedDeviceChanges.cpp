// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/AnnouncedDeviceChanges.hpp"

#include "merovingian/crypto/GenericHash.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::homeserver
{

auto AnnouncedDeviceChanges::is_repeat(std::string_view user_id, std::string_view subject,
                                       std::string_view content) const -> bool
{
    auto const found = m_announced.find({std::string{user_id}, std::string{subject}});
    if (found == m_announced.end())
    {
        return false;
    }
    auto const digest = crypto::hash_bytes_to_hex(content);
    return digest.has_value() && found->second == *digest;
}

auto AnnouncedDeviceChanges::note(std::string_view user_id, std::string_view subject, std::string_view content) -> void
{
    auto digest = crypto::hash_bytes_to_hex(content);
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
