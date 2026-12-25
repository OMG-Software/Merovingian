// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/AnnouncedDeviceChanges.hpp"

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

auto AnnouncedDeviceChanges::is_repeat(std::string_view user_id, std::string_view subject,
                                       std::string_view content) const -> bool
{
    auto const found = m_announced.find({std::string{user_id}, std::string{subject}});
    return found != m_announced.end() && found->second == std::hash<std::string_view>{}(content);
}

auto AnnouncedDeviceChanges::note(std::string_view user_id, std::string_view subject, std::string_view content) -> void
{
    m_announced.insert_or_assign({std::string{user_id}, std::string{subject}}, std::hash<std::string_view>{}(content));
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
