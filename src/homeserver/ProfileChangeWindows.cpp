// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/ProfileChangeWindows.hpp"

namespace merovingian::homeserver
{

auto ProfileChangeWindows::note_change(std::string_view user, std::int64_t now_ms) -> bool
{
    close_ended(now_ms);
    if (m_waiting_users.contains(user))
    {
        return false; // sent with the change that waits, also when its window has ended and the job has not run yet
    }
    auto found = m_windows.find(user);
    if (found == m_windows.end())
    {
        found = m_windows.try_emplace(std::string{user}, Window{now_ms + window_ms, 0U}).first;
        m_open.emplace(found->second.ends_at_ms, found->first);
    }
    auto& window = found->second;
    if (window.changes < changes_per_window)
    {
        ++window.changes;
        return true;
    }
    m_waiting_users.insert(found->first);
    m_waiting.emplace(window.ends_at_ms, found->first);
    return false;
}

auto ProfileChangeWindows::take_due(std::int64_t now_ms) -> std::vector<std::string>
{
    close_ended(now_ms);
    auto due = std::vector<std::string>{};
    while (!m_waiting.empty() && m_waiting.begin()->first <= now_ms)
    {
        m_waiting_users.erase(m_waiting.begin()->second);
        due.push_back(m_waiting.begin()->second);
        m_waiting.erase(m_waiting.begin());
    }
    return due;
}

auto ProfileChangeWindows::next_due_ms() const -> std::optional<std::int64_t>
{
    return m_waiting.empty() ? std::nullopt : std::optional{m_waiting.begin()->first};
}

auto ProfileChangeWindows::size() const noexcept -> std::size_t
{
    return m_windows.size();
}

auto ProfileChangeWindows::close_ended(std::int64_t now_ms) -> void
{
    while (!m_open.empty() && m_open.begin()->first <= now_ms)
    {
        m_windows.erase(m_open.begin()->second);
        m_open.erase(m_open.begin());
    }
}

} // namespace merovingian::homeserver
