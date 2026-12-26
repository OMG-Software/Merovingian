// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/SlidingSyncConnectionTable.hpp"

#include "merovingian/sync/SlidingSyncConnectionKey.hpp"
#include "merovingian/sync/SlidingSyncStateSize.hpp"

#include <vector>

namespace merovingian::sync
{
namespace
{

    // The state and its key, which the map, the index and the sizes hold.
    [[nodiscard]] auto connection_bytes(std::string_view key, SlidingSyncConnectionState const& state) noexcept
        -> std::uint64_t
    {
        return sliding_sync_state_bytes(state) + 3U * (retained_node_bytes + retained_string_bytes(key));
    }

} // namespace

auto SlidingSyncConnectionTable::touch(std::string const& key, std::chrono::steady_clock::time_point now)
    -> SlidingSyncConnectionState&
{
    auto const [it, inserted] = m_states.try_emplace(key);
    if (!inserted)
    {
        m_by_last_used.erase({it->second.last_used, key});
    }
    it->second.last_used = now;
    m_by_last_used.emplace(now, key);
    if (inserted)
    {
        set_bytes(key, connection_bytes(key, it->second));
    }
    return it->second;
}

auto SlidingSyncConnectionTable::retain(std::string const& key, SlidingSyncLimits const& limits) -> bool
{
    auto const held = m_states.find(key);
    if (held == m_states.end())
    {
        return false;
    }
    auto const bytes = connection_bytes(key, held->second);
    if (bytes > limits.retained_state_bytes_per_user)
    {
        erase(key);
        return false;
    }
    set_bytes(key, bytes);
    auto const user = std::string{sliding_sync_user_prefix_of(key)};
    while (retained_bytes_of(user) > limits.retained_state_bytes_per_user && erase_oldest_of(user, key))
    {
    }
    while (m_total_bytes > limits.retained_state_bytes_total)
    {
        // The user of `key` may be the largest with nothing but `key` left; then the next largest gives way.
        auto largest = m_by_user_bytes.rbegin();
        if (erase_oldest_of(std::string{largest->second}, key))
        {
            continue;
        }
        largest = std::next(m_by_user_bytes.rbegin());
        if (largest == m_by_user_bytes.rend() || !erase_oldest_of(std::string{largest->second}, key))
        {
            break;
        }
    }
    return true;
}

auto SlidingSyncConnectionTable::set_bytes(std::string const& key, std::uint64_t bytes) -> void
{
    auto const user = std::string{sliding_sync_user_prefix_of(key)};
    auto& connection = m_bytes[key];
    auto& total_of_user = m_user_bytes[user];
    m_by_user_bytes.erase({total_of_user, user});
    total_of_user = total_of_user - connection + bytes;
    m_total_bytes = m_total_bytes - connection + bytes;
    connection = bytes;
    if (bytes == 0U)
    {
        m_bytes.erase(key);
    }
    if (total_of_user == 0U)
    {
        m_user_bytes.erase(user);
        return;
    }
    m_by_user_bytes.emplace(total_of_user, user);
}

auto SlidingSyncConnectionTable::erase_oldest_of(std::string const& user_prefix, std::string const& keep) -> bool
{
    auto oldest = m_states.end();
    for (auto it = m_states.lower_bound(user_prefix); it != m_states.end() && it->first.starts_with(user_prefix); ++it)
    {
        if (it->first != keep && (oldest == m_states.end() || it->second.last_used < oldest->second.last_used))
        {
            oldest = it;
        }
    }
    if (oldest == m_states.end())
    {
        return false;
    }
    erase(std::string{oldest->first});
    return true;
}

auto SlidingSyncConnectionTable::erase_prefix(std::string_view prefix, std::string_view keep) -> void
{
    auto gone = std::vector<std::string>{};
    for (auto it = m_states.lower_bound(std::string{prefix}); it != m_states.end() && it->first.starts_with(prefix);
         ++it)
    {
        if (keep.empty() || !it->first.starts_with(keep))
        {
            gone.push_back(it->first);
        }
    }
    for (auto const& key : gone)
    {
        erase(key);
    }
}

auto SlidingSyncConnectionTable::retained_bytes_of(std::string const& user_prefix) const -> std::uint64_t
{
    auto const found = m_user_bytes.find(user_prefix);
    return found == m_user_bytes.end() ? 0U : found->second;
}

auto SlidingSyncConnectionTable::retained_bytes() const noexcept -> std::uint64_t
{
    return m_total_bytes;
}

auto SlidingSyncConnectionTable::erase(std::string const& key) -> void
{
    auto const it = m_states.find(key);
    if (it == m_states.end())
    {
        return;
    }
    m_by_last_used.erase({it->second.last_used, key});
    set_bytes(key, 0U);
    m_states.erase(it);
}

auto SlidingSyncConnectionTable::erase_idle(std::chrono::steady_clock::time_point now,
                                            std::chrono::steady_clock::duration ttl) -> void
{
    while (!m_by_last_used.empty())
    {
        ++m_idle_entries_visited;
        auto const oldest = m_by_last_used.begin();
        if (now - oldest->first <= ttl)
        {
            return;
        }
        erase(std::string{oldest->second});
    }
}

auto SlidingSyncConnectionTable::contains(std::string const& key) const -> bool
{
    return m_states.contains(key);
}

auto SlidingSyncConnectionTable::size() const noexcept -> std::size_t
{
    return m_states.size();
}

auto SlidingSyncConnectionTable::empty() const noexcept -> bool
{
    return m_states.empty();
}

auto SlidingSyncConnectionTable::states() const noexcept -> std::map<std::string, SlidingSyncConnectionState> const&
{
    return m_states;
}

auto SlidingSyncConnectionTable::idle_entries_visited() const noexcept -> std::uint64_t
{
    return m_idle_entries_visited;
}

auto SlidingSyncConnectionTable::index_size() const noexcept -> std::size_t
{
    return m_by_last_used.size();
}

} // namespace merovingian::sync
