// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/RecoveryKeyQueue.hpp"

#include "merovingian/core/DestinationDomain.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::federation
{

auto RecoveryKeyQueue::process() -> RecoveryKeyQueue&
{
    static auto queue = RecoveryKeyQueue{};
    return queue;
}

auto RecoveryKeyQueue::lane_of(std::string_view server_name) -> std::string
{
    auto domain = core::destination_domain(server_name);
    if (server_name.starts_with('['))
    {
        auto const address = std::string{server_name.substr(1U, server_name.find(']') - 1U)};
        auto network = in6_addr{};
        auto text = std::array<char, INET6_ADDRSTRLEN>{};
        if (::inet_pton(AF_INET6, address.c_str(), &network) != 1)
        {
            return domain;
        }
        std::ranges::fill(std::span{network.s6_addr}.subspan<4U>(), std::uint8_t{0U});
        return ::inet_ntop(AF_INET6, &network, text.data(), socklen_t{INET6_ADDRSTRLEN}) == nullptr
                   ? domain
                   : std::string{text.data()};
    }
    auto name = RecoveryKeyServers::name_of(server_name.substr(0U, server_name.find(':')));
    name.erase(name.find_last_not_of('.') + 1U);
    if (name.size() <= domain.size() + 1U || !name.ends_with("." + domain))
    {
        return domain; // the domain itself, or the network of an IPv4 address
    }
    auto const below = std::string_view{name}.substr(0U, name.size() - domain.size() - 1U);
    auto const dot = below.rfind('.');
    return name.substr(dot == std::string_view::npos ? 0U : dot + 1U);
}

auto RecoveryKeyQueue::same_holders(Holders const& left, Holders const& right, std::size_t count) -> bool
{
    return std::equal(left.begin(), left.begin() + static_cast<std::ptrdiff_t>(count), right.begin());
}

auto RecoveryKeyQueue::make_room_for(Entry const& newcomer) -> bool
{
    auto const same_kind = [&newcomer](Entry const& entry) {
        return entry.item.patience == newcomer.item.patience;
    };
    auto const limit = newcomer.item.patience == Patience::thorough ? max_thorough : max_brief;
    if (static_cast<std::size_t>(std::ranges::count_if(m_entries, same_kind)) < limit)
    {
        return true;
    }
    for (auto level = std::size_t{0U}; level < levels; ++level)
    {
        // What each holder of this level has, and its newest entry that is not being looked up.
        auto held = std::map<std::string_view, std::size_t>{};
        auto newest = std::map<std::string_view, std::size_t>{};
        for (auto index = std::size_t{0U}; index < m_entries.size(); ++index)
        {
            auto const& entry = m_entries[index];
            if (!same_kind(entry) || !same_holders(entry.holders, newcomer.holders, level))
            {
                continue;
            }
            ++held[entry.holders[level]];
            if (!entry.running)
            {
                newest[entry.holders[level]] = index;
            }
        }
        auto most = held[newcomer.holders[level]] + 1U;
        auto victim = std::optional<std::size_t>{};
        for (auto const& [holder, index] : newest)
        {
            if (held.at(holder) > most)
            {
                most = held.at(holder);
                victim = index;
            }
        }
        if (victim.has_value())
        {
            m_entries.erase(m_entries.begin() + static_cast<std::ptrdiff_t>(*victim));
            return true;
        }
    }
    return false;
}

auto RecoveryKeyQueue::push(std::string_view server_name, std::string_view key_id, std::string_view origin,
                            Clock::time_point now) -> void
{
    auto entry = Entry{
        .item = {std::string{server_name}, std::string{key_id}},
        .name = RecoveryKeyServers::name_of(server_name),
        .holders = {RecoveryKeyServers::domain_of(origin), lane_of(origin), RecoveryKeyServers::domain_of(server_name),
                 lane_of(server_name)},
        .not_before = now
    };
    entry.since.fill(now);
    auto const lock = std::lock_guard{m_mutex};
    if (std::ranges::find(m_entries, entry.name, &Entry::name) != m_entries.end() || !make_room_for(entry))
    {
        return;
    }
    m_entries.push_back(std::move(entry));
    if (m_wake)
    {
        m_wake();
    }
}

auto RecoveryKeyQueue::next_of(Patience patience, Clock::time_point now) -> Entry*
{
    // Of this kind only, as the turns: the brief lookups that run would otherwise decide who is next for a thorough
    // one, and could pass over the same domain each time.
    auto running = std::map<std::string_view, std::size_t>{};
    for (auto const& entry : m_entries)
    {
        running[entry.holders.front()] += entry.running && entry.item.patience == patience ? 1U : 0U;
    }
    // At each level the holder that has waited longest, among the entries of the holders chosen before it.
    auto* chosen = static_cast<Entry*>(nullptr);
    for (auto level = std::size_t{0U}; level < levels; ++level)
    {
        auto const rank = [&running, level](Entry const& entry) {
            return std::pair{level == 0U ? running.at(entry.holders.front()) : std::size_t{0U}, entry.since[level]};
        };
        auto* best = static_cast<Entry*>(nullptr);
        for (auto& entry : m_entries)
        {
            if (!entry.running && entry.not_before <= now && entry.item.patience == patience &&
                (chosen == nullptr || same_holders(entry.holders, chosen->holders, level)) &&
                (best == nullptr || std::invoke(rank, entry) < std::invoke(rank, *best)))
            {
                best = &entry;
            }
        }
        if (best == nullptr)
        {
            return nullptr;
        }
        chosen = best;
    }
    return chosen;
}

auto RecoveryKeyQueue::take(Clock::time_point now) -> std::optional<Item>
{
    auto const lock = std::lock_guard{m_mutex};
    auto const running_thorough = static_cast<std::size_t>(std::ranges::count_if(m_entries, [](Entry const& entry) {
        return entry.running && entry.item.patience == Patience::thorough;
    }));
    // One of the threads is for the thorough lookups when some wait, and a second only when nobody waits for a brief
    // one.
    auto* entry = running_thorough == 0U ? next_of(Patience::thorough, now) : nullptr;
    if (entry == nullptr)
    {
        entry = next_of(Patience::brief, now);
    }
    if (entry == nullptr && running_thorough < max_thorough_lookups)
    {
        entry = next_of(Patience::thorough, now);
    }
    if (entry == nullptr)
    {
        return std::nullopt;
    }
    entry->running = true;
    for (auto& other : m_entries)
    {
        if (other.item.patience != entry->item.patience)
        {
            continue;
        }
        for (auto level = std::size_t{0U}; level < levels && same_holders(other.holders, entry->holders, level + 1U);
             ++level)
        {
            other.since[level] = now;
        }
    }
    return entry->item;
}

auto RecoveryKeyQueue::done(Item const& item, Result result, Clock::time_point now) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    auto const entry = std::ranges::find(m_entries, RecoveryKeyServers::name_of(item.server_name), &Entry::name);
    if (entry == m_entries.end())
    {
        return;
    }
    if (result == Result::not_made)
    {
        entry->running = false;
        entry->not_before = now + retry_delay;
        return;
    }
    auto ended = std::move(*entry);
    m_entries.erase(entry);
    if (result == Result::needs_longer && ended.item.patience == Patience::brief)
    {
        ended.item.patience = Patience::thorough;
        ended.running = false;
        ended.since.fill(now);
        if (make_room_for(ended))
        {
            m_entries.push_back(std::move(ended));
        }
    }
}

auto RecoveryKeyQueue::holds(std::string_view server_name) const -> bool
{
    auto const name = RecoveryKeyServers::name_of(server_name);
    auto const lock = std::lock_guard{m_mutex};
    return std::ranges::find(m_entries, name, &Entry::name) != m_entries.end();
}

auto RecoveryKeyQueue::waiting() const -> bool
{
    auto const lock = std::lock_guard{m_mutex};
    return std::ranges::any_of(m_entries, [](Entry const& entry) {
        return !entry.running;
    });
}

auto RecoveryKeyQueue::size() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_entries.size();
}

auto RecoveryKeyQueue::set_wake(std::function<void()> wake) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_wake = std::move(wake);
}

auto RecoveryKeyQueue::has_wake() const -> bool
{
    auto const lock = std::lock_guard{m_mutex};
    return static_cast<bool>(m_wake);
}

auto RecoveryKeyQueue::forget() -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_entries.clear();
}

} // namespace merovingian::federation
