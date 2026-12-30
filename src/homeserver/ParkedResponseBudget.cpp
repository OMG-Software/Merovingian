// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/ParkedResponseBudget.hpp"

#include <sys/socket.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

ParkedResponseBudget::Hold::Hold(ParkedResponseBudget& budget, std::list<Entry>::iterator entry) noexcept
    : m_budget{&budget}
    , m_entry{entry}
{
}

ParkedResponseBudget::Hold::Hold(Hold&& other) noexcept
    : m_budget{std::exchange(other.m_budget, nullptr)}
    , m_entry{other.m_entry}
    , m_evicted_responses{other.m_evicted_responses}
    , m_evicted_bytes{other.m_evicted_bytes}
{
}

ParkedResponseBudget::Hold::~Hold()
{
    if (m_budget != nullptr)
    {
        m_budget->release(m_entry);
    }
}

auto ParkedResponseBudget::Hold::evicted() const noexcept -> bool
{
    if (m_budget == nullptr)
    {
        return false;
    }
    auto const lock = std::lock_guard{m_budget->m_mutex};
    return m_entry->evicted;
}

ParkedResponseBudget::ParkedResponseBudget(std::uint64_t limit_bytes) noexcept
    : m_limit{limit_bytes}
{
}

auto ParkedResponseBudget::try_hold(std::string client_key, std::uint64_t cost, int fd) -> std::optional<Hold>
{
    auto const lock = std::lock_guard{m_mutex};
    auto const counted_before = m_counted;
    auto const held_before = m_held;
    if (!make_room(client_key, cost))
    {
        return std::nullopt;
    }
    auto const evicted_responses = counted_before - m_counted;
    auto const evicted_bytes = held_before - m_held;
    // Both allocations come before a count changes, so a failed one leaves the counts right.
    auto& held_by_client = m_held_by_client[client_key];
    m_entries.push_back(Entry{std::move(client_key), cost, fd, false});
    held_by_client += cost;
    m_held += cost;
    ++m_counted;
    auto hold = Hold{*this, std::prev(m_entries.end())};
    hold.m_evicted_responses = evicted_responses;
    hold.m_evicted_bytes = evicted_bytes;
    return hold;
}

auto ParkedResponseBudget::make_room(std::string const& client_key, std::uint64_t cost) -> bool
{
    // Neither sum can wrap: the total passes the limit only by one response that alone is larger.
    if (m_held == 0U || m_held + cost <= m_limit)
    {
        return true;
    }
    // Planned on copies: when the room cannot be made, nobody loses a place for nothing.
    auto held = m_held;
    auto held_by_client = m_held_by_client;
    auto victims = std::vector<std::list<Entry>::iterator>{};
    auto const would_hold = cost + held_by_client[client_key];
    while (held != 0U && held + cost > m_limit)
    {
        auto const most = std::ranges::max_element(held_by_client, {}, [](auto const& client) {
            return client.second;
        });
        if (most == held_by_client.end() || most->second <= would_hold)
        {
            return false;
        }
        // Its largest one makes room at the price of the fewest connections; of equals, the one waiting longest.
        auto victim = m_entries.end();
        for (auto entry = m_entries.begin(); entry != m_entries.end(); ++entry)
        {
            if (!entry->evicted && entry->client_key == most->first &&
                (victim == m_entries.end() || entry->cost > victim->cost) &&
                std::ranges::find(victims, entry) == victims.end())
            {
                victim = entry;
            }
        }
        if (victim == m_entries.end())
        {
            return false;
        }
        victims.push_back(victim);
        held -= victim->cost;
        most->second -= victim->cost;
    }
    for (auto const victim : victims)
    {
        stop_counting(*victim);
        victim->evicted = true;
        // The descriptor is open: its connection destroys the Hold, which needs this mutex, before it closes it.
        std::ignore = ::shutdown(victim->fd, SHUT_RDWR);
    }
    return true;
}

auto ParkedResponseBudget::stop_counting(Entry const& entry) noexcept -> void
{
    m_held -= entry.cost;
    --m_counted;
    if (auto const client = m_held_by_client.find(entry.client_key); client != m_held_by_client.end())
    {
        client->second -= entry.cost;
        if (client->second == 0U)
        {
            m_held_by_client.erase(client);
        }
    }
}

auto ParkedResponseBudget::release(std::list<Entry>::iterator entry) noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    if (!entry->evicted)
    {
        stop_counting(*entry);
    }
    m_entries.erase(entry);
}

auto ParkedResponseBudget::held_bytes() const -> std::uint64_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_held;
}

auto ParkedResponseBudget::held_responses() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_counted;
}

} // namespace merovingian::homeserver
