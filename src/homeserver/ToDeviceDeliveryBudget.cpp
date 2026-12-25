// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/ToDeviceDeliveryBudget.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <limits>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

auto ToDeviceDeliveryBudget::wait_for(std::string_view sender, Clock::time_point now) const -> std::chrono::milliseconds
{
    auto const found = m_counts.find(sender);
    if (found == m_counts.end() || found->second.deliveries < max_deliveries || now - found->second.began >= window)
    {
        return std::chrono::milliseconds{0};
    }
    // Rounded up, so a sender that waits this long is not refused again.
    return std::chrono::ceil<std::chrono::milliseconds>(window - (now - found->second.began));
}

auto ToDeviceDeliveryBudget::charge(std::string_view sender, std::size_t deliveries, Clock::time_point now) -> void
{
    if (deliveries == 0U)
    {
        return;
    }
    auto found = m_counts.find(sender);
    if (found == m_counts.end())
    {
        if (m_counts.size() >= max_senders)
        {
            make_room(now);
        }
        found = m_counts.emplace(std::string{sender}, Count{now, 0U}).first;
    }
    auto& count = found->second;
    if (now - count.began >= window)
    {
        count = {now, 0U};
    }
    count.deliveries += std::min(deliveries, std::numeric_limits<std::size_t>::max() - count.deliveries);
}

auto ToDeviceDeliveryBudget::senders() const noexcept -> std::size_t
{
    return m_counts.size();
}

auto ToDeviceDeliveryBudget::make_room(Clock::time_point now) -> void
{
    std::erase_if(m_counts, [now](auto const& entry) {
        return now - entry.second.began >= window;
    });
    if (m_counts.size() >= max_senders)
    {
        m_counts.erase(std::ranges::min_element(m_counts, {}, [](auto const& entry) {
            return entry.second.began;
        }));
    }
}

} // namespace merovingian::homeserver
