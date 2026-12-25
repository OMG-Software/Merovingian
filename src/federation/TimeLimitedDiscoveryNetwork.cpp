// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/TimeLimitedDiscoveryNetwork.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

namespace merovingian::federation
{

TimeLimitedDiscoveryNetwork::TimeLimitedDiscoveryNetwork(ServerDiscoveryNetwork& network,
                                                         std::chrono::steady_clock::time_point deadline,
                                                         std::function<std::chrono::steady_clock::time_point()> now)
    : ServerDiscoveryNetwork{network.denied_ip_ranges(), network.allowed_private_ip_ranges()}
    , m_network{network}
    , m_deadline{deadline}
    , m_now{std::move(now)}
{
}

auto TimeLimitedDiscoveryNetwork::fetch_well_known(std::string_view server_name,
                                                   std::uint32_t timeout_seconds) -> WellKnownServerResult
{
    auto const started = m_now();
    if (started >= m_deadline)
    {
        m_step_skipped = true;
        return {false, false, {}, "no time left for the well-known request"};
    }
    auto result = m_network.fetch_well_known(server_name, timeout_seconds);
    if (!result.ok && m_now() - started >= std::chrono::seconds{timeout_seconds})
    {
        m_well_known_ran_out_after = timeout_seconds;
    }
    return result;
}

auto TimeLimitedDiscoveryNetwork::lookup_srv(std::string_view service_name) -> std::vector<SrvRecord>
{
    if (m_now() >= m_deadline)
    {
        m_step_skipped = true;
        return {};
    }
    return m_network.lookup_srv(service_name);
}

auto TimeLimitedDiscoveryNetwork::lookup_addresses(std::string_view host, std::uint16_t port) -> ResolvedAddressSet
{
    if (m_now() >= m_deadline)
    {
        m_step_skipped = true;
        return {false, {}, "no time left for the address lookup"};
    }
    return m_network.lookup_addresses(host, port);
}

auto TimeLimitedDiscoveryNetwork::complete() const noexcept -> bool
{
    return !m_step_skipped && !m_well_known_ran_out_after.has_value();
}

auto TimeLimitedDiscoveryNetwork::well_known_ran_out_after() const noexcept -> std::optional<std::uint32_t>
{
    return m_well_known_ran_out_after;
}

} // namespace merovingian::federation
