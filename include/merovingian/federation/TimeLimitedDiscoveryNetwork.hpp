// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/ResolvedAddressSet.hpp"
#include "merovingian/federation/ServerDiscoveryNetwork.hpp"
#include "merovingian/federation/SrvRecord.hpp"
#include "merovingian/federation/WellKnownServerResult.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <vector>

namespace merovingian::federation
{

// A discovery network that starts nothing after a deadline, for one lookup that must not outlast it (ADR-0894). The
// system's resolver takes no time limit, so a name lookup that has begun still ends in its own time.
class TimeLimitedDiscoveryNetwork final : public ServerDiscoveryNetwork
{
public:
    // `network` must outlive this object. `now` replaces the clock in tests.
    TimeLimitedDiscoveryNetwork(
        ServerDiscoveryNetwork& network, std::chrono::steady_clock::time_point deadline,
        std::function<std::chrono::steady_clock::time_point()> now = std::chrono::steady_clock::now);

    [[nodiscard]] auto fetch_well_known(std::string_view server_name,
                                        std::uint32_t timeout_seconds) -> WellKnownServerResult override;
    [[nodiscard]] auto lookup_srv(std::string_view service_name) -> std::vector<SrvRecord> override;
    [[nodiscard]] auto lookup_addresses(std::string_view host, std::uint16_t port) -> ResolvedAddressSet override;

    // Whether every step had the time it asked for. If not, what was discovered can be wrong: without its .well-known
    // file a delegated server looks like one that is not.
    [[nodiscard]] auto complete() const noexcept -> bool;

    // The seconds the .well-known request had, if it used them up without an answer. Whoever would give it no more can
    // expect the same.
    [[nodiscard]] auto well_known_ran_out_after() const noexcept -> std::optional<std::uint32_t>;

private:
    ServerDiscoveryNetwork& m_network;
    std::chrono::steady_clock::time_point m_deadline;
    std::function<std::chrono::steady_clock::time_point()> m_now;
    bool m_step_skipped{false};
    std::optional<std::uint32_t> m_well_known_ran_out_after{};
};

} // namespace merovingian::federation
