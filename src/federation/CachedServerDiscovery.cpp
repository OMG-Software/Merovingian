// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/CachedServerDiscovery.hpp"

#include "merovingian/federation/DiscoveryCachePolicy.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/federation/ServerDiscovery.hpp"
#include "merovingian/federation/TimeLimitedDiscoveryNetwork.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::federation
{

namespace
{

    // Whether .well-known, waited for in vain for `had` seconds, would get no more from a caller that has `offered`.
    // From dispatch_discovery_timeout_seconds on it makes no difference: event delivery (ADR-0354) waits no longer.
    // Only own_well_known_wait does not take that for enough.
    [[nodiscard]] auto had_as_long(std::uint32_t had, std::uint32_t offered,
                                   DiscoveryCachePolicy policy = DiscoveryCachePolicy::remember_failures) noexcept
        -> bool
    {
        return had >= (policy == DiscoveryCachePolicy::own_well_known_wait
                           ? offered
                           : std::min(offered, dispatch_discovery_timeout_seconds));
    }

} // namespace

CachedServerDiscovery::CachedServerDiscovery(ServerDiscoveryNetwork& upstream, std::uint64_t ttl_ms,
                                             std::function<std::uint64_t()> now_ms, std::size_t capacity,
                                             std::function<std::chrono::steady_clock::time_point()> steady_now)
    : upstream_{upstream}
    , ttl_ms_{ttl_ms}
    , now_ms_{std::move(now_ms)}
    , capacity_{capacity}
    , steady_now_{std::move(steady_now)}
{
}

auto CachedServerDiscovery::discover(std::string_view server_name, std::uint32_t timeout_seconds,
                                     DiscoveryCachePolicy policy) -> ServerDiscoveryResult
{
    if (!server_name_is_valid(server_name))
    {
        auto result = ServerDiscoveryResult{};
        result.reason = "invalid server name";
        return result;
    }
    auto const key = std::string{server_name};
    auto const now = now_ms_ ? now_ms_() : std::uint64_t{0U};
    if (auto fresh = find_fresh(key, now, policy, timeout_seconds); fresh.has_value())
    {
        return std::move(*fresh);
    }

    auto result = discover_server(server_name, upstream_, timeout_seconds);
    store(key, result, now, std::nullopt);
    return result;
}

auto CachedServerDiscovery::discover_until(std::string_view server_name, std::uint32_t well_known_timeout_seconds,
                                           std::chrono::steady_clock::time_point deadline,
                                           DiscoveryCachePolicy policy) -> ServerDiscoveryResult
{
    if (!server_name_is_valid(server_name))
    {
        auto result = ServerDiscoveryResult{};
        result.reason = "invalid server name";
        return result;
    }
    auto const key = std::string{server_name};
    auto const now = now_ms_ ? now_ms_() : std::uint64_t{0U};
    if (auto fresh = find_fresh(key, now, policy, well_known_timeout_seconds); fresh.has_value())
    {
        return std::move(*fresh);
    }

    auto network = TimeLimitedDiscoveryNetwork{upstream_, deadline, steady_now_};
    auto result = discover_server(server_name, network, well_known_timeout_seconds);
    auto const ran_out_after = network.well_known_ran_out_after();
    result.well_known_ran_out = ran_out_after.has_value();
    if (network.complete() || (ran_out_after.has_value() && result.discovery_allowed))
    {
        store(key, result, now, ran_out_after);
    }
    return result;
}

auto CachedServerDiscovery::confirm(std::string_view server_name, ServerDiscoveryResult const& used) -> void
{
    auto const now = now_ms_ ? now_ms_() : std::uint64_t{0U};
    auto const lock = std::lock_guard<std::mutex>{mutex_};
    drop_expired(now);
    auto const it = cache_.find(std::string{server_name});
    if (it != cache_.end() && it->second.result.resolved_host == used.resolved_host &&
        it->second.result.resolved_port == used.resolved_port &&
        it->second.result.tls_server_name == used.tls_server_name)
    {
        it->second.well_known_ran_out_after.reset();
    }
}

auto CachedServerDiscovery::drop_expired(std::uint64_t now) -> void
{
    std::erase_if(cache_, [now, this](auto const& item) {
        return now < item.second.fetched_at_ms || now - item.second.fetched_at_ms >= ttl_ms_;
    });
}

auto CachedServerDiscovery::find_fresh(std::string const& server_name, std::uint64_t now, DiscoveryCachePolicy policy,
                                       std::uint32_t well_known_seconds) -> std::optional<ServerDiscoveryResult>
{
    // Serve a fresh entry under the lock. The upstream network call is never
    // made while holding `mutex_`, so a slow discovery for one server does not
    // block concurrent lookups for another.
    auto const lock = std::lock_guard<std::mutex>{mutex_};
    drop_expired(now);
    auto const it = cache_.find(server_name);
    // A caller that must not be refused on a remembered failure asks the
    // network again; whatever it answers replaces the entry.
    auto const servable = it != cache_.end() && (now - it->second.fetched_at_ms) < ttl_ms_ &&
                          (policy != DiscoveryCachePolicy::successes_only || it->second.result.discovery_allowed) &&
                          (!it->second.well_known_ran_out_after.has_value() ||
                           had_as_long(*it->second.well_known_ran_out_after, well_known_seconds, policy));
    if (!servable)
    {
        return std::nullopt;
    }
    auto found = std::optional{it->second.result};
    // Not as it was stored: confirm() may have proved the place since.
    found->well_known_ran_out = it->second.well_known_ran_out_after.has_value();
    return found;
}

auto CachedServerDiscovery::store(std::string const& server_name, ServerDiscoveryResult const& result,
                                  std::uint64_t began, std::optional<std::uint32_t> well_known_ran_out_after) -> void
{
    // Cache both positive and negative results for the TTL so a failing
    // server does not trigger a full DNS cascade on every PDU in a large
    // inbound transaction. `pinned_addresses` are refreshed on the next miss.
    auto const lock = std::lock_guard<std::mutex>{mutex_};
    auto const completed_at = now_ms_ ? now_ms_() : std::uint64_t{0U};
    drop_expired(completed_at);
    if (capacity_ != 0U && ttl_ms_ != 0U && completed_at >= began && completed_at - began < ttl_ms_)
    {
        auto const present = cache_.find(server_name);
        if (well_known_ran_out_after.has_value() && present != cache_.end() &&
            present->second.result.discovery_allowed &&
            (!present->second.well_known_ran_out_after.has_value() ||
             !had_as_long(*well_known_ran_out_after, *present->second.well_known_ran_out_after)))
        {
            return;
        }
        if (present == cache_.end() && cache_.size() >= capacity_)
        {
            auto const oldest = std::ranges::min_element(cache_, [](auto const& left, auto const& right) {
                return left.second.fetched_at_ms < right.second.fetched_at_ms ||
                       (left.second.fetched_at_ms == right.second.fetched_at_ms && left.first < right.first);
            });
            cache_.erase(oldest);
        }
        cache_.insert_or_assign(server_name, Entry{result, began, well_known_ran_out_after});
    }
}

auto CachedServerDiscovery::size() const -> std::size_t
{
    auto const lock = std::lock_guard<std::mutex>{mutex_};
    return cache_.size();
}

auto CachedServerDiscovery::lookup_addresses_filtered(std::string_view host, std::uint16_t port) -> ResolvedAddressSet
{
    auto const resolved = upstream_.lookup_addresses(host, port);
    if (!resolved.ok)
    {
        return resolved;
    }
    // Pusher gateway and identity-server URLs come through here, so the
    // federation-only allow_private_ip_ranges is deliberately not applied
    // (ADR-0231).
    if (!address_set_allowed(resolved.addresses, upstream_.denied_ip_ranges()))
    {
        return ResolvedAddressSet{false, {}, "resolved address set contains disallowed addresses"};
    }
    return resolved;
}

auto CachedServerDiscovery::upstream() noexcept -> ServerDiscoveryNetwork&
{
    return upstream_;
}

} // namespace merovingian::federation