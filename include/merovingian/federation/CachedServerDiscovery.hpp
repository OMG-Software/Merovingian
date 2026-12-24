// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/DiscoveryCachePolicy.hpp"
#include "merovingian/federation/ResolvedAddressSet.hpp"
#include "merovingian/federation/ServerDiscoveryNetwork.hpp"
#include "merovingian/federation/ServerDiscoveryResult.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace merovingian::federation
{

// Wraps a `ServerDiscoveryNetwork` with an in-memory, capacity-bounded cache of
// `ServerDiscoveryResult` keyed by server name. `discover_server` is a free
// function (not a virtual), so this wrapper is a plain owning class rather
// than a `ServerDiscoveryNetwork` subclass.
//
// The cache exists because the remote-key resolver and the outbound
// membership paths used to re-run the full `.well-known` + SRV + DNS cascade
// on every call, even cache hits. A 60s TTL bounds staleness so SSRF
// `pinned_addresses` never go stale past TTL: if DNS changes, the next call
// re-runs discovery and returns fresh pins. Negative results
// (`discovery_allowed == false`) are cached for the same TTL so a failing
// server does not hammer DNS on every PDU in a large inbound transaction.
//
// Thread-safe: all map reads and writes are guarded by `mutex_`. The upstream
// network call is never made while holding the mutex, so a slow lookup does
// not block concurrent lookups for other servers.
class CachedServerDiscovery final
{
public:
    // `now_ms` is the source of wall-clock milliseconds used for TTL checks;
    // injectable so unit tests can drive deterministic expiry boundaries. An
    // empty callback is treated as "always 0". Capacity defaults to 1024
    // entries (positive and negative combined); zero disables caching.
    // `steady_now` measures how long one lookup takes; tests replace it.
    CachedServerDiscovery(
        ServerDiscoveryNetwork& upstream, std::uint64_t ttl_ms, std::function<std::uint64_t()> now_ms,
        std::size_t capacity = 1024U,
        std::function<std::chrono::steady_clock::time_point()> steady_now = std::chrono::steady_clock::now);

    CachedServerDiscovery(CachedServerDiscovery const&) = delete;
    auto operator=(CachedServerDiscovery const&) -> CachedServerDiscovery& = delete;
    CachedServerDiscovery(CachedServerDiscovery&&) noexcept = delete;
    auto operator=(CachedServerDiscovery&&) noexcept -> CachedServerDiscovery& = delete;
    ~CachedServerDiscovery() = default;

    // Returns a fresh `ServerDiscoveryResult` for `server_name`, serving from
    // the cache when the entry is within TTL and calling the upstream network
    // (then storing the result) on a miss or stale entry.
    // `policy` says whether a remembered failure may be served (ADR draft: A6).
    // Whatever the network answers is stored for the lifetime either way, so a
    // success found under `successes_only` replaces a remembered failure for
    // every other caller too. Only what `discover_until` kept without a
    // .well-known answer can be too little for a caller; it is then asked again.
    [[nodiscard]] auto discover(std::string_view server_name, std::uint32_t timeout_seconds,
                                DiscoveryCachePolicy policy = DiscoveryCachePolicy::remember_failures)
        -> ServerDiscoveryResult;

    // As above for one lookup that must end by `deadline` (ADR-0894). A result that lacked time for one of its steps is
    // returned to this caller only, with one exception (ADR-0928): a destination found although .well-known used up its
    // seconds is stored with their number, and served to whoever would give .well-known no more. Otherwise a server
    // that drops packets on port 443 would cost every call that time. A lookup that has more seconds replaces it.
    [[nodiscard]] auto discover_until(std::string_view server_name, std::uint32_t well_known_timeout_seconds,
                                      std::chrono::steady_clock::time_point deadline,
                                      DiscoveryCachePolicy policy = DiscoveryCachePolicy::remember_failures)
        -> ServerDiscoveryResult;

    // Says that `used`, which this cache gave for `server_name`, was right: a request to it got a JSON object with a
    // 2xx status over a TLS connection whose certificate was verified. Whoever answers there under that name is the
    // server, whatever .well-known would have said, so a result found without its answer then serves everybody
    // (ADR-0928). Only an entry for the same place changes, and none lives longer for it. The caller must have the
    // answer from its own connection.
    auto confirm(std::string_view server_name, ServerDiscoveryResult const& used) -> void;

    // Number of retained entries; useful for monitoring the hard capacity bound.
    [[nodiscard]] auto size() const -> std::size_t;

    // SSRF-safe address lookup. Calls the upstream resolver and then rejects
    // the result if any returned address is private, loopback, link-local, CGNAT,
    // NAT64, multicast, or reserved. This is the path attacker-influenced
    // destinations (pusher gateway URLs, identity-server URLs) must use.
    [[nodiscard]] auto lookup_addresses_filtered(std::string_view host, std::uint16_t port) -> ResolvedAddressSet;

    // Exposes the wrapped network so callers that need a raw
    // `ServerDiscoveryNetwork&` (e.g. `fetch_remote_server_keys`) can reach it
    // without a separate handle. Callers using this for outbound requests to
    // attacker-influenced URLs are responsible for applying the SSRF filter
    // themselves; the appservice client intentionally uses the raw resolver for
    // operator-configured URLs.
    [[nodiscard]] auto upstream() noexcept -> ServerDiscoveryNetwork&;

private:
    struct Entry final
    {
        ServerDiscoveryResult result{};
        std::uint64_t fetched_at_ms{0U};
        // How long .well-known was waited for in vain by a lookup short of time. Empty for a result for everybody.
        std::optional<std::uint32_t> well_known_ran_out_after{};
    };

    // Removes what is older than the lifetime at `now`. The caller holds `mutex_`.
    auto drop_expired(std::uint64_t now) -> void;
    // The entry for `server_name` that may still be served at `now` to a caller that would give the .well-known request
    // `well_known_seconds`, if there is one.
    [[nodiscard]] auto find_fresh(std::string const& server_name, std::uint64_t now, DiscoveryCachePolicy policy,
                                  std::uint32_t well_known_seconds) -> std::optional<ServerDiscoveryResult>;
    // Stores a result whose discovery began at `began`. One with `well_known_ran_out_after` does not replace a fresh
    // success that says more: another lookup, made at the same time, had longer. It does replace a failure.
    auto store(std::string const& server_name, ServerDiscoveryResult const& result, std::uint64_t began,
               std::optional<std::uint32_t> well_known_ran_out_after) -> void;

    ServerDiscoveryNetwork& upstream_;
    std::uint64_t ttl_ms_;
    std::function<std::uint64_t()> now_ms_;
    std::size_t capacity_;
    std::function<std::chrono::steady_clock::time_point()> steady_now_;
    mutable std::mutex mutex_{};
    std::unordered_map<std::string, Entry> cache_{};
};

} // namespace merovingian::federation