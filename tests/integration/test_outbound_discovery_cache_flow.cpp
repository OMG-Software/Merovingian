// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// A6 (Complement run 9): every federated join paid the full .well-known + SRV +
// DNS cascade twice (make_join and send_join) although the server's discovery
// result was cached for 60 s for every other caller. A destination's discovery
// result is reusable for the cache's lifetime; a failure is not, because a
// retried join must not be refused for a minute after the peer comes back.
//
// Spec: ../../docs/matrix-v1.19-spec/server-server-api.md#resolving-server-names
// ("Responses (successful or otherwise) to the /.well-known endpoint should be
// cached by the requesting server"; errors "up to an hour").
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/RequireValue.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/federation/CachedServerDiscovery.hpp"
#include "merovingian/federation/DiscoveryCachePolicy.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/OutboundCall.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/homeserver/BoundedOutboundLimits.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/OutboundAnswerTrust.hpp"
#include "merovingian/homeserver/OutboundDeadline.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/http/OutboundRequest.hpp"
#include "merovingian/http/OutboundResult.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{
using merovingian::federation::DiscoveryCachePolicy;

class ScriptedDiscoveryNetwork final : public merovingian::federation::ServerDiscoveryNetwork
{
public:
    // Calls that reached the network, across all three lookups.
    [[nodiscard]] auto calls() -> std::atomic<std::uint64_t>&
    {
        return m_calls;
    }

    [[nodiscard]] auto reachable() -> std::atomic<bool>&
    {
        return m_reachable;
    }

    // How long the well-known fetch takes, unless the time it is given ends first.
    [[nodiscard]] auto well_known_ms() -> std::atomic<std::uint32_t>&
    {
        return m_well_known_ms;
    }

    // The time the last well-known fetch was given.
    [[nodiscard]] auto well_known_timeout_seconds() -> std::atomic<std::uint32_t>&
    {
        return m_well_known_timeout_seconds;
    }

    [[nodiscard]] auto fetch_well_known(std::string_view, std::uint32_t timeout_seconds)
        -> merovingian::federation::WellKnownServerResult override
    {
        ++m_calls;
        m_well_known_timeout_seconds = timeout_seconds;
        std::this_thread::sleep_for(std::chrono::milliseconds{
            std::min(std::uint64_t{m_well_known_ms.load()}, std::uint64_t{timeout_seconds} * 1'000U)});
        return {};
    }
    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        ++m_calls;
        return {};
    }
    [[nodiscard]] auto lookup_addresses(std::string_view, std::uint16_t)
        -> merovingian::federation::ResolvedAddressSet override
    {
        ++m_calls;
        auto const up = m_reachable.load();
        return {up, up ? std::vector<std::string>{"203.0.113.10"} : std::vector<std::string>{}, "unreachable"};
    }

private:
    std::atomic<std::uint64_t> m_calls{0U};
    std::atomic<bool> m_reachable{true};
    std::atomic<std::uint32_t> m_well_known_ms{0U};
    std::atomic<std::uint32_t> m_well_known_timeout_seconds{0U};
};

[[nodiscard]] auto runtime_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return merovingian::config::Config{
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

[[nodiscard]] auto join_exchange_call(merovingian::homeserver::HomeserverRuntime& runtime, std::string_view target)
    -> std::pair<bool, std::string>
{
    auto const transaction = merovingian::federation::OutboundTransaction{
        .destination = "remote.example.org:8448",
        .method = "GET",
        .target = std::string{target},
        .origin = "local.example.org",
        .body = {},
    };
    // No signing secret: the call resolves the destination, then refuses before
    // any network request, which is all these scenarios need.
    return merovingian::homeserver::perform_sync_outbound_call(
        runtime, merovingian::homeserver::OutboundAnswerTrust::unverified, "!room:remote.example.org", transaction,
        "ed25519:K001", {}, "test.diagnostic", 1U);
}
} // namespace

SCENARIO("Both calls of a federated join resolve the destination once",
         "[homeserver][federation][discovery-cache][outbound]")
{
    GIVEN("a runtime whose server discovery is cached over a reachable destination")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(runtime_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto network = std::make_unique<ScriptedDiscoveryNetwork>();
        auto* const scripted = network.get();
        runtime.discovery_network = std::move(network);
        runtime.cached_discovery =
            std::make_unique<merovingian::federation::CachedServerDiscovery>(*runtime.discovery_network, 60'000U, [] {
                return 1'000U;
            });

        WHEN("make_join and send_join are sent to the same destination in turn")
        {
            auto const make_join = join_exchange_call(runtime, "/_matrix/federation/v1/make_join/!r:x/@u:y");
            auto const after_make = scripted->calls().load();
            auto const send_join = join_exchange_call(runtime, "/_matrix/federation/v2/send_join/!r:x/$e");

            THEN("the second call does not repeat the discovery cascade")
            {
                REQUIRE(after_make > 0U);
                REQUIRE(scripted->calls().load() == after_make);
                // Both got past discovery: the refusal is the missing signing secret.
                REQUIRE_FALSE(make_join.first);
                REQUIRE_FALSE(send_join.first);
                REQUIRE(make_join.second == send_join.second);
                REQUIRE(make_join.second != "server discovery failed");
            }
        }
    }
}

SCENARIO("A join retried after its destination recovers is not refused by a remembered failure",
         "[homeserver][federation][discovery-cache][outbound]")
{
    GIVEN("a runtime whose destination failed discovery on the first attempt")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(runtime_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto network = std::make_unique<ScriptedDiscoveryNetwork>();
        auto* const scripted = network.get();
        scripted->reachable() = false;
        runtime.discovery_network = std::move(network);
        runtime.cached_discovery =
            std::make_unique<merovingian::federation::CachedServerDiscovery>(*runtime.discovery_network, 60'000U, [] {
                return 1'000U;
            });
        auto const failed = join_exchange_call(runtime, "/_matrix/federation/v1/make_join/!r:x/@u:y");
        REQUIRE_FALSE(failed.first);
        REQUIRE(failed.second == "server discovery failed");

        WHEN("the destination recovers and the join is retried")
        {
            scripted->reachable() = true;
            auto const retried = join_exchange_call(runtime, "/_matrix/federation/v1/make_join/!r:x/@u:y");

            THEN("discovery succeeds on the retry")
            {
                REQUIRE_FALSE(retried.first);
                REQUIRE(retried.second != "server discovery failed");
            }
        }
    }
}

// ADR-0928. A PDU recovery's calls are limited to `backfill.timeout` each. Discovery and the request used to get that
// time each, so one call could take twice its limit; its caller's limit on the whole recovery was then no limit.
SCENARIO("Server discovery and the request share the time-out of one outbound call",
         "[homeserver][federation][outbound][adr-0928][security]")
{
    GIVEN("a destination whose discovery takes more than a second, and a call that main can check by signature")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(runtime_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto network = std::make_unique<ScriptedDiscoveryNetwork>();
        // The runtime takes the network below; this pointer still scripts it and reads what it was asked.
        auto* const scripted = network.get();
        // The time-outs are in whole seconds, so discovery takes over one to leave the request less than 30.
        scripted->well_known_ms() = 1'100U;
        runtime.discovery_network = std::move(network);
        auto const key =
            merovingian::tests::require_value(merovingian::homeserver::ensure_runtime_server_signing_key(runtime));
        auto request_timeout = std::optional<std::uint32_t>{};
        runtime.test_worker_outbound_route = [&](merovingian::http::OutboundRequest const& request) {
            request_timeout = request.total_timeout_seconds;
            auto result = merovingian::http::OutboundResult{};
            result.ok = true;
            result.response.status = 200U;
            result.response.body = "{}";
            return result;
        };
        auto const transaction = merovingian::federation::OutboundTransaction{
            .destination = "remote.example.org",
            .method = "GET",
            .target = "/_matrix/federation/v1/event/$e",
            .origin = "local.example.org",
            .body = {},
        };
        auto const secret = [&] {
            return merovingian::core::SecretBuffer{runtime.database.signing_secret_key.bytes()};
        };

        WHEN("the call has thirty seconds")
        {
            auto const [ok, body] = merovingian::homeserver::perform_sync_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::signature_verified, "!room:remote.example.org",
                transaction, key.key_id, secret(), "test.diagnostic", 30U);

            THEN("the request gets what discovery left of them")
            {
                REQUIRE(ok);
                REQUIRE(body == "{}");
                // Half: a well-known server that takes twelve of thirty seconds is still heard.
                REQUIRE(scripted->well_known_timeout_seconds() > 12U);
                REQUIRE(scripted->well_known_timeout_seconds() <= 15U);
                auto const given = merovingian::tests::require_value(request_timeout);
                REQUIRE(given > 0U);
                REQUIRE(given < 30U);
            }
        }

        WHEN("the well-known host drops every packet and the call has two seconds")
        {
            scripted->well_known_ms() = 60'000U;
            auto const caller_has_deadline = GENERATE(false, true);
            // With a caller's deadline the call's own time-out is 180 s, so the shorter deadline must be what binds.
            auto const call = merovingian::homeserver::perform_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::signature_verified, "!room:remote.example.org",
                transaction, key.key_id, secret(), "test.diagnostic", caller_has_deadline ? 180U : 2U, 0U,
                caller_has_deadline ? std::optional{merovingian::homeserver::BoundedOutboundLimits{
                                          merovingian::homeserver::OutboundDeadline{2U}, std::chrono::seconds{1}}}
                                    : std::nullopt);

            THEN("discovery ends after half of them, and the server is asked on its federation port")
            {
                CAPTURE(caller_has_deadline, call.body);
                CHECK(call.ok);
                CHECK(scripted->well_known_timeout_seconds() == 1U);
                auto const given = merovingian::tests::require_value(request_timeout);
                REQUIRE(given == 1U);
            }
        }

        WHEN("the call has a deadline and no time-out of its own")
        {
            auto const call = merovingian::homeserver::perform_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::signature_verified, "!room:remote.example.org",
                transaction, key.key_id, secret(), "test.diagnostic", 0U, 0U,
                merovingian::homeserver::BoundedOutboundLimits{merovingian::homeserver::OutboundDeadline{30U},
                                                               std::chrono::seconds{1}});

            THEN("the deadline limits the request, which is never sent without a limit")
            {
                REQUIRE(call.ok);
                auto const given = merovingian::tests::require_value(request_timeout);
                REQUIRE(given > 0U);
                REQUIRE(given < 30U);
            }
        }

        WHEN("the call has neither a deadline nor a time-out")
        {
            auto const call = merovingian::homeserver::perform_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::signature_verified, "!room:remote.example.org",
                transaction, key.key_id, secret(), "test.diagnostic", 0U, 0U, std::nullopt);

            THEN("discovery and the request each keep a limit of their own")
            {
                REQUIRE(call.ok);
                REQUIRE(scripted->well_known_timeout_seconds() ==
                        merovingian::federation::dispatch_discovery_timeout_seconds);
                REQUIRE(request_timeout == merovingian::federation::OutboundCall{}.total_timeout_seconds);
            }
        }
    }
}
