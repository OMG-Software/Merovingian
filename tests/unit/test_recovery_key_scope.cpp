// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0949: a key lookup made for a recovery of missing PDU history has the recovery's time and little of it, and
// nobody else learns from what it had no time for.

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/CachedServerDiscovery.hpp"
#include "merovingian/federation/DiscoveryCachePolicy.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/federation/RemoteKeyCache.hpp"
#include "merovingian/federation/RemoteKeyFetchResult.hpp"
#include "merovingian/federation/RuntimeFederationConfig.hpp"
#include "merovingian/federation/ServerDiscoveryNetwork.hpp"
#include "merovingian/federation/ServerDiscoveryResult.hpp"
#include "merovingian/http/OutboundClient.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using merovingian::federation::RecoveryKeyQueue;
using merovingian::federation::RecoveryKeyScope;
using merovingian::federation::RecoveryKeyServers;
using namespace std::chrono_literals;

// The table and the queue belong to the process, which the unit tests share.
class ForgetOnExit final
{
public:
    ForgetOnExit()
    {
        RecoveryKeyServers::process().forget();
        RecoveryKeyQueue::process().forget();
    }
    ~ForgetOnExit() noexcept
    {
        RecoveryKeyServers::process().forget();
        RecoveryKeyQueue::process().forget();
    }
    ForgetOnExit(ForgetOnExit const&) = delete;
    auto operator=(ForgetOnExit const&) -> ForgetOnExit& = delete;
    ForgetOnExit(ForgetOnExit&&) = delete;
    auto operator=(ForgetOnExit&&) -> ForgetOnExit& = delete;
};

using merovingian::federation::CachedServerDiscovery;

// A server whose port 443 drops packets, so that the .well-known request uses up any time it is given. The time passes
// only on `now`.
class MuteWellKnown final : public merovingian::federation::ServerDiscoveryNetwork
{
public:
    [[nodiscard]] auto fetch_well_known(std::string_view /*server_name*/, std::uint32_t timeout_seconds)
        -> merovingian::federation::WellKnownServerResult override
    {
        m_waited.push_back(timeout_seconds);
        if (m_mute)
        {
            m_now += std::chrono::seconds{timeout_seconds};
        }
        if (auto const other = std::exchange(m_meanwhile, {}); other)
        {
            other();
        }
        return {false, false, {}, "no answer"};
    }
    [[nodiscard]] auto lookup_srv(std::string_view /*service_name*/)
        -> std::vector<merovingian::federation::SrvRecord> override
    {
        m_now += m_srv_takes;
        return {};
    }
    [[nodiscard]] auto lookup_addresses(std::string_view /*host*/,
                                        std::uint16_t /*port*/) -> merovingian::federation::ResolvedAddressSet override
    {
        return {
            m_has_address, m_has_address ? std::vector<std::string>{"203.0.113.20"} : std::vector<std::string>{}, {}};
    }

    [[nodiscard]] auto now() -> std::chrono::steady_clock::time_point&
    {
        return m_now;
    }

    [[nodiscard]] auto mute() -> bool&
    {
        return m_mute;
    }

    [[nodiscard]] auto has_address() -> bool&
    {
        return m_has_address;
    }

    [[nodiscard]] auto srv_takes() -> std::chrono::seconds&
    {
        return m_srv_takes;
    }

    // What another thread does while the next .well-known request waits.
    [[nodiscard]] auto meanwhile() -> std::function<void()>&
    {
        return m_meanwhile;
    }

    // The seconds of each .well-known request.
    [[nodiscard]] auto waited() -> std::vector<std::uint32_t>&
    {
        return m_waited;
    }

private:
    std::chrono::steady_clock::time_point m_now{std::chrono::hours{1}};
    bool m_mute{true};
    bool m_has_address{true};
    std::chrono::seconds m_srv_takes{0};
    std::function<void()> m_meanwhile{};
    std::vector<std::uint32_t> m_waited{};
};

} // namespace

SCENARIO("A key lookup has three seconds inside a recovery and all its time outside", "[federation][pdu_recovery]")
{
    GIVEN("a resolver with a timeout of 30 seconds that notes the time of each step")
    {
        auto const forget = ForgetOnExit{};
        auto store = merovingian::database::PersistentStore{};
        auto client = merovingian::http::OutboundClient{};
        auto times = std::vector<std::uint32_t>{};
        auto const resolver = merovingian::federation::make_remote_key_resolver(
            store, client, 30U,
            [] {
                return std::uint64_t{1U};
            },
            [](std::string_view, std::uint32_t) {
                auto found = merovingian::federation::ServerDiscoveryResult{};
                found.discovery_allowed = true;
                return found;
            },
            [&times](merovingian::http::OutboundClient&, std::string_view, std::uint32_t seconds) {
                times.push_back(seconds);
                return merovingian::federation::RemoteKeyFetchResult{false, {}, "no answer"};
            });
        auto const look_up = [&resolver] {
            auto lookup = RecoveryKeyScope::Lookup{"keys.example", "ed25519:a"};
            REQUIRE(!lookup.refused());
            auto const found = resolver("keys.example", "ed25519:a").has_value();
            std::ignore = lookup.ended(found);
        };

        WHEN("a key is looked up outside a recovery, in one with 40 seconds left, in one with a second, and in none")
        {
            look_up();
            {
                auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 40s};
                look_up();
                CHECK(RecoveryKeyScope::lookup_deadline() == std::nullopt);
            }
            {
                auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1s};
                look_up();
            }
            look_up();

            THEN("each had the time of its caller")
            {
                CHECK(times == std::vector<std::uint32_t>{30U, 3U, 1U, 30U});
            }
        }

        WHEN("a key is looked up in place of a recovery, with 10 seconds")
        {
            {
                auto const instead = RecoveryKeyScope{RecoveryKeyScope::Clock::now() + 10s};
                CHECK(!RecoveryKeyScope::made_for_recovery());
                look_up();
                look_up();
            }

            THEN("each lookup may use them, and nothing is learnt for the recoveries")
            {
                CHECK(times == std::vector<std::uint32_t>{10U, 10U});
                CHECK(RecoveryKeyServers::process().names() == 0U);
            }
        }

        WHEN("a recovery whose time is over needs a key")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now()};
            auto const lookup = RecoveryKeyScope::Lookup{"keys.example", "ed25519:a"};

            THEN("it is not looked up")
            {
                CHECK(lookup.refused());
            }
        }
    }
}

SCENARIO("The .well-known request leaves time for the federation port", "[federation][pdu_recovery]")
{
    GIVEN("lookups with 30 seconds, and with the three of a recovery")
    {
        auto const forget = ForgetOnExit{};
        auto const well_known_wait = [] {
            auto const lookup = RecoveryKeyScope::Lookup{"keys.example", "ed25519:a"};
            REQUIRE(!lookup.refused());
            return RecoveryKeyScope::well_known_wait();
        };

        WHEN("each begins")
        {
            auto ordinary = 0s;
            auto hurried = 0s;
            {
                auto const instead = RecoveryKeyScope{RecoveryKeyScope::Clock::now() + 30s};
                ordinary = well_known_wait();
            }
            {
                auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1h};
                hurried = well_known_wait();
            }

            THEN("the request has half of the time, or two seconds of three")
            {
                CHECK(ordinary == 15s);
                CHECK(hurried == 2s);
            }
        }
    }
}

// ADR-0928. The request for .well-known costs every call its time when port 443 drops packets, unless the result is
// kept. Kept for everybody it would send them to the wrong place, if the server delegates and only answers slowly.
SCENARIO("A discovery that waited in vain for .well-known serves those who would wait no longer",
         "[federation][pdu_recovery][discovery-cache][adr-0928]")
{
    GIVEN("a discovery cache in front of a server whose .well-known request is not answered")
    {
        auto network = MuteWellKnown{};
        // The cache's millisecond clock stands still, so no entry expires. Only a waiting request moves now().
        auto cache = CachedServerDiscovery{network, 60000U,
                                           [] {
                                               return std::uint64_t{1U};
                                           },
                                           1024U,
                                           [&network] {
                                               return network.now();
                                           }};
        using Waits = std::vector<std::uint32_t>;
        // Discovers the server with time for every step. Whether it was found.
        auto const hurried = [&](std::uint32_t seconds) {
            return cache.discover_until("a.example", seconds, network.now() + 1h).discovery_allowed;
        };
        auto const ordinary = [&](std::uint32_t seconds) {
            return cache.discover("a.example", seconds).discovery_allowed;
        };

        WHEN("a call waited five seconds")
        {
            REQUIRE(hurried(5U));

            THEN("nobody who would wait as long or less waits again")
            {
                CHECK(hurried(5U));
                CHECK(hurried(1U));
                CHECK(ordinary(5U));
                CHECK(network.waited() == Waits{5U});
            }

            THEN("one who would wait longer does, and that result serves the longer wait")
            {
                CHECK(hurried(6U));
                CHECK(hurried(6U));
                CHECK(hurried(5U));
                CHECK(network.waited() == Waits{5U, 6U});
            }

            THEN("an ordinary lookup waits, and its result serves everybody, as it always has")
            {
                CHECK(ordinary(6U));
                // An ordinary result carries no mark of a wait in vain, so it serves a longer wait too.
                CHECK(hurried(9U));
                CHECK(ordinary(30U));
                CHECK(network.waited() == Waits{5U, 6U});
            }
        }

        WHEN("a call waited nine seconds, one less than event delivery does")
        {
            // Event delivery waits ten seconds, so a result after nine is still not good enough for it.
            REQUIRE(hurried(9U));

            THEN("one that would wait for ten or more waits")
            {
                CHECK(hurried(30U));
                CHECK(network.waited() == Waits{9U, 30U});
            }
        }

        WHEN("a call waited ten seconds")
        {
            REQUIRE(hurried(10U));

            THEN("that serves everybody, however long they would wait")
            {
                CHECK(hurried(30U));
                CHECK(ordinary(30U));
                CHECK(network.waited() == Waits{10U});
            }
        }

        WHEN("a call waited fifteen seconds, and one asks that does not take ten for enough")
        {
            REQUIRE(hurried(15U));
            auto const own_wait = [&](std::uint32_t seconds) {
                return cache
                    .discover_until("a.example", seconds, network.now() + 1h,
                                    merovingian::federation::DiscoveryCachePolicy::own_well_known_wait)
                    .discovery_allowed;
            };

            THEN("it waits if it would wait longer, and only then")
            {
                CHECK(own_wait(15U));
                CHECK(own_wait(16U));
                CHECK(network.waited() == Waits{15U, 16U});
            }

            THEN("a remembered failure serves it like any other")
            {
                network.has_address() = false;
                // An ordinary failure is remembered without its wait, so no wait is too long to be served it.
                CHECK(!cache.discover("b.example", 5U).discovery_allowed);
                CHECK(!cache
                           .discover_until("b.example", 30U, network.now() + 1h,
                                           merovingian::federation::DiscoveryCachePolicy::own_well_known_wait)
                           .discovery_allowed);
                CHECK(network.waited() == Waits{15U, 5U});
            }
        }

        WHEN("no address is found after that wait")
        {
            network.has_address() = false;
            auto const found = hurried(5U);

            THEN("the failure is not kept, because the time may be its cause")
            {
                CHECK(!found);
                CHECK(cache.size() == 0U);
            }
        }

        WHEN("the request fails long before its time is up")
        {
            network.mute() = false;
            auto const found = hurried(3U);

            THEN("the result is as good as any other, and serves everybody")
            {
                CHECK(found);
                CHECK(hurried(30U));
                CHECK(network.waited() == Waits{3U});
            }
        }

        WHEN("another call discovers the server at the same time, and waits longer")
        {
            network.meanwhile() = [&] {
                // The inner call runs while the outer one still waits, so the outer one stores its result last.
                CHECK(hurried(6U));
            };
            REQUIRE(hurried(3U));

            THEN("its result stays, although it came first")
            {
                CHECK(hurried(6U));
                CHECK(network.waited() == Waits{3U, 6U});
            }
        }

        WHEN("an ordinary lookup is made at the same time")
        {
            network.meanwhile() = [&] {
                CHECK(ordinary(1U));
            };
            REQUIRE(hurried(3U));

            THEN("its result stays")
            {
                CHECK(hurried(30U));
                CHECK(network.waited() == Waits{3U, 1U});
            }
        }

        WHEN("another call discovers the server at the same time, and waits less")
        {
            network.meanwhile() = [&] {
                CHECK(hurried(2U));
            };
            REQUIRE(hurried(3U));

            THEN("the longer wait replaces it")
            {
                CHECK(hurried(3U));
                CHECK(network.waited() == Waits{3U, 2U});
            }
        }

        WHEN("the time is over before it begins")
        {
            auto const result = cache.discover_until("a.example", 1U, network.now() - 1s);

            THEN("nothing is asked and nothing is kept")
            {
                CHECK(!result.discovery_allowed);
                CHECK(network.waited().empty());
                CHECK(cache.size() == 0U);
            }
        }

        WHEN("the time ends with the SRV record")
        {
            // The SRV lookup alone takes longer than the four seconds there are.
            network.srv_takes() = 5s;
            auto const result = cache.discover_until("a.example", 1U, network.now() + 4s);

            THEN("no address is asked for, and nothing is kept")
            {
                CHECK(!result.discovery_allowed);
                CHECK(cache.size() == 0U);
            }
        }
    }
}

// ADR-0928. A remembered failure is never served to whoever asks for successes only, so it says nothing against a
// server that has been found since, however little time that lookup had.
SCENARIO("A server that is back is remembered although it does not answer for .well-known",
         "[federation][pdu_recovery][discovery-cache][adr-0928]")
{
    GIVEN("a server that was not found a moment ago, and is up again with port 443 closed off")
    {
        auto network = MuteWellKnown{};
        auto cache = CachedServerDiscovery{network, 60000U,
                                           [] {
                                               return std::uint64_t{1U};
                                           },
                                           1024U,
                                           [&network] {
                                               return network.now();
                                           }};
        network.mute() = false;
        network.has_address() = false;
        REQUIRE(!cache.discover("a.example", 1U).discovery_allowed);
        REQUIRE(cache.size() == 1U);
        network.mute() = true;
        network.has_address() = true;
        network.waited().clear();
        auto const successes_only = [&](std::uint32_t seconds) {
            return cache
                .discover_until("a.example", seconds, network.now() + 1h,
                                merovingian::federation::DiscoveryCachePolicy::successes_only)
                .discovery_allowed;
        };

        WHEN("calls that are not served a failure go to it")
        {
            REQUIRE(successes_only(3U));
            REQUIRE(successes_only(3U));

            THEN("only the first waits, and the failure is forgotten for everybody")
            {
                CHECK(network.waited() == std::vector<std::uint32_t>{3U});
                CHECK(cache.discover("a.example", 1U).discovery_allowed);
                CHECK(network.waited() == std::vector<std::uint32_t>{3U});
            }
        }
    }
}

// ADR-0928. Whoever answers with the name's certificate at the place that was found is the server, whatever .well-known
// would have said.
SCENARIO("An answer from the place that was found without .well-known makes the result good for everybody",
         "[federation][pdu_recovery][discovery-cache][adr-0928]")
{
    GIVEN("a server that was found after one second of waiting for .well-known")
    {
        auto clock = std::uint64_t{1000U};
        auto network = MuteWellKnown{};
        auto cache = CachedServerDiscovery{network, 60000U,
                                           [&clock] {
                                               return clock;
                                           },
                                           1024U,
                                           [&network] {
                                               return network.now();
                                           }};
        using Waits = std::vector<std::uint32_t>;
        auto used = cache.discover_until("a.example", 1U, network.now() + 1h);
        REQUIRE(used.discovery_allowed);
        auto const longer = [&] {
            return cache.discover_until("a.example", 30U, network.now() + 1h).discovery_allowed;
        };

        WHEN("a request to that place is answered")
        {
            // Most of the lifetime of 60 seconds passes before the proof arrives.
            clock += 50000U;
            cache.confirm("a.example", used);

            THEN("one who would wait longer is served too")
            {
                CHECK(longer());
                CHECK(cache.discover("a.example", 30U).discovery_allowed);
                CHECK(network.waited() == Waits{1U});
            }

            THEN("the result does not live longer for it")
            {
                // The entry is now 60 seconds old: confirming it did not make it any younger.
                clock += 10000U;
                CHECK(longer());
                CHECK(network.waited() == Waits{1U, 30U});
            }
        }

        WHEN("the answer comes while another lookup, with less time than most, still waits")
        {
            network.meanwhile() = [&] {
                cache.confirm("a.example", used);
            };
            // The proof arrives while this request waits, so the entry has no wait in vain left when it is stored.
            REQUIRE(cache.discover_until("a.example", 2U, network.now() + 1h).discovery_allowed);

            THEN("what that lookup finds does not take the proof back")
            {
                CHECK(longer());
                CHECK(network.waited() == Waits{1U, 2U});
            }
        }

        WHEN("the request went to another place than the one that is remembered")
        {
            // Another host, another port or another certificate name: each alone makes it another place.
            auto const differs = GENERATE(0, 1, 2);
            if (differs == 0)
            {
                used.resolved_host = "elsewhere.example";
            }
            else if (differs == 1)
            {
                ++used.resolved_port;
            }
            else
            {
                used.tls_server_name = "elsewhere.example";
            }
            cache.confirm("a.example", used);

            THEN("its answer proves nothing about the remembered one")
            {
                CAPTURE(differs);
                CHECK(longer());
                CHECK(network.waited() == Waits{1U, 30U});
            }
        }

        WHEN("the request was made to another server")
        {
            cache.confirm("b.example", used);

            THEN("nothing is remembered for that one, and nothing changes for this one")
            {
                CHECK(cache.size() == 1U);
                CHECK(longer());
                CHECK(network.waited() == Waits{1U, 30U});
            }
        }

        WHEN("the answer comes after the lifetime of the result")
        {
            clock += 60000U;
            cache.confirm("a.example", used);

            THEN("nothing is left to confirm")
            {
                CHECK(cache.size() == 0U);
            }
        }
    }
}

SCENARIO("A scope for key lookups ends without a trace, and the one around it counts again",
         "[federation][pdu_recovery]")
{
    GIVEN("a recovery that opens another within it")
    {
        auto const forget = ForgetOnExit{};
        auto const deadline_of_a_lookup = [] {
            auto const lookup = RecoveryKeyScope::Lookup{"keys.example", "ed25519:a"};
            return RecoveryKeyScope::lookup_deadline();
        };

        WHEN("the inner one ends, and then the outer one")
        {
            auto after_inner = std::optional<RecoveryKeyScope::Clock::time_point>{};
            auto const outer_deadline = RecoveryKeyScope::Clock::now() + 1s;
            {
                auto const outer = RecoveryKeyScope{"outer.example", outer_deadline};
                {
                    auto const inner = RecoveryKeyScope{"inner.example", RecoveryKeyScope::Clock::now() + 2s};
                    CHECK(deadline_of_a_lookup() > outer_deadline);
                }
                CHECK(RecoveryKeyScope::made_for_recovery());
                CHECK(RecoveryKeyScope::delivering_domain() == "outer.example");
                after_inner = deadline_of_a_lookup();
            }

            THEN("lookups have the time of the outer one after the first, and all theirs after the second")
            {
                CHECK(after_inner == outer_deadline);
                CHECK(!RecoveryKeyScope::made_for_recovery());
                CHECK(RecoveryKeyScope::delivering_domain().empty());
                CHECK(deadline_of_a_lookup() == std::nullopt);
            }
        }
    }
}

SCENARIO("A lookup a recovery may not wait for is queued", "[federation][pdu_recovery][security]")
{
    GIVEN("a recovery")
    {
        auto const forget = ForgetOnExit{};
        auto& servers = RecoveryKeyServers::process();
        auto& queue = RecoveryKeyQueue::process();
        auto const now = RecoveryKeyScope::Clock::now();
        auto const queued = [&queue] {
            auto const item = queue.take(RecoveryKeyScope::Clock::now());
            return item.has_value() ? item->server_name + " " + item->key_id : std::string{};
        };

        WHEN("it has less than three seconds, and uses them up")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", now + 50ms};
            auto lookup = RecoveryKeyScope::Lookup{"Slow.example", "ed25519:a"};
            std::this_thread::sleep_until(now + 50ms);
            CHECK(lookup.ended(false));

            THEN("the name is queued, and not paused")
            {
                CHECK(queued() == "Slow.example ed25519:a");
                CHECK(servers.try_begin("slow.example", now + 1s) == RecoveryKeyServers::Decision::ask);
            }
        }

        WHEN("the neighbours of a server have used up what their domain may cost")
        {
            for (auto count = 0; count < 5; ++count)
            {
                servers.finish("evil" + std::to_string(count) + ".nom.li", RecoveryKeyServers::Outcome::timed_out,
                               RecoveryKeyServers::longest_wait, now);
            }
            auto const recovery = RecoveryKeyScope{"origin.example", now + 1h};
            auto const lookup = RecoveryKeyScope::Lookup{"honest.nom.li", "ed25519:b"};

            THEN("the lookup is refused and queued")
            {
                CHECK(lookup.refused());
                CHECK(queued() == "honest.nom.li ed25519:b");
            }
        }

        WHEN("the server is paused itself, or answers at once that it has no such key")
        {
            servers.finish("silent.example", RecoveryKeyServers::Outcome::timed_out, RecoveryKeyServers::longest_wait,
                           now);
            auto const recovery = RecoveryKeyScope{"origin.example", now + 1h};
            CHECK(RecoveryKeyScope::Lookup{"silent.example", "ed25519:a"}.refused());
            auto lookup = RecoveryKeyScope::Lookup{"other.example", "ed25519:a"};
            CHECK(!lookup.ended(false));

            THEN("nothing is queued")
            {
                CHECK(queue.size() == 0U);
            }
        }
    }
}

SCENARIO("A key that any lookup got ends the pause of its server", "[federation][pdu_recovery]")
{
    GIVEN("a server that let a recovery's lookup run out of time")
    {
        auto const forget = ForgetOnExit{};
        auto& servers = RecoveryKeyServers::process();
        auto const now = RecoveryKeyScope::Clock::now();
        servers.finish("keys.example", RecoveryKeyServers::Outcome::timed_out, RecoveryKeyServers::longest_wait, now);
        REQUIRE(servers.try_begin("keys.example", now) == RecoveryKeyServers::Decision::paused);
        auto store = merovingian::database::PersistentStore{};
        auto client = merovingian::http::OutboundClient{};
        auto const resolver = merovingian::federation::make_remote_key_resolver(
            store, client, 30U,
            [] {
                return std::uint64_t{1U};
            },
            [](std::string_view, std::uint32_t) {
                auto found = merovingian::federation::ServerDiscoveryResult{};
                found.discovery_allowed = true;
                return found;
            },
            [](merovingian::http::OutboundClient&, std::string_view server_name, std::uint32_t) {
                auto answer = merovingian::federation::RemoteKeyFetchResult{};
                answer.ok = true;
                answer.response.server_name = server_name;
                answer.response.valid_until_ts = 2U;
                return answer;
            });

        WHEN("an ordinary lookup gets the server's keys, whatever they are")
        {
            std::ignore = resolver("keys.example", "ed25519:a");

            THEN("a recovery may ask it again")
            {
                CHECK(servers.try_begin("keys.example", now) == RecoveryKeyServers::Decision::ask);
            }
        }
    }

    GIVEN("a server with a stored key whose domain has used up its waiting")
    {
        auto const forget = ForgetOnExit{};
        auto& servers = RecoveryKeyServers::process();
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::store_server_signing_key(store, {"stored.nom.li", "ed25519:old", "AA", 1U}));
        auto const now = RecoveryKeyScope::Clock::now();
        for (auto count = 0; count < 5; ++count)
        {
            servers.finish("evil" + std::to_string(count) + ".nom.li", RecoveryKeyServers::Outcome::timed_out,
                           RecoveryKeyServers::longest_wait, now);
        }

        WHEN("a recovery needs another key of it, and one of a server nothing is stored of")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", now + 1h};
            std::ignore = merovingian::federation::find_cached_remote_key(store, "stored.nom.li", "ed25519:new");
            std::ignore = merovingian::federation::find_cached_remote_key(store, "new.nom.li", "ed25519:new");

            THEN("only the second is refused")
            {
                CHECK(!RecoveryKeyScope::Lookup{"stored.nom.li", "ed25519:new"}.refused());
                CHECK(RecoveryKeyScope::Lookup{"new.nom.li", "ed25519:new"}.refused());
            }
        }
    }
}

// ADR-0941. A server that delegates with a slow .well-known file was looked for at its own name, and its events were
// lost.
SCENARIO("A lookup from the queue waits for .well-known itself",
         "[federation][key-resolution][pdu_recovery][discovery-cache][adr-0941][security]")
{
    GIVEN("a server that was found without .well-known by a lookup that waited twenty seconds")
    {
        auto const forget = ForgetOnExit{};
        auto config = merovingian::federation::RuntimeFederationConfig{};
        config.server_name = "local.example.org";
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto network = MuteWellKnown{};
        // The deadline of a lookup is on the real clock.
        network.now() = std::chrono::steady_clock::now();
        auto cache = CachedServerDiscovery{network, 60000U,
                                           [] {
                                               return std::uint64_t{1U};
                                           },
                                           1024U,
                                           [&network] {
                                               return network.now();
                                           }};
        REQUIRE(cache.discover_until("keys.example", 20U, network.now() + 1h).discovery_allowed);
        auto store = merovingian::database::PersistentStore{};
        auto client = merovingian::http::OutboundClient{};
        runtime.remote_key_resolver =
            merovingian::federation::make_persistent_remote_key_resolver(store, client, cache, 60U, {});
        network.has_address() = false;
        network.now() = std::chrono::steady_clock::now();
        auto const look_up = [&runtime] {
            std::ignore = merovingian::federation::resolve_verification_key(runtime, {}, "keys.example", "ed25519:a");
        };

        WHEN("a lookup from the queue has a minute for each step")
        {
            auto const instead = RecoveryKeyScope{RecoveryKeyScope::Clock::now() + 120s};
            look_up();

            THEN("it waits again, for its whole minute")
            {
                CHECK(network.waited() == std::vector<std::uint32_t>{20U, 60U});
            }
        }

        WHEN("a recovery asks for the key")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1h};
            look_up();

            THEN("it uses the place that is known")
            {
                CHECK(network.waited() == std::vector<std::uint32_t>{20U});
            }
        }
    }
}

// ADR-0941. The place found without .well-known is kept for a while. The next lookup used it, was told at once that
// there is no such key, and that was remembered as if the server itself had said so.
SCENARIO("No key at a place that was found without .well-known says little of the server",
         "[federation][key-resolution][pdu_recovery][discovery-cache][adr-0941][security]")
{
    GIVEN("a server that was found after two seconds without .well-known, where nobody has its key")
    {
        auto const forget = ForgetOnExit{};
        auto config = merovingian::federation::RuntimeFederationConfig{};
        config.server_name = "local.example.org";
        config.key_resolution_failure_ttl_seconds = 60U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto network = MuteWellKnown{};
        auto cache = CachedServerDiscovery{network, 60000U,
                                           [] {
                                               return std::uint64_t{1U};
                                           },
                                           1024U,
                                           [&network] {
                                               return network.now();
                                           }};
        auto const discover = [&](std::string_view server_name) {
            return cache.discover_until(server_name, 2U, network.now() + 1h);
        };
        auto const place = discover("keys.example");
        REQUIRE(place.well_known_ran_out);
        auto store = merovingian::database::PersistentStore{};
        auto client = merovingian::http::OutboundClient{};
        runtime.remote_key_resolver = merovingian::federation::make_remote_key_resolver(
            store, client, 30U,
            [] {
                return std::uint64_t{1U};
            },
            [&discover](std::string_view server_name, std::uint32_t) {
                return discover(server_name);
            },
            [](merovingian::http::OutboundClient&, std::string_view, std::uint32_t) {
                return merovingian::federation::RemoteKeyFetchResult{false, {}, "connection refused"};
            });

        WHEN("a recovery asks there")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1h};
            std::ignore = merovingian::federation::resolve_verification_key(runtime, {}, "keys.example", "ed25519:a");

            THEN("the key is looked up with more time, and nothing is remembered")
            {
                CHECK(network.waited().size() == 1U);
                CHECK(runtime.key_resolution_failures.empty());
                CHECK(RecoveryKeyQueue::process().size() == 1U);
            }
        }

        WHEN("a recovery asks there, and then another server that says at once it has no such key")
        {
            auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1h};
            std::ignore = merovingian::federation::resolve_verification_key(runtime, {}, "keys.example", "ed25519:a");
            auto other = RecoveryKeyScope::Lookup{"other.example", "ed25519:a"};
            REQUIRE(!other.refused());

            THEN("the first server's missing answer is not held against the other")
            {
                CHECK(!other.ended(false));
                CHECK(RecoveryKeyQueue::process().size() == 1U);
            }
        }

        WHEN("an answer from there has shown that it is the server, and a recovery asks")
        {
            cache.confirm("keys.example", place);
            auto const recovery = RecoveryKeyScope{"origin.example", RecoveryKeyScope::Clock::now() + 1h};
            std::ignore = merovingian::federation::resolve_verification_key(runtime, {}, "keys.example", "ed25519:a");

            THEN("its word counts")
            {
                CHECK(network.waited().size() == 1U);
                CHECK(runtime.key_resolution_failures.size() == 1U);
                CHECK(RecoveryKeyQueue::process().size() == 0U);
            }
        }
    }
}
