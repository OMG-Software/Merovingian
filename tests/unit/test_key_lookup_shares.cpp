// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// How the key lookups that other servers make necessary are shared between their domains (ADR-0966).
//
// Spec: server-server-api.md, "Retrieving server keys". It sets no limit; the budget is this project's decision.

#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationRuntimeState.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/federation/RuntimeFederationConfig.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace
{

namespace federation = merovingian::federation;
using federation::RecoveryKeyQueue;
using federation::RecoveryKeyScope;
using federation::RecoveryKeyServers;

// A runtime that finds no key of any server, and counts who asked for lookups.
class SharesFixture final
{
public:
    explicit SharesFixture(std::uint32_t budget)
    {
        forget();
        auto config = federation::RuntimeFederationConfig{};
        config.key_resolution_per_ip_rate = {budget, 3600U};
        config.key_resolution_max_in_flight = 16U;
        m_runtime = federation::make_federation_runtime_state(config);
        m_runtime.remote_key_resolver = [this](std::string_view, std::string_view) {
            if (m_during_lookup)
            {
                m_during_lookup();
            }
            return std::optional<federation::FederationRemoteRuntime>{};
        };
    }
    SharesFixture(SharesFixture const&) = delete;
    auto operator=(SharesFixture const&) -> SharesFixture& = delete;
    SharesFixture(SharesFixture&&) = delete;
    auto operator=(SharesFixture&&) -> SharesFixture& = delete;
    ~SharesFixture()
    {
        forget();
    }

    // Whether a lookup of a name never asked before is made for `server`.
    [[nodiscard]] auto given_to(std::string_view server) -> bool
    {
        return !federation::resolve_verification_key_caused_by(m_runtime, server, next_name(), "ed25519:a")
                    .locally_denied;
    }

    // How many of `count` such lookups are made.
    [[nodiscard]] auto given(std::string_view server, int count) -> int
    {
        auto made = 0;
        for (auto number = 0; number < count; ++number)
        {
            made += given_to(server) ? 1 : 0;
        }
        return made;
    }

    [[nodiscard]] auto given_to_recovery(std::string_view server, int count) -> int
    {
        auto const recovery = RecoveryKeyScope{server, RecoveryKeyScope::Clock::now() + std::chrono::hours{1}};
        return given(server, count);
    }

    // Calls `action` within each lookup, while it holds its slot.
    auto during_lookup(std::function<void()> action) -> void
    {
        m_during_lookup = std::move(action);
    }

    [[nodiscard]] auto runtime() -> federation::FederationRuntimeState&
    {
        return m_runtime;
    }

private:
    static auto forget() -> void
    {
        RecoveryKeyServers::process().forget();
        RecoveryKeyQueue::process().forget();
    }

    [[nodiscard]] auto next_name() -> std::string
    {
        return "s" + std::to_string(m_next++) + ".example";
    }

    federation::FederationRuntimeState m_runtime{};
    std::function<void()> m_during_lookup{};
    int m_next{0};
};

} // namespace

SCENARIO("One server cannot use up the key lookups that events of others need",
         "[federation][inbound][key-resolution][security][adr-0966]")
{
    GIVEN("a server that makes four lookups for one source in a window")
    {
        auto fixture = SharesFixture{4U};

        WHEN("the servers of one domain cause as many lookups as they can")
        {
            REQUIRE(fixture.given("m1.evil.example", 3) + fixture.given("m2.evil.example", 9) == 4);

            THEN("another domain has all of its own, and so has a server that main could not verify")
            {
                CHECK(fixture.given("good.example", 9) == 4);
                CHECK(fixture.given("", 9) == 4);
                CHECK(fixture.given("m3.evil.example", 1) == 0);
            }

            THEN("the recoveries of missing history have theirs too")
            {
                CHECK(fixture.given_to_recovery("good.example", 9) == 4);
            }
        }

        WHEN("a recovery uses up what recoveries may resolve")
        {
            REQUIRE(fixture.given_to_recovery("evil.example", 9) == 4);

            THEN("an event that another server relays still has its lookup, and one of the same domain too")
            {
                CHECK(fixture.given_to("good.example"));
                CHECK(fixture.given_to("evil.example"));
            }
        }

        WHEN("ten domains cause as many lookups as they can")
        {
            auto taken = 0;
            for (auto number = 0; number < 10; ++number)
            {
                auto const part = fixture.given("evil" + std::to_string(number) + ".example", 9);
                CHECK(part <= 4);
                taken += part;
            }

            THEN("less than the total is gone, and a domain that comes then has a lookup")
            {
                CHECK(taken < 32);
                CHECK(fixture.given_to("good.example"));
            }
        }

        WHEN("very many domains cause lookups")
        {
            auto taken = 0;
            for (auto number = 0; number < 200; ++number)
            {
                taken += fixture.given("evil" + std::to_string(number) + ".example", 2);
            }

            THEN("they get no more than the total, and those that got none are not remembered")
            {
                CHECK(taken == 32);
                CHECK(fixture.runtime().key_resolution_buckets.front().by_causing_domain.size() <= 32U);
            }
        }

        WHEN("the window is over")
        {
            REQUIRE(fixture.given("evil.example", 9) == 4);
            fixture.runtime().key_resolution_buckets.front().window_start -= std::chrono::hours{1};

            THEN("the domain has its lookups again")
            {
                CHECK(fixture.given("evil.example", 9) == 4);
            }
        }
    }
}

SCENARIO("A lookup refused for want of room is made in its domain's turn",
         "[federation][inbound][key-resolution][security][adr-0966]")
{
    GIVEN("a domain that has used up its lookups with many names")
    {
        auto fixture = SharesFixture{4U};
        auto& queue = RecoveryKeyQueue::process();
        REQUIRE(fixture.given("evil.example", 20) == 4);
        REQUIRE(queue.size() == 16U);

        WHEN("another domain is refused too")
        {
            REQUIRE(fixture.given("good.example", 5) == 4);

            THEN("its name is among the first two that are looked up")
            {
                // The names are numbered in the order they were asked for: the last is good.example's.
                auto const now = RecoveryKeyQueue::Clock::now();
                auto const first = queue.take(now);
                auto const second = queue.take(now);
                REQUIRE(first.has_value());
                REQUIRE(second.has_value());
                auto const is_good = [](auto const& lookup) {
                    return lookup.has_value() && lookup->server_name == "s24.example";
                };
                CHECK((is_good(first) || is_good(second)));
            }
        }

        WHEN("a server that main could not verify is refused")
        {
            REQUIRE(fixture.given("", 5) == 4);

            THEN("nothing is queued for it: a worker would choose whose turn it uses")
            {
                CHECK(queue.size() == 16U);
            }
        }
    }

    GIVEN("a domain whose recoveries have used up their lookups")
    {
        auto fixture = SharesFixture{4U};

        WHEN("one more is refused")
        {
            REQUIRE(fixture.given_to_recovery("evil.example", 5) == 4);

            THEN("it is queued")
            {
                CHECK(RecoveryKeyQueue::process().holds("s4.example"));
            }
        }
    }
}

SCENARIO("One domain with slow key servers does not hold the slots of the others",
         "[federation][inbound][key-resolution][security][adr-0966]")
{
    GIVEN("a server that makes sixteen lookups at once, and one domain whose lookups do not end")
    {
        auto fixture = SharesFixture{1000U};
        auto running = 0;
        auto others = 0;
        // Each lookup causes the next one before it ends.
        auto refused = false;
        fixture.during_lookup([&] {
            if (refused)
            {
                return;
            }
            ++running;
            if (!fixture.given_to("evil.example") && !refused)
            {
                refused = true;
                others += fixture.given_to("good.example") ? 1 : 0;
                others += fixture.given_to_recovery("good.example", 1);
            }
        });

        WHEN("it causes as many as it can")
        {
            REQUIRE(fixture.given_to("evil.example"));

            THEN("it holds two slots, the others find one, and all are free in the end")
            {
                CHECK(running == 2);
                CHECK(others == 2);
                CHECK(fixture.runtime().key_resolutions_in_flight == 0U);
                CHECK(fixture.runtime().key_resolutions_in_flight_by_domain.empty());
            }
        }
    }
}
