// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0949: the places among the recoveries of missing PDU history, and the time a request gives them.
// Tags: [pdu_recovery].

#include "../support/RequireValue.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"
#include "merovingian/homeserver/PduRecoveryPermit.hpp"
#include "merovingian/homeserver/PduRecoveryScope.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using merovingian::federation::RecoveryKeyScope;
using merovingian::federation::RecoveryKeyServers;
using merovingian::homeserver::max_pdu_recoveries;
using merovingian::homeserver::pdu_recovery_cap;
using merovingian::homeserver::PduRecoveryLedger;
using merovingian::homeserver::PduRecoveryPermit;
using merovingian::homeserver::PduRecoveryScope;
using std::chrono::steady_clock;

constexpr auto relay_threads = std::uint32_t{32U};
constexpr auto timeout = std::chrono::seconds{45};

[[nodiscard]] auto acquire(std::string const& origin) -> std::optional<PduRecoveryPermit>
{
    return PduRecoveryPermit::try_acquire(origin, relay_threads, timeout);
}

// The ledger and the table of key servers belong to the process, which the unit tests share.
class ForgetOnExit final
{
public:
    ForgetOnExit()
    {
        PduRecoveryLedger::process().forget();
        RecoveryKeyServers::process().forget();
        merovingian::federation::RecoveryKeyQueue::process().forget();
    }
    ~ForgetOnExit() noexcept
    {
        PduRecoveryLedger::process().forget();
        RecoveryKeyServers::process().forget();
        merovingian::federation::RecoveryKeyQueue::process().forget();
    }
    ForgetOnExit(ForgetOnExit const&) = delete;
    auto operator=(ForgetOnExit const&) -> ForgetOnExit& = delete;
    ForgetOnExit(ForgetOnExit&&) = delete;
    auto operator=(ForgetOnExit&&) -> ForgetOnExit& = delete;
};

} // namespace

SCENARIO("Recoveries never hold more than a quarter of the relay threads", "[homeserver][pdu_recovery]")
{
    GIVEN("pools of different sizes")
    {
        WHEN("the number of recoveries allowed at once is worked out")
        {
            THEN("it is a quarter of the pool, at least one and at most the fixed maximum")
            {
                CHECK(pdu_recovery_cap(1U) == 1U);
                CHECK(pdu_recovery_cap(8U) == 2U);
                CHECK(pdu_recovery_cap(32U) == 8U);
                CHECK(pdu_recovery_cap(512U) == max_pdu_recoveries);
            }
        }
    }
}

SCENARIO("A recovery permit is one place for its account and one of the server's", "[homeserver][pdu_recovery]")
{
    GIVEN("an origin with a recovery running")
    {
        auto const forget = ForgetOnExit{};
        auto running = acquire("a.example");
        REQUIRE(running.has_value());

        WHEN("it asks for a second")
        {
            THEN("it is refused, another origin is not, and the end of the first frees the place")
            {
                CHECK(!acquire("a.example").has_value());
                CHECK(!acquire("sub.A.example:9001").has_value());
                CHECK(acquire("b.example").has_value());
                running.reset();
                CHECK(acquire("a.example").has_value());
            }
        }

        WHEN("other domains take every other place of domains nothing is known of")
        {
            auto others = std::vector<std::optional<PduRecoveryPermit>>{};
            for (auto number = std::uint32_t{1U}; number < max_pdu_recoveries / 2U; ++number)
            {
                others.push_back(acquire("other" + std::to_string(number) + ".example"));
                REQUIRE(others.back().has_value());
            }

            THEN("no request gets a further one, and the retry job still gets its own")
            {
                CHECK(!acquire("late.example").has_value());
                CHECK(PduRecoveryPermit::reserve_for_retry("late.example", timeout).has_value());
            }
        }
    }
}

SCENARIO("The retry job's recovery uses the place it reserved, and one it did not use counts for nothing",
         "[homeserver][pdu_recovery]")
{
    GIVEN("a place reserved for a retry")
    {
        auto const forget = ForgetOnExit{};
        auto const now = steady_clock::now();
        auto place = PduRecoveryPermit::reserve_for_retry("a.example", timeout);
        REQUIRE(place.has_value());

        WHEN("the retry asks for a recovery twice")
        {
            auto const scope = PduRecoveryScope{std::move(place), now + timeout};
            auto const first = acquire("a.example");
            auto const second = acquire("a.example");

            THEN("it has the reserved place once")
            {
                CHECK(first.has_value());
                CHECK(!second.has_value());
            }
        }

        WHEN("the retry needs no recovery")
        {
            place = std::nullopt;

            THEN("the place is free and nothing was learnt of the domain")
            {
                auto const view = PduRecoveryLedger::process().view("a.example", steady_clock::now());
                CHECK(!view.busy);
                CHECK(view.standing == PduRecoveryLedger::Standing::unknown);
            }
        }
    }
}

SCENARIO("A recovery ends with the time of its request", "[homeserver][pdu_recovery]")
{
    GIVEN("a request with four seconds left and one with none")
    {
        auto const forget = ForgetOnExit{};
        auto const four_seconds = steady_clock::now() + std::chrono::seconds{4};

        WHEN("each asks for a recovery of up to 45 seconds")
        {
            THEN("the first may use its four seconds, the second starts none, and the outer scope counts again")
            {
                auto const outer = PduRecoveryScope{PduRecoveryScope::Work::inbound_request, four_seconds};
                {
                    auto const spent = PduRecoveryScope{PduRecoveryScope::Work::inbound_request, steady_clock::now()};
                    CHECK(!acquire("a.example").has_value());
                }
                auto const permit = acquire("a.example");
                CHECK(merovingian::tests::require_value(permit).deadline() == four_seconds);
            }
        }
    }

    GIVEN("no request")
    {
        auto const forget = ForgetOnExit{};

        WHEN("a recovery is asked for")
        {
            auto const before = steady_clock::now();
            auto const permit = acquire("a.example");

            THEN("it has the time of a domain nothing is known of")
            {
                auto const& held = merovingian::tests::require_value(permit);
                CHECK(held.deadline() >= before + PduRecoveryLedger::short_time);
                CHECK(held.deadline() < before + timeout);
                CHECK(PduRecoveryScope::current_deadline() == std::nullopt);
            }
        }
    }
}

SCENARIO("A recovery that used up its time is a failure of its domain, unless its request left it little",
         "[homeserver][pdu_recovery][security]")
{
    GIVEN("a time of 200 milliseconds for a recovery")
    {
        auto const forget = ForgetOnExit{};
        constexpr auto allotted = std::chrono::milliseconds{200};
        auto& ledger = PduRecoveryLedger::process();
        auto const run = [&](std::chrono::milliseconds request_time) {
            auto const begun = steady_clock::now();
            auto place = PduRecoveryPermit::reserve_for_retry("a.example", allotted);
            REQUIRE(place.has_value());
            auto const scope = PduRecoveryScope{std::move(place), begun + request_time};
            auto const permit = acquire("a.example");
            REQUIRE(permit.has_value());
            std::this_thread::sleep_until(permit->deadline());
        };

        WHEN("the request had the same time, counted from a moment earlier")
        {
            run(allotted);

            THEN("the domain has failed")
            {
                CHECK(ledger.view("a.example", steady_clock::now()).failed);
            }
        }

        WHEN("the request had a quarter of it left")
        {
            run(allotted / 4);

            THEN("the domain has not")
            {
                CHECK(!ledger.view("a.example", steady_clock::now()).failed);
            }
        }
    }
}

SCENARIO("Waiting for the keys of others is not the time of the server that is asked for the history",
         "[homeserver][pdu_recovery][security]")
{
    GIVEN("a time of 400 milliseconds for a recovery, three quarters of which a key lookup takes")
    {
        auto const forget = ForgetOnExit{};
        constexpr auto allotted = std::chrono::milliseconds{400};
        auto& ledger = PduRecoveryLedger::process();
        auto const run = [&](std::string const& key_server) {
            auto place = PduRecoveryPermit::reserve_for_retry("a.example", allotted);
            REQUIRE(place.has_value());
            auto const scope = PduRecoveryScope{std::move(place), steady_clock::now() + std::chrono::hours{1}};
            auto const permit = acquire("a.example");
            REQUIRE(permit.has_value());
            {
                auto lookup = RecoveryKeyScope::Lookup{key_server, "ed25519:a"};
                REQUIRE(!lookup.refused());
                std::this_thread::sleep_until(permit->deadline() - allotted / 4);
                std::ignore = lookup.ended(false);
            }
            std::this_thread::sleep_until(permit->deadline());
        };

        WHEN("the key is one of a server of another domain")
        {
            run("keys.b.example");
            auto const seen = ledger.view("a.example", steady_clock::now());

            THEN("the server asked has neither failed nor used that time")
            {
                CHECK(!seen.failed);
                CHECK(seen.standing == PduRecoveryLedger::Standing::unknown);
                CHECK(seen.used < allotted * 3 / 4);
            }
        }

        WHEN("the key is one of another server of its domain")
        {
            run("a.example:9999");
            auto const seen = ledger.view("a.example", steady_clock::now());

            THEN("it has not failed, but the domain used all the time")
            {
                CHECK(!seen.failed);
                CHECK(seen.used >= allotted);
            }
        }

        WHEN("the key is its own")
        {
            run("A.example");
            auto const seen = ledger.view("a.example", steady_clock::now());

            THEN("it has failed, and all the time is its own")
            {
                CHECK(seen.failed);
                CHECK(seen.used >= allotted);
            }
        }
    }
}
