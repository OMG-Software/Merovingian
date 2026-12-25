// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Which servers may fetch missing PDU history (ADR-0949), with a clock of the test's own.

#include "../support/RequireValue.hpp"
#include "merovingian/federation/DestinationDomain.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace
{

using merovingian::homeserver::PduRecoveryLedger;
using Outcome = PduRecoveryLedger::Outcome;
using Standing = PduRecoveryLedger::Standing;
using Work = PduRecoveryLedger::Work;
using std::chrono::seconds;

constexpr auto places = std::uint32_t{8U};
constexpr auto timeout = seconds{45};
constexpr auto start = PduRecoveryLedger::Clock::time_point{} + std::chrono::hours{1000};

// Runs one recovery of `server_name` that ends after `took`; false when it got no place.
[[nodiscard]] auto recover(PduRecoveryLedger& ledger, std::string const& server_name, Outcome outcome, seconds took,
                           PduRecoveryLedger::Clock::time_point now) -> bool
{
    if (!ledger.try_begin(server_name, Work::inbound_request, places, timeout, now).has_value())
    {
        return false;
    }
    ledger.finish(server_name, Work::inbound_request, outcome, took, now + took);
    return true;
}

} // namespace

SCENARIO("A server that lets recoveries run out of time is asked ever more rarely", "[homeserver][pdu_recovery]")
{
    GIVEN("a domain nothing is known of")
    {
        auto ledger = PduRecoveryLedger{};

        WHEN("each of its recoveries uses up its time, and it is asked again as soon as it may be")
        {
            auto now = start;
            auto allotted = std::vector<std::int64_t>{};
            auto pauses = std::vector<std::int64_t>{};
            for (auto count = 0; count < 6; ++count)
            {
                auto const work = count == 0 ? Work::inbound_request : Work::retry_job;
                auto const time =
                    merovingian::tests::require_value(ledger.try_begin("silent.example", work, places, timeout, now));
                now += time;
                ledger.finish("silent.example", work, Outcome::out_of_time, time, now);
                auto const until = ledger.view("silent.example", now).paused_until;
                CHECK(!ledger.try_begin("silent.example", Work::retry_job, places, timeout, until - seconds{1})
                           .has_value());
                CHECK(!ledger.try_begin("silent.example", Work::inbound_request, places, timeout, until)
                           .has_value()); // from now on only in its turn with the retry job
                allotted.push_back(std::chrono::duration_cast<seconds>(time).count());
                pauses.push_back(std::chrono::duration_cast<seconds>(until - now).count());
                now = until;
            }

            THEN("the pause doubles to its longest, and the time it gets doubles to the timeout")
            {
                CHECK(allotted == std::vector<std::int64_t>{5, 10, 20, 40, 45, 45});
                CHECK(pauses == std::vector<std::int64_t>{30, 60, 120, 240, 240, 240});
            }
        }
    }

    GIVEN("a trusted domain")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{1}, start));
        REQUIRE(ledger.view("known.example", start + seconds{1}).standing == Standing::trusted);

        WHEN("one recovery uses up its time")
        {
            auto const now = start + seconds{2};
            CHECK(ledger.try_begin("known.example", Work::inbound_request, places, timeout, now) == timeout);
            ledger.finish("known.example", Work::inbound_request, Outcome::out_of_time, timeout, now + timeout);

            THEN("the trust is gone and the domain is paused")
            {
                auto const view = ledger.view("known.example", now + timeout);
                CHECK(view.standing == Standing::costly);
                CHECK(view.failed);
                CHECK(view.paused_until == now + timeout + PduRecoveryLedger::first_pause);
            }
        }

        WHEN("its request, not the domain, ran out of time")
        {
            REQUIRE(recover(ledger, "known.example", Outcome::cut_short, seconds{3}, start + seconds{2}));

            THEN("that is not held against it")
            {
                CHECK(ledger.view("known.example", start + seconds{5}).standing == Standing::trusted);
            }
        }

        WHEN("it answers just in time, again and again")
        {
            REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{43}, start + seconds{2}));

            THEN("it is not trusted until the time it used is forgotten, and is then")
            {
                auto const ended = start + seconds{45};
                CHECK(ledger.view("known.example", ended).standing == Standing::costly);
                CHECK(!ledger.view("known.example", ended).failed);
                CHECK(ledger.view("known.example", ended + std::chrono::minutes{35}).standing == Standing::trusted);
            }
        }
    }
}

SCENARIO("Domains not known to answer hold at most half of the places", "[homeserver][pdu_recovery][security]")
{
    GIVEN("two domains that have answered, and unknown ones that hold every place they can get")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{1}, start));
        REQUIRE(recover(ledger, "known2.example", Outcome::in_time, seconds{1}, start));
        auto const now = start + seconds{2};
        auto held = 0;
        for (auto number = 0; number < 100; ++number)
        {
            held += ledger.try_begin("new" + std::to_string(number) + ".example", Work::inbound_request, places,
                                     timeout, now)
                            .has_value()
                        ? 1
                        : 0;
        }

        WHEN("others ask")
        {
            THEN("those that have answered get a place, and the retry job has its own")
            {
                CHECK(held == 4);
                CHECK(ledger.try_begin("known.example", Work::inbound_request, places, timeout, now) == timeout);
                CHECK(!ledger.try_begin("known.example", Work::retry_job, 4U, timeout, now).has_value());
                CHECK(ledger.try_begin("known2.example", Work::retry_job, 4U, timeout, now).has_value());
                CHECK(ledger.try_begin("late.example", Work::retry_job, 4U, timeout, now) ==
                      PduRecoveryLedger::short_time);
            }
        }
    }

    GIVEN("a server small enough for one recovery at a time")
    {
        auto ledger = PduRecoveryLedger{};

        WHEN("an unknown domain asks")
        {
            THEN("it gets the one place")
            {
                CHECK(ledger.try_begin("new.example", Work::inbound_request, 1U, timeout, start).has_value());
            }
        }
    }
}

SCENARIO("The ledger is bounded and a flood of names does not push out a server that answers",
         "[homeserver][pdu_recovery][security]")
{
    GIVEN("a trusted domain, one with a recovery running, and then more names than the ledger holds")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{1}, start));
        REQUIRE(ledger.try_begin("running.example", Work::inbound_request, places, timeout, start).has_value());

        WHEN("each of them has a recovery that fails")
        {
            for (auto number = std::size_t{0U}; number < PduRecoveryLedger::max_accounts * 2U; ++number)
            {
                REQUIRE(recover(ledger, "flood" + std::to_string(number) + ".example", Outcome::out_of_time, seconds{1},
                                start + seconds{2 + number}));
            }

            THEN("the ledger stays at its size and still knows the first two")
            {
                auto const now = start + seconds{3000};
                CHECK(ledger.accounts() == PduRecoveryLedger::max_accounts);
                CHECK(ledger.view("known.example", now).standing == Standing::trusted);
                CHECK(ledger.view("running.example", now).busy);
            }
        }
    }
}

SCENARIO("Servers named by an address share one place, but not each other's failures",
         "[homeserver][pdu_recovery][security]")
{
    GIVEN("server names of every form")
    {
        WHEN("it is asked whom they count for")
        {
            THEN("it is the registered domain, the IPv4 address, or the network of the IPv6 address")
            {
                CHECK(PduRecoveryLedger::account_of("a.b.Example.org:8448") == "example.org");
                CHECK(PduRecoveryLedger::account_of("203.0.113.9:8448") == "203.0.113.9");
                CHECK(PduRecoveryLedger::account_of("203.0.113.10") == "203.0.113.10");
                CHECK(PduRecoveryLedger::account_of("[2001:db8::1]:8448") ==
                      PduRecoveryLedger::account_of("[2001:db8::2]"));
            }

            THEN("every way to write one IPv4 address is the same account")
            {
                // A resolver reads each as 1.2.3.4, whatever its trailing dot, its number of parts or their base.
                for (auto const* name : {"1.2.3.4", "1.2.3.4.:8448", "1.2.772", "16909060", "1.2.3.0x4", "0x01020304",
                                         "0X01020304:8448", "0x1.0x2.0x3.0x4"})
                {
                    CAPTURE(name);
                    CHECK(PduRecoveryLedger::account_of(name) == "1.2.3.4");
                }
            }

            THEN("two hosts of one domain share its account, whatever the registries of its country sell")
            {
                CHECK(PduRecoveryLedger::account_of("m1.gob.li") == "gob.li");
                CHECK(PduRecoveryLedger::account_of("m2.gob.li:8448") == "gob.li");
            }

            THEN("owners under a registry suffix that is not in the table share one account")
            {
                CHECK(PduRecoveryLedger::account_of("a.com.es") == PduRecoveryLedger::account_of("b.com.es"));
            }

            THEN("a name has one spelling, and its port is part of it")
            {
                CHECK(PduRecoveryLedger::name_of("A.Example:8448") == "a.example:8448");
                CHECK(PduRecoveryLedger::name_of("0x01020304:8448") == "1.2.3.4:8448");
                CHECK(PduRecoveryLedger::name_of("[2001:DB8::1]") == "[2001:db8::1]");
            }
        }
    }

    GIVEN("an address in every form that has a recovery running")
    {
        WHEN("a server named by another address asks")
        {
            THEN("it waits for the place that all addresses share")
            {
                // 0xcb007109 and the mapped form write 203.0.113.9 another way. The last is a true IPv6 address.
                for (auto const* name : {"203.0.113.9", "0xcb007109", "[::ffff:203.0.113.9]", "[2001:db8::1]"})
                {
                    CAPTURE(name);
                    auto ledger = PduRecoveryLedger{};
                    REQUIRE(ledger.try_begin(name, Work::inbound_request, places, timeout, start).has_value());
                    CHECK(ledger.view("198.51.100.7", start).busy);
                    CHECK(!ledger.try_begin("198.51.100.7", Work::inbound_request, places, timeout, start).has_value());
                }
            }
        }
    }

    GIVEN("an address that has a recovery running")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(ledger.try_begin("203.0.113.9", Work::inbound_request, places, timeout, start).has_value());

        WHEN("another address asks, before that recovery has failed and after it")
        {
            auto const before = ledger.try_begin("[2001:db8::1]", Work::retry_job, places, timeout, start);
            auto const view_before = ledger.view("[2001:db8::1]", start);
            ledger.finish("203.0.113.9", Work::inbound_request, Outcome::out_of_time, seconds{5}, start + seconds{5});
            // The failure pauses the address whose recovery ran out of time, and no other.
            auto const after = ledger.try_begin("[2001:db8::1]", Work::retry_job, places, timeout, start + seconds{5});

            THEN("it waits for the place, and is not paused")
            {
                CHECK(!before.has_value());
                CHECK(view_before.busy);
                CHECK(after.has_value());
            }
        }
    }

    GIVEN("one address that has answered, and others that have not")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "0xcb007109:8448", Outcome::in_time, seconds{0}, start)); // 203.0.113.9
        // A silent neighbour in the same /24 does not take away the trust the network has.
        REQUIRE(recover(ledger, "203.0.113.8", Outcome::out_of_time, seconds{5}, start));
        REQUIRE(recover(ledger, "203.0.11.3", Outcome::out_of_time, seconds{5}, start + seconds{5}));
        REQUIRE(recover(ledger, "203.0.114.9", Outcome::out_of_time, seconds{5}, start + seconds{10}));

        WHEN("it is asked which networks have a name that answers")
        {
            auto const trusted = [&ledger](std::string const& server_name) {
                return ledger.has_trusted_name(merovingian::federation::destination_domain(server_name),
                                               start + seconds{15});
            };

            THEN("it is the network of that address only, however a server in it is named")
            {
                CHECK(trusted("203.0.113.9"));
                CHECK(trusted("203.0.113.8"));
                CHECK(trusted("[::ffff:203.0.113.1]"));
                CHECK(!trusted("203.0.11.3"));
                CHECK(!trusted("203.0.114.9"));
                CHECK(!trusted("20.0.113.9"));
                CHECK(!trusted("[2001:db8::1]"));
                CHECK(!trusted("known.example"));
            }
        }
    }

    GIVEN("an IPv4 address that has answered under a name that wraps it in an IPv6 address")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "[::ffff:203.0.113.9]:8448", Outcome::in_time, seconds{0}, start));

        WHEN("it is asked for the network of the address")
        {
            THEN("that has a name that answers")
            {
                CHECK(ledger.has_trusted_name(merovingian::federation::destination_domain("203.0.113.9"), start));
            }
        }
    }

    GIVEN("a trusted domain and more trusted addresses than the ledger holds")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{1}, start));

        WHEN("all of them have been counted")
        {
            for (auto number = std::size_t{0U}; number < PduRecoveryLedger::max_accounts * 2U; ++number)
            {
                REQUIRE(recover(ledger, "[2001:db8::" + std::to_string(number) + "]", Outcome::in_time, seconds{0},
                                start + seconds{2 + number}));
            }

            THEN("the domain is still known")
            {
                CHECK(ledger.view("known.example", start + seconds{3000}).standing == Standing::trusted);
            }
        }
    }
}

SCENARIO("What a server did not answer is never held against another name of its domain",
         "[homeserver][pdu_recovery][security]")
{
    GIVEN("a server that has answered, and seven silent names of its domain, one of them only another port")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "a.nom.li", Outcome::in_time, seconds{1}, start));
        auto now = start + seconds{1};
        auto silent = std::vector<std::string>{"a.nom.li:9999"};
        for (auto number = 0; number < 6; ++number)
        {
            silent.push_back("evil" + std::to_string(number) + ".nom.li");
        }
        for (auto const& name : silent)
        {
            auto const time = ledger.try_begin(name, Work::retry_job, 4U, timeout, now);
            REQUIRE(time == PduRecoveryLedger::short_time); // no pause of a neighbour, and no longer time either
            auto const allotted = merovingian::tests::require_value(time);
            now += allotted;
            ledger.finish(name, Work::retry_job, Outcome::out_of_time, allotted, now);
        }

        WHEN("each name asks")
        {
            THEN("only the silent ones are paused, and the server that answered still gets a place for a request")
            {
                for (auto const& name : silent)
                {
                    CAPTURE(name);
                    CHECK(ledger.view(name, now).failed);
                    CHECK(ledger.view(name, now).standing == Standing::costly);
                }
                auto const view = ledger.view("a.nom.li", now);
                CHECK(view.standing == Standing::trusted);
                CHECK(!view.failed);
                CHECK(view.paused_until <= now);
                CHECK(ledger.has_trusted_name("nom.li", now));
                CHECK(ledger.try_begin("a.nom.li", Work::inbound_request, places, timeout, now) == timeout);
            }

            THEN("a neighbour that has never answered is asked by the retry job at once")
            {
                CHECK(!ledger.view("new.nom.li", now).failed);
                CHECK(ledger.try_begin("new.nom.li", Work::retry_job, 4U, timeout, now) ==
                      PduRecoveryLedger::short_time);
            }
        }
    }
}

SCENARIO("A domain gets no more recovery time by using many names", "[homeserver][pdu_recovery][security]")
{
    GIVEN("a domain with any number of names")
    {
        auto ledger = PduRecoveryLedger{};
        // The time the domain holds a request's place in an hour, with a new name whenever one is refused.
        auto const held_in_an_hour = [&ledger](Outcome outcome, seconds most) {
            auto held = seconds{0};
            auto names = 0;
            for (auto now = start; now < start + std::chrono::hours{1};)
            {
                auto const name = "n" + std::to_string(names++) + ".evil.example";
                auto const time = ledger.try_begin(name, Work::inbound_request, places, timeout, now);
                if (!time.has_value())
                {
                    now += seconds{1};
                    continue;
                }
                auto const took = std::min(std::chrono::duration_cast<seconds>(*time), most);
                now += took;
                held += took;
                ledger.finish(name, Work::inbound_request, outcome, took, now);
            }
            return held;
        };

        WHEN("each of them is silent")
        {
            auto const held = held_in_an_hour(Outcome::out_of_time, timeout);

            THEN("they hold a place for a sixtieth of the time, and the first one")
            {
                CHECK(held <= seconds{65});
            }
        }

        WHEN("each of them answers just in time")
        {
            auto const held = held_in_an_hour(Outcome::in_time, seconds{4});

            THEN("they hold a place for a sixtieth of the time, and what a trusted name may have used")
            {
                CHECK(held <= seconds{60} + PduRecoveryLedger::trusted_use + seconds{4});
            }
        }
    }

    GIVEN("a server that answered, whose domain then has more names than the ledger holds")
    {
        auto ledger = PduRecoveryLedger{};
        REQUIRE(recover(ledger, "a.nom.li", Outcome::in_time, seconds{0}, start));
        REQUIRE(recover(ledger, "known.example", Outcome::in_time, seconds{0}, start));

        WHEN("each of those is counted")
        {
            for (auto number = std::size_t{0U}; number < PduRecoveryLedger::max_names + 100U; ++number)
            {
                auto const name = "n" + std::to_string(number) + ".nom.li";
                REQUIRE(ledger.try_begin(name, Work::retry_job, 4U, timeout, start).has_value());
                ledger.finish(name, Work::retry_job, Outcome::out_of_time, seconds{0}, start);
            }

            THEN("the ledger stays at its size, and knows the servers that answered")
            {
                CHECK(ledger.names() == PduRecoveryLedger::max_names);
                CHECK(ledger.view("a.nom.li", start).answered);
                CHECK(ledger.view("known.example", start).answered);
            }
        }
    }
}
