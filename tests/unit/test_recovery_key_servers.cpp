// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0949: how long the recoveries of missing PDU history wait for the keys of one server, and of one domain.

#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <string>

namespace
{

using merovingian::federation::RecoveryKeyServers;
using merovingian::homeserver::PduRecoveryLedger;
using Decision = RecoveryKeyServers::Decision;
using Outcome = RecoveryKeyServers::Outcome;
using namespace std::chrono_literals;

constexpr auto waited = std::chrono::milliseconds{RecoveryKeyServers::longest_wait};

} // namespace

SCENARIO("A key server that does not answer is asked ever more rarely", "[federation][pdu_recovery][security]")
{
    GIVEN("a table and a server that timed out once")
    {
        auto servers = RecoveryKeyServers{};
        auto now = RecoveryKeyServers::Clock::now();
        REQUIRE(servers.try_begin("silent.example", now) == Decision::ask);
        servers.finish("silent.example", Outcome::timed_out, waited, now);

        WHEN("it times out each time it is asked again")
        {
            THEN("it is asked after one minute, then two, and at last once in an hour, by one recovery at a time")
            {
                auto pause = std::chrono::milliseconds{RecoveryKeyServers::first_pause};
                for (auto count = 0; count < 10; ++count)
                {
                    CAPTURE(count);
                    // Held back one millisecond before the pause ends, and asked when it ends: each length is exact.
                    CHECK(servers.try_begin("silent.example", now + pause - 1ms) == Decision::paused);
                    now += pause;
                    REQUIRE(servers.try_begin("silent.example", now) == Decision::ask);
                    CHECK(servers.try_begin("Silent.Example", now) == Decision::paused);
                    servers.finish("silent.example", Outcome::timed_out, waited, now);
                    pause = std::min(2 * pause, std::chrono::milliseconds{RecoveryKeyServers::longest_pause});
                }
                CHECK(pause == RecoveryKeyServers::longest_pause);
            }
        }

        WHEN("other names of its domain are needed, one of them only another port")
        {
            THEN("they are asked: it alone is paused")
            {
                CHECK(servers.try_begin("silent.example:9999", now) == Decision::ask);
                CHECK(servers.try_begin("a.silent.example", now) == Decision::ask);
                CHECK(servers.try_begin("silent.example", now) == Decision::paused);
            }
        }

        WHEN("several recoveries had met it at the same time")
        {
            for (auto count = 0; count < 3; ++count)
            {
                // The pause of the first failure still runs, so these reports neither lengthen it nor count.
                servers.finish("silent.example", Outcome::timed_out, waited, now);
            }

            THEN("that is one failure")
            {
                CHECK(servers.try_begin("silent.example", now + RecoveryKeyServers::first_pause - 1ms) ==
                      Decision::paused);
                CHECK(servers.try_begin("silent.example", now + RecoveryKeyServers::first_pause) == Decision::ask);
            }
        }

        WHEN("another lookup gets a key of it")
        {
            servers.answered("silent.example", now);

            THEN("it may be asked again at once, by several")
            {
                CHECK(servers.try_begin("silent.example", now) == Decision::ask);
                CHECK(servers.try_begin("silent.example", now) == Decision::ask);
            }
        }

        WHEN("a lookup outside the recoveries finds nothing either")
        {
            servers.gave_nothing("silent.example", now, now + 10s);

            THEN("its pause is as long as before, and the next failure is its second")
            {
                now += RecoveryKeyServers::first_pause;
                REQUIRE(servers.try_begin("silent.example", now) == Decision::ask);
                servers.finish("silent.example", Outcome::timed_out, waited, now);
                CHECK(servers.try_begin("silent.example", now + 2 * RecoveryKeyServers::first_pause - 1ms) ==
                      Decision::paused);
                CHECK(servers.try_begin("silent.example", now + 2 * RecoveryKeyServers::first_pause) == Decision::ask);
            }
        }

        WHEN("the lookup after the pause is not made, or has too little time")
        {
            now += RecoveryKeyServers::first_pause;
            REQUIRE(servers.try_begin("silent.example", now) == Decision::ask);
            servers.cancel("silent.example");
            REQUIRE(servers.try_begin("silent.example", now) == Decision::ask);
            servers.finish("silent.example", Outcome::cut_short, 100ms, now);

            THEN("the next recovery may ask")
            {
                CHECK(servers.try_begin("silent.example", now) == Decision::ask);
            }
        }
    }

    GIVEN("a server that was asked outside the recoveries only")
    {
        auto servers = RecoveryKeyServers{};
        auto const now = RecoveryKeyServers::Clock::now();

        WHEN("it gave its keys, but not the one that was needed")
        {
            // The keys arrive after the other lookup began, at `now`, so its failure says nothing.
            servers.answered("rotated.example", now + 1s);
            servers.gave_nothing("rotated.example", now, now + 2s);

            THEN("it is not paused")
            {
                CHECK(servers.try_begin("rotated.example", now + 2s) == Decision::ask);
            }
        }

        WHEN("it gave none")
        {
            servers.gave_nothing("mute.example", now, now + 10s);

            THEN("it is")
            {
                CHECK(servers.try_begin("mute.example", now + 11s) == Decision::paused);
            }
        }
    }
}

SCENARIO("The names of a domain that give no key share the waiting they may cause, and those that do have their own",
         "[federation][pdu_recovery][security]")
{
    GIVEN("a domain, or any addresses, whose names are silent one after the other")
    {
        auto servers = RecoveryKeyServers{};
        auto const now = RecoveryKeyServers::Clock::now();
        servers.answered("known.nom.li", now);
        servers.has_key("stored.nom.li", now);
        servers.has_key("203.0.113.9", now);
        auto const asked = [&servers, now](std::string const& before, std::string const& after) {
            auto count = 0;
            for (auto number = 0; number < 100; ++number)
            {
                auto const name = before + std::to_string(number) + after;
                if (servers.try_begin(name, now) != Decision::ask)
                {
                    break;
                }
                servers.finish(name, Outcome::timed_out, waited, now);
                ++count;
            }
            return count;
        };

        WHEN("each is needed at one moment")
        {
            auto const names = asked("evil", ".nom.li");
            auto const addresses = asked("[2001:db8:", "::1]");

            THEN("they cost 15 seconds in all, and only names nothing is known of are refused for that")
            {
                CHECK(names == 5);
                CHECK(addresses == 5);
                CHECK(servers.try_begin("new.nom.li", now) == Decision::used_up);
                CHECK(servers.try_begin("198.51.100.7", now) == Decision::used_up);
                CHECK(servers.try_begin("known.nom.li", now) == Decision::ask);
                CHECK(servers.try_begin("stored.nom.li", now) == Decision::ask);
                CHECK(servers.try_begin("203.0.113.9", now) == Decision::ask);
                CHECK(servers.try_begin("other.example", now) == Decision::ask);
            }

            THEN("that is forgotten slowly")
            {
                REQUIRE(servers.try_begin("next.nom.li", now + 1s) == Decision::ask);
                servers.finish("next.nom.li", Outcome::timed_out, waited, now + 1s);
                CHECK(servers.try_begin("new.nom.li", now + 2min) == Decision::used_up);
                CHECK(servers.try_begin("new.nom.li", now + 4min) == Decision::ask);
            }
        }
    }

    GIVEN("servers that have given a key")
    {
        auto servers = RecoveryKeyServers{};
        auto const now = RecoveryKeyServers::Clock::now();

        WHEN("each is asked as often as it may be, at one moment, and is silent whenever its pause was ended by a key")
        {
            auto count_of = [&servers, now](std::string const& name) {
                servers.answered(name, now);
                auto count = 0;
                while (count < 100 && servers.try_begin(name, now) == Decision::ask)
                {
                    servers.finish(name, Outcome::timed_out, waited, now);
                    servers.answered(name, now);
                    ++count;
                }
                return count;
            };

            THEN("each may cost 15 seconds, and all of one domain 60, so that no domain holds recoveries for ever")
            {
                for (auto number = 0; number < 4; ++number)
                {
                    CHECK(count_of("n" + std::to_string(number) + ".evil.example") == 5);
                }
                CHECK(count_of("n5.evil.example") == 0);
                CHECK(count_of("other.example") == 5);
            }
        }
    }
}

SCENARIO("The table of key servers is bounded and names that cost nothing push out their own",
         "[federation][pdu_recovery][security]")
{
    GIVEN("the names and addresses one owner can have by the thousand")
    {
        WHEN("their domains are looked up")
        {
            THEN("each owner has one, for key servers and for recoveries alike")
            {
                CHECK(RecoveryKeyServers::domain_of("m1.gob.li") == RecoveryKeyServers::domain_of("m2.gob.li:8448"));
                CHECK(PduRecoveryLedger::account_of("m1.gob.li") == PduRecoveryLedger::account_of("m2.gob.li:8448"));
                CHECK(RecoveryKeyServers::domain_of("[2001:db8:1::1]") ==
                      RecoveryKeyServers::domain_of("[2001:db8:2::1]:8448"));
                CHECK(RecoveryKeyServers::domain_of("203.0.113.9") == RecoveryKeyServers::domain_of("[2001:db8::1]"));
                CHECK(RecoveryKeyServers::domain_of("a.example") != RecoveryKeyServers::domain_of("b.example"));
            }
        }
    }

    GIVEN("a silent server, and then many domains that are answered at once")
    {
        auto servers = RecoveryKeyServers{};
        auto const now = RecoveryKeyServers::Clock::now();
        servers.finish("silent.example", Outcome::timed_out, waited, now);
        for (auto count = std::size_t{0U}; count < 2U * RecoveryKeyServers::max_domains; ++count)
        {
            servers.finish("n" + std::to_string(count) + ".example", Outcome::answered, 1ms, now);
        }

        WHEN("the silent one is to be asked")
        {
            THEN("the table is within its limit and still knows it")
            {
                CHECK(servers.domains() == RecoveryKeyServers::max_domains);
                CHECK(servers.try_begin("silent.example", now) == Decision::paused);
            }
        }
    }

    GIVEN("a silent server and one with a key, and then more names of one domain than the table holds")
    {
        auto servers = RecoveryKeyServers{};
        auto const now = RecoveryKeyServers::Clock::now();
        servers.finish("silent.example", Outcome::timed_out, waited, now);
        servers.answered("known.nom.li", now);
        for (auto count = std::size_t{0U}; count < RecoveryKeyServers::max_names + 100U; ++count)
        {
            servers.finish("n" + std::to_string(count) + ".nom.li", Outcome::answered, waited, now);
        }

        WHEN("the first two are to be asked")
        {
            THEN("the table is within its limit and still knows both")
            {
                CHECK(servers.names() == RecoveryKeyServers::max_names);
                CHECK(servers.try_begin("silent.example", now) == Decision::paused);
                CHECK(servers.try_begin("known.nom.li", now) == Decision::ask);
            }
        }
    }
}
