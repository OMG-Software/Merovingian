// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G3 (ADR-0887): the table of administrator sessions that passed the TOTP step-up.
#include "merovingian/homeserver/AdminStepUpTable.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <string>

namespace
{

using merovingian::homeserver::AdminStepUpTable;
using namespace std::chrono_literals;

constexpr auto start = AdminStepUpTable::Clock::time_point{} + 1h;

} // namespace

SCENARIO("A step-up holds for its own session and user until it expires", "[homeserver][admin-mfa][g3]")
{
    GIVEN("a table with one step-up granted for 15 minutes")
    {
        auto table = AdminStepUpTable{};
        table.grant("hash-a", "@admin:example.org", start + 15min, start);

        WHEN("it is asked about that session, another session, another user, and the expiry")
        {
            THEN("only the same session and user hold it, and only before the expiry")
            {
                REQUIRE(table.holds("hash-a", "@admin:example.org", start));
                REQUIRE(table.holds("hash-a", "@admin:example.org", start + 15min - 1ms));
                REQUIRE_FALSE(table.holds("hash-a", "@admin:example.org", start + 15min));
                REQUIRE_FALSE(table.holds("hash-b", "@admin:example.org", start));
                REQUIRE_FALSE(table.holds("hash-a", "@other:example.org", start));
                REQUIRE_FALSE(table.holds("", "@admin:example.org", start));
                REQUIRE_FALSE(table.holds("hash-", "@admin:example.org", start));
            }
        }
    }
}

SCENARIO("A second grant for one session replaces the first", "[homeserver][admin-mfa][g3]")
{
    GIVEN("a step-up granted twice for the same session")
    {
        auto table = AdminStepUpTable{};
        table.grant("hash-a", "@admin:example.org", start + 1min, start);
        table.grant("hash-a", "@admin:example.org", start + 15min, start + 30s);

        WHEN("the table is inspected")
        {
            THEN("one entry remains, with the later expiry")
            {
                REQUIRE(table.size() == 1U);
                REQUIRE(table.holds("hash-a", "@admin:example.org", start + 10min));
            }
        }
    }
}

SCENARIO("Revoking a user ends every step-up of that user only", "[homeserver][admin-mfa][g3]")
{
    GIVEN("two sessions of one administrator and one of another")
    {
        auto table = AdminStepUpTable{};
        table.grant("hash-a", "@admin:example.org", start + 15min, start);
        table.grant("hash-b", "@admin:example.org", start + 15min, start);
        table.grant("hash-c", "@ops:example.org", start + 15min, start);

        WHEN("the first administrator is revoked")
        {
            table.revoke_user("@admin:example.org");

            THEN("their sessions no longer hold a step-up, and the other administrator's still does")
            {
                REQUIRE_FALSE(table.holds("hash-a", "@admin:example.org", start));
                REQUIRE_FALSE(table.holds("hash-b", "@admin:example.org", start));
                REQUIRE(table.holds("hash-c", "@ops:example.org", start));
                REQUIRE(table.size() == 1U);
            }
        }
    }
}

SCENARIO("A full table drops expired entries first, then the one nearest its expiry", "[homeserver][admin-mfa][g3]")
{
    GIVEN("a table of capacity 3")
    {
        auto table = AdminStepUpTable{3U};
        REQUIRE(table.capacity() == 3U);

        WHEN("it is full of live entries and one more is granted")
        {
            table.grant("hash-a", "@a:example.org", start + 5min, start);
            table.grant("hash-b", "@b:example.org", start + 15min, start);
            table.grant("hash-c", "@c:example.org", start + 10min, start);
            table.grant("hash-d", "@d:example.org", start + 15min, start);

            THEN("the entry nearest its expiry goes and the table stays at its capacity")
            {
                REQUIRE(table.size() == 3U);
                REQUIRE_FALSE(table.holds("hash-a", "@a:example.org", start));
                REQUIRE(table.holds("hash-b", "@b:example.org", start));
                REQUIRE(table.holds("hash-c", "@c:example.org", start));
                REQUIRE(table.holds("hash-d", "@d:example.org", start));
            }
        }

        WHEN("two entries have expired when the next is granted")
        {
            table.grant("hash-a", "@a:example.org", start + 1min, start);
            table.grant("hash-b", "@b:example.org", start + 2min, start);
            table.grant("hash-c", "@c:example.org", start + 15min, start);
            table.grant("hash-d", "@d:example.org", start + 20min, start + 5min);

            THEN("the expired entries go and the live ones stay")
            {
                REQUIRE(table.size() == 2U);
                REQUIRE(table.holds("hash-c", "@c:example.org", start + 5min));
                REQUIRE(table.holds("hash-d", "@d:example.org", start + 5min));
            }
        }
    }
}
