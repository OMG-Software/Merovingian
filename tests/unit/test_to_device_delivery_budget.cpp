// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/ToDeviceDeliveryBudget.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <string>

using merovingian::homeserver::ToDeviceDeliveryBudget;
using namespace std::chrono_literals;

SCENARIO("a sender's to-device deliveries are counted for a minute", "[to-device][security][adr-0961]")
{
    GIVEN("a sender one delivery short of its budget")
    {
        auto budget = ToDeviceDeliveryBudget{};
        auto const start = ToDeviceDeliveryBudget::Clock::time_point{} + 1h;
        budget.charge("a.example", ToDeviceDeliveryBudget::max_deliveries - 1U, start);

        WHEN("it asks for a thousand more")
        {
            auto const before = budget.wait_for("a.example", start + 10s);
            budget.charge("a.example", 1000U, start + 10s);

            THEN("it may, and then waits until its minute is over, while another sender does not")
            {
                REQUIRE(before == 0ms);
                REQUIRE(budget.wait_for("a.example", start + 10s) == 50s);
                REQUIRE(budget.wait_for("a.example", start + 60s - 1us) == 1ms);
                REQUIRE(budget.wait_for("a.example", start + 60s) == 0ms);
                REQUIRE(budget.wait_for("b.example", start + 10s) == 0ms);
            }
        }

        WHEN("its next minute begins")
        {
            budget.charge("a.example", 5U, start + 61s);
            budget.charge("a.example", ToDeviceDeliveryBudget::max_deliveries - 6U, start + 62s);

            THEN("it is counted from zero")
            {
                REQUIRE(budget.wait_for("a.example", start + 63s) == 0ms);
            }
        }
    }

    GIVEN("as many senders as are held, the first of them out of budget")
    {
        auto budget = ToDeviceDeliveryBudget{};
        auto const start = ToDeviceDeliveryBudget::Clock::time_point{} + 1h;
        budget.charge("first", ToDeviceDeliveryBudget::max_deliveries, start);
        for (auto index = std::size_t{1U}; index < ToDeviceDeliveryBudget::max_senders; ++index)
        {
            budget.charge("s" + std::to_string(index), 1U, start + 1s);
        }

        WHEN("one more asks in the same minute, and one after it")
        {
            budget.charge("late", 1U, start + 2s);
            auto const at_the_limit = budget.senders();
            auto const forgotten = budget.wait_for("first", start + 2s);
            budget.charge("later", 1U, start + 62s);

            THEN("no more are held than before, the oldest gives its place, and minutes that are over go")
            {
                REQUIRE(at_the_limit == ToDeviceDeliveryBudget::max_senders);
                REQUIRE(forgotten == 0ms);
                REQUIRE(budget.senders() == 1U);
            }
        }

        WHEN("nothing is asked for by a sender not yet known")
        {
            budget.charge("idle", 0U, start + 2s);

            THEN("it takes no place")
            {
                REQUIRE(budget.wait_for("first", start + 2s) == 58s);
            }
        }
    }
}
