// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// ProfileChangeWindows: how often a user's profile changes are sent to their rooms at once, and the pause of the job
// that sends the others (ADR-0980).

#include "merovingian/homeserver/ProfileChangeWindows.hpp"
#include "merovingian/homeserver/RoomService.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

using merovingian::homeserver::ProfileChangeWindows;

SCENARIO("a user's profile changes past the second in a window wait for its end", "[profile][security][adr-0980]")
{
    constexpr auto start = std::int64_t{1'000'000};
    constexpr auto end = start + ProfileChangeWindows::window_ms;
    auto const alice = std::string{"@alice:example.org"};
    auto const bob = std::string{"@bob:example.org"};

    GIVEN("alice, who changed her profile twice")
    {
        auto windows = ProfileChangeWindows{};
        REQUIRE(windows.note_change(alice, start));
        REQUIRE(windows.note_change(alice, start + 10));
        REQUIRE_FALSE(windows.next_due_ms().has_value());

        WHEN("she changes it many times more in the window")
        {
            for (auto change = 0; change < 100; ++change)
            {
                REQUIRE_FALSE(windows.note_change(alice, start + 20 + change));
            }

            THEN("they are due once, when the window that the first change started ends")
            {
                REQUIRE(windows.next_due_ms() == std::optional{end});
                REQUIRE(windows.take_due(end - 1).empty());
                REQUIRE(windows.take_due(end) == std::vector{alice});
                REQUIRE(windows.take_due(end).empty());
                REQUIRE_FALSE(windows.next_due_ms().has_value());
            }

            AND_THEN("another user's changes are sent at once")
            {
                REQUIRE(windows.note_change(bob, start + 200));
            }

            AND_THEN("a change after the window is sent at once, and what waited is still due")
            {
                REQUIRE(windows.note_change(alice, end));
                REQUIRE(windows.take_due(end) == std::vector{alice});
            }

            AND_THEN("one that waits in the next window, before the job ran, is sent with the first and not again")
            {
                REQUIRE(windows.note_change(alice, end));
                REQUIRE(windows.note_change(alice, end + 1));
                REQUIRE_FALSE(windows.note_change(alice, end + 2));
                REQUIRE(windows.take_due(end + 3) == std::vector{alice});
                REQUIRE_FALSE(windows.next_due_ms().has_value());

                // The job has run, so a change after it waits again.
                REQUIRE_FALSE(windows.note_change(alice, end + 4));
                REQUIRE(windows.next_due_ms() == std::optional{end + ProfileChangeWindows::window_ms});
            }
        }

        WHEN("the window has ended")
        {
            REQUIRE(windows.take_due(end).empty());

            THEN("nothing is held for her")
            {
                REQUIRE(windows.size() == 0U);
            }
        }
    }
}

SCENARIO("the profile job leaves the runtime lock free for at least four times as long as it held it",
         "[profile][security][adr-0980]")
{
    using namespace std::chrono_literals;
    using merovingian::homeserver::profile_propagation_pace;
    using merovingian::homeserver::profile_propagation_pause;

    GIVEN("a hold of the lock")
    {
        WHEN("it was short")
        {
            THEN("the pause is the least one")
            {
                REQUIRE(profile_propagation_pause(0ns) == profile_propagation_pace);
                REQUIRE(profile_propagation_pause(1ms) == profile_propagation_pace);
            }
        }

        WHEN("the disk was slow")
        {
            THEN("the pause grows with it")
            {
                REQUIRE(profile_propagation_pause(20ms) == 80ms);
                REQUIRE(profile_propagation_pause(1s) == 4s);
            }
        }
    }
}
