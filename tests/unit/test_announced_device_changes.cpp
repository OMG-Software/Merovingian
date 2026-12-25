// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/AnnouncedDeviceChanges.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstddef>
#include <string>

using merovingian::homeserver::AnnouncedDeviceChanges;

SCENARIO("Only what was announced last is a repeat", "[device-lists][security][adr-0962]")
{
    GIVEN("the announced keys of one device")
    {
        auto announced = AnnouncedDeviceChanges{};
        announced.note("@a:example.org", "keys:PHONE", "first");

        THEN("the same keys of the same device are a repeat, and nothing else is")
        {
            REQUIRE(announced.is_repeat("@a:example.org", "keys:PHONE", "first"));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "second"));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:LAPTOP", "first"));
            REQUIRE_FALSE(announced.is_repeat("@b:example.org", "keys:PHONE", "first"));
        }

        WHEN("other keys of the device are announced")
        {
            announced.note("@a:example.org", "keys:PHONE", "second");

            THEN("going back to the first ones is a change")
            {
                REQUIRE(announced.is_repeat("@a:example.org", "keys:PHONE", "second"));
                REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "first"));
                REQUIRE(announced.entries() == 1U);
            }
        }
    }
}

SCENARIO("What is remembered of announced changes is bounded, and the newest is kept",
         "[device-lists][security][adr-0962]")
{
    GIVEN("as many announced devices as are remembered")
    {
        auto announced = AnnouncedDeviceChanges{};
        for (auto device = std::size_t{0U}; device < AnnouncedDeviceChanges::max_entries; ++device)
        {
            announced.note("@m:example.org", "keys:" + std::to_string(device), "content");
        }
        REQUIRE(announced.entries() == AnnouncedDeviceChanges::max_entries);

        // In the order they are kept, the first is before all of them and the other after.
        auto const user = GENERATE(std::string{"@a:example.org"}, std::string{"@z:example.org"});
        CAPTURE(user);
        WHEN("one more is announced")
        {
            announced.note(user, "keys:NEW", "content");

            THEN("another one is forgotten for it")
            {
                REQUIRE(announced.entries() == AnnouncedDeviceChanges::max_entries);
                REQUIRE(announced.is_repeat(user, "keys:NEW", "content"));
            }
        }
    }
}
