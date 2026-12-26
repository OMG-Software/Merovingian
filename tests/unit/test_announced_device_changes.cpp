// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/AnnouncedDeviceChanges.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstddef>
#include <string>

using merovingian::homeserver::AnnouncedDeviceChanges;

namespace
{

// The servers that were told, where a scenario is not about them.
[[nodiscard]] auto told_servers() -> std::string
{
    return AnnouncedDeviceChanges::audience_of({"one.example.net", "two.example.net"});
}

} // namespace

SCENARIO("Only what was announced last is a repeat", "[device-lists][security][adr-0962]")
{
    GIVEN("the announced keys of one device")
    {
        auto const audience = told_servers();
        auto announced = AnnouncedDeviceChanges{};
        announced.note("@a:example.org", "keys:PHONE", "first", audience);

        THEN("the same keys of the same device are a repeat, and nothing else is")
        {
            REQUIRE(announced.is_repeat("@a:example.org", "keys:PHONE", "first", audience));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "second", audience));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:LAPTOP", "first", audience));
            REQUIRE_FALSE(announced.is_repeat("@b:example.org", "keys:PHONE", "first", audience));
        }

        WHEN("other keys of the device are announced")
        {
            announced.note("@a:example.org", "keys:PHONE", "second", audience);

            THEN("going back to the first ones is a change")
            {
                REQUIRE(announced.is_repeat("@a:example.org", "keys:PHONE", "second", audience));
                REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "first", audience));
                REQUIRE(announced.entries() == 1U);
            }
        }
    }
}

// A server that begins to share a room is told by the join, which the outbound queue may refuse.
SCENARIO("What was announced to other servers is not a repeat", "[device-lists][security][adr-0962]")
{
    GIVEN("keys that were announced to nobody, and keys that were announced to two servers")
    {
        auto const nobody = AnnouncedDeviceChanges::audience_of({});
        auto const audience = told_servers();
        auto announced = AnnouncedDeviceChanges{};
        announced.note("@a:example.org", "keys:PHONE", "keys", nobody);
        announced.note("@a:example.org", "keys:LAPTOP", "keys", audience);

        THEN("each is a repeat for the same servers only, in whatever order they are named")
        {
            auto const swapped = AnnouncedDeviceChanges::audience_of({"two.example.net", "one.example.net"});
            auto const more =
                AnnouncedDeviceChanges::audience_of({"one.example.net", "two.example.net", "three.example.net"});
            REQUIRE(announced.is_repeat("@a:example.org", "keys:PHONE", "keys", nobody));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "keys", audience));
            REQUIRE(announced.is_repeat("@a:example.org", "keys:LAPTOP", "keys", swapped));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:LAPTOP", "keys", more));
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:LAPTOP", "keys", nobody));
        }

        THEN("without an audience nothing is a repeat, and nothing is remembered")
        {
            announced.note("@a:example.org", "keys:LAPTOP", "keys", "");
            REQUIRE_FALSE(announced.is_repeat("@a:example.org", "keys:PHONE", "keys", ""));
            REQUIRE(announced.entries() == 1U);
        }
    }
}

SCENARIO("What is remembered of announced changes is bounded, and the newest is kept",
         "[device-lists][security][adr-0962]")
{
    GIVEN("as many announced devices as are remembered")
    {
        auto const audience = told_servers();
        auto announced = AnnouncedDeviceChanges{};
        for (auto device = std::size_t{0U}; device < AnnouncedDeviceChanges::max_entries; ++device)
        {
            announced.note("@m:example.org", "keys:" + std::to_string(device), "content", audience);
        }
        REQUIRE(announced.entries() == AnnouncedDeviceChanges::max_entries);

        // In the order they are kept, the first is before all of them and the other after.
        auto const user = GENERATE(std::string{"@a:example.org"}, std::string{"@z:example.org"});
        CAPTURE(user);
        WHEN("one more is announced")
        {
            announced.note(user, "keys:NEW", "content", audience);

            THEN("another one is forgotten for it")
            {
                REQUIRE(announced.entries() == AnnouncedDeviceChanges::max_entries);
                REQUIRE(announced.is_repeat(user, "keys:NEW", "content", audience));
            }
        }
    }
}
