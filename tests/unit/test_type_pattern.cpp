// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Spec: Matrix Client-Server API v1.19, Filtering
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#filtering
//
// `types` and `not_types`: "A `*` can be used as a wildcard to match any sequence of characters."

#include "merovingian/sync/EventTypeFilter.hpp"
#include "merovingian/sync/SyncFilter.hpp"
#include "merovingian/sync/TypePattern.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

using merovingian::sync::type_pattern_matches;

SCENARIO("A type pattern's star stands for any run of characters wherever it sits", "[sync][filter][type_pattern]")
{
    GIVEN("patterns with a star in the middle, at the start and at the end")
    {
        WHEN("event types are matched against them")
        {
            THEN("the star matches any run, the empty run included")
            {
                REQUIRE(type_pattern_matches("m.*.message", "m.room.message"));
                REQUIRE(type_pattern_matches("m.*.message", "m..message"));
                REQUIRE(type_pattern_matches("m.*.message", "m.a.b.message"));
                REQUIRE(type_pattern_matches("*.message", "m.room.message"));
                REQUIRE(type_pattern_matches("m.room.*", "m.room.message"));
                REQUIRE(type_pattern_matches("m.room.*", "m.room."));
                REQUIRE(type_pattern_matches("*", "m.room.message"));
                REQUIRE(type_pattern_matches("*", ""));
                REQUIRE(type_pattern_matches("**", "anything"));
                REQUIRE(type_pattern_matches("a*b*c", "abc"));
                REQUIRE(type_pattern_matches("a*b*c", "aXXbYYc"));
                REQUIRE(type_pattern_matches("*a*b*", "xxaxxbxx"));
            }
            THEN("a type the pattern does not describe is rejected")
            {
                REQUIRE_FALSE(type_pattern_matches("m.*.message", "m.room.name"));
                REQUIRE_FALSE(type_pattern_matches("m.*.message", "m.message"));
                REQUIRE_FALSE(type_pattern_matches("*.message", "m.room.messages"));
                REQUIRE_FALSE(type_pattern_matches("m.room.*", "m.roo"));
                REQUIRE_FALSE(type_pattern_matches("a*b*c", "acb"));
                REQUIRE_FALSE(type_pattern_matches("a*b*c", "ab"));
                REQUIRE_FALSE(type_pattern_matches("*a*b*", "xxbxxaxx"));
            }
            THEN("the head and the tail of a pattern never overlap in the type")
            {
                REQUIRE_FALSE(type_pattern_matches("ab*ba", "aba"));
                REQUIRE(type_pattern_matches("ab*ba", "abba"));
                REQUIRE_FALSE(type_pattern_matches("a*a", "a"));
                REQUIRE(type_pattern_matches("a*a", "aa"));
            }
            THEN("a pattern without a star is an exact match")
            {
                REQUIRE(type_pattern_matches("m.room.message", "m.room.message"));
                REQUIRE_FALSE(type_pattern_matches("m.room.message", "m.room.message2"));
                REQUIRE_FALSE(type_pattern_matches("", "m"));
                REQUIRE(type_pattern_matches("", ""));
            }
        }
    }
}

SCENARIO("A pathological pattern is judged without backtracking", "[sync][filter][type_pattern]")
{
    GIVEN("a pattern of many a-runs followed by a letter the type lacks, and a long type of a's")
    {
        auto pattern = std::string{"*"};
        for (auto i = 0; i < 2000; ++i)
        {
            pattern += "a*";
        }
        pattern += "b*";
        auto const type = std::string(4000, 'a');

        WHEN("the pattern is matched")
        {
            auto const matched = type_pattern_matches(pattern, type);

            THEN("it is rejected, quickly enough that the test finishes")
            {
                // A backtracking matcher takes exponential time here; this one scans the type once.
                REQUIRE_FALSE(matched);
            }
        }
    }
}

SCENARIO("Event types are filtered by a wildcard anywhere in types and not_types", "[sync][filter][type_pattern]")
{
    GIVEN("a filter with a mid-pattern wildcard in types and one in not_types")
    {
        auto filter = merovingian::sync::EventTypeFilter{};
        filter.types = {"m.*.message", "m.room.*"};
        filter.not_types = {"m.room.*.secret"};

        WHEN("events are judged")
        {
            THEN("included types pass and excluded ones are dropped even when included")
            {
                REQUIRE(merovingian::sync::event_passes_filter(filter, "m.room.message", "@a:x"));
                REQUIRE(merovingian::sync::event_passes_filter(filter, "m.room.name", "@a:x"));
                REQUIRE_FALSE(merovingian::sync::event_passes_filter(filter, "m.room.x.secret", "@a:x"));
                REQUIRE_FALSE(merovingian::sync::event_passes_filter(filter, "m.reaction", "@a:x"));
            }
        }
    }
}

// ADR-0922: what a client's pattern becomes before anything is matched with it.
SCENARIO("A normalised type pattern matches what the pattern matched and has a bounded length",
         "[sync][filter][type_pattern][security][adr-0922]")
{
    using merovingian::sync::normalised_type_pattern;

    GIVEN("patterns over a small alphabet and the types that can tell them apart")
    {
        // Every string of up to `length` characters of "a", "b" and "*".
        auto const strings_of = [](std::string_view alphabet, std::size_t length) {
            auto out = std::vector<std::string>{""};
            for (auto start = std::size_t{0U}, step = std::size_t{0U}; step < length; ++step)
            {
                auto const end = out.size();
                for (; start < end; ++start)
                {
                    for (auto const character : alphabet)
                    {
                        out.push_back(out[start] + character);
                    }
                }
            }
            return out;
        };
        auto const patterns = strings_of("ab*", 6U);
        auto const types = strings_of("ab", 6U);

        WHEN("each pattern and its normalised form are matched against each type")
        {
            auto differences = std::size_t{0U};
            auto with_star_runs = std::size_t{0U};
            for (auto const& pattern : patterns)
            {
                auto const normalised = normalised_type_pattern(pattern);
                with_star_runs += normalised.find("**") == std::string::npos ? 0U : 1U;
                for (auto const& type : types)
                {
                    differences += type_pattern_matches(pattern, type) == type_pattern_matches(normalised, type) ? 0U : 1U;
                }
            }

            THEN("the answers are the same and no run of stars is left")
            {
                REQUIRE(differences == 0U);
                REQUIRE(with_star_runs == 0U);
            }
        }
    }

    GIVEN("a pattern with as many characters as the longest event type, and one with a character more")
    {
        auto const longest = std::string(merovingian::sync::max_event_type_bytes, 'a');

        WHEN("they are normalised")
        {
            auto const kept = normalised_type_pattern(longest + "***");
            auto const unmatchable = normalised_type_pattern("*" + longest + "b");

            THEN("the first keeps its characters and the second becomes the empty pattern, which matches no type")
            {
                REQUIRE(kept == longest + "*");
                REQUIRE(unmatchable.empty());
                REQUIRE_FALSE(type_pattern_matches(unmatchable, "a"));
            }
        }
    }
}
