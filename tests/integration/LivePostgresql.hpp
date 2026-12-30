// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// What a [postgresql] scenario needs from the environment: the server's URI, and the two roles CI provisions.
//
// A `live_` function records a Catch2 SKIP when its variable is not set, and a SKIP ends the scenario, so its caller
// always gets a value. SUCCEED and return would count as a pass, and the skip gate would never learn that the scenario
// did not run (ADR-0994, ADR-0546). This is the only file that may name the variables: `expected-skips-tooling` fails
// on another one, so no scenario can read them and pass without a database.
//
// Call these as a statement of the scenario, never inside REQUIRE or CHECK, which report a SKIP as an unexpected
// exception.

#include <catch2/catch_test_macros.hpp>

#include <cstdlib>
#include <string>

namespace merovingian::tests
{

// The value of the environment variable `name`, or "" when it is not set.
[[nodiscard]] inline auto environment_value_or_empty(char const* name) -> std::string
{
    auto const* value = std::getenv(name);
    return value == nullptr ? std::string{} : std::string{value};
}

// The value of the environment variable `name`; skips the scenario when it is not set or empty.
[[nodiscard]] inline auto environment_value_or_skip(char const* name) -> std::string
{
    auto value = environment_value_or_empty(name);
    if (value.empty())
    {
        SKIP(name << " is not set");
    }
    return value;
}

// The connection string of the database the live scenarios share; skips the scenario without one. Read it before a
// role, so that a run with no database gives the reason tests/expected_skips.json lists.
[[nodiscard]] inline auto live_postgresql_uri() -> std::string
{
    return environment_value_or_skip("MEROVINGIAN_TEST_POSTGRESQL_URI");
}

// The role with DML grants only; skips the scenario without one.
[[nodiscard]] inline auto live_postgresql_runtime_role() -> std::string
{
    return environment_value_or_skip("MEROVINGIAN_TEST_POSTGRESQL_RUNTIME_ROLE");
}

// The role with DDL grants, which migrations run as; skips the scenario without one.
[[nodiscard]] inline auto live_postgresql_migration_role() -> std::string
{
    return environment_value_or_skip("MEROVINGIAN_TEST_POSTGRESQL_MIGRATION_ROLE");
}

// The runtime role, or "" for a scenario that also runs without one.
[[nodiscard]] inline auto optional_postgresql_runtime_role() -> std::string
{
    return environment_value_or_empty("MEROVINGIAN_TEST_POSTGRESQL_RUNTIME_ROLE");
}

// The migration role, or "" for a scenario that also runs without one.
[[nodiscard]] inline auto optional_postgresql_migration_role() -> std::string
{
    return environment_value_or_empty("MEROVINGIAN_TEST_POSTGRESQL_MIGRATION_ROLE");
}

} // namespace merovingian::tests
