// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G3 (ADR-0887): both stores read an `admin_totp_secrets` row through one strict parser. A row that does not read is
// skipped, never repaired, so a damaged row leaves its administrator without a second factor rather than with a
// guessed step.
#include "merovingian/database/AdminTotpRowText.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <string>
#include <utility>
#include <vector>

namespace
{

[[nodiscard]] auto row(std::string user_id, std::string sealed, std::string step, std::string enrolled)
    -> std::vector<std::string>
{
    return {std::move(user_id), std::move(sealed), std::move(step), std::move(enrolled)};
}

} // namespace

SCENARIO("A stored administrator TOTP row is read when every column is well formed", "[database][totp][g3]")
{
    GIVEN("a row with a user ID, a sealed secret, the largest 64-bit step and an enrolment time")
    {
        auto const columns =
            row("@admin:example.org", "totp-secretbox:v1:AAAA", "18446744073709551615", "1767225600000");

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::database::parse_admin_totp_row(columns);

            THEN("every field is kept as stored")
            {
                REQUIRE(parsed.has_value());
                auto const value = parsed.value_or(merovingian::database::PersistentAdminTotpSecret{});
                REQUIRE(value.user_id == "@admin:example.org");
                REQUIRE(value.sealed_secret == "totp-secretbox:v1:AAAA");
                REQUIRE(value.last_used_step == 18446744073709551615U);
                REQUIRE(value.enrolled_at_ms == 1767225600000U);
            }
        }
    }
}

SCENARIO("A stored administrator TOTP row that does not read is skipped", "[database][totp][g3][security]")
{
    GIVEN("rows with a missing column, an empty or over-long field, a NUL, a non-digit or a number over 64 bits")
    {
        auto const user = std::string{"@admin:example.org"};
        auto const sealed = std::string{"totp-secretbox:v1:AAAA"};
        auto const rows = std::array{
            std::vector<std::string>{user, sealed, "0"},
            row("", sealed, "0", "1"),
            row(user, "", "0", "1"),
            row(std::string(merovingian::database::max_admin_totp_field_bytes + 1U, 'a'), sealed, "0", "1"),
            row(user, std::string{"totp\0x", 6U}, "0", "1"),
            row(user, sealed, "", "1"),
            row(user, sealed, "0", ""),
            row(user, sealed, "-1", "1"),
            row(user, sealed, "1a", "1"),
            row(user, sealed, "18446744073709551616", "1"),
            row(user, sealed, "0", "99999999999999999999"),
        };

        WHEN("each is parsed")
        {
            THEN("none is read")
            {
                for (auto const& columns : rows)
                {
                    REQUIRE_FALSE(merovingian::database::parse_admin_totp_row(columns).has_value());
                }
            }
        }
    }
}
