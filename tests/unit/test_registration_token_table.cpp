// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The registration-token rules and the in-memory table (migration 007, ADR-0886): which rows may be stored, when a
// token can register (CASA 1.1.2: it expires, and a use limit ends it too), and that the table's lookups by token ID
// and by hash follow every write.
#include "merovingian/auth/Token.hpp"
#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/RegistrationTokenTable.hpp"
#include "merovingian/database/StrictDecimal.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace
{

namespace db = merovingian::database;
using db::PersistentRegistrationToken;

[[nodiscard]] auto hash_of(char digit) -> std::string
{
    return std::string{merovingian::auth::registration_token_hash_prefix} +
           std::string(merovingian::auth::registration_token_hash_digest_hex_size, digit);
}

[[nodiscard]] auto token_row(std::string token_id, char hash_digit, std::uint64_t expires_ms = 2'000U,
                             std::uint64_t uses_allowed = 0U, std::uint64_t uses_completed = 0U)
    -> PersistentRegistrationToken
{
    return {std::move(token_id), hash_of(hash_digit), "@admin:example.org", 1'000U, expires_ms, uses_allowed,
            uses_completed};
}

struct RowCase final
{
    std::string_view name{};
    PersistentRegistrationToken row{};
};

} // namespace

SCENARIO("A registration token row is storable only inside its rules", "[database][registration-tokens][table]")
{
    GIVEN("a valid row")
    {
        auto const valid = token_row("00ff00ff00ff00ff", 'a');

        WHEN("it is judged")
        {
            THEN("it is storable")
            {
                REQUIRE(db::registration_token_is_storable(valid));
            }
        }

        WHEN("its lifetime is exactly 48 hours, and then one millisecond longer")
        {
            auto longest = token_row("0a", 'a', 1'000U + db::max_registration_token_lifetime_ms);
            auto const at_cap = db::registration_token_is_storable(longest);
            longest.expires_ms += 1U;
            auto const over_cap = db::registration_token_is_storable(longest);

            THEN("the first is storable and the second is not: a stored token never outlives 48 hours (CASA 1.1.2)")
            {
                REQUIRE(db::max_registration_token_lifetime_ms == 48ULL * 60ULL * 60ULL * 1000ULL);
                REQUIRE(at_cap);
                REQUIRE_FALSE(over_cap);
            }
        }

        WHEN("one field breaks a rule")
        {
            auto const broken =
                GENERATE(RowCase{"an empty token ID", token_row("", 'a')},
                         RowCase{"an uppercase token ID", token_row("00FF00FF00FF00FF", 'a')},
                         RowCase{"a token ID that is not hex", token_row("not-hex-at-all", 'a')},
                         RowCase{"a 65-byte token ID",
                                 token_row(std::string(db::max_registration_token_id_bytes + 1U, 'a'), 'a')},
                         RowCase{"a hash without the prefix",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.token_hash = std::string(64U, 'a');
                                     return row;
                                 }()},
                         RowCase{"a hash of the prefix alone",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.token_hash = std::string{merovingian::auth::registration_token_hash_prefix};
                                     return row;
                                 }()},
                         RowCase{"a hash with an uppercase digit",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.token_hash.back() = 'F';
                                     return row;
                                 }()},
                         RowCase{"a hash one hex digit too long",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.token_hash.push_back('a');
                                     return row;
                                 }()},
                         RowCase{"a hash one hex digit too short",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.token_hash.pop_back();
                                     return row;
                                 }()},
                         RowCase{"an empty creator",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.created_by.clear();
                                     return row;
                                 }()},
                         RowCase{"a creator with a NUL byte",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.created_by = std::string{"@a\0b", 4U};
                                     return row;
                                 }()},
                         RowCase{"a 256-byte creator",
                                 [] {
                                     auto row = token_row("0a", 'a');
                                     row.created_by = std::string(db::max_registration_token_creator_bytes + 1U, 'c');
                                     return row;
                                 }()},
                         RowCase{"an expiry equal to the creation time", token_row("0a", 'a', 1'000U)},
                         RowCase{"an expiry before the creation time", token_row("0a", 'a', 999U)},
                         RowCase{"a lifetime past 48 hours",
                                 token_row("0a", 'a', 1'000U + db::max_registration_token_lifetime_ms + 1U)},
                         RowCase{"more uses completed than allowed", token_row("0a", 'a', 2'000U, 2U, 3U)});
            INFO(broken.name);

            THEN("it is not storable")
            {
                REQUIRE_FALSE(db::registration_token_is_storable(broken.row));
            }
        }
    }
}

SCENARIO("A registration token can register only before its expiry and while it has a use left",
         "[database][registration-tokens][table][casa]")
{
    GIVEN("a token without a use limit expiring at 2000 ms")
    {
        auto const unlimited = token_row("0a", 'a', 2'000U);

        WHEN("it is judged just before, at and after its expiry")
        {
            THEN("it is live only before the expiry")
            {
                REQUIRE(db::registration_token_is_live(unlimited, 1'999U));
                REQUIRE_FALSE(db::registration_token_is_live(unlimited, 2'000U));
                REQUIRE_FALSE(db::registration_token_is_live(unlimited, 2'001U));
            }
        }

        WHEN("it has been used many times")
        {
            auto used = unlimited;
            used.uses_completed = 1'000'000U;

            THEN("it is still live before its expiry, since it has no use limit")
            {
                REQUIRE(db::registration_token_is_live(used, 1'500U));
            }
        }
    }

    GIVEN("a token allowing two uses")
    {
        auto limited = token_row("0b", 'b', 2'000U, 2U);

        WHEN("it has one use completed")
        {
            limited.uses_completed = 1U;

            THEN("it is live")
            {
                REQUIRE(db::registration_token_is_live(limited, 1'500U));
            }
        }

        WHEN("it has both uses completed")
        {
            limited.uses_completed = 2U;

            THEN("it is used up, though not expired")
            {
                REQUIRE_FALSE(db::registration_token_is_live(limited, 1'500U));
            }
        }
    }
}

SCENARIO("The registration token table keeps its lookups in step with every write",
         "[database][registration-tokens][table]")
{
    GIVEN("a table holding three tokens: live, expired at 1500 ms, and one allowing one use")
    {
        auto table = db::RegistrationTokenTable{};
        REQUIRE(table.insert(token_row("0a", 'a', 3'000U)));
        REQUIRE(table.insert(token_row("0b", 'b', 1'500U)));
        REQUIRE(table.insert(token_row("0c", 'c', 3'000U, 1U)));

        WHEN("rows are looked up by token ID and by hash")
        {
            THEN("each lookup finds its row, and a missing key finds nothing")
            {
                REQUIRE(table.size() == 3U);
                REQUIRE(table.find("0b") != nullptr);
                REQUIRE(table.find("0b")->expires_ms == 1'500U);
                REQUIRE(table.find_by_hash(hash_of('c')) == table.find("0c"));
                REQUIRE(table.find("0d") == nullptr);
                REQUIRE(table.find_by_hash(hash_of('d')) == nullptr);
                REQUIRE(table.find_by_hash(hash_of('a').substr(0U, hash_of('a').size() - 1U)) == nullptr);
                REQUIRE(table.unexpired_count(1'000U) == 3U);
                REQUIRE(table.unexpired_count(2'000U) == 2U);
            }
        }

        WHEN("a row with a held token ID or a held hash is inserted")
        {
            auto const same_id = table.insert(token_row("0a", 'e'));
            auto const same_hash = table.insert(token_row("0e", 'a'));

            THEN("both are refused and the table is unchanged")
            {
                REQUIRE_FALSE(same_id);
                REQUIRE_FALSE(same_hash);
                REQUIRE(table.size() == 3U);
                REQUIRE(table.find("0e") == nullptr);
            }
        }

        WHEN("the one-use token's use is counted, and then a second use is counted")
        {
            auto const first = table.set_uses_completed("0c", 1U);
            auto const second = table.set_uses_completed("0c", 2U);

            THEN("the first is kept, the second breaks the limit and is refused, and the token is used up")
            {
                REQUIRE(first);
                REQUIRE_FALSE(second);
                REQUIRE(table.find("0c")->uses_completed == 1U);
                REQUIRE_FALSE(db::registration_token_is_live(*table.find("0c"), 2'000U));
                REQUIRE_FALSE(table.set_uses_completed("0z", 1U));
            }
        }

        WHEN("the expired rows are erased at 2000 ms after the one-use token was used")
        {
            REQUIRE(table.set_uses_completed("0c", 1U));
            auto const removed = table.erase_expired(2'000U);

            THEN("only the expired row goes; the used-up row stays until it expires, and both stay findable both ways")
            {
                REQUIRE(removed == 1U);
                REQUIRE(table.size() == 2U);
                REQUIRE(table.find("0a") != nullptr);
                REQUIRE(table.find_by_hash(hash_of('a')) == table.find("0a"));
                REQUIRE(table.find("0b") == nullptr);
                REQUIRE(table.find_by_hash(hash_of('b')) == nullptr);
                REQUIRE(table.find("0c") != nullptr);
                REQUIRE(table.find_by_hash(hash_of('c')) == table.find("0c"));
                REQUIRE(table.unexpired_count(2'000U) == 2U);
            }
        }

        WHEN("the first row is erased")
        {
            auto const erased = table.erase("0a");
            auto const absent = table.erase("0a");

            THEN("it is gone from both lookups and the others are still found")
            {
                REQUIRE(erased);
                REQUIRE_FALSE(absent);
                REQUIRE(table.find("0a") == nullptr);
                REQUIRE(table.find_by_hash(hash_of('a')) == nullptr);
                REQUIRE(table.find_by_hash(hash_of('b')) == table.find("0b"));
                REQUIRE(table.find_by_hash(hash_of('c')) == table.find("0c"));
            }
        }

        WHEN("the table is cleared")
        {
            table.clear();

            THEN("it is empty and finds nothing")
            {
                REQUIRE(table.size() == 0U);
                REQUIRE(table.find("0a") == nullptr);
                REQUIRE(table.find_by_hash(hash_of('a')) == nullptr);
            }
        }
    }
}

SCENARIO("A stored number is read only as plain decimal digits that fit 64 bits", "[database][strict-decimal]")
{
    GIVEN("texts a stored row might hold")
    {
        WHEN("they are parsed")
        {
            THEN("only 1 to 20 ASCII digits within 64 bits are numbers")
            {
                REQUIRE(db::parse_strict_u64("0") == std::uint64_t{0U});
                REQUIRE(db::parse_strict_u64("172800000") == std::uint64_t{172'800'000U});
                REQUIRE(db::parse_strict_u64("18446744073709551615") == std::uint64_t{18'446'744'073'709'551'615U});
                REQUIRE_FALSE(db::parse_strict_u64("18446744073709551616").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("-1").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("+1").has_value());
                REQUIRE_FALSE(db::parse_strict_u64(" 1").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("1 ").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("1e3").has_value());
                REQUIRE_FALSE(db::parse_strict_u64("0x10").has_value());
            }
        }
    }
}
