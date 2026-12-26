// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PasswordResetSid.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace
{

namespace hs = merovingian::homeserver;

} // namespace

SCENARIO("A password reset sid is known again by the server that made it", "[homeserver][password-reset][security]")
{
    GIVEN("two keys, and a sid made with the first for one address and secret")
    {
        REQUIRE(sodium_init() >= 0);
        auto key = std::array<std::uint8_t, 32U>{};
        key.fill(1U);
        auto other_key = key;
        other_key.back() = 2U;
        auto const made_hash = hs::password_reset_address_hash("alice@example.net", key);
        REQUIRE(made_hash.has_value());
        auto const hash = made_hash.value_or(std::string{});
        auto const issued_at = std::uint64_t{1'800'000'000'123U};
        auto const made_sid = hs::make_password_reset_sid({hash, issued_at}, "secret", key);
        REQUIRE(made_sid.has_value());
        auto const sid = made_sid.value_or(std::string{});

        WHEN("it is read with the same secret and key")
        {
            auto const content = hs::read_password_reset_sid(sid, "secret", key);

            THEN("the address hash and the time come back")
            {
                REQUIRE(content.has_value());
                auto const read = content.value_or(hs::PasswordResetSid{});
                REQUIRE(read.address_hash == hash);
                REQUIRE(read.issued_at_ms == issued_at);
            }
        }

        WHEN("it is made again for the same address, and for another one")
        {
            auto const again = hs::make_password_reset_sid({hash, issued_at}, "secret", key);
            auto const other_hash = hs::password_reset_address_hash("a-much-longer-address@example.net", key);
            REQUIRE(other_hash.has_value());
            auto const other =
                hs::make_password_reset_sid({other_hash.value_or(std::string{}), issued_at}, "secret", key);

            THEN("each is different, all have one length, and the spec's characters and size hold")
            {
                REQUIRE(again.has_value());
                REQUIRE(other.has_value());
                REQUIRE(again.value_or(std::string{}) != sid);
                REQUIRE(other.value_or(std::string{}).size() == sid.size());
                REQUIRE(sid.size() <= 255U);
                REQUIRE(std::ranges::all_of(sid, [](char byte) {
                    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
                }));
            }
        }

        WHEN("the secret, the key or any one character is another")
        {
            THEN("it is refused")
            {
                REQUIRE_FALSE(hs::read_password_reset_sid(sid, "Secret", key).has_value());
                REQUIRE_FALSE(hs::read_password_reset_sid(sid, "secret", other_key).has_value());
                for (auto index = std::size_t{0U}; index < sid.size(); ++index)
                {
                    auto altered = sid;
                    altered[index] = altered[index] == '0' ? '1' : '0';
                    REQUIRE_FALSE(hs::read_password_reset_sid(altered, "secret", key).has_value());
                }
                REQUIRE_FALSE(hs::read_password_reset_sid(sid + "0", "secret", key).has_value());
                REQUIRE_FALSE(hs::read_password_reset_sid(sid.substr(1U), "secret", key).has_value());
                REQUIRE_FALSE(hs::read_password_reset_sid({}, "secret", key).has_value());
            }
        }

        WHEN("there is no key")
        {
            auto const none = std::span<std::uint8_t const>{};
            THEN("nothing is made or read: a hash without a key could be forged")
            {
                REQUIRE_FALSE(hs::password_reset_address_hash("alice@example.net", none).has_value());
                REQUIRE_FALSE(hs::make_password_reset_sid({hash, issued_at}, "secret", none).has_value());
                REQUIRE_FALSE(hs::read_password_reset_sid(sid, "secret", none).has_value());
            }
        }
    }
}
