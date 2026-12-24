// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G3 (ADR-0887): the administrator second factor's TOTP (RFC 6238 with HMAC-SHA512, ADR-0890), its base32 enrolment
// encoding (RFC 4648) and the sealing of its secret under the master key.
#include "../support/MasterKey.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/AdminTotpSecret.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/Totp.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace
{

// RFC 6238 Appendix B: the SHA-512 seed is the 64-byte ASCII string "1234567890" six times, then "1234".
[[nodiscard]] auto rfc6238_sha512_seed() -> std::vector<std::uint8_t>
{
    constexpr auto seed = std::string_view{"1234567890123456789012345678901234567890123456789012345678901234"};
    return {seed.begin(), seed.end()};
}

[[nodiscard]] auto bytes_of(std::string_view text) -> std::vector<std::uint8_t>
{
    return {text.begin(), text.end()};
}

// The value of an optional the scenario has already required, read through a check clang-tidy can follow: a missing
// value throws, so the scenario fails instead of reading an empty optional.
template <typename T>
[[nodiscard]] auto value_of(std::optional<T> const& value) -> T const&
{
    if (!value.has_value())
    {
        throw std::logic_error{"the optional value is missing"};
    }
    return *value;
}

} // namespace

SCENARIO("TOTP codes match the RFC 6238 HMAC-SHA512 test vectors", "[crypto][totp]")
{
    GIVEN("the RFC 6238 SHA-512 seed")
    {
        auto const seed = rfc6238_sha512_seed();

        WHEN("8-digit codes are computed at each of the RFC's times")
        {
            struct Vector final
            {
                std::uint64_t unix_seconds;
                std::string_view code;
            };
            constexpr auto vectors = std::array{
                Vector{59U,          "90693936"},
                Vector{1111111109U,  "25091201"},
                Vector{1111111111U,  "99943326"},
                Vector{1234567890U,  "93441116"},
                Vector{2000000000U,  "38618901"},
                Vector{20000000000U, "47863826"},
            };

            THEN("every code is the RFC's")
            {
                for (auto const& vector : vectors)
                {
                    auto const step = merovingian::crypto::totp_step_at(vector.unix_seconds);
                    auto const code = merovingian::crypto::totp_code(seed, step, 8U);
                    REQUIRE(code.has_value());
                    REQUIRE(value_of(code) == vector.code);
                }
            }
        }

        WHEN("a 6-digit code is computed")
        {
            auto const code = merovingian::crypto::totp_code(seed, merovingian::crypto::totp_step_at(59U));

            THEN("it is the last six digits of the RFC's 8-digit value, zero padded")
            {
                REQUIRE(code.has_value());
                REQUIRE(value_of(code) == "693936");
                // 25091201 at T = 1111111109: its last six digits start with a zero, which the code must keep.
                auto const padded =
                    merovingian::crypto::totp_code(seed, merovingian::crypto::totp_step_at(1111111109U));
                REQUIRE(value_of(padded) == "091201");
            }
        }
    }
}

SCENARIO("A TOTP code is refused for an empty secret or an unsupported length", "[crypto][totp]")
{
    GIVEN("an empty secret and a usable one")
    {
        auto const empty = std::vector<std::uint8_t>{};
        auto const seed = rfc6238_sha512_seed();

        WHEN("codes are asked for")
        {
            THEN("no code is made from an empty secret, nor of fewer than 6 or more than 8 digits")
            {
                REQUIRE_FALSE(merovingian::crypto::totp_code(empty, 1U).has_value());
                REQUIRE_FALSE(merovingian::crypto::totp_code(seed, 1U, 5U).has_value());
                REQUIRE_FALSE(merovingian::crypto::totp_code(seed, 1U, 9U).has_value());
            }
        }
    }
}

SCENARIO("A TOTP code is accepted for the previous, current or next step only", "[crypto][totp]")
{
    GIVEN("a secret and a time in the middle of a step")
    {
        auto const seed = rfc6238_sha512_seed();
        constexpr auto now = std::uint64_t{1234567890U};
        auto const step = merovingian::crypto::totp_step_at(now);
        auto const code_at = [&seed](std::uint64_t at) {
            return merovingian::crypto::totp_code(seed, at).value_or(std::string{});
        };

        WHEN("codes of nearby steps are verified with no step used before")
        {
            THEN("the steps either side of now are accepted and report their own step")
            {
                REQUIRE(merovingian::crypto::verify_totp_code(seed, code_at(step - 1U), now, 0U) == step - 1U);
                REQUIRE(merovingian::crypto::verify_totp_code(seed, code_at(step), now, 0U) == step);
                REQUIRE(merovingian::crypto::verify_totp_code(seed, code_at(step + 1U), now, 0U) == step + 1U);
            }
            THEN("a code two steps away is refused")
            {
                REQUIRE_FALSE(merovingian::crypto::verify_totp_code(seed, code_at(step - 2U), now, 0U).has_value());
                REQUIRE_FALSE(merovingian::crypto::verify_totp_code(seed, code_at(step + 2U), now, 0U).has_value());
            }
        }
    }
}

SCENARIO("A TOTP code for a step already used, or an earlier one, is refused", "[crypto][totp][replay]")
{
    GIVEN("a secret, the current step and its code")
    {
        auto const seed = rfc6238_sha512_seed();
        constexpr auto now = std::uint64_t{1234567890U};
        auto const step = merovingian::crypto::totp_step_at(now);
        auto const current = merovingian::crypto::totp_code(seed, step).value_or(std::string{});
        auto const previous = merovingian::crypto::totp_code(seed, step - 1U).value_or(std::string{});

        WHEN("the current step was the last one used")
        {
            auto const replayed = merovingian::crypto::verify_totp_code(seed, current, now, step);
            auto const older = merovingian::crypto::verify_totp_code(seed, previous, now, step);

            THEN("neither its code nor the previous step's is accepted again")
            {
                REQUIRE_FALSE(replayed.has_value());
                REQUIRE_FALSE(older.has_value());
            }

            THEN("the next step's code is still accepted: only used and earlier steps are refused")
            {
                auto const next = merovingian::crypto::totp_code(seed, step + 1U).value_or(std::string{});
                REQUIRE(merovingian::crypto::verify_totp_code(seed, next, now, step) == step + 1U);
            }
        }

        WHEN("the step just before the current one was the last one used")
        {
            auto const accepted = merovingian::crypto::verify_totp_code(seed, current, now, step - 1U);

            THEN("the current code is accepted and reports its step")
            {
                REQUIRE(accepted == step);
            }
        }
    }
}

SCENARIO("A TOTP code that is not exactly six ASCII digits is refused", "[crypto][totp]")
{
    GIVEN("a secret and the current code")
    {
        auto const seed = rfc6238_sha512_seed();
        constexpr auto now = std::uint64_t{1234567890U};
        auto const current =
            merovingian::crypto::totp_code(seed, merovingian::crypto::totp_step_at(now)).value_or(std::string{});

        WHEN("malformed forms of it are verified")
        {
            THEN("each is refused")
            {
                for (auto const& code : std::array{std::string{}, current.substr(1U), current + "0", " " + current,
                                                   current.substr(0U, 5U) + "a", std::string{"+12345"},
                                                   std::string{"\xd9\xa1\xd9\xa2\xd9\xa3"}})
                {
                    REQUIRE_FALSE(merovingian::crypto::verify_totp_code(seed, code, now, 0U).has_value());
                }
            }
        }
    }
}

SCENARIO("Base32 encoding matches the RFC 4648 test vectors without padding", "[crypto][encoding][base32]")
{
    GIVEN("the RFC 4648 inputs")
    {
        WHEN("each is encoded")
        {
            THEN("the output is the RFC's base32 with the padding removed")
            {
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("")).empty());
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("f")) == "MY");
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("fo")) == "MZXQ");
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("foo")) == "MZXW6");
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("foob")) == "MZXW6YQ");
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("fooba")) == "MZXW6YTB");
                REQUIRE(merovingian::crypto::base32_encode_unpadded(bytes_of("foobar")) == "MZXW6YTBOI");
            }
        }
    }
}

SCENARIO("An administrator TOTP secret is random and sealed under the master key", "[crypto][totp][secretbox]")
{
    GIVEN("a master key file and two generated secrets")
    {
        auto const key_file = merovingian::tests::master_key_file();
        auto const first = merovingian::crypto::generate_admin_totp_secret();
        auto const second = merovingian::crypto::generate_admin_totp_secret();
        REQUIRE(first.has_value());
        REQUIRE(second.has_value());

        WHEN("the first is sealed and opened again")
        {
            auto const sealed = merovingian::crypto::seal_admin_totp_secret(value_of(first).bytes(), key_file);
            REQUIRE(sealed.has_value());
            auto const opened = merovingian::crypto::open_admin_totp_secret(value_of(sealed), key_file);

            THEN("each secret has 32 bytes and the two differ")
            {
                REQUIRE(value_of(first).bytes().size() == merovingian::crypto::totp_secret_bytes);
                REQUIRE(value_of(second).bytes().size() == merovingian::crypto::totp_secret_bytes);
                REQUIRE_FALSE(std::ranges::equal(value_of(first).bytes(), value_of(second).bytes()));
            }
            THEN("the stored text carries the prefix and never the secret's encodings")
            {
                REQUIRE(value_of(sealed).starts_with(merovingian::crypto::admin_totp_storage_prefix));
                REQUIRE(value_of(sealed).find(merovingian::crypto::base32_encode_unpadded(value_of(first).bytes())) ==
                        std::string::npos);
            }
            THEN("the opened secret is the original")
            {
                REQUIRE(opened.has_value());
                REQUIRE(std::ranges::equal(value_of(opened).bytes(), value_of(first).bytes()));
            }
        }
    }
}

SCENARIO("A sealed administrator TOTP secret does not open with another key or when altered",
         "[crypto][totp][secretbox]")
{
    GIVEN("a secret sealed under one master key")
    {
        auto const key_file = merovingian::tests::master_key_file();
        auto const other_key_file = merovingian::tests::master_key_file();
        auto const secret = merovingian::crypto::generate_admin_totp_secret();
        REQUIRE(secret.has_value());
        auto const sealed = merovingian::crypto::seal_admin_totp_secret(value_of(secret).bytes(), key_file);
        REQUIRE(sealed.has_value());

        WHEN("it is opened with another key, altered, unprefixed, or with no key file")
        {
            auto altered = value_of(sealed);
            altered.back() = altered.back() == 'A' ? 'B' : 'A';
            auto const unprefixed = value_of(sealed).substr(merovingian::crypto::admin_totp_storage_prefix.size());

            THEN("nothing opens, and nothing is sealed without a key file")
            {
                REQUIRE_FALSE(
                    merovingian::crypto::open_admin_totp_secret(value_of(sealed), other_key_file).has_value());
                REQUIRE_FALSE(merovingian::crypto::open_admin_totp_secret(altered, key_file).has_value());
                REQUIRE_FALSE(merovingian::crypto::open_admin_totp_secret(unprefixed, key_file).has_value());
                REQUIRE_FALSE(merovingian::crypto::open_admin_totp_secret(value_of(sealed), "").has_value());
                REQUIRE_FALSE(merovingian::crypto::seal_admin_totp_secret(value_of(secret).bytes(), "").has_value());
            }
        }
    }
}

SCENARIO("An administrator TOTP secret is neither sealed nor opened from refused input", "[crypto][totp][secretbox]")
{
    GIVEN("a master key file, a 32-byte secret and a 16-byte secret")
    {
        auto const key_file = merovingian::tests::master_key_file();
        auto const secret = merovingian::crypto::generate_admin_totp_secret();
        REQUIRE(secret.has_value());
        auto const short_secret = std::vector<std::uint8_t>(16U, std::uint8_t{0x5AU});

        WHEN("an empty secret is sealed, or a secret is sealed under a key file that does not exist")
        {
            auto const empty = merovingian::crypto::seal_admin_totp_secret({}, key_file);
            auto const missing = merovingian::crypto::seal_admin_totp_secret(
                value_of(secret).bytes(), key_file + ".missing");

            THEN("nothing is sealed")
            {
                REQUIRE_FALSE(empty.has_value());
                REQUIRE_FALSE(missing.has_value());
            }
        }

        WHEN("stored text with the prefix but no base64 after it, or a sealed secret of the wrong length, is opened")
        {
            auto const not_base64 = std::string{merovingian::crypto::admin_totp_storage_prefix} + "not base64!";
            auto const sealed_short = merovingian::crypto::seal_admin_totp_secret(short_secret, key_file);
            REQUIRE(sealed_short.has_value());

            THEN("neither opens: only a 32-byte secret is an administrator's secret")
            {
                REQUIRE_FALSE(merovingian::crypto::open_admin_totp_secret(not_base64, key_file).has_value());
                REQUIRE_FALSE(
                    merovingian::crypto::open_admin_totp_secret(value_of(sealed_short), key_file).has_value());
            }
        }
    }
}
