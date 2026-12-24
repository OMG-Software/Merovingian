// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/crypto/Totp.hpp"

#include "merovingian/crypto/ConstantTime.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <optional>
#include <string>

namespace merovingian::crypto
{

namespace
{

    constexpr auto min_digits = std::size_t{6U};
    constexpr auto max_digits = std::size_t{8U};

    [[nodiscard]] auto sodium_is_ready() noexcept -> bool
    {
        static auto const ready = sodium_init() >= 0;
        return ready;
    }

    [[nodiscard]] auto is_six_ascii_digits(std::string_view code) noexcept -> bool
    {
        return code.size() == totp_code_digits &&
               std::ranges::all_of(code, [](char const c) { return c >= '0' && c <= '9'; });
    }

} // namespace

auto totp_code(std::span<std::uint8_t const> secret, std::uint64_t step, std::size_t digits)
    -> std::optional<std::string>
try
{
    if (!sodium_is_ready() || secret.empty() || digits < min_digits || digits > max_digits)
    {
        return std::nullopt;
    }
    // RFC 4226 section 5.2: the counter is eight bytes, big-endian.
    auto counter = std::array<unsigned char, 8U>{};
    for (auto index = counter.size(); index > 0U; --index)
    {
        counter[index - 1U] = static_cast<unsigned char>(step & 0xFFU);
        step >>= 8U;
    }
    // RFC 6238 section 1.2 allows HMAC-SHA512; ADR-0890 chose it over HMAC-SHA256.
    auto mac = std::array<unsigned char, crypto_auth_hmacsha512_BYTES>{};
    auto state = crypto_auth_hmacsha512_state{};
    if (crypto_auth_hmacsha512_init(&state, secret.data(), secret.size()) != 0 ||
        crypto_auth_hmacsha512_update(&state, counter.data(), counter.size()) != 0 ||
        crypto_auth_hmacsha512_final(&state, mac.data()) != 0)
    {
        sodium_memzero(&state, sizeof(state));
        return std::nullopt;
    }
    sodium_memzero(&state, sizeof(state));
    // RFC 4226 section 5.3: dynamic truncation from the offset in the last byte's low nibble.
    auto const offset = static_cast<std::size_t>(mac.back() & 0x0FU);
    auto const binary = (static_cast<std::uint32_t>(mac[offset] & 0x7FU) << 24U) |
                        (static_cast<std::uint32_t>(mac[offset + 1U]) << 16U) |
                        (static_cast<std::uint32_t>(mac[offset + 2U]) << 8U) |
                        static_cast<std::uint32_t>(mac[offset + 3U]);
    sodium_memzero(mac.data(), mac.size());
    auto modulus = std::uint32_t{1U};
    for (auto index = std::size_t{0U}; index < digits; ++index)
    {
        modulus *= 10U;
    }
    auto value = binary % modulus;
    auto code = std::string(digits, '0');
    for (auto index = digits; index > 0U; --index)
    {
        code[index - 1U] = static_cast<char>('0' + static_cast<char>(value % 10U));
        value /= 10U;
    }
    return code;
}
catch (std::bad_alloc const&)
{
    return std::nullopt;
}

auto verify_totp_code(std::span<std::uint8_t const> secret, std::string_view code, std::uint64_t unix_seconds,
                      std::uint64_t last_used_step) -> std::optional<std::uint64_t>
{
    if (!is_six_ascii_digits(code))
    {
        return std::nullopt;
    }
    auto const current = totp_step_at(unix_seconds);
    auto matched = std::optional<std::uint64_t>{};
    // Every step of the window is computed and compared, whatever matched, so the time taken does not say which.
    for (auto const step : std::array{current - 1U, current, current + 1U})
    {
        auto const expected = totp_code(secret, step);
        if (!expected.has_value())
        {
            return std::nullopt;
        }
        auto const equal = constant_time_equal(*expected, code);
        auto const wrapped = current == 0U && step == current - 1U;
        if (equal && !wrapped && step > last_used_step && !matched.has_value())
        {
            matched = step;
        }
    }
    return matched;
}

} // namespace merovingian::crypto
