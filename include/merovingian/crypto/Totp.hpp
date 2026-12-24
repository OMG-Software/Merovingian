// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace merovingian::crypto
{

// G3 (ADR-0887): time-based one-time passwords (RFC 6238) for the administrator second factor, with HMAC-SHA512
// (ADR-0890; never SHA-1: ADR-0480 keeps SHA-1 for the TURN password only).
constexpr auto totp_step_seconds = std::uint64_t{30U};
constexpr auto totp_secret_bytes = std::size_t{32U};
constexpr auto totp_code_digits = std::size_t{6U};

// The RFC 6238 time step that holds `unix_seconds` (T0 = 0, X = 30).
[[nodiscard]] constexpr auto totp_step_at(std::uint64_t unix_seconds) noexcept -> std::uint64_t
{
    return unix_seconds / totp_step_seconds;
}

// The code of `step`, `digits` (6 to 8) decimal digits with leading zeros. nullopt for an empty secret, a digit count
// out of range or a libsodium failure.
[[nodiscard]] auto totp_code(std::span<std::uint8_t const> secret, std::uint64_t step,
                             std::size_t digits = totp_code_digits) -> std::optional<std::string>;

// The step `code` (exactly six ASCII digits) belongs to, when it is the code of the step at `unix_seconds` or of the
// step before or after it, and that step is later than `last_used_step`. Every candidate is compared in constant time.
// nullopt otherwise: a malformed code, a code outside the window, or a step already used (a replay).
[[nodiscard]] auto verify_totp_code(std::span<std::uint8_t const> secret, std::string_view code,
                                    std::uint64_t unix_seconds, std::uint64_t last_used_step)
    -> std::optional<std::uint64_t>;

} // namespace merovingian::crypto
