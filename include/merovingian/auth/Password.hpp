// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once


#include <cstddef>
#include <optional>
#include <semaphore>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::auth
{

// Default number of concurrent Argon2id hash operations the process will admit.
// This is CPU-bound, memory-hard work; allowing it to run without a cap lets a
// moderate volume of login or registration-token attempts exhaust both memory
// bandwidth and the global runtime mutex (AUTH-4).
[[nodiscard]] constexpr auto default_argon2id_capacity() noexcept -> std::size_t
{
    return 4U;
}

// Argon2id-hash a password using libsodium's interactive limits. The returned
// string is safe to keep in memory and to compare with password_matches.
[[nodiscard]] auto hash_password(std::string_view password) -> std::optional<std::string>;

// Constant-time verify a password against an Argon2id hash produced by hash_password.
[[nodiscard]] auto password_matches(std::string_view password_hash, std::string_view password) noexcept -> bool;

} // namespace merovingian::auth
