// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::crypto
{

struct TokenHmacKey;

} // namespace merovingian::crypto

namespace merovingian::auth
{

[[nodiscard]] auto constant_time_equal(std::string_view left, std::string_view right) noexcept -> bool;
[[nodiscard]] auto constant_time_equal_variable_length(std::string_view left, std::string_view right) noexcept -> bool;

// Hash a v2 access token with an unkeyed libsodium generichash. The returned
// string is the hex digest prefixed with "token-hash:v2:".
[[nodiscard]] auto hash_access_token_v2(std::string_view token) -> std::optional<std::string>;

// Hash an access token with a v3 master-key-derived HMAC key.
[[nodiscard]] auto hash_access_token_v3(std::string_view token, merovingian::crypto::TokenHmacKey const& key)
    -> std::optional<std::string>;

// Hash an access token with a v4 master-key-derived HMAC key.
[[nodiscard]] auto hash_access_token_v4(std::string_view token, merovingian::crypto::TokenHmacKey const& key)
    -> std::optional<std::string>;

// The prefix of every stored registration-token hash (ADR-0886).
inline constexpr auto registration_token_hash_prefix = std::string_view{"registration-token-digest:v1:"};
// The number of lowercase hex digits after the prefix: a 32-byte keyed BLAKE2b digest. Every stored hash has exactly
// this many, so a row of another length is refused when written and when read back.
inline constexpr auto registration_token_hash_digest_hex_size = std::size_t{64U};

// Hash a registration token with the v4 master-key-derived key, under its own domain label, so the digest of a
// registration token never equals the digest of an access token with the same text. The token is a 256-bit secret
// the server drew, so a keyed hash is enough; it is not a password and needs no Argon2id (ADR-0886). Nullopt for an
// empty token or a failed hash.
[[nodiscard]] auto hash_registration_token(std::string_view token, merovingian::crypto::TokenHmacKey const& key)
    -> std::optional<std::string>;

} // namespace merovingian::auth
