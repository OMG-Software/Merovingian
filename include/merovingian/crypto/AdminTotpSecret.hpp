// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/SecretBuffer.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace merovingian::crypto
{

// G3 (ADR-0881): an administrator's TOTP secret at rest. It is sealed with XSalsa20-Poly1305 under a key derived from
// the master key with its own label, derived for each call and never cached (like the OAuth client ID key,
// ADR-0779: every cached key is a locked page from a small per-process budget).
constexpr auto admin_totp_storage_prefix = std::string_view{"totp-secretbox:v1:"};

// A new random secret of `totp_secret_bytes`, in locked memory. nullopt when libsodium is not ready.
[[nodiscard]] auto generate_admin_totp_secret() -> std::optional<core::SecretBuffer>;

// `secret` sealed for storage: the prefix, then URL-safe base64 of nonce, tag and ciphertext. nullopt for an empty
// secret, an empty path, a master key file that does not load, or a libsodium failure.
[[nodiscard]] auto seal_admin_totp_secret(std::span<std::uint8_t const> secret, std::string_view master_key_file)
    -> std::optional<std::string>;

// The secret `stored` holds, in locked memory. nullopt for a value without the prefix, one that does not decode or
// authenticate, an empty path or a master key file that does not load.
[[nodiscard]] auto open_admin_totp_secret(std::string_view stored, std::string_view master_key_file)
    -> std::optional<core::SecretBuffer>;

} // namespace merovingian::crypto
