// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

// What the `sid` of a password reset says about itself (ADR-0973). The `sid` this server hands out carries a MAC, so a
// session the pool has dropped is still known by its `sid`: a full pool then loses nobody's reset. The `sid` names the
// address only as a keyed hash, and nothing in it depends on whether an account holds the address (ADR-0481).
struct PasswordResetSid final
{
    std::string address_hash{};
    std::uint64_t issued_at_ms{0U};
};

// The name an address has in a `sid` and in ClientServerRuntime::password_reset_addresses. nullopt with an empty key.
[[nodiscard]] auto password_reset_address_hash(std::string_view address, std::span<std::uint8_t const> key)
    -> std::optional<std::string>;

// A fresh `sid` for the holder of `client_secret`. Its characters are those the spec allows, and its length is fixed.
// nullopt with an empty key or when there is no randomness.
[[nodiscard]] auto make_password_reset_sid(PasswordResetSid const& content, std::string_view client_secret,
                                           std::span<std::uint8_t const> key) -> std::optional<std::string>;

// The content of a `sid` this server made for this `client_secret`, or nullopt for any other text.
[[nodiscard]] auto read_password_reset_sid(std::string_view sid, std::string_view client_secret,
                                           std::span<std::uint8_t const> key) -> std::optional<PasswordResetSid>;

} // namespace merovingian::homeserver
