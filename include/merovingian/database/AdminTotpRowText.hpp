// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentAdminTotpSecret.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace merovingian::database
{

inline constexpr auto admin_totp_row_columns = std::size_t{4U};
// The longest sealed secret or user ID a row may hold. A sealed 32-byte secret is under 100 bytes.
inline constexpr auto max_admin_totp_field_bytes = std::size_t{255U};

// The strict reading of an `admin_totp_secrets` row (user_id, sealed_secret, last_used_step, enrolled_at_ms) that both
// loaders use: a non-empty user ID and sealed secret of at most `max_admin_totp_field_bytes` with no NUL, and two
// numbers of 1+ ASCII digits that fit 64 bits. nullopt for anything else; the row is skipped, never repaired.
[[nodiscard]] auto parse_admin_totp_row(std::span<std::string const> columns)
    -> std::optional<PersistentAdminTotpSecret>;

} // namespace merovingian::database
