// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentRegistrationToken.hpp"

#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace merovingian::database
{

// The number of columns of a `registration_tokens` row, in the order the loaders select them: `token_id`,
// `token_hash`, `created_by`, `created_ms`, `expires_ms`, `uses_allowed`, `uses_completed`.
inline constexpr auto registration_token_row_columns = std::size_t{7U};

// The strict reading of one stored `registration_tokens` row, shared by both backends' loaders. Nullopt (the row is
// skipped, never repaired or guessed) unless there are at least `registration_token_row_columns` columns, every
// number is one or more ASCII digits that fit 64 bits, and the row is storable (`registration_token_is_storable`).
[[nodiscard]] auto parse_registration_token_row(std::span<std::string const> columns)
    -> std::optional<PersistentRegistrationToken>;

} // namespace merovingian::database
