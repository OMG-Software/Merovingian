// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RegistrationTokenRowText.hpp"

#include "merovingian/database/RegistrationTokenTable.hpp"
#include "merovingian/database/StrictDecimal.hpp"

namespace merovingian::database
{

auto parse_registration_token_row(std::span<std::string const> columns) -> std::optional<PersistentRegistrationToken>
{
    if (columns.size() < registration_token_row_columns)
    {
        return std::nullopt;
    }
    auto const created_ms = parse_strict_u64(columns[3]);
    auto const expires_ms = parse_strict_u64(columns[4]);
    auto const uses_allowed = parse_strict_u64(columns[5]);
    auto const uses_completed = parse_strict_u64(columns[6]);
    if (!created_ms.has_value() || !expires_ms.has_value() || !uses_allowed.has_value() || !uses_completed.has_value())
    {
        return std::nullopt;
    }
    auto row = PersistentRegistrationToken{columns[0],  columns[1],    columns[2],     *created_ms,
                                           *expires_ms, *uses_allowed, *uses_completed};
    if (!registration_token_is_storable(row))
    {
        return std::nullopt;
    }
    return row;
}

} // namespace merovingian::database
