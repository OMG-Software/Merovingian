// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/LiveKitDelegationRowText.hpp"

#include "merovingian/database/LiveKitDelegationTable.hpp"
#include "merovingian/database/StrictDecimal.hpp"

#include <optional>
#include <span>
#include <string>

namespace merovingian::database
{

auto parse_livekit_delegation_row(std::span<std::string const> columns) -> std::optional<PersistentLiveKitDelegation>
{
    if (columns.size() < livekit_delegation_row_columns)
    {
        return std::nullopt;
    }
    auto const created_ms = parse_strict_u64(columns[5]);
    if (!created_ms.has_value())
    {
        return std::nullopt;
    }
    auto row = PersistentLiveKitDelegation{columns[0], columns[1], columns[2], columns[3], columns[4], *created_ms};
    if (!livekit_delegation_is_storable(row))
    {
        return std::nullopt;
    }
    return row;
}

} // namespace merovingian::database
