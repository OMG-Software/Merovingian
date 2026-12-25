// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteRoomTable.hpp"

#include <compare>
#include <cstdint>

namespace merovingian::database::detail
{

// A row that a commit inserted, updated or deleted, named by its rowid.
struct SqliteChangedRow final
{
    SqliteRoomTable table{SqliteRoomTable::rooms};
    std::int64_t rowid{0};

    auto operator<=>(SqliteChangedRow const&) const = default;
};

} // namespace merovingian::database::detail
