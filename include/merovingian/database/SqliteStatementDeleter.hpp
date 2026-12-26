// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <memory>

struct sqlite3_stmt;

namespace merovingian::database::detail
{

struct SqliteStatementDeleter final
{
    auto operator()(sqlite3_stmt* statement) const noexcept -> void;
};

using SqliteStatement = std::unique_ptr<sqlite3_stmt, SqliteStatementDeleter>;

} // namespace merovingian::database::detail
