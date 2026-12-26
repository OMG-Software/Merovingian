// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteReadTransaction.hpp"

#include "merovingian/database/SqliteExecution.hpp"

#include <tuple>

namespace merovingian::database::detail
{

SqliteReadTransaction::SqliteReadTransaction(sqlite3& connection)
    : connection_{connection}
{
    active_ = execute_sql(connection_, "BEGIN DEFERRED");
}

SqliteReadTransaction::~SqliteReadTransaction()
{
    if (active_)
    {
        std::ignore = execute_sql(connection_, "ROLLBACK");
    }
}

auto SqliteReadTransaction::active() const noexcept -> bool
{
    return active_;
}

} // namespace merovingian::database::detail
