// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteStatementDeleter.hpp"

#include <sqlite3.h>

namespace merovingian::database::detail
{

auto SqliteStatementDeleter::operator()(sqlite3_stmt* statement) const noexcept -> void
{
    sqlite3_finalize(statement);
}

} // namespace merovingian::database::detail
