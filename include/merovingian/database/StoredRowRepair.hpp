// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentStoreBackend.hpp"
#include "merovingian/database/PreparedStatement.hpp"

#include <cstdint>
#include <string_view>
#include <vector>

namespace merovingian::database
{

// The SQL function the SQLite backend registers for the statements below: 1 when its argument is valid UTF-8, else 0.
// SQLite stores any bytes as TEXT. PostgreSQL needs no such function: the store accepts only a UTF8 database.
inline constexpr auto sqlite_text_is_utf8_function = std::string_view{"merovingian_text_is_utf8"};

// One rule: the query that counts the rows it matches, in one row of one column, and the DELETE of those rows.
struct StoredRowRepair final
{
    PreparedStatement count{};
    PreparedStatement remove{};
};

// The rules for rows no current writer would store and that harm the server while they stay: names and IDs over 255
// bytes, text that is not UTF-8, and federation bookkeeping that nothing ages out (ADR-0899). Each open of the store by
// the main process applies them after the migrations and before it reads a table, because reading the rows into memory
// is itself the harm. A row a client or a peer may legitimately have is never matched, so they are safe at every start.
// No rule depends on what another deletes: a caller counts first, and writes only when there is something to delete.
[[nodiscard]] auto stored_row_repairs(PersistentStoreBackend backend, std::uint64_t now_ms)
    -> std::vector<StoredRowRepair>;

} // namespace merovingian::database
