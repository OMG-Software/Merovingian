// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteStatementDeleter.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;
struct sqlite3_file;
struct sqlite3_stmt;

// Module-internal: the SQLite statement helpers that SqliteStore.cpp, SqliteRoomReader.cpp, SqliteWriterWatch.cpp and
// SqliteLockWait.cpp share. Not public API.
namespace merovingian::database::detail
{

// How long a statement of this process waits for a lock another connection holds.
inline constexpr auto sqlite_busy_timeout_ms = 5000;

// Runs `operation`, which returns an SQLite result code, again while it fails only because a journal looked hot to a
// read-only connection (ADR-0159).
[[nodiscard]] auto retry_false_hot_journal(sqlite3& connection, std::function<int()> const& operation) -> int;
[[nodiscard]] auto execute_sql(sqlite3& connection, std::string const& sql) -> bool;
[[nodiscard]] auto prepare(sqlite3& connection, std::string const& sql) -> std::optional<SqliteStatement>;
// The first step of a read, which takes its SHARED lock. The statement is reset first.
[[nodiscard]] auto first_step(sqlite3& connection, sqlite3_stmt& statement) -> int;
// The destructor value that makes SQLite copy bound bytes at once.
[[nodiscard]] auto sqlite_transient_destructor() noexcept -> void (*)(void*);
// Binds `params` to ?1, ?2, ...
[[nodiscard]] auto bind_text_params(sqlite3_stmt& statement, std::vector<std::string> const& params) -> bool;
[[nodiscard]] auto column_text(sqlite3_stmt& statement, int column) -> std::string;
[[nodiscard]] auto text_is_true(std::string_view value) noexcept -> bool;
[[nodiscard]] auto parse_u64(std::string_view value) noexcept -> std::uint64_t;
[[nodiscard]] auto parse_invite_state_events_json(std::string_view json) -> std::vector<std::string>;

// The database file as `connection` opened it, for as long as that connection is open. Never open the file by its path
// for this: closing it would drop this process's locks (ADR-0157).
[[nodiscard]] auto main_database_file(sqlite3& connection) -> sqlite3_file*;
// SQLite's own object for the rollback journal of the database, for as long as `connection` is open. Its `pMethods` is
// null while the journal is not open.
[[nodiscard]] auto main_database_journal(sqlite3& connection) -> sqlite3_file*;
// The file change counter (bytes 24 to 27 of the header). In rollback-journal mode each commit that changes the
// database adds one, whichever process makes it. Stable while the caller's connection holds a lock.
[[nodiscard]] auto read_file_change_counter(sqlite3_file& file) -> std::optional<std::uint32_t>;

} // namespace merovingian::database::detail
