// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteChangedRow.hpp"

#include <cstdint>
#include <optional>
#include <vector>

struct sqlite3;
struct sqlite3_file;

namespace merovingian::database::detail
{

class SqliteChangeFeed;

// Tells the database's `SqliteChangeFeed` which rows each commit of one read-write connection changes (ADR-0967), with
// SQLite's update, commit and rollback hooks. It sees every row change of that connection because no table is WITHOUT
// ROWID and no statement uses REPLACE or deletes a whole table: SQLite calls no hook for those three. The connection
// owns it (`SqliteConnectionDeleter`), and it must outlive the connection.
class SqliteWriterWatch final
{
public:
    explicit SqliteWriterWatch(sqlite3& connection);
    ~SqliteWriterWatch() = default;
    SqliteWriterWatch(SqliteWriterWatch const&) = delete;
    auto operator=(SqliteWriterWatch const&) -> SqliteWriterWatch& = delete;
    SqliteWriterWatch(SqliteWriterWatch&&) = delete;
    auto operator=(SqliteWriterWatch&&) -> SqliteWriterWatch& = delete;

    // The hooks. Public for the C callbacks only.
    auto row_changed(char const* table, std::int64_t rowid) noexcept -> void;
    auto committing() noexcept -> void;
    auto rolled_back() noexcept -> void;

private:
    [[nodiscard]] auto file_counter() const noexcept -> std::optional<std::uint32_t>;

    SqliteChangeFeed& m_feed;
    sqlite3_file* m_file{nullptr};
    // SQLite's rollback journal of the database: the object is there all the time, its methods only while it is open.
    sqlite3_file* m_journal{nullptr};
    std::vector<SqliteChangedRow> m_rows{};
    // The change counter the open transaction's commit will give the file; unset until it changes a row.
    std::optional<std::uint32_t> m_counter{};
    // The counter published last, until the next transaction changes a row.
    std::optional<std::uint32_t> m_published{};
    // Something about the open transaction could not be recorded, so it is not published and readers start again.
    bool m_incomplete{false};
};

} // namespace merovingian::database::detail
