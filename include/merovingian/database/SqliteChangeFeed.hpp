// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteChangedRow.hpp"
#include "merovingian/database/SqliteReaderTurns.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

struct sqlite3;

namespace merovingian::database::detail
{

class SqliteChangeListener;

// Which rows each commit of this process changed in one SQLite database (ADR-0967). A room is read in several short
// transactions, and the reader learns here what changed between them.
//
// A commit is named by the file change counter the database has after it. `SqliteWriterWatch` publishes it while its
// connection holds EXCLUSIVE, so no reader can see a commit that is not published yet. A counter that nobody published
// is a commit of another process.
//
// Thread-safe.
class SqliteChangeFeed final
{
public:
    // The most changed rows one listener keeps. Past it the listener knows of no further commit, and its reader starts
    // again.
    static constexpr auto max_rows_per_listener = std::size_t{500000U};

    // The feed of the database `connection` has open. One for each database file, for the life of the process.
    [[nodiscard]] static auto of(sqlite3& connection) -> SqliteChangeFeed&;

    SqliteChangeFeed() = default;
    ~SqliteChangeFeed() = default;
    SqliteChangeFeed(SqliteChangeFeed const&) = delete;
    auto operator=(SqliteChangeFeed const&) -> SqliteChangeFeed& = delete;
    SqliteChangeFeed(SqliteChangeFeed&&) = delete;
    auto operator=(SqliteChangeFeed&&) -> SqliteChangeFeed& = delete;

    // The commit that is about to give the file the change counter `counter` changes `rows`.
    auto publish(std::uint32_t counter, std::vector<SqliteChangedRow> rows) -> void;
    // That commit failed: the file never got this counter.
    auto retract(std::uint32_t counter) -> void;

    [[nodiscard]] auto reader_turns() noexcept -> SqliteReaderTurns&;

private:
    friend class SqliteChangeListener;

    std::mutex m_mutex{};
    std::vector<SqliteChangeListener*> m_listeners{};
    // The newest commit, for a listener that starts while it is being written.
    std::uint32_t m_newest_counter{0U};
    std::vector<SqliteChangedRow> m_newest_rows{};
    bool m_has_newest{false};
    SqliteReaderTurns m_reader_turns{};
};

} // namespace merovingian::database::detail
