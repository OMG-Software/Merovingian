// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteWriterWatch.hpp"

#include "merovingian/database/SqliteChangeFeed.hpp"
#include "merovingian/database/SqliteExecution.hpp"
#include "merovingian/database/SqliteRoomTable.hpp"

#include <sqlite3.h>

#include <cstdint>
#include <exception>
#include <optional>
#include <string_view>
#include <tuple>
#include <utility>

namespace merovingian::database::detail
{
namespace
{

    auto on_row_changed(void* watch, int /*operation*/, char const* /*database*/, char const* table,
                        sqlite3_int64 rowid) -> void
    {
        static_cast<SqliteWriterWatch*>(watch)->row_changed(table, rowid);
    }

    // Zero lets the commit go on.
    auto on_commit(void* watch) -> int
    {
        static_cast<SqliteWriterWatch*>(watch)->committing();
        return 0;
    }

    auto on_rollback(void* watch) -> void
    {
        static_cast<SqliteWriterWatch*>(watch)->rolled_back();
    }

} // namespace

SqliteWriterWatch::SqliteWriterWatch(sqlite3& connection)
    : m_feed{SqliteChangeFeed::of(connection)}
    , m_file{main_database_file(connection)}
    , m_journal{main_database_journal(connection)}
{
    std::ignore = sqlite3_update_hook(&connection, on_row_changed, this);
    std::ignore = sqlite3_commit_hook(&connection, on_commit, this);
    std::ignore = sqlite3_rollback_hook(&connection, on_rollback, this);
}

auto SqliteWriterWatch::row_changed(char const* table, std::int64_t rowid) noexcept -> void
{
    try
    {
        if (!m_counter.has_value() && !m_incomplete)
        {
            // Read at the first change, while the file still has the counter of the commit before: a large transaction
            // writes pages, the header too, before it commits.
            m_published.reset();
            auto const before = file_counter();
            m_incomplete = !before.has_value();
            m_counter = before.value_or(0U) + 1U;
        }
        auto const known = sqlite_room_table_of(table == nullptr ? std::string_view{} : std::string_view{table});
        if (!known.has_value() || m_incomplete)
        {
            return;
        }
        if (m_rows.size() >= SqliteChangeFeed::max_rows_per_listener)
        {
            m_incomplete = true;
            m_rows.clear();
            return;
        }
        m_rows.push_back({*known, rowid});
    }
    catch (std::exception const&)
    {
        m_incomplete = true;
    }
}

auto SqliteWriterWatch::committing() noexcept -> void
{
    auto const counter = std::exchange(m_counter, std::nullopt);
    auto const incomplete = std::exchange(m_incomplete, false);
    auto rows = std::exchange(m_rows, {});
    // A transaction that changed no row leaves the counter as it is, and so does one whose rows have the values they
    // had before: SQLite then writes no page. The counter would be the one of the next commit, which may be another
    // process's. In journal mode DELETE the journal is open from the first page that is written until the commit ends.
    auto const writes_pages = m_journal == nullptr || m_journal->pMethods != nullptr;
    if (!counter.has_value() || incomplete || !writes_pages)
    {
        return;
    }
    try
    {
        m_feed.publish(*counter, std::move(rows));
        m_published = counter;
    }
    catch (std::exception const&)
    {
        // Some listeners may know the commit and others not. Those that do not start again.
        m_published.reset();
    }
}

auto SqliteWriterWatch::rolled_back() noexcept -> void
{
    m_counter.reset();
    m_incomplete = false;
    m_rows.clear();
    // Published, and then the commit itself failed: the file still has the counter of the commit before. After a commit
    // that succeeded the counter has moved on, and there is nothing to take back.
    if (auto const published = std::exchange(m_published, std::nullopt); published.has_value())
    {
        if (auto const now = file_counter(); now.has_value() && *now + 1U == *published)
        {
            m_feed.retract(*published);
        }
    }
}

auto SqliteWriterWatch::file_counter() const noexcept -> std::optional<std::uint32_t>
{
    return m_file == nullptr ? std::nullopt : read_file_change_counter(*m_file);
}

} // namespace merovingian::database::detail
