// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteChangeFeed.hpp"

#include "merovingian/database/SqliteChangeListener.hpp"

#include <sqlite3.h>

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace merovingian::database::detail
{

auto SqliteChangeFeed::of(sqlite3& connection) -> SqliteChangeFeed&
{
    // SQLite gives the absolute path it opened. Every connection is opened by the resolved path, so all connections
    // to one file find one feed; a file reached by two names only makes a reader start again.
    static auto mutex = std::mutex{};
    static auto feeds = std::map<std::string, std::unique_ptr<SqliteChangeFeed>>{};
    auto const* const name = sqlite3_db_filename(&connection, "main");
    auto const lock = std::lock_guard{mutex};
    auto& feed = feeds[name == nullptr ? std::string{} : std::string{name}];
    if (feed == nullptr)
    {
        feed = std::make_unique<SqliteChangeFeed>();
    }
    return *feed;
}

auto SqliteChangeFeed::publish(std::uint32_t counter, std::vector<SqliteChangedRow> rows) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    for (auto* const listener : m_listeners)
    {
        listener->note(counter, rows);
    }
    m_newest_counter = counter;
    m_newest_rows = std::move(rows);
    m_has_newest = true;
}

auto SqliteChangeFeed::retract(std::uint32_t counter) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    for (auto* const listener : m_listeners)
    {
        listener->forget(counter);
    }
    if (m_has_newest && m_newest_counter == counter)
    {
        m_newest_rows.clear();
        m_has_newest = false;
    }
}

auto SqliteChangeFeed::reader_turns() noexcept -> SqliteReaderTurns&
{
    return m_reader_turns;
}

} // namespace merovingian::database::detail
