// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/SqliteChangedRow.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <vector>

namespace merovingian::database::detail
{

class SqliteChangeFeed;

// Collects what commits change while one reader reads (ADR-0967). It must exist before the reader's first transaction
// and may be used by one thread. Its state is guarded by the feed's mutex.
class SqliteChangeListener final
{
public:
    explicit SqliteChangeListener(SqliteChangeFeed& feed);
    ~SqliteChangeListener();
    SqliteChangeListener(SqliteChangeListener const&) = delete;
    auto operator=(SqliteChangeListener const&) -> SqliteChangeListener& = delete;
    SqliteChangeListener(SqliteChangeListener&&) = delete;
    auto operator=(SqliteChangeListener&&) -> SqliteChangeListener& = delete;

    // Adds the rows that the commits after change counter `from`, up to `to`, changed. False when one of those commits
    // is not known here: another process made it, or there were too many.
    [[nodiscard]] auto take(std::uint32_t from, std::uint32_t to, std::set<SqliteChangedRow>& rows) -> bool;

private:
    friend class SqliteChangeFeed;

    // Called by the feed with its mutex held.
    auto note(std::uint32_t counter, std::vector<SqliteChangedRow> const& rows) -> void;
    auto forget(std::uint32_t counter) -> void;

    SqliteChangeFeed& m_feed;
    std::map<std::uint32_t, std::vector<SqliteChangedRow>> m_commits{};
    std::size_t m_row_count{0U};
    bool m_overflowed{false};
};

} // namespace merovingian::database::detail
