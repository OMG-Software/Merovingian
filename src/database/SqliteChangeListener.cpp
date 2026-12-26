// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteChangeListener.hpp"

#include "merovingian/database/SqliteChangeFeed.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <set>
#include <vector>

namespace merovingian::database::detail
{

SqliteChangeListener::SqliteChangeListener(SqliteChangeFeed& feed)
    : m_feed{feed}
{
    auto const lock = std::lock_guard{m_feed.m_mutex};
    if (m_feed.m_has_newest)
    {
        note(m_feed.m_newest_counter, m_feed.m_newest_rows);
    }
    m_feed.m_listeners.push_back(this);
}

SqliteChangeListener::~SqliteChangeListener()
{
    auto const lock = std::lock_guard{m_feed.m_mutex};
    std::erase(m_feed.m_listeners, this);
}

auto SqliteChangeListener::take(std::uint32_t from, std::uint32_t to, std::set<SqliteChangedRow>& rows) -> bool
{
    auto const lock = std::lock_guard{m_feed.m_mutex};
    // The counter wraps, so only its differences mean anything.
    auto const commits = to - from;
    if (m_overflowed || commits > m_commits.size())
    {
        return false;
    }
    for (auto step = std::uint32_t{1U}; step <= commits; ++step)
    {
        auto const commit = m_commits.find(from + step);
        if (commit == m_commits.end())
        {
            return false;
        }
        rows.insert(commit->second.begin(), commit->second.end());
        m_row_count -= commit->second.size();
        m_commits.erase(commit);
    }
    return true;
}

auto SqliteChangeListener::note(std::uint32_t counter, std::vector<SqliteChangedRow> const& rows) -> void
{
    if (m_overflowed || m_row_count + rows.size() > SqliteChangeFeed::max_rows_per_listener ||
        m_commits.size() >= SqliteChangeFeed::max_rows_per_listener)
    {
        m_overflowed = true;
        m_commits.clear();
        m_row_count = 0U;
        return;
    }
    // A counter comes twice when the first commit with it failed: only the second one's rows changed.
    auto& known = m_commits[counter];
    m_row_count -= known.size();
    known = rows;
    m_row_count += known.size();
}

auto SqliteChangeListener::forget(std::uint32_t counter) -> void
{
    if (auto const known = m_commits.find(counter); known != m_commits.end())
    {
        m_row_count -= known->second.size();
        m_commits.erase(known);
    }
}

} // namespace merovingian::database::detail
