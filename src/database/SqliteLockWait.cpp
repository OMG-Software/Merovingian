// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteLockWait.hpp"

#include "merovingian/database/SqliteChangeFeed.hpp"
#include "merovingian/database/SqliteExecution.hpp"
#include "merovingian/database/SqliteReaderTurns.hpp"

#include <sqlite3.h>

#include <chrono>
#include <functional>
#include <thread>
#include <tuple>

namespace merovingian::database::detail
{
namespace
{

    // How often a waiting reader looks for the lock.
    constexpr auto lock_poll = std::chrono::milliseconds{1};
    // An extended SQLite result code has the primary one in its low byte.
    constexpr auto primary_code_mask = 0xFF;

    // SQLite answers a taken lock at once while this lives, instead of waiting for it.
    class WithoutBusyTimeout final
    {
    public:
        explicit WithoutBusyTimeout(sqlite3& connection)
            : m_connection{connection}
            , m_set{sqlite3_busy_timeout(&connection, 0) == SQLITE_OK}
        {
        }
        ~WithoutBusyTimeout() noexcept
        {
            std::ignore = sqlite3_busy_timeout(&m_connection, sqlite_busy_timeout_ms);
        }
        WithoutBusyTimeout(WithoutBusyTimeout const&) = delete;
        auto operator=(WithoutBusyTimeout const&) -> WithoutBusyTimeout& = delete;
        WithoutBusyTimeout(WithoutBusyTimeout&&) = delete;
        auto operator=(WithoutBusyTimeout&&) -> WithoutBusyTimeout& = delete;

        [[nodiscard]] auto set() const noexcept -> bool
        {
            return m_set;
        }

    private:
        sqlite3& m_connection;
        bool m_set;
    };

    // Counts this reader among those that wait for the lock while this lives. One that stayed counted would hold up
    // every later write.
    class WaitingReader final
    {
    public:
        explicit WaitingReader(SqliteReaderTurns& turns)
            : m_turns{turns}
        {
            m_turns.reader_waits();
        }
        ~WaitingReader() noexcept
        {
            m_turns.reader_done_waiting();
        }
        WaitingReader(WaitingReader const&) = delete;
        auto operator=(WaitingReader const&) -> WaitingReader& = delete;
        WaitingReader(WaitingReader&&) = delete;
        auto operator=(WaitingReader&&) -> WaitingReader& = delete;

    private:
        SqliteReaderTurns& m_turns;
    };

    [[nodiscard]] auto is_busy(int result) noexcept -> bool
    {
        return (result & primary_code_mask) == SQLITE_BUSY;
    }

} // namespace

auto wait_for_shared_lock(sqlite3& connection, std::chrono::milliseconds limit, std::function<int()> const& operation)
    -> int
{
    auto const no_wait = WithoutBusyTimeout{connection};
    if (!no_wait.set())
    {
        return SQLITE_ERROR;
    }
    auto result = operation();
    if (is_busy(result))
    {
        auto const waiting = WaitingReader{SqliteChangeFeed::of(connection).reader_turns()};
        auto const deadline = std::chrono::steady_clock::now() + limit;
        while (is_busy(result) && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(lock_poll);
            result = operation();
        }
    }
    return result;
}

} // namespace merovingian::database::detail
