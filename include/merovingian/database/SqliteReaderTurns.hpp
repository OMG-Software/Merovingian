// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace merovingian::database::detail
{

// Lets a reader that waits for the database's lock start before the next write transaction (ADR-0967). SQLite has no
// queue: a connection that commits back to back takes the lock again within microseconds, and one that polls for it
// rarely finds a gap (ADR-0834). A room read in many slices would then wait at each of them.
//
// Thread-safe.
class SqliteReaderTurns final
{
public:
    // The most a write waits here. It bounds the wait for a reader whose thread does not run.
    static constexpr auto max_wait = std::chrono::milliseconds{50};

    SqliteReaderTurns() = default;
    ~SqliteReaderTurns() = default;
    SqliteReaderTurns(SqliteReaderTurns const&) = delete;
    auto operator=(SqliteReaderTurns const&) -> SqliteReaderTurns& = delete;
    SqliteReaderTurns(SqliteReaderTurns&&) = delete;
    auto operator=(SqliteReaderTurns&&) -> SqliteReaderTurns& = delete;

    // A reader found the lock taken. Every call is followed by one of `reader_done_waiting`.
    auto reader_waits() -> void;
    // It has the lock, or gave up.
    auto reader_done_waiting() -> void;
    // Called before a write transaction begins, with no lock held: returns once every reader that waits now is done
    // waiting. Readers that come later wait for this write.
    auto let_waiting_readers_start() -> void;
    // How many readers wait now. For tests.
    [[nodiscard]] auto waiting() const -> std::uint64_t;

private:
    mutable std::mutex m_mutex{};
    std::condition_variable m_done{};
    std::uint64_t m_waiting{0U};
    std::uint64_t m_finished{0U};
};

} // namespace merovingian::database::detail
