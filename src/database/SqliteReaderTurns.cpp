// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteReaderTurns.hpp"

#include <cstdint>
#include <mutex>
#include <tuple>

namespace merovingian::database::detail
{

auto SqliteReaderTurns::reader_waits() -> void
{
    auto const lock = std::lock_guard{m_mutex};
    ++m_waiting;
}

auto SqliteReaderTurns::reader_done_waiting() -> void
{
    {
        auto const lock = std::lock_guard{m_mutex};
        --m_waiting;
        ++m_finished;
    }
    m_done.notify_all();
}

auto SqliteReaderTurns::let_waiting_readers_start() -> void
{
    auto lock = std::unique_lock{m_mutex};
    auto const target = m_finished + m_waiting;
    std::ignore = m_done.wait_for(lock, max_wait, [this, target] {
        return m_finished >= target;
    });
}

auto SqliteReaderTurns::waiting() const -> std::uint64_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_waiting;
}

} // namespace merovingian::database::detail
