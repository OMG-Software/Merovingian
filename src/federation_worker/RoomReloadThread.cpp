// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/federation_worker/RoomReloadThread.hpp"

#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <exception>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

namespace merovingian::federation_worker
{

RoomReloadThread::RoomReloadThread(Reload reload)
    : m_reload{std::move(reload)}
    , m_thread{[this] {
        run();
    }}
{
}

RoomReloadThread::~RoomReloadThread()
{
    request_stop();
}

auto RoomReloadThread::submit(std::string const& room_id) -> bool
{
    {
        auto const lock = std::lock_guard{m_mutex};
        if (m_stopping)
        {
            return false;
        }
        m_queue.push_back(room_id);
    }
    m_changed.notify_one();
    return true;
}

auto RoomReloadThread::request_stop() -> void
{
    {
        auto const lock = std::lock_guard{m_mutex};
        m_stopping = true;
        m_queue.clear();
    }
    m_changed.notify_one();
    if (m_thread.joinable())
    {
        m_thread.join();
    }
}

auto RoomReloadThread::rest_after(Clock::duration reload_time) noexcept -> Clock::duration
{
    if (reload_time < cheap_reload)
    {
        return Clock::duration::zero();
    }
    return std::min<Clock::duration>(reload_time * rest_factor, max_rest);
}

auto RoomReloadThread::next_due(Clock::time_point now) -> std::list<std::string>::iterator
{
    std::erase_if(m_rests_until, [now](auto const& rest) {
        return rest.second <= now;
    });
    return std::ranges::find_if(m_queue, [this](std::string const& room_id) {
        return !m_rests_until.contains(room_id);
    });
}

auto RoomReloadThread::take_next() -> std::optional<std::string>
{
    auto lock = std::unique_lock{m_mutex};
    while (!m_stopping)
    {
        auto const due = next_due(Clock::now());
        if (due != m_queue.end())
        {
            auto room_id = std::move(*due);
            m_queue.erase(due);
            return room_id;
        }
        if (m_queue.empty())
        {
            m_changed.wait(lock, [this] {
                return m_stopping || !m_queue.empty();
            });
            continue;
        }
        // Every room in the queue rests, so the wait ends with the first of the rests.
        auto const first = std::ranges::min_element(m_rests_until, {}, [](auto const& rest) {
            return rest.second;
        });
        auto const until = first->second;
        m_changed.wait_until(lock, until);
    }
    return std::nullopt;
}

auto RoomReloadThread::finished(std::string const& room_id, Clock::time_point started, bool again) -> void
{
    auto const ended = Clock::now();
    auto const rest = rest_after(ended - started);
    auto const lock = std::lock_guard{m_mutex};
    if (m_stopping)
    {
        return;
    }
    if (rest > Clock::duration::zero())
    {
        m_rests_until.insert_or_assign(room_id, ended + rest);
    }
    if (again)
    {
        m_queue.push_back(room_id);
    }
}

auto RoomReloadThread::run() -> void
{
    // The mutex is not held while a room is reloaded.
    while (auto const room_id = take_next())
    {
        auto const started = Clock::now();
        auto again = false;
        try
        {
            again = m_reload(*room_id);
        }
        catch (std::exception const& error)
        {
            LOG_WARNING("Federation worker: room reload failed for room_id=" + *room_id + ": " + error.what());
        }
        finished(*room_id, started, again);
    }
}

} // namespace merovingian::federation_worker
