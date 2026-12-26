// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <condition_variable>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace merovingian::federation_worker
{

// The thread that reloads rooms (ADR-0623), one after the other, and lets a room that is expensive to reload rest
// before the next time (ADR-0967). Main reads the whole room for each reload, and a room has no size limit: without the
// rest, one small event a second into a large room keeps main reading it.
//
// The rest is a multiple of what the reload took, so a small room is reloaded at once and a large one takes a bounded
// part of this thread's time. A room that rests keeps its place and is reloaded after it, however often it changes;
// main serves its reads meanwhile (ADR-0748). Other rooms do not wait for it.
//
// Thread-safe. `submit` may be called from `reload`.
class RoomReloadThread final
{
public:
    using Clock = std::chrono::steady_clock;
    // Reloads the room once. True when it must be reloaded again.
    using Reload = std::function<bool(std::string const&)>;

    // A reload that took less than this needs no rest.
    static constexpr auto cheap_reload = std::chrono::milliseconds{50};
    static constexpr auto rest_factor = 3;
    static constexpr auto max_rest = std::chrono::seconds{60};

    explicit RoomReloadThread(Reload reload);
    ~RoomReloadThread();
    RoomReloadThread(RoomReloadThread const&) = delete;
    auto operator=(RoomReloadThread const&) -> RoomReloadThread& = delete;
    RoomReloadThread(RoomReloadThread&&) = delete;
    auto operator=(RoomReloadThread&&) -> RoomReloadThread& = delete;

    // Has the room reloaded once its turn has come and its rest is over. False after `request_stop`.
    [[nodiscard]] auto submit(std::string const& room_id) -> bool;
    // Waits for the reload that runs, and drops the others: a worker that stops needs no newer copy.
    auto request_stop() -> void;

    [[nodiscard]] static auto rest_after(Clock::duration reload_time) noexcept -> Clock::duration;

private:
    auto run() -> void;
    // Waits for a room that is due, and takes it from the queue. Nullopt once the thread must stop.
    [[nodiscard]] auto take_next() -> std::optional<std::string>;
    // Notes the rest of a room, and queues it once more when it must be reloaded `again`.
    auto finished(std::string const& room_id, Clock::time_point started, bool again) -> void;
    // The first room in the queue that does not rest. Called with the mutex held.
    [[nodiscard]] auto next_due(Clock::time_point now) -> std::list<std::string>::iterator;

    Reload m_reload;
    std::mutex m_mutex{};
    std::condition_variable m_changed{};
    std::list<std::string> m_queue{};
    std::map<std::string, Clock::time_point, std::less<>> m_rests_until{};
    bool m_stopping{false};
    // Last: it uses the others.
    std::thread m_thread;
};

} // namespace merovingian::federation_worker
