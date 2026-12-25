// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// GHSA-v27q-94w8-86hv, ADR-0967: main reads a whole room for each reload of a federation worker, so one small event a
// second into a large room kept it reading. A room that is expensive to reload now rests before the next time.

#include "merovingian/federation_worker/RoomReloadThread.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

using merovingian::federation_worker::RoomReloadThread;
using Clock = RoomReloadThread::Clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

struct Reloaded final
{
    std::string room_id{};
    Clock::time_point started{};
    Clock::time_point ended{};
};

// How long a reload of "!large" takes. It rests for three times as long, so on a slow machine too that leaves time for
// the small room's reloads.
constexpr auto large_reload = milliseconds{500};
static_assert(large_reload > RoomReloadThread::cheap_reload);

// Notes each reload.
struct Reloads final
{
    auto reload(std::string const& room_id) -> void
    {
        auto entry = Reloaded{room_id, Clock::now(), {}};
        if (room_id == "!large")
        {
            std::this_thread::sleep_for(large_reload);
        }
        entry.ended = Clock::now();
        {
            auto const lock = std::lock_guard{m_mutex};
            m_done.push_back(entry);
        }
        m_changed.notify_all();
    }

    [[nodiscard]] auto wait_for(std::size_t count) -> bool
    {
        auto lock = std::unique_lock{m_mutex};
        return m_changed.wait_for(lock, seconds{20}, [&] {
            return m_done.size() >= count;
        });
    }

    [[nodiscard]] auto done() const -> std::vector<Reloaded>
    {
        auto const lock = std::lock_guard{m_mutex};
        return m_done;
    }

private:
    mutable std::mutex m_mutex{};
    std::condition_variable m_changed{};
    std::vector<Reloaded> m_done{};
};

} // namespace

SCENARIO("A room that is expensive to reload rests before the next reload, and the others do not wait for it",
         "[federation-worker][room-reload][adr-0967]")
{
    GIVEN("a room whose reload takes long, and one whose reload does not")
    {
        auto reloads = Reloads{};
        auto rounds_left = 1;
        auto thread = RoomReloadThread{[&](std::string const& room_id) {
            reloads.reload(room_id);
            // The large room changed again while it was read.
            return room_id == "!large" && rounds_left-- > 0;
        }};

        WHEN("the large one is reloaded, has changed again, and the small one changes three times meanwhile")
        {
            REQUIRE(thread.submit("!large"));
            REQUIRE(reloads.wait_for(1U));
            for (auto change = std::size_t{0U}; change < 3U; ++change)
            {
                REQUIRE(thread.submit("!small"));
                REQUIRE(reloads.wait_for(2U + change));
            }
            REQUIRE(reloads.wait_for(5U));

            THEN("the small one is reloaded at once each time, and the large one after its rest")
            {
                auto const done = reloads.done();
                REQUIRE(done.size() == 5U);
                CHECK(done[1].room_id == "!small");
                CHECK(done[4].room_id == "!large");
                auto const& first = done[0];
                CHECK(done[4].started - first.ended >= RoomReloadThread::rest_after(first.ended - first.started));
            }
        }
    }

    GIVEN("a room that rests")
    {
        auto reloads = Reloads{};
        auto thread = RoomReloadThread{[&](std::string const& room_id) {
            reloads.reload(room_id);
            return false;
        }};
        REQUIRE(thread.submit("!large"));
        REQUIRE(reloads.wait_for(1U));

        WHEN("it changes anew")
        {
            REQUIRE(thread.submit("!large"));

            THEN("it is reloaded again, once its rest is over")
            {
                REQUIRE(reloads.wait_for(2U));
                auto const done = reloads.done();
                CHECK(done[1].started - done[0].ended >= RoomReloadThread::rest_after(RoomReloadThread::cheap_reload));
            }
        }

        WHEN("it changes and the worker stops")
        {
            REQUIRE(thread.submit("!large"));
            thread.request_stop();

            THEN("the stop does not wait for the rest, and nothing is accepted any more")
            {
                CHECK(reloads.done().size() == 1U);
                CHECK_FALSE(thread.submit("!small"));
            }
        }
    }
}

SCENARIO("The rest of a room grows with the time its reload took, up to a limit",
         "[federation-worker][room-reload][adr-0967]")
{
    GIVEN("reloads of several lengths")
    {
        WHEN("their rests are computed")
        {
            THEN("a cheap one needs none, others three times their length, and at most a minute")
            {
                CHECK(RoomReloadThread::rest_after(milliseconds{49}) == Clock::duration::zero());
                CHECK(RoomReloadThread::rest_after(milliseconds{50}) == milliseconds{150});
                CHECK(RoomReloadThread::rest_after(seconds{5}) == seconds{15});
                CHECK(RoomReloadThread::rest_after(seconds{500}) == seconds{60});
            }
        }
    }
}
