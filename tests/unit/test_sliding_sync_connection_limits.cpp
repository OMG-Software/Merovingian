// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Security audit run-1 (ADR-0975): what a sliding sync connection keeps is measured whole, and a user and the server
// have a limit each.

#include "merovingian/sync/RoomListResult.hpp"
#include "merovingian/sync/SlidingSyncConnectionKey.hpp"
#include "merovingian/sync/SlidingSyncConnectionState.hpp"
#include "merovingian/sync/SlidingSyncConnectionTable.hpp"
#include "merovingian/sync/SlidingSyncLimits.hpp"
#include "merovingian/sync/SlidingSyncParser.hpp"
#include "merovingian/sync/SlidingSyncStateSize.hpp"
#include "merovingian/sync/SlidingSyncWindows.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace
{

namespace sync = merovingian::sync;
using Clock = std::chrono::steady_clock;

[[nodiscard]] auto rooms(std::size_t count) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto number = std::size_t{0U}; number < count; ++number)
    {
        ids.push_back("!room" + std::to_string(100'000U + number) + "abcdefgh:example.org");
    }
    return ids;
}

[[nodiscard]] auto windows_of(std::size_t lists, std::vector<std::string> const& window)
    -> std::map<std::string, sync::RoomListResult>
{
    auto results = std::map<std::string, sync::RoomListResult>{};
    for (auto number = std::size_t{0U}; number < lists; ++number)
    {
        results[std::to_string(number)].windowed_room_ids = window;
    }
    return results;
}

// A connection of `user` whose rooms_seen holds one key of `size` bytes, last used at `at`.
auto add(sync::SlidingSyncConnectionTable& table, std::string_view user, std::string_view conn, std::size_t size,
         Clock::time_point at) -> std::string
{
    auto key = sync::sliding_sync_connection_key(user, "DEVICE", conn);
    table.touch(key, at).rooms_seen.emplace(std::string(size, 'r'), 1U);
    return key;
}

} // namespace

SCENARIO("The windows of many lists keep each room ID once", "[sync][sliding-sync][retained-size][unit]")
{
    GIVEN("100 lists that each hold the 5,000 rooms of one user")
    {
        auto const window = rooms(5'000U);
        auto const windows = sync::SlidingSyncWindows{windows_of(100U, window)};
        auto const one_list = sync::SlidingSyncWindows{windows_of(1U, window)};

        THEN("each window reads back in its order, and an unknown list is empty")
        {
            REQUIRE(windows.contains("99"));
            REQUIRE(windows.rooms_of("99") == window);
            REQUIRE_FALSE(windows.contains("100"));
            REQUIRE(windows.rooms_of("100").empty());
        }
        THEN("a further list costs four bytes for each room, and one list of an honest user little")
        {
            REQUIRE(windows.retained_bytes() - one_list.retained_bytes() < 100U * (5'000U * 4U + 256U));
            REQUIRE(one_list.retained_bytes() < 5'000U * 100U);
        }
    }

    GIVEN("two lists with the same rooms in another order")
    {
        auto results = std::map<std::string, sync::RoomListResult>{};
        results["a"].windowed_room_ids = {"!1:x", "!2:x", "!3:x"};
        results["b"].windowed_room_ids = {"!3:x", "!1:x"};
        auto const windows = sync::SlidingSyncWindows{results};

        THEN("each keeps its own order")
        {
            REQUIRE(windows.rooms_of("a") == results["a"].windowed_room_ids);
            REQUIRE(windows.rooms_of("b") == results["b"].windowed_room_ids);
        }
    }
}

SCENARIO("Every part of a sliding sync connection counts, in both of its copies",
         "[sync][sliding-sync][retained-size][security][unit]")
{
    GIVEN("a text of 1,000 bytes put in each field in turn")
    {
        auto const text = std::string(1'000U, 'x');
        auto const window = windows_of(1U, {text});
        auto lists = std::map<std::string, sync::SlidingSyncList>{};
        lists[text] = {};
        using State = sync::SlidingSyncConnectionState;
        using Pending = sync::SlidingSyncPendingResponse;
        auto const fields = std::vector<std::function<void(State&, Pending&)>>{
            [&](State& s, Pending&) {
                s.list_prev_windows = sync::SlidingSyncWindows{window};
            },
            [&](State& s, Pending&) {
                s.rooms_seen[text] = 1U;
            },
            [&](State& s, Pending&) {
                s.lazy_members_sent["!r:x"].insert(text);
            },
            [&](State& s, Pending&) {
                s.sticky_delivered["!r:x"].insert(text);
            },
            [&](State& s, Pending&) {
                s.extension_scope_history.typing_rooms.insert(text);
            },
            [&](State& s, Pending&) {
                s.extension_scope_history.receipt_rooms.insert(text);
            },
            [&](State& s, Pending&) {
                s.extension_scope_history.receipt_floors[text] = 1U;
            },
            [&](State& s, Pending&) {
                s.extension_scope_history.account_data_rooms.insert(text);
            },
            [&](State& s, Pending&) {
                s.room_timeline_limits[text] = 1U;
            },
            [&](State& s, Pending&) {
                s.list_configs = lists;
            },
            [&](State&, Pending& p) {
                p.list_prev_windows = sync::SlidingSyncWindows{window};
            },
            [&](State&, Pending& p) {
                p.rooms_seen[text] = 1U;
            },
            [&](State&, Pending& p) {
                p.lazy_members_sent["!r:x"].insert(text);
            },
            [&](State&, Pending& p) {
                p.sticky_delivered["!r:x"].insert(text);
            },
            [&](State&, Pending& p) {
                p.extension_scope_history.account_data_rooms.insert(text);
            },
            [&](State&, Pending& p) {
                p.room_timeline_limits[text] = 1U;
            },
            [&](State&, Pending& p) {
                p.list_configs = lists;
            },
            [&](State&, Pending& p) {
                p.expansions_answered[text] = 1U;
            },
        };
        auto empty = State{};
        empty.pending_response.emplace();
        auto const base = sync::sliding_sync_state_bytes(empty);

        THEN("each makes the connection at least that much larger")
        {
            for (auto index = std::size_t{0U}; index < fields.size(); ++index)
            {
                INFO("field " << index);
                auto state = empty;
                fields[index](state, *state.pending_response);
                REQUIRE(sync::sliding_sync_state_bytes(state) >= base + 1'000U);
            }
        }
    }
}

SCENARIO("What a sliding sync connection allocated for rooms that are gone still counts",
         "[sync][sliding-sync][retained-size][security][unit]")
{
    GIVEN("a connection that was sent 10,000 rooms, all of which have gone since")
    {
        auto state = sync::SlidingSyncConnectionState{};
        auto const empty = sync::sliding_sync_state_bytes(state);
        for (auto room = 0; room < 10'000; ++room)
        {
            state.rooms_seen["!room" + std::to_string(room) + ":example.org"] = 1U;
        }
        std::erase_if(state.rooms_seen, [](auto const&) {
            return true;
        });

        THEN("the buckets that the container keeps are counted")
        {
            REQUIRE(state.rooms_seen.bucket_count() >= 10'000U);
            REQUIRE(sync::sliding_sync_state_bytes(state) >= empty + 10'000U * sizeof(void*) - sizeof(void*));
        }
    }
}

SCENARIO("The user of a connection is read from its key", "[sync][sliding-sync][retained-size][unit]")
{
    GIVEN("keys whose user, device and conn_id hold digits, colons and slashes")
    {
        auto const user = std::string_view{"@7:a/b:8448"};

        THEN("the user prefix is found, and is no prefix of another user's keys")
        {
            auto const key = sync::sliding_sync_connection_key(user, "4:A/B", "9:c");
            REQUIRE(sync::sliding_sync_user_prefix_of(key) == sync::sliding_sync_user_prefix(user));
            REQUIRE(key.starts_with(sync::sliding_sync_device_prefix(user, "4:A/B")));
            REQUIRE_FALSE(key.starts_with(sync::sliding_sync_device_prefix(user, "4:A")));
            REQUIRE_FALSE(key.starts_with(sync::sliding_sync_user_prefix("@7:a")));
        }
        THEN("text that is no such key is its own user")
        {
            for (auto const* text : {"", "user/device", "12", "99:short", "99999999999999999999999:x"})
            {
                REQUIRE(sync::sliding_sync_user_prefix_of(text) == text);
            }
        }
    }
}

SCENARIO("Sliding sync connections make room within the limits of a user and of the server",
         "[sync][sliding-sync][retained-size][security][unit]")
{
    GIVEN("limits of 100 kB for a user and 270 kB in total, and connections of 40 kB")
    {
        auto limits = sync::SlidingSyncLimits{};
        limits.retained_state_bytes_per_user = 100'000U;
        limits.retained_state_bytes_total = 270'000U;
        auto const start = Clock::now();
        auto table = sync::SlidingSyncConnectionTable{};
        auto const first = add(table, "@a:x", "1", 40'000U, start);
        REQUIRE(table.retain(first, limits));
        auto const second = add(table, "@a:x", "2", 40'000U, start + std::chrono::seconds{1});
        REQUIRE(table.retain(second, limits));
        REQUIRE(table.size() == 2U);

        WHEN("the user opens a third")
        {
            auto const third = add(table, "@a:x", "3", 40'000U, start + std::chrono::seconds{2});
            auto const kept = table.retain(third, limits);

            THEN("the one that was not used for the longest time goes")
            {
                REQUIRE(kept);
                REQUIRE_FALSE(table.contains(first));
                REQUIRE(table.contains(second));
                REQUIRE(table.contains(third));
                REQUIRE(table.index_size() == 2U);
                REQUIRE(table.retained_bytes_of(sync::sliding_sync_user_prefix("@a:x")) <= 100'000U);
            }
        }
        WHEN("the user opens one that is over the limit alone")
        {
            auto const large = add(table, "@a:x", "3", 100'000U, start + std::chrono::seconds{2});

            THEN("it is refused, and the others stay")
            {
                REQUIRE_FALSE(table.retain(large, limits));
                REQUIRE_FALSE(table.contains(large));
                REQUIRE(table.size() == 2U);
            }
        }
        WHEN("other users with one connection each fill the server")
        {
            auto others = std::vector<std::string>{};
            for (auto number = 0; number < 5; ++number)
            {
                others.push_back(add(table, "@other" + std::to_string(number) + ":x", "1", 40'000U,
                                     start + std::chrono::seconds{10 + number}));
                REQUIRE(table.retain(others.back(), limits));
            }

            THEN("the user who keeps the most gives way, and the one who asked is served")
            {
                REQUIRE(table.retained_bytes() <= 270'000U);
                REQUIRE_FALSE(table.contains(first));
                REQUIRE(table.contains(second));
                for (auto const& other : others)
                {
                    REQUIRE(table.contains(other));
                }
            }
        }
        WHEN("connections shrink, go idle and are erased")
        {
            table.touch(first, start).rooms_seen.clear();
            REQUIRE(table.retain(first, limits));
            auto const after_shrinking = table.retained_bytes();
            table.erase(second);
            auto const after_erase = table.retained_bytes();
            table.erase_idle(start + std::chrono::hours{2}, std::chrono::hours{1});

            THEN("what they kept is no longer counted")
            {
                REQUIRE(after_shrinking < 50'000U);
                REQUIRE(after_erase < 5'000U);
                REQUIRE(table.empty());
                REQUIRE(table.retained_bytes() == 0U);
                REQUIRE(table.retained_bytes_of(sync::sliding_sync_user_prefix("@a:x")) == 0U);
            }
        }
    }
}

SCENARIO("A user whose only sliding sync connection is the largest keeps it while others give way",
         "[sync][sliding-sync][retained-size][security][unit]")
{
    GIVEN("a server limit of 270 kB, and five users with a connection of 40 kB each")
    {
        auto limits = sync::SlidingSyncLimits{};
        limits.retained_state_bytes_per_user = 100'000U;
        limits.retained_state_bytes_total = 270'000U;
        auto const start = Clock::now();
        auto table = sync::SlidingSyncConnectionTable{};
        for (auto number = 0; number < 5; ++number)
        {
            auto const key = add(table, "@other" + std::to_string(number) + ":x", "1", 40'000U,
                                 start + std::chrono::seconds{number});
            REQUIRE(table.retain(key, limits));
        }

        WHEN("another user opens one of 90 kB")
        {
            auto const asked = add(table, "@a:x", "1", 90'000U, start + std::chrono::seconds{10});
            auto const kept = table.retain(asked, limits);

            THEN("it is kept, one of the others goes, and the total is within the limit")
            {
                REQUIRE(kept);
                REQUIRE(table.contains(asked));
                REQUIRE(table.size() == 5U);
                REQUIRE(table.retained_bytes() <= limits.retained_state_bytes_total);
            }
        }
        WHEN("a connection that was never opened is to be kept")
        {
            auto const kept = table.retain(sync::sliding_sync_connection_key("@a:x", "DEVICE", "none"), limits);

            THEN("it is refused, and nothing else changes")
            {
                REQUIRE_FALSE(kept);
                REQUIRE(table.size() == 5U);
            }
        }
    }
}
