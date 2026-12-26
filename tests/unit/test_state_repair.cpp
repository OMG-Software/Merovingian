// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0957: what the repair of missing current-state rows costs at each start, and which events it leaves alone.
// What it repairs is covered in test_database_persistence.cpp ([repair]).

#include "merovingian/database/PersistentStore.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

namespace
{

using namespace merovingian;

[[nodiscard]] auto memory_store() -> database::PersistentStore
{
    auto store = database::PersistentStore{};
    store.open = true;
    store.backend = database::PersistentStoreBackend::memory;
    return store;
}

// An accepted topic event for `room_id`.
auto add_topic(database::PersistentStore& store, std::string const& room_id, std::string const& state_key,
               std::string const& event_id) -> void
{
    store.events.push_back({.event_id = event_id,
                            .room_id = room_id,
                            .sender_user_id = "@owner:example.org",
                            .json = R"({"type":"org.example.topic","state_key":")" + state_key + R"(","content":{}})",
                            .depth = 1U,
                            .stream_ordering = static_cast<std::uint64_t>(store.events.size()) + 1U});
}

} // namespace

SCENARIO("The repair of missing state rows reads each stored row a fixed number of times",
         "[database][persistent_store][repair][security]")
{
    constexpr auto rooms = std::size_t{2000U};

    GIVEN("two thousand rooms with one state event each, whose state row is there")
    {
        auto store = memory_store();
        for (auto index = std::size_t{0U}; index < rooms; ++index)
        {
            auto const room_id = "!room" + std::to_string(index) + ":example.org";
            auto const event_id = "$topic" + std::to_string(index);
            add_topic(store, room_id, "", event_id);
            store.state.push_back({room_id, "org.example.topic", "", event_id});
        }
        database::rebuild_state_index(store);

        WHEN("the repair runs")
        {
            auto const before = store.state_rows_examined.value();
            auto const repaired = database::repair_missing_state_entries(store);
            auto const examined = store.state_rows_examined.value() - before;

            THEN("it repairs nothing and examines about one row for each event")
            {
                CHECK(repaired == 0U);
                CHECK(examined >= rooms);
                CHECK(examined <= 2U * rooms);
            }
        }
    }

    GIVEN("a store whose state index is out of step with its rows")
    {
        auto store = memory_store();
        for (auto index = std::size_t{0U}; index < rooms; ++index)
        {
            auto const room_id = "!room" + std::to_string(index) + ":example.org";
            auto const event_id = "$topic" + std::to_string(index);
            add_topic(store, room_id, "", event_id);
            store.state.push_back({room_id, "org.example.topic", "", event_id});
        }

        WHEN("the repair runs")
        {
            auto const before = store.state_rows_examined.value();
            auto const repaired = database::repair_missing_state_entries(store);
            auto const examined = store.state_rows_examined.value() - before;

            THEN("it does not fall back to a scan for each event")
            {
                CHECK(repaired == 0U);
                CHECK(examined >= rooms);
                CHECK(examined <= 2U * rooms);
            }
        }
    }

    GIVEN("two thousand state events of one room that have no state row")
    {
        auto store = memory_store();
        for (auto index = std::size_t{0U}; index < rooms; ++index)
        {
            add_topic(store, "!room:example.org", std::to_string(index), "$topic" + std::to_string(index));
        }

        WHEN("the repair runs")
        {
            auto const before = store.state_rows_examined.value();
            auto const commits_before = database::committed_transaction_count(store);
            auto const repaired = database::repair_missing_state_entries(store);
            auto const examined = store.state_rows_examined.value() - before;
            auto const commits = database::committed_transaction_count(store) - commits_before;

            THEN("each gets its row, in one commit and with a fixed number of lookups for each")
            {
                CHECK(repaired == rooms);
                CHECK(store.state.size() == rooms);
                CHECK(commits == 1U);
                CHECK(examined <= 4U * rooms);
            }
        }
    }
}

SCENARIO("The repair does not put back state that state resolution removed",
         "[database][persistent_store][repair][security]")
{
    GIVEN("an accepted state event with a state group whose row the resolution of the room took out")
    {
        auto store = memory_store();
        add_topic(store, "!room:example.org", "", "$dropped");
        auto const group =
            database::create_or_reuse_state_group(store, "!room:example.org", "sg:$dropped", std::nullopt,
                                                  {
                                                      {{}, "org.example.topic", "", "$dropped"}
        });
        REQUIRE(group.has_value());
        REQUIRE(database::set_event_state_group(store, "$dropped", "sg:$dropped"));

        WHEN("the repair runs")
        {
            auto const repaired = database::repair_missing_state_entries(store);

            THEN("the row stays gone")
            {
                CHECK(repaired == 0U);
                CHECK(store.state.empty());
            }
        }
    }
}
