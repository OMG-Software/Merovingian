// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// SearchContextReader: the events around the results of one POST /search, read from one budget for the whole request
// (ADR-0922). The walk used to go on until enough events passed the filter, and to start again for each result, so a
// 200-byte request parsed the same room once for each of 100 results. The work is counted, never timed.
// Spec: Matrix CS API v1.19 § Server Side Search: `context.start` and `context.end` are pagination tokens "for the
// start/end of the chunk".
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#server-side-search

#include "../support/RoomHistoryFixture.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/SearchContextReader.hpp"
#include "merovingian/homeserver/SearchRoomIndex.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/PreparedRoomEventFilter.hpp"
#include "merovingian/sync/RoomFilter.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace
{

using merovingian::database::PersistentEvent;
using merovingian::database::PersistentStore;
using merovingian::homeserver::SearchContextReader;
using merovingian::homeserver::SearchRoomIndex;
using merovingian::sync::HistoryVisibility;
using merovingian::sync::PreparedRoomEventFilter;
using merovingian::sync::RoomFilter;

constexpr auto room = std::string_view{"!r:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto bob = std::string_view{"@bob:example.org"};

// A room that alice joined with its first event.
class Room final
{
public:
    Room()
    {
        add("m.room.member", alice, R"("membership":"join")", R"(,"state_key":"@alice:example.org")");
    }

    auto add(std::string_view type, std::string_view sender, std::string const& content, std::string_view extra = {})
        -> std::uint64_t
    {
        auto event = PersistentEvent{};
        event.stream_ordering = ++m_ordering;
        event.depth = m_ordering;
        event.event_id = "$e" + std::to_string(m_ordering);
        event.room_id = room;
        event.sender_user_id = sender;
        event.status = "accepted";
        event.json = R"({"content":{)" + content + R"(},"room_id":")" + std::string{room} + R"(","sender":")" +
                     std::string{sender} + "\"" + std::string{extra} + R"(,"type":")" + std::string{type} + "\"}";
        m_store.events.push_back(std::move(event));
        return m_ordering;
    }

    // Lets the history visibility show alice every event added so far.
    auto let_alice_read() -> void
    {
        merovingian::tests::record_joined_state_for_room(m_store, room, alice);
    }

    [[nodiscard]] auto store() const noexcept -> PersistentStore const&
    {
        return m_store;
    }

private:
    PersistentStore m_store{};
    std::uint64_t m_ordering{0U};
};

[[nodiscard]] auto filter_of(std::vector<std::string> types) -> PreparedRoomEventFilter
{
    auto filter = RoomFilter{};
    filter.timeline.types = std::move(types);
    return PreparedRoomEventFilter{filter};
}

[[nodiscard]] auto ids_of(SearchContextReader::Side const& side) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (PersistentEvent const& event : side.events)
    {
        ids.push_back(event.event_id);
    }
    return ids;
}

} // namespace

SCENARIO("the context of a search result is its nearest events, as the filter and the ignore list let them through",
         "[search][search-context][adr-0922]")
{
    GIVEN("a room with ten messages of alice's, one of bob's among them, and an event of another type")
    {
        auto fixture = Room{};
        for (auto index = 0; index < 5; ++index)
        {
            fixture.add("m.room.message", alice, R"("body":"m")"); // $e2 to $e6
        }
        fixture.add("m.room.message", bob, R"("body":"m")"); // $e7
        fixture.add("org.example.other", alice, R"("k":1)"); // $e8
        for (auto index = 0; index < 5; ++index)
        {
            fixture.add("m.room.message", alice, R"("body":"m")"); // $e9 to $e13
        }
        fixture.let_alice_read();
        auto const index = SearchRoomIndex{fixture.store(), {room}};
        auto const timeline = index.timeline(room);
        auto const filter = filter_of({"m.room.message"});
        auto visibility = HistoryVisibility{fixture.store(), alice};
        // $e9.
        constexpr auto target = std::size_t{8U};

        WHEN("three events are asked for on each side")
        {
            auto const nobody = std::unordered_set<std::string>{};
            auto reader = SearchContextReader{filter, nobody, visibility};
            auto const before = reader.before(timeline, target, 3U);
            auto const after = reader.after(timeline, target, 3U);

            THEN("the nearest messages are returned, nearest first, and each token names the last one")
            {
                REQUIRE(ids_of(before) == std::vector<std::string>{"$e7", "$e6", "$e5"});
                REQUIRE(before.token == 5U);
                REQUIRE(ids_of(after) == std::vector<std::string>{"$e10", "$e11", "$e12"});
                REQUIRE(after.token == 12U);
            }
        }

        WHEN("bob is ignored and more is asked for than there is")
        {
            auto const ignored = std::unordered_set<std::string>{std::string{bob}};
            auto reader = SearchContextReader{filter, ignored, visibility};
            auto const before = reader.before(timeline, target, 100U);
            auto const none_after = reader.after(timeline, timeline.size() - 1U, 100U);

            THEN("bob's message is left out, and a side with no event has the match's own position as its token")
            {
                REQUIRE(ids_of(before) == std::vector<std::string>{"$e6", "$e5", "$e4", "$e3", "$e2"});
                REQUIRE(none_after.events.empty());
                REQUIRE(none_after.token == timeline.back()->stream_ordering);
            }
        }
    }
}

SCENARIO("the context walks of all results of a search share one budget of rows and judge each event once",
         "[search][search-context][security][adr-0922]")
{
    GIVEN("a room with 1000 events of another type and then 100 matches, and a filter for messages")
    {
        auto fixture = Room{};
        for (auto index = 0; index < 1000; ++index)
        {
            fixture.add("org.example.other", alice, R"("k":1)");
        }
        for (auto index = 0; index < 100; ++index)
        {
            fixture.add("m.room.message", alice, R"("body":"match")");
        }
        fixture.let_alice_read();
        auto const index = SearchRoomIndex{fixture.store(), {room}};
        auto const timeline = index.timeline(room);
        auto const filter = filter_of({"m.room.message"});
        auto const nobody = std::unordered_set<std::string>{};
        auto visibility = HistoryVisibility{fixture.store(), alice};
        // The context of all 100 matches, newest first, as the handler asks for it.
        auto const read_all = [&timeline](SearchContextReader& reader) {
            auto sides = std::vector<SearchContextReader::Side>{};
            for (auto position = timeline.size(); position > timeline.size() - 100U; --position)
            {
                sides.push_back(reader.before(timeline, position - 1U, 100U));
                std::ignore = reader.after(timeline, position - 1U, 100U);
            }
            return sides;
        };

        WHEN("the context of every match is read with the default budget")
        {
            auto reader = SearchContextReader{filter, nobody, visibility};
            auto const sides = read_all(reader);

            THEN("the rows stay within the budget and no event is judged twice, though 100 walks passed it")
            {
                REQUIRE(reader.rows_examined() <= merovingian::homeserver::search_context_rows);
                REQUIRE(reader.events_judged() <= timeline.size());
                // 99 messages are before the newest match: its walk is complete.
                REQUIRE(sides.front().events.size() == 99U);
            }
        }

        WHEN("the budget holds 500 rows")
        {
            auto reader = SearchContextReader{filter, nobody, visibility, 500U};
            auto const sides = read_all(reader);

            THEN("the first walk stops after 500 rows with a token to go on from, and later matches get no context")
            {
                REQUIRE(reader.rows_examined() == 500U);
                REQUIRE(sides.front().events.size() == 99U);
                // The newest match has the ordering 1101, so its 500th row back has 601.
                REQUIRE(sides.front().token == 601U);
                REQUIRE(sides.back().events.empty());
                REQUIRE(sides.back().token == timeline[timeline.size() - 100U]->stream_ordering);
            }
        }
    }
}

SCENARIO("the context walks of a search parse a bounded number of bytes",
         "[search][search-context][security][adr-0922]")
{
    GIVEN("a room with 200 events of 60000 bytes of another type, and then a match")
    {
        constexpr auto large = std::size_t{60000U};
        auto fixture = Room{};
        for (auto index = 0; index < 200; ++index)
        {
            fixture.add("org.example.other", alice, R"("k":")" + std::string(large, 'x') + "\"");
        }
        auto const match = fixture.add("m.room.message", alice, R"("body":"match")");
        fixture.let_alice_read();
        auto const index = SearchRoomIndex{fixture.store(), {room}};
        auto const timeline = index.timeline(room);
        auto const filter = filter_of({"m.room.message"});
        auto const nobody = std::unordered_set<std::string>{};
        auto visibility = HistoryVisibility{fixture.store(), alice};

        WHEN("the events before the match are read with the default budget")
        {
            auto reader = SearchContextReader{filter, nobody, visibility};
            auto const side = reader.before(timeline, timeline.size() - 1U, 5U);

            THEN("the walk stops within the byte budget, at a token between the match and the start of the room")
            {
                REQUIRE(reader.bytes_spent() <= merovingian::homeserver::search_context_bytes);
                REQUIRE(reader.events_judged() == merovingian::homeserver::search_context_bytes / (large + 200U));
                REQUIRE(side.events.empty());
                REQUIRE(side.token == match - reader.events_judged());
            }
        }
    }

    GIVEN("a room with 100 messages of 60000 bytes, and context for the last ten of them")
    {
        auto fixture = Room{};
        for (auto index = 0; index < 100; ++index)
        {
            fixture.add("m.room.message", alice, R"("body":")" + std::string(60000U, 'x') + "\"");
        }
        fixture.let_alice_read();
        auto const index = SearchRoomIndex{fixture.store(), {room}};
        auto const timeline = index.timeline(room);
        auto const filter = filter_of({});
        auto const nobody = std::unordered_set<std::string>{};
        auto visibility = HistoryVisibility{fixture.store(), alice};

        WHEN("every match asks for 100 events before it")
        {
            auto reader = SearchContextReader{filter, nobody, visibility};
            auto returned = std::size_t{0U};
            for (auto position = timeline.size(); position > timeline.size() - 10U; --position)
            {
                for (PersistentEvent const& event : reader.before(timeline, position - 1U, 100U).events)
                {
                    returned += event.json.size();
                }
            }

            THEN("the events returned, repeats included, are within the byte budget too")
            {
                REQUIRE(returned > 0U);
                REQUIRE(returned <= merovingian::homeserver::search_context_bytes);
                REQUIRE(reader.bytes_spent() <= merovingian::homeserver::search_context_bytes);
            }
        }
    }
}

// Each pattern with an inner star is searched for in the type of each event, so 100 of them make an event with a long
// type cost far more than its JSON does.
SCENARIO("a search's wildcard patterns are charged to the budget of its context walks",
         "[search][search-context][security][adr-0922]")
{
    GIVEN("a room with 1000 events of a 255-byte type and a filter of 100 patterns that match none of them")
    {
        auto const type = std::string(255U, 'a');
        auto fixture = Room{};
        for (auto index = 0; index < 1000; ++index)
        {
            fixture.add(type, alice, R"("k":1)");
        }
        for (auto index = 0; index < 100; ++index)
        {
            fixture.add("m.room.message", alice, R"("body":"match")");
        }
        auto patterns = std::vector<std::string>{};
        for (auto index = 0; index < 100; ++index)
        {
            patterns.push_back("*" + std::string(100U, 'a') + "b" + std::to_string(index) + "*");
        }
        fixture.let_alice_read();
        auto const index = SearchRoomIndex{fixture.store(), {room}};
        auto const timeline = index.timeline(room);
        auto const filter = filter_of(patterns);
        auto const nobody = std::unordered_set<std::string>{};
        auto visibility = HistoryVisibility{fixture.store(), alice};

        WHEN("the context of 100 matches is read")
        {
            auto reader = SearchContextReader{filter, nobody, visibility};
            for (auto position = timeline.size(); position > timeline.size() - 100U; --position)
            {
                std::ignore = reader.before(timeline, position - 1U, 5U);
            }

            THEN("the type bytes the patterns were tried against are within the byte budget")
            {
                REQUIRE(filter.inner_wildcard_patterns() == 100U);
                REQUIRE(reader.bytes_spent() <= merovingian::homeserver::search_context_bytes);
                REQUIRE(reader.events_judged() <=
                        100U + merovingian::homeserver::search_context_bytes / (type.size() * patterns.size()));
            }
        }
    }
}
