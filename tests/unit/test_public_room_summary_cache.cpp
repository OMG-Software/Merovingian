// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0981: what the room directory reads of a room's state is kept, and what a request may parse goes by the number
// of JSON values too.

#include "../support/JsonTestSupport.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/PublicRoomsFilter.hpp"
#include "merovingian/homeserver/LocalDatabase.hpp"
#include "merovingian/homeserver/LocalRoom.hpp"
#include "merovingian/homeserver/PublicRoomField.hpp"
#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"
#include "merovingian/homeserver/PublicRooms.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using merovingian::federation::PublicRoomsFilter;
using merovingian::homeserver::LocalDatabase;
using merovingian::homeserver::public_rooms_response_json;
using merovingian::homeserver::PublicRoomField;
using merovingian::homeserver::PublicRoomSummaryCache;

[[nodiscard]] auto room_id_of(std::size_t index) -> std::string
{
    return "!room" + std::to_string(index) + ":example.org";
}

[[nodiscard]] auto event_id_of(std::string_view type, std::string_view room_id) -> std::string
{
    return "$" + std::string{type} + std::string{room_id};
}

// Adds a state event with this content, in the bytes given.
auto add_state(LocalDatabase& database, std::string const& room_id, std::string const& type, std::string const& content)
    -> void
{
    auto event = merovingian::database::PersistentEvent{};
    event.event_id = event_id_of(type, room_id);
    event.room_id = room_id;
    event.json = R"({"content":)" + content + R"(,"state_key":"","type":")" + type + R"("})";
    database.persistent_store.state.push_back({room_id, type, "", event.event_id});
    database.persistent_store.events.push_back(std::move(event));
    merovingian::database::rebuild_state_index(database.persistent_store);
}

// `count` published rooms with the eight events of a directory entry. `padding` is added to the content of each.
[[nodiscard]] auto directory_of(std::size_t count, std::string const& padding = {}) -> LocalDatabase
{
    auto database = LocalDatabase{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        auto room = merovingian::homeserver::LocalRoom{};
        room.room_id = room_id_of(index);
        room.directory_public = true;
        auto const number = std::to_string(index);
        for (auto const& [type, member] : std::vector<std::pair<std::string, std::string>>{
                 {"m.room.create",             R"("type":"m.space")"                              },
                 {"m.room.name",               R"("name":"Name )" + number + '"'                  },
                 {"m.room.topic",              R"("topic":"Topic )" + number + '"'                },
                 {"m.room.canonical_alias",    R"("alias":"#alias)" + number + R"(:example.org")" },
                 {"m.room.join_rules",         R"("join_rule":"public")"                          },
                 {"m.room.history_visibility", R"("history_visibility":"world_readable")"         },
                 {"m.room.guest_access",       R"("guest_access":"can_join")"                     },
                 {"m.room.avatar",             R"("url":"mxc://example.org/avatar)" + number + '"'},
        })
        {
            add_state(database, room.room_id, type, '{' + padding + member + '}');
        }
        database.rooms.push_back(std::move(room));
    }
    return database;
}

// Members that are as small as members can be, `bytes` of them.
[[nodiscard]] auto many_members(std::size_t bytes) -> std::string
{
    auto members = std::string{};
    for (auto index = std::size_t{0U}; members.size() < bytes; ++index)
    {
        members += "\"k" + std::to_string(index) + "\":0,";
    }
    return members;
}

[[nodiscard]] auto rooms_in(std::string const& body) -> std::size_t
{
    auto const answer = merovingian::tests::parse_object(body);
    auto const* chunk = merovingian::tests::object_member_as_array(answer, "chunk");
    REQUIRE(chunk != nullptr);
    return chunk->size();
}

[[nodiscard]] auto searching(std::string term, std::optional<std::string> type = {}) -> PublicRoomsFilter
{
    auto filter = PublicRoomsFilter{};
    filter.generic_search_term = std::move(term);
    if (type.has_value())
    {
        filter.room_types = std::vector<std::optional<std::string>>{std::move(type)};
    }
    return filter;
}

} // namespace

SCENARIO("A room directory that did not change is listed and searched without parsing an event",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("20 published rooms that were listed once")
    {
        auto const database = directory_of(20U);
        auto summaries = PublicRoomSummaryCache{};
        auto const first = public_rooms_response_json(database, summaries, {}, 100U, 0U);
        REQUIRE(rooms_in(first) == 20U);
        REQUIRE(summaries.parsed_events() == 160U);

        WHEN("they are listed again, filtered by type and searched")
        {
            auto const again = public_rooms_response_json(database, summaries, {}, 100U, 0U);
            auto const spaces = public_rooms_response_json(database, summaries, searching("", "m.space"), 100U, 0U);
            auto const found =
                public_rooms_response_json(database, summaries, searching("NAME 7", "m.space"), 100U, 0U);

            THEN("the answers are the same and nothing was parsed for them")
            {
                CHECK(again == first);
                CHECK(spaces == first);
                CHECK(rooms_in(found) == 1U);
                CHECK(found.contains(R"("name":"Name 7")"));
                CHECK(summaries.parsed_events() == 160U);
            }
        }
    }

    GIVEN("a room without any of the state, listed once")
    {
        auto database = LocalDatabase{};
        auto room = merovingian::homeserver::LocalRoom{};
        room.room_id = room_id_of(0U);
        room.directory_public = true;
        database.rooms.push_back(std::move(room));
        auto summaries = PublicRoomSummaryCache{};
        auto const first = public_rooms_response_json(database, summaries, {}, 100U, 0U);

        WHEN("it is listed again")
        {
            auto const again = public_rooms_response_json(database, summaries, {}, 100U, 0U);

            THEN("it is listed with what the specification requires only")
            {
                CHECK(again == first);
                CHECK(first == R"({"chunk":[{"guest_can_join":false,"num_joined_members":0,)"
                               R"("room_id":"!room0:example.org","world_readable":false}],)"
                               R"("total_room_count_estimate":1})");
                CHECK(summaries.parsed_events() == 0U);
            }
        }
    }
}

SCENARIO("A state event whose JSON is replaced by one of the same size is read again",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("a published room whose name and join rule are kept")
    {
        auto database = directory_of(1U);
        auto& store = database.persistent_store;
        auto const room_id = room_id_of(0U);
        auto summaries = PublicRoomSummaryCache{};
        REQUIRE(summaries.read(store, room_id, PublicRoomField::name) == std::optional<std::string>{"Name 0"});
        REQUIRE(summaries.read(store, room_id, PublicRoomField::join_rule) == std::optional<std::string>{"public"});
        REQUIRE(summaries.read_allow_list(store, room_id).room_ids.empty());
        auto const parsed = summaries.parsed_events();

        WHEN("the JSON of both events changes and keeps its length")
        {
            auto const swap = [&store, &room_id](std::string const& type, std::string const& from,
                                                 std::string const& to) {
                auto json = store.events.find(event_id_of(type, room_id))->json;
                json.replace(json.find(from), from.size(), to);
                REQUIRE(from.size() == to.size());
                REQUIRE(merovingian::database::replace_event_json(store, event_id_of(type, room_id), json));
            };
            swap("m.room.name", "Name 0", "Nom 00");
            swap("m.room.join_rules", "public", "invite");

            THEN("the new values are read, and only those two events are parsed again")
            {
                REQUIRE(summaries.read(store, room_id, PublicRoomField::name) == std::optional<std::string>{"Nom 00"});
                REQUIRE(summaries.read(store, room_id, PublicRoomField::join_rule) ==
                        std::optional<std::string>{"invite"});
                REQUIRE(summaries.parsed_events() == parsed + 2U);
            }
        }
    }
}

SCENARIO("A text too long to keep is listed in full, and read without parsing its event",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("topics of 30 KB, with escapes, that the event may hold in another encoding or beside other strings")
    {
        auto const filler = std::string(30'000U, 'x');
        auto const written = std::vector<std::pair<std::string, std::string>>{
            {R"({"topic":")" + filler + R"("})",                               filler            },
            {R"({"a\"b\\":"\\\"","topic":"\"é\\\n)" + filler + R"("})",        "\"é\\\n" + filler},
            {R"({"topic":"\u0041\u00e9\/)" + filler + R"("})",                 "Aé/" + filler    },
            {R"({"other":"y)" + filler + R"(","topic":"z)" + filler + R"("})", "z" + filler      },
        };
        auto database = directory_of(0U);
        for (auto index = std::size_t{0U}; index < written.size(); ++index)
        {
            add_state(database, room_id_of(index), "m.room.topic", written[index].first);
        }
        auto summaries = PublicRoomSummaryCache{};

        WHEN("each is read twice")
        {
            THEN("both answers are the topic, and the event was parsed once")
            {
                for (auto index = std::size_t{0U}; index < written.size(); ++index)
                {
                    INFO(index);
                    auto const& store = database.persistent_store;
                    CHECK(summaries.read(store, room_id_of(index), PublicRoomField::topic) == written[index].second);
                    CHECK(summaries.read(store, room_id_of(index), PublicRoomField::topic) == written[index].second);
                    CHECK(summaries.parsed_events() == index + 1U);
                }
                CHECK(summaries.bytes() < 10'000U);
            }
        }
    }
}

// Security audit run-1: the budget of bytes let a request parse 4 MiB of events made of many small members, which takes
// 15 times longer than 4 MiB of text.
SCENARIO("What a directory request parses is bounded in values, and the next request gets further",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("30 published rooms that each hold eight state events of 62 KB in small members")
    {
        constexpr auto room_count = std::size_t{30U};
        auto const padding = many_members(62'000U);
        auto const database = directory_of(room_count, padding);
        // A key and a value for each member.
        auto const values_per_event = 2U * static_cast<std::uint64_t>(std::ranges::count(padding, ','));
        auto const most_events = merovingian::homeserver::max_public_rooms_parsed_values / values_per_event + 8U;
        auto summaries = PublicRoomSummaryCache{};

        WHEN("the directory is listed until a request parses nothing")
        {
            auto listed = std::size_t{0U};
            auto requests = std::size_t{0U};
            auto most_parsed = std::uint64_t{0U};
            auto parsed = std::uint64_t{1U};
            while (parsed > 0U && requests < 100U)
            {
                auto const before = summaries.parsed_events();
                listed = rooms_in(public_rooms_response_json(database, summaries, {}, 100U, 0U));
                parsed = summaries.parsed_events() - before;
                most_parsed = std::max(most_parsed, parsed);
                ++requests;
            }

            THEN("no request parsed more than the budget and one room, each event was parsed once, and all are listed")
            {
                CHECK(most_parsed <= most_events);
                CHECK(summaries.parsed_events() == room_count * 8U);
                CHECK(listed == room_count);
            }
        }

        WHEN("it is searched until a request parses nothing")
        {
            auto found = std::size_t{0U};
            auto requests = std::size_t{0U};
            auto most_parsed = std::uint64_t{0U};
            auto parsed = std::uint64_t{1U};
            while (parsed > 0U && requests < 100U)
            {
                auto const before = summaries.parsed_events();
                found = rooms_in(public_rooms_response_json(database, summaries, searching("name"), 100U, 0U));
                parsed = summaries.parsed_events() - before;
                most_parsed = std::max(most_parsed, parsed);
                ++requests;
            }

            THEN("no request parsed more than the two budgets and one room, and all are found")
            {
                CHECK(most_parsed <= 2U * most_events);
                CHECK(found == room_count);
            }
        }
    }
}

SCENARIO("A room that alone holds more values than the budget does not hide the rooms after it",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("a published room with 60 KB of commas in each state event, before one with a name to find")
    {
        // A comma inside a string is counted as a value, as telling them apart would take a parse.
        auto database = directory_of(1U, R"("p":")" + std::string(60'000U, ',') + "\",");
        REQUIRE(3U * 60'000U > merovingian::homeserver::max_public_rooms_parsed_values);
        auto ordinary = merovingian::homeserver::LocalRoom{};
        ordinary.room_id = "!ordinary:example.org";
        ordinary.directory_public = true;
        add_state(database, ordinary.room_id, "m.room.name", R"({"name":"Needle"})");
        database.rooms.push_back(std::move(ordinary));
        auto summaries = PublicRoomSummaryCache{};

        WHEN("it is searched until a request parses nothing")
        {
            auto found = std::size_t{0U};
            auto requests = std::size_t{0U};
            auto parsed = std::uint64_t{1U};
            while (parsed > 0U && requests < 10U)
            {
                auto const before = summaries.parsed_events();
                found = rooms_in(public_rooms_response_json(database, summaries, searching("needle"), 100U, 0U));
                parsed = summaries.parsed_events() - before;
                ++requests;
            }

            THEN("the second room is found")
            {
                CHECK(found == 1U);
                CHECK(requests <= 3U);
            }
        }
    }
}

SCENARIO("What is kept of the room directory is bounded, and dropped rooms are read again",
         "[public_rooms][security][adr-0981]")
{
    GIVEN("20 published rooms and a cache for five of them")
    {
        auto const database = directory_of(20U);
        auto summaries = PublicRoomSummaryCache{5U, PublicRoomSummaryCache::default_max_bytes};

        WHEN("they are listed twice")
        {
            auto const first = public_rooms_response_json(database, summaries, {}, 100U, 0U);
            auto const second = public_rooms_response_json(database, summaries, {}, 100U, 0U);

            THEN("both answers are complete, and five rooms are held")
            {
                CHECK(rooms_in(first) == 20U);
                CHECK(second == first);
                CHECK(summaries.rooms() == 5U);
            }
        }
    }

    GIVEN("a cache of 8 KB")
    {
        auto const database = directory_of(20U);
        auto summaries = PublicRoomSummaryCache{100U, std::size_t{8U} * 1024U};

        WHEN("the rooms are listed")
        {
            auto const body = public_rooms_response_json(database, summaries, {}, 100U, 0U);

            THEN("the answer is complete and no more is held")
            {
                CHECK(rooms_in(body) == 20U);
                CHECK(summaries.rooms() > 1U);
                CHECK(summaries.bytes() <= 8U * 1024U);
            }
        }

        WHEN("it is cleared")
        {
            std::ignore = public_rooms_response_json(database, summaries, {}, 100U, 0U);
            summaries.clear();

            THEN("nothing is held")
            {
                CHECK(summaries.rooms() == 0U);
                CHECK(summaries.bytes() == 0U);
            }
        }
    }
}
