// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/TempDirectory.hpp"
#include "merovingian/database/EventTable.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/RelationKind.hpp"
#include "merovingian/database/RowRelation.hpp"
#include "merovingian/database/TimeDirection.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <ranges>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using merovingian::database::EventTable;
using merovingian::database::PersistentEvent;

[[nodiscard]] auto make_event(std::string event_id, std::uint64_t stream_ordering,
                              std::string room_id = "!room:example.org") -> PersistentEvent
{
    return PersistentEvent{std::move(event_id),
                           std::move(room_id),
                           "@alice:example.org",
                           R"({"type":"m.room.message","content":{"body":"hello"}})",
                           stream_ordering,
                           stream_ordering,
                           {},
                           {},
                           {}};
}

// The event IDs of `events`, in the order the range visits them.
template <typename Range>
[[nodiscard]] auto ids_of(Range&& events) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (PersistentEvent const& event : events)
    {
        ids.push_back(event.event_id);
    }
    return ids;
}

// The IDs of the events named in `wanted`, in stream order: a store may hold other events too.
[[nodiscard]] auto stream_order_of(EventTable const& table, std::vector<std::string> const& wanted)
    -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const& event : table.in_stream_order())
    {
        if (std::ranges::find(wanted, event.event_id) != wanted.end())
        {
            ids.push_back(event.event_id);
        }
    }
    return ids;
}

// Every row is found under its own ID, and the stream-order walk visits every row exactly once,
// never going backwards.
[[nodiscard]] auto indexes_agree_with_rows(EventTable const& table) -> bool
{
    for (auto const& event : table)
    {
        auto const found = table.find(event.event_id);
        if (found == table.end() || &*found != &event)
        {
            return false;
        }
    }
    auto visited = std::size_t{0U};
    auto previous = std::uint64_t{0U};
    for (auto const& event : table.in_stream_order())
    {
        if (event.stream_ordering < previous)
        {
            return false;
        }
        previous = event.stream_ordering;
        ++visited;
    }
    return visited == table.size();
}

[[nodiscard]] auto unique_sqlite_path() -> std::filesystem::path
{
    auto const now = std::chrono::steady_clock::now().time_since_epoch().count();
    return merovingian::tests::temporary_directory() / ("merovingian-event-table-" + std::to_string(now) + ".sqlite3");
}

} // namespace

SCENARIO("An event table finds rows by ID and walks them in stream order whatever order they arrive in",
         "[database][event-table]")
{
    GIVEN("an empty event table")
    {
        auto table = EventTable{};

        WHEN("events arrive out of stream order, two sharing a stream ordering")
        {
            REQUIRE(table.insert(make_event("$thirty", 30U)));
            REQUIRE(table.insert(make_event("$ten", 10U)));
            REQUIRE(table.insert(make_event("$twenty-a", 20U)));
            REQUIRE(table.insert(make_event("$twenty-b", 20U)));

            THEN("each is found by its ID and an unknown ID is not")
            {
                REQUIRE(table.size() == 4U);
                for (auto const id : {std::string_view{"$thirty"}, std::string_view{"$ten"},
                                      std::string_view{"$twenty-a"}, std::string_view{"$twenty-b"}})
                {
                    auto const found = table.find(id);
                    REQUIRE(found != table.end());
                    REQUIRE(found->event_id == id);
                    REQUIRE(table.contains(id));
                }
                REQUIRE(table.find("$missing") == table.end());
                REQUIRE_FALSE(table.contains("$missing"));
                REQUIRE(ids_of(table.with_id("$ten")) == std::vector<std::string>{"$ten"});
                REQUIRE(std::ranges::empty(table.with_id("$missing")));
            }

            THEN("the stream-order walk is ascending, ties in arrival order, and reverses to newest first")
            {
                REQUIRE(ids_of(table.in_stream_order()) ==
                        std::vector<std::string>{"$ten", "$twenty-a", "$twenty-b", "$thirty"});
                REQUIRE(ids_of(table.in_stream_order() | std::views::reverse) ==
                        std::vector<std::string>{"$thirty", "$twenty-b", "$twenty-a", "$ten"});
            }

            THEN("iterating the table itself still visits rows in arrival order")
            {
                REQUIRE(ids_of(table) == std::vector<std::string>{"$thirty", "$ten", "$twenty-a", "$twenty-b"});
            }
        }
    }
}

SCENARIO("An event table finds an event in a room only when it belongs to that room", "[database][event-table]")
{
    GIVEN("a table holding an event in one room")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$event", 1U, "!a:example.org")));

        WHEN("the event is looked up in its own room and in another")
        {
            auto const in_own_room = table.find_in_room("!a:example.org", "$event");
            auto const in_other_room = table.find_in_room("!b:example.org", "$event");
            auto const unknown = table.find_in_room("!a:example.org", "$missing");

            THEN("only the lookup in its own room finds it")
            {
                REQUIRE(in_own_room != table.end());
                REQUIRE(in_own_room->event_id == "$event");
                REQUIRE(in_other_room == table.end());
                REQUIRE(unknown == table.end());
            }
        }
    }
}

SCENARIO("An event table holds an event ID once", "[database][event-table]")
{
    GIVEN("a table holding an event")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$event", 5U)));

        WHEN("another row with the same event ID is offered")
        {
            auto duplicate = make_event("$event", 9U);
            duplicate.json = R"({"type":"m.room.message","content":{"body":"impostor"}})";
            auto const added = table.insert(duplicate);

            THEN("it is refused and the first row is kept unchanged")
            {
                REQUIRE_FALSE(added);
                REQUIRE(table.size() == 1U);
                REQUIRE(table.find("$event")->stream_ordering == 5U);
                REQUIRE(table.find("$event")->json.find("impostor") == std::string::npos);
                REQUIRE(indexes_agree_with_rows(table));
            }
        }
    }
}

SCENARIO("Removing rows from an event table keeps both indexes consistent", "[database][event-table]")
{
    GIVEN("a table holding events from two rooms out of stream order")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$a4", 40U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$b1", 10U, "!b:example.org")));
        REQUIRE(table.insert(make_event("$a2", 20U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$b3", 30U, "!b:example.org")));

        WHEN("one room's events are removed")
        {
            auto const removed = table.erase_if([](PersistentEvent const& event) {
                return event.room_id == "!a:example.org";
            });

            THEN("they are gone, the rest are still found and still in stream order")
            {
                REQUIRE(removed == 2U);
                REQUIRE(table.size() == 2U);
                REQUIRE(table.find("$a4") == table.end());
                REQUIRE(table.find("$a2") == table.end());
                REQUIRE(table.find("$b1")->stream_ordering == 10U);
                REQUIRE(table.find("$b3")->stream_ordering == 30U);
                REQUIRE(ids_of(table.in_stream_order()) == std::vector<std::string>{"$b1", "$b3"});
                REQUIRE(indexes_agree_with_rows(table));
            }

            AND_WHEN("a removed event is stored again")
            {
                REQUIRE(table.insert(make_event("$a2", 20U, "!a:example.org")));

                THEN("it takes its place in stream order again")
                {
                    REQUIRE(ids_of(table.in_stream_order()) == std::vector<std::string>{"$b1", "$a2", "$b3"});
                    REQUIRE(indexes_agree_with_rows(table));
                }
            }
        }

        WHEN("nothing matches")
        {
            auto const removed = table.erase_if([](PersistentEvent const&) {
                return false;
            });

            THEN("the table is unchanged")
            {
                REQUIRE(removed == 0U);
                REQUIRE(table.size() == 4U);
                REQUIRE(indexes_agree_with_rows(table));
            }
        }
    }
}

SCENARIO("Modifying a row in an event table cannot rename it or move it in stream order", "[database][event-table]")
{
    GIVEN("a table holding three events")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$one", 1U)));
        REQUIRE(table.insert(make_event("$two", 2U)));
        REQUIRE(table.insert(make_event("$three", 3U)));

        WHEN("a row's status and JSON are changed")
        {
            table.modify(table.find("$two"), [](PersistentEvent& event) {
                event.status = "soft_failed";
                event.json = R"({"type":"m.room.message","content":{}})";
            });

            THEN("the change is visible through the ID index and the stream order is unchanged")
            {
                REQUIRE(table.find("$two")->status == "soft_failed");
                REQUIRE(table.find("$two")->json == R"({"type":"m.room.message","content":{}})");
                REQUIRE(ids_of(table.in_stream_order()) == std::vector<std::string>{"$one", "$two", "$three"});
            }
        }

        WHEN("a mutation tries to change the row's event ID and stream ordering")
        {
            table.modify(table.find("$two"), [](PersistentEvent& event) {
                event.event_id = "$renamed";
                event.stream_ordering = 99U;
                event.status = "rejected";
            });

            THEN("the indexed fields are put back and the other change is kept")
            {
                REQUIRE(table.find("$renamed") == table.end());
                REQUIRE(table.find("$two")->stream_ordering == 2U);
                REQUIRE(table.find("$two")->status == "rejected");
                REQUIRE(ids_of(table.in_stream_order()) == std::vector<std::string>{"$one", "$two", "$three"});
                REQUIRE(indexes_agree_with_rows(table));
            }
        }
    }
}

SCENARIO("Adding many events to an event table merges them into the stream order", "[database][event-table]")
{
    GIVEN("a table holding events at stream orderings 10 and 40")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$ten", 10U)));
        REQUIRE(table.insert(make_event("$forty", 40U)));

        WHEN("a batch arrives out of order, including an ID already held and one repeated in the batch")
        {
            auto const added =
                table.insert_all({make_event("$thirty", 30U), make_event("$fifty", 50U), make_event("$ten", 99U),
                                  make_event("$twenty", 20U), make_event("$fifty", 51U)});

            THEN("only IDs not yet held are added, first copy kept, and every row is in stream order")
            {
                REQUIRE(added == 3U);
                REQUIRE(table.size() == 5U);
                REQUIRE(table.find("$ten")->stream_ordering == 10U);
                REQUIRE(table.find("$fifty")->stream_ordering == 50U);
                REQUIRE(ids_of(table.in_stream_order()) ==
                        std::vector<std::string>{"$ten", "$twenty", "$thirty", "$forty", "$fifty"});
                REQUIRE(indexes_agree_with_rows(table));
            }
        }
    }
}

SCENARIO("A copied event table answers from its own rows", "[database][event-table]")
{
    GIVEN("a table and a copy of it")
    {
        auto original = EventTable{};
        REQUIRE(original.insert(make_event("$b", 2U)));
        REQUIRE(original.insert(make_event("$a", 1U)));
        auto copy = original;

        WHEN("the copy is changed")
        {
            copy.modify(copy.find("$a"), [](PersistentEvent& event) {
                event.status = "rejected";
            });
            REQUIRE(copy.insert(make_event("$c", 3U)));

            THEN("the copy sees its change and the original does not")
            {
                REQUIRE(copy.find("$a")->status == "rejected");
                REQUIRE(&*copy.find("$a") != &*original.find("$a"));
                REQUIRE(original.find("$a")->status == "accepted");
                REQUIRE(original.find("$c") == original.end());
                REQUIRE(ids_of(copy.in_stream_order()) == std::vector<std::string>{"$a", "$b", "$c"});
                REQUIRE(indexes_agree_with_rows(original));
                REQUIRE(indexes_agree_with_rows(copy));
            }
        }

        WHEN("the original's rows are extracted")
        {
            auto const rows = original.extract();

            THEN("they come out in arrival order and the table is empty")
            {
                REQUIRE(ids_of(rows) == std::vector<std::string>{"$b", "$a"});
                REQUIRE(original.empty());
                REQUIRE(original.find("$a") == original.end());
                REQUIRE(std::ranges::empty(original.in_stream_order()));
            }
        }
    }
}

SCENARIO("Events hydrated from SQLite out of stream order are found by ID and walked in stream order",
         "[database][event-table][sqlite]")
{
    GIVEN("a SQLite store whose events were committed out of stream order")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        REQUIRE(merovingian::database::store_room(opened.store, {"!room:example.org", "@alice:example.org"}));
        REQUIRE(merovingian::database::store_event(opened.store, make_event("$late", 3U)));
        REQUIRE(merovingian::database::store_event(opened.store, make_event("$early", 1U)));
        REQUIRE(merovingian::database::store_event(opened.store, make_event("$middle", 2U)));
        auto const ids = std::vector<std::string>{"$early", "$middle", "$late"};

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const& events = reopened.store.events;

            THEN("every event is found by ID and the stream-order walk is ascending")
            {
                for (auto const& id : ids)
                {
                    REQUIRE(events.find(id) != events.end());
                }
                REQUIRE(stream_order_of(events, ids) == ids);
                REQUIRE(indexes_agree_with_rows(events));
            }
        }

        WHEN("an event's status is updated and another is redacted, and the store is reopened")
        {
            REQUIRE(merovingian::database::set_event_status(opened.store, "$early", "soft_failed"));
            REQUIRE(merovingian::database::replace_event_json(opened.store, "$middle",
                                                              R"({"type":"m.room.message","content":{}})"));
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("both stores find the updated rows by ID and keep them in stream order")
            {
                auto const check = [&ids](merovingian::database::PersistentStore const& store) {
                    auto const& events = store.events;
                    REQUIRE(events.find("$early")->status == "soft_failed");
                    REQUIRE(merovingian::database::find_event_status(store, "$early") == "soft_failed");
                    REQUIRE(events.find("$middle")->json == R"({"type":"m.room.message","content":{}})");
                    REQUIRE(events.find("$late")->status == "accepted");
                    REQUIRE(stream_order_of(events, ids) == ids);
                    REQUIRE(indexes_agree_with_rows(events));
                };
                check(opened.store);
                check(reopened.store);
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Reloading a room from SQLite keeps both event indexes consistent", "[database][event-table][sqlite]")
{
    GIVEN("two handles on one SQLite file, the first holding an event in another room")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto first = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(first.ok);
        REQUIRE(merovingian::database::store_room(first.store, {"!other:example.org", "@alice:example.org"}));
        REQUIRE(merovingian::database::store_event(first.store, make_event("$other", 2U, "!other:example.org")));
        auto second = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(second.ok);

        WHEN("the second handle commits a room out of stream order and the first reloads it")
        {
            REQUIRE(merovingian::database::store_room(second.store, {"!room:example.org", "@alice:example.org"}));
            REQUIRE(merovingian::database::store_event(second.store, make_event("$three", 3U)));
            REQUIRE(merovingian::database::store_event(second.store, make_event("$one", 1U)));
            REQUIRE(merovingian::database::reload_room(first.store, "!room:example.org"));
            auto const& events = first.store.events;

            THEN("the reloaded and the untouched events are found by ID and merged in stream order")
            {
                REQUIRE(events.find("$one") != events.end());
                REQUIRE(events.find("$three") != events.end());
                REQUIRE(events.find("$other")->room_id == "!other:example.org");
                REQUIRE(stream_order_of(events, {"$one", "$other", "$three"}) ==
                        std::vector<std::string>{"$one", "$other", "$three"});
                REQUIRE(indexes_agree_with_rows(events));
            }

            AND_WHEN("the room is reloaded again")
            {
                REQUIRE(merovingian::database::reload_room(first.store, "!room:example.org"));

                THEN("no event is held twice and the indexes still agree")
                {
                    REQUIRE(first.store.events.size() == 3U);
                    REQUIRE(indexes_agree_with_rows(first.store.events));
                }
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

namespace
{

// A timeline event of `room_id` stamped `ts`, at `depth` and `stream_ordering`.
[[nodiscard]] auto make_timed_event(std::string event_id, std::int64_t ts, std::uint64_t depth,
                                    std::uint64_t stream_ordering, std::string room_id = "!room:example.org",
                                    std::string status = "accepted") -> PersistentEvent
{
    auto event = PersistentEvent{};
    event.event_id = std::move(event_id);
    event.room_id = std::move(room_id);
    event.sender_user_id = "@alice:example.org";
    // A nested member of the same name before the real one, as in an event whose content carries it.
    event.json = R"({"content":{"origin_server_ts":1,"body":"{\"origin_server_ts\":2}"},"origin_server_ts":)" +
                 std::to_string(ts) + R"(,"type":"m.room.message"})";
    event.depth = depth;
    event.stream_ordering = stream_ordering;
    event.status = std::move(status);
    return event;
}

[[nodiscard]] auto accept_all(PersistentEvent const&) -> bool
{
    return true;
}

[[nodiscard]] auto nearest_id(EventTable const& table, std::string_view room_id, std::int64_t ts,
                              merovingian::database::TimeDirection direction) -> std::string
{
    auto const found = table.nearest_by_time(room_id, ts, direction, accept_all, 1000U);
    return found.event == table.end() ? std::string{} : found.event->event_id;
}

} // namespace

SCENARIO("An event table seeks the event nearest a timestamp in a room, inclusively, by time then depth then stream "
         "order",
         "[database][event-table][timestamp-to-event]")
{
    using merovingian::database::TimeDirection;

    GIVEN("a table whose events were added out of time order, two sharing a timestamp")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_timed_event("$c", 300, 3U, 30U)));
        REQUIRE(table.insert(make_timed_event("$a", 100, 1U, 10U)));
        REQUIRE(table.insert(make_timed_event("$b1", 200, 2U, 20U)));
        REQUIRE(table.insert(make_timed_event("$b2", 200, 2U, 21U)));
        REQUIRE(table.insert(make_timed_event("$other-room", 150, 1U, 11U, "!other:example.org")));

        WHEN("a timestamp falls between events")
        {
            THEN("forwards finds the next later event and backwards the previous earlier one")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 150, TimeDirection::forwards) == "$b1");
                REQUIRE(nearest_id(table, "!room:example.org", 250, TimeDirection::backwards) == "$b2");
            }
        }

        WHEN("a timestamp equals the timestamp of an event")
        {
            THEN("the boundary is inclusive in both directions")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 100, TimeDirection::forwards) == "$a");
                REQUIRE(nearest_id(table, "!room:example.org", 300, TimeDirection::backwards) == "$c");
            }
        }

        WHEN("several events share the timestamp")
        {
            THEN("forwards picks the first of them in stream order and backwards the last")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 200, TimeDirection::forwards) == "$b1");
                REQUIRE(nearest_id(table, "!room:example.org", 200, TimeDirection::backwards) == "$b2");
            }
        }

        WHEN("a timestamp lies beyond every event in the direction asked")
        {
            auto const after =
                table.nearest_by_time("!room:example.org", 301, TimeDirection::forwards, accept_all, 1000U);
            auto const before =
                table.nearest_by_time("!room:example.org", 99, TimeDirection::backwards, accept_all, 1000U);

            THEN("nothing is found, and it is not reported as truncated")
            {
                REQUIRE(after.event == table.end());
                REQUIRE_FALSE(after.truncated);
                REQUIRE(before.event == table.end());
                REQUIRE_FALSE(before.truncated);
            }
        }

        WHEN("the room is another room, or none the table holds")
        {
            THEN("only the events of that room are considered")
            {
                REQUIRE(nearest_id(table, "!other:example.org", 0, TimeDirection::forwards) == "$other-room");
                REQUIRE(nearest_id(table, "!other:example.org", 0, TimeDirection::backwards).empty());
                REQUIRE(nearest_id(table, "!unknown:example.org", 0, TimeDirection::forwards).empty());
            }
        }
    }
}

SCENARIO("The time index of an event table follows depth, status and removal",
         "[database][event-table][timestamp-to-event]")
{
    using merovingian::database::TimeDirection;

    // Equal timestamps are ordered by depth, then stream order, so the answer is the same however the rows arrived.
    GIVEN("two events with one timestamp, the deeper one stored first")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_timed_event("$deep", 500, 9U, 1U)));
        REQUIRE(table.insert(make_timed_event("$shallow", 500, 4U, 2U)));

        WHEN("the nearest event is sought in either direction")
        {
            THEN("depth orders them before stream order does")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 500, TimeDirection::forwards) == "$shallow");
                REQUIRE(nearest_id(table, "!room:example.org", 500, TimeDirection::backwards) == "$deep");
            }
        }
    }

    // Only accepted events are candidates: an outlier, rejected or soft-failed row must never be offered as the nearest
    // event.
    GIVEN("a table holding an accepted event, an outlier, a rejected and a soft-failed event")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_timed_event("$ok", 100, 1U, 1U)));
        REQUIRE(table.insert(make_timed_event("$outlier", 110, 2U, 2U, "!room:example.org", "outlier")));
        REQUIRE(table.insert(make_timed_event("$rejected", 120, 3U, 3U, "!room:example.org", "rejected")));
        REQUIRE(table.insert(make_timed_event("$soft", 130, 4U, 4U, "!room:example.org", "soft_failed")));

        WHEN("the nearest event after the first is sought")
        {
            THEN("only the accepted event is ever found")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 101, TimeDirection::forwards).empty());
                REQUIRE(nearest_id(table, "!room:example.org", 1000, TimeDirection::backwards) == "$ok");
            }
        }

        // The index is kept in step with a status change made through modify(), not only at insert.
        WHEN("the outlier is later promoted and the accepted event rejected")
        {
            table.modify(table.find("$outlier"), [](PersistentEvent& row) {
                row.status = "accepted";
            });
            table.modify(table.find("$ok"), [](PersistentEvent& row) {
                row.status = "rejected";
            });

            THEN("the index follows the new statuses")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 0, TimeDirection::forwards) == "$outlier");
                REQUIRE(nearest_id(table, "!room:example.org", 1000, TimeDirection::backwards) == "$outlier");
            }
        }
    }

    // Erasing renumbers row positions; the index must follow, and rooms must stay separate.
    GIVEN("a table with three events in one room and one in another")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_timed_event("$one", 10, 1U, 1U)));
        REQUIRE(table.insert(make_timed_event("$two", 20, 2U, 2U)));
        REQUIRE(table.insert(make_timed_event("$three", 30, 3U, 3U)));
        REQUIRE(table.insert(make_timed_event("$elsewhere", 25, 1U, 4U, "!other:example.org")));

        WHEN("the middle event is erased")
        {
            auto const erased = table.erase_if([](PersistentEvent const& row) {
                return row.event_id == "$two";
            });

            THEN("the survivors are still found, at their renumbered positions")
            {
                REQUIRE(erased == 1U);
                REQUIRE(nearest_id(table, "!room:example.org", 11, TimeDirection::forwards) == "$three");
                REQUIRE(nearest_id(table, "!room:example.org", 29, TimeDirection::backwards) == "$one");
                REQUIRE(nearest_id(table, "!other:example.org", 0, TimeDirection::forwards) == "$elsewhere");
            }
        }

        WHEN("the whole table is cleared")
        {
            table.clear();

            THEN("nothing is found")
            {
                REQUIRE(nearest_id(table, "!room:example.org", 0, TimeDirection::forwards).empty());
            }
        }
    }

    // insert_all merges a batch into the existing index, whatever order the batch is in.
    GIVEN("a bulk load in no particular order")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_timed_event("$seed", 50, 5U, 5U)));
        auto batch = std::vector<PersistentEvent>{};
        batch.push_back(make_timed_event("$late", 90, 9U, 9U));
        batch.push_back(make_timed_event("$early", 10, 1U, 1U));
        batch.push_back(make_timed_event("$mid", 60, 6U, 6U));
        auto const added = table.insert_all(std::move(batch));

        WHEN("events are sought in either direction")
        {
            THEN("the merged index answers as if the events had arrived in order")
            {
                REQUIRE(added == 3U);
                REQUIRE(nearest_id(table, "!room:example.org", 0, TimeDirection::forwards) == "$early");
                REQUIRE(nearest_id(table, "!room:example.org", 51, TimeDirection::forwards) == "$mid");
                REQUIRE(nearest_id(table, "!room:example.org", 89, TimeDirection::backwards) == "$mid");
                REQUIRE(nearest_id(table, "!room:example.org", 1000, TimeDirection::backwards) == "$late");
            }
        }
    }
}

SCENARIO("The time search of an event table steps over refused rows within a cap",
         "[database][event-table][timestamp-to-event]")
{
    using merovingian::database::TimeDirection;

    GIVEN("a room of five events of which the nearest three are refused")
    {
        auto table = EventTable{};
        for (auto i = 1; i <= 5; ++i)
        {
            REQUIRE(table.insert(make_timed_event("$e" + std::to_string(i), i * 10, static_cast<std::uint64_t>(i),
                                                  static_cast<std::uint64_t>(i))));
        }
        auto const refuse_first_three = [](PersistentEvent const& row) {
            return row.event_id != "$e1" && row.event_id != "$e2" && row.event_id != "$e3";
        };

        WHEN("the cap allows more rows than are refused")
        {
            auto const found =
                table.nearest_by_time("!room:example.org", 0, TimeDirection::forwards, refuse_first_three, 4U);

            THEN("the first accepted row is found")
            {
                REQUIRE(found.event != table.end());
                REQUIRE(found.event->event_id == "$e4");
            }
        }

        WHEN("the cap is reached before an accepted row")
        {
            auto const found =
                table.nearest_by_time("!room:example.org", 0, TimeDirection::forwards, refuse_first_three, 3U);

            THEN("nothing is returned and the search says it was cut short")
            {
                REQUIRE(found.event == table.end());
                REQUIRE(found.truncated);
            }
        }
    }
}

namespace
{

using merovingian::database::RelationKind;

[[nodiscard]] auto make_related_event(std::string event_id, std::uint64_t stream_ordering, std::string_view target,
                                      std::string_view rel_type) -> PersistentEvent
{
    auto event = make_event(std::move(event_id), stream_ordering);
    event.json = R"({"type":"m.room.message","content":{"body":"x","m.relates_to":{"event_id":")" +
                 std::string{target} + R"(","rel_type":")" + std::string{rel_type} + R"("}}})";
    return event;
}

// The children of `target` as "id:kind" strings: each kind's children newest first, the kinds in
// the order replace, thread, reference, other.
[[nodiscard]] auto children_of(EventTable const& table, std::string_view target, std::size_t cap = 100U)
    -> std::vector<std::string>
{
    auto seen = std::vector<std::string>{};
    for (auto const kind : {RelationKind::replace, RelationKind::thread, RelationKind::reference, RelationKind::other})
    {
        std::ignore = table.for_each_relation_child_newest_first(
            target, kind,
            [&seen, kind](PersistentEvent const& row) {
                seen.push_back(row.event_id + ":" + std::to_string(static_cast<int>(kind)));
            },
            cap);
    }
    return seen;
}

const auto replace_kind = std::to_string(static_cast<int>(RelationKind::replace));
const auto thread_kind = std::to_string(static_cast<int>(RelationKind::thread));
const auto reference_kind = std::to_string(static_cast<int>(RelationKind::reference));
const auto other_kind = std::to_string(static_cast<int>(RelationKind::other));

// The IDs of room `room_id`'s rows as a whole-table walk in stream order selects them: the reference
// the per-room index must equal.
[[nodiscard]] auto room_ids_by_full_walk(EventTable const& table, std::string_view room_id) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const& event : table.in_stream_order())
    {
        if (event.room_id == room_id)
        {
            ids.push_back(event.event_id);
        }
    }
    return ids;
}

} // namespace

SCENARIO("An event table walks one room's rows in stream order without visiting other rooms",
         "[database][event-table][room-stream]")
{
    GIVEN("rooms with events arriving out of order, a backfilled row, an outlier and a rejected row")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$a1", 10U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$b1", 11U, "!b:example.org")));
        REQUIRE(table.insert(make_event("$a3", 30U, "!a:example.org")));
        // Committed after a newer row of its room, and sharing an ordering with another row.
        REQUIRE(table.insert(make_event("$a2", 20U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$a2b", 20U, "!a:example.org")));
        // A backfilled row is ordered after the join it precedes.
        auto backfilled = make_event("$a0", 31U, "!a:example.org");
        backfilled.depth = 1U;
        REQUIRE(table.insert(std::move(backfilled)));
        auto outlier = make_event("$a-outlier", 12U, "!a:example.org");
        outlier.status = "outlier";
        REQUIRE(table.insert(std::move(outlier)));
        auto rejected = make_event("$b-rejected", 5U, "!b:example.org");
        rejected.status = "rejected";
        REQUIRE(table.insert(std::move(rejected)));

        WHEN("a room is walked through the room index")
        {
            THEN("it selects the same rows in the same order as a whole-table walk, whatever their status")
            {
                REQUIRE(ids_of(table.room_in_stream_order("!a:example.org")) ==
                        room_ids_by_full_walk(table, "!a:example.org"));
                REQUIRE(ids_of(table.room_in_stream_order("!b:example.org")) ==
                        room_ids_by_full_walk(table, "!b:example.org"));
                REQUIRE(ids_of(table.room_in_stream_order("!a:example.org")) ==
                        std::vector<std::string>{"$a1", "$a-outlier", "$a2", "$a2b", "$a3", "$a0"});
            }
            THEN("a room that holds no rows yields none")
            {
                REQUIRE(table.room_in_stream_order("!none:example.org").empty());
            }
        }

        WHEN("rows are erased, modified into another room and cleared")
        {
            auto const removed = table.erase_if([](PersistentEvent const& row) {
                return row.event_id == "$a2" || row.event_id == "$b-rejected";
            });
            table.modify(table.find("$a1"), [](PersistentEvent& row) {
                row.room_id = "!b:example.org";
            });

            THEN("the room index still equals a whole-table walk for every room")
            {
                REQUIRE(removed == 2U);
                for (auto const room : {"!a:example.org", "!b:example.org"})
                {
                    REQUIRE(ids_of(table.room_in_stream_order(room)) == room_ids_by_full_walk(table, room));
                }
                REQUIRE(ids_of(table.room_in_stream_order("!b:example.org")) == std::vector<std::string>{"$a1", "$b1"});
                table.clear();
                REQUIRE(table.room_in_stream_order("!a:example.org").empty());
            }
        }
    }

    GIVEN("rows added in bulk to a table that already holds rows of the same rooms")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$a5", 50U, "!a:example.org")));
        auto batch = std::vector<PersistentEvent>{};
        batch.push_back(make_event("$a9", 90U, "!a:example.org"));
        batch.push_back(make_event("$a1", 10U, "!a:example.org"));
        batch.push_back(make_event("$c1", 15U, "!c:example.org"));
        batch.push_back(make_event("$a1b", 10U, "!a:example.org"));

        WHEN("insert_all merges them")
        {
            REQUIRE(table.insert_all(std::move(batch)) == 4U);

            THEN("each room's index equals a whole-table walk, equal orderings in the order added")
            {
                REQUIRE(ids_of(table.room_in_stream_order("!a:example.org")) ==
                        room_ids_by_full_walk(table, "!a:example.org"));
                REQUIRE(ids_of(table.room_in_stream_order("!a:example.org")) ==
                        std::vector<std::string>{"$a1", "$a1b", "$a5", "$a9"});
                REQUIRE(ids_of(table.room_in_stream_order("!c:example.org")) == std::vector<std::string>{"$c1"});
            }
        }
    }
}

SCENARIO("An event table lists the children of an event without scanning its rows",
         "[database][event-table][relations]")
{
    GIVEN("a parent with a thread reply, an edit and an unrelated event")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$parent", 1U)));
        REQUIRE(table.insert(make_related_event("$reply", 2U, "$parent", "m.thread")));
        REQUIRE(table.insert(make_related_event("$edit", 3U, "$parent", "m.replace")));
        // The unrelated event has no relation, so it must never appear as a child of anything.
        REQUIRE(table.insert(make_event("$other", 4U)));

        WHEN("the children of the parent are visited")
        {
            THEN("each is listed with its kind, newest listed first, and nothing else is")
            {
                REQUIRE(children_of(table, "$parent") ==
                        std::vector<std::string>{"$edit:" + replace_kind, "$reply:" + thread_kind});
                REQUIRE(table.relation_child_count("$parent") == 2U);
                REQUIRE(table.relation_child_count("$parent", RelationKind::thread) == 1U);
                REQUIRE(children_of(table, "$other").empty());
            }
        }

        WHEN("the walk is capped below the number of children")
        {
            // A third thread reply is added so the cap of one is below the number of thread children.
            auto walk = EventTable::RelationWalk{};
            auto visited = std::size_t{0U};
            REQUIRE(table.insert(make_related_event("$reply2", 5U, "$parent", "m.thread")));
            walk = table.for_each_relation_child_newest_first(
                "$parent", RelationKind::thread,
                [&visited](PersistentEvent const&) {
                    ++visited;
                },
                1U);

            THEN("only the cap is visited and the walk says it was cut short")
            {
                REQUIRE(visited == 1U);
                REQUIRE(walk.examined == 1U);
                REQUIRE(walk.truncated);
            }
        }

        WHEN("a child is redacted, so its JSON no longer carries the relation")
        {
            // Redaction strips `m.relates_to` from the stored JSON. The index is built from that JSON, so the edit
            // has to drop out of the list.
            table.modify(table.find("$edit"), [](PersistentEvent& row) {
                row.json = R"({"type":"m.room.message","content":{}})";
            });

            THEN("it is no longer a child, and the other child is")
            {
                REQUIRE(children_of(table, "$parent") == std::vector<std::string>{"$reply:" + thread_kind});
            }
        }

        WHEN("a child's status changes")
        {
            table.modify(table.find("$reply"), [](PersistentEvent& row) {
                // Status is not part of the relation, so the index leaves the row listed and the caller decides
                // what to do with a rejected child.
                row.status = "rejected";
            });

            THEN("it is still listed, for the reader to judge by status")
            {
                REQUIRE(table.relation_child_count("$parent") == 2U);
            }
        }

        WHEN("an earlier row is erased")
        {
            // Erasing the first row shifts the later rows down, so any position the index held for them would now
            // be wrong.
            REQUIRE(table.erase_if([](PersistentEvent const& row) {
                return row.event_id == "$parent";
            }) == 1U);

            THEN("the surviving children are still found at their new positions")
            {
                REQUIRE(children_of(table, "$parent") ==
                        std::vector<std::string>{"$edit:" + replace_kind, "$reply:" + thread_kind});
                REQUIRE(table.find("$edit")->event_id == "$edit");
            }
        }

        WHEN("the table is cleared")
        {
            table.clear();

            THEN("it lists no children")
            {
                REQUIRE(table.relation_child_count("$parent") == 0U);
            }
        }
    }

    // Hydration loads the store through insert_all rather than insert, which must index relations the same way.
    GIVEN("events added in one batch, as at hydration")
    {
        auto table = EventTable{};
        auto batch = std::vector<PersistentEvent>{};
        batch.push_back(make_event("$parent", 1U));
        batch.push_back(make_related_event("$reply", 2U, "$parent", "m.thread"));
        batch.push_back(make_related_event("$ref", 3U, "$parent", "m.reference"));
        batch.push_back(make_related_event("$react", 4U, "$parent", "m.annotation"));
        batch.push_back(make_related_event("$odd", 5U, "$parent", "org.example.custom"));
        REQUIRE(table.insert_all(std::move(batch)) == 5U);

        WHEN("the children of the parent are visited")
        {
            THEN("each aggregated kind has its own list, and annotations and other types share one")
            {
                REQUIRE(children_of(table, "$parent") ==
                        std::vector<std::string>{"$reply:" + thread_kind, "$ref:" + reference_kind,
                                                 "$odd:" + other_kind, "$react:" + other_kind});
                REQUIRE(table.relation_child_count("$parent") == 4U);
                REQUIRE(table.relation_child_count("$parent", RelationKind::other) == 2U);
            }
        }
    }

    // The edit is inserted before ten replies, so an edit walk limited by the cap must not be crowded out by the
    // thread replies.
    GIVEN("a thread with more replies than a window holds, and one edit")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$parent", 1U)));
        REQUIRE(table.insert(make_related_event("$edit", 2U, "$parent", "m.replace")));
        for (auto index = std::uint64_t{0U}; index < 10U; ++index)
        {
            REQUIRE(table.insert(make_related_event("$r" + std::to_string(index), 10U + index, "$parent", "m.thread")));
        }

        WHEN("the edits are walked under a cap smaller than the thread")
        {
            auto const seen = children_of(table, "$parent", 3U);

            THEN("the edit is found, however many thread replies follow it")
            {
                REQUIRE(seen.front() == "$edit:" + replace_kind);
                REQUIRE(seen.size() == 4U);
            }
        }
    }

    // An empty target and a 300-byte target are both unusable as an index key.
    GIVEN("an event whose relation names no usable target")
    {
        auto table = EventTable{};
        auto empty_target = make_related_event("$empty", 1U, "", "m.thread");
        auto long_target = make_related_event("$long", 2U, std::string(300U, 'a'), "m.thread");

        WHEN("they are stored")
        {
            REQUIRE(table.insert(std::move(empty_target)));
            REQUIRE(table.insert(std::move(long_target)));

            THEN("neither is indexed, so a client cannot grow the index with junk keys")
            {
                REQUIRE(table.relation_child_count("") == 0U);
                REQUIRE(table.relation_child_count(std::string(300U, 'a')) == 0U);
            }
        }
    }
}

SCENARIO("The relations of an event are kept in stream order and read from a position on",
         "[database][event-table][relations][adr-0990]")
{
    // Hydration gives the rows in no order, and an event can commit after a newer one.
    GIVEN("replies and edits that were added out of order, in a batch and one by one")
    {
        auto table = EventTable{};
        auto batch = std::vector<PersistentEvent>{};
        batch.push_back(make_related_event("$t40", 40U, "$parent", "m.thread"));
        batch.push_back(make_related_event("$e30", 30U, "$parent", "m.replace"));
        batch.push_back(make_related_event("$t10", 10U, "$parent", "m.thread"));
        batch.push_back(make_event("$gone", 5U));
        auto const added = table.insert_all(std::move(batch));
        REQUIRE(added == 4U);
        REQUIRE(table.insert(make_related_event("$t50", 50U, "$parent", "m.thread")));
        REQUIRE(table.insert(make_related_event("$t20", 20U, "$parent", "m.thread")));
        REQUIRE(table.erase_if([](PersistentEvent const& row) {
            return row.event_id == "$gone";
        }) == 1U);

        auto const read = [&table](std::optional<RelationKind> kind, bool oldest_first,
                                   std::optional<std::uint64_t> from) {
            auto ids = std::vector<std::string>{};
            auto rows = table.relation_children("$parent", kind, oldest_first, from);
            while (auto const* const row = rows.next())
            {
                ids.push_back(row->event_id);
            }
            return ids;
        };
        using Ids = std::vector<std::string>;

        THEN("every kind is read as one sequence, in both directions")
        {
            REQUIRE(read(std::nullopt, true, std::nullopt) == Ids{"$t10", "$t20", "$e30", "$t40", "$t50"});
            REQUIRE(read(std::nullopt, false, std::nullopt) == Ids{"$t50", "$t40", "$e30", "$t20", "$t10"});
        }

        THEN("a position is included, and one that no row has starts at the next row")
        {
            REQUIRE(read(std::nullopt, true, 30U) == Ids{"$e30", "$t40", "$t50"});
            REQUIRE(read(std::nullopt, false, 30U) == Ids{"$e30", "$t20", "$t10"});
            REQUIRE(read(std::nullopt, true, 31U) == Ids{"$t40", "$t50"});
            REQUIRE(read(std::nullopt, false, 29U) == Ids{"$t20", "$t10"});
            REQUIRE(read(std::nullopt, true, 51U).empty());
            REQUIRE(read(std::nullopt, false, 9U).empty());
        }

        THEN("one kind is read alone, and the newest-first walk has the same order")
        {
            REQUIRE(read(RelationKind::thread, true, std::nullopt) == Ids{"$t10", "$t20", "$t40", "$t50"});
            REQUIRE(read(RelationKind::reference, true, std::nullopt).empty());
            REQUIRE(children_of(table, "$parent") == Ids{"$e30:" + replace_kind, "$t50:" + thread_kind,
                                                         "$t40:" + thread_kind, "$t20:" + thread_kind,
                                                         "$t10:" + thread_kind});
            REQUIRE(table.relation_children("$unknown", std::nullopt, true, std::nullopt).next() == nullptr);
        }
    }
}

// Anybody can react to any event, so reactions alone must not make the server look for aggregations of it (ADR-0990).
SCENARIO("Only relations of an aggregated kind count as aggregated children",
         "[database][event-table][relations][security][adr-0990]")
{
    GIVEN("a message with a reaction and a relation of an unknown type")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$parent", 1U)));
        REQUIRE_FALSE(table.has_aggregated_children("$parent"));
        REQUIRE(table.insert(make_related_event("$react", 2U, "$parent", "m.annotation")));
        REQUIRE(table.insert(make_related_event("$odd", 3U, "$parent", "org.example.custom")));

        THEN("both are listed, and neither is an aggregated child")
        {
            REQUIRE(table.relation_child_count("$parent") == 2U);
            REQUIRE_FALSE(table.has_aggregated_children("$parent"));
        }

        for (auto const* const rel_type : {"m.replace", "m.thread", "m.reference"})
        {
            WHEN(std::string{"an event relates to it by "} + rel_type)
            {
                REQUIRE(table.insert(make_related_event("$child", 4U, "$parent", rel_type)));

                THEN("the message has an aggregated child until that event loses its relation")
                {
                    REQUIRE(table.has_aggregated_children("$parent"));
                    table.modify(table.find("$child"), [](PersistentEvent& row) {
                        row.json = R"({"type":"m.room.message","content":{}})";
                    });
                    REQUIRE_FALSE(table.has_aggregated_children("$parent"));
                }
            }
        }
    }
}

// The server gives each event a stream ordering of its own, but the table does not depend on it: rows with an equal one
// keep the order in which they were added, whatever kinds they have (ADR-0990).
SCENARIO("Relations with an equal stream ordering are read in the order they were added",
         "[database][event-table][relations][adr-0990]")
{
    GIVEN("a reply, an edit and a second reply with one stream ordering, added in that order")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_related_event("$first", 10U, "$parent", "m.thread")));
        REQUIRE(table.insert(make_related_event("$second", 10U, "$parent", "m.replace")));
        REQUIRE(table.insert(make_related_event("$third", 10U, "$parent", "m.thread")));

        using Ids = std::vector<std::string>;
        auto const read = [&table](bool oldest_first, std::optional<std::uint64_t> from) {
            auto ids = Ids{};
            auto rows = table.relation_children("$parent", std::nullopt, oldest_first, from);
            while (auto const* const row = rows.next())
            {
                ids.push_back(row->event_id);
            }
            return ids;
        };

        THEN("the kinds are merged in that order, and newest first in the reverse of it")
        {
            REQUIRE(read(true, std::nullopt) == Ids{"$first", "$second", "$third"});
            REQUIRE(read(false, std::nullopt) == Ids{"$third", "$second", "$first"});
            REQUIRE(read(true, 10U) == Ids{"$first", "$second", "$third"});
            REQUIRE(read(false, 10U) == Ids{"$third", "$second", "$first"});
        }

        WHEN("the first one loses its relation and gets it back")
        {
            auto const json = table.find("$first")->json;
            table.modify(table.find("$first"), [](PersistentEvent& row) {
                row.json = R"({"type":"m.room.message","content":{}})";
            });
            REQUIRE(read(true, std::nullopt) == Ids{"$second", "$third"});
            table.modify(table.find("$first"), [&json](PersistentEvent& row) {
                row.json = json;
            });

            THEN("it is back in its place")
            {
                REQUIRE(read(true, std::nullopt) == Ids{"$first", "$second", "$third"});
                REQUIRE(read(false, std::nullopt) == Ids{"$third", "$second", "$first"});
            }
        }
    }
}

// A tag is absent when libsodium fails. A filter must then take no event, and not every one (ADR-0990).
SCENARIO("A relation tag that could not be made matches no filter", "[database][event-table][relations][security]")
{
    using merovingian::database::relation_tag_matches;
    using merovingian::database::relation_text_tag;
    using merovingian::database::RelationTag;

    GIVEN("the tags of two texts, and one that could not be made")
    {
        auto const thread = relation_text_tag("m.thread");
        auto const reference = relation_text_tag("m.reference");
        auto const absent = RelationTag{};
        REQUIRE(thread.has_value());

        THEN("a filter takes the event with its own text only")
        {
            REQUIRE(relation_tag_matches(thread, relation_text_tag("m.thread")));
            REQUIRE_FALSE(relation_tag_matches(reference, thread));
        }

        THEN("an absent tag matches on neither side, nor when both are absent")
        {
            REQUIRE_FALSE(relation_tag_matches(absent, thread));
            REQUIRE_FALSE(relation_tag_matches(thread, absent));
            REQUIRE_FALSE(relation_tag_matches(absent, absent));
        }
    }
}

// /relations and /threads choose their events by this, so it must follow every change of the table (ADR-0990).
SCENARIO("An event table tells how a row relates to another without a parse", "[database][event-table][relations]")
{
    using merovingian::database::relation_text_tag;

    GIVEN("a message, a reaction to it, a reply without a rel_type, and a thread reply")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$parent", 1U)));
        REQUIRE(table.insert(make_related_event("$react", 2U, "$parent", "m.annotation")));
        auto untyped = make_event("$untyped", 3U);
        untyped.json = R"({"type":"m.room.message","content":{"m.relates_to":{"event_id":"$parent"}}})";
        REQUIRE(table.insert(untyped));
        REQUIRE(table.insert(make_related_event("$reply", 4U, "$parent", "m.thread")));

        THEN("each row has the target, the kind and the tags that its JSON gives it")
        {
            REQUIRE(table.relation_of("$parent") == nullptr);
            REQUIRE(table.relation_of("$unknown") == nullptr);
            auto const message = relation_text_tag("m.room.message");
            REQUIRE(*table.relation_of("$react") ==
                    merovingian::database::RowRelation{"$parent", RelationKind::other,
                                                       relation_text_tag("m.annotation"), message});
            REQUIRE(*table.relation_of("$untyped") ==
                    merovingian::database::RowRelation{"$parent", RelationKind::other, relation_text_tag(""), message});
            REQUIRE(table.relation_of("$reply")->kind == RelationKind::thread);
        }

        WHEN("an earlier row is erased, so the others move")
        {
            REQUIRE(table.erase_if([](PersistentEvent const& row) {
                return row.event_id == "$react";
            }) == 1U);

            THEN("each row left has its own relation, and the erased one has none")
            {
                REQUIRE(table.relation_of("$react") == nullptr);
                REQUIRE(table.relation_of("$parent") == nullptr);
                REQUIRE(table.relation_of("$untyped")->rel_type_tag == relation_text_tag(""));
                REQUIRE(table.relation_of("$reply")->kind == RelationKind::thread);
            }
        }

        WHEN("a row is redacted, and another is given a new target")
        {
            table.modify(table.find("$react"), [](PersistentEvent& row) {
                row.json = R"({"type":"m.reaction","content":{}})";
            });
            table.modify(table.find("$reply"), [](PersistentEvent& row) {
                row.json = make_related_event("$reply", 4U, "$untyped", "m.reference").json;
            });

            THEN("the first has no relation any more, and the second the new one")
            {
                REQUIRE(table.relation_of("$react") == nullptr);
                REQUIRE(table.relation_of("$reply")->target == "$untyped");
                REQUIRE(table.relation_of("$reply")->kind == RelationKind::reference);
            }
        }

        WHEN("the table is cleared")
        {
            table.clear();

            THEN("no row has a relation")
            {
                REQUIRE(table.relation_of("$reply") == nullptr);
            }
        }
    }
}

SCENARIO("An event table walks one room's rows at or below a stream ordering", "[database][event-table][room-stream]")
{
    GIVEN("a room with rows sharing an ordering and another room")
    {
        auto table = EventTable{};
        REQUIRE(table.insert(make_event("$a3", 30U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$a1", 10U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$a2", 20U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$a2b", 20U, "!a:example.org")));
        REQUIRE(table.insert(make_event("$b1", 15U, "!b:example.org")));

        WHEN("it is read up to several limits")
        {
            THEN("the rows at or below the limit come in stream order, equal orderings in the order added")
            {
                REQUIRE(ids_of(table.room_in_stream_order_up_to("!a:example.org", 20U)) ==
                        std::vector<std::string>{"$a1", "$a2", "$a2b"});
                REQUIRE(ids_of(table.room_in_stream_order_up_to("!a:example.org", 19U)) ==
                        std::vector<std::string>{"$a1"});
                REQUIRE(ids_of(table.room_in_stream_order_up_to("!a:example.org", 9U)).empty());
                REQUIRE(ids_of(table.room_in_stream_order_up_to("!a:example.org", UINT64_MAX)) ==
                        ids_of(table.room_in_stream_order("!a:example.org")));
                REQUIRE(ids_of(table.room_in_stream_order_up_to("!none:example.org", UINT64_MAX)).empty());
            }
        }
    }
}
