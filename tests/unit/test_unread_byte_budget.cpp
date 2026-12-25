// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Run-3 finding C05 (ADR-0655): one unread count of one room parses at most max_unread_bytes_parsed bytes of event
// JSON, the events it classifies and the parents it follows, so a member who posts large events cannot make every other
// member's /sync parse a thousand of them. Under the budget the counts are exact.
//
// Spec: client-server-api.md, "Marking notifications as read": notifications after the read receipt are unread.

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/ReadMarkers.hpp"
#include "merovingian/sync/SlidingSyncRoomBuilder.hpp"
#include "merovingian/sync/UnreadEventClassifier.hpp"
#include "merovingian/sync/UnreadEventOutcome.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace
{

namespace db = merovingian::database;
namespace sync = merovingian::sync;

constexpr auto room = std::string_view{"!room:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto bob = std::string_view{"@bob:example.org"};
// sync::max_unread_bytes_parsed, named here as a number so that a change to it is a change to this test.
constexpr auto byte_budget = std::size_t{524288U};

class EveryMessageNotifies final : public sync::UnreadEventClassifier
{
public:
    [[nodiscard]] auto counted_after(std::string_view /*room_id*/, std::uint64_t /*floor*/,
                                     merovingian::sync::EventReadBudget& /*reads*/)
        -> std::optional<std::uint64_t> override
    {
        return 0U;
    }

    [[nodiscard]] auto classify(std::string_view /*room_id*/, merovingian::canonicaljson::Value const& /*event*/,
                                merovingian::sync::EventReadBudget& /*reads*/)
        -> sync::UnreadEventOutcome override
    {
        return {true, false};
    }

    [[nodiscard]] auto visible(db::PersistentEvent const& /*event*/, merovingian::sync::EventReadBudget& /*reads*/)
        -> bool override
    {
        return true;
    }
};

// A message of bob's whose JSON is exactly `size` bytes.
[[nodiscard]] auto message_of_size(std::size_t size, std::string_view relation = {}) -> std::string
{
    auto const head = std::string{R"({"type":"m.room.message","sender":"@bob:example.org","content":{)"} +
                      std::string{relation} + R"("body":")";
    auto const tail = std::string{R"("}})"};
    REQUIRE(size > head.size() + tail.size());
    return head + std::string(size - head.size() - tail.size(), 'x') + tail;
}

auto add_event(db::PersistentStore& store, std::string const& event_id, std::string json, std::uint64_t ordering)
    -> void
{
    store.events.push_back({event_id, std::string{room}, std::string{bob}, std::move(json), 1U, ordering, {}, {}, {}});
}

} // namespace

SCENARIO("an unread count parses a bounded number of bytes", "[sync][unread][c05][security]")
{
    GIVEN("two hundred nearly maximum-size messages the reader has not read")
    {
        auto store = db::PersistentStore{};
        for (auto ordering = std::uint64_t{1U}; ordering <= 200U; ++ordering)
        {
            add_event(store, "$big" + std::to_string(ordering), message_of_size(60000U), ordering);
        }

        WHEN("the room is counted")
        {
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, sync::ReadMarkers{}, classifier);

            THEN("only as many of the newest as fit the byte budget are counted")
            {
                REQUIRE(counts.total().notification_count == byte_budget / 60000U);
            }
        }
    }

    GIVEN("exactly as many 1 KiB messages as the byte budget holds")
    {
        auto store = db::PersistentStore{};
        auto const fits = byte_budget / 1024U;
        for (auto ordering = std::uint64_t{1U}; ordering <= fits; ++ordering)
        {
            add_event(store, "$k" + std::to_string(ordering), message_of_size(1024U), ordering);
        }

        WHEN("the room is counted")
        {
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, sync::ReadMarkers{}, classifier);

            THEN("every message is counted")
            {
                REQUIRE(counts.total().notification_count == fits);
            }
        }

        WHEN("one more message arrives")
        {
            add_event(store, "$over", message_of_size(1024U), fits + 1U);
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, sync::ReadMarkers{}, classifier);

            THEN("the count is the budget's worth, a lower bound")
            {
                REQUIRE(counts.total().notification_count == fits);
            }
        }
    }

    GIVEN("three hundred ordinary small messages")
    {
        auto store = db::PersistentStore{};
        for (auto ordering = std::uint64_t{1U}; ordering <= 300U; ++ordering)
        {
            add_event(store, "$s" + std::to_string(ordering), message_of_size(200U), ordering);
        }

        WHEN("the room is counted")
        {
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, sync::ReadMarkers{}, classifier);

            THEN("the count is exact")
            {
                REQUIRE(counts.total().notification_count == 300U);
            }
        }
    }
}

SCENARIO("following a relation to a large parent spends the byte budget", "[sync][unread][c05][security]")
{
    GIVEN("a large parent that belongs to a thread, and an event that references it")
    {
        auto store = db::PersistentStore{};
        add_event(store, "$parent",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.thread","event_id":"$root"},)"), 1U);
        auto const child_json =
            std::string{R"({"type":"m.room.message","sender":"@bob:example.org","content":{"body":"c",)"
                        R"("m.relates_to":{"rel_type":"m.reference","event_id":"$parent"}}})"};
        auto const parsed = merovingian::canonicaljson::parse_lossless(child_json);
        REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
        auto const& child = std::get<merovingian::canonicaljson::Object>(parsed.value.storage());

        WHEN("the thread is looked up with room for the parent")
        {
            auto budget = sync::EventReadBudget{100000U};
            auto const thread = sync::event_thread_id(store, child, budget);

            THEN("the parent is parsed and charged")
            {
                REQUIRE(thread == "$root");
                REQUIRE(budget.bytes_spent() >= store.events.find("$parent")->json.size());
                REQUIRE_FALSE(budget.refused());
            }
            THEN("a second event with the same parent finds the thread without another parse of it")
            {
                auto const spent = budget.bytes_spent();
                REQUIRE(sync::event_thread_id(store, child, budget) == "$root");
                REQUIRE(budget.bytes_spent() - spent < 100U);
            }
        }

        WHEN("the thread is looked up with too little budget left for the parent")
        {
            auto budget = sync::EventReadBudget{40000U};
            auto const thread = sync::event_thread_id(store, child, budget);

            THEN("the parent is not parsed and the thread is not known, rather than the main timeline")
            {
                REQUIRE_FALSE(thread.has_value());
                REQUIRE(budget.refused());
                REQUIRE(budget.bytes_spent() < 100U);
            }
        }

        WHEN("the thread is looked up without a budget")
        {
            THEN("the lookup is unchanged")
            {
                REQUIRE(sync::event_thread_id(store, child) == "$root");
            }
        }
    }
}

namespace
{

// Alice's own message of exactly `size` bytes, in the thread of `root`.
auto add_own_thread_message(db::PersistentStore& store, std::string const& event_id, std::string const& root,
                            std::size_t size, std::uint64_t ordering) -> void
{
    auto const relation = R"("m.relates_to":{"rel_type":"m.thread","event_id":")" + root + R"("},)";
    store.events.push_back(
        {event_id, std::string{room}, std::string{alice}, message_of_size(size, relation), 1U, ordering, {}, {}, {}});
}

} // namespace

// Audit finding resource-exhaustion.sync.read-marker-walk-has-no-byte-budget (ADR-0904). Spec: client-server-api.md,
// "Marking notifications as read": sending an event reads its thread up to itself.
SCENARIO("the read-marker walk parses a bounded number of bytes", "[sync][unread][read-markers][security]")
{
    GIVEN("two hundred nearly maximum-size messages of the reader, each in a thread of its own")
    {
        auto store = db::PersistentStore{};
        for (auto ordering = std::uint64_t{1U}; ordering <= 200U; ++ordering)
        {
            add_own_thread_message(store, "$own" + std::to_string(ordering), "$root" + std::to_string(ordering), 60000U,
                                   ordering);
        }

        WHEN("the reader's markers are read")
        {
            auto const markers = sync::read_markers_for(store, room, alice);

            THEN("only as many of the newest messages as fit the byte budget were parsed")
            {
                REQUIRE(markers.threads.size() <= byte_budget / 60000U);
                REQUIRE(markers.threads.at("$root200") == 200U);
            }
        }
    }

    GIVEN("a message of bob's that the reader's own message reads, below more of the reader's than the budget holds")
    {
        auto store = db::PersistentStore{};
        add_event(store, "$unseen", message_of_size(300U), 1U);
        // Reads the main timeline up to itself, so bob's message is read.
        store.events.push_back(
            {"$own-main", std::string{room}, std::string{alice}, message_of_size(300U), 1U, 2U, {}, {}, {}});
        for (auto ordering = std::uint64_t{3U}; ordering <= 52U; ++ordering)
        {
            add_own_thread_message(store, "$own" + std::to_string(ordering), "$root" + std::to_string(ordering), 60000U,
                                   ordering);
        }
        add_event(store, "$new", message_of_size(300U), 53U);

        WHEN("the room is counted from those markers")
        {
            auto classifier = EveryMessageNotifies{};
            auto const markers = sync::read_markers_for(store, room, alice);
            auto const counts = sync::count_unread_by_thread(store, room, alice, markers, classifier);

            THEN("only bob's new message is unread: the count never exceeds the true one")
            {
                REQUIRE(counts.total().notification_count == 1U);
            }
        }
    }
}

// Audit finding resource-exhaustion.sync.read-marker-walk-has-no-byte-budget (ADR-0904). Spec: client-server-api.md,
// "Threaded read receipts": an event is in a thread through its parents, at most 3 hops away.
SCENARIO("an unread count stops at an event whose thread it cannot afford to find", "[sync][unread][security]")
{
    GIVEN("a reply in a thread the reader has read, below unread messages that leave no room for its large parent")
    {
        auto store = db::PersistentStore{};
        add_event(store, "$parent",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.thread","event_id":"$root"},)"), 1U);
        add_event(store, "$reply",
                  message_of_size(300U, R"("m.relates_to":{"rel_type":"m.reference","event_id":"$parent"},)"), 2U);
        for (auto ordering = std::uint64_t{3U}; ordering <= 10U; ++ordering)
        {
            add_event(store, "$big" + std::to_string(ordering), message_of_size(60000U), ordering);
        }
        auto markers = sync::ReadMarkers{};
        markers.threads["$root"] = 2U;

        WHEN("the room is counted")
        {
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, markers, classifier);

            THEN("the read reply is not counted as an unread message of the main timeline")
            {
                REQUIRE(counts.total().notification_count == 8U);
            }
        }
    }

    GIVEN("three large messages, each relating to the one before and the first to a thread, and 300 small replies")
    {
        auto store = db::PersistentStore{};
        add_event(store, "$p1",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.thread","event_id":"$root"},)"), 1U);
        add_event(store, "$p2",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.reference","event_id":"$p1"},)"), 2U);
        add_event(store, "$p3",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.reference","event_id":"$p2"},)"), 3U);
        for (auto ordering = std::uint64_t{4U}; ordering < 304U; ++ordering)
        {
            add_event(store, "$reply" + std::to_string(ordering),
                      message_of_size(300U, R"("m.relates_to":{"rel_type":"m.annotation","event_id":"$p3"},)"),
                      ordering);
        }

        WHEN("the room is counted")
        {
            auto classifier = EveryMessageNotifies{};
            auto const counts = sync::count_unread_by_thread(store, room, alice, sync::ReadMarkers{}, classifier);

            THEN("every message is counted in its thread, because each parent is parsed once")
            {
                REQUIRE(counts.threads.size() == 1U);
                REQUIRE(counts.threads.at("$root").notification_count == 303U);
            }
        }
    }
}

SCENARIO("a thousand replies to one large parent parse it once", "[sync][unread][read-markers][security]")
{
    GIVEN("three large messages related in a chain, and 900 small replies of the reader to the last one")
    {
        auto store = db::PersistentStore{};
        add_event(store, "$p1",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.thread","event_id":"$root"},)"), 1U);
        add_event(store, "$p2",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.reference","event_id":"$p1"},)"), 2U);
        add_event(store, "$p3",
                  message_of_size(60000U, R"("m.relates_to":{"rel_type":"m.reference","event_id":"$p2"},)"), 3U);
        for (auto ordering = std::uint64_t{4U}; ordering < 904U; ++ordering)
        {
            store.events.push_back(
                {"$reply" + std::to_string(ordering),
                 std::string{room},
                 std::string{alice},
                 message_of_size(300U, R"("m.relates_to":{"rel_type":"m.annotation","event_id":"$p3"},)"),
                 1U,
                 ordering,
                 {},
                 {},
                 {}});
        }

        WHEN("the reader's markers are read")
        {
            auto budget = sync::EventReadBudget{};
            auto const markers = sync::read_markers_for(store, room, alice, budget);

            THEN("every reply was read, for the bytes of the replies and one parse of each parent")
            {
                REQUIRE(markers.threads.size() == 1U);
                REQUIRE(markers.threads.at("$root") == 903U);
                REQUIRE(markers.incomplete_up_to == 0U);
                REQUIRE(budget.bytes_spent() >= 900U * 300U + 3U * 60000U);
                REQUIRE(budget.bytes_spent() <= byte_budget);
            }
        }
    }
}

// The invariant: the work of one request is bounded, however many rooms it reads, and a
// budget only ever lowers a count (ADR-0655, ADR-0904).
SCENARIO("the unread reads of one request share one byte budget", "[sync][unread][security]")
{
    // As numbers, so a change to the constants is a change to this test: 12 MiB, and 4 KiB for each of the 61 rooms.
    constexpr auto request_bytes = ((std::size_t{12U} * 1024U) + (std::size_t{61U} * 4U)) * 1024U;

    GIVEN("sixty rooms with ten large unread messages each, and then a room with three ordinary ones")
    {
        auto store = db::PersistentStore{};
        auto ordering = std::uint64_t{0U};
        auto const add_in = [&](std::string const& room_id, std::size_t size) {
            ++ordering;
            store.events.push_back({"$e" + std::to_string(ordering),
                                    room_id,
                                    std::string{bob},
                                    message_of_size(size),
                                    1U,
                                    ordering,
                                    {},
                                    {},
                                    {}});
        };
        auto const large_room = [](std::size_t number) {
            return "!large" + std::to_string(number) + ":example.org";
        };
        for (auto number = std::size_t{0U}; number < 60U; ++number)
        {
            for (auto message = 0; message < 10; ++message)
            {
                add_in(large_room(number), 60000U);
            }
        }
        for (auto message = 0; message < 3; ++message)
        {
            add_in("!small:example.org", 900U);
        }

        WHEN("one request counts every room")
        {
            auto budget = sync::EventReadBudget{};
            auto classifier = EveryMessageNotifies{};
            auto const count_in = [&](std::string const& room_id) {
                auto const markers = sync::read_markers_for(store, room_id, alice, budget);
                return sync::count_unread_by_thread(store, room_id, alice, markers, classifier, budget)
                    .total()
                    .notification_count;
            };
            auto const first = count_in(large_room(0U));
            for (auto number = std::size_t{1U}; number < 60U; ++number)
            {
                REQUIRE(count_in(large_room(number)) <= first);
            }
            auto const small = count_in("!small:example.org");

            THEN("no more than the request's bytes are parsed, and the first room has its full share")
            {
                REQUIRE(budget.bytes_spent() <= request_bytes);
                // Eight messages of 60000 bytes fit the limit of one room, far below that of the request.
                REQUIRE(first == byte_budget / 60000U);
            }
            THEN("the room with a few ordinary messages still has its exact count")
            {
                REQUIRE(small == 3U);
            }
        }
    }

    // ADR-0943: a client may mark a room as read for the thread `main` only.
    GIVEN("thirty rooms of a megabyte each, read with receipts for the main timeline, and then a room with a message")
    {
        auto store = db::PersistentStore{};
        auto ordering = std::uint64_t{0U};
        auto const add_in = [&](std::string const& room_id, std::size_t size) {
            ++ordering;
            store.events.push_back({"$e" + std::to_string(ordering),
                                    room_id,
                                    std::string{bob},
                                    message_of_size(size),
                                    1U,
                                    ordering,
                                    {},
                                    {},
                                    {}});
        };
        auto const read_room = [](int number) {
            return "!read" + std::to_string(number) + ":example.org";
        };
        for (auto number = 0; number < 30; ++number)
        {
            for (auto message = 0; message < 17; ++message)
            {
                add_in(read_room(number), 60000U);
            }
        }
        // The receipt is at the newest event of the thirty rooms. The message in !last comes after it.
        auto markers = sync::ReadMarkers{};
        markers.threads.emplace(std::string{sync::main_thread_id}, ordering);
        add_in("!last:example.org", 60000U);

        WHEN("one request counts every room")
        {
            auto budget = sync::EventReadBudget{};
            auto classifier = EveryMessageNotifies{};
            auto const count_in = [&](std::string const& room_id) {
                return sync::count_unread_by_thread(store, room_id, alice, markers, classifier, budget)
                    .total()
                    .notification_count;
            };
            auto in_read_rooms = std::uint64_t{0U};
            for (auto number = 0; number < 30; ++number)
            {
                in_read_rooms += count_in(read_room(number));
            }

            THEN("the read rooms count nothing and leave enough for the unread message in the last one")
            {
                REQUIRE(in_read_rooms == 0U);
                REQUIRE(count_in("!last:example.org") == 1U);
            }
        }
    }

    GIVEN("a room where the reader answered in the main timeline and in a thread, with unread messages in both")
    {
        auto store = db::PersistentStore{};
        auto const in_thread = std::string{R"("m.relates_to":{"rel_type":"m.thread","event_id":"$m1"},)"};
        auto const on_reply = std::string{R"("m.relates_to":{"rel_type":"m.annotation","event_id":"$t3"},)"};
        auto const add_own = [&](std::string const& event_id, std::string const& relation, std::uint64_t ordering) {
            store.events.push_back({event_id,
                                    std::string{room},
                                    std::string{alice},
                                    message_of_size(300U, relation),
                                    1U,
                                    ordering,
                                    {},
                                    {},
                                    {}});
        };
        add_event(store, "$m1", message_of_size(300U), 1U);
        add_event(store, "$m2", message_of_size(300U), 2U);
        add_event(store, "$t3", message_of_size(300U, in_thread), 3U);
        add_event(store, "$r4", message_of_size(300U, on_reply), 4U);
        add_own("$own-thread5", on_reply, 5U);
        add_event(store, "$t6", message_of_size(300U, in_thread), 6U);
        add_own("$own-main7", {}, 7U);
        add_event(store, "$r8", message_of_size(300U, on_reply), 8U);
        add_event(store, "$m9", message_of_size(300U), 9U);

        WHEN("it is counted with every byte and row budget from nothing to more than enough")
        {
            auto const count_with = [&](std::size_t bytes, std::size_t rows) {
                auto budget = sync::EventReadBudget{bytes, rows};
                auto classifier = EveryMessageNotifies{};
                auto const markers = sync::read_markers_for(store, room, alice, budget);
                return sync::count_unread_by_thread(store, room, alice, markers, classifier, budget);
            };
            auto const exact = count_with(std::size_t{1024U} * 1024U, 1000U);

            THEN("the full budget counts $t6 and $r8 in the thread, and $m9 in the main timeline")
            {
                REQUIRE(exact.threads.size() == 2U);
                REQUIRE(exact.threads.at("$m1").notification_count == 2U);
                REQUIRE(exact.threads.at("main").notification_count == 1U);
            }
            THEN("a smaller budget never counts more in any thread")
            {
                // Steps smaller than one event, so that a budget also runs out between any two events.
                for (auto bytes = std::size_t{0U}; bytes <= 8000U; bytes += 50U)
                {
                    for (auto rows = std::size_t{0U}; rows <= 20U; ++rows)
                    {
                        for (auto const& [thread_id, counts] : count_with(bytes, rows).threads)
                        {
                            INFO("bytes " << bytes << ", rows " << rows << ", thread " << thread_id);
                            REQUIRE(exact.threads.contains(thread_id));
                            REQUIRE(counts.notification_count <= exact.threads.at(thread_id).notification_count);
                        }
                    }
                }
            }
        }
    }
}

// ADR-0923: a page of notifications ends where its budget cut a room's walk short, and must not end for a room that
// reached its own limit: a new page would read no further, and would be asked for again and again.
SCENARIO("a budget tells a walk the request cut short from one that reached its room's own limit",
         "[sync][unread][read-markers][security][adr-0923]")
{
    GIVEN("the budget of one request")
    {
        auto budget = merovingian::sync::EventReadBudget{};

        WHEN("the first room's walk asks for more bytes than one room may read")
        {
            budget.begin_room_walk("!first:example.org");
            REQUIRE(budget.spend_parse(merovingian::sync::max_unread_bytes_parsed));

            THEN("it is refused, and not because of the request")
            {
                REQUIRE_FALSE(budget.spend_parse(1U));
                REQUIRE(budget.refused());
                REQUIRE_FALSE(budget.cut_by_request());
            }
        }

        WHEN("the rooms before a room have used up the bytes all rooms share")
        {
            auto const full_rooms =
                merovingian::sync::request_unread_pool_bytes / merovingian::sync::max_unread_bytes_parsed;
            for (auto number = std::size_t{0U}; number < full_rooms; ++number)
            {
                budget.begin_room_walk("!room" + std::to_string(number) + ":example.org");
                REQUIRE(budget.spend_parse(merovingian::sync::max_unread_bytes_parsed));
            }
            budget.begin_room_walk("!last:example.org");

            THEN("a parse past the room's reserve is refused because of the request")
            {
                REQUIRE_FALSE(budget.cut_by_request());
                REQUIRE_FALSE(budget.spend_parse(merovingian::sync::unread_room_reserve_bytes + 1U));
                REQUIRE(budget.cut_by_request());
            }
        }
    }

    GIVEN("a budget of rows for one and a half rooms")
    {
        constexpr auto one_room = merovingian::sync::max_unread_rows_examined;
        auto budget = merovingian::sync::EventReadBudget{1024U, one_room + one_room / 2U};
        auto const rows_of_a_walk = [&budget] {
            auto rows = std::size_t{0U};
            budget.begin_room_walk();
            while (budget.spend_row())
            {
                ++rows;
            }
            return rows;
        };

        WHEN("two rooms are walked to the end")
        {
            auto const first_rows = rows_of_a_walk();
            auto const first_cut = budget.cut_by_request();
            auto const second_rows = rows_of_a_walk();

            THEN("the first ends at its own limit, and the second because of the request")
            {
                REQUIRE(first_rows == one_room);
                REQUIRE_FALSE(first_cut);
                REQUIRE(second_rows == one_room / 2U);
                REQUIRE(budget.cut_by_request());
            }
        }
    }
}
