// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// read_relations_page: what choosing and filling one page of GET /relations may parse under runtime.mutex (ADR-0990).
// The work is counted, never timed.

#include "../support/RoomHistoryFixture.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RelationsPage.hpp"
#include "merovingian/sync/RoomPageWalk.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace
{

using merovingian::database::PersistentEvent;
using merovingian::database::PersistentStore;
using merovingian::sync::HistoryVisibility;
using merovingian::sync::read_relations_page;
using merovingian::sync::RelationsPage;
using merovingian::sync::RelationsQuery;

constexpr auto room = std::string_view{"!r:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto plenty = std::size_t{10000U};
constexpr auto large = std::size_t{60000U};

[[nodiscard]] auto related(std::string event_id, std::uint64_t ordering, std::string const& target,
                           std::string const& rel_type, std::string const& type = "m.room.message",
                           std::size_t padding = 0U, std::string_view in_room = room) -> PersistentEvent
{
    auto event = PersistentEvent{};
    event.stream_ordering = ordering;
    event.depth = ordering;
    event.event_id = std::move(event_id);
    event.room_id = in_room;
    event.sender_user_id = "@bob:example.org";
    event.status = "accepted";
    event.json = R"({"content":{"m.relates_to":{"event_id":")" + target + R"(","rel_type":")" + rel_type +
                 R"("},"pad":")" + std::string(padding, 'x') + R"("},"sender":"@bob:example.org","type":")" + type +
                 R"("})";
    return event;
}

[[nodiscard]] auto ids_of(RelationsPage const& page) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const* const event : page.events)
    {
        ids.push_back(event->event_id);
    }
    return ids;
}

// Two texts that a 32-bit std::hash cannot tell apart, as a sender can find them in a moment.
[[nodiscard]] auto texts_with_one_short_hash() -> std::pair<std::string, std::string>
{
    auto seen = std::unordered_map<std::uint32_t, std::string>{};
    for (auto number = std::size_t{0U}; number < 4'000'000U; ++number)
    {
        auto text = "org.example.r" + std::to_string(number);
        auto const hash = static_cast<std::uint32_t>(std::hash<std::string_view>{}(text));
        if (auto const [found, added] = seen.try_emplace(hash, text); !added)
        {
            return {found->second, std::move(text)};
        }
    }
    return {};
}

} // namespace

SCENARIO("an event whose rel_type was made to look like another is not listed, nor what relates to it",
         "[sync][relations][security][adr-0990]")
{
    GIVEN("a message with a relation of each of two rel_types with one short hash, and a reply to the second")
    {
        auto const [wanted, other] = texts_with_one_short_hash();
        REQUIRE_FALSE(wanted.empty());
        REQUIRE(wanted != other);
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        store.events.push_back(related("$wanted", 10U, "$root", wanted));
        store.events.push_back(related("$other", 20U, "$root", other));
        store.events.push_back(related("$below-other", 30U, "$other", wanted));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.rel_type = wanted;
        query.recurse = true;
        query.limit = 1U;
        query.rows = plenty;

        WHEN("the relations of the first rel_type are asked for, one for each page")
        {
            auto const page = read_relations_page(store, visibility, query);

            THEN("the one event is the whole answer")
            {
                REQUIRE(ids_of(page) == std::vector<std::string>{"$wanted"});
                REQUIRE_FALSE(page.next.has_value());
            }
        }
    }
}

SCENARIO("choosing the relations of an event reads none that are not returned", "[sync][relations][security][adr-0990]")
{
    GIVEN("a message with one small reaction among a hundred thread replies of 60 KB, and one related event elsewhere")
    {
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        for (auto number = std::uint64_t{0U}; number < 100U; ++number)
        {
            store.events.push_back(
                related("$reply" + std::to_string(number), 10U + number, "$root", "m.thread", "m.room.message", large));
        }
        store.events.push_back(related("$reaction", 250U, "$root", "m.annotation", "m.reaction"));
        store.events.push_back(
            related("$elsewhere", 300U, "$root", "m.annotation", "m.reaction", 0U, "!other:example.org"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.limit = 10U;
        query.rows = plenty;

        WHEN("the relations of the reaction's rel_type and type are asked for")
        {
            query.rel_type = "m.annotation";
            query.event_type = "m.reaction";
            auto const page = read_relations_page(store, visibility, query);

            THEN("the page has it alone, for the price of itself and of the membership it was judged by")
            {
                REQUIRE(ids_of(page) == std::vector<std::string>{"$reaction"});
                REQUIRE_FALSE(page.next.has_value());
                REQUIRE(page.bytes_spent < 4096U);
            }
        }

        WHEN("the thread replies are asked for without a limit that ends the page")
        {
            query.rel_type = "m.thread";
            query.limit = 1000U;
            auto const page = read_relations_page(store, visibility, query);

            THEN("the page ends at its bytes and names the first reply it left out")
            {
                REQUIRE(page.bytes_spent <= merovingian::sync::room_page_event_bytes);
                REQUIRE(page.events.size() > 10U);
                REQUIRE(page.events.size() < 40U);
                REQUIRE(page.next == page.events.back()->stream_ordering - 1U);
            }
        }

        WHEN("the page may look at three events only")
        {
            query.rows = 3U;
            auto const page = read_relations_page(store, visibility, query);

            // The newest of the three is the one in the other room. It is not listed, but it was looked at.
            THEN("it ends there")
            {
                REQUIRE(page.rows_examined == 3U);
                REQUIRE(page.events.size() == 2U);
                REQUIRE(page.next.has_value());
            }
        }
    }
}

SCENARIO("the pages of an event's relations neither lose nor repeat one", "[sync][relations][adr-0990]")
{
    GIVEN("a message with five replies, the third rejected, and a reply to the first")
    {
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        for (auto number = std::uint64_t{1U}; number <= 5U; ++number)
        {
            auto reply = related("$r" + std::to_string(number), 10U * number, "$root", "m.reference");
            reply.status = number == 3U ? "rejected" : "accepted";
            store.events.push_back(std::move(reply));
        }
        store.events.push_back(related("$below", 25U, "$r1", "m.reference"));
        store.events.push_back(related("$under-rejected", 35U, "$r3", "m.reference"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.limit = 2U;
        query.rows = plenty;

        for (auto const forward : {true, false})
        {
            WHEN(std::string{"they are paged through two at a time, oldest first: "} + (forward ? "yes" : "no"))
            {
                query.forward = forward;
                query.recurse = true;
                auto listed = std::vector<std::string>{};
                auto pages = std::size_t{0U};
                do
                {
                    auto const page = read_relations_page(store, visibility, query);
                    for (auto const& id : ids_of(page))
                    {
                        listed.push_back(id);
                    }
                    REQUIRE(page.previous.has_value() == (pages > 0U));
                    query.from = page.next;
                    ++pages;
                } while (query.from.has_value() && pages < 10U);

                THEN("each one alice may see is listed once, and nothing below the rejected one")
                {
                    auto expected = std::vector<std::string>{"$r1", "$r2", "$below", "$r4", "$r5"};
                    if (!forward)
                    {
                        expected = {"$r5", "$r4", "$below", "$r2", "$r1"};
                    }
                    REQUIRE(listed == expected);
                    REQUIRE(pages == 3U);
                }
            }
        }

        WHEN("only the direct relations up to the second are asked for, oldest first")
        {
            query.forward = true;
            query.to = 20U;
            query.limit = 10U;
            auto const page = read_relations_page(store, visibility, query);

            THEN("the page ends at `to`, with nothing after it")
            {
                REQUIRE(ids_of(page) == std::vector<std::string>{"$r1", "$r2"});
                REQUIRE_FALSE(page.next.has_value());
                REQUIRE(page.depth == 1);
            }
        }
    }
}

SCENARIO("a direct and an indirect relation with one stream ordering are listed in the order they were stored",
         "[sync][relations][adr-0990]")
{
    GIVEN("two replies, and then a reply to the first that has the stream ordering of the second")
    {
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        store.events.push_back(related("$first", 10U, "$root", "m.reference"));
        store.events.push_back(related("$second", 20U, "$root", "m.reference"));
        store.events.push_back(related("$below", 20U, "$first", "m.thread"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.limit = 10U;
        query.rows = plenty;
        query.recurse = true;

        WHEN("they are listed in both directions")
        {
            query.forward = true;
            auto const oldest_first = ids_of(read_relations_page(store, visibility, query));
            query.forward = false;
            auto const newest_first = ids_of(read_relations_page(store, visibility, query));

            THEN("one is the reverse of the other")
            {
                REQUIRE(oldest_first == std::vector<std::string>{"$first", "$second", "$below"});
                REQUIRE(newest_first == std::vector<std::string>{"$below", "$second", "$first"});
            }
        }
    }
}

// The page was once cut from a list of every relation of the event, made anew for each page.
SCENARIO("a page of relations costs what it looks at, not what relates to the event",
         "[sync][relations][security][adr-0990]")
{
    GIVEN("a message with 30,000 reactions, the fifth and the last with a reaction of their own")
    {
        constexpr auto reactions = std::uint64_t{30000U};
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        for (auto number = std::uint64_t{1U}; number <= reactions; ++number)
        {
            store.events.push_back(
                related("$r" + std::to_string(number), 10U * number, "$root", "m.annotation", "m.reaction"));
        }
        store.events.push_back(related("$below-fifth", 55U, "$r5", "m.annotation", "m.reaction"));
        store.events.push_back(related("$below-last", 10U * reactions + 5U, "$r" + std::to_string(reactions),
                                       "m.annotation", "m.reaction"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.limit = 5U;
        query.rows = 100U;

        for (auto const forward : {true, false})
        {
            WHEN(std::string{"a page from the middle is asked for, oldest first: "} + (forward ? "yes" : "no"))
            {
                query.forward = forward;
                query.from = 10U * 15000U;
                auto const page = read_relations_page(store, visibility, query);

                THEN("it looks at its own events and the one that the next page starts at")
                {
                    REQUIRE(page.events.size() == 5U);
                    REQUIRE(page.events.front()->event_id == "$r15000");
                    REQUIRE(page.events.back()->event_id == (forward ? "$r15004" : "$r14996"));
                    REQUIRE(page.next == (forward ? 10U * 15005U : 10U * 14995U));
                    REQUIRE(page.previous == (forward ? 10U * 14999U : 10U * 15001U));
                    REQUIRE(page.rows_examined == 6U);
                }
            }
        }

        WHEN("relations of a type that none of them has are asked for")
        {
            query.event_type = "org.example.none";
            auto const page = read_relations_page(store, visibility, query);

            THEN("the page is empty, and the next one goes on after the rows it looked at")
            {
                REQUIRE(page.events.empty());
                REQUIRE(page.rows_examined == query.rows);
                REQUIRE(page.next == 10U * (reactions - query.rows));
            }
        }

        WHEN("a rel_type with a list of its own is asked for")
        {
            query.rel_type = "m.thread";
            auto const page = read_relations_page(store, visibility, query);

            THEN("no reaction is looked at")
            {
                REQUIRE(page.rows_examined == 0U);
                REQUIRE_FALSE(page.next.has_value());
            }
        }

        WHEN("the walk is recursive, and the rows end within the first level")
        {
            query.recurse = true;
            query.forward = true;
            query.limit = 7U;
            auto const first = read_relations_page(store, visibility, query);
            query.from = 10U * reactions;
            auto const last = read_relations_page(store, visibility, query);

            THEN("every direct relation is listed, what is below the oldest ones too, and only one level is complete")
            {
                REQUIRE(ids_of(first) ==
                        std::vector<std::string>{"$r1", "$r2", "$r3", "$r4", "$r5", "$below-fifth", "$r6"});
                REQUIRE(first.depth == 1);
                REQUIRE(ids_of(last) == std::vector<std::string>{"$r" + std::to_string(reactions)});
                REQUIRE_FALSE(last.next.has_value());
            }
        }
    }
}

SCENARIO("an event too large for the budget of a page is passed over, and paging goes on",
         "[sync][relations][security][adr-0990]")
{
    GIVEN("a message with a small reply, one of more than 2 MiB, which no server accepts, and another small one")
    {
        auto store = PersistentStore{};
        store.events.push_back(related("$root", 1U, "", ""));
        store.events.push_back(related("$before", 10U, "$root", "m.thread"));
        store.events.push_back(
            related("$huge", 20U, "$root", "m.thread", "m.room.message", merovingian::sync::room_page_event_bytes));
        store.events.push_back(related("$after", 30U, "$root", "m.thread"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto query = RelationsQuery{};
        query.room_id = room;
        query.event_id = "$root";
        query.forward = true;
        query.limit = 10U;
        query.rows = plenty;

        WHEN("the replies are paged through")
        {
            auto listed = std::vector<std::string>{};
            auto pages = std::size_t{0U};
            do
            {
                auto const page = read_relations_page(store, visibility, query);
                REQUIRE(page.bytes_spent <= merovingian::sync::room_page_event_bytes);
                auto const ids = ids_of(page);
                listed.insert(listed.end(), ids.begin(), ids.end());
                query.from = page.next;
                ++pages;
            } while (query.from.has_value() && pages < 10U);

            THEN("the large one is on no page, and what comes after it is")
            {
                REQUIRE(listed == std::vector<std::string>{"$before", "$after"});
                REQUIRE(pages == 3U);
            }
        }
    }
}
