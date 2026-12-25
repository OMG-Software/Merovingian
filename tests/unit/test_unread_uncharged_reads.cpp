// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// ADR-0904: the reads behind an unread count that the counting walk does not see. Deciding whether an event counts
// also parses the user's own member events (where the join starts), the visibility and member events of each event's
// state, and the room's power levels. Their senders choose their size, so each is charged to the request's budget.
//
// Spec: client-server-api.md, "Receiving notifications" and "Room History Visibility".

#include "../support/RequireValue.hpp"
#include "../support/RoomHistoryFixture.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/PushBadgeBudget.hpp"
#include "merovingian/homeserver/PushBadgeCount.hpp"
#include "merovingian/homeserver/PushRuleUnreadClassifier.hpp"
#include "merovingian/homeserver/StoredPushRules.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/ReadMarkers.hpp"
#include "merovingian/sync/SlidingSyncRoomBuilder.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;
namespace homeserver = merovingian::homeserver;
namespace sync = merovingian::sync;

constexpr auto room = std::string_view{"!room:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto bob = std::string_view{"@bob:example.org"};
// What one walk of one room may parse, as a number so that a change to it is a change to this test.
constexpr auto room_bytes = std::size_t{524288U};
constexpr auto large = std::size_t{60000U};
constexpr auto max_rules = std::size_t{200U};

auto add_event(db::PersistentStore& store, std::string event_id, std::string_view room_id, std::string_view sender,
               std::string json, std::uint64_t ordering) -> void
{
    auto event = db::PersistentEvent{};
    event.event_id = std::move(event_id);
    event.room_id = std::string{room_id};
    event.sender_user_id = std::string{sender};
    event.json = std::move(json);
    event.depth = 1U;
    event.stream_ordering = ordering;
    event.status = "accepted";
    store.events.push_back(std::move(event));
}

[[nodiscard]] auto message(std::string_view sender, std::size_t size, std::string_view type = "m.room.message")
    -> std::string
{
    auto const head = std::string{R"({"content":{"msgtype":"m.text","body":")"};
    auto const tail =
        std::string{R"("},"sender":")"} + std::string{sender} + R"(","type":")" + std::string{type} + R"("})";
    REQUIRE(size > head.size() + tail.size());
    return head + std::string(size - head.size() - tail.size(), 'x') + tail;
}

[[nodiscard]] auto state_event(std::string_view type, std::string_view state_key, std::string_view sender,
                               std::string_view content) -> std::string
{
    return std::string{R"({"content":{)"} + std::string{content} + R"(},"sender":")" + std::string{sender} +
           R"(","state_key":")" + std::string{state_key} + R"(","type":")" + std::string{type} + R"("})";
}

[[nodiscard]] auto padding(std::size_t bytes) -> std::string
{
    return R"("padding":")" + std::string(bytes, 'x') + R"(")";
}

// `count` joins of alice's, each replacing the one before, with `bytes` of padding each: a profile changed that often.
auto add_own_joins(db::PersistentStore& store, std::size_t count, std::size_t bytes) -> void
{
    store.memberships.push_back({std::string{room}, std::string{alice}, "join", count});
    auto previous = std::string{};
    for (auto number = std::size_t{1U}; number <= count; ++number)
    {
        auto const event_id = "$join" + std::to_string(number);
        add_event(store, event_id, room, alice,
                  state_event("m.room.member", alice, alice, R"("membership":"join",)" + padding(bytes)), number);
        if (!previous.empty())
        {
            auto transition = db::PersistentStateTransition{};
            transition.room_id = std::string{room};
            transition.event_type = "m.room.member";
            transition.state_key = std::string{alice};
            transition.event_id = event_id;
            transition.previous_event_id = previous;
            store.state_transitions.push_back(std::move(transition));
        }
        previous = event_id;
    }
    store.state.push_back({std::string{room}, "m.room.member", std::string{alice}, previous});
    db::rebuild_state_transition_index(store);
}

[[nodiscard]] auto count_room(db::PersistentStore const& store, sync::EventReadBudget& budget) -> std::uint64_t
{
    auto classifier = homeserver::PushRuleUnreadClassifier{store, alice, max_rules};
    auto const markers = sync::read_markers_for(store, room, alice, budget);
    return sync::count_unread_by_thread(store, room, alice, markers, classifier, budget).total().notification_count;
}

} // namespace

SCENARIO("finding the start of the user's join is charged to the unread budget", "[sync][unread][security]")
{
    GIVEN("a user who re-sent their own join six hundred times with 60,000 bytes in each, and one unread message")
    {
        auto store = db::PersistentStore{};
        add_own_joins(store, 600U, large);
        add_event(store, "$message", room, bob, message(bob, 300U), 1000U);
        merovingian::tests::record_joined_state_for_room(store, room, alice);

        WHEN("the room is counted")
        {
            auto budget = sync::EventReadBudget{};
            auto const count = count_room(store, budget);

            THEN("the reads stop at the room's share, and nothing is counted since the join's start is not known")
            {
                REQUIRE(budget.refused());
                REQUIRE(budget.bytes_spent() > large);
                REQUIRE(budget.bytes_spent() <= 2U * room_bytes);
                REQUIRE(count == 0U);
            }
        }

        WHEN("the user has read the room up to the join before last")
        {
            store.receipts.push_back({std::string{room}, "m.read", std::string{alice}, "$join599", 0U, 1U, {}});
            auto budget = sync::EventReadBudget{};
            auto const count = count_room(store, budget);

            THEN("the reads end at the first join the receipt covers, and the count is exact")
            {
                REQUIRE(!budget.refused());
                REQUIRE(count == 1U);
            }
        }
    }

    GIVEN("a user whose ordinary profile changed twenty times, and three unread messages")
    {
        auto store = db::PersistentStore{};
        add_own_joins(store, 20U, 300U);
        for (auto number = std::uint64_t{1U}; number <= 3U; ++number)
        {
            add_event(store, "$message" + std::to_string(number), room, bob, message(bob, 300U), 100U + number);
        }
        merovingian::tests::record_joined_state_for_room(store, room, alice);

        WHEN("the room is counted")
        {
            auto budget = sync::EventReadBudget{};

            THEN("the count is exact")
            {
                REQUIRE(count_room(store, budget) == 3U);
                REQUIRE(!budget.refused());
            }
        }
    }
}

SCENARIO("reading the history visibility of the counted events is charged to the unread budget",
         "[sync][unread][history-visibility][security]")
{
    GIVEN("a thousand tiny messages whose states each name a history visibility event of 60,000 bytes")
    {
        constexpr auto messages = std::size_t{1000U};
        auto runtime = homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        store.memberships.push_back({std::string{room}, std::string{alice}, "join", 1U});
        add_event(store, "$join", room, alice, state_event("m.room.member", alice, alice, R"("membership":"join")"),
                  1U);
        store.state.push_back({std::string{room}, "m.room.member", std::string{alice}, "$join"});
        for (auto number = std::size_t{0U}; number < messages; ++number)
        {
            add_event(
                store, "$visibility" + std::to_string(number), room, bob,
                state_event("m.room.history_visibility", "", bob, R"("history_visibility":"shared",)" + padding(large)),
                10U + number);
        }
        add_event(store, "$read", room, bob, message(bob, 300U), 5000U);
        store.receipts.push_back({std::string{room}, "m.read", std::string{alice}, "$read", 0U, 1U, {}});
        for (auto number = std::size_t{0U}; number < messages; ++number)
        {
            auto const event_id = "$tiny" + std::to_string(number);
            add_event(store, event_id, room, bob, message(bob, 200U), 6000U + number);
            auto const group = db::create_or_reuse_state_group(
                store, room, "sg:" + std::to_string(number), std::nullopt,
                {
                    {std::string{}, "m.room.history_visibility", std::string{},      "$visibility" + std::to_string(number)},
                    {std::string{}, "m.room.member",             std::string{alice}, "$join"                               }
            });
            REQUIRE(db::set_event_state_group(store, event_id, merovingian::tests::require_value(group)));
        }

        WHEN("the room is counted with the filter that also decides the timeline")
        {
            auto visibility = sync::HistoryVisibility{store, alice};
            auto classifier = homeserver::PushRuleUnreadClassifier{store, alice, max_rules, visibility};
            auto budget = sync::EventReadBudget{};
            auto const markers = sync::read_markers_for(store, room, alice, budget);
            auto const count = sync::count_unread_by_thread(store, room, alice, markers, classifier, budget).total();

            THEN("only as many events count as the room's share of the bytes can show to be visible")
            {
                REQUIRE(count.notification_count > 0U);
                REQUIRE(count.notification_count <= room_bytes / large);
            }
            THEN("no event the count did not reach is hidden from the timeline")
            {
                for (auto number = std::size_t{0U}; number < messages; number += 50U)
                {
                    REQUIRE(visibility.can_see_event_id("$tiny" + std::to_string(number)));
                }
                REQUIRE(visibility.can_see_event_id("$tiny999"));
                REQUIRE(visibility.can_see_event_id("$tiny991"));
            }
        }

        WHEN("the push badge is counted")
        {
            auto const ruleset = homeserver::load_push_ruleset(store, alice, max_rules);
            auto const badge = homeserver::count_push_badge(runtime, alice, ruleset);

            THEN("it is capped by the bytes of the visibility events")
            {
                REQUIRE(badge.capped);
                REQUIRE(badge.unread > 0U);
                REQUIRE(badge.unread <= homeserver::push_badge_event_byte_budget / large);
            }
        }
    }
}

SCENARIO("a room's large power levels are read once for all its unread events", "[sync][unread][security]")
{
    GIVEN("a room with 40,000 bytes of power levels, and four hundred small messages from as many senders to @room")
    {
        auto store = db::PersistentStore{};
        add_own_joins(store, 1U, 10U);
        constexpr auto senders = std::size_t{400U};
        auto const sender = [](std::size_t number) {
            return "@sender" + std::to_string(number) + ":example.org";
        };
        // The first hundred may notify the room, the next hundred are listed below the level for it, and the rest have
        // the default level.
        auto levels = std::string{R"("notifications":{"room":50},"users_default":10,"users":{"@bob:example.org":100)"};
        for (auto number = std::size_t{0U}; number < 200U; ++number)
        {
            levels += R"(,")" + sender(number) + R"(":)" + (number < 100U ? "50" : "49");
        }
        for (auto number = 0; levels.size() < 40000U; ++number)
        {
            levels += R"(,"@listed)" + std::to_string(number) + R"(:example.org":20)";
        }
        levels += "}";
        add_event(store, "$create", room, bob, state_event("m.room.create", "", bob, R"("room_version":"11")"), 2U);
        store.state.push_back({std::string{room}, "m.room.create", "", "$create"});
        add_event(store, "$levels", room, bob, state_event("m.room.power_levels", "", bob, levels), 3U);
        store.state.push_back({std::string{room}, "m.room.power_levels", "", "$levels"});
        for (auto number = std::size_t{0U}; number < senders; ++number)
        {
            add_event(store, "$message" + std::to_string(number), room, sender(number),
                      R"({"content":{"body":"x","m.mentions":{"room":true},"msgtype":"m.text"},"sender":")" +
                          sender(number) + R"(","type":"m.room.message"})",
                      10U + number);
        }
        merovingian::tests::record_joined_state_for_room(store, room, alice);

        WHEN("the room is counted")
        {
            auto budget = sync::EventReadBudget{};
            auto classifier = homeserver::PushRuleUnreadClassifier{store, alice, max_rules};
            auto const markers = sync::read_markers_for(store, room, alice, budget);
            auto const count = sync::count_unread_by_thread(store, room, alice, markers, classifier, budget).total();

            THEN("every message counts, the levels decide which notify the room, and they are parsed once")
            {
                REQUIRE(!budget.refused());
                REQUIRE(count.notification_count == senders);
                REQUIRE(count.highlight_count == 100U);
                REQUIRE(budget.bytes_spent() > levels.size());
                REQUIRE(budget.bytes_spent() < 2U * levels.size() + senders * 300U);
            }
        }
    }
}

SCENARIO("a badge does not spend its bytes on the messages of an ignored sender", "[push][push-badge][security]")
{
    GIVEN("one unread message, below a hundred large ones from a sender alice ignores")
    {
        constexpr auto mallory = std::string_view{"@mallory:example.org"};
        auto runtime = homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_own_joins(store, 1U, 10U);
        add_event(store, "$message", room, bob, message(bob, 300U), 2U);
        for (auto number = std::uint64_t{0U}; number < 100U; ++number)
        {
            add_event(store, "$noise" + std::to_string(number), room, mallory, message(mallory, large), 10U + number);
        }
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto ignored = db::PersistentAccountData{};
        ignored.user_id = std::string{alice};
        ignored.event_type = "m.ignored_user_list";
        ignored.content_json = R"({"ignored_users":{"@mallory:example.org":{}}})";
        store.account_data.push_back(std::move(ignored));

        WHEN("the badge is counted")
        {
            auto const ruleset = homeserver::load_push_ruleset(store, alice, max_rules);
            auto const badge = homeserver::count_push_badge(runtime, alice, ruleset);

            THEN("it is exact")
            {
                REQUIRE(!badge.capped);
                REQUIRE(badge.unread == 1U);
            }
        }
    }
}

SCENARIO("the unread reads of one request have a maximum that few rooms do not reach", "[sync][unread][security]")
{
    // Rooms, unread messages in each, their size, the bytes the request may parse (512 KiB for each room up to 12 MiB,
    // and 4 KiB for each room) and whether every message must count.
    struct Case final
    {
        std::string_view name;
        std::size_t rooms;
        std::size_t messages;
        std::size_t message_bytes;
        std::size_t most_bytes;
        bool exact;
    };
    constexpr auto kib = std::size_t{1024U};
    for (auto const& example : {
             Case{"twenty rooms with three hundred unread messages of 1.2 KB each", 20U,   300U, 1200U,  10320U * kib,
                  true                                                                                                      },
             Case{"two hundred rooms with fifty unread messages of 1 KB each",      200U,  50U,  1024U,  13088U * kib, true },
             Case{"sixteen rooms with ten unread messages of 60 KB each",           16U,   10U,  60000U, 8192U * kib,  false},
             Case{"a thousand rooms with twenty unread messages of 1.2 KB each",    1000U, 20U,  1200U,  16288U * kib,
                  false                                                                                                     },
    })
    {
        GIVEN(std::string{example.name} + ", the oldest of which mentions the user")
        {
            auto store = db::PersistentStore{};
            auto ordering = std::uint64_t{0U};
            for (auto number = std::size_t{0U}; number < example.rooms; ++number)
            {
                auto const room_id = "!room" + std::to_string(number) + ":example.org";
                auto const join_id = "$join" + std::to_string(number);
                store.memberships.push_back({room_id, std::string{alice}, "join", ++ordering});
                add_event(store, join_id, room_id, alice,
                          state_event("m.room.member", alice, alice, R"("membership":"join")"), ordering);
                store.state.push_back({room_id, "m.room.member", std::string{alice}, join_id});
                auto const group =
                    db::create_or_reuse_state_group(store, room_id, "sg:" + room_id, std::nullopt,
                                                    {
                                                        {std::string{}, "m.room.member", std::string{alice}, join_id}
                });
                REQUIRE(group.has_value());
                for (auto unread = std::size_t{0U}; unread < example.messages; ++unread)
                {
                    auto const event_id = "$message" + std::to_string(number) + "_" + std::to_string(unread);
                    auto json = message(bob, example.message_bytes);
                    if (unread == 0U)
                    {
                        json = R"({"content":{"body":"hi","m.mentions":{"user_ids":["@alice:example.org"]},)"
                               R"("msgtype":"m.text"},"sender":"@bob:example.org","type":"m.room.message"})";
                    }
                    add_event(store, event_id, room_id, bob, std::move(json), ++ordering);
                    REQUIRE(db::set_event_state_group(store, event_id, merovingian::tests::require_value(group)));
                }
            }

            WHEN("a first sync counts every room")
            {
                auto budget = sync::EventReadBudget{};
                auto classifier = homeserver::PushRuleUnreadClassifier{store, alice, max_rules};
                auto counted = std::uint64_t{0U};
                auto highlighted = std::uint64_t{0U};
                auto fewest = std::uint64_t{example.messages};
                for (auto const& membership : store.memberships)
                {
                    auto const markers = sync::read_markers_for(store, membership.room_id, alice, budget);
                    auto const count =
                        sync::count_unread_by_thread(store, membership.room_id, alice, markers, classifier, budget)
                            .total();
                    counted += count.notification_count;
                    highlighted += count.highlight_count;
                    fewest = std::min(fewest, count.notification_count);
                }

                THEN("the reads stay within the maximum, and the last room still has a count")
                {
                    REQUIRE(budget.bytes_spent() <= example.most_bytes);
                    REQUIRE(fewest > 0U);
                    REQUIRE((counted == example.rooms * example.messages) == example.exact);
                    if (example.exact)
                    {
                        REQUIRE(highlighted == example.rooms);
                    }
                }
            }
        }
    }
}

SCENARIO("one room never takes more than its share of the unread budget", "[sync][unread][security]")
{
    GIVEN("the budget of a request")
    {
        auto budget = sync::EventReadBudget{};
        auto const spend_all = [&budget]() {
            auto spent = std::size_t{0U};
            while (budget.spend_parse(1024U))
            {
                spent += 1024U;
            }
            return spent;
        };

        WHEN("two walks of one room take all they can")
        {
            budget.begin_room_walk("!a:example.org");
            REQUIRE(budget.spend_parse(std::size_t{100U} * 1024U));
            budget.begin_room_walk("!b:example.org");
            auto const other = spend_all();
            budget.begin_room_walk("!a:example.org");
            auto const rest = spend_all();

            THEN("they have 512 KiB together, and another room has its own")
            {
                REQUIRE(other == room_bytes);
                REQUIRE(rest == room_bytes - std::size_t{100U} * 1024U);
            }
        }

        WHEN("thirty rooms take all they can")
        {
            auto spent = std::vector<std::size_t>{};
            for (auto number = 0; number < 30; ++number)
            {
                budget.begin_room_walk("!" + std::to_string(number) + ":example.org");
                spent.push_back(spend_all());
            }

            THEN("the first twenty-four have 512 KiB each, and each later one the 4 KiB kept back for it")
            {
                REQUIRE(std::ranges::all_of(spent | std::views::take(24), [](std::size_t bytes) {
                    return bytes == room_bytes;
                }));
                REQUIRE(std::ranges::all_of(spent | std::views::drop(24), [](std::size_t bytes) {
                    return bytes == 4096U;
                }));
            }
        }

        WHEN("rooms that have no ID are walked")
        {
            budget.begin_room_walk();
            auto const first = spend_all();
            budget.begin_room_walk();
            auto const second = spend_all();

            THEN("each walk is a room of its own")
            {
                REQUIRE(first == room_bytes);
                REQUIRE(second == room_bytes);
            }
        }
    }
}

SCENARIO("every recipient of an event in an ordinary room gets an exact badge", "[push][push-badge][gate-h]")
{
    // Members, and the messages of 1.2 KB each has not read.
    for (auto const& [members, messages] : std::vector<std::pair<std::size_t, std::size_t>>{
             {12U, 250U},
             {16U, 500U}
    })
    {
        GIVEN(std::to_string(members) + " members who have not read " + std::to_string(messages) + " messages")
        {
            auto runtime = homeserver::HomeserverRuntime{};
            auto& store = runtime.database.persistent_store;
            auto recipients = std::vector<std::string>{};
            for (auto number = std::size_t{0U}; number < members; ++number)
            {
                recipients.push_back("@user" + std::to_string(number) + ":example.org");
                auto const event_id = "$join" + std::to_string(number);
                store.memberships.push_back({std::string{room}, recipients.back(), "join", number + 1U});
                add_event(store, event_id, room, recipients.back(),
                          state_event("m.room.member", recipients.back(), recipients.back(), R"("membership":"join")"),
                          number + 1U);
                store.state.push_back({std::string{room}, "m.room.member", recipients.back(), event_id});
            }
            for (auto number = std::size_t{0U}; number < messages; ++number)
            {
                add_event(store, "$message" + std::to_string(number), room, bob, message(bob, 1200U), 100U + number);
            }

            WHEN("their badges are counted for one event")
            {
                auto budget = homeserver::PushBadgeBudget{};
                for (auto const& recipient : recipients)
                {
                    merovingian::tests::record_joined_state_for_room(store, room, recipient);
                    auto const ruleset = homeserver::load_push_ruleset(store, recipient, max_rules);
                    auto const badge = homeserver::count_push_badge(runtime, recipient, ruleset, budget);

                    INFO("recipient " << recipient);
                    auto const& counted = merovingian::tests::require_value(badge);
                    REQUIRE(!counted.capped);
                    REQUIRE(counted.unread == messages);
                }

                THEN("all of them fit the budget")
                {
                    REQUIRE(!budget.reads.refused());
                }
            }
        }
    }
}
