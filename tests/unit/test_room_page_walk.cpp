// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// RoomPageWalk and TimelineEventSelector: what one page of a room's history may parse under runtime.mutex (ADR-0977).
// The work is counted, never timed.

#include "../support/RoomHistoryFixture.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RoomFilter.hpp"
#include "merovingian/sync/RoomPageWalk.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace
{

using merovingian::database::PersistentEvent;
using merovingian::database::PersistentStore;
using merovingian::sync::HistoryVisibility;
using merovingian::sync::RoomFilter;
using merovingian::sync::RoomPageWalk;

constexpr auto room = std::string_view{"!r:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto bob = std::string_view{"@bob:example.org"};
constexpr auto plenty = std::size_t{1000U};

[[nodiscard]] auto message(std::uint64_t ordering, std::string const& more = {}, std::string const& status = "accepted")
    -> PersistentEvent
{
    auto event = PersistentEvent{};
    event.stream_ordering = ordering;
    event.depth = ordering;
    event.event_id = "$e" + std::to_string(ordering);
    event.room_id = room;
    event.sender_user_id = bob;
    event.status = status;
    event.json = R"({"content":{"pad":")" + std::string(1600U, 'x') + R"("},"sender":"@bob:example.org")" + more +
                 R"(,"type":"m.room.message"})";
    return event;
}

// The event `$e<ordering>` of the store.
[[nodiscard]] auto row(PersistentStore const& store, std::uint64_t ordering) -> PersistentEvent const&
{
    auto const found = store.events.find("$e" + std::to_string(ordering));
    REQUIRE(found != store.events.end());
    return *found;
}

} // namespace

SCENARIO("a page walk charges what it parses, and no more than it needs to", "[sync][messages][security][adr-0977]")
{
    GIVEN("a room with an ordinary message by bob, a state event by bob, and a rejected event")
    {
        auto store = PersistentStore{};
        store.events.push_back(message(10U));
        store.events.push_back(message(11U, R"(,"state_key":"")"));
        store.events.push_back(message(12U, {}, "rejected"));
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        auto const nobody = std::unordered_set<std::string>{};
        auto const ignored = std::unordered_set<std::string>{std::string{bob}};
        auto const size = row(store, 10U).json.size();
        auto const state_size = row(store, 11U).json.size();
        // What reading alice's own membership costs, once for a walk's visibility object.
        std::ignore = visibility.can_see(row(store, 10U));

        WHEN("no filter is given")
        {
            auto walk = RoomPageWalk{RoomFilter{}, nobody, visibility, plenty};

            THEN("a shown event is charged once, for the answer, and a rejected one costs nothing")
            {
                REQUIRE(walk.examine(row(store, 12U)) == std::optional<bool>{false});
                REQUIRE(walk.bytes_spent() == 0U);
                REQUIRE(walk.examine(row(store, 10U)) == std::optional<bool>{true});
                REQUIRE(walk.bytes_spent() == size);
            }
        }

        WHEN("the filter leaves out the sender")
        {
            auto filter = RoomFilter{};
            filter.timeline.types = {"m.room.message"};
            filter.timeline.not_senders = {std::string{bob}};
            auto walk = RoomPageWalk{filter, nobody, visibility, plenty};

            THEN("the event is withheld without a parse")
            {
                REQUIRE(walk.examine(row(store, 10U)) == std::optional<bool>{false});
                REQUIRE(walk.bytes_spent() == 0U);
            }
        }

        WHEN("the filter names a type, and it passes")
        {
            auto filter = RoomFilter{};
            filter.timeline.types = {"m.room.message"};
            auto walk = RoomPageWalk{filter, nobody, visibility, plenty};

            THEN("the event is charged to be judged and to be returned")
            {
                REQUIRE(walk.examine(row(store, 10U)) == std::optional<bool>{true});
                REQUIRE(walk.bytes_spent() == 2U * size);
            }
        }

        WHEN("alice ignores bob")
        {
            auto walk = RoomPageWalk{RoomFilter{}, ignored, visibility, plenty};

            THEN("his message is withheld for the price of a search, and his state event is shown")
            {
                REQUIRE(walk.examine(row(store, 10U)) == std::optional<bool>{false});
                REQUIRE(walk.bytes_spent() == size / 16U);
                REQUIRE(walk.examine(row(store, 11U)) == std::optional<bool>{true});
                REQUIRE(walk.bytes_spent() == size / 16U + state_size / 16U + 2U * state_size);
            }
        }
    }
}

SCENARIO("a page walk ends at its budget and always gets past its first row", "[sync][messages][security][adr-0977]")
{
    GIVEN("a room with four messages alice may read")
    {
        auto store = PersistentStore{};
        for (auto ordering = std::uint64_t{10U}; ordering < 14U; ++ordering)
        {
            store.events.push_back(message(ordering));
        }
        merovingian::tests::record_joined_state_for_room(store, room, alice);
        auto visibility = HistoryVisibility{store, alice};
        std::ignore = visibility.can_see(row(store, 10U));
        auto const nobody = std::unordered_set<std::string>{};
        auto const size = row(store, 10U).json.size();

        WHEN("the budget holds two events and a half")
        {
            auto walk = RoomPageWalk{RoomFilter{}, nobody, visibility, plenty, 2U * size + size / 2U};
            std::ignore = walk.examine(row(store, 13U));
            std::ignore = walk.examine(row(store, 12U));
            auto const third = walk.examine(row(store, 11U));

            THEN("the third is left to the next page, and the token names the second")
            {
                REQUIRE_FALSE(third.has_value());
                REQUIRE(walk.ended());
                REQUIRE(walk.last_examined() == std::optional<std::uint64_t>{12U});
                REQUIRE(walk.bytes_spent() == 2U * size);
            }
        }

        WHEN("the budget cannot pay for one event")
        {
            auto walk = RoomPageWalk{RoomFilter{}, nobody, visibility, plenty, size / 2U};
            auto const first = walk.examine(row(store, 13U));
            auto const second = walk.examine(row(store, 12U));

            THEN("the first is passed over, so that the next page starts after it")
            {
                REQUIRE(first == std::optional<bool>{false});
                REQUIRE_FALSE(second.has_value());
                REQUIRE(walk.last_examined() == std::optional<std::uint64_t>{13U});
            }
        }

        WHEN("alice ignores bob, and the budget holds the search of one event")
        {
            auto const ignored = std::unordered_set<std::string>{std::string{bob}};
            auto walk = RoomPageWalk{RoomFilter{}, ignored, visibility, plenty, size / 16U + 1U};
            auto const first = walk.examine(row(store, 13U));
            auto const second = walk.examine(row(store, 12U));

            THEN("the first is withheld, and the second is left to the next page")
            {
                REQUIRE(first == std::optional<bool>{false});
                REQUIRE_FALSE(second.has_value());
                REQUIRE(walk.last_examined() == std::optional<std::uint64_t>{13U});
            }
        }

        WHEN("the filter has a wildcard inside a type, and the budget holds two parses and one match")
        {
            auto filter = RoomFilter{};
            filter.timeline.types = {"m.*.other"};
            auto const match = std::string_view{"m.room.message"}.size();
            auto walk = RoomPageWalk{filter, nobody, visibility, plenty, 2U * size + match + match / 2U};
            auto const first = walk.examine(row(store, 13U));
            auto const second = walk.examine(row(store, 12U));

            THEN("the match is charged as well, so the second is left to the next page")
            {
                REQUIRE(first == std::optional<bool>{false});
                REQUIRE_FALSE(second.has_value());
                REQUIRE(walk.bytes_spent() == 2U * size + match);
            }
        }

        WHEN("two rows may be looked at")
        {
            auto walk = RoomPageWalk{RoomFilter{}, nobody, visibility, 2U};
            std::ignore = walk.examine(row(store, 13U));
            std::ignore = walk.examine(row(store, 12U));

            THEN("the walk ends before the third")
            {
                REQUIRE_FALSE(walk.examine(row(store, 11U)).has_value());
                REQUIRE(walk.last_examined() == std::optional<std::uint64_t>{12U});
            }
        }
    }
}
