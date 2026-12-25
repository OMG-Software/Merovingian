// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The event_edges, event_auth and event_signatures rows of an event (ADR-0897). A peer writes the lists they come from.
// Of the signatures only the sending server's is verified, and the spec lets an event carry others, so a valid event
// may arrive with any text there. Nothing in those lists may keep the event out of the database, and the rows, the
// store in memory and a store loaded again must agree.

#include "../support/TempDirectory.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/events/EventSignature.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <filesystem>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;

constexpr auto room_id = "!graph:example.org";
constexpr auto event_id = "$graph:example.org";

[[nodiscard]] auto valid_signature() -> merovingian::events::EventSignature
{
    return {"example.org", "ed25519:auto", std::string(86U, 's')};
}

// Every shape of entry that a row cannot hold, or that two rows cannot both hold.
[[nodiscard]] auto junk_signatures() -> std::vector<merovingian::events::EventSignature>
{
    auto const signature = std::string(86U, 'j');
    return {
        {"", "ed25519:1", signature},
        {"junk.example.org", "", signature},
        {"junk.example.org", "ed25519:1", ""},
        {std::string("a\0b", 3U), "ed25519:1", signature},
        {"junk.example.org", std::string("ed25519:\0", 9U), signature},
        {"junk.example.org", "ed25519:2", std::string("s\0", 2U)},
        {std::string(256U, 'n'), "ed25519:1", signature},
        {"junk.example.org", std::string(60000U, 'k'), signature},
        {"junk.example.org", "ed25519:3", std::string(256U, 's')},
        {"\xC3\xA9.example.org", "ed25519:1", signature},
        {"with space.example.org", "ed25519:1", signature},
        {valid_signature().server_name, valid_signature().key_id, signature},
    };
}

[[nodiscard]] auto graph_event() -> db::PersistentEvent
{
    auto event = db::PersistentEvent{};
    event.event_id = event_id;
    event.room_id = room_id;
    event.sender_user_id = "@alice:example.org";
    event.json = R"({"type":"m.room.topic","state_key":"","content":{"topic":"t"}})";
    event.depth = 1U;
    event.stream_ordering = 1U;
    return event;
}

[[nodiscard]] auto store_graph_event(db::PersistentStore& store, db::PersistentEvent event, bool with_state) -> bool
{
    if (!with_state)
    {
        return db::store_event(store, std::move(event));
    }
    return db::store_event_with_state(store, std::move(event),
                                      db::PersistentStateEvent{room_id, "m.room.topic", "", event_id});
}

} // namespace

SCENARIO("a valid event is stored whatever its unverified signature entries say", "[database][events][adr-0897]")
{
    GIVEN("a SQLite store and an event with one real signature among entries that no row can hold")
    {
        auto const with_state = GENERATE(false, true);
        auto const path = merovingian::tests::unique_temporary_path("merovingian-graph-rows", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto event = graph_event();
        event.signatures.push_back(valid_signature());
        std::ranges::copy(junk_signatures(), std::back_inserter(event.signatures));

        WHEN("the event is stored")
        {
            auto const stored = store_graph_event(opened.store, event, with_state);

            THEN("it is accepted, and the real signature is its only row, in memory and after a reload")
            {
                REQUIRE(stored);
                REQUIRE(opened.store.event_signatures.size() == 1U);
                REQUIRE(opened.store.event_signatures.front().server_name == "example.org");
                REQUIRE(opened.store.event_signatures.front().signature == valid_signature().signature);
                REQUIRE(opened.store.events.front().signatures.size() == 1U);
                REQUIRE(opened.store.events.front().json == event.json);

                opened = {};
                auto const reloaded = db::open_sqlite_persistent_store(path.string());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.event_signatures.size() == 1U);
                REQUIRE(reloaded.store.events.front().signatures.size() == 1U);
                REQUIRE(reloaded.store.events.front().signatures.front().key_id == "ed25519:auto");
                REQUIRE(reloaded.store.events.front().json == event.json);
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("a valid event is stored when it names one event twice", "[database][events][adr-0897]")
{
    GIVEN("a SQLite store and an event whose prev_events and auth_events repeat an ID and hold text that is no ID")
    {
        auto const with_state = GENERATE(false, true);
        auto const path = merovingian::tests::unique_temporary_path("merovingian-graph-rows", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto event = graph_event();
        event.prev_event_ids = {"$a:example.org",          "$b:example.org", "$a:example.org",      "",
                                std::string("$n\0ul", 5U), "$\xFF",          std::string(256U, '$')};
        event.auth_event_ids = {"$c:example.org", "$c:example.org"};

        WHEN("the event is stored")
        {
            auto const stored = store_graph_event(opened.store, event, with_state);

            THEN("each event is named once and in its order, in memory and after a reload")
            {
                auto const expected_prev = std::vector<std::string>{"$a:example.org", "$b:example.org"};
                auto const expected_auth = std::vector<std::string>{"$c:example.org"};
                REQUIRE(stored);
                REQUIRE(opened.store.event_edges.size() == 2U);
                REQUIRE(opened.store.event_auth.size() == 1U);
                REQUIRE(opened.store.events.front().prev_event_ids == expected_prev);
                REQUIRE(opened.store.events.front().auth_event_ids == expected_auth);

                opened = {};
                auto const reloaded = db::open_sqlite_persistent_store(path.string());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.event_edges.size() == 2U);
                REQUIRE(reloaded.store.event_auth.size() == 1U);
                REQUIRE(reloaded.store.events.front().auth_event_ids == expected_auth);
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("identifiers and signatures of the longest allowed length keep their rows", "[database][events][adr-0897]")
{
    GIVEN("a store and an event whose names are 255 bytes long")
    {
        auto opened = db::open_persistent_store();
        REQUIRE(opened.ok);
        auto event = graph_event();
        event.signatures.push_back({std::string(255U, 'n'), std::string(255U, 'k'), std::string(255U, 's')});
        event.prev_event_ids.push_back("$" + std::string(254U, 'e'));

        WHEN("the event is stored")
        {
            REQUIRE(db::store_event(opened.store, event));

            THEN("nothing is dropped")
            {
                REQUIRE(opened.store.event_signatures.size() == 1U);
                REQUIRE(opened.store.event_edges.size() == 1U);
            }
        }
    }
}
