// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ingest_send_join_state commits the send_join snapshot in one transaction (review of #541). A
// snapshot may hold two different events for one (event_type, state_key), a join and then a
// leave, say; each prepared its own INSERT into current_state, whose primary key is that tuple,
// so on a backend that runs the SQL the transaction failed and the join with it. The in-memory
// backend runs no SQL, so this runs against SQLite.

#include "../support/MasterKey.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/database/PersistentEventEdge.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <variant>

namespace
{

[[nodiscard]] auto unique_sqlite_path() -> std::filesystem::path
{
    auto const now = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("merovingian-send-join-snapshot-" + std::to_string(now) + ".sqlite3");
}

[[nodiscard]] auto sqlite_config(std::filesystem::path const& path) -> merovingian::config::Config
{
    auto server = merovingian::config::ServerConfig{};
    server.server_name = "local.example.org";
    auto database = merovingian::config::DatabaseConfig{};
    database.backend = merovingian::config::DatabaseBackend::sqlite;
    database.sqlite_path = path.string();
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    return {server,   merovingian::config::ListenersConfig{},        database,
            security, merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}};
}

[[nodiscard]] auto member_event(std::string const& room_id, std::string const& user, std::string const& membership,
                                int depth) -> std::string
{
    return std::string{R"({"type":"m.room.member","state_key":")"} + user + R"(","room_id":")" + room_id +
           R"(","sender":")" + user + R"(","depth":)" + std::to_string(depth) +
           R"(,"origin_server_ts":1000,"prev_events":[],"auth_events":[],"hashes":{"sha256":"aGFzaA"},)"
           R"("content":{"membership":")" +
           membership + R"("},"signatures":{"remote.example.org":{"ed25519:auto":"aaaa"}}})";
}

} // namespace

SCENARIO("A send_join snapshot with two events for one state key commits on a backend that runs the SQL",
         "[homeserver][federation][send_join][send-join-snapshot]")
{
    GIVEN("a SQLite-backed runtime and a snapshot holding a member's join and then that member's leave")
    {
        REQUIRE(sodium_init() >= 0);
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(sqlite_config(path));
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const room_id = std::string{"!snapshot:remote.example.org"};
        auto const bob = std::string{"@bob:remote.example.org"};
        auto const create = std::string{R"({"type":"m.room.create","state_key":"","room_id":")"} + room_id +
                            R"(","sender":"@alice:remote.example.org","depth":1,"origin_server_ts":1000,)"
                            R"("prev_events":[],"auth_events":[],"hashes":{"sha256":"aGFzaA"},)"
                            R"("content":{"room_version":"10"},)"
                            R"("signatures":{"remote.example.org":{"ed25519:auto":"aaaa"}}})";
        auto snapshot = merovingian::canonicaljson::Array{};
        for (auto const& json : {create, member_event(room_id, bob, "join", 2), member_event(room_id, bob, "leave", 3)})
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(json);
            REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            snapshot.push_back(parsed.value);
        }
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        WHEN("the snapshot is ingested")
        {
            auto const ingested = merovingian::homeserver::ingest_send_join_state(runtime, room_id, snapshot, policy);

            THEN("it commits: all three are counted, bob's key holds the leave, and bob is not joined")
            {
                REQUIRE(ingested.recorded_state_events == snapshot.size());
                REQUIRE(ingested.state_entries.size() == 2U);
                REQUIRE(std::ranges::find(ingested.joined_members, bob) == ingested.joined_members.end());
                auto const& state = runtime.database.persistent_store.state;
                auto const bob_state = std::ranges::find_if(state, [&](auto const& entry) {
                    return entry.room_id == room_id && entry.event_type == "m.room.member" && entry.state_key == bob;
                });
                REQUIRE(bob_state != state.end());
                auto const bob_entry = std::ranges::find_if(ingested.state_entries, [&](auto const& entry) {
                    return entry.event_type == "m.room.member" && entry.state_key == bob;
                });
                REQUIRE(bob_entry != ingested.state_entries.end());
                REQUIRE(bob_state->event_id == bob_entry->event_id);
            }
        }

        std::filesystem::remove(path);
    }
}

// The final entry for a key decides its state, a repeated copy of an earlier event included: in a
// snapshot listing bob's join, his leave, and the same join again, bob ends joined, and the join
// event (stored once) is what current_state and the state entries name (review of #541).
SCENARIO("A send_join snapshot whose last entry for a key repeats an earlier event ends at that event",
         "[homeserver][federation][send_join][send-join-snapshot]")
{
    GIVEN("a SQLite-backed runtime and a snapshot holding bob's join, his leave, and the join again")
    {
        REQUIRE(sodium_init() >= 0);
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(sqlite_config(path));
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const room_id = std::string{"!repeat:remote.example.org"};
        auto const bob = std::string{"@bob:remote.example.org"};
        auto const create = std::string{R"({"type":"m.room.create","state_key":"","room_id":")"} + room_id +
                            R"(","sender":"@alice:remote.example.org","depth":1,"origin_server_ts":1000,)"
                            R"("prev_events":[],"auth_events":[],"hashes":{"sha256":"aGFzaA"},)"
                            R"("content":{"room_version":"10"},)"
                            R"("signatures":{"remote.example.org":{"ed25519:auto":"aaaa"}}})";
        auto const join = member_event(room_id, bob, "join", 2);
        auto snapshot = merovingian::canonicaljson::Array{};
        for (auto const& json : {create, join, member_event(room_id, bob, "leave", 3), join})
        {
            auto const parsed = merovingian::canonicaljson::parse_lossless(json);
            REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            snapshot.push_back(parsed.value);
        }
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        WHEN("the snapshot is ingested")
        {
            auto const ingested = merovingian::homeserver::ingest_send_join_state(runtime, room_id, snapshot, policy);

            THEN("it commits, every entry counts, and bob's key holds the join")
            {
                REQUIRE(ingested.recorded_state_events == snapshot.size());
                REQUIRE(ingested.state_entries.size() == 2U);
                REQUIRE(std::ranges::find(ingested.joined_members, bob) != ingested.joined_members.end());
                auto const& store = runtime.database.persistent_store;
                auto const bob_state = std::ranges::find_if(store.state, [&](auto const& entry) {
                    return entry.room_id == room_id && entry.event_type == "m.room.member" && entry.state_key == bob;
                });
                REQUIRE(bob_state != store.state.end());
                auto const bob_event = store.events.find(bob_state->event_id);
                REQUIRE(bob_event != store.events.end());
                REQUIRE(bob_event->json.find(R"("membership":"join")") != std::string::npos);
                auto const bob_entry = std::ranges::find_if(ingested.state_entries, [&](auto const& entry) {
                    return entry.event_type == "m.room.member" && entry.state_key == bob;
                });
                REQUIRE(bob_entry != ingested.state_entries.end());
                REQUIRE(bob_entry->event_id == bob_state->event_id);
            }
        }

        std::filesystem::remove(path);
    }
}

// ADR-0897, ADR-0344: a resident writes the snapshot, so the size of the room and every unverified signature entry are
// its choice. The join must be kept, and the work must follow the snapshot, not everything the server holds.
SCENARIO("A large send_join snapshot with junk signature entries is stored without reading other rooms' state",
         "[homeserver][federation][send_join][send-join-snapshot][adr-0897]")
{
    GIVEN("a SQLite-backed runtime with 2000 state rows of other rooms, and a snapshot of 200 members")
    {
        REQUIRE(sodium_init() >= 0);
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(sqlite_config(path));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.database.persistent_store;
        for (auto index = 0; index < 2000; ++index)
        {
            store.state.push_back({"!other" + std::to_string(index) + ":remote.example.org", "m.room.topic", "",
                                   "$other" + std::to_string(index)});
        }
        merovingian::database::rebuild_state_index(store);

        auto const room_id = std::string{"!large:remote.example.org"};
        auto const junk =
            R"(,"":{"ed25519:1":"aaaa"},"junk.example.org":{"":"aaaa","ed25519:2":"","ed25519:3\u0000":"a"})"
            R"(,"nul\u0000.example.org":{"ed25519:1":"aaaa"},")" +
            std::string(3000U, 'n') + R"(":{"ed25519:1":"aaaa"}}})";
        auto snapshot = merovingian::canonicaljson::Array{};
        auto const add = [&snapshot, &junk](std::string json) {
            // The entry ends with the closing braces of its signatures and of itself.
            json.replace(json.size() - 2U, 2U, junk);
            auto const parsed = merovingian::canonicaljson::parse_lossless(json);
            REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
            snapshot.push_back(parsed.value);
        };
        add(R"({"type":"m.room.create","state_key":"","room_id":")" + room_id +
            R"(","sender":"@alice:remote.example.org","depth":1,"origin_server_ts":1000,)"
            R"("prev_events":["$gone","$gone"],"auth_events":["$gone","$gone"],"hashes":{"sha256":"aGFzaA"},)"
            R"("content":{"room_version":"10"},"signatures":{"remote.example.org":{"ed25519:auto":"aaaa"}}})");
        for (auto index = 0; index < 200; ++index)
        {
            add(member_event(room_id, "@member" + std::to_string(index) + ":remote.example.org", "join", index + 2));
        }
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        WHEN("the snapshot is ingested")
        {
            auto const before = store.state_rows_examined.value();
            auto const ingested = merovingian::homeserver::ingest_send_join_state(runtime, room_id, snapshot, policy);

            THEN("every entry is recorded with its real signature, and only the entries' own rows were read")
            {
                REQUIRE(ingested.recorded_state_events == snapshot.size());
                REQUIRE(ingested.joined_members.size() == 200U);
                REQUIRE(store.state.size() == 2000U + snapshot.size());
                // Two lookups for each entry: one prepares its statements, one changes the row.
                REQUIRE(store.state_rows_examined.value() - before <= snapshot.size() * 2U);
                REQUIRE(std::ranges::count_if(store.event_signatures, [](auto const& row) {
                            return row.server_name == "remote.example.org" && row.signature == "aaaa";
                        }) == static_cast<std::ptrdiff_t>(snapshot.size()));
                REQUIRE(store.event_signatures.size() == snapshot.size());
                REQUIRE(std::ranges::count(store.event_edges, std::string{"$gone"},
                                           &merovingian::database::PersistentEventEdge::prev_event_id) == 1);
            }
        }

        std::filesystem::remove(path);
    }
}
