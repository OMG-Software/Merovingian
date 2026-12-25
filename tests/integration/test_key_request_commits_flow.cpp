// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// One client request makes a fixed number of database commits, whatever its body lists (ADR-0901, ADR-0921). Each
// commit waits for the disk with runtime.mutex held, so one commit for each key, session or remote server let one
// request stop every other one for up to minutes. The cost is counted with `committed_transaction_count`, never timed.
//
// Spec: Matrix Client-Server API v1.19, "Server-side key backups", POST /keys/upload, POST /keys/claim
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#server-side-key-backups

#include "../support/E2eeCapsSupport.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/SqliteInsertFault.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/KeyQuery.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::LocalHttpResponse;

constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto room_path = std::string_view{"/_matrix/client/v3/room_keys/keys/!r:example.org?version=1"};
constexpr auto batch_path = std::string_view{"/_matrix/client/v3/room_keys/keys?version=1"};

[[nodiscard]] auto call(ClientServerRuntime& runtime, std::string const& token, std::string method,
                        std::string_view target, std::string body) -> LocalHttpResponse
{
    return merovingian::homeserver::handle_client_server_request(
               runtime, {std::move(method), std::string{target}, token, std::move(body)})
        .response;
}

// `{"<prefix>0":<value>,...}` with `count` members.
[[nodiscard]] auto members(std::string_view prefix, std::size_t count, std::string_view value) -> std::string
{
    auto body = std::string{"{"};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        body += (index == 0U ? "\"" : ",\"") + std::string{prefix} + std::to_string(index) + "\":" + std::string{value};
    }
    return body + "}";
}

[[nodiscard]] auto sessions_body(std::string_view prefix, std::size_t count, std::string_view value = "{}")
    -> std::string
{
    return R"({"sessions":)" + members(prefix, count, value) + "}";
}

auto create_backup_version(ClientServerRuntime& runtime, std::string const& token) -> void
{
    REQUIRE(call(runtime, token, "POST", "/_matrix/client/v3/room_keys/version",
                 R"({"algorithm":"m.megolm_backup.v1","auth_data":{}})")
                .status == 200U);
}

// Makes one request and returns the commits it made; it must be answered 200.
[[nodiscard]] auto commits_of(ClientServerRuntime& runtime, std::string const& token, std::string method,
                              std::string_view target, std::string body) -> std::size_t
{
    auto const& store = runtime.homeserver.database.persistent_store;
    auto const before = db::committed_transaction_count(store);
    auto const status = call(runtime, token, std::move(method), target, std::move(body)).status;
    REQUIRE(status == 200U);
    return static_cast<std::size_t>(db::committed_transaction_count(store) - before);
}

} // namespace

SCENARIO("a key backup upload of one room is one transaction, however many sessions it holds",
         "[integration][key-backup][security][adr-0921]")
{
    GIVEN("alice, who has a key backup")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup_version(runtime, token);

        WHEN("she uploads one session, and then five")
        {
            auto const for_one = commits_of(runtime, token, "PUT", room_path, sessions_body("one", 1U));
            auto const for_five = commits_of(runtime, token, "PUT", room_path, sessions_body("five", 5U));

            THEN("all are stored and five cost as many commits as one")
            {
                REQUIRE(store.key_backup_sessions.size() == 6U);
                REQUIRE(for_five == for_one);
                REQUIRE(for_five <= 2U);
            }
        }

        WHEN("an upload offers a better key for one held session, a worse key for another, and a new session")
        {
            REQUIRE(call(runtime, token, "PUT", room_path,
                         R"({"sessions":{"a":{"first_message_index":5},"b":{"first_message_index":5}}})")
                        .status == 200U);
            REQUIRE(call(runtime, token, "PUT", room_path,
                         R"({"sessions":{"a":{"first_message_index":1},"b":{"first_message_index":9},"c":{}}})")
                        .status == 200U);

            THEN("the better key replaces, the worse one is not kept, and the new session is stored")
            {
                REQUIRE(store.key_backup_sessions.size() == 3U);
                auto const json_of = [&store](std::string_view session) {
                    auto const* held = db::find_key_backup_session(store, alice, "1", "!r:example.org", session);
                    REQUIRE(held != nullptr);
                    return held->json;
                };
                REQUIRE(json_of("a") == R"({"first_message_index":1})");
                REQUIRE(json_of("b") == R"({"first_message_index":5})");
                REQUIRE(json_of("c") == "{}");
            }
        }
    }
}

// The time a transaction holds the lock grows with its rows, so the rows of one request have a limit as well.
SCENARIO("one key backup upload holds at most 5000 sessions", "[integration][key-backup][security][adr-0921]")
{
    GIVEN("alice, who has a key backup")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup_version(runtime, token);
        // Two rooms with `first` and `second` sessions.
        auto const two_rooms = [](std::size_t first, std::size_t second) {
            return R"({"rooms":{"!a:example.org":)" + sessions_body("s", first) + R"(,"!b:example.org":)" +
                   sessions_body("s", second) + "}}";
        };

        WHEN("she uploads 5000 sessions of one room")
        {
            auto const response = call(runtime, token, "PUT", room_path, sessions_body("s", 5000U));

            THEN("all are stored")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(store.key_backup_sessions.size() == 5000U);
            }
        }

        WHEN("she uploads 5001 sessions of one room")
        {
            auto const response = call(runtime, token, "PUT", room_path, sessions_body("s", 5001U));

            THEN("the request is refused with 413 and nothing is stored")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(response.body.find("M_TOO_LARGE") != std::string::npos);
                REQUIRE(store.key_backup_sessions.empty());
            }
        }

        WHEN("she uploads 5000 sessions over two rooms")
        {
            auto const response = call(runtime, token, "PUT", batch_path, two_rooms(2500U, 2500U));

            THEN("all are stored")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(store.key_backup_sessions.size() == 5000U);
            }
        }

        WHEN("she uploads 5001 sessions over two rooms")
        {
            auto const response = call(runtime, token, "PUT", batch_path, two_rooms(2500U, 2501U));

            THEN("the request is refused with 413 and nothing is stored")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(response.body.find("M_TOO_LARGE") != std::string::npos);
                REQUIRE(store.key_backup_sessions.empty());
            }
        }
    }
}

SCENARIO("a key upload and a key claim make as many commits for many keys as for one",
         "[integration][keys][security][adr-0921]")
{
    GIVEN("alice, logged in, with no one-time keys")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);

        WHEN("she uploads one key, and then sixty with a fallback key")
        {
            auto const for_one =
                commits_of(runtime, token, "POST", "/_matrix/client/v3/keys/upload",
                           R"({"one_time_keys":)" + members("curve25519:A", 1U, R"("key")") + "}");
            auto const for_sixty = commits_of(runtime, token, "POST", "/_matrix/client/v3/keys/upload",
                                              R"({"fallback_keys":{"curve25519:F":"fallback"},"one_time_keys":)" +
                                                  members("curve25519:B", 60U, R"("key")") + "}");

            THEN("all are stored and sixty cost as many commits as one")
            {
                REQUIRE(store.one_time_keys.size() == 61U);
                REQUIRE(store.fallback_keys.size() == 1U);
                REQUIRE(for_sixty == for_one);
            }
        }

        WHEN("a claim names thirty devices with a one-time key, one with a fallback key and one with neither")
        {
            for (auto index = 0; index < 31; ++index)
            {
                REQUIRE(db::store_one_time_key(
                    store, {std::string{alice}, "D" + std::to_string(index), "curve25519:K", R"("one-time")"}));
            }
            REQUIRE(db::store_fallback_key(store, {std::string{alice}, "FB", "curve25519:F", R"("fallback")"}));
            auto const claim_of = [](std::string const& devices) {
                return R"({"one_time_keys":{"@alice:example.org":)" + devices + "}}";
            };
            auto const for_one = commits_of(runtime, token, "POST", "/_matrix/client/v3/keys/claim",
                                            claim_of(R"({"D30":"curve25519"})"));
            auto devices = members("D", 30U, R"("curve25519")");
            devices.pop_back();
            devices += R"(,"FB":"curve25519","NONE":"curve25519"})";
            auto const before = db::committed_transaction_count(store);
            auto const response =
                call(runtime, token, "POST", "/_matrix/client/v3/keys/claim", claim_of(std::move(devices)));
            auto const for_many = db::committed_transaction_count(store) - before;

            THEN("each gets its key, the fallback key stays, and the claim costs as many commits as one device")
            {
                REQUIRE(response.status == 200U);
                auto const body = merovingian::tests::parse_object(response.body);
                auto const* users = merovingian::tests::object_member_as_object(body, "one_time_keys");
                REQUIRE(users != nullptr);
                auto const* answered = merovingian::tests::object_member_as_object(*users, alice);
                REQUIRE(answered != nullptr);
                REQUIRE(answered->size() == 31U);
                REQUIRE(response.body.find(R"("FB":{"curve25519:F":"fallback"})") != std::string::npos);
                REQUIRE(response.body.find("NONE") == std::string::npos);
                REQUIRE(store.one_time_keys.empty());
                REQUIRE(store.fallback_keys.size() == 1U);
                REQUIRE(for_many == for_one);
            }
        }
    }
}

// ADR-0901: the keys are still there, so an answer without them would be false.
SCENARIO("a key claim that cannot be stored is an error and not a device without one-time keys",
         "[integration][keys][security][adr-0901]")
{
    GIVEN("a device of alice with a one-time key and a fallback key, in a file")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-claim-fault", ".sqlite3");
        auto config = merovingian::tests::caps_config(100U, 100U, 100U);
        config.database().backend = merovingian::config::DatabaseBackend::sqlite;
        config.database().sqlite_path = path.string();
        auto started = merovingian::homeserver::start_client_server(std::move(config));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        REQUIRE(db::store_one_time_key(store, {std::string{alice}, "D", "curve25519:K", R"("one-time")"}));
        REQUIRE(db::store_fallback_key(store, {std::string{alice}, "D", "curve25519:F", R"("fallback")"}));
        auto const body = std::string{R"({"one_time_keys":{"@alice:example.org":{"D":"curve25519"}}})"};
        auto const claim = [&] {
            return call(runtime, token, "POST", "/_matrix/client/v3/keys/claim", body);
        };

        WHEN("a client and a server claim while the key cannot be deleted, and the client again after that")
        {
            auto fault = std::optional<merovingian::tests::SqliteInsertFault>{};
            fault.emplace(path, "one_time_keys", "refuse_claim", std::string_view{}, "DELETE");
            auto const refused = claim();
            auto const for_server =
                merovingian::federation::build_one_time_keys_claim_response(store, body, "example.org");
            fault.reset();
            auto const answered = claim();

            THEN("neither gets the fallback key, and the client then gets the one-time key")
            {
                REQUIRE(refused.status == 500U);
                REQUIRE(refused.body.find("M_UNKNOWN") != std::string::npos);
                REQUIRE(for_server.empty());
                REQUIRE(answered.status == 200U);
                REQUIRE(answered.body.find("one-time\"") != std::string::npos);
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("an EDU for the servers of a room is queued with as many commits for forty servers as for one",
         "[integration][federation][edu][security][adr-0921]")
{
    GIVEN("alice in a room with one remote server and in a room with forty")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        // Never started, so what is queued stays in the durable queue.
        auto config = merovingian::federation::DispatchWorkerConfig{};
        config.origin = runtime.homeserver.config.server().server_name;
        config.key_id = "ed25519:test";
        runtime.homeserver.dispatch_worker = std::make_unique<merovingian::federation::DispatchWorker>(
            std::move(config), *runtime.homeserver.outbound_client,
            [](std::string_view) {
                return std::optional<merovingian::federation::ServerDiscoveryResult>{};
            },
            merovingian::federation::DispatchClock{}, merovingian::federation::DispatchSleep{}, &store);
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const add_room = [&runtime](std::string const& room_id, std::size_t servers) {
            auto room = merovingian::homeserver::LocalRoom{};
            room.room_id = room_id;
            room.creator_user_id = alice;
            std::ignore = room.members.add(std::string{alice});
            for (auto index = std::size_t{0U}; index < servers; ++index)
            {
                std::ignore = room.members.add("@bob:s" + std::to_string(index) + ".example.net");
            }
            runtime.homeserver.database.rooms.push_back(std::move(room));
        };
        add_room("!one:example.org", 1U);
        add_room("!forty:example.org", 40U);
        auto const receipt = [](std::string const& room_id) {
            return "/_matrix/client/v3/rooms/" + room_id + "/receipt/m.read/$event:example.org";
        };

        WHEN("she sends a receipt in each room")
        {
            auto const for_one = commits_of(runtime, token, "POST", receipt("!one:example.org"), "{}");
            auto const queued_for_one = store.federation_transactions.size();
            auto const for_forty = commits_of(runtime, token, "POST", receipt("!forty:example.org"), "{}");

            THEN("each server is queued its EDU and forty cost as many commits as one")
            {
                REQUIRE(queued_for_one == 1U);
                REQUIRE(store.federation_transactions.size() == 41U);
                REQUIRE(for_forty == for_one);
            }
        }
    }
}
