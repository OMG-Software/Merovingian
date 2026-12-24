// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/AdminSecondFactor.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
class NulHttpSqliteCleanup final
{
public:
    explicit NulHttpSqliteCleanup(std::filesystem::path path)
        : path_{std::move(path)}
    {
    }
    ~NulHttpSqliteCleanup() noexcept
    {
        auto error = std::error_code{};
        for (auto const suffix : {"", "-wal", "-shm", "-journal"})
        {
            std::ignore = std::filesystem::remove(path_.string() + suffix, error);
        }
    }
    NulHttpSqliteCleanup(NulHttpSqliteCleanup const&) = delete;
    auto operator=(NulHttpSqliteCleanup const&) -> NulHttpSqliteCleanup& = delete;

private:
    std::filesystem::path path_;
};

// Compare only business rows; a refusal may legitimately append an audit row.
// Length-prefix fields and compare booleans so no event payload is printed.
[[nodiscard]] auto nul_business_snapshot(merovingian::database::PersistentStore const& store)
    -> std::vector<std::string>
{
    auto rows = std::vector<std::string>{};
    auto const append = [&rows](std::vector<std::string> const& fields) {
        auto encoded = std::string{};
        for (auto const& field : fields)
        {
            encoded += std::to_string(field.size()) + ":" + field;
        }
        rows.push_back(std::move(encoded));
    };
    for (auto const& row : store.rooms)
        append({"room", row.room_id, row.creator_user_id, std::to_string(row.directory_public)});
    for (auto const& row : store.memberships)
        append({"membership", row.room_id, row.user_id, row.membership, std::to_string(row.stream_ordering)});
    for (auto const& row : store.invites)
    {
        append({"invite", row.room_id, row.user_id, row.sender_user_id, row.event_id, row.signed_event_json,
                std::to_string(row.stream_ordering)});
        for (auto const& state : row.invite_state_events_json)
        {
            append({"invite-state", row.event_id, state});
        }
    }
    for (auto const& row : store.events)
        append({"event", row.event_id, row.room_id, row.sender_user_id, row.json, std::to_string(row.depth),
                std::to_string(row.stream_ordering), row.status});
    for (auto const& row : store.state)
        append({"state", row.room_id, row.event_type, row.state_key, row.event_id});
    for (auto const& row : store.state_transitions)
        append({"transition", row.room_id, row.event_type, row.state_key, row.event_id, row.previous_event_id});
    for (auto const& row : store.state_groups)
        append({"group", row.state_group_id, row.room_id, row.parent_state_group_id.value_or(""),
                std::to_string(row.delta_depth)});
    for (auto const& row : store.state_group_state)
        append({"group-state", row.state_group_id, row.event_type, row.state_key, row.event_id});
    for (auto const& row : store.event_state_groups)
        append({"event-group", row.event_id, row.state_group_id});
    for (auto const& row : store.event_edges)
        append({"edge", row.event_id, row.prev_event_id});
    for (auto const& row : store.event_auth)
        append({"auth", row.event_id, row.auth_event_id});
    for (auto const& row : store.event_signatures)
        append({"signature", row.event_id, row.server_name, row.key_id, row.signature});
    for (auto const& row : store.forward_extremities.rows())
        append({"extremity", row.room_id, row.event_id});
    append({"event-watermark", std::to_string(store.event_stream_watermark)});
    append({"sync-watermark", std::to_string(store.next_sync_stream_id)});
    std::ranges::sort(rows);
    return rows;
}
} // namespace

SCENARIO("NUL path components receive controlled HTTP rejection before room mutation",
         "[database][homeserver][db6][db6-http-admission]")
{
    GIVEN("an authenticated owner of a real SQLite-backed room")
    {
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        auto const path = merovingian::tests::temporary_directory() /
                          ("merovingian-db6-http-" +
                           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite3");
        auto const cleanup = NulHttpSqliteCleanup{path};
        database.sqlite_path = path.string();
        auto server = merovingian::config::ServerConfig{};
        auto const origin = std::string{"https://db6-origin.example"};
        server.cors.allowed_origins = {origin};
        auto config = merovingian::config::Config{
            server,   merovingian::config::ListenersConfig{},        database,
            security, merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}};
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = merovingian::homeserver::register_local_user(
            runtime.homeserver, "db6_paths",
            std::string(16U, 'r') + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                char{'A'} + char{'!'},
            merovingian::tests::registration_token);
        REQUIRE(owner.ok);
        auto const session = merovingian::homeserver::login_local_user_by_id(runtime.homeserver, owner.value, "DB6");
        REQUIRE(session.ok);
        auto const room = merovingian::homeserver::create_room(runtime.homeserver, session.value);
        REQUIRE(room.ok);
        auto const prefix = "/_matrix/client/v3/rooms/" + room.value + "/state/org.example.db6/";
        auto const events_before = runtime.homeserver.database.persistent_store.events.size();
        auto const state_before = runtime.homeserver.database.persistent_store.state.size();
        auto const stream_before = runtime.homeserver.database.next_stream_ordering;

        WHEN("raw and percent-encoded NUL components reach either public dispatcher")
        {
            THEN("every request completes with 400 without leaking a decoding exception or allocating event state")
            {
                auto const targets = std::vector<std::string>{
                    prefix + "%00head",
                    prefix + "mid%00dle",
                    prefix + "tail%00",
                    prefix + std::string{"raw\0key", 7U},
                    "/_matrix/client/v3/rooms/" + room.value + "%00/state/org.example.db6/key",
                    "/_matrix/client/v3/rooms/" + room.value + "/state/org.example.db6%00/key"
                };
                for (auto const& target : targets)
                {
                    for (auto const through_client : {false, true})
                    {
                        auto const request = merovingian::homeserver::LocalHttpRequest{
                            "PUT", target, session.value, "{}", {{"Origin", origin}}};
                        auto response = std::optional<merovingian::homeserver::LocalHttpResponse>{};
                        auto escaped = false;
                        try
                        {
                            response =
                                through_client
                                    ? merovingian::homeserver::handle_client_server_request(runtime, request).response
                                    : merovingian::homeserver::handle_local_http_request(runtime.homeserver, request);
                        }
                        catch (std::invalid_argument const&)
                        {
                            escaped = true;
                        }
                        CHECK_FALSE(escaped);
                        CHECK(response.has_value());
                        if (response.has_value())
                        {
                            CHECK(response->status == 400U);
                            if (through_client)
                            {
                                CHECK(response->body.find("M_INVALID_PARAM") != std::string::npos);
                                CHECK(std::ranges::any_of(response->headers, [&origin](auto const& header) {
                                    return header.first == "Access-Control-Allow-Origin" && header.second == origin;
                                }));
                                CHECK(std::ranges::any_of(response->headers, [](auto const& header) {
                                    return header.first == "Vary" && header.second == "Origin";
                                }));
                            }
                            else
                            {
                                CHECK(response->errcode == "M_INVALID_PARAM");
                            }
                        }
                        CHECK(runtime.homeserver.database.persistent_store.events.size() == events_before);
                        CHECK(runtime.homeserver.database.persistent_store.state.size() == state_before);
                        CHECK(runtime.homeserver.database.next_stream_ordering == stream_before);
                    }
                }
            }
        }
    }
}

SCENARIO("Path admission decodes once and does not reject NUL data in unrelated query values",
         "[database][homeserver][db6][db6-http-compatibility]")
{
    GIVEN("a running client-server runtime")
    {
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        auto started = merovingian::homeserver::start_client_server(merovingian::config::Config{
            merovingian::config::ServerConfig{}, merovingian::config::ListenersConfig{},
            merovingian::tests::in_memory_database_config(), security, merovingian::config::ClientRateLimitsConfig{},
            merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);

        WHEN("a public endpoint carries an encoded NUL only in its query, or a literal percent escape in its path")
        {
            THEN("query data and a once-encoded percent sign do not become invalid path NULs")
            {
                auto const query = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/versions?unused=%00", {}, {}});
                auto const ordinary_query = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/versions?unused=ordinary", {}, {}});
                REQUIRE(ordinary_query.response.status != 400U);
                CHECK(query.response.status == ordinary_query.response.status);
                auto const literal = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/unknown/%2500", {}, {}});
                CHECK(literal.response.status != 400U);
            }
        }
    }
}

SCENARIO("Unrelated query values never become room operation path components",
         "[database][homeserver][integration][db6][db6-query-path]")
{
    GIVEN("an authenticated owner and a real SQLite room with visible events")
    {
        namespace hs = merovingian::homeserver;
        namespace db = merovingian::database;
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        auto const path = merovingian::tests::temporary_directory() /
                          ("db6-query-path-" +
                           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite");
        // Each run owns its SQLite file, so the reopen checks below read only this scenario's data.
        auto const cleanup = NulHttpSqliteCleanup{path};
        database.sqlite_path = path.string();
        auto started = hs::start_client_server(merovingian::config::Config{
            merovingian::config::ServerConfig{}, merovingian::config::ListenersConfig{}, database, security,
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = hs::register_local_user(
            runtime.homeserver, "db6_paths",
            std::string(16U, 'r') + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                char{'A'} + char{'!'},
            merovingian::tests::registration_token);
        REQUIRE(owner.ok);
        auto const session = hs::login_local_user_by_id(runtime.homeserver, owner.value, "DB6");
        REQUIRE(session.ok);
        // A real owner and room: every request below is valid, so a failure can only come from the query text.
        auto const room = hs::create_room(runtime.homeserver, session.value);
        REQUIRE(room.ok);
        auto const prefix = "/_matrix/client/v3/rooms/" + room.value;
        // dispatch() fails on any escaped exception and on any status but 200: a query value must never reach a path
        // parser.
        auto const dispatch = [&](std::string method, std::string target, std::string body) {
            auto response = std::optional<hs::LocalHttpResponse>{};
            auto escaped = false;
            try
            {
                response = hs::handle_client_server_request(runtime, {method, target, session.value, body}).response;
            }
            catch (std::invalid_argument const&)
            {
                escaped = true;
            }
            CHECK_FALSE(escaped);
            CHECK(response.has_value());
            if (response.has_value())
            {
                CHECK(response->status == 200U);
            }
            return response;
        };
        auto const seed =
            hs::send_event(runtime.homeserver, session.value, room.value,
                           R"({"type":"org.example.db6","state_key":"read","content":{"value":"read-control"}})");
        REQUIRE(seed.ok);
        // The control read, taken before any query is added, is the body every later read must still equal.
        auto const read_control = dispatch("GET", prefix + "/state/org.example.db6/read", {});
        REQUIRE(read_control.has_value());
        REQUIRE(read_control->status == 200U);
        WHEN("ordinary, encoded NUL and encoded percent query values accompany valid room operations")
        {
            THEN("IDs, transaction scope, state keys, report targets and typing subjects remain the path values")
            {
                auto index = 0U;
                // Cover no query, an ordinary one, an encoded NUL, an encoded percent and a literal NUL byte.
                for (auto const& query : {
                         std::string{},
                         std::string{"?unused=ordinary"},
                         std::string{"?unused=%00"},
                         std::string{"?unused=%2500"},
                         std::string{"?unused=raw\0text", 16U}
                })
                {
                    auto const suffix = std::to_string(index++);
                    auto const txn = "send-" + suffix;
                    auto const message_path = prefix + "/send/m.room.message/" + txn;
                    auto const sent =
                        dispatch("PUT", message_path + query, R"({"msgtype":"m.text","body":"query-control"})");
                    if (sent.has_value() && sent->status == 200U)
                    {
                        // A transaction is scoped by its path ID: the stored record must exist and a replay without the
                        // query must return the same body.
                        auto const cached =
                            db::find_client_txn_event_id(runtime.homeserver.database.persistent_store, owner.value,
                                                         "DB6", room.value, "m.room.message", txn);
                        CHECK(cached.has_value());
                        auto const count = runtime.homeserver.database.persistent_store.events.size();
                        auto const replay =
                            dispatch("PUT", message_path, R"({"msgtype":"m.text","body":"query-control"})");
                        if (replay.has_value())
                        {
                            CHECK((replay->body == sent->body));
                        }
                        CHECK(runtime.homeserver.database.persistent_store.events.size() == count);
                    }
                    // State keys come from the path alone: the written key must be durable after reopening SQLite.
                    auto const state_key = "write-" + suffix;
                    auto const state_path = prefix + "/state/org.example.db6/" + state_key;
                    auto const content = "{\"value\":" + suffix + "}";
                    auto const state_sent = dispatch("PUT", state_path + query, content);
                    if (state_sent.has_value() && state_sent->status == 200U)
                    {
                        auto const state_read = dispatch("GET", state_path, {});
                        if (state_read.has_value())
                        {
                            CHECK((state_read->body == content));
                        }
                        auto reopened = db::open_sqlite_persistent_store(path.string());
                        REQUIRE(reopened.ok);
                        CHECK(std::ranges::any_of(reopened.store.state, [&](auto const& row) {
                            return row.room_id == room.value && row.event_type == "org.example.db6" &&
                                   row.state_key == state_key;
                        }));
                    }
                    auto const read = dispatch("GET", prefix + "/state/org.example.db6/read" + query, {});
                    if (read.has_value())
                    {
                        CHECK((read->body == read_control->body));
                    }
                    // A fresh event per case gives report and redact a target that no earlier case touched.
                    auto const event = hs::send_event(
                        runtime.homeserver, session.value, room.value,
                        R"({"type":"m.room.message","content":{"msgtype":"m.text","body":"report-and-redact"}})");
                    REQUIRE(event.ok);
                    auto const report =
                        dispatch("POST", prefix + "/report/" + event.value + query, R"({"reason":"query-control"})");
                    if (report.has_value() && report->status == 200U)
                    {
                        auto const reports = db::load_audit_events_by_type_prefix(
                            runtime.homeserver.database.persistent_store, "trust_safety.", 1000U);
                        CHECK(std::ranges::any_of(reports, [&](auto const& row) {
                            return row.target == event.value;
                        }));
                    }
                    auto const redact_txn = "redact-" + suffix;
                    auto const redact_path = prefix + "/redact/" + event.value + "/" + redact_txn;
                    auto const redacted = dispatch("PUT", redact_path + query, "{}");
                    if (redacted.has_value() && redacted->status == 200U)
                    {
                        CHECK(db::find_client_txn_event_id(runtime.homeserver.database.persistent_store, owner.value,
                                                           "DB6", room.value, "redact/" + event.value, redact_txn)
                                  .has_value());
                        auto const replay = dispatch("PUT", redact_path, "{}");
                        if (replay.has_value())
                        {
                            CHECK((replay->body == redacted->body));
                        }
                    }
                    // The typing subject is the path user ID, never a value carried by the query.
                    auto const typing_path = prefix + "/typing/" + owner.value;
                    auto const typing = dispatch("PUT", typing_path + query, R"({"typing":true,"timeout":30000})");
                    if (typing.has_value() && typing->status == 200U)
                    {
                        CHECK(std::ranges::any_of(runtime.homeserver.typing_users, [&](auto const& row) {
                            return row.room_id == room.value && row.user_id == owner.value && row.typing;
                        }));
                    }
                    auto const stopped = dispatch("PUT", typing_path, R"({"typing":false})");
                    REQUIRE(stopped.has_value());
                    REQUIRE(stopped->status == 200U);
                }
            }
        }
    }
}

SCENARIO("To-device, user metadata and knock path identities ignore unrelated query text",
         "[database][homeserver][integration][db6][db6-extra-query-path]")
{
    GIVEN("a real SQLite server with authenticated local sender and knocking user")
    {
        namespace hs = merovingian::homeserver;
        namespace db = merovingian::database;
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        auto const path = merovingian::tests::temporary_directory() /
                          ("db6-extra-query-" +
                           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite");
        // Each run owns its SQLite file, so the reopen checks below read only this scenario's data.
        auto const cleanup = NulHttpSqliteCleanup{path};
        database.sqlite_path = path.string();
        auto started = hs::start_client_server(merovingian::config::Config{
            merovingian::config::ServerConfig{}, merovingian::config::ListenersConfig{}, database, security,
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = hs::register_local_user(
            runtime.homeserver, "db6_extra",
            std::string(16U, 'r') + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                char{'A'} + char{'!'},
            merovingian::tests::registration_token);
        REQUIRE(owner.ok);
        auto const session = hs::login_local_user_by_id(runtime.homeserver, owner.value, "DB6");
        REQUIRE(session.ok);
        // A second user is the knocker, so the knock is a cross-user action on the owner's room.
        auto const visitor = hs::register_local_user(
            runtime.homeserver, "db6_knocker",
            std::string(16U, 'r') + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                char{'A'} + char{'!'},
            merovingian::tests::registration_token);
        REQUIRE(visitor.ok);
        auto const visitor_session = hs::login_local_user_by_id(runtime.homeserver, visitor.value, "DB6");
        REQUIRE(visitor_session.ok);
        // request() fails on any escaped exception and on any status but 200: a query value must never reach a path
        // parser.
        auto const request = [&](hs::LocalHttpRequest const& req) {
            auto response = std::optional<hs::LocalHttpResponse>{};
            auto escaped = false;
            try
            {
                response = hs::handle_client_server_request(runtime, req).response;
            }
            catch (std::invalid_argument const&)
            {
                escaped = true;
            }
            CHECK_FALSE(escaped);
            CHECK(response.has_value());
            if (response.has_value())
            {
                CHECK(response->status == 200U);
            }
            return response;
        };
        auto const user_path = "/_matrix/client/v3/user/" + owner.value;
        WHEN("valid requests carry ordinary, NUL or literal percent values outside the path")
        {
            THEN("original transaction IDs and metadata keys are durable and the intended room receives the knock")
            {
                auto index = 0U;
                // Cover no query, an ordinary one, an encoded NUL, an encoded percent and a literal NUL byte.
                for (auto const& query : {
                         std::string{},
                         std::string{"?unused=ordinary"},
                         std::string{"?unused=%00"},
                         std::string{"?unused=%2500"},
                         std::string{"?unused=raw\0text", 16U}
                })
                {
                    auto const suffix = std::to_string(index++);
                    auto const txn = "device-" + suffix;
                    auto const device_path = "/_matrix/client/v3/sendToDevice/org.example.db6/" + txn;
                    auto const messages = "{\"messages\":{\"" + owner.value + "\":{\"*\":{\"value\":" + suffix + "}}}}";
                    // To-device transactions are scoped by the path ID: the replay without the query must queue nothing
                    // new.
                    auto const queued_before = runtime.homeserver.database.persistent_store.to_device_messages.size();
                    auto const delivered = request({"PUT", device_path + query, session.value, messages});
                    if (delivered.has_value() && delivered->status == 200U)
                    {
                        CHECK(db::find_client_txn_event_id(runtime.homeserver.database.persistent_store, owner.value,
                                                           "DB6", "", "org.example.db6", txn)
                                  .has_value());
                        CHECK(runtime.homeserver.database.persistent_store.to_device_messages.size() > queued_before);
                        auto const queued_after =
                            runtime.homeserver.database.persistent_store.to_device_messages.size();
                        auto const replay = request({"PUT", device_path, session.value, messages});
                        CHECK(replay.has_value());
                        CHECK(runtime.homeserver.database.persistent_store.to_device_messages.size() == queued_after);
                    }
                    // Account data is keyed by the path type; the stored row must survive reopening SQLite.
                    auto const type = "org.example.db6." + suffix;
                    auto const account_path = user_path + "/account_data/" + type;
                    auto const content = "{\"value\":" + suffix + "}";
                    auto const stored = request({"PUT", account_path + query, session.value, content});
                    if (stored.has_value() && stored->status == 200U)
                    {
                        auto const read = request({"GET", account_path, session.value, {}});
                        if (read.has_value())
                        {
                            CHECK((read->body == content));
                        }
                        auto const query_read = request({"GET", account_path + query, session.value, {}});
                        if (query_read.has_value())
                        {
                            CHECK((query_read->body == content));
                        }
                        auto reopened = db::open_sqlite_persistent_store(path.string());
                        REQUIRE(reopened.ok);
                        CHECK(std::ranges::any_of(reopened.store.account_data, [&](auto const& row) {
                            return row.user_id == owner.value && row.room_id.empty() && row.event_type == type &&
                                   row.content_json == content;
                        }));
                    }
                    // A fresh room per case, so each tag and knock targets a room no earlier case touched.
                    auto const room = hs::create_room(runtime.homeserver, session.value);
                    REQUIRE(room.ok);
                    auto const tags_path = user_path + "/rooms/" + room.value + "/tags";
                    auto const tag = "org.example.db6." + suffix;
                    auto const tagged = request({"PUT", tags_path + "/" + tag + query, session.value, "{}"});
                    if (tagged.has_value() && tagged->status == 200U)
                    {
                        auto const read = request({"GET", tags_path, session.value, {}});
                        if (read.has_value())
                        {
                            CHECK(read->body.find("\"" + tag + "\"") != std::string::npos);
                        }
                        auto const query_read = request({"GET", tags_path + query, session.value, {}});
                        if (read.has_value() && query_read.has_value())
                        {
                            CHECK((read->body == query_read->body));
                        }
                        auto const deleted = request({"DELETE", tags_path + "/" + tag + query, session.value, {}});
                        CHECK(deleted.has_value());
                        auto const after = request({"GET", tags_path, session.value, {}});
                        if (after.has_value())
                        {
                            CHECK((after->body == "{\"tags\":{}}"));
                        }
                    }
                    // Knocking needs a knock join rule, so the room is switched to it first.
                    auto const rule = hs::send_event(
                        runtime.homeserver, session.value, room.value,
                        R"({"type":"m.room.join_rules","state_key":"","content":{"join_rule":"knock"}})");
                    REQUIRE(rule.ok);
                    auto const knock = request(
                        {"POST", "/_matrix/client/v3/knock/" + room.value + query, visitor_session.value, "{}"});
                    if (knock.has_value() && knock->status == 200U)
                    {
                        CHECK(std::ranges::any_of(runtime.homeserver.database.persistent_store.memberships,
                                                  [&](auto const& row) {
                                                      return row.room_id == room.value &&
                                                             row.user_id == visitor.value && row.membership == "knock";
                                                  }));
                        auto reopened = db::open_sqlite_persistent_store(path.string());
                        REQUIRE(reopened.ok);
                        CHECK(std::ranges::any_of(reopened.store.memberships, [&](auto const& row) {
                            return row.room_id == room.value && row.user_id == visitor.value &&
                                   row.membership == "knock";
                        }));
                    }
                }
            }
        }
    }
}

SCENARIO("Recognized join-server query parameters reject NUL without escaping either dispatcher",
         "[database][homeserver][db6][db6-join-query]")
{
    GIVEN("an authenticated owner in a real in-process room")
    {
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        auto const path = merovingian::tests::temporary_directory() /
                          ("db6-join-hints-" +
                           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite");
        auto const cleanup = NulHttpSqliteCleanup{path};
        database.sqlite_path = path.string();
        auto started = merovingian::homeserver::start_client_server(merovingian::config::Config{
            merovingian::config::ServerConfig{}, merovingian::config::ListenersConfig{}, database, security,
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = merovingian::homeserver::register_local_user(
            runtime.homeserver, "db6_query",
            std::string(16U, 'r') + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
                char{'A'} + char{'!'},
            merovingian::tests::registration_token);
        REQUIRE(owner.ok);
        auto const session = merovingian::homeserver::login_local_user_by_id(runtime.homeserver, owner.value, "DB6");
        REQUIRE(session.ok);
        // The owner is already in the room, so a join without a bad hint succeeds; only the hint can change the
        // outcome.
        auto const room = merovingian::homeserver::create_room(runtime.homeserver, session.value);
        REQUIRE(room.ok);
        auto const prefix = "/_matrix/client/v3/join/" + room.value + "?";

        WHEN("a recognized server hint contains literal or once-decoded NUL")
        {
            THEN("it returns a controlled invalid-parameter response without event or state allocation")
            {
                // Run the same request through both dispatchers, the client-server one and the local router.
                for (auto const through_client : {true, false})
                {
                    auto const route = through_client ? prefix : "/_matrix/client/v3/rooms/" + room.value + "/join?";
                    auto const control = through_client ? merovingian::homeserver::handle_client_server_request(
                                                              runtime, {"POST", route, session.value, "{}"})
                                                              .response
                                                        : merovingian::homeserver::handle_local_http_request(
                                                              runtime.homeserver, {"POST", route, session.value, "{}"});
                    // The control join proves the route works before any NUL is added.
                    REQUIRE(control.status == 200U);
                    for (auto const& parameter : {std::string{"via="}, std::string{"server_name="}})
                    {
                        for (auto const& value : {
                                 std::string{"%00head"},
                                 std::string{"mid%00dle"},
                                 std::string{"tail%00"},
                                 std::string{"raw\0host", 8U}
                        })
                        {
                            // Snapshot the in-memory and durable stores first: a refused hint must allocate no event,
                            // state or stream position.
                            auto const events_before = runtime.homeserver.database.persistent_store.events.size();
                            auto const state_before = runtime.homeserver.database.persistent_store.state.size();
                            auto const stream_before = runtime.homeserver.database.next_stream_ordering;
                            auto const snapshot_before =
                                nul_business_snapshot(runtime.homeserver.database.persistent_store);
                            auto reopened_before = merovingian::database::open_sqlite_persistent_store(path.string());
                            REQUIRE(reopened_before.ok);
                            auto const durable_before = nul_business_snapshot(reopened_before.store);
                            auto response = std::optional<merovingian::homeserver::LocalHttpResponse>{};
                            auto escaped = false;
                            try
                            {
                                auto const request = merovingian::homeserver::LocalHttpRequest{
                                    "POST", route + parameter + value, session.value, "{}"};
                                response = through_client
                                               ? merovingian::homeserver::handle_client_server_request(runtime, request)
                                                     .response
                                               : merovingian::homeserver::handle_local_http_request(runtime.homeserver,
                                                                                                    request);
                            }
                            // An escaping invalid_argument would mean the NUL reached a parser unchecked instead of
                            // being refused.
                            catch (std::invalid_argument const&)
                            {
                                escaped = true;
                            }
                            CHECK_FALSE(escaped);
                            CHECK(response.has_value());
                            if (response.has_value())
                            {
                                // The spec's error for a bad parameter is 400 M_INVALID_PARAM, never a 500 or a silent
                                // success.
                                CHECK(response->status == 400U);
                                CHECK(response->body.find("M_INVALID_PARAM") != std::string::npos);
                            }
                            CHECK(runtime.homeserver.database.persistent_store.events.size() == events_before);
                            CHECK(runtime.homeserver.database.persistent_store.state.size() == state_before);
                            CHECK(runtime.homeserver.database.next_stream_ordering == stream_before);
                            CHECK((nul_business_snapshot(runtime.homeserver.database.persistent_store) ==
                                   snapshot_before));
                            // Reopen SQLite to prove nothing was written durably either.
                            auto reopened_after = merovingian::database::open_sqlite_persistent_store(path.string());
                            REQUIRE(reopened_after.ok);
                            CHECK((nul_business_snapshot(reopened_after.store) == durable_before));
                        }
                    }
                    // Hints that are merely unusual (ordinary, a literal percent sequence, an unrelated key) must still
                    // be accepted.
                    for (auto const& query : {std::string{"via=ordinary.example"},
                                              std::string{"via=percent%2500.example"}, std::string{"unused=%00"}})
                    {
                        auto const request =
                            merovingian::homeserver::LocalHttpRequest{"POST", route + query, session.value, "{}"};
                        auto const response =
                            through_client
                                ? merovingian::homeserver::handle_client_server_request(runtime, request).response
                                : merovingian::homeserver::handle_local_http_request(runtime.homeserver, request);
                        CHECK(response.status == 200U);
                    }
                }
            }
        }
    }
}

// Spec: appendices.md, "Canonical JSON" and RFC 8259 section 8.1: JSON is UTF-8. A handler stores what it decodes from
// the request target and serves it back in JSON, so text that is not UTF-8 may not get past the dispatcher (ADR-0913).
// The first case is the harmful one: a to-device type of the byte 0xFF made every sync of the recipient an empty body.
SCENARIO("A request target that does not decode to UTF-8 is refused on every route that would store it",
         "[database][homeserver][integration][security][utf8-http-admission]")
{
    GIVEN("a user with a room, a device and a running server")
    {
        namespace hs = merovingian::homeserver;
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto started = hs::start_client_server(merovingian::config::Config{
            merovingian::config::ServerConfig{}, merovingian::config::ListenersConfig{},
            merovingian::tests::in_memory_database_config(), security, merovingian::config::ClientRateLimitsConfig{},
            merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = hs::register_local_user(runtime.homeserver, "utf8owner", "CorrectHorse7!",
                                                   merovingian::tests::registration_token);
        REQUIRE(owner.ok);
        auto const session = hs::login_local_user_by_id(runtime.homeserver, owner.value, "UTF8DEV");
        REQUIRE(session.ok);
        auto const room = hs::create_room(runtime.homeserver, session.value);
        REQUIRE(room.ok);
        auto& store = runtime.homeserver.database.persistent_store;
        auto const call = [&](std::string method, std::string target, std::string body) {
            return hs::handle_client_server_request(
                       runtime, {std::move(method), std::move(target), session.value, std::move(body)})
                .response;
        };
        auto const client = std::string{"/_matrix/client/v3"};
        auto const in_room = client + "/rooms/" + room.value;
        auto const as_user = client + "/user/" + owner.value;
        auto const to_device_body = R"({"messages":{")" + owner.value + R"(":{"UTF8DEV":{"k":"v"}}}})";

        WHEN("each route that stores or compares a path component gets the byte 0xFF, a lone surrogate or a cut "
             "sequence")
        {
            auto const before = nul_business_snapshot(store);
            struct Route final
            {
                std::string method{};
                std::string prefix{};
                std::string suffix{};
                std::string body{};
            };
            auto const routes = std::vector<Route>{
                {"PUT",  client + "/sendToDevice/m.",                           "/txn",           to_device_body                          },
                {"PUT",  client + "/sendToDevice/m.room_key/t",                 "",               to_device_body                          },
                {"PUT",  in_room + "/send/m.",                                  "/txn",           R"({"body":"x"})"                       },
                {"PUT",  in_room + "/send/m.room.message/t",                    "",               R"({"msgtype":"m.text","body":"x"})"    },
                {"PUT",  in_room + "/state/org.example.",                       "/key",           "{}"                                    },
                {"PUT",  in_room + "/state/org.example.type/k",                 "",               "{}"                                    },
                {"PUT",  in_room + "/redact/$event/t",                          "",               "{}"                                    },
                {"PUT",  as_user + "/account_data/org.example.",                "",               "{}"                                    },
                {"PUT",  as_user + "/rooms/" + room.value + "/account_data/o.", "",               "{}"                                    },
                {"PUT",  as_user + "/rooms/" + room.value + "/tags/u.",         "",               "{}"                                    },
                {"PUT",  client + "/profile/" + owner.value + "/org.example.",  "",               R"({"org.example.":"x"})"               },
                {"PUT",  client + "/directory/room/%23a",                       "%3Aexample.org", R"({"room_id":")" + room.value + R"("})"},
                {"PUT",  client + "/room_keys/keys/!r",                         "/s?version=1",   "{}"                                    },
                {"PUT",  client + "/devices/D",                                 "",               "{}"                                    },
                {"PUT",  client + "/pushrules/global/room/!r",                  "",               R"({"actions":[]})"                     },
                {"POST", client + "/join/!r",                                   "%3Aexample.org", "{}"                                    },
                {"POST", client + "/knock/!r",                                  "%3Aexample.org", "{}"                                    },
                {"GET",  "/_matrix/client/v1/media/download/example.org/m/f",   "",               {}                                      }
            };

            THEN("every one is 400 M_INVALID_PARAM and nothing is stored")
            {
                for (auto const& route : routes)
                {
                    // The last value is the byte itself and not an escape of it, so a check made only while decoding
                    // escapes misses it.
                    for (auto const* bad : {"%FF", "%ED%A0%80", "%C3", "\xFF"})
                    {
                        auto const target = route.prefix + bad + route.suffix;
                        CAPTURE(route.prefix, route.suffix);
                        auto const response = call(route.method, target, route.body);
                        CHECK(response.status == 400U);
                        CHECK(response.body.find("M_INVALID_PARAM") != std::string::npos);
                    }
                }
                CHECK((nul_business_snapshot(store) == before));
                // The snapshot leaves out these two tables, so they are checked on their own.
                CHECK(store.to_device_messages.empty());
                CHECK(store.account_data.empty());
            }
        }

        WHEN("a query parameter of a Matrix route is not UTF-8")
        {
            auto const via = call("POST", client + "/join/!r%3Aexample.org?via=%FF", "{}");
            auto const file_name = call("POST", "/_matrix/media/v3/upload?filename=%ED%A0%80", "bytes");

            THEN("it is refused in the same way")
            {
                CHECK(via.status == 400U);
                CHECK(via.body.find("M_INVALID_PARAM") != std::string::npos);
                CHECK(file_name.status == 400U);
                CHECK(file_name.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        // A check that refused every byte above 0x7F would pass all the refusals above.
        WHEN("the text is valid UTF-8 beyond ASCII")
        {
            auto const sent = call("PUT", client + "/sendToDevice/org.example.caf%C3%A9/%F0%9F%94%91", to_device_body);
            auto const state = call("PUT", in_room + "/state/org.example.caf%C3%A9/%E2%82%AC", "{}");
            auto const sync = call("GET", client + "/sync", {});

            THEN("it is accepted, stored and served")
            {
                CHECK(sent.status == 200U);
                CHECK(state.status == 200U);
                CHECK(sync.status == 200U);
                CHECK(sync.body.find("org.example.caf\xC3\xA9") != std::string::npos);
            }
        }

        // The dispatcher hands these three to the local router as a new target, which that router decodes again.
        WHEN("a room ID in the path is escaped twice, so that decoding it twice would name the user's room")
        {
            auto const twice = "%2521" + room.value.substr(1U);
            auto const events_before = store.events.size();
            auto const message = call("PUT", client + "/rooms/" + twice + "/send/m.room.message/twice-1",
                                      R"({"msgtype":"m.text","body":"x"})");
            auto const state = call("PUT", client + "/rooms/" + twice + "/state/org.example.type/k", "{}");
            auto const join = call("POST", client + "/join/" + twice, "{}");

            THEN("none of them reaches that room")
            {
                CHECK(message.status >= 400U);
                CHECK(state.status >= 400U);
                CHECK(join.status >= 400U);
                CHECK(store.events.size() == events_before);
            }
        }
    }
}

// Appendices, "Identifier Grammar", and Client-Server API, "Size limits": a user ID, a room ID, an event ID, a state
// key and an event type are at most 255 bytes. Every stored row repeats the ID that names it, so each is judged before
// anything is stored (ADR-0914). Key backup IDs and account data types are in test_key_backup_quota_flow.cpp.
SCENARIO("A path component that is stored as part of a key is at most 255 bytes",
         "[database][homeserver][integration][security][adr-0914]")
{
    GIVEN("an administrator with a room and a device, on a server with delayed events")
    {
        namespace hs = merovingian::homeserver;
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto server = merovingian::config::ServerConfig{};
        server.delayed_events.enabled = true;
        auto started = hs::start_client_server(merovingian::config::Config{
            server, merovingian::config::ListenersConfig{}, merovingian::tests::in_memory_database_config(), security,
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}});
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const owner = hs::bootstrap_admin_user(runtime.homeserver, "keyowner", "CorrectHorse7!");
        REQUIRE(owner.ok);
        auto const session = hs::login_local_user_by_id(runtime.homeserver, owner.value, "KEYDEV");
        REQUIRE(session.ok);
        merovingian::tests::step_up_admin_token(runtime, session.value);
        auto const room = hs::create_room(runtime.homeserver, session.value);
        REQUIRE(room.ok);
        auto& store = runtime.homeserver.database.persistent_store;
        auto const call = [&](std::string method, std::string target, std::string body) {
            return hs::handle_client_server_request(
                       runtime, {std::move(method), std::move(target), session.value, std::move(body)})
                .response;
        };
        // `lead` and `tail` are the fixed start and end of the part, for an ID that needs a grammar.
        struct Part final
        {
            std::string method{};
            std::string prefix{};
            std::string lead{};
            std::string tail{};
            std::string suffix{};
            std::string body{};
            std::uint16_t refused{400U};
            std::string errcode{"M_INVALID_PARAM"};
            std::uint16_t accepted{200U};
        };
        // The limit is on the decoded part, so `length` is counted before percent-encoding.
        auto const target_of = [](Part const& part, std::size_t length) {
            return part.prefix +
                   merovingian::core::percent_encode_path_component(
                       part.lead + std::string(length - part.lead.size() - part.tail.size(), 'x') + part.tail) +
                   part.suffix;
        };
        auto const client = std::string{"/_matrix/client/v3"};
        auto const in_room = client + "/rooms/" + room.value;
        auto const rules = client + "/admin/safety/policy_rules/";
        auto const review = client + "/admin/safety/review/";
        auto const to_device = R"({"messages":{")" + owner.value + R"(":{"KEYDEV":{"k":"v"}}}})";
        auto const text = std::string{R"({"msgtype":"m.text","body":"x"})"};
        auto const later = std::string{R"({"delay_ms":60000,"content":{}})"};
        auto const deny = std::string{R"({"action":"deny","reason":"r"})"};

        WHEN("each such part is 256 bytes long, then 255")
        {
            auto const parts = std::vector<Part>{
                {"PUT", client + "/sendToDevice/", "m.", "", "/t1", to_device},
                {"PUT", client + "/sendToDevice/m.x/", "t", "", "", to_device},
                // An event type or state key that is too long is answered as an event over its size limits, not as a
                // bad parameter.
                {"PUT", in_room + "/send/", "org.", "", "/t2", text, 413U, "M_TOO_LARGE"},
                {"PUT", in_room + "/send/m.room.message/", "t", "", "", text},
                {"PUT", in_room + "/redact/", "$", "", "/t3", "{}"},
                {"PUT", in_room + "/redact/$event/", "t", "", "", "{}"},
                {"PUT", in_room + "/state/", "org.", "", "/k", "{}", 413U, "M_TOO_LARGE"},
                {"PUT", in_room + "/state/org.example.type/", "k", "", "", "{}", 413U, "M_TOO_LARGE"},
                {"PUT", in_room + "/delayed_event/", "org.", "", "/t4", later, 413U, "M_TOO_LARGE"},
                {"PUT", in_room + "/delayed_event/m.x/", "t", "", "", later},
                {"POST", in_room + "/receipt/m.read/", "$", "", "", "{}"},
                {"PUT", client + "/user/" + owner.value + "/rooms/" + room.value + "/tags/", "u.", "", "", "{}"},
                {"PUT", client + "/pushrules/global/override/", "r", "", "", R"({"actions":[],"conditions":[]})"},
                {"PUT", client + "/directory/room/", "#", ":example.org", "", R"({"room_id":")" + room.value + R"("})"},
                // No room has these made-up IDs, so a 404 shows that the request passed the length check.
                {"POST", client + "/join/", "!", ":example.org", "", "{}", 400U, "M_INVALID_PARAM", 404U},
                {"POST", client + "/join/", "#", ":example.org", "", "{}"},
                {"POST", client + "/rooms/", "!", ":example.org", "/join", "{}", 400U, "M_INVALID_PARAM", 404U},
                {"POST", client + "/knock/", "!", ":example.org", "", "{}", 400U, "M_INVALID_PARAM", 404U},
                {"PUT", rules + "room/", "!", ":example.org", "", deny},
                {"PUT", rules + "registration/", "@", ":example.org", "", deny},
                {"PUT", rules + "federation/", "a", ".example.org", "", deny},
                {"POST", review + "room/", "!r", ":example.org", "", R"({"reason":"r"})"},
                {"POST", review + "federation_server/", "b", ".example.org", "", R"({"reason":"r"})"}
            };

            THEN("the longer is refused before anything is stored, and the shorter is not refused for its length")
            {
                for (auto const& part : parts)
                {
                    CAPTURE(part.prefix, part.suffix);
                    auto const rows_before = nul_business_snapshot(store);
                    auto const transactions_before = store.client_txn_ids.size();
                    auto const rules_before = store.policy_rules.size();
                    auto const refused = call(part.method, target_of(part, 256U), part.body);
                    CHECK(refused.status == part.refused);
                    CHECK(refused.body.find(part.errcode) != std::string::npos);
                    CHECK((nul_business_snapshot(store) == rows_before));
                    CHECK(store.client_txn_ids.size() == transactions_before);
                    CHECK(store.policy_rules.size() == rules_before);

                    auto const accepted = call(part.method, target_of(part, 255U), part.body);
                    CHECK(accepted.status == part.accepted);
                }
            }
        }

        WHEN("an administrator blocks a media ID of 256 bytes, for which the specification has no limit")
        {
            auto const blocked = call("PUT", rules + "media/" + std::string(256U, 'm'), deny);
            auto const reviewed = call("POST", review + "media/" + std::string(256U, 'n'), R"({"reason":"r"})");

            THEN("both rules are stored, so no item is out of an administrator's reach")
            {
                CHECK(blocked.status == 200U);
                CHECK(reviewed.status == 200U);
                CHECK(store.policy_rules.size() == 2U);
            }
        }
    }
}

SCENARIO("A path that does not decode to UTF-8 is refused before dispatch by both local dispatchers",
         "[database][homeserver][db6][db6-http-admission]")
{
    GIVEN("a started runtime")
    {
        auto security = merovingian::config::SecurityConfig{};
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto config = merovingian::config::Config{merovingian::config::ServerConfig{},
                                                  merovingian::config::ListenersConfig{},
                                                  merovingian::tests::in_memory_database_config(),
                                                  security,
                                                  merovingian::config::ClientRateLimitsConfig{},
                                                  merovingian::config::LogModulesConfig{}};
        auto started = merovingian::homeserver::start_runtime(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        WHEN("a path component is an escaped or a raw byte that is no UTF-8")
        {
            auto const targets = std::array<std::string, 2U>{"/_matrix/media/v3/download/example.org/%FF",
                                                             std::string{"/_matrix/federation/v1/event/$a"} + '\xff'};

            THEN("each dispatcher answers 400 M_INVALID_PARAM")
            {
                for (auto const& target : targets)
                {
                    for (auto const federation : {false, true})
                    {
                        auto const request = merovingian::homeserver::LocalHttpRequest{"GET", target, {}, {}, {}};
                        auto const answer =
                            federation ? merovingian::homeserver::handle_federation_http_request(runtime, request)
                                       : merovingian::homeserver::handle_local_http_request(runtime, request);
                        CHECK(answer.status == 400U);
                        CHECK(answer.errcode == "M_INVALID_PARAM");
                    }
                }
            }
        }
    }
}
