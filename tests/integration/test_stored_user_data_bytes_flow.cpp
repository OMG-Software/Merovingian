// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// What one user may store, and what it costs to answer with it.
//
// ADR-0931: the rows of account data and of key backups were counted and their bytes were not, so one user could store
// 250 MiB of account data and 8 GiB of backup sessions. Both now have a limit in bytes for each user.
// ADR-0932: an answer that carries such rows was built as a tree with runtime.mutex held and took many times the size
// of the rows. It is now written from the stored text, and the answers of the process share a budget of memory.
//
// Spec: Matrix Client-Server API v1.19, "Client Config" and "Server-side key backups"
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#client-config

#include "../support/ConsoleLogCapture.hpp"
#include "../support/E2eeCapsSupport.hpp"
#include "../support/FreeParseMemory.hpp"
#include "../support/JoiningThreads.hpp"
#include "../support/RequireValue.hpp"
#include "../support/SqliteInsertFault.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/config/ClientApiConfig.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/PersistentOneTimeKey.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/KeyQuery.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace hs = merovingian::homeserver;
using merovingian::core::ParseMemoryGate;

constexpr auto user_path = std::string_view{"/_matrix/client/v3/user/%40alice%3Aexample.org"};
constexpr auto backup_path = std::string_view{"/_matrix/client/v3/room_keys/keys"};

[[nodiscard]] auto call(hs::ClientServerRuntime& runtime, std::string const& token, std::string method,
                        std::string target, std::string body = {}) -> hs::LocalHttpResponse
{
    return hs::handle_client_server_request(runtime, {std::move(method), std::move(target), token, std::move(body)})
        .response;
}

[[nodiscard]] auto is_too_large(hs::LocalHttpResponse const& response) -> bool
{
    return response.status == 400U && response.body.find("M_TOO_LARGE") != std::string::npos;
}

[[nodiscard]] auto create_room(hs::ClientServerRuntime& runtime, std::string const& token) -> std::string
{
    auto const created = call(runtime, token, "POST", "/_matrix/client/v3/createRoom", R"({"preset":"public_chat"})");
    REQUIRE(created.status == 200U);
    return merovingian::tests::string_field(created.body, "room_id");
}

auto create_backup(hs::ClientServerRuntime& runtime, std::string const& token) -> void
{
    REQUIRE(call(runtime, token, "POST", "/_matrix/client/v3/room_keys/version",
                 R"({"algorithm":"m.megolm_backup.v1","auth_data":{}})")
                .status == 200U);
}

[[nodiscard]] auto account_data_target(std::string_view type, std::string_view room_id = {}) -> std::string
{
    return std::string{user_path} + (room_id.empty() ? std::string{} : "/rooms/" + std::string{room_id}) +
           "/account_data/" + std::string{type};
}

// A JSON object of exactly `size` bytes.
[[nodiscard]] auto object_of(std::size_t size) -> std::string
{
    auto const frame = std::string_view{R"({"k":""})"};
    REQUIRE(size >= frame.size());
    return R"({"k":")" + std::string(size - frame.size(), 'x') + R"("})";
}

[[nodiscard]] auto session_target(std::string_view room_id, std::string_view session_id,
                                  std::string_view version = "1") -> std::string
{
    return std::string{backup_path} + "/" + std::string{room_id} + "/" + std::string{session_id} +
           "?version=" + std::string{version};
}

[[nodiscard]] auto batch(std::vector<std::pair<std::string, std::string>> const& sessions) -> std::string
{
    auto body = std::string{R"({"rooms":{"!r:x.org":{"sessions":{)"};
    for (auto const& [id, json] : sessions)
    {
        body += (body.back() == '{' ? "\"" : ",\"") + id + "\":" + json;
    }
    return body + "}}}}";
}

[[nodiscard]] auto lines_with(std::string const& text, std::string_view word) -> std::size_t
{
    auto count = std::size_t{0U};
    auto lines = std::istringstream{text};
    for (auto line = std::string{}; std::getline(lines, line);)
    {
        count += line.find(word) == std::string::npos ? 0U : 1U;
    }
    return count;
}

[[nodiscard]] auto sessions_held(hs::ClientServerRuntime const& runtime) -> std::size_t
{
    return runtime.homeserver.database.persistent_store.key_backup_sessions.size();
}

[[nodiscard]] auto sqlite_caps_config(std::filesystem::path const& path) -> merovingian::config::Config
{
    auto config = merovingian::tests::caps_config(100U, 100U, 100U);
    config.database() = merovingian::config::DatabaseConfig{};
    config.database().backend = merovingian::config::DatabaseBackend::sqlite;
    config.database().sqlite_path = path.string();
    return config;
}

// `[0,0,...]` with `count` zeros. From about 190,000 on, a document with it takes more than unmetered_parse_cost.
[[nodiscard]] auto zeros(std::size_t count) -> std::string
{
    auto text = std::string{"[0"};
    text.reserve(std::size_t{2U} * count + 1U);
    for (auto value = std::size_t{1U}; value < count; ++value)
    {
        text += ",0";
    }
    return text + "]";
}

[[nodiscard]] auto is_parse_refusal(hs::LocalHttpResponse const& response) -> bool
{
    return response.status == 429U &&
           response.body.find("the server is busy with other large requests") != std::string::npos;
}

// What the documents of others can do to one request. Once the request holds one document and has given a second one
// back, this takes all of the parse memory that is left, for `pause` or until `done`.
auto take_parse_memory_after_second_document(std::atomic<bool> const& done, std::chrono::milliseconds pause) -> void
{
    auto const& gate = ParseMemoryGate::process_wide();
    auto const wait_until = [&](auto const& reached) {
        while (!done && !reached(gate.held_bytes()))
        {
            std::this_thread::yield();
        }
    };
    wait_until([](std::uint64_t held) {
        return held != 0U;
    });
    auto const first = gate.held_bytes();
    wait_until([&](std::uint64_t held) {
        return held > first;
    });
    wait_until([&](std::uint64_t held) {
        return held <= first;
    });
    auto permit = std::optional<merovingian::core::ParseMemoryPermit>{};
    if (done || !merovingian::tests::take_free_parse_memory(permit))
    {
        return;
    }
    auto const end = std::chrono::steady_clock::now() + pause;
    while (!done && std::chrono::steady_clock::now() < end)
    {
        std::this_thread::yield();
    }
}

} // namespace

SCENARIO("a user's account data may hold a limited number of bytes over all rooms and types",
         "[integration][account-data][limits][security][adr-0931]")
{
    GIVEN("alice, with a room, a global row and a room row, and a limit just above what they take")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        auto const put = [&](std::string_view type, std::size_t size, std::string_view room = {}) {
            return call(runtime, token, "PUT", account_data_target(type, room), object_of(size));
        };
        REQUIRE(put("org.g", 1000U).status == 200U);
        REQUIRE(put("org.r", 2000U, room_id).status == 200U);
        auto const& rows = runtime.homeserver.database.persistent_store.account_data;
        auto held = std::uint64_t{0U};
        for (auto const& row : rows)
        {
            held += row.room_id.size() + row.event_type.size() + row.content_json.size();
        }
        // A row counts its room ID, type and content. A new global `org.n` row with 100 bytes of content takes 105.
        runtime.limits.max_account_data_bytes_per_user = held + 105U;

        WHEN("new rows that would take one byte more than is left are stored")
        {
            auto const before = rows.size();
            // Each takes 106: a new global row, a room row whose room ID makes up the difference, and a grown row.
            auto const global = put("org.n", 101U);
            auto const in_room = put("org.n", 101U - room_id.size(), room_id);
            auto const larger = put("org.g", 1106U);

            THEN("each is refused with M_TOO_LARGE and nothing changes")
            {
                REQUIRE(is_too_large(global));
                REQUIRE(is_too_large(in_room));
                REQUIRE(is_too_large(larger));
                REQUIRE(rows.size() == before);
                REQUIRE(call(runtime, token, "GET", account_data_target("org.g")).body == object_of(1000U));
            }
        }

        WHEN("a new row takes exactly what is left, and then one more is stored")
        {
            auto const fits = put("org.n", 100U);
            // Once nothing is left, even a row of 9 bytes is too large: a one-letter type and the smallest content.
            auto const over = put("o", 8U);

            THEN("the first is stored and the second is refused")
            {
                REQUIRE(fits.status == 200U);
                REQUIRE(is_too_large(over));
            }
        }

        WHEN("a tag and a push rule that take more than is left are stored")
        {
            auto const tag =
                call(runtime, token, "PUT",
                     std::string{user_path} + "/rooms/" + room_id + "/tags/u." + std::string(200U, 't'), "{}");
            auto const rule =
                call(runtime, token, "PUT", "/_matrix/client/v3/pushrules/global/content/" + std::string(200U, 'r'),
                     R"({"actions":["notify"],"pattern":"p"})");

            THEN("they are refused: the rows this server writes for the user count as the others do")
            {
                REQUIRE(is_too_large(tag));
                REQUIRE(is_too_large(rule));
            }
        }

        WHEN("the limit is set below what she holds")
        {
            runtime.limits.max_account_data_bytes_per_user = 500U;
            auto const read = call(runtime, token, "GET", account_data_target("org.r", room_id));
            auto const same_size = put("org.g", 1000U);
            auto const smaller = put("org.g", 900U);
            auto const larger = put("org.g", 901U);
            auto const added = put("o", 8U);
            auto const untag =
                call(runtime, token, "DELETE", std::string{user_path} + "/rooms/" + room_id + "/tags/u.none");

            THEN("she reads, replaces and makes smaller, and is refused only growth")
            {
                REQUIRE(read.status == 200U);
                REQUIRE(read.body == object_of(2000U));
                REQUIRE(same_size.status == 200U);
                REQUIRE(smaller.status == 200U);
                REQUIRE(is_too_large(larger));
                REQUIRE(is_too_large(added));
                REQUIRE(untag.status == 200U);
            }
        }

        WHEN("another user holds nothing")
        {
            runtime.limits.max_account_data_bytes_per_user = 200U;
            REQUIRE(call(runtime, {}, "POST", "/_matrix/client/v3/register",
                         merovingian::tests::registration_json("bob", "CorrectHorse7!"))
                        .status == 200U);
            auto const login = call(
                runtime, {}, "POST", "/_matrix/client/v3/login",
                R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bob:example.org"},"password":"CorrectHorse7!"})");
            auto const stored =
                call(runtime, merovingian::tests::access_token_from(login.body), "PUT",
                     "/_matrix/client/v3/user/%40bob%3Aexample.org/account_data/org.b", object_of(100U));

            THEN("alice's bytes do not count for them")
            {
                REQUIRE(stored.status == 200U);
            }
        }
    }
}

SCENARIO("a user's key backups may hold a limited number of bytes over all versions",
         "[integration][key-backup][quota][security][adr-0931]")
{
    GIVEN("alice, with a backup and a limit of 1000 bytes")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.limits.max_key_backup_bytes_per_user = 1000U;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup(runtime, token);
        // A session's row counts its room ID (8 bytes), its session ID (2 bytes) and its JSON.
        constexpr auto ids = std::size_t{10U};
        auto const put_batch = [&](std::vector<std::pair<std::string, std::string>> const& sessions) {
            return call(runtime, token, "PUT", std::string{backup_path} + "?version=1", batch(sessions));
        };

        WHEN("batches of exactly the limit and of one byte more are uploaded")
        {
            auto const over = put_batch({
                {"s1", object_of(500U - ids)},
                {"s2", object_of(501U - ids)}
            });
            auto const held_after_over = sessions_held(runtime);
            auto const exact = put_batch({
                {"s1", object_of(500U - ids)},
                {"s2", object_of(500U - ids)}
            });

            THEN("the larger one is refused with nothing stored and the other is stored")
            {
                REQUIRE(is_too_large(over));
                REQUIRE(held_after_over == 0U);
                REQUIRE(exact.status == 200U);
                REQUIRE(sessions_held(runtime) == 2U);
            }
        }

        WHEN("the limit is reached and more is uploaded with each of the three endpoints")
        {
            REQUIRE(put_batch({
                                  {"s1", object_of(1000U - ids)}
            })
                        .status == 200U);
            auto const log = merovingian::tests::ConsoleLogCapture{};
            auto const by_batch = put_batch({
                {"s2", R"({"secret":1})"}
            });
            auto const by_room = call(runtime, token, "PUT", std::string{backup_path} + "/!r:x.org?version=1",
                                      R"({"sessions":{"s2":{}}})");
            auto const by_session = call(runtime, token, "PUT", session_target("!r:x.org", "s2"), "{}");
            auto const again = put_batch({
                {"s1", object_of(1000U - ids)}
            });
            auto const logged = log.text();

            THEN("each is refused with one warning for the operator, and uploading the held session again is not")
            {
                REQUIRE(is_too_large(by_batch));
                REQUIRE(is_too_large(by_room));
                REQUIRE(is_too_large(by_session));
                REQUIRE(again.status == 200U);
                REQUIRE(sessions_held(runtime) == 1U);
                REQUIRE(lines_with(logged, "key_backup.upload_refused") == 3U);
                REQUIRE(logged.find("@alice:example.org") != std::string::npos);
                REQUIRE(logged.find("secret") == std::string::npos);
            }
        }

        WHEN("held sessions are replaced by better ones, some bytes longer, with the limit reached")
        {
            // As a client uploads the copy it received later: the same key from an earlier index, and verified.
            auto const session = [](bool better, std::size_t size) {
                auto const head = std::string{R"({"first_message_index":)"} + (better ? "0" : "7") +
                                  R"(,"forwarded_count":0,"is_verified":)" + (better ? "true" : "false") + R"(,"k":")";
                return head + std::string(size - head.size() - 2U, 'x') + "\"}";
            };
            // A sixteenth of 1000 bytes is 62: two sessions grown by 31 bytes each use all of it.
            REQUIRE(put_batch({
                                  {"s1", session(false, 500U - ids)},
                                  {"s2", session(false, 500U - ids)}
            })
                        .status == 200U);
            auto const longer = put_batch({
                {"s1", session(true, 531U - ids)}
            });
            auto const longest = put_batch({
                {"s2", session(true, 531U - ids)}
            });
            auto const past_the_margin = put_batch({
                {"s2", session(true, 532U - ids)}
            });
            auto const with_a_new_one = put_batch({
                {"s1", session(true, 531U - ids)},
                {"s3", "{}"}
            });
            auto const read = call(runtime, token, "GET", session_target("!r:x.org", "s2"));

            THEN("they are replaced up to a sixteenth past the limit, and a new session has no share in that")
            {
                REQUIRE(longer.status == 200U);
                REQUIRE(longest.status == 200U);
                REQUIRE(read.body == session(true, 531U - ids));
                REQUIRE(is_too_large(past_the_margin));
                REQUIRE(is_too_large(with_a_new_one));
            }
        }

        WHEN("worse copies of held sessions, much larger than those, are uploaded with the limit reached")
        {
            auto const held = [](std::size_t size) {
                return R"({"is_verified":true,"k":")" + std::string(size, 'x') + "\"}";
            };
            REQUIRE(put_batch({
                                  {"s1", held(400U)},
                                  {"s2", held(400U)}
            })
                        .status == 200U);
            auto const worse = put_batch({
                {"s1", object_of(3000U)},
                {"s2", object_of(3000U)}
            });
            auto const read = call(runtime, token, "GET", session_target("!r:x.org", "s1"));

            THEN("nothing is refused: the held ones are kept, and the request stores no byte")
            {
                REQUIRE(worse.status == 200U);
                REQUIRE(read.body == held(400U));
            }
        }

        // ADR-0931: 154 characters in the store, and 904 bytes in every answer that carries the session.
        WHEN("sessions whose IDs are control characters are uploaded")
        {
            auto const id_of = [](std::string const& tail) {
                auto id = std::string{};
                for (auto index = 0; index < 150; ++index)
                {
                    id += "\\u0001";
                }
                return id + tail;
            };
            auto const first = put_batch({
                {id_of("1"), "{}"}
            });
            auto const second = put_batch({
                {id_of("2"), "{}"}
            });

            THEN("the IDs count as the answer writes them")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(is_too_large(second));
                REQUIRE(sessions_held(runtime) == 1U);
            }
        }

        WHEN("a second version is filled, and the first is deleted")
        {
            REQUIRE(put_batch({
                                  {"s1", object_of(600U)}
            })
                        .status == 200U);
            create_backup(runtime, token);
            auto const second = call(runtime, token, "PUT", session_target("!r:x.org", "s1", "2"), object_of(600U));
            REQUIRE(call(runtime, token, "DELETE", "/_matrix/client/v3/room_keys/version/1").status == 200U);
            auto const after_delete =
                call(runtime, token, "PUT", session_target("!r:x.org", "s1", "2"), object_of(600U));

            THEN("the versions count together, and deleting one gives its bytes back")
            {
                REQUIRE(is_too_large(second));
                REQUIRE(after_delete.status == 200U);
            }
        }

        WHEN("the limit is set below what she holds")
        {
            REQUIRE(put_batch({
                                  {"s1", object_of(400U)},
                                  {"s2", object_of(400U)}
            })
                        .status == 200U);
            runtime.limits.max_key_backup_bytes_per_user = 100U;
            // A better session replaces the held one: `is_verified` decides, whatever the sizes.
            auto const better = [](std::size_t size) {
                return R"({"is_verified":true,"k":")" + std::string(size, 'x') + "\"}";
            };
            auto const read = call(runtime, token, "GET", session_target("!r:x.org", "s1"));
            auto const larger = put_batch({
                {"s1", better(500U)}
            });
            auto const smaller = put_batch({
                {"s1", better(100U)}
            });
            auto const added = put_batch({
                {"s3", "{}"}
            });
            auto const removed = call(runtime, token, "DELETE", session_target("!r:x.org", "s2"));

            THEN("she reads, replaces with less and deletes, and is refused only growth")
            {
                REQUIRE(read.status == 200U);
                REQUIRE(read.body == object_of(400U));
                REQUIRE(is_too_large(larger));
                REQUIRE(smaller.status == 200U);
                REQUIRE(is_too_large(added));
                REQUIRE(removed.status == 200U);
            }
        }
    }
}

SCENARIO("the default limit holds more than 250,000 backup sessions of the size a client uploads",
         "[integration][key-backup][quota][adr-0931]")
{
    GIVEN("alice, with a backup")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup(runtime, token);

        WHEN("a session of the shape of BackedUpSessionData and KeyBackupData is uploaded")
        {
            // Spec, "Backup algorithm: m.megolm_backup.v1.curve25519-aes-sha2". The values are filler of the real
            // length: only the size counts here. A key has 32 bytes, a session key in the export format 1 + 4 + 128 +
            // 32, the MAC 8, and AES-CBC pads the JSON to the next 16 bytes. All of it is unpadded base64.
            auto const base64 = [](std::size_t bytes) {
                return std::string(((bytes * 4U) + 2U) / 3U, 'A');
            };
            auto const key = base64(32U);
            auto const plain = R"({"algorithm":"m.megolm.v1.aes-sha2","forwarding_curve25519_key_chain":[],)"
                               R"("sender_claimed_keys":{"ed25519":")" +
                               key + R"("},"sender_key":")" + key + R"(","session_key":")" + base64(165U) +
                               R"(","shared_history":false})";
            auto const ciphertext = base64(((plain.size() / 16U) + 1U) * 16U);
            auto const data = R"({"first_message_index":0,"forwarded_count":0,"is_verified":false,"session_data":)"
                              R"({"ciphertext":")" +
                              ciphertext + R"(","ephemeral":")" + key + R"(","mac":")" + base64(8U) + "\"}}";
            // The longest room ID in common use is that of room version 12: a hash of 32 bytes.
            auto const stored = call(runtime, token, "PUT", session_target("!" + key, key), data);
            auto const bytes = merovingian::database::user_key_backup_bytes(
                runtime.homeserver.database.persistent_store, "@alice:example.org");

            THEN("it takes less than 1 KiB, and 256 MiB hold more than 250,000 of them")
            {
                REQUIRE(stored.status == 200U);
                REQUIRE(sessions_held(runtime) == 1U);
                CAPTURE(plain.size(), data.size(), bytes);
                REQUIRE(bytes == data.size() + 44U + 43U);
                REQUIRE(merovingian::config::ClientApiConfig{}.max_key_backup_bytes_per_user == 268435456U);
                REQUIRE(268435456U / bytes > 250000U);
            }
        }
    }
}

SCENARIO("the byte totals of a user are right after a failed write and after a restart",
         "[integration][key-backup][account-data][quota][sqlite][security][adr-0931]")
{
    GIVEN("a SQLite-backed server where alice holds a backup session and an account data row")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-user-bytes", ".sqlite3");
        auto config = sqlite_caps_config(path);
        auto token = std::string{};
        constexpr auto limit = std::uint64_t{1000U};
        auto const set_limits = [](hs::ClientServerRuntime& runtime) {
            runtime.limits.max_key_backup_bytes_per_user = limit;
            runtime.limits.max_account_data_bytes_per_user = limit;
        };

        WHEN("a write fails in the database, and the same write is made again")
        {
            auto started = hs::start_client_server(config);
            REQUIRE(started.started);
            set_limits(started.runtime);
            token = merovingian::tests::register_and_login_alice(started.runtime);
            create_backup(started.runtime, token);
            auto fault_sessions =
                merovingian::tests::SqliteInsertFault{path, "key_backup_sessions", "backup_write_fails"};
            auto fault_data = merovingian::tests::SqliteInsertFault{path, "account_data", "account_data_write_fails"};
            auto const target = session_target("!r:x.org", "s1");
            auto const failed_session = call(started.runtime, token, "PUT", target, object_of(900U));
            auto const failed_data = call(started.runtime, token, "PUT", account_data_target("org.a"), object_of(900U));
            fault_sessions.clear();
            fault_data.clear();
            auto const session = call(started.runtime, token, "PUT", target, object_of(900U));
            auto const data = call(started.runtime, token, "PUT", account_data_target("org.a"), object_of(900U));

            THEN("the failed writes took nothing of the limits")
            {
                REQUIRE(failed_session.status == 500U);
                REQUIRE(failed_data.status == 500U);
                REQUIRE(session.status == 200U);
                REQUIRE(data.status == 200U);
            }
        }

        WHEN("the server is started again")
        {
            auto bytes_before = std::uint64_t{0U};
            {
                auto started = hs::start_client_server(config);
                REQUIRE(started.started);
                token = merovingian::tests::register_and_login_alice(started.runtime);
                create_backup(started.runtime, token);
                REQUIRE(call(started.runtime, token, "PUT", session_target("!r:x.org", "s1"), object_of(900U)).status ==
                        200U);
                REQUIRE(call(started.runtime, token, "PUT", account_data_target("org.a"), object_of(900U)).status ==
                        200U);
                auto const odd_id = std::pair<std::string, std::string>{R"(\u0001\u0001\")", "{}"};
                auto const upload = std::string{backup_path} + "?version=1";
                REQUIRE(call(started.runtime, token, "PUT", upload, batch({odd_id})).status == 200U);
                bytes_before = merovingian::database::user_key_backup_bytes(
                    started.runtime.homeserver.database.persistent_store, "@alice:example.org");
            }
            auto restarted = hs::start_client_server(config);
            REQUIRE(restarted.started);
            set_limits(restarted.runtime);
            auto const bytes_after = merovingian::database::user_key_backup_bytes(
                restarted.runtime.homeserver.database.persistent_store, "@alice:example.org");
            auto const session =
                call(restarted.runtime, token, "PUT", session_target("!r:x.org", "s2"), object_of(100U));
            auto const data = call(restarted.runtime, token, "PUT", account_data_target("org.b"), object_of(100U));
            auto const small = call(restarted.runtime, token, "PUT", account_data_target("org.b"), object_of(50U));

            THEN("the rows from before count, and as much as they did")
            {
                // Two control characters of six bytes and a quotation mark of two, beside the ordinary session.
                REQUIRE(bytes_before == (8U + 2U + 900U) + (8U + 14U + 2U));
                REQUIRE(bytes_after == bytes_before);
                REQUIRE(is_too_large(session));
                REQUIRE(is_too_large(data));
                REQUIRE(small.status == 200U);
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("stored account data and backup sessions are answered in canonical form, and a damaged row alone is left out",
         "[integration][sync][sliding-sync][account-data][key-backup][security][adr-0932]")
{
    GIVEN("alice, with rows whose text is not canonical")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        create_backup(runtime, token);
        constexpr auto text = std::string_view{R"({ "z" : [1, 0.25, true, null], "a" : { "\u00e9" : "\n\u007f/" } })"};
        constexpr auto canonical = std::string_view{"{\"a\":{\"\u00e9\":\"\\n\x7f/\"},\"z\":[1,0.25,true,null]}"};
        // The JSON of a session has no fractional numbers.
        constexpr auto session_text = std::string_view{R"({"z" : [1, true, null], "a" : { "\u00e9" : "\n\u007f/" } })"};
        constexpr auto session_canonical = std::string_view{"{\"a\":{\"\u00e9\":\"\\n\x7f/\"},\"z\":[1,true,null]}"};
        REQUIRE(call(runtime, token, "PUT", account_data_target("org.g"), std::string{text}).status == 200U);
        REQUIRE(call(runtime, token, "PUT", account_data_target("org.r", room_id), std::string{text}).status == 200U);
        REQUIRE(call(runtime, token, "PUT", session_target("!b:x.org", "s2"), std::string{session_text}).status ==
                200U);
        REQUIRE(call(runtime, token, "PUT", session_target("!b:x.org", "s1"), "{}").status == 200U);
        REQUIRE(call(runtime, token, "PUT", session_target("!a:x.org", "s3"), "{}").status == 200U);
        // Each connection is sent all rows once.
        auto sliding = [&, connection = 0]() mutable {
            return call(runtime, token, "POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
                        R"({"conn_id":"c)" + std::to_string(++connection) +
                            R"(","lists":{"l":{"ranges":[[0,9]]}},"extensions":{"account_data":{"enabled":true}}})");
        };
        auto const event = [](std::string_view type, std::string_view content) {
            return R"({"content":)" + std::string{content} + R"(,"type":")" + std::string{type} + "\"}";
        };
        auto const holds = [](hs::LocalHttpResponse const& response, std::string_view part) {
            return response.status == 200U && response.body.find(part) != std::string::npos;
        };

        WHEN("each endpoint is asked for them")
        {
            auto const sync = call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0");
            auto const sliding_sync = sliding();
            auto const initial = call(runtime, token, "GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync");
            auto const global = call(runtime, token, "GET", account_data_target("org.g"));
            auto const all_keys = call(runtime, token, "GET", std::string{backup_path} + "?version=1");
            auto const room_keys = call(runtime, token, "GET", std::string{backup_path} + "/!b:x.org?version=1");
            auto const one_key = call(runtime, token, "GET", session_target("!b:x.org", "s2"));

            THEN("lists carry the canonical form, and a single row is answered as it was stored")
            {
                REQUIRE(holds(sync, event("org.g", canonical)));
                REQUIRE(holds(sync, R"({"account_data":{"events":[)" + event("org.r", canonical) + "]}"));
                REQUIRE(holds(sync, R"("type":"m.push_rules")"));
                REQUIRE(holds(sliding_sync, event("org.g", canonical)));
                REQUIRE(holds(sliding_sync, R"("rooms":{")" + room_id + R"(":[)" + event("org.r", canonical) + "]}"));
                REQUIRE(holds(initial, R"("account_data":[)" + event("org.r", canonical) + "]"));
                REQUIRE(global.body == text);
                REQUIRE(one_key.body == session_text);
                REQUIRE(room_keys.body == R"({"sessions":{"s1":{},"s2":)" + std::string{session_canonical} + "}}");
                REQUIRE(all_keys.body ==
                        R"({"rooms":{"!a:x.org":{"sessions":{"s3":{}}},"!b:x.org":{"sessions":{"s1":{},"s2":)" +
                            std::string{session_canonical} + "}}}}");
            }
        }

        // `damage` is not valid JSON, or is JSON that the serialiser refuses.
        WHEN("the stored text of one row of each kind is damaged")
        {
            auto broken = std::vector<std::string>{};
            for (auto const& damage : {std::string{"{\"half\":"}, std::string{"{\"k\":\"\xff\"}"}, std::string{}})
            {
                for (auto& row : store.account_data)
                {
                    if (row.event_type == "org.g" || row.event_type == "org.r")
                    {
                        row.content_json = damage;
                    }
                }
                for (auto& row : store.key_backup_sessions)
                {
                    if (row.session_id == "s2")
                    {
                        row.json = damage;
                    }
                }
                auto const check = [&](std::string_view name, bool ok) {
                    if (!ok)
                    {
                        broken.push_back(std::string{name} + " for [" + damage + "]");
                    }
                };
                auto const sync = call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0");
                auto const sliding_sync = sliding();
                check("sync", holds(sync, event("org.g", "{}")) && holds(sync, event("org.r", "{}")) &&
                                  holds(sync, R"("type":"m.push_rules")"));
                check("sliding sync",
                      holds(sliding_sync, event("org.g", "{}")) && holds(sliding_sync, event("org.r", "{}")));
                check("initialSync",
                      holds(call(runtime, token, "GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync"),
                            event("org.r", "{}")));
                check("account data", call(runtime, token, "GET", account_data_target("org.g")).body == "{}");
                check("all keys", call(runtime, token, "GET", std::string{backup_path} + "?version=1").body ==
                                      R"({"rooms":{"!a:x.org":{"sessions":{"s3":{}}},"!b:x.org":{"sessions":)"
                                      R"({"s1":{},"s2":null}}}})");
                check("keys of a room",
                      call(runtime, token, "GET", std::string{backup_path} + "/!b:x.org?version=1").body ==
                          R"({"sessions":{"s1":{},"s2":null}})");
                check("one key", call(runtime, token, "GET", session_target("!b:x.org", "s2")).status == 404U);
            }

            THEN("every answer is whole, with an empty value for that row")
            {
                REQUIRE(broken == std::vector<std::string>{});
            }
        }
    }
}

SCENARIO("large answers from stored data share a budget of memory until they have been sent",
         "[integration][sync][sliding-sync][account-data][key-backup][security][adr-0932]")
{
    GIVEN("alice, with 900 KB of account data in a room and as much in a key backup, and another answer that holds the "
          "whole budget")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        create_backup(runtime, token);
        for (auto const* type : {"org.one", "org.two", "org.three", "org.four"})
        {
            REQUIRE(call(runtime, token, "PUT", account_data_target(type, room_id), object_of(230000U)).status == 200U);
        }
        auto sessions = std::vector<std::pair<std::string, std::string>>{};
        for (auto index = 0; index < 60; ++index)
        {
            sessions.emplace_back("s" + std::to_string(index), object_of(15000U));
        }
        REQUIRE(call(runtime, token, "PUT", std::string{backup_path} + "?version=1", batch(sessions)).status == 200U);
        // One after the other: a user has few costly answers at a time (ADR-0937). `held` is what each one held.
        auto held = std::vector<std::uint64_t>{};
        auto const ask_all = [&] {
            auto answers = std::vector<hs::LocalHttpResponse>{};
            held.clear();
            auto const ask = [&](std::string method, std::string target, std::string body = {}) {
                auto answer = call(runtime, token, std::move(method), std::move(target), std::move(body));
                held.push_back(answer.memory == nullptr ? 0U : answer.memory->held_bytes());
                answer.memory.reset();
                answers.push_back(std::move(answer));
            };
            ask("GET", "/_matrix/client/v3/sync?timeout=0");
            ask("POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
                R"({"conn_id":"c","lists":{"l":{"ranges":[[0,9]]}},"extensions":{"account_data":{"enabled":true}}})");
            ask("GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync");
            ask("GET", std::string{backup_path} + "?version=1");
            ask("GET", std::string{backup_path} + "/!r:x.org?version=1");
            return answers;
        };
        auto& gate = ParseMemoryGate::for_answers();
        auto holder = gate.try_acquire(merovingian::core::answer_memory_budget);
        REQUIRE(merovingian::tests::require_value(holder).held_bytes() == merovingian::core::answer_memory_budget);

        WHEN("she asks for them, for small things besides, and for all again once the other answer is gone")
        {
            auto const refused = ask_all();
            auto const one_row = call(runtime, token, "GET", account_data_target("org.one", room_id));
            auto const one_key = call(runtime, token, "GET", session_target("!r:x.org", "s1"));
            holder.reset();
            auto const answers = ask_all();

            THEN("the large ones are refused with 429 and a time to wait, and later answered in full")
            {
                REQUIRE(std::ranges::all_of(refused, [](hs::LocalHttpResponse const& response) {
                    return response.status == 429U && response.body.find("M_LIMIT_EXCEEDED") != std::string::npos &&
                           response.body.find("\"retry_after_ms\":") != std::string::npos &&
                           std::ranges::any_of(response.headers, [](auto const& header) {
                               return header.first == "Retry-After";
                           });
                }));
                REQUIRE(one_row.status == 200U);
                REQUIRE(one_key.status == 200U);
                // Each holds its body for as long as it lives, and no more: the copies it was made of are gone.
                for (auto index = std::size_t{0U}; index < answers.size(); ++index)
                {
                    CAPTURE(index);
                    REQUIRE(answers[index].status == 200U);
                    REQUIRE(answers[index].body.size() > 900000U);
                    REQUIRE(held[index] == answers[index].body.size());
                }
                REQUIRE(gate.held_bytes() == 0U);
            }
        }

        WHEN("the budget is free")
        {
            holder.reset();
            auto const answers = ask_all();

            THEN("each answer holds every row")
            {
                REQUIRE(std::ranges::all_of(answers, [](hs::LocalHttpResponse const& response) {
                    return response.status == 200U && response.body.size() > 900000U;
                }));
            }
        }
    }
}

// ADR-0932: what is counted is what the answer will take, which is neither all that is stored nor its raw bytes.
SCENARIO("an answer is charged for the rows it carries, with their IDs as the JSON writes them",
         "[integration][sync][sliding-sync][account-data][key-backup][security][adr-0932]")
{
    GIVEN("alice, and another answer that holds the whole budget")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U, 1000U, 1000U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        create_backup(runtime, token);
        auto& gate = ParseMemoryGate::for_answers();
        auto const sync = [&](std::string const& since = {}) {
            return call(runtime, token, "GET",
                        "/_matrix/client/v3/sync?timeout=0" + (since.empty() ? std::string{} : "&since=" + since));
        };

        WHEN("she syncs from a point after which only a small one of her large rows changed")
        {
            for (auto const* type : {"org.one", "org.two", "org.three", "org.four"})
            {
                REQUIRE(call(runtime, token, "PUT", account_data_target(type), object_of(230000U)).status == 200U);
            }
            auto const since = merovingian::tests::string_field(sync().body, "next_batch");
            REQUIRE(call(runtime, token, "PUT", account_data_target("org.small"), object_of(100U)).status == 200U);
            auto const holder = gate.try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const initial = sync();
            auto const delta = sync(since);

            THEN("the answer with the small row needs no memory of the budget")
            {
                REQUIRE(initial.status == 429U);
                REQUIRE(delta.status == 200U);
                REQUIRE(delta.body.find("org.small") != std::string::npos);
                REQUIRE(delta.body.find("org.one") == std::string::npos);
            }
        }

        // 600 rows with names of 240 bytes: less than half a megabyte as stored, and three to six times that in JSON.
        WHEN("the names of her rows and the IDs of her backup sessions are control characters")
        {
            auto escaped = std::string{};
            auto encoded = std::string{};
            for (auto index = 0; index < 240; ++index)
            {
                escaped += "\\u0001";
                encoded += "%01";
            }
            auto sessions = std::vector<std::pair<std::string, std::string>>{};
            for (auto index = 0; index < 600; ++index)
            {
                REQUIRE(call(runtime, token, "PUT", account_data_target(encoded + std::to_string(index), room_id), "{}")
                            .status == 200U);
                sessions.emplace_back(escaped + std::to_string(index), "{}");
            }
            REQUIRE(call(runtime, token, "PUT", std::string{backup_path} + "?version=1", batch(sessions)).status ==
                    200U);
            auto const statuses = [&] {
                auto const ask = [&](std::string method, std::string target, std::string body = {}) {
                    auto const answer = call(runtime, token, std::move(method), std::move(target), std::move(body));
                    return std::pair{answer.status, answer.body.size()};
                };
                return std::vector{
                    ask("GET", "/_matrix/client/v3/sync?timeout=0"),
                    ask("POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
                        R"({"conn_id":"c","lists":{"l":{"ranges":[[0,9]]}},"extensions":{"account_data":{"enabled":true}}})"),
                    ask("GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync"),
                    ask("GET", std::string{backup_path} + "?version=1"),
                    ask("GET", std::string{backup_path} + "/!r:x.org?version=1"),
                };
            };
            auto holder = gate.try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = statuses();
            holder.reset();
            auto const answered = statuses();

            THEN("each answer is charged for the escaped text")
            {
                for (auto index = std::size_t{0U}; index < refused.size(); ++index)
                {
                    CAPTURE(index);
                    REQUIRE(refused[index].first == 429U);
                    REQUIRE(answered[index].first == 200U);
                    REQUIRE(answered[index].second > 600U * 240U * 6U);
                }
            }
        }
    }
}

SCENARIO("a refused sync loses no to-device message and no sliding sync connection",
         "[integration][sync][sliding-sync][account-data][security][adr-0932]")
{
    GIVEN("alice, with a sync token and a sliding sync connection, then a message to her device and 900 KB of rows")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        std::ignore = create_room(runtime, token);
        auto const sync = [&](std::string const& since) {
            return call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0&since=" + since);
        };
        auto const sliding = [&](std::string const& pos) {
            return call(
                runtime, token, "POST",
                "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0" + (pos.empty() ? pos : "&pos=" + pos),
                R"({"conn_id":"c","lists":{"l":{"ranges":[[0,9]]}},"extensions":{"account_data":{"enabled":true},)"
                R"("to_device":{"enabled":true}}})");
        };
        auto const since = merovingian::tests::string_field(
            call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0").body, "next_batch");
        auto const pos = merovingian::tests::string_field(sliding({}).body, "pos");
        REQUIRE(call(runtime, token, "PUT", "/_matrix/client/v3/sendToDevice/org.example.note/t1",
                     R"({"messages":{"@alice:example.org":{"*":{"note":"only once"}}}})")
                    .status == 200U);
        for (auto const* type : {"org.one", "org.two", "org.three", "org.four"})
        {
            REQUIRE(call(runtime, token, "PUT", account_data_target(type), object_of(230000U)).status == 200U);
        }
        auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
        REQUIRE(holder.has_value());
        auto const holds_all = [](hs::LocalHttpResponse const& response) {
            return response.status == 200U && response.body.find("only once") != std::string::npos &&
                   response.body.find("org.four") != std::string::npos;
        };

        WHEN("each sync is refused twice, and asked for again with the same position once there is memory")
        {
            auto const refused =
                std::vector{sync(since).status, sliding(pos).status, sync(since).status, sliding(pos).status};
            holder.reset();
            auto const slid = sliding(pos);
            auto const synced = sync(since);

            THEN("both positions still work and both answers hold the message and every row")
            {
                REQUIRE(refused == std::vector<std::uint16_t>{429U, 429U, 429U, 429U});
                REQUIRE(holds_all(slid));
                // A connection that had been lost would start again, with every room.
                REQUIRE(slid.body.find("\"initial\":true") == std::string::npos);
                REQUIRE(holds_all(synced));
            }
        }
    }
}

// ADR-0936: a device that was offline has a queue of megabytes, and it is part of what the answer asks for.
SCENARIO("a queue of to-device messages is part of the memory a sync asks for",
         "[integration][sync][sliding-sync][to-device][security][adr-0936]")
{
    GIVEN("alice, with nothing stored but forty to-device messages of 40 KB, and another answer that holds the budget")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const sync = [&](std::string const& since) {
            return call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0&since=" + since);
        };
        // Both names of the extension, or one: the answer carries the messages once for each.
        auto const both_names = GENERATE(false, true);
        CAPTURE(both_names);
        auto const sliding = [&] {
            auto const extension = std::string{R"("to_device":{"enabled":true,"limit":100})"};
            return call(runtime, token, "POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
                        R"({"conn_id":"c","extensions":{)" + extension +
                            (both_names ? ",\"org.matrix.msc4538." + extension.substr(1U) : std::string{}) + "}}");
        };
        auto const since = merovingian::tests::string_field(
            call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0").body, "next_batch");
        constexpr auto messages = std::size_t{40U};
        for (auto index = std::size_t{0U}; index < messages; ++index)
        {
            REQUIRE(call(runtime, token, "PUT",
                         "/_matrix/client/v3/sendToDevice/org.example.note/t" + std::to_string(index),
                         R"({"messages":{"@alice:example.org":{"*":)" + object_of(40000U) + "}}}")
                        .status == 200U);
        }
        auto& gate = ParseMemoryGate::for_answers();
        auto const count_messages = [](std::string const& body) {
            auto count = std::size_t{0U};
            for (auto at = body.find("org.example.note"); at != std::string::npos;
                 at = body.find("org.example.note", at + 1U))
            {
                ++count;
            }
            return count;
        };

        WHEN("each sync is refused, and asked for again once there is memory")
        {
            auto holder = gate.try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = std::vector{sync(since).status, sliding().status};
            holder.reset();
            auto slid = sliding();
            auto const held_by_sliding = slid.memory == nullptr ? 0U : slid.memory->held_bytes();
            slid.memory.reset();
            auto synced = sync(since);
            auto const held_by_sync = synced.memory == nullptr ? 0U : synced.memory->held_bytes();
            synced.memory.reset();

            THEN("the refusals lost no message, and each answer holds its body while it is sent")
            {
                REQUIRE(refused == std::vector<std::uint16_t>{429U, 429U});
                REQUIRE(slid.status == 200U);
                REQUIRE(count_messages(slid.body) == (both_names ? 2U : 1U) * messages);
                REQUIRE(held_by_sliding == slid.body.size());
                REQUIRE(synced.status == 200U);
                REQUIRE(count_messages(synced.body) == messages);
                REQUIRE(held_by_sync == synced.body.size());
                REQUIRE(gate.held_bytes() == 0U);
            }
        }
    }
}

// ADR-0932: the texts are copied while runtime.mutex is held, and the JSON of the answer is made without it.
SCENARIO("another request gets the runtime while an answer from stored data is made",
         "[integration][sync][sliding-sync][account-data][key-backup][rooms][search][security][adr-0932][adr-0936]")
{
    GIVEN("alice, with account data in a room, a message in it and a key backup")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        create_backup(runtime, token);
        REQUIRE(call(runtime, token, "PUT", account_data_target("org.one", room_id), object_of(230000U)).status ==
                200U);
        REQUIRE(call(runtime, token, "PUT", session_target("!r:x.org", "s1"), object_of(16000U)).status == 200U);
        auto const room = "/_matrix/client/v3/rooms/" + room_id;
        auto const sent = call(runtime, token, "PUT", room + "/send/m.room.message/t1", R"({"body":"needle"})");
        REQUIRE(sent.status == 200U);

        struct Read final
        {
            std::string_view name;
            std::string method;
            std::string target;
            std::string body{};
            // Asked of the router, which writes the answer. The endpoint in front of it lets the runtime go to call it,
            // whatever the router does.
            bool of_router{false};
        };

        auto const reads = std::vector<Read>{
            {"sync", "GET", "/_matrix/client/v3/sync?timeout=0"},
            {"sliding sync", "POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
             R"({"lists":{"l":{"ranges":[[0,9]]}},"extensions":{"account_data":{"enabled":true}}})"},
            {"initialSync", "GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync"},
            {"one row", "GET", account_data_target("org.one", room_id)},
            {"a backup", "GET", std::string{backup_path} + "?version=1"},
            {"a room of a backup", "GET", std::string{backup_path} + "/!r:x.org?version=1"},
            {"a session of a backup", "GET", session_target("!r:x.org", "s1")},
            {"messages", "GET", room + "/messages?dir=b&limit=10"},
            {"context", "GET", room + "/context/" + merovingian::tests::string_field(sent.body, "event_id")},
            {"state", "GET", room + "/state", {}, true},
            {"members", "GET", room + "/members"},
            {"joined members", "GET", room + "/joined_members"},
            {"search", "POST", "/_matrix/client/v3/search",
             R"({"search_categories":{"room_events":{"search_term":"needle","include_state":true}}})"},
        };

        WHEN("each is asked for by a thread that holds the runtime, while another thread waits for it")
        {
            // The other thread can get in only where the answer lets go of the runtime, however long that is, and says
            // so if it got in before the answer was made. A turn it misses by chance is repeated, each from an
            // address of its own: some of these endpoints answer one address only 20 times a minute.
            auto address = std::uint32_t{0U};
            auto const lets_in = [&](Read const& read) {
                for (auto turn = 0; turn < 2000; ++turn)
                {
                    auto answered = std::atomic<bool>{false};
                    auto waiting = std::atomic<bool>{false};
                    auto got_in = std::atomic<bool>{false};
                    auto lock = std::unique_lock<hs::RuntimeMutex const>{runtime.homeserver.mutex};
                    auto other = std::thread{[&] {
                        waiting.store(true);
                        while (!runtime.homeserver.mutex.try_lock())
                        {
                            std::this_thread::yield();
                        }
                        got_in.store(!answered.load());
                        runtime.homeserver.mutex.unlock();
                    }};
                    while (!waiting.load())
                    {
                        std::this_thread::yield();
                    }
                    ++address;
                    auto request = hs::LocalHttpRequest{read.method, read.target, token, read.body};
                    request.remote_addr =
                        "10.0." + std::to_string(address / 256U) + "." + std::to_string(address % 256U);
                    auto const status = read.of_router
                                            ? hs::handle_local_http_request(runtime.homeserver, request).status
                                            : hs::handle_client_server_request(runtime, request).response.status;
                    answered.store(true);
                    lock.unlock();
                    other.join();
                    if (status != 200U)
                    {
                        return false;
                    }
                    if (got_in.load())
                    {
                        return true;
                    }
                }
                return false;
            };
            auto shut_out = std::vector<std::string_view>{};
            for (auto const& read : reads)
            {
                if (!lets_in(read))
                {
                    shut_out.push_back(read.name);
                }
            }

            THEN("it gets in before the answer is there, for every one of them")
            {
                REQUIRE(shut_out == std::vector<std::string_view>{});
            }
        }
    }
}

// ADR-0910: that other documents hold the memory for a parse is this server's shortage. An endpoint must neither blame
// the client for it nor go on with less than it was sent or has stored.
SCENARIO("a request that needs a costly parse is answered 429 while others hold the parser's memory",
         "[integration][sync][account-data][parse-memory][security][adr-0910]")
{
    GIVEN("alice, joined to a room, with a dense row of account data, and another document that holds the whole budget")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        // As a tree this takes more than unmetered_parse_cost.
        auto dense = std::string{R"({"k":[0)"};
        for (auto value = 1; value < 400000; ++value)
        {
            dense += ",0";
        }
        dense += "]}";
        REQUIRE(call(runtime, token, "PUT", account_data_target("org.g"), object_of(100U)).status == 200U);
        auto const stored = [&]() -> std::string& {
            auto& rows = runtime.homeserver.database.persistent_store.account_data;
            auto const row = std::ranges::find(rows, std::string{"org.g"},
                                               &merovingian::database::PersistentAccountData::event_type);
            REQUIRE(row != rows.end());
            return row->content_json;
        };
        auto& gate = ParseMemoryGate::process_wide();
        auto holder = gate.try_acquire(merovingian::core::parse_memory_budget);
        REQUIRE(holder.has_value());
        auto const is_refused = [](hs::LocalHttpResponse const& response) {
            return response.status == 429U && response.body.find("M_LIMIT_EXCEEDED") != std::string::npos &&
                   response.body.find("\"retry_after_ms\":") != std::string::npos &&
                   std::ranges::any_of(response.headers, [](auto const& header) {
                       return header.first == "Retry-After";
                   });
        };
        auto const sync_target = std::string{"/_matrix/client/v3/sync?timeout=0"};

        WHEN("she sends dense bodies to an endpoint that needs its body and to one that does not")
        {
            auto const put = call(runtime, token, "PUT", account_data_target("org.g"), dense);
            auto const leave = call(runtime, token, "POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", dense);
            auto const small = call(runtime, token, "PUT", account_data_target("org.s"), object_of(100U));
            auto const joined = call(runtime, token, "GET", "/_matrix/client/v3/joined_rooms");

            THEN("both are refused with a time to wait, neither has any effect, and small requests go on")
            {
                REQUIRE(is_refused(put));
                REQUIRE(is_refused(leave));
                REQUIRE(small.status == 200U);
                REQUIRE(stored() == object_of(100U));
                REQUIRE(joined.body.find(room_id) != std::string::npos);
            }
        }

        WHEN("the stored row is dense, and she syncs before and after the memory is free")
        {
            stored() = dense;
            auto const refused = call(runtime, token, "GET", sync_target);
            holder.reset();
            auto const answered = call(runtime, token, "GET", sync_target);

            THEN("the first is refused and never says that the row is empty, and the second holds the row")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(answered.body.find(R"({"content":)" + dense + R"(,"type":"org.g"})") != std::string::npos);
            }
        }
    }
}

SCENARIO("a PUT of key backup sessions with a body of the wrong form is the client's error",
         "[integration][key-backup][e2ee]")
{
    GIVEN("alice, with a key backup")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup(runtime, token);

        WHEN("she uploads for one room without the sessions object, or a session with a number no event may hold")
        {
            auto const put = [&](std::string const& path, std::string const& body) {
                return call(runtime, token, "PUT", std::string{backup_path} + path + "?version=1", body);
            };
            auto const answers = std::vector{
                put("/!r:x.org", "{}"),
                put("/!r:x.org", R"({"sessions":[]})"),
                put("/!r:x.org", R"({"sessions":{"s":{"k":1.5}}})"),
                put("", R"({"rooms":{"!r:x.org":{"sessions":{"s":{"k":1.5}}}}})"),
            };

            THEN("each answer is 400 M_BAD_JSON, and nothing is stored")
            {
                for (auto const& answer : answers)
                {
                    CAPTURE(answer.body);
                    CHECK(answer.status == 400U);
                    CHECK(answer.body.find("M_BAD_JSON") != std::string::npos);
                }
                CHECK(sessions_held(runtime) == 0U);
            }
        }
    }
}

// ADR-0910: one parse of a body can be refused and the next one succeed. A check that reads the body again must not
// take that for a body within its limit.
SCENARIO("a request over a limit is never served because its limit check found no memory",
         "[integration][key-backup][e2ee][parse-memory][security][adr-0910]")
{
    GIVEN("alice, with a key backup and a one-time key, and requests with costly bodies over a limit")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        create_backup(runtime, token);
        auto& store = runtime.homeserver.database.persistent_store;
        REQUIRE(merovingian::database::store_one_time_key(store, {"@u0:example.org", "D", "a:1", R"({"key":"OTK"})"}));

        struct Request final
        {
            std::string_view name;
            std::string method;
            std::string target;
            std::string body;
            std::uint16_t status;
        };

        // `{"<section>":{"@u0:example.org":<value>,...},"x":[0,...]}` with `users` users.
        auto const naming = [](std::string_view section, std::size_t users, std::string_view value) {
            auto body = "{\"" + std::string{section} + "\":{";
            for (auto index = std::size_t{0U}; index < users; ++index)
            {
                body +=
                    (index == 0U ? "\"@u" : ",\"@u") + std::to_string(index) + ":example.org\":" + std::string{value};
            }
            return body + "},\"x\":" + zeros(180000U) + "}";
        };
        auto const make_request = [&](std::size_t kind) -> Request {
            constexpr auto entries = merovingian::federation::max_key_request_entries;
            switch (kind)
            {
            case 0U:
                return {"claim", "POST", "/_matrix/client/v3/keys/claim",
                        naming("one_time_keys", entries / 2U + 1U, R"({"D":"a"})"), 413U};
            case 1U:
                return {"query", "POST", "/_matrix/client/v3/keys/query", naming("device_keys", entries + 1U, "[]"),
                        413U};
            case 2U:
                return {"signatures", "POST", "/_matrix/client/v3/keys/signatures/upload",
                        R"({"@alice:example.org":{"DEVICE1":{"k":)" + zeros(200000U) + "}}}", 400U};
            case 3U:
                return {"sessions of a room", "PUT", std::string{backup_path} + "/!r:x.org?version=1",
                        R"({"sessions":{"s1":{"k":)" + zeros(200000U) + "}}}", 400U};
            default: {
                // One more session than an upload may hold.
                auto sessions = std::vector<std::pair<std::string, std::string>>{};
                for (auto index = 0; index < 5001; ++index)
                {
                    sessions.emplace_back("s" + std::to_string(index), "{\"k\":" + zeros(40U) + "}");
                }
                return {"sessions of a backup", "PUT", std::string{backup_path} + "?version=1", batch(sessions), 413U};
            }
            }
        };
        auto const request = make_request(GENERATE(0U, 1U, 2U, 3U, 4U));
        CAPTURE(request.name);

        WHEN("others take the free memory between two readings of the body, for a longer time with each try")
        {
            auto refused = call(runtime, token, request.method, request.target, request.body);
            auto unexpected = std::vector<std::uint16_t>{};
            for (auto const pause : {1, 2, 3, 4, 6, 8, 12, 60000})
            {
                auto done = std::atomic<bool>{false};
                auto answer = hs::LocalHttpResponse{};
                {
                    auto threads = merovingian::tests::JoiningThreads{};
                    threads.emplace_back([&] {
                        take_parse_memory_after_second_document(done, std::chrono::milliseconds{pause});
                    });
                    answer = call(runtime, token, request.method, request.target, request.body);
                    done = true;
                }
                if (answer.status != request.status && !is_parse_refusal(answer))
                {
                    unexpected.push_back(answer.status);
                }
            }

            THEN("it is refused each time, and nothing is stored or claimed")
            {
                CHECK(refused.status == request.status);
                CHECK(unexpected == std::vector<std::uint16_t>{});
                CHECK(sessions_held(runtime) == 0U);
                CHECK(store.key_signatures.empty());
                CHECK(store.one_time_keys.size() == 1U);
            }
        }
    }
}

// The next sync of the client acknowledges what the answer held, and the server then deletes it. So a message that
// cannot be read now must be in no answer at all.
SCENARIO("a to-device message is never sent empty or left out because there is no memory to read it",
         "[integration][sync][sliding-sync][to-device][parse-memory][security][adr-0910]")
{
    GIVEN("a server that allows large to-device messages, and a dense one for alice")
    {
        auto config = merovingian::tests::caps_config(100U, 100U, 100U);
        config.server().client_api.max_to_device_message_bytes = 1000000U;
        config.server().client_api.max_to_device_bytes_per_user_device = 4000000U;
        config.server().client_api.max_to_device_bytes_per_user = 8000000U;
        auto started = hs::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const since = merovingian::tests::string_field(
            call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0").body, "next_batch");
        constexpr auto values = std::size_t{200000U};
        auto const content = R"({"k":)" + zeros(values) + "}";
        REQUIRE(call(runtime, token, "PUT", "/_matrix/client/v3/sendToDevice/org.example.note/t1",
                     R"({"messages":{"@alice:example.org":{"DEVICE1":)" + content + "}}}")
                    .status == 200U);
        auto const& queue = runtime.homeserver.database.persistent_store.to_device_messages;
        REQUIRE(queue.size() == 1U);
        auto const sync = [&] {
            return call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0&since=" + since);
        };
        auto const sliding = [&] {
            return call(runtime, token, "POST", "/_matrix/client/unstable/org.matrix.msc4186/sync?timeout=0",
                        R"({"conn_id":"c","extensions":{"to_device":{"enabled":true}}})");
        };
        auto const holds_message = [&](hs::LocalHttpResponse const& response) {
            return response.status == 200U &&
                   response.body.find(R"({"content":)" + content + R"(,"sender":"@alice:example.org",)") !=
                       std::string::npos;
        };
        auto& gate = ParseMemoryGate::process_wide();

        WHEN("she syncs in both ways while others hold all of the memory, and again once it is free")
        {
            auto holder = gate.try_acquire(merovingian::core::parse_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = sync();
            auto const refused_sliding = sliding();
            auto const queued = queue.size();
            holder.reset();
            auto const answer_sliding = sliding();
            auto const answer = sync();

            THEN("the first answers are refusals, and the message is still there for the next")
            {
                CHECK(is_parse_refusal(refused));
                CHECK(is_parse_refusal(refused_sliding));
                CHECK(queued == 1U);
                CHECK(holds_message(answer_sliding));
                CHECK(holds_message(answer));
            }
        }

        WHEN("there is memory for the content of the message, but not for the event that is made of it")
        {
            auto const content_cost = merovingian::canonicaljson::parse_cost_bytes(content.size(), values + 3U);
            auto holder = gate.try_acquire(merovingian::core::parse_memory_budget - content_cost);
            REQUIRE(holder.has_value());
            auto const refused = sliding();
            holder.reset();
            auto const answer = sliding();

            THEN("the event is not left out: the sync is refused, and the next one holds it")
            {
                CHECK(is_parse_refusal(refused));
                CHECK(holds_message(answer));
            }
        }
    }
}

SCENARIO("what cannot be read for want of memory is not taken for absent",
         "[integration][sync][key-backup][push][filters][parse-memory][security][adr-0910]")
{
    GIVEN("alice, with a key backup, a filter and a pusher whose documents are dense")
    {
        auto config = merovingian::tests::caps_config(100U, 100U, 100U);
        config.server().push.allowed_gateway_hosts = {"push.example.org"};
        auto started = hs::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const dense = R"("x":)" + zeros(200000U);
        REQUIRE(call(runtime, token, "POST", "/_matrix/client/v3/room_keys/version",
                     R"({"algorithm":"m.megolm_backup.v1","auth_data":{)" + dense + "}}")
                    .status == 200U);
        auto const filter = call(runtime, token, "POST", std::string{user_path} + "/filter",
                                 R"({"room":{"rooms":["!none:example.org"]},)" + dense + "}");
        REQUIRE(filter.status == 200U);
        auto const filter_id = merovingian::tests::string_field(filter.body, "filter_id");
        REQUIRE(call(runtime, token, "POST", "/_matrix/client/v3/pushers/set",
                     R"({"app_display_name":"a","app_id":"org.a","device_display_name":"d","kind":"http","lang":"en",)"
                     R"("pushkey":"k","data":{"url":"https://push.example.org/_matrix/push/v1/notify","x":0}})")
                    .status == 200U);
        // Registration refuses a dense one (ADR-0978), so it is stored as an earlier version did.
        auto& store = runtime.homeserver.database.persistent_store;
        auto pusher = merovingian::tests::require_value(
            merovingian::database::find_pusher(store, "@alice:example.org", "org.a", "k"));
        pusher.data_extra_json = "{" + dense + "}";
        REQUIRE(merovingian::database::store_pusher(store, pusher));
        auto& gate = ParseMemoryGate::process_wide();

        WHEN("each is needed while others hold all of the memory")
        {
            auto holder = gate.try_acquire(merovingian::core::parse_memory_budget);
            REQUIRE(holder.has_value());
            auto const backup = call(runtime, token, "GET", "/_matrix/client/v3/room_keys/version");
            auto const synced = call(runtime, token, "GET", "/_matrix/client/v3/sync?timeout=0&filter=" + filter_id);
            auto const pushers = call(runtime, token, "GET", "/_matrix/client/v3/pushers");
            holder.reset();

            THEN("each request is refused")
            {
                CHECK(is_parse_refusal(backup));
                CHECK(is_parse_refusal(synced));
                CHECK(is_parse_refusal(pushers));
            }
        }

        WHEN("she searches with a body that fits into the memory once and not a second time")
        {
            // The dispatcher reads the body first, and its share stays with the request while runtime.mutex is held.
            auto const body = R"({"search_term":"alice","filter":{"generic_search_term":7},)" + dense + "}";
            auto const cost = merovingian::canonicaljson::parse_cost_bytes(body.size(), 200000U);
            auto holder = gate.try_acquire(merovingian::core::parse_memory_budget - cost - cost / 2U);
            REQUIRE(holder.has_value());
            auto const users = call(runtime, token, "POST", "/_matrix/client/v3/user_directory/search", body);
            auto const rooms = call(runtime, token, "POST", "/_matrix/client/v3/publicRooms", body);

            THEN("neither search answers as if she had asked for nothing")
            {
                CHECK(is_parse_refusal(users));
                CHECK(is_parse_refusal(rooms));
            }
        }
    }
}
