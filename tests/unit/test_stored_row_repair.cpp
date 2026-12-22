// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rows that a store removes when it is opened, on SQLite (ADR-0899). Rows an earlier version accepted can stop
// the server at every start (a megabyte-long name copied into each index) or empty a user's sync (text that is not
// UTF-8). A fix where the rows are written does not help a database that holds them. PostgreSQL:
// tests/integration/test_postgresql_stored_rows_flow.cpp.

#include "../support/ConsoleLogCapture.hpp"
#include "../support/SqliteCloser.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreBackend.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/database/StoredRowRepair.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace
{

namespace db = merovingian::database;

constexpr auto day_ms = std::int64_t{24} * 60 * 60 * 1000;

[[nodiscard]] auto epoch_ms_ago(std::int64_t age_ms) -> std::string
{
    auto const now =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    return std::to_string(static_cast<std::int64_t>(now) - age_ms);
}

// Runs statements an earlier version could have run, past the checks of this one.
auto write_rows(std::filesystem::path const& path, std::vector<std::string> const& statements) -> void
{
    auto* raw = static_cast<sqlite3*>(nullptr);
    auto const status = sqlite3_open(path.string().c_str(), &raw);
    auto const connection = std::unique_ptr<sqlite3, merovingian::tests::SqliteCloser>{raw};
    REQUIRE(status == SQLITE_OK);
    for (auto const& statement : statements)
    {
        INFO(statement.substr(0U, 200U));
        REQUIRE(sqlite3_exec(connection.get(), statement.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    }
}

[[nodiscard]] auto new_database() -> std::filesystem::path
{
    auto const path = merovingian::tests::unique_temporary_path("merovingian-row-repair", ".sqlite3");
    REQUIRE(db::open_sqlite_persistent_store(path.string()).ok);
    return path;
}

[[nodiscard]] auto destination_row(std::string const& name, std::string const& retry_after,
                                   std::string const& last_success) -> std::string
{
    return "INSERT INTO federation_destinations VALUES ('" + name + "', 'backoff', '" + retry_after + "', '" +
           last_success + "', '3')";
}

[[nodiscard]] auto transaction_row(std::string const& id, std::string const& name, std::string const& admitted,
                                   std::string const& retries) -> std::string
{
    return "INSERT INTO federation_transactions (transaction_id, server_name, json, method, target, origin, "
           "origin_server_ts, body, retry_count, next_retry_ts) VALUES ('" +
           id + "', '" + name + "', '{}', 'PUT', '/send', 'example.org', '" + admitted + "', '{}', '" + retries +
           "', '0')";
}

[[nodiscard]] auto names_of(std::vector<db::PersistentFederationDestination> const& rows) -> std::vector<std::string>
{
    auto names = std::vector<std::string>{};
    std::ranges::transform(rows, std::back_inserter(names), &db::PersistentFederationDestination::server_name);
    std::ranges::sort(names);
    return names;
}

[[nodiscard]] auto ids_of(std::vector<db::PersistentFederationTransaction> const& rows) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    std::ranges::transform(rows, std::back_inserter(ids), &db::PersistentFederationTransaction::transaction_id);
    std::ranges::sort(ids);
    return ids;
}

} // namespace

SCENARIO("federation rows for impossible names and rows nothing uses are removed when a store is opened",
         "[database][sqlite][federation][repair][adr-0899]")
{
    GIVEN("a database with an attacker's names beside the records and the queue of real servers")
    {
        auto const path = new_database();
        auto const longest = std::string(255U, 'l');
        auto const too_long = std::string(256U, 'x');
        // 128 two-byte letters: 256 bytes, but only 128 characters.
        auto too_many_bytes = std::string{};
        for (auto index = 0; index < 128; ++index)
        {
            too_many_bytes += "\xC3\xA9";
        }
        auto const old = epoch_ms_ago(2 * day_ms);
        auto const recent = epoch_ms_ago(day_ms / 2);
        auto const future = epoch_ms_ago(-day_ms);
        write_rows(path, {
                             destination_row(too_long, future, "0"),
                             destination_row(too_many_bytes, future, "0"),
                             destination_row(longest, future, "0"),
                             destination_row("idle.example.org", old, "0"),
                             destination_row("quiet.example.org", "0", old),
                             destination_row("backoff.example.org", future, "0"),
                             destination_row("lately.example.org", "0", recent),
                             destination_row("queued.example.org", old, old),
                             destination_row("unreadable.example.org", "abc", ""),
                             transaction_row("long", too_long, recent, "0"),
                             transaction_row("bytes", too_many_bytes, recent, "0"),
                             transaction_row("queued", "queued.example.org", old, "4"),
                             transaction_row("failed-long-ago", "gone.example.org", old, "2"),
                             transaction_row("failed-lately", "gone.example.org", recent, "2"),
                             transaction_row("never-tried", "stopped.example.org", old, "0"),
                             transaction_row("no-time", "gone.example.org", "", "2"),
                         });

        WHEN("the store is opened")
        {
            auto const opened = db::open_sqlite_persistent_store(path.string());

            THEN("only the harmful and the unused rows are gone")
            {
                REQUIRE(opened.ok);
                REQUIRE(names_of(opened.store.federation_destinations) ==
                        std::vector<std::string>{"backoff.example.org", "lately.example.org", longest,
                                                 "queued.example.org", "quiet.example.org", "unreadable.example.org"});
                REQUIRE(ids_of(opened.store.federation_transactions) ==
                        std::vector<std::string>{"failed-lately", "failed-long-ago", "never-tried", "no-time",
                                                 "queued"});
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("rows with client-chosen IDs over 255 bytes are removed when a store is opened",
         "[database][sqlite][keys][repair][adr-0899]")
{
    GIVEN("a database with rows for IDs of 255 and of 256 bytes")
    {
        auto const path = new_database();
        auto const longest = std::string(255U, 'l');
        auto const too_long = std::string(256U, 'x');
        auto const signature = [](std::string const& user, std::string const& key) {
            return "INSERT INTO key_signatures VALUES ('@a:example.org', '" + user + "', '" + key + "', '{}')";
        };
        auto const session = [](std::string const& room, std::string const& id) {
            return "INSERT INTO key_backup_sessions VALUES ('@a:example.org', '1', '" + room + "', '" + id + "', '{}')";
        };
        auto const account_data = [](std::string const& type) {
            return "INSERT INTO account_data VALUES ('@a:example.org', '" + type + "', '{}', '1')";
        };
        auto const room_account_data = [](std::string const& type) {
            return "INSERT INTO room_account_data VALUES ('@a:example.org', '!r:example.org', '" + type +
                   "', '1', '{}')";
        };
        write_rows(path, {
                             "INSERT INTO key_backup_versions VALUES ('@a:example.org', '1', '{}')",
                             signature(longest, longest),
                             signature(too_long, "k"),
                             signature("@b:example.org", too_long),
                             session(longest, longest),
                             session(too_long, "s"),
                             session("!r:example.org", too_long),
                             account_data(longest),
                             account_data(too_long),
                             room_account_data(longest),
                             room_account_data(too_long),
                         });

        WHEN("the store is opened")
        {
            auto capture = merovingian::tests::ConsoleLogCapture{};
            auto const opened = db::open_sqlite_persistent_store(path.string());

            THEN("only the rows for 255 bytes are left, and the log has counts, not the IDs")
            {
                REQUIRE(opened.ok);
                REQUIRE(opened.store.key_signatures.size() == 1U);
                REQUIRE(opened.store.key_signatures.front().target_user_id == longest);
                REQUIRE(opened.store.key_backup_sessions.size() == 1U);
                REQUIRE(opened.store.key_backup_sessions.front().session_id == longest);
                REQUIRE(opened.store.account_data.size() == 2U);
                REQUIRE(std::ranges::all_of(opened.store.account_data, [&longest](auto const& row) {
                    return row.event_type == longest;
                }));
                auto const log = capture.text();
                REQUIRE(log.contains("store.rows_repaired"));
                REQUIRE(log.contains("repair_key_signatures_long_id"));
                REQUIRE_FALSE(log.contains("xxxx"));
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("rows whose type is not UTF-8 are removed when a store is opened",
         "[database][sqlite][sync][repair][adr-0899]")
{
    GIVEN("a database with to-device messages and account data, one of each with the byte 0xFF in its type")
    {
        auto const path = new_database();
        auto const message = [](std::string const& stream_id, std::string const& type) {
            return "INSERT INTO to_device_messages VALUES ('" + stream_id +
                   "', '@a:example.org', '@b:example.org', 'DEV', " + type + ", '{}', '" + epoch_ms_ago(1000) + "')";
        };
        write_rows(path,
                   {
                       message("1", "'m.good'"),
                       message("2", "CAST(X'FF' AS TEXT)"),
                       message("3", "CAST(X'6DC3A9' AS TEXT)"),
                       "INSERT INTO account_data VALUES ('@a:example.org', 'm.good', '{}', '1')",
                       "INSERT INTO account_data VALUES ('@a:example.org', CAST(X'FF' AS TEXT), '{}', '1')",
                       "INSERT INTO room_account_data VALUES ('@a:example.org', '!r:example.org', CAST(X'C3' AS TEXT), "
                       "'1', '{}')",
                       "INSERT INTO client_txn_ids VALUES ('@a:example.org', '!r:example.org', 'm.x', CAST(X'FF' AS "
                       "TEXT), '$e', 'DEV', '" +
                           epoch_ms_ago(1000) + "')",
                   });

        WHEN("the store is opened")
        {
            auto const opened = db::open_sqlite_persistent_store(path.string());

            THEN("the messages and data that are text stay, and nothing else")
            {
                REQUIRE(opened.ok);
                auto types = std::vector<std::string>{};
                std::ranges::transform(opened.store.to_device_messages, std::back_inserter(types),
                                       &db::PersistentToDeviceMessage::message_type);
                REQUIRE(types == std::vector<std::string>{"m.good", "m\xC3\xA9"});
                REQUIRE(opened.store.account_data.size() == 1U);
                REQUIRE(opened.store.account_data.front().event_type == "m.good");
                REQUIRE(opened.store.client_txn_ids.empty());
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("a store that cannot remove its harmful rows is not opened", "[database][sqlite][repair][adr-0899]")
{
    GIVEN("a database with an over-long name and a trigger that refuses the DELETE")
    {
        auto const path = new_database();
        write_rows(path, {destination_row(std::string(256U, 'x'), "0", "0"),
                          "CREATE TRIGGER refuse BEFORE DELETE ON federation_destinations BEGIN SELECT RAISE(ABORT, "
                          "'refused'); END"});

        WHEN("the store is opened")
        {
            auto const opened = db::open_sqlite_persistent_store(path.string());

            THEN("it is refused with the reason, instead of loading the rows")
            {
                REQUIRE_FALSE(opened.ok);
                REQUIRE(opened.reason.contains("unable to remove unusable stored rows"));
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("every repair statement passes the prepared-statement checks on both backends", "[database][repair][adr-0899]")
{
    GIVEN("a backend, and a clock that may read less than a day")
    {
        auto const backend = GENERATE(db::PersistentStoreBackend::sqlite, db::PersistentStoreBackend::postgresql);
        auto const now_ms = GENERATE(std::uint64_t{5U}, std::uint64_t{1'800'000'000'000U});

        WHEN("its statements are validated")
        {
            auto const rules = db::stored_row_repairs(backend, now_ms);

            THEN("each counts and deletes the same rows of one table, and binds its values")
            {
                REQUIRE_FALSE(rules.empty());
                REQUIRE(std::ranges::all_of(rules, [](db::StoredRowRepair const& rule) {
                    return db::prepared_statement_is_valid(rule.count).valid &&
                           db::prepared_statement_is_valid(rule.remove).valid &&
                           rule.count.sql.substr(rule.count.sql.find(" FROM ")) ==
                               rule.remove.sql.substr(std::string_view{"DELETE"}.size()) &&
                           rule.count.parameters.size() == rule.remove.parameters.size();
                }));
            }
        }
    }
}
