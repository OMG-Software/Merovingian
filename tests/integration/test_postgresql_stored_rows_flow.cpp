// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// The PostgreSQL side of what the store writes from peers' and clients' text, removes at start-up and refuses:
// ADR-0897 (event graph rows), ADR-0898 (device-list rows), ADR-0899 (start-up repair), ADR-0900 (database encoding)
// and ADR-0901 (key batches). The SQLite side is in tests/unit. Each scenario uses a database of its own, because the
// repair deletes rows by rule and the encoding belongs to the database. A scenario skips, visibly, when
// MEROVINGIAN_TEST_POSTGRESQL_URI is not set; a skip is not a pass.

#include "../support/RefusedSyncBatch.hpp"
#include "../support/RequireValue.hpp"
#include "ScratchPostgresqlDatabase.hpp"
#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/OneTimeKeyClaim.hpp"
#include "merovingian/database/PersistentDeviceListChange.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PostgresqlStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>
#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;

constexpr auto day_ms = std::int64_t{24} * 60 * 60 * 1000;

struct ConnectionCloser final
{
    auto operator()(PGconn* connection) const noexcept -> void
    {
        PQfinish(connection);
    }
};

struct ResultClearer final
{
    auto operator()(PGresult* result) const noexcept -> void
    {
        PQclear(result);
    }
};

[[nodiscard]] auto postgresql_uri() -> std::string
{
    auto const* value = std::getenv("MEROVINGIAN_TEST_POSTGRESQL_URI");
    return value == nullptr ? std::string{} : std::string{value};
}

[[nodiscard]] auto epoch_ms_ago(std::int64_t age_ms) -> std::string
{
    auto const now =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    return std::to_string(static_cast<std::int64_t>(now) - age_ms);
}

// The first column of what `sql` returns, one row to a line. Used to seed rows past the store's own checks.
auto run(std::string const& conninfo, std::string const& sql, std::vector<std::string> const& values = {})
    -> std::string
{
    auto const connection = std::unique_ptr<PGconn, ConnectionCloser>{PQconnectdb(conninfo.c_str())};
    INFO(sql.substr(0U, 200U));
    REQUIRE(PQstatus(connection.get()) == CONNECTION_OK);
    auto parameters = std::vector<char const*>{};
    std::ranges::transform(values, std::back_inserter(parameters), [](std::string const& value) {
        return value.c_str();
    });
    auto const result = std::unique_ptr<PGresult, ResultClearer>{
        PQexecParams(connection.get(), sql.c_str(), static_cast<int>(parameters.size()), nullptr, parameters.data(),
                     nullptr, nullptr, 0)};
    auto const status = PQresultStatus(result.get());
    INFO(PQresultErrorMessage(result.get()));
    REQUIRE((status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK));
    auto text = std::string{};
    for (auto row = 0; row < PQntuples(result.get()); ++row)
    {
        text += PQgetvalue(result.get(), row, 0);
        text += '\n';
    }
    return text;
}

} // namespace

SCENARIO("PostgreSQL stores a valid event whatever its unverified signature entries say",
         "[database][postgresql][integration][adr-0897]")
{
    GIVEN("an event with one real signature, junk signature entries and a repeated reference")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        auto opened = db::open_postgresql_persistent_store(scratch.conninfo());
        REQUIRE(opened.ok);
        auto event = db::PersistentEvent{};
        event.event_id = "$graph:example.org";
        event.room_id = "!graph:example.org";
        event.sender_user_id = "@alice:example.org";
        event.json = R"({"type":"m.room.topic","state_key":""})";
        event.depth = 1U;
        event.prev_event_ids = {"$a", "$a", std::string("$n\0ul", 5U), std::string(256U, '$')};
        event.auth_event_ids = {"$c", "$c"};
        // Text that does not compress, so it is longer than a PostgreSQL index row may be.
        auto incompressible = std::string{};
        for (auto index = std::uint32_t{0U}; index < 20000U; ++index)
        {
            incompressible.push_back(static_cast<char>('!' + ((index * 2654435761U) >> 25U) % 94U));
        }
        event.signatures = {
            {"example.org", "ed25519:auto", "c2ln"},
            {"example.org", "ed25519:auto", "dHdv"},
            {std::string("a\0b", 3U), "ed25519:1", "c2ln"},
            {"junk.example.org", incompressible, "c2ln"},
            {"junk.example.org", "ed25519:1", ""},
            {std::string("bad\xFF", 4U), "ed25519:1", "c2ln"}
        };

        WHEN("it is stored as a state event")
        {
            auto const stored = db::store_event_with_state(
                opened.store, event,
                db::PersistentStateEvent{"!graph:example.org", "m.room.topic", "", "$graph:example.org"});

            THEN("the rows are the ones that can be held, once each, in memory and after a reload")
            {
                REQUIRE(stored);
                REQUIRE(opened.store.event_signatures.size() == 1U);
                REQUIRE(opened.store.event_edges.size() == 1U);
                REQUIRE(opened.store.event_auth.size() == 1U);
                auto const reloaded = db::open_postgresql_persistent_store(scratch.conninfo());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.event_signatures.size() == 1U);
                REQUIRE(reloaded.store.event_signatures.front().signature == "c2ln");
                REQUIRE(reloaded.store.event_edges.size() == 1U);
                REQUIRE(reloaded.store.event_auth.size() == 1U);
            }
        }
    }
}

SCENARIO("PostgreSQL finds a replaced device-list row by its whole primary key",
         "[database][postgresql][integration][device-lists][adr-0898]")
{
    GIVEN("an observer who holds a change about each of five thousand users")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        auto opened = db::open_postgresql_persistent_store(scratch.conninfo());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        auto rows = std::vector<db::PersistentDeviceListChange>{};
        for (auto index = std::size_t{0U}; index < 5000U; ++index)
        {
            rows.push_back(
                {0U, "@alice:example.org", "@peer" + std::to_string(index) + ":remote.example.org", "changed"});
        }
        auto const recorded = db::record_device_list_changes(store, std::move(rows));
        REQUIRE(recorded);
        db::enable_statement_capture(store, 16U);

        WHEN("one pair changes")
        {
            auto const commits = db::committed_transaction_count(store);
            REQUIRE(
                db::record_device_list_change(store, {0U, "@alice:example.org", "@peer7:remote.example.org", "left"}));

            THEN("one transaction replaced the row, through the primary key")
            {
                REQUIRE(db::committed_transaction_count(store) - commits == 1U);
                REQUIRE(run(scratch.conninfo(), "SELECT count(*) FROM device_list_changes") == "5000\n");
                REQUIRE(run(scratch.conninfo(), "SELECT stream_id || change_type FROM device_list_changes WHERE "
                                                "subject_user_id = '@peer7:remote.example.org'") == "2left\n");
                REQUIRE(run(scratch.conninfo(), "SELECT watermark FROM sync_stream_watermark") == "2\n");
                auto const removal = std::ranges::find(
                    store.captured_statements, std::string{"delete_device_list_change"}, &db::PreparedStatement::name);
                REQUIRE(removal != store.captured_statements.end());
                auto values = std::vector<std::string>{};
                std::ranges::transform(removal->parameters, std::back_inserter(values), &db::BoundValue::value);
                std::ignore = run(scratch.conninfo(), "ANALYZE device_list_changes");
                auto const plan = run(scratch.conninfo(), "EXPLAIN " + removal->sql, values);
                INFO(plan);
                REQUIRE(plan.contains("Index Cond"));
                REQUIRE(plan.contains("stream_id = "));
                REQUIRE(!plan.contains("Seq Scan"));
            }
        }
    }
}

SCENARIO("PostgreSQL keeps one request's keys in one transaction", "[database][postgresql][integration][adr-0901]")
{
    GIVEN("a store that took an upload of twenty one-time keys and two fallback keys of one algorithm")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        auto opened = db::open_postgresql_persistent_store(scratch.conninfo());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        auto keys = std::vector<db::PersistentOneTimeKey>{};
        for (auto index = 0; index < 20; ++index)
        {
            keys.push_back({"@a:example.org", "DEV", "signed_curve25519:K" + std::to_string(index), "{\"key\":1}"});
        }
        auto const commits = db::committed_transaction_count(store);
        auto const uploaded =
            db::store_uploaded_keys(store, std::move(keys),
                                    {
                                        {"@a:example.org", "DEV", "signed_curve25519:F1", "{\"key\":1}"},
                                        {"@a:example.org", "DEV", "signed_curve25519:F2", "{\"key\":2}"}
        });
        REQUIRE(uploaded);
        REQUIRE(db::committed_transaction_count(store) - commits == 1U);

        WHEN("one request claims two keys and then one message goes to thirty devices")
        {
            auto const before = db::committed_transaction_count(store);
            auto const claimed = db::claim_one_time_keys(store, {
                                                                    {"@a:example.org", "DEV", "signed_curve25519"},
                                                                    {"@a:example.org", "DEV", "signed_curve25519"}
            });
            auto messages = std::vector<db::PersistentToDeviceMessage>{};
            for (auto index = 0; index < 30; ++index)
            {
                messages.push_back({0U, "@a:example.org", "@b:example.org", "D" + std::to_string(index), "m.t", "{}"});
            }
            auto const enqueued = db::enqueue_to_device_messages(store, std::move(messages));
            REQUIRE(enqueued);

            THEN("there were two transactions, and a reload has what they left")
            {
                REQUIRE(db::committed_transaction_count(store) - before == 2U);
                auto const& keys_claimed = merovingian::tests::require_value(claimed);
                REQUIRE(merovingian::tests::require_value(keys_claimed.front()).key_id !=
                        merovingian::tests::require_value(keys_claimed.back()).key_id);
                auto const position = store.next_sync_stream_id;
                auto const reloaded = db::open_postgresql_persistent_store(scratch.conninfo());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.one_time_keys.size() == 18U);
                REQUIRE(reloaded.store.fallback_keys.size() == 1U);
                REQUIRE(reloaded.store.fallback_keys.front().key_id == "signed_curve25519:F2");
                REQUIRE(reloaded.store.to_device_messages.size() == 30U);
                REQUIRE(reloaded.store.next_sync_stream_id >= position);
            }
        }
    }
}

SCENARIO("a batch PostgreSQL refuses does not let a restart give its sync positions out again",
         "[database][postgresql][integration][sync-stream][to-device][adr-0901]")
{
    GIVEN("a store, and a batch with text that the statement check or the database refuses")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const batch = GENERATE(from_range(merovingian::tests::refused_sync_batches()));
        // NUL is refused before a statement is sent, 0xFF by the server, which then rolls back.
        auto const poison = GENERATE(std::string(1U, '\0'), std::string{"\xFF"});
        INFO(batch.name);
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        auto opened = db::open_postgresql_persistent_store(scratch.conninfo());
        REQUIRE(opened.ok);

        WHEN("the batch is refused and the server starts again")
        {
            auto const before = opened.store.next_sync_stream_id;
            REQUIRE(!batch.write(opened.store, poison));
            auto const given_out = opened.store.next_sync_stream_id;
            REQUIRE(given_out > before);
            opened = {};
            auto const reloaded = db::open_postgresql_persistent_store(scratch.conninfo());

            THEN("the counter is not below a position that was given out, and no row was stored")
            {
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.next_sync_stream_id >= given_out);
                REQUIRE(reloaded.store.to_device_messages.empty());
                REQUIRE(reloaded.store.device_list_changes.empty());
                REQUIRE(reloaded.store.receipts.empty());
                REQUIRE(reloaded.store.presence_states.empty());
                REQUIRE(reloaded.store.client_txn_ids.empty());
            }
        }
    }
}

SCENARIO("PostgreSQL rows that harm the server are removed when the store is opened",
         "[database][postgresql][integration][repair][adr-0899]")
{
    GIVEN("a database with an attacker's rows beside honest ones, written by an earlier version")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        REQUIRE(db::open_postgresql_persistent_store(scratch.conninfo()).ok);
        auto const conninfo = scratch.conninfo();
        // The rows are written with plain SQL, because the store itself no longer accepts the harmful ones.
        // A name of 255 bytes is not over the limit, so its row is judged like any other.
        auto const longest = std::string(255U, 'l');
        // One repeated letter compresses, so the index takes a name far over its row limit, as the attack used.
        auto const too_long = std::string(100'000U, 'x');
        // This is 128 characters but 256 bytes, so only a limit counted in bytes removes it.
        auto too_many_bytes = std::string{};
        for (auto index = 0; index < 128; ++index)
        {
            too_many_bytes += "\xC3\xA9";
        }
        auto const old = epoch_ms_ago(2 * day_ms);
        auto const recent = epoch_ms_ago(day_ms / 2);
        auto const future = epoch_ms_ago(-day_ms);
        auto const destination = [&conninfo](std::string const& name, std::string const& retry,
                                             std::string const& success) {
            std::ignore = run(conninfo, "INSERT INTO federation_destinations VALUES ($1, 'backoff', $2, $3, '3')",
                              {name, retry, success});
        };
        auto const transaction = [&conninfo](std::string const& id, std::string const& name,
                                             std::string const& admitted, std::string const& retries) {
            std::ignore = run(conninfo,
                              "INSERT INTO federation_transactions (transaction_id, server_name, json, method, target, "
                              "origin, origin_server_ts, body, retry_count, next_retry_ts) VALUES ($1, $2, '{}', "
                              "'PUT', '/send', 'example.org', $3, '{}', $4, '0')",
                              {id, name, admitted, retries});
        };
        destination(too_long, future, "0");
        destination(too_many_bytes, future, "0");
        destination(longest, future, "0");
        destination("idle.example.org", old, "0");
        destination("lately.example.org", "0", recent);
        destination("quiet.example.org", "0", old);
        destination("queued.example.org", old, old);
        // A retry time that is not a number cannot be judged, so this row stays although the server never answered.
        destination("unreadable.example.org", "abc", "");
        transaction("long", too_long, recent, "0");
        transaction("queued", "queued.example.org", old, "4");
        transaction("failed-long-ago", "gone.example.org", old, "2");
        transaction("failed-lately", "gone.example.org", recent, "2");
        transaction("never-tried", "stopped.example.org", old, "0");
        for (auto const& [user, key] : std::vector<std::pair<std::string, std::string>>{
                 {longest,          longest       },
                 {too_long,         "k"           },
                 {"@b:example.org", too_many_bytes}
        })
        {
            std::ignore =
                run(conninfo, "INSERT INTO key_signatures VALUES ('@a:example.org', $1, $2, '{}')", {user, key});
        }
        std::ignore = run(conninfo, "INSERT INTO key_backup_versions VALUES ('@a:example.org', '1', '{}')");
        for (auto const& [room, session] : std::vector<std::pair<std::string, std::string>>{
                 {longest,          longest       },
                 {too_long,         "s"           },
                 {"!r:example.org", too_many_bytes}
        })
        {
            std::ignore = run(conninfo, "INSERT INTO key_backup_sessions VALUES ('@a:example.org', '1', $1, $2, '{}')",
                              {room, session});
        }
        for (auto const& type : {longest, too_many_bytes})
        {
            std::ignore = run(conninfo, "INSERT INTO account_data VALUES ('@a:example.org', $1, '{}', '1')", {type});
            std::ignore =
                run(conninfo,
                    "INSERT INTO room_account_data VALUES ('@a:example.org', '!r:example.org', $1, '1', '{}')", {type});
        }

        WHEN("the store is opened")
        {
            auto const opened = db::open_postgresql_persistent_store(conninfo);

            THEN("only the harmful and the unused rows are gone, from memory and from the database")
            {
                INFO(opened.reason);
                REQUIRE(opened.ok);
                REQUIRE(run(conninfo, "SELECT server_name FROM federation_destinations ORDER BY server_name COLLATE "
                                      "\"C\"") ==
                        "lately.example.org\n" + longest +
                            "\nqueued.example.org\nquiet.example.org\nunreadable.example.org\n");
                REQUIRE(run(conninfo, "SELECT transaction_id FROM federation_transactions ORDER BY transaction_id "
                                      "COLLATE \"C\"") == "failed-lately\nfailed-long-ago\nnever-tried\nqueued\n");
                REQUIRE(opened.store.federation_destinations.size() == 5U);
                REQUIRE(opened.store.federation_transactions.size() == 4U);
                REQUIRE(opened.store.key_signatures.size() == 1U);
                REQUIRE(opened.store.key_signatures.front().target_user_id == longest);
                REQUIRE(opened.store.key_backup_sessions.size() == 1U);
                REQUIRE(opened.store.key_backup_sessions.front().room_id == longest);
                REQUIRE(run(conninfo, "SELECT event_type FROM account_data") == longest + "\n");
                REQUIRE(run(conninfo, "SELECT event_type FROM room_account_data") == longest + "\n");
            }
        }
    }
}

SCENARIO("PostgreSQL invites are held oldest first after a restart, whatever order the table has",
         "[database][postgresql][integration][invite][adr-0965]")
{
    GIVEN("two invites, of which the later one was stored first")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{uri};
        REQUIRE(scratch.created());
        {
            auto opened = db::open_postgresql_persistent_store(scratch.conninfo());
            REQUIRE(opened.ok);
            for (auto const position : {2U, 1U})
            {
                auto const number = std::to_string(position);
                REQUIRE(db::upsert_invite(opened.store, {"!room" + number + ":far.example",
                                                         "@alice:example.org",
                                                         "@a:far.example",
                                                         "$invite" + number,
                                                         R"({"type":"m.room.member"})",
                                                         {},
                                                         position}));
            }
        }

        WHEN("the store is opened again")
        {
            auto reopened = db::open_postgresql_persistent_store(scratch.conninfo());
            REQUIRE(reopened.ok);
            db::rebuild_invite_indexes(reopened.store);

            THEN("the oldest comes first")
            {
                REQUIRE(reopened.store.invites.size() == 2U);
                REQUIRE(reopened.store.invites.front().event_id == "$invite1");
                REQUIRE(reopened.store.invites.back().event_id == "$invite2");
            }
        }
    }
}

SCENARIO("a PostgreSQL database whose encoding is not UTF8 is refused",
         "[database][postgresql][integration][encoding][adr-0900]")
{
    GIVEN("databases made with the encodings SQL_ASCII, LATIN1 and UTF8")
    {
        auto const uri = postgresql_uri();
        if (uri.empty())
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        auto const make = [&uri](std::string const& encoding) {
            return merovingian::tests::ScratchPostgresqlDatabase{
                uri, "ENCODING '" + encoding + "' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0"};
        };

        WHEN("a store is opened, or its schema migrated, on the other encodings")
        {
            auto const ascii = make("SQL_ASCII");
            auto const latin = make("LATIN1");
            REQUIRE(ascii.created());
            REQUIRE(latin.created());
            auto const refused = db::open_postgresql_persistent_store(ascii.conninfo());
            auto const refused_latin = db::open_postgresql_persistent_store(latin.conninfo());
            auto const refused_migration = db::migrate_postgresql_schema_to(ascii.conninfo(), 1U);

            THEN("each is refused, the reason names the encoding, and no table was made")
            {
                REQUIRE(!refused.ok);
                REQUIRE(refused.reason.contains("must be UTF8, but it is SQL_ASCII"));
                REQUIRE(!refused_latin.ok);
                REQUIRE(refused_latin.reason.contains("must be UTF8, but it is LATIN1"));
                REQUIRE(!refused_migration.ok);
                REQUIRE(run(ascii.conninfo(), "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") == "0\n");
            }
        }

        WHEN("a store is opened on UTF8 in the C locale")
        {
            auto const utf8 = make("UTF8");
            REQUIRE(utf8.created());

            THEN("it opens")
            {
                REQUIRE(db::open_postgresql_persistent_store(utf8.conninfo()).ok);
            }
        }
    }
}
