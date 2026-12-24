// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/JoiningThreads.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/Connection.hpp"
#include "merovingian/database/DatabaseExecutor.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/Migration.hpp"
#include "merovingian/database/MigrationDirection.hpp"
#include "merovingian/database/MigrationFiles.hpp"
#include "merovingian/database/MigrationPlan.hpp"
#include "merovingian/database/MigrationStep.hpp"
#include "merovingian/database/PersistentAccountData.hpp"
#include "merovingian/database/PersistentAdminTotpSecret.hpp"
#include "merovingian/database/PersistentAuditEvent.hpp"
#include "merovingian/database/PersistentClientTxnRecord.hpp"
#include "merovingian/database/PersistentDeferredPdu.hpp"
#include "merovingian/database/PersistentDeviceListChange.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentFilter.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentPusher.hpp"
#include "merovingian/database/PersistentRoom.hpp"
#include "merovingian/database/PersistentServerSigningKey.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreBackend.hpp"
#include "merovingian/database/PostgresqlConnection.hpp"
#include "merovingian/database/PostgresqlStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/database/QueryResult.hpp"
#include "merovingian/database/Schema.hpp"
#include "merovingian/database/SchemaState.hpp"
#include "merovingian/database/SchemaTableDefinition.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <latch>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace
{

[[nodiscard]] auto locate_repository_migrations_directory() -> std::filesystem::path
{
    auto candidate = std::filesystem::current_path();
    while (!candidate.empty())
    {
        auto const migrations = candidate / "migrations";
        if (std::filesystem::exists(migrations / "001_initial_schema.sql"))
        {
            return migrations;
        }
        auto const parent = candidate.parent_path();
        if (parent == candidate)
        {
            break;
        }
        candidate = parent;
    }
    return {};
}

class RecordingExecutor final : public merovingian::database::DatabaseExecutor
{
public:
    [[nodiscard]] auto execute(merovingian::database::PreparedStatement const& statement)
        -> merovingian::database::QueryResult override
    {
        executed_statement_names_.push_back(statement.name);
        return {true, {}, {{"ok"}}};
    }

    [[nodiscard]] auto executed_statement_names() const noexcept -> std::vector<std::string> const&
    {
        return executed_statement_names_;
    }

private:
    std::vector<std::string> executed_statement_names_{};
};

[[nodiscard]] auto create_users_statement() -> merovingian::database::PreparedStatement
{
    return {"create_users", "CREATE TABLE users (user_id TEXT PRIMARY KEY)", {}};
}

[[nodiscard]] auto unique_sqlite_path() -> std::filesystem::path
{
    auto const now = std::chrono::steady_clock::now().time_since_epoch().count();
    return merovingian::tests::temporary_directory() /
           ("merovingian-transaction-unit-" + std::to_string(now) + ".sqlite3");
}

} // namespace

SCENARIO("Database statement validation enforces prepared statement shape", "[database]")
{
    GIVEN("valid and invalid prepared statements")
    {
        auto const valid_statement = merovingian::database::PreparedStatement{
            "select_user_by_id",
            "SELECT id FROM users WHERE id = $1",
            {merovingian::database::BoundValue{"@alice:example.org", false}},
        };
        auto const invalid_name =
            merovingian::database::PreparedStatement{"select-user", "SELECT id FROM users WHERE id = $1", {}};
        auto const unsafe_sql =
            merovingian::database::PreparedStatement{"select_user", "SELECT id FROM users; SELECT id FROM devices", {}};

        WHEN("the statements are validated")
        {
            auto const valid_result = merovingian::database::prepared_statement_is_valid(valid_statement);
            auto const invalid_name_result = merovingian::database::prepared_statement_is_valid(invalid_name);
            auto const unsafe_sql_result = merovingian::database::prepared_statement_is_valid(unsafe_sql);

            THEN("only the bounded prepared statement shape is accepted")
            {
                REQUIRE(valid_result.valid);
                REQUIRE_FALSE(invalid_name_result.valid);
                REQUIRE(invalid_name_result.reason == "invalid statement name");
                REQUIRE_FALSE(unsafe_sql_result.valid);
                REQUIRE(unsafe_sql_result.reason == "SQL shape is not allowed");
            }
        }
    }
}

SCENARIO("Database statement validation allows SET and RESET role switching SQL", "[database]")
{
    GIVEN("SET ROLE and RESET ROLE statements with no placeholders")
    {
        auto const set_role =
            merovingian::database::PreparedStatement{"set_postgresql_role", R"(SET ROLE "merovingian_runtime")", {}};
        auto const reset_role = merovingian::database::PreparedStatement{"reset_postgresql_role", "RESET ROLE", {}};

        WHEN("each statement is validated")
        {
            auto const set_result = merovingian::database::prepared_statement_is_valid(set_role);
            auto const reset_result = merovingian::database::prepared_statement_is_valid(reset_role);

            THEN("the boundary accepts both as legal session-config statements")
            {
                REQUIRE(set_result.valid);
                REQUIRE(reset_result.valid);
            }
        }
    }
}

SCENARIO("Database statement validation allows explicit PostgreSQL transaction control SQL", "[database]")
{
    GIVEN("BEGIN, SAVEPOINT, ROLLBACK TO SAVEPOINT, and COMMIT statements with no placeholders")
    {
        auto const begin = merovingian::database::PreparedStatement{"postgresql_begin", "BEGIN", {}};
        auto const savepoint = merovingian::database::PreparedStatement{"postgresql_savepoint", "SAVEPOINT sp1", {}};
        auto const rollback =
            merovingian::database::PreparedStatement{"postgresql_rollback", "ROLLBACK TO SAVEPOINT sp1", {}};
        auto const commit = merovingian::database::PreparedStatement{"postgresql_commit", "COMMIT", {}};

        WHEN("each statement is validated")
        {
            auto const begin_result = merovingian::database::prepared_statement_is_valid(begin);
            auto const savepoint_result = merovingian::database::prepared_statement_is_valid(savepoint);
            auto const rollback_result = merovingian::database::prepared_statement_is_valid(rollback);
            auto const commit_result = merovingian::database::prepared_statement_is_valid(commit);

            THEN("the boundary accepts transaction-control statements needed by the PostgreSQL durability tests")
            {
                REQUIRE(begin_result.valid);
                REQUIRE(savepoint_result.valid);
                REQUIRE(rollback_result.valid);
                REQUIRE(commit_result.valid);
            }
        }
    }
}

SCENARIO("To-device drain does not acknowledge messages beyond the sync response snapshot", "[database][to-device]")
{
    GIVEN("Alice has two pending to-device room-key messages")
    {
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::enqueue_to_device_message(
            store, {0U, "@bob:example.org", "@alice:example.org", "ALICE", "m.room_key", R"({"k":"one"})"}));
        REQUIRE(merovingian::database::enqueue_to_device_message(
            store, {0U, "@bob:example.org", "@alice:example.org", "ALICE", "m.room_key", R"({"k":"two"})"}));

        WHEN("sync drains only through the first response snapshot")
        {
            auto const first =
                merovingian::database::drain_to_device_messages(store, "@alice:example.org", "ALICE", 0U, 1U);

            THEN("only the first message is delivered and neither queued row is prematurely deleted")
            {
                REQUIRE(first.size() == 1U);
                REQUIRE(first.front().content_json == R"({"k":"one"})");
                REQUIRE(store.to_device_messages.size() == 2U);
            }
        }

        WHEN("Alice acknowledges the first snapshot and syncs through the second")
        {
            auto const second =
                merovingian::database::drain_to_device_messages(store, "@alice:example.org", "ALICE", 1U, 2U);

            THEN("the first row is purged as acknowledged and the second room key is delivered")
            {
                REQUIRE(second.size() == 1U);
                REQUIRE(second.front().content_json == R"({"k":"two"})");
                REQUIRE(store.to_device_messages.size() == 1U);
                REQUIRE(store.to_device_messages.front().content_json == R"({"k":"two"})");
            }
        }
    }
}

SCENARIO("Persistent store upserts sync filters and returns them by user and filter id",
         "[database][persistence][filter]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice stores a sync filter and then replaces it with updated JSON")
        {
            auto const first = merovingian::database::PersistentFilter{
                "@alice:example.org",
                "filter-1",
                R"({"room":{"timeline":{"limit":10}}})",
            };
            auto const second = merovingian::database::PersistentFilter{
                "@alice:example.org",
                "filter-1",
                R"({"room":{"timeline":{"limit":20}}})",
            };

            REQUIRE(merovingian::database::store_filter(store, first));
            REQUIRE(merovingian::database::store_filter(store, second));

            auto const stored = merovingian::database::find_filter(store, "@alice:example.org", "filter-1");
            auto const missing = merovingian::database::find_filter(store, "@alice:example.org", "missing-filter");

            THEN("the latest JSON replaces the earlier copy without duplicating the filter row")
            {
                REQUIRE(store.filters.size() == 1U);
                REQUIRE(stored.has_value());
                REQUIRE(stored->user_id == "@alice:example.org");
                REQUIRE(stored->filter_id == "filter-1");
                REQUIRE(stored->json == R"({"room":{"timeline":{"limit":20}}})");
                REQUIRE_FALSE(missing.has_value());
                REQUIRE(store.captured_statements.size() == 2U);
                REQUIRE(store.captured_statements.back().name == "upsert_filter");
                REQUIRE(store.captured_statements.back().parameters.size() == 3U);
                REQUIRE(store.captured_statements.back().parameters[2].sensitive);
            }
        }

        WHEN("a filter is missing required identity fields or JSON")
        {
            auto const empty_user =
                merovingian::database::store_filter(store, {"", "filter-1", R"({"event_fields":["type"]})"});
            auto const empty_filter_id =
                merovingian::database::store_filter(store, {"@alice:example.org", "", R"({"event_fields":["type"]})"});
            auto const empty_json = merovingian::database::store_filter(store, {"@alice:example.org", "filter-1", ""});

            THEN("the store rejects the malformed filter input")
            {
                REQUIRE_FALSE(empty_user);
                REQUIRE_FALSE(empty_filter_id);
                REQUIRE_FALSE(empty_json);
                REQUIRE(store.filters.empty());
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Persistent store profiles upsert and apply targeted displayname and avatar updates",
         "[database][persistence][profile]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice stores a profile and later updates each field through the targeted helpers")
        {
            REQUIRE(merovingian::database::store_profile(
                store, {"@alice:example.org", "Alice", "mxc://example.org/alice-avatar"}));
            REQUIRE(merovingian::database::update_profile_displayname(store, "@alice:example.org", "Alice Admin"));
            REQUIRE(merovingian::database::update_profile_avatar_url(store, "@alice:example.org",
                                                                     "mxc://example.org/alice-avatar-2"));

            auto const stored = merovingian::database::find_profile(store, "@alice:example.org");

            THEN("the profile remains a single row with the updated display name and avatar URL")
            {
                REQUIRE(store.profiles.size() == 1U);
                REQUIRE(stored.has_value());
                REQUIRE(stored->displayname == "Alice Admin");
                REQUIRE(stored->avatar_url == "mxc://example.org/alice-avatar-2");
                REQUIRE(store.captured_statements.size() == 3U);
                REQUIRE(store.captured_statements[0].name == "upsert_profile");
                REQUIRE(store.captured_statements[1].name == "update_profile_displayname");
                REQUIRE(store.captured_statements[2].name == "update_profile_avatar_url");
            }
        }

        WHEN("alice stores the profile again with a new full payload")
        {
            REQUIRE(merovingian::database::store_profile(
                store, {"@alice:example.org", "Alice", "mxc://example.org/alice-avatar"}));
            REQUIRE(merovingian::database::store_profile(
                store, {"@alice:example.org", "Alice Updated", "mxc://example.org/alice-avatar-3"}));

            auto const stored = merovingian::database::find_profile(store, "@alice:example.org");

            THEN("upsert replaces the existing stored profile without duplicating the row")
            {
                REQUIRE(store.profiles.size() == 1U);
                REQUIRE(stored.has_value());
                REQUIRE(stored->displayname == "Alice Updated");
                REQUIRE(stored->avatar_url == "mxc://example.org/alice-avatar-3");
            }
        }

        WHEN("profile helpers target a user with no stored profile or the input has no user id")
        {
            auto const empty_user = merovingian::database::store_profile(store, {"", "Alice", "mxc://example.org/a"});
            auto const missing_display =
                merovingian::database::update_profile_displayname(store, "@ghost:example.org", "Ghost");
            auto const missing_avatar =
                merovingian::database::update_profile_avatar_url(store, "@ghost:example.org", "mxc://example.org/g");
            auto const missing = merovingian::database::find_profile(store, "@ghost:example.org");

            THEN("the store fails closed and does not synthesize partial profile rows")
            {
                REQUIRE_FALSE(empty_user);
                REQUIRE_FALSE(missing_display);
                REQUIRE_FALSE(missing_avatar);
                REQUIRE_FALSE(missing.has_value());
                REQUIRE(store.profiles.empty());
            }
        }
    }
}

SCENARIO("Persistent store upserts, finds, and deletes durable 3PID bindings", "[database][persistence][threepid]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice binds an email 3PID and the same binding is upserted with updated fields")
        {
            REQUIRE(merovingian::database::store_account_threepid(
                store,
                {"@alice:example.org", "email", "alice@example.org", std::nullopt, std::nullopt, 1000U, 2000U, false}));
            REQUIRE(merovingian::database::store_account_threepid(
                store, {"@alice:example.org", "email", "alice@example.org", std::optional<std::string>{"US"},
                        std::optional<std::string>{"is.example.org"}, 1000U, 3000U, true}));

            auto const stored =
                merovingian::database::find_account_threepid(store, "@alice:example.org", "email", "alice@example.org");

            THEN("the binding is a single row carrying the upserted country, id server, and bound marker")
            {
                REQUIRE(store.account_threepids.size() == 1U);
                REQUIRE(stored.has_value());
                REQUIRE(stored->country == std::optional<std::string>{"US"});
                REQUIRE(stored->id_server == std::optional<std::string>{"is.example.org"});
                REQUIRE(stored->validated_at_ms == 3000U);
                REQUIRE(stored->bound);
                REQUIRE(store.captured_statements.size() == 2U);
                REQUIRE(store.captured_statements[0].name == "upsert_account_threepid");
                REQUIRE(store.captured_statements[1].name == "upsert_account_threepid");
            }
        }

        WHEN("a second user binds a distinct 3PID and alice deletes hers")
        {
            REQUIRE(merovingian::database::store_account_threepid(
                store,
                {"@alice:example.org", "email", "alice@example.org", std::nullopt, std::nullopt, 1000U, 2000U, true}));
            REQUIRE(merovingian::database::store_account_threepid(
                store, {"@bob:example.org", "email", "bob@example.org", std::nullopt,
                        std::optional<std::string>{"is.example.org"}, 4000U, 5000U, true}));

            auto const deleted = merovingian::database::delete_account_threepid(store, "@alice:example.org", "email",
                                                                                "alice@example.org");
            auto const alice =
                merovingian::database::find_account_threepid(store, "@alice:example.org", "email", "alice@example.org");
            auto const bob =
                merovingian::database::find_account_threepid(store, "@bob:example.org", "email", "bob@example.org");
            auto const redelete = merovingian::database::delete_account_threepid(store, "@alice:example.org", "email",
                                                                                 "alice@example.org");

            THEN("only alice's row is removed and re-deleting or finding the missing binding fails closed")
            {
                REQUIRE(deleted);
                REQUIRE_FALSE(redelete);
                REQUIRE_FALSE(alice.has_value());
                REQUIRE(bob.has_value());
                REQUIRE(store.account_threepids.size() == 1U);
                REQUIRE(store.account_threepids.front().user_id == "@bob:example.org");
                REQUIRE(store.captured_statements.back().name == "delete_account_threepid");
            }
        }

        WHEN("the binding helpers receive input missing a required key")
        {
            auto const empty_user = merovingian::database::store_account_threepid(
                store, {"", "email", "alice@example.org", std::nullopt, std::nullopt, 0U, 0U, false});
            auto const empty_medium = merovingian::database::store_account_threepid(
                store, {"@alice:example.org", "", "alice@example.org", std::nullopt, std::nullopt, 0U, 0U, false});
            auto const empty_address = merovingian::database::store_account_threepid(
                store, {"@alice:example.org", "email", "", std::nullopt, std::nullopt, 0U, 0U, false});
            auto const missing =
                merovingian::database::find_account_threepid(store, "@ghost:example.org", "email", "ghost@example.org");

            THEN("the store fails closed without synthesizing a partial binding row")
            {
                REQUIRE_FALSE(empty_user);
                REQUIRE_FALSE(empty_medium);
                REQUIRE_FALSE(empty_address);
                REQUIRE_FALSE(missing.has_value());
                REQUIRE(store.account_threepids.empty());
            }
        }

        WHEN("alice binds a 3PID with an IS-delegated unbind credential pair (auth mode 2)")
        {
            REQUIRE(merovingian::database::store_account_threepid(
                store, {"@alice:example.org", "email", "alice@example.org", std::nullopt,
                        std::optional<std::string>{"is.example.org"}, 1000U, 2000U, true,
                        std::optional<std::string>{"s3kr3t-client-secret"}, std::optional<std::string>{"sid-123"}}));

            THEN("client_secret and sid are bound as sensitive values so they never reach query traces or logs "
                 "(M-08)")
            {
                REQUIRE(store.captured_statements.size() == 1U);
                auto const& parameters = store.captured_statements.back().parameters;
                // upsert_account_threepid binds (user_id, medium, address, country,
                // id_server, added_at_ms, validated_at_ms, bound, client_secret, sid);
                // client_secret is index 8, sid is index 9.
                REQUIRE(parameters.size() == 10U);
                REQUIRE(parameters[8].value == "s3kr3t-client-secret");
                REQUIRE(parameters[8].sensitive);
                REQUIRE(parameters[9].value == "sid-123");
                REQUIRE(parameters[9].sensitive);
                REQUIRE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }
    }
}

SCENARIO("Persistent client transaction records keep the first response and scope idempotency by room and type",
         "[database][persistence][client-txn]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice stores the same room send transaction twice with different event ids")
        {
            auto const first = merovingian::database::PersistentClientTxnRecord{
                "@alice:example.org", "!room-a:example.org", "m.room.message", "txn-1", "$event-first",
            };
            auto const duplicate = merovingian::database::PersistentClientTxnRecord{
                "@alice:example.org", "!room-a:example.org", "m.room.message", "txn-1", "$event-second",
            };

            REQUIRE(merovingian::database::store_client_txn(store, first));
            REQUIRE(merovingian::database::store_client_txn(store, duplicate));

            auto const replay = merovingian::database::find_client_txn_event_id(
                store, "@alice:example.org", "", "!room-a:example.org", "m.room.message", "txn-1");

            THEN("the original event id is preserved and the duplicate retry does not add a second row")
            {
                REQUIRE(store.client_txn_ids.size() == 1U);
                REQUIRE(replay.has_value());
                REQUIRE(*replay == "$event-first");
                REQUIRE(store.captured_statements.size() == 1U);
                REQUIRE(store.captured_statements.front().name == "insert_client_txn_id");
            }
        }

        WHEN("the same txn id is reused for a different room or event type")
        {
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room-a:example.org", "m.room.message", "txn-1", "$event-a"}));
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room-b:example.org", "m.room.message", "txn-1", "$event-b"}));
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room-a:example.org", "m.reaction", "txn-1", "$event-c"}));

            THEN("each unique (room_id, event_type, txn_id) combination is stored independently")
            {
                REQUIRE(store.client_txn_ids.size() == 3U);
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "", "!room-a:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$event-a"});
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "", "!room-b:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$event-b"});
                REQUIRE(merovingian::database::find_client_txn_event_id(store, "@alice:example.org", "",
                                                                        "!room-a:example.org", "m.reaction", "txn-1") ==
                        std::optional<std::string>{"$event-c"});
            }
        }

        WHEN("a client transaction is missing required identifying fields")
        {
            auto const missing_user = merovingian::database::store_client_txn(
                store, {"", "!room-a:example.org", "m.room.message", "txn-1", "$event-a"});
            auto const missing_type = merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room-a:example.org", "", "txn-1", "$event-a"});
            auto const missing_txn = merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room-a:example.org", "m.room.message", "", "$event-a"});

            THEN("the malformed idempotency record is rejected")
            {
                REQUIRE_FALSE(missing_user);
                REQUIRE_FALSE(missing_type);
                REQUIRE_FALSE(missing_txn);
                REQUIRE(store.client_txn_ids.empty());
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Batched device-list changes share one stream position and keep one row per pair",
         "[database][persistence][device-list][fed7]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        using merovingian::database::PersistentDeviceListChange;

        WHEN("one EDU's changes for three observers are recorded together")
        {
            auto const ok = merovingian::database::record_device_list_changes(
                store, {
                           {0U, "@a:example.org", "@r:remote.example", "changed"},
                           {0U, "@b:example.org", "@r:remote.example", "changed"},
                           {0U, "@c:example.org", "@r:remote.example", "changed"},
            });

            THEN("all rows are stored at a single newly allocated stream position")
            {
                REQUIRE(ok);
                REQUIRE(store.device_list_changes.size() == 3U);
                REQUIRE(store.next_sync_stream_id == 1U);
                REQUIRE(std::ranges::all_of(store.device_list_changes, [](PersistentDeviceListChange const& change) {
                    return change.stream_id == 1U;
                }));
            }
        }

        WHEN("the same pair is recorded again later, with a different change type")
        {
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@a:example.org", "@r:remote.example", "changed"}));
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@a:example.org", "@other:remote.example", "changed"}));
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@a:example.org", "@r:remote.example", "left"}));

            THEN("the pair keeps a single row at the newest position carrying the latest change type")
            {
                REQUIRE(store.device_list_changes.size() == 2U);
                auto const row = std::ranges::find_if(store.device_list_changes, [](auto const& change) {
                    return change.subject_user_id == "@r:remote.example";
                });
                REQUIRE(row != store.device_list_changes.end());
                REQUIRE(row->stream_id == 3U);
                REQUIRE(row->change_type == "left");
            }
        }

        WHEN("a batch contains an invalid change")
        {
            auto const ok = merovingian::database::record_device_list_changes(
                store, {
                           {0U, "@a:example.org", "@r:remote.example", "changed"},
                           {0U, "",               "@r:remote.example", "changed"},
            });

            THEN("nothing is recorded and the sync stream does not advance")
            {
                REQUIRE_FALSE(ok);
                REQUIRE(store.device_list_changes.empty());
                REQUIRE(store.next_sync_stream_id == 0U);
            }
        }

        WHEN("an empty batch is recorded")
        {
            THEN("it succeeds without touching the sync stream")
            {
                REQUIRE(merovingian::database::record_device_list_changes(store, {}));
                REQUIRE(store.next_sync_stream_id == 0U);
            }
        }
    }
}

SCENARIO("Device-list change records validate inputs and advance the sync stream monotonically",
         "[database][persistence][device-list]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("valid changed and left notifications are recorded")
        {
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@alice:example.org", "@bob:example.org", "changed"}));
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@alice:example.org", "@carol:example.org", "left"}));

            THEN("the rows are appended with increasing stream ids and durable statements")
            {
                REQUIRE(store.device_list_changes.size() == 2U);
                REQUIRE(store.device_list_changes[0].stream_id == 1U);
                REQUIRE(store.device_list_changes[0].observer_user_id == "@alice:example.org");
                REQUIRE(store.device_list_changes[0].subject_user_id == "@bob:example.org");
                REQUIRE(store.device_list_changes[0].change_type == "changed");
                REQUIRE(store.device_list_changes[1].stream_id == 2U);
                REQUIRE(store.device_list_changes[1].subject_user_id == "@carol:example.org");
                REQUIRE(store.device_list_changes[1].change_type == "left");
                REQUIRE(store.next_sync_stream_id == 2U);
                // Each device-list change allocates a sync-stream id, so the
                // prepared statements include one watermark upsert per change
                // plus the actual insert_device_list_change statements.
                REQUIRE(store.captured_statements.size() == 4U);
                REQUIRE(store.captured_statements[0].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[1].name == "insert_device_list_change");
                REQUIRE(store.captured_statements[2].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[3].name == "insert_device_list_change");
            }
        }

        WHEN("a device-list change is missing users or uses an unsupported type")
        {
            auto const missing_observer =
                merovingian::database::record_device_list_change(store, {0U, "", "@bob:example.org", "changed"});
            auto const missing_subject =
                merovingian::database::record_device_list_change(store, {0U, "@alice:example.org", "", "changed"});
            auto const bad_type = merovingian::database::record_device_list_change(
                store, {0U, "@alice:example.org", "@bob:example.org", "deleted"});

            THEN("the malformed change is rejected without advancing the sync stream")
            {
                REQUIRE_FALSE(missing_observer);
                REQUIRE_FALSE(missing_subject);
                REQUIRE_FALSE(bad_type);
                REQUIRE(store.device_list_changes.empty());
                REQUIRE(store.next_sync_stream_id == 0U);
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Presence snapshots upsert per user and keep only the latest stream-shaped state",
         "[database][persistence][presence]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice first appears online and later updates to unavailable")
        {
            REQUIRE(merovingian::database::upsert_presence(store,
                                                           {0U, "@alice:example.org", "online", "Working", 25, true}));
            REQUIRE(merovingian::database::upsert_presence(
                store, {0U, "@alice:example.org", "unavailable", "Away", 900, false}));

            THEN("the store keeps one row for alice with the latest content and stream id")
            {
                REQUIRE(store.presence_states.size() == 1U);
                REQUIRE(store.presence_states[0].user_id == "@alice:example.org");
                REQUIRE(store.presence_states[0].presence == "unavailable");
                REQUIRE(store.presence_states[0].status_msg == "Away");
                REQUIRE(store.presence_states[0].last_active_ago == 900);
                REQUIRE_FALSE(store.presence_states[0].currently_active);
                REQUIRE(store.presence_states[0].stream_id == 2U);
                REQUIRE(store.next_sync_stream_id == 2U);
                // Each presence update allocates a sync-stream id, so the
                // prepared statements include one watermark upsert per update
                // plus the actual upsert_presence statements.
                REQUIRE(store.captured_statements.size() == 4U);
                REQUIRE(store.captured_statements[0].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[1].name == "upsert_presence");
                REQUIRE(store.captured_statements[2].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[3].name == "upsert_presence");
            }
        }

        WHEN("presence data omits the user id or presence state")
        {
            auto const missing_user = merovingian::database::upsert_presence(store, {0U, "", "online", {}, 0, true});
            auto const missing_presence =
                merovingian::database::upsert_presence(store, {0U, "@alice:example.org", "", {}, 0, false});

            THEN("the malformed snapshot is rejected before it affects the stream state")
            {
                REQUIRE_FALSE(missing_user);
                REQUIRE_FALSE(missing_presence);
                REQUIRE(store.presence_states.empty());
                REQUIRE(store.next_sync_stream_id == 0U);
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Room aliases require an existing room and reject duplicate mappings", "[database][persistence][room-alias]")
{
    GIVEN("an in-memory persistent store with one known room")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);
        REQUIRE(merovingian::database::store_room(store, {"!room:example.org", "@alice:example.org"}));

        WHEN("a fresh alias is stored for the existing room")
        {
            REQUIRE(merovingian::database::store_room_alias(store, {"#lobby:example.org", "!room:example.org"}));
            auto const stored = merovingian::database::find_room_alias(store, "#lobby:example.org");

            THEN("the mapping is durable and discoverable by alias")
            {
                REQUIRE(store.room_aliases.size() == 1U);
                REQUIRE(stored.has_value());
                REQUIRE(stored->room_alias == "#lobby:example.org");
                REQUIRE(stored->room_id == "!room:example.org");
                REQUIRE(store.captured_statements.back().name == "insert_room_alias");
            }
        }

        WHEN("the same alias is reused or the target room does not exist")
        {
            REQUIRE(merovingian::database::store_room_alias(store, {"#lobby:example.org", "!room:example.org"}));
            auto const duplicate =
                merovingian::database::store_room_alias(store, {"#lobby:example.org", "!other-room:example.org"});
            auto const missing_room =
                merovingian::database::store_room_alias(store, {"#elsewhere:example.org", "!missing:example.org"});
            auto const empty_alias = merovingian::database::store_room_alias(store, {"", "!room:example.org"});

            THEN("invalid alias writes are rejected without replacing the original mapping")
            {
                REQUIRE_FALSE(duplicate);
                REQUIRE_FALSE(missing_room);
                REQUIRE_FALSE(empty_alias);
                REQUIRE(store.room_aliases.size() == 1U);
                REQUIRE(merovingian::database::find_room_alias(store, "#lobby:example.org")->room_id ==
                        "!room:example.org");
                REQUIRE_FALSE(merovingian::database::find_room_alias(store, "#elsewhere:example.org").has_value());
            }
        }
    }
}

// A /sync or GET /event for a client reads the transaction ID of each event it serves, and every
// send reads its own idempotency record. Both are index lookups, not scans of every record the server
// has ever stored (work under runtime.mutex is bounded by the request), so the index must agree
// with the records after every way they come to exist: stored, hydrated, copied.
SCENARIO("The client transaction index stays consistent through insert, hydrate and copy",
         "[database][persistence][client-txn][index]")
{
    GIVEN("a SQLite store holding two transaction records from alice's device and one from bob's")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "!room:example.org", "m.room.message", "t1", "$e1", "DEVA"}));
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "!room:example.org", "m.room.message", "t2", "$e2", "DEVA"}));
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@bob:example.org", "!room:example.org", "m.room.message", "t1", "$e3", "DEVB"}));

        auto const check = [](merovingian::database::PersistentStore const& checked) {
            // State: every record is indexed.
            REQUIRE(checked.client_txn_ids.size() == 3U);
            REQUIRE(checked.client_txn_indexed_rows == checked.client_txn_ids.size());
            // Behaviour: a record is found by its event, with its sender, device and transaction ID.
            auto const second = merovingian::database::find_client_txn_by_event_id(checked, "$e2");
            REQUIRE(second != nullptr);
            REQUIRE(second->user_id == "@alice:example.org");
            REQUIRE(second->device_id == "DEVA");
            REQUIRE(second->txn_id == "t2");
            auto const third = merovingian::database::find_client_txn_by_event_id(checked, "$e3");
            REQUIRE(third != nullptr);
            REQUIRE(third->user_id == "@bob:example.org");
            REQUIRE(merovingian::database::find_client_txn_by_event_id(checked, "$unknown") == nullptr);
            // Behaviour: the idempotency lookup still answers by its own key.
            REQUIRE(merovingian::database::find_client_txn_event_id(checked, "@alice:example.org", "DEVA",
                                                                    "!room:example.org", "m.room.message",
                                                                    "t1") == std::optional<std::string>{"$e1"});
            REQUIRE(merovingian::database::find_client_txn_event_id(checked, "@bob:example.org", "DEVB",
                                                                    "!room:example.org", "m.room.message",
                                                                    "t1") == std::optional<std::string>{"$e3"});
            REQUIRE_FALSE(merovingian::database::find_client_txn_event_id(checked, "@bob:example.org", "DEVB",
                                                                          "!room:example.org", "m.room.message", "t2")
                              .has_value());
        };

        WHEN("the records were just stored")
        {
            THEN("the index covers them")
            {
                check(store);
            }
        }

        WHEN("the store is reopened and hydrated")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("the index covers the hydrated records")
            {
                check(reopened.store);
            }
        }

        WHEN("the store is copied, by construction and by assignment")
        {
            auto const copied = merovingian::database::PersistentStore{store};
            auto assigned = merovingian::database::PersistentStore{};
            assigned = store;

            THEN("both copies carry an index that covers their records")
            {
                check(copied);
                check(assigned);
            }
        }

        WHEN("a record is stored after a hydrate and a copy")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto copied = merovingian::database::PersistentStore{reopened.store};
            REQUIRE(merovingian::database::store_client_txn(
                copied, {"@alice:example.org", "!room:example.org", "m.room.message", "t3", "$e4", "DEVA"}));

            THEN("it is indexed too, and a record pushed past the store is still found")
            {
                REQUIRE(copied.client_txn_indexed_rows == copied.client_txn_ids.size());
                REQUIRE(merovingian::database::find_client_txn_by_event_id(copied, "$e4") != nullptr);
                copied.client_txn_ids.push_back(
                    {"@carol:example.org", "!room:example.org", "m.room.message", "t9", "$e9", "DEVC"});
                REQUIRE(merovingian::database::find_client_txn_by_event_id(copied, "$e9") != nullptr);
                REQUIRE(merovingian::database::find_client_txn_event_id(copied, "@carol:example.org", "DEVC",
                                                                        "!room:example.org", "m.room.message",
                                                                        "t9") == std::optional<std::string>{"$e9"});
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("A room alias keeps its creator across a reopen and can be deleted",
         "[database][persistence][room-alias][csaz-12]")
{
    GIVEN("a SQLite store with a room and an alias alice created")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(merovingian::database::store_room(store, {"!room:example.org", "@alice:example.org"}));
        REQUIRE(merovingian::database::store_room_alias(
            store, {"#lobby:example.org", "!room:example.org", "@alice:example.org"}));

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const alias = merovingian::database::find_room_alias(reopened.store, "#lobby:example.org");

            THEN("the alias still names its creator")
            {
                REQUIRE(alias.has_value());
                REQUIRE(alias->room_id == "!room:example.org");
                REQUIRE(alias->creator_user_id == "@alice:example.org");
            }
        }

        WHEN("the alias is deleted and the store reopened")
        {
            REQUIRE(merovingian::database::delete_room_alias(store, "#lobby:example.org"));
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("it is gone in memory and on disk, and a second delete reports nothing to delete")
            {
                REQUIRE_FALSE(merovingian::database::find_room_alias(store, "#lobby:example.org").has_value());
                REQUIRE_FALSE(merovingian::database::find_room_alias(reopened.store, "#lobby:example.org").has_value());
                REQUIRE_FALSE(merovingian::database::delete_room_alias(store, "#lobby:example.org"));
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("A profile keeps its extended fields across a reopen of the SQLite store",
         "[database][persistence][profile][profile-fields]")
{
    GIVEN("a SQLite store with a profile that has m.tz and a custom field")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(merovingian::database::store_profile(store, {"@alice:example.org", "Alice", "", "{}"}));
        REQUIRE(merovingian::database::update_profile_fields(store, "@alice:example.org",
                                                             R"({"m.tz":"Europe/London","org.example.x":1})"));

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const profile = merovingian::database::find_profile(reopened.store, "@alice:example.org");

            THEN("the fields and the display name are still there")
            {
                REQUIRE(profile.has_value());
                REQUIRE(profile->displayname == "Alice");
                REQUIRE(profile->fields_json == R"({"m.tz":"Europe/London","org.example.x":1})");
            }
        }

        WHEN("the fields are updated for a user with no profile row")
        {
            auto const updated = merovingian::database::update_profile_fields(store, "@ghost:example.org", "{}");

            THEN("the store reports failure and creates no row")
            {
                REQUIRE_FALSE(updated);
                REQUIRE_FALSE(merovingian::database::find_profile(store, "@ghost:example.org").has_value());
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Account data upserts global and room-scoped rows while advancing the sync stream",
         "[database][persistence][account-data]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("alice stores and then replaces both global and room account-data rows")
        {
            REQUIRE(merovingian::database::store_account_data(
                store, {"@alice:example.org", "", "m.push_rules", R"({"global":{"override":[]}})", 0U}));
            REQUIRE(
                merovingian::database::store_account_data(store, {"@alice:example.org", "!room:example.org", "m.tag",
                                                                  R"({"tags":{"u.work":{"order":0.1}}})", 0U}));
            REQUIRE(merovingian::database::store_account_data(
                store, {"@alice:example.org", "", "m.push_rules", R"({"global":{"override":["updated"]}})", 0U}));
            REQUIRE(
                merovingian::database::store_account_data(store, {"@alice:example.org", "!room:example.org", "m.tag",
                                                                  R"({"tags":{"u.work":{"order":0.2}}})", 0U}));

            auto const global =
                std::ranges::find_if(store.account_data, [](merovingian::database::PersistentAccountData const& row) {
                    return row.user_id == "@alice:example.org" && row.room_id.empty() &&
                           row.event_type == "m.push_rules";
                });
            auto const room =
                std::ranges::find_if(store.account_data, [](merovingian::database::PersistentAccountData const& row) {
                    return row.user_id == "@alice:example.org" && row.room_id == "!room:example.org" &&
                           row.event_type == "m.tag";
                });

            THEN("each scope keeps one latest row and records the correct backend statement shape")
            {
                REQUIRE(store.account_data.size() == 2U);
                REQUIRE(global != store.account_data.end());
                REQUIRE(room != store.account_data.end());
                REQUIRE(global->content_json == R"({"global":{"override":["updated"]}})");
                REQUIRE(global->stream_id == 3U);
                REQUIRE(room->content_json == R"({"tags":{"u.work":{"order":0.2}}})");
                REQUIRE(room->stream_id == 4U);
                REQUIRE(store.next_sync_stream_id == 4U);
                // Every account-data write now allocates a persisted sync-stream
                // id, so each store call produces a watermark upsert followed by
                // the account-data upsert.
                REQUIRE(store.captured_statements.size() == 8U);
                REQUIRE(store.captured_statements[0].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[1].name == "upsert_account_data");
                REQUIRE(store.captured_statements[2].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[3].name == "upsert_room_account_data");
                REQUIRE(store.captured_statements[4].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[5].name == "upsert_account_data");
                REQUIRE(store.captured_statements[6].name == "upsert_sync_stream_watermark");
                REQUIRE(store.captured_statements[7].name == "upsert_room_account_data");
                REQUIRE(store.captured_statements[1].parameters.size() == 4U);
                REQUIRE(store.captured_statements[1].parameters[2].sensitive);
                REQUIRE(store.captured_statements[3].parameters.size() == 5U);
                REQUIRE(store.captured_statements[3].parameters[4].sensitive);
            }
        }

        WHEN("account data omits the user id or event type")
        {
            auto const missing_user =
                merovingian::database::store_account_data(store, {"", "", "m.push_rules", R"({})", 0U});
            auto const missing_event_type =
                merovingian::database::store_account_data(store, {"@alice:example.org", "", "", R"({})", 0U});

            THEN("the malformed row is rejected before it can consume a sync stream id")
            {
                REQUIRE_FALSE(missing_user);
                REQUIRE_FALSE(missing_event_type);
                REQUIRE(store.account_data.empty());
                REQUIRE(store.next_sync_stream_id == 0U);
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Media persistence helpers validate inputs, reject duplicates, and apply moderation state",
         "[database][persistence][media]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("a local media row is stored, moderated, and the same remote media id appears on two servers")
        {
            REQUIRE(merovingian::database::store_local_media(
                store, {"mxc-local-1", "@alice:example.org", "image/png", 512U, "sha256", "abc123", false, false}));
            REQUIRE(merovingian::database::update_local_media_state(store, "mxc-local-1", true, true));
            REQUIRE(merovingian::database::store_remote_media(
                store, {"remote-a.example.org", "mxc-remote-1", "image/jpeg", 2048U, false}));
            REQUIRE(merovingian::database::store_remote_media(
                store, {"remote-b.example.org", "mxc-remote-1", "image/jpeg", 4096U, true}));

            THEN("the local moderation flags mutate in place and remote rows stay scoped by origin server")
            {
                REQUIRE(store.local_media.size() == 1U);
                REQUIRE(store.local_media.front().media_id == "mxc-local-1");
                REQUIRE(store.local_media.front().quarantined);
                REQUIRE(store.local_media.front().removed);
                REQUIRE(store.remote_media.size() == 2U);
                REQUIRE(store.remote_media[0].server_name == "remote-a.example.org");
                REQUIRE(store.remote_media[1].server_name == "remote-b.example.org");
                REQUIRE(store.remote_media[1].quarantined);
                REQUIRE(store.captured_statements.size() == 4U);
                REQUIRE(store.captured_statements[0].name == "insert_media");
                REQUIRE(store.captured_statements[1].name == "update_media_state");
                REQUIRE(store.captured_statements[2].name == "insert_remote_media");
                REQUIRE(store.captured_statements[3].name == "insert_remote_media");
            }
        }

        WHEN("media helpers receive invalid hashes, duplicate identities, or missing rows")
        {
            REQUIRE(merovingian::database::store_local_media(
                store, {"mxc-local-1", "@alice:example.org", "image/png", 512U, "sha256", "abc123", false, false}));
            REQUIRE(merovingian::database::store_remote_media(
                store, {"remote-a.example.org", "mxc-remote-1", "image/jpeg", 2048U, false}));

            auto const bad_digest = merovingian::database::store_local_media(
                store, {"mxc-local-2", "@alice:example.org", "image/png", 256U, "sha256", "bad/digest", false, false});
            auto const zero_size = merovingian::database::store_local_media(
                store, {"mxc-local-3", "@alice:example.org", "image/png", 0U, "sha256", "digest", false, false});
            auto const duplicate_local = merovingian::database::store_local_media(
                store, {"mxc-local-1", "@bob:example.org", "image/png", 256U, "sha256", "other", false, false});
            auto const missing_local =
                merovingian::database::update_local_media_state(store, "missing-media", true, false);
            auto const duplicate_remote = merovingian::database::store_remote_media(
                store, {"remote-a.example.org", "mxc-remote-1", "image/jpeg", 2048U, false});

            THEN("the invalid operations fail closed without mutating the stored rows")
            {
                REQUIRE_FALSE(bad_digest);
                REQUIRE_FALSE(zero_size);
                REQUIRE_FALSE(duplicate_local);
                REQUIRE_FALSE(missing_local);
                REQUIRE_FALSE(duplicate_remote);
                REQUIRE(store.local_media.size() == 1U);
                REQUIRE(store.remote_media.size() == 1U);
                REQUIRE(store.captured_statements.size() == 2U);
            }
        }
    }
}

SCENARIO("Policy rules upsert by rule id and direct deletion rejects missing identifiers",
         "[database][persistence][policy-rule]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("a rule is replaced and then deleted by its stable rule id")
        {
            REQUIRE(merovingian::database::store_policy_rule(
                store, {"deny-1", "server", "evil.example.org", "deny", "seed list"}));
            REQUIRE(merovingian::database::store_policy_rule(
                store, {"deny-1", "server", "evil.example.org", "muzzle", "operator override"}));
            REQUIRE(merovingian::database::delete_policy_rule(store, "deny-1"));

            THEN("upsert keeps one durable row and deletion removes it cleanly")
            {
                REQUIRE(store.policy_rules.empty());
                REQUIRE(store.captured_statements.size() == 3U);
                REQUIRE(store.captured_statements[0].name == "upsert_policy_rule");
                REQUIRE(store.captured_statements[1].name == "upsert_policy_rule");
                REQUIRE(store.captured_statements[2].name == "delete_policy_rule");
            }
        }

        WHEN("the caller deletes a missing or empty rule id")
        {
            auto const missing = merovingian::database::delete_policy_rule(store, "deny-missing");
            auto const empty = merovingian::database::delete_policy_rule(store, "");

            THEN("the helper rejects the request")
            {
                REQUIRE_FALSE(missing);
                REQUIRE_FALSE(empty);
                REQUIRE(store.policy_rules.empty());
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("Database statement validation enforces placeholder arity", "[database]")
{
    GIVEN("statements with matching and mismatched placeholder arity")
    {
        auto const valid_statement = merovingian::database::PreparedStatement{
            "select_user_device",
            "SELECT id FROM devices WHERE user_id = $1 AND device_id = $2",
            {
              merovingian::database::BoundValue{"@alice:example.org", false},
              merovingian::database::BoundValue{"DEVICE", false},
              },
        };
        auto const missing_first_placeholder = merovingian::database::PreparedStatement{
            "select_device",
            "SELECT id FROM devices WHERE device_id = $2",
            {merovingian::database::BoundValue{"DEVICE", false}},
        };
        auto const extra_parameter = merovingian::database::PreparedStatement{
            "select_users",
            "SELECT id FROM users",
            {merovingian::database::BoundValue{"unused", false}},
        };

        WHEN("the statements are validated")
        {
            auto const valid_result = merovingian::database::prepared_statement_is_valid(valid_statement);
            auto const missing_first_result =
                merovingian::database::prepared_statement_is_valid(missing_first_placeholder);
            auto const extra_parameter_result = merovingian::database::prepared_statement_is_valid(extra_parameter);

            THEN("placeholder indexes must match the bound parameter count exactly")
            {
                REQUIRE(valid_result.valid);
                REQUIRE_FALSE(missing_first_result.valid);
                REQUIRE(missing_first_result.reason == "SQL placeholder arity does not match bound parameters");
                REQUIRE_FALSE(extra_parameter_result.valid);
                REQUIRE(extra_parameter_result.reason == "SQL placeholder arity does not match bound parameters");
            }
        }
    }
}

SCENARIO("Database executor validates statements before execution", "[database]")
{
    GIVEN("a recording executor and valid or invalid statements")
    {
        auto executor = RecordingExecutor{};
        auto const valid_statement =
            merovingian::database::PreparedStatement{"select_user", "SELECT id FROM users", {}};
        auto const invalid_statement =
            merovingian::database::PreparedStatement{"select-user", "SELECT id FROM users", {}};

        WHEN("validated execution is requested")
        {
            auto const valid_result = merovingian::database::execute_validated(executor, valid_statement);
            auto const invalid_result = merovingian::database::execute_validated(executor, invalid_statement);

            THEN("invalid statements fail before reaching the executor")
            {
                REQUIRE(valid_result.ok);
                REQUIRE_FALSE(invalid_result.ok);
                REQUIRE(invalid_result.error == "invalid statement name");
                REQUIRE(executor.executed_statement_names().size() == 1U);
                REQUIRE(executor.executed_statement_names().front() == "select_user");
            }
        }
    }
}

SCENARIO("PostgreSQL executor connection supports RAII moves", "[database][postgresql]")
{
    GIVEN("the PostgreSQL connection owns libpq state through an executor base")
    {
        WHEN("the connection type is returned by value from factory results")
        {
            THEN("the executor base permits moving while still rejecting copies")
            {
                STATIC_REQUIRE(std::is_move_constructible_v<merovingian::database::PostgresqlConnection>);
                STATIC_REQUIRE(std::is_move_assignable_v<merovingian::database::PostgresqlConnection>);
                STATIC_REQUIRE_FALSE(std::is_copy_constructible_v<merovingian::database::PostgresqlConnection>);
                STATIC_REQUIRE_FALSE(std::is_copy_assignable_v<merovingian::database::PostgresqlConnection>);
            }
        }
    }
}

SCENARIO("Database bound value summaries redact sensitive values", "[database]")
{
    GIVEN("public and sensitive bound parameters")
    {
        auto const parameters = std::vector<merovingian::database::BoundValue>{
            {"@alice:example.org", false},
            {"secret-token-hash",  true }
        };

        WHEN("a parameter summary is produced")
        {
            auto const summary = merovingian::database::redacted_parameter_summary(parameters);

            THEN("the sensitive value is not disclosed")
            {
                REQUIRE(summary == "parameters=2 [present, redacted]");
                REQUIRE(summary.find("secret-token-hash") == std::string::npos);
            }
        }
    }
}

SCENARIO("Database migration plans are contiguous and direction-aware", "[database][migration]")
{
    GIVEN("valid, wrong-direction, and non-contiguous migration plans")
    {
        auto const valid_plan = merovingian::database::MigrationPlan{
            0U,
            2U,
            {
              merovingian::database::MigrationStep{1U, "create_users", {create_users_statement()}},
              merovingian::database::MigrationStep{
                    2U,
                    "create_devices",
                    {{"create_devices", "CREATE TABLE devices (device_id TEXT PRIMARY KEY)", {}}}},
              },
            merovingian::database::MigrationDirection::upgrade,
        };
        auto const wrong_direction_plan = merovingian::database::MigrationPlan{
            2U,
            1U,
            {merovingian::database::MigrationStep{1U, "drop_devices", {{"drop_devices", "DROP TABLE devices", {}}}}},
            merovingian::database::MigrationDirection::upgrade};
        auto const gap_plan = merovingian::database::MigrationPlan{
            0U,
            2U,
            {merovingian::database::MigrationStep{
                2U, "create_devices", {{"create_devices", "CREATE TABLE devices (device_id TEXT PRIMARY KEY)", {}}}}}};

        WHEN("the migration plans are validated")
        {
            auto const valid_result = merovingian::database::migration_plan_is_valid(valid_plan);
            auto const wrong_direction_result = merovingian::database::migration_plan_is_valid(wrong_direction_plan);
            auto const gap_result = merovingian::database::migration_plan_is_valid(gap_plan);
            auto const summary = merovingian::database::migration_plan_summary(valid_plan);

            THEN("only contiguous plans with the correct direction are accepted")
            {
                REQUIRE(valid_result.valid);
                REQUIRE_FALSE(wrong_direction_result.valid);
                REQUIRE(wrong_direction_result.reason == "downgrade migration plan has wrong direction");
                REQUIRE_FALSE(gap_result.valid);
                REQUIRE(gap_result.reason == "migration versions must be contiguous");
                REQUIRE(summary == "database migration plan direction=upgrade current_version=0 "
                                   "target_version=2 steps=2");
            }
        }
    }
}

SCENARIO("Database migration runner applies the v1 to v7 schema steps and their explicit downgrades",
         "[database][migration]")
{
    GIVEN("an empty schema state")
    {
        auto const empty_state = merovingian::database::SchemaState{};

        WHEN("the initial upgrade and explicit downgrade are applied")
        {
            auto const upgrade_plan = merovingian::database::migration_plan_for(empty_state);
            auto const upgraded = merovingian::database::apply_migration_plan(empty_state, upgrade_plan);
            auto const second_plan = merovingian::database::migration_plan_for(upgraded.state);
            auto const compatible = merovingian::database::schema_state_is_compatible(upgraded.state);
            auto const downgrade_plan = merovingian::database::migration_plan_between(upgraded.state.version, 0U);
            auto const downgraded = merovingian::database::apply_migration_plan(upgraded.state, downgrade_plan);

            THEN("v1 to v7 build the whole current schema, and seven steps take it away newest first")
            {
                REQUIRE(merovingian::database::current_schema_version() == 7U);
                REQUIRE(upgrade_plan.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(upgrade_plan.current_version == 0U);
                REQUIRE(upgrade_plan.target_version == 7U);
                REQUIRE(upgrade_plan.steps.size() == 7U);
                REQUIRE(upgrade_plan.steps[0].version == 1U);
                REQUIRE(upgrade_plan.steps[0].name == "initial_schema");
                REQUIRE(upgrade_plan.steps[1].version == 2U);
                REQUIRE(upgrade_plan.steps[1].name == "oauth_tables");
                REQUIRE(upgrade_plan.steps[2].version == 3U);
                REQUIRE(upgrade_plan.steps[2].name == "delayed_events");
                REQUIRE(upgrade_plan.steps[3].version == 4U);
                REQUIRE(upgrade_plan.steps[3].name == "livekit_delegations");
                REQUIRE(upgrade_plan.steps[4].version == 5U);
                REQUIRE(upgrade_plan.steps[4].name == "sticky_events");
                REQUIRE(upgrade_plan.steps[5].version == 6U);
                REQUIRE(upgrade_plan.steps[5].name == "admin_totp_secrets");
                REQUIRE(upgrade_plan.steps[6].version == 7U);
                REQUIRE(upgrade_plan.steps[6].name == "registration_tokens");
                REQUIRE(upgraded.ok);
                REQUIRE(upgraded.state.version == 7U);
                REQUIRE(upgraded.state.applied_migrations.size() == 7U);
                REQUIRE(upgraded.state.applied_migrations.front().name == "initial_schema");
                REQUIRE(upgraded.state.applied_migrations.back().name == "registration_tokens");
                REQUIRE(upgraded.state.tables.size() == merovingian::database::current_schema_tables().size());
                REQUIRE(compatible.valid);
                REQUIRE(second_plan.steps.empty());
                REQUIRE(downgrade_plan.direction == merovingian::database::MigrationDirection::downgrade);
                REQUIRE(downgrade_plan.steps.size() == 7U);
                REQUIRE(downgrade_plan.steps[0].name == "drop_registration_tokens");
                REQUIRE(downgrade_plan.steps[0].version == 6U);
                REQUIRE(downgrade_plan.steps[1].name == "drop_admin_totp_secrets");
                REQUIRE(downgrade_plan.steps[1].version == 5U);
                REQUIRE(downgrade_plan.steps[2].name == "drop_sticky_events");
                REQUIRE(downgrade_plan.steps[2].version == 4U);
                REQUIRE(downgrade_plan.steps[3].name == "drop_livekit_delegations");
                REQUIRE(downgrade_plan.steps[3].version == 3U);
                REQUIRE(downgrade_plan.steps[4].name == "drop_delayed_events");
                REQUIRE(downgrade_plan.steps[4].version == 2U);
                REQUIRE(downgrade_plan.steps[5].name == "drop_oauth_tables");
                REQUIRE(downgrade_plan.steps[5].version == 1U);
                REQUIRE(downgrade_plan.steps[6].name == "drop_initial_schema");
                REQUIRE(downgraded.ok);
                REQUIRE(downgraded.state.version == 0U);
                REQUIRE(downgraded.state.tables.empty());
            }
        }
    }
}

SCENARIO("The v1 schema step creates every table in its final shape and every index", "[database][migration][collapse]")
{
    GIVEN("the v1 schema step and the v1 table inventory")
    {
        auto const step = merovingian::database::initial_schema_migration();
        auto const tables = merovingian::database::initial_schema_definitions();

        WHEN("its statements are inspected")
        {
            auto const statement_sql = [&step](std::string_view name) -> std::string {
                auto const found = std::ranges::find_if(step.statements, [name](auto const& statement) {
                    return statement.name == name;
                });
                return found == step.statements.end() ? std::string{} : found->sql;
            };

            THEN("each v1 table is created whole, by exactly the DDL the registry describes")
            {
                REQUIRE(merovingian::database::upgrade_migration_catalog().size() == 7U);
                REQUIRE(merovingian::database::downgrade_migration_catalog().size() == 7U);
                for (auto const& table : tables)
                {
                    INFO("table " << table.name);
                    REQUIRE(statement_sql("create_" + std::string{table.name}) ==
                            merovingian::database::create_table_sql(table).value());
                }
                // v1 is frozen (ADR-0224): its table set is what version 1 adds, and no later table leaks into it.
                REQUIRE(tables.size() == merovingian::database::schema_definitions_added_by(1U).size());
                REQUIRE(statement_sql("create_oauth_clients").empty());
                REQUIRE(statement_sql("create_oauth_sessions").empty());
                REQUIRE(statement_sql("create_delayed_events").empty());
                REQUIRE(statement_sql("create_idx_delayed_events_user_id").empty());
                REQUIRE(statement_sql("create_livekit_delegations").empty());
                REQUIRE(statement_sql("create_idx_livekit_delegations_user_id").empty());
                REQUIRE(statement_sql("create_sticky_events").empty());
                REQUIRE(statement_sql("create_delayed_event_sticky_durations").empty());
                REQUIRE(statement_sql("create_admin_totp_secrets").empty());
                REQUIRE(statement_sql("create_registration_tokens").empty());
            }

            AND_THEN("every column the pre-1.0 chain ALTERed on is part of its table's CREATE")
            {
                auto const folded = std::vector<std::pair<std::string_view, std::string_view>>{
                    {"account_threepids",  "client_secret TEXT NOT NULL DEFAULT ''"              },
                    {"account_threepids",  "sid TEXT NOT NULL DEFAULT ''"                        },
                    {"pushers",            "data_extra_json TEXT NOT NULL DEFAULT ''"            },
                    {"users",              "deactivated TEXT NOT NULL DEFAULT 'false'"           },
                    {"events",             "status TEXT NOT NULL DEFAULT 'accepted'"             },
                    {"state_groups",       "parent_state_group_id TEXT NOT NULL DEFAULT ''"      },
                    {"state_groups",       "delta_depth TEXT NOT NULL DEFAULT '0'"               },
                    {"media",              "legacy_endpoint_visible TEXT NOT NULL DEFAULT 'true'"},
                    {"media",              "upload_name TEXT NOT NULL DEFAULT ''"                },
                    {"refresh_tokens",     "predecessor_hash TEXT NOT NULL DEFAULT ''"           },
                    {"access_tokens",      "predecessor_refresh_hash TEXT NOT NULL DEFAULT ''"   },
                    {"rooms",              "directory_public TEXT NOT NULL DEFAULT 'false'"      },
                    {"to_device_messages", "created_at_ms TEXT NOT NULL DEFAULT '0'"             },
                    {"remote_media",       "local_media_id TEXT NOT NULL DEFAULT ''"             },
                    {"remote_media",       "fetched_at_ms TEXT NOT NULL DEFAULT '0'"             },
                    {"room_aliases",       "creator_user_id TEXT NOT NULL DEFAULT ''"            },
                    {"refresh_tokens",     "issued_at_ms TEXT NOT NULL DEFAULT '0'"              },
                };
                for (auto const& [table, column] : folded)
                {
                    INFO("table " << table << " column " << column);
                    REQUIRE(statement_sql("create_" + std::string{table}).find(column) != std::string::npos);
                }
            }

            AND_THEN("every index the store's lookups rely on is created, and nothing alters or seeds data")
            {
                auto const indexes = std::vector<std::string_view>{
                    "CREATE INDEX event_edges_prev_event_id ON event_edges (prev_event_id)",
                    "CREATE INDEX idx_to_device_messages_recipient_age ON to_device_messages (target_user_id, "
                    "target_device_id, created_at_ms)",
                    "CREATE INDEX idx_deferred_pdus_room_id ON deferred_pdus (room_id)",
                    "CREATE INDEX idx_media_pending_uploads_owner ON media_pending_uploads (owner_user_id)",
                    "CREATE INDEX idx_events_room_id ON events (room_id)",
                    "CREATE INDEX idx_state_groups_room_id ON state_groups (room_id)",
                    "CREATE INDEX idx_access_tokens_user_device ON access_tokens (user_id, device_id)",
                    "CREATE INDEX idx_refresh_tokens_user_device ON refresh_tokens (user_id, device_id)",
                    "CREATE INDEX idx_refresh_tokens_predecessor ON refresh_tokens (predecessor_hash)",
                };
                for (auto const& index : indexes)
                {
                    INFO("index " << index);
                    REQUIRE(std::ranges::any_of(step.statements, [index](auto const& statement) {
                        return statement.sql == index;
                    }));
                }
                REQUIRE(step.statements.size() == tables.size() + indexes.size());
                for (auto const& statement : step.statements)
                {
                    INFO("statement " << statement.name);
                    REQUIRE((statement.sql.starts_with("CREATE TABLE ") || statement.sql.starts_with("CREATE INDEX ")));
                }
            }
        }
    }
}

SCENARIO("The v2 schema step adds only the OAuth 2.0 tables and their index", "[database][migration][oauth]")
{
    GIVEN("the v2 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::oauth_tables_migration();
        auto const downgrade = merovingian::database::downgrade_oauth_tables_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            auto const names = [&step]() {
                auto collected = std::vector<std::string>{};
                for (auto const& statement : step.statements)
                {
                    collected.push_back(statement.name);
                }
                return collected;
            }();

            THEN("it creates oauth_clients, oauth_sessions and the client index, and nothing else")
            {
                REQUIRE(step.version == 2U);
                REQUIRE(step.name == "oauth_tables");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(names == std::vector<std::string>{"create_oauth_clients", "create_oauth_sessions",
                                                          "create_idx_oauth_sessions_client_id"});
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"oauth_clients\" (client_id TEXT PRIMARY KEY, metadata_json TEXT NOT NULL, "
                        "created_at_ms TEXT NOT NULL, last_used_at_ms TEXT NOT NULL)");
                REQUIRE(step.statements[1].sql ==
                        "CREATE TABLE \"oauth_sessions\" (user_id TEXT NOT NULL, device_id TEXT NOT NULL, client_id "
                        "TEXT NOT NULL, scope TEXT NOT NULL, created_at_ms TEXT NOT NULL, PRIMARY KEY (user_id, "
                        "device_id))");
                REQUIRE(step.statements[2].sql ==
                        "CREATE INDEX idx_oauth_sessions_client_id ON oauth_sessions (client_id)");
                // Version 2 adds two tables; versions 3, 4, 6 and 7 add one each; version 5 adds two.
                REQUIRE(current.size() == initial.size() + 8U);
                REQUIRE(std::ranges::find(initial, std::string_view{"oauth_clients"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"oauth_clients"}) != current.end());
                REQUIRE(std::ranges::find(current, std::string_view{"oauth_sessions"}) != current.end());
            }

            AND_THEN("its downgrade drops only those two tables, sessions first, back to version 1")
            {
                REQUIRE(downgrade.version == 1U);
                REQUIRE(downgrade.name == "drop_oauth_tables");
                REQUIRE(downgrade.statements.size() == 2U);
                REQUIRE(downgrade.statements[0].sql.find("oauth_sessions") != std::string::npos);
                REQUIRE(downgrade.statements[1].sql.find("oauth_clients") != std::string::npos);
            }
        }
    }
}

SCENARIO("The v3 schema step adds only the delayed-events table and its user index",
         "[database][migration][delayed-events]")
{
    GIVEN("the v3 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::delayed_events_migration();
        auto const downgrade = merovingian::database::downgrade_delayed_events_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            auto const names = [&step]() {
                auto collected = std::vector<std::string>{};
                for (auto const& statement : step.statements)
                {
                    collected.push_back(statement.name);
                }
                return collected;
            }();

            THEN("it creates delayed_events with sixteen TEXT columns and the user index, and nothing else")
            {
                REQUIRE(step.version == 3U);
                REQUIRE(step.name == "delayed_events");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(names ==
                        std::vector<std::string>{"create_delayed_events", "create_idx_delayed_events_user_id"});
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"delayed_events\" (delay_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, "
                        "device_id TEXT NOT NULL, room_id TEXT NOT NULL, event_type TEXT NOT NULL, is_state TEXT "
                        "NOT NULL, state_key TEXT NOT NULL, content_json TEXT NOT NULL, txn_id TEXT NOT NULL, "
                        "via_appservice TEXT NOT NULL, delay_ms TEXT NOT NULL, delayed_since_ms TEXT NOT NULL, "
                        "status TEXT NOT NULL, finalised_at_ms TEXT NOT NULL, event_id TEXT NOT NULL, error_json "
                        "TEXT NOT NULL)");
                REQUIRE(step.statements[1].sql ==
                        "CREATE INDEX idx_delayed_events_user_id ON delayed_events (user_id)");
                REQUIRE(current.size() == initial.size() + 8U);
                REQUIRE(std::ranges::find(initial, std::string_view{"delayed_events"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"delayed_events"}) != current.end());
                REQUIRE(merovingian::database::schema_definitions_added_by(2U).size() == 2U);
                REQUIRE(merovingian::database::schema_definitions_added_by(3U).size() == 1U);
            }

            AND_THEN("its downgrade drops only that table, back to version 2")
            {
                REQUIRE(downgrade.version == 2U);
                REQUIRE(downgrade.name == "drop_delayed_events");
                REQUIRE(downgrade.statements.size() == 1U);
                REQUIRE(downgrade.statements[0].sql.find("delayed_events") != std::string::npos);
            }
        }
    }
}

SCENARIO("The v4 schema step adds only the LiveKit delegations table and its user index",
         "[database][migration][livekit-delegations]")
{
    GIVEN("the v4 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::livekit_delegations_migration();
        auto const downgrade = merovingian::database::downgrade_livekit_delegations_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            auto const names = [&step]() {
                auto collected = std::vector<std::string>{};
                for (auto const& statement : step.statements)
                {
                    collected.push_back(statement.name);
                }
                return collected;
            }();

            THEN("it creates livekit_delegations with six TEXT columns and the user index, and nothing else")
            {
                REQUIRE(step.version == 4U);
                REQUIRE(step.name == "livekit_delegations");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(names == std::vector<std::string>{"create_livekit_delegations",
                                                          "create_idx_livekit_delegations_user_id"});
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"livekit_delegations\" (delay_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, "
                        "room_id TEXT NOT NULL, slot_id TEXT NOT NULL, member_id TEXT NOT NULL, created_ms TEXT NOT "
                        "NULL)");
                REQUIRE(step.statements[1].sql ==
                        "CREATE INDEX idx_livekit_delegations_user_id ON livekit_delegations (user_id)");
                REQUIRE(std::ranges::find(initial, std::string_view{"livekit_delegations"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"livekit_delegations"}) != current.end());
                REQUIRE(merovingian::database::schema_definitions_added_by(3U).size() == 1U);
                REQUIRE(merovingian::database::schema_definitions_added_by(4U).size() == 1U);
                REQUIRE(merovingian::database::schema_indexes_added_by(4U).size() == 1U);
                REQUIRE(merovingian::database::schema_table_definition("livekit_delegations").has_value());
            }

            AND_THEN("its downgrade drops only that table, back to version 3")
            {
                REQUIRE(downgrade.version == 3U);
                REQUIRE(downgrade.name == "drop_livekit_delegations");
                REQUIRE(downgrade.statements.size() == 1U);
                REQUIRE(downgrade.statements[0].sql.find("livekit_delegations") != std::string::npos);
            }
        }
    }
}

SCENARIO("The v5 schema step adds only the sticky-events tables and their two indexes",
         "[database][migration][sticky-events]")
{
    GIVEN("the v5 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::sticky_events_migration();
        auto const downgrade = merovingian::database::downgrade_sticky_events_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            auto const names = [&step]() {
                auto collected = std::vector<std::string>{};
                for (auto const& statement : step.statements)
                {
                    collected.push_back(statement.name);
                }
                return collected;
            }();

            THEN("it creates sticky_events and delayed_event_sticky_durations with TEXT columns and two indexes")
            {
                REQUIRE(step.version == 5U);
                REQUIRE(step.name == "sticky_events");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(names == std::vector<std::string>{"create_sticky_events",
                                                          "create_delayed_event_sticky_durations",
                                                          "create_idx_sticky_events_room_id",
                                                          "create_idx_sticky_events_sender"});
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"sticky_events\" (event_id TEXT PRIMARY KEY, room_id TEXT NOT NULL, sender "
                        "TEXT NOT NULL, received_at_ms TEXT NOT NULL, expires_at_ms TEXT NOT NULL)");
                REQUIRE(step.statements[1].sql ==
                        "CREATE TABLE \"delayed_event_sticky_durations\" (delay_id TEXT PRIMARY KEY, "
                        "sticky_duration_ms TEXT NOT NULL)");
                REQUIRE(step.statements[2].sql == "CREATE INDEX idx_sticky_events_room_id ON sticky_events (room_id)");
                REQUIRE(step.statements[3].sql == "CREATE INDEX idx_sticky_events_sender ON sticky_events (sender)");
                REQUIRE(std::ranges::find(initial, std::string_view{"sticky_events"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"sticky_events"}) != current.end());
                REQUIRE(std::ranges::find(current, std::string_view{"delayed_event_sticky_durations"}) !=
                        current.end());
                REQUIRE(merovingian::database::schema_definitions_added_by(5U).size() == 2U);
                REQUIRE(merovingian::database::schema_indexes_added_by(5U).size() == 2U);
                REQUIRE(merovingian::database::schema_definitions_added_by(4U).size() == 1U);
                REQUIRE(merovingian::database::schema_table_definition("sticky_events").has_value());
                REQUIRE(merovingian::database::schema_table_definition("delayed_event_sticky_durations").has_value());
            }

            AND_THEN("its downgrade drops both tables, back to version 4")
            {
                REQUIRE(downgrade.version == 4U);
                REQUIRE(downgrade.name == "drop_sticky_events");
                REQUIRE(downgrade.statements.size() == 2U);
            }
        }
    }
}

SCENARIO("The v6 schema step adds only the administrators' TOTP secrets table", "[database][migration][admin-totp]")
{
    GIVEN("the v6 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::admin_totp_secrets_migration();
        auto const downgrade = merovingian::database::downgrade_admin_totp_secrets_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            THEN("it creates admin_totp_secrets with TEXT columns and no index beyond its primary key")
            {
                REQUIRE(step.version == 6U);
                REQUIRE(step.name == "admin_totp_secrets");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(step.statements.size() == 1U);
                REQUIRE(step.statements[0].name == "create_admin_totp_secrets");
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"admin_totp_secrets\" (user_id TEXT PRIMARY KEY, sealed_secret TEXT NOT NULL, "
                        "last_used_step TEXT NOT NULL, enrolled_at_ms TEXT NOT NULL)");
                REQUIRE(std::ranges::find(initial, std::string_view{"admin_totp_secrets"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"admin_totp_secrets"}) != current.end());
                REQUIRE(merovingian::database::schema_definitions_added_by(6U).size() == 1U);
                REQUIRE(merovingian::database::schema_indexes_added_by(6U).empty());
                REQUIRE(merovingian::database::schema_definitions_added_by(5U).size() == 2U);
            }

            AND_THEN("its downgrade drops the table, back to version 5")
            {
                REQUIRE(downgrade.version == 5U);
                REQUIRE(downgrade.name == "drop_admin_totp_secrets");
                REQUIRE(downgrade.statements.size() == 1U);
            }
        }
    }
}

SCENARIO("The v7 schema step adds only the registration-tokens table", "[database][migration][registration-tokens]")
{
    GIVEN("the v7 schema step, its downgrade and the current table inventory")
    {
        auto const step = merovingian::database::registration_tokens_migration();
        auto const downgrade = merovingian::database::downgrade_registration_tokens_migration();
        auto const initial = merovingian::database::initial_schema_tables();
        auto const current = merovingian::database::current_schema_tables();

        WHEN("its statements are inspected")
        {
            THEN("it creates registration_tokens with TEXT columns and no index")
            {
                REQUIRE(step.version == 7U);
                REQUIRE(step.name == "registration_tokens");
                REQUIRE(step.direction == merovingian::database::MigrationDirection::upgrade);
                REQUIRE(step.statements.size() == 1U);
                REQUIRE(step.statements[0].name == "create_registration_tokens");
                REQUIRE(step.statements[0].sql ==
                        "CREATE TABLE \"registration_tokens\" (token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, "
                        "created_by TEXT NOT NULL, created_ms TEXT NOT NULL, expires_ms TEXT NOT NULL, uses_allowed "
                        "TEXT NOT NULL, uses_completed TEXT NOT NULL)");
                REQUIRE(std::ranges::find(initial, std::string_view{"registration_tokens"}) == initial.end());
                REQUIRE(std::ranges::find(current, std::string_view{"registration_tokens"}) != current.end());
                REQUIRE(merovingian::database::schema_definitions_added_by(7U).size() == 1U);
                REQUIRE(merovingian::database::schema_indexes_added_by(7U).empty());
                REQUIRE(merovingian::database::schema_table_definition("registration_tokens").has_value());
            }

            AND_THEN("its downgrade drops the table, back to version 6")
            {
                REQUIRE(downgrade.version == 6U);
                REQUIRE(downgrade.name == "drop_registration_tokens");
                REQUIRE(downgrade.statements.size() == 1U);
                REQUIRE(downgrade.statements[0].sql.find("registration_tokens") != std::string::npos);
            }
        }
    }
}

SCENARIO("A schema ledger naming a migration this build does not have is refused",
         "[database][migration][collapse][security]")
{
    GIVEN("the ledger a database created before the v1 collapse carries, at schema version 26")
    {
        auto const pre_collapse_names = std::array{
            std::string_view{"initial_schema"},
            std::string_view{"sync_stream_watermark"},
            std::string_view{"event_stream_watermark"},
            std::string_view{"state_transitions"},
            std::string_view{"backfill_state_transitions"},
            std::string_view{"account_threepids"},
            std::string_view{"account_threepids_columns"},
            std::string_view{"pushers"},
            std::string_view{"notifications"},
            std::string_view{"openid_tokens"},
            std::string_view{"pushers_data_extra"},
            std::string_view{"login_tokens"},
            std::string_view{"appservice_txn_cursor"},
            std::string_view{"user_deactivation"},
            std::string_view{"event_graph_state"},
            std::string_view{"media_legacy_endpoint_visibility"},
            std::string_view{"token_rotation_lineage"},
            std::string_view{"room_directory_visibility"},
            std::string_view{"to_device_queue_age_bound"},
            std::string_view{"remote_media_cache_mapping"},
            std::string_view{"room_alias_creator"},
            std::string_view{"appservice_outbox"},
            std::string_view{"deferred_pdus"},
            std::string_view{"receipts"},
            std::string_view{"appservice_directory"},
            std::string_view{"media_upload_names_and_pending_uploads"},
        };
        auto pre_collapse = merovingian::database::SchemaState{};
        for (auto const table : merovingian::database::current_schema_tables())
        {
            pre_collapse.tables.emplace_back(table);
        }
        for (auto index = std::size_t{0U}; index < pre_collapse_names.size(); ++index)
        {
            pre_collapse.applied_migrations.push_back({static_cast<std::uint32_t>(index + 1U),
                                                       std::string{pre_collapse_names[index]},
                                                       merovingian::database::MigrationDirection::upgrade});
        }
        pre_collapse.version = static_cast<std::uint32_t>(pre_collapse_names.size());

        auto renamed_v1 = merovingian::database::open_persistent_store().store.schema;
        REQUIRE_FALSE(renamed_v1.applied_migrations.empty());
        auto current = renamed_v1;
        renamed_v1.applied_migrations.front().name = "initial_schema_of_another_build";

        WHEN("the ledgers are checked against this build's migrations")
        {
            auto const pre_collapse_known = merovingian::database::schema_ledger_is_known(pre_collapse);
            auto const pre_collapse_compatible = merovingian::database::schema_state_is_compatible(pre_collapse);
            auto const renamed_known = merovingian::database::schema_ledger_is_known(renamed_v1);
            auto const renamed_compatible = merovingian::database::schema_state_is_compatible(renamed_v1);
            auto const current_known = merovingian::database::schema_ledger_is_known(current);

            THEN("a ledger with a step this build lacks, or a v1 step under another name, is refused")
            {
                REQUIRE_FALSE(pre_collapse_known.valid);
                REQUIRE(pre_collapse_known.reason.find("migration this build does not have") != std::string::npos);
                REQUIRE_FALSE(pre_collapse_compatible.valid);
                REQUIRE(pre_collapse_compatible.reason == pre_collapse_known.reason);
                REQUIRE_FALSE(renamed_known.valid);
                REQUIRE(renamed_known.reason.find("initial_schema_of_another_build") != std::string::npos);
                REQUIRE_FALSE(renamed_compatible.valid);
            }

            AND_THEN("the ledger this build writes is accepted")
            {
                REQUIRE(current_known.valid);
            }
        }
    }
}

SCENARIO("Database schema validation fails closed on incompatible state", "[database][migration]")
{
    GIVEN("a migrated schema missing a required table and a future schema")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto missing_table = opened.store.schema;
        missing_table.tables.clear();
        auto future_schema = opened.store.schema;
        future_schema.version = merovingian::database::current_schema_version() + 1U;

        WHEN("compatibility is checked")
        {
            auto const missing_result = merovingian::database::schema_state_is_compatible(missing_table);
            auto const future_result = merovingian::database::schema_state_is_compatible(future_schema);
            auto const rollback = merovingian::database::migration_rollback_policy();

            THEN("startup blockers are explicit")
            {
                REQUIRE_FALSE(missing_result.valid);
                REQUIRE(missing_result.reason.find("required table is missing") != std::string::npos);
                REQUIRE_FALSE(future_result.valid);
                REQUIRE(future_result.reason == "schema version is not compatible");
                REQUIRE(rollback.find("downgrade") != std::string_view::npos);
            }
        }
    }
}

SCENARIO("Persistent store records MVP homeserver data with hashed tokens only", "[database][persistence]")
{
    GIVEN("an opened persistent store")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("users devices tokens rooms events state audit and admin actions are stored")
        {
            auto const user_ok = merovingian::database::store_user(
                store, {"@alice:example.org", "password-hash:v1:1", false, false, true});
            auto const device_ok =
                merovingian::database::store_device(store, {"@alice:example.org", "DEVICE1", "Alice laptop"});
            auto const bad_token_ok = merovingian::database::store_access_token(
                store, {"@alice:example.org", "DEVICE1", "plaintext", false, std::nullopt});
            auto const token_ok = merovingian::database::store_access_token(
                store, {"@alice:example.org", "DEVICE1", "token-hash:v2:123", false, std::nullopt});
            auto const refresh_ok = merovingian::database::store_refresh_token(
                store, {"@alice:example.org", "DEVICE1", "token-hash:v2:refresh123", false, std::nullopt});
            auto const room_ok = merovingian::database::store_room(store, {"!room1:example.org", "@alice:example.org"});
            auto const membership_ok =
                merovingian::database::store_membership(store, {"!room1:example.org", "@alice:example.org"}) ==
                merovingian::database::MembershipStoreResult::stored;
            auto const message_event_ok =
                merovingian::database::store_event(store, {"$event1:example.org", "!room1:example.org",
                                                           "@alice:example.org", R"({"type":"m.room.message"})"});
            auto const message_state_ok = merovingian::database::store_state(
                store, {"!room1:example.org", "m.room.member", "@alice:example.org", "$event1:example.org"});
            auto const state_event_ok = merovingian::database::store_event(
                store, {"$event2:example.org", "!room1:example.org", "@alice:example.org",
                        R"({"type":"m.room.member","state_key":"@alice:example.org"})"});
            auto const state_ok = merovingian::database::store_state(
                store, {"!room1:example.org", "m.room.member", "@alice:example.org", "$event2:example.org"});
            auto const audit_ok = merovingian::database::append_audit_event(
                store, {"auth", "auth.login", "@alice:example.org", "DEVICE1", "accepted"});
            auto const admin_ok = merovingian::database::append_admin_action(
                store, {"@alice:example.org", "quarantine", "!room1:example.org"});
            auto const revoked = merovingian::database::revoke_access_token(store, "token-hash:v2:123");
            auto const refresh_revoked = merovingian::database::revoke_refresh_token(store, "token-hash:v2:refresh123");
            auto const valid = merovingian::database::validate_persistent_store(store);

            THEN("state rows are only accepted for matching state events")
            {
                REQUIRE(user_ok);
                REQUIRE(device_ok);
                REQUIRE_FALSE(bad_token_ok);
                REQUIRE(token_ok);
                REQUIRE(refresh_ok);
                REQUIRE(room_ok);
                REQUIRE(membership_ok);
                REQUIRE(message_event_ok);
                REQUIRE_FALSE(message_state_ok);
                REQUIRE(state_event_ok);
                REQUIRE(state_ok);
                REQUIRE(audit_ok);
                REQUIRE(admin_ok);
                REQUIRE(revoked == 1U);
                REQUIRE(refresh_revoked == 1U);
                REQUIRE(valid.valid);
                REQUIRE(store.users.size() == 1U);
                REQUIRE(store.devices.size() == 1U);
                REQUIRE(store.access_tokens.front().revoked);
                REQUIRE(store.refresh_tokens.front().revoked);
                REQUIRE(store.events.size() == 2U);
                REQUIRE(store.state.size() == 1U);
                REQUIRE(store.audit_log.size() == 1U);
                REQUIRE(store.admin_actions.size() == 1U);
                REQUIRE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }
    }
}

SCENARIO("Persistent store transactions commit all rows or no rows", "[database][persistence][transaction]")
{
    GIVEN("a SQLite persistent store and a transaction whose second statement violates storage state")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        auto const statements = std::vector<merovingian::database::PreparedStatement>{
            {"insert_room",
             "INSERT INTO rooms (room_id, creator_user_id) VALUES ($1, $2)", {{"!txn-room:example.org", false}, {"@alice:example.org", false}}},
            {"insert_room_duplicate",
             "INSERT INTO rooms (room_id, creator_user_id) VALUES ($1, $2)", {{"!txn-room:example.org", false}, {"@bob:example.org", false}}  },
        };

        WHEN("the transaction is committed")
        {
            auto const committed = merovingian::database::commit_persistent_transaction(store, statements);
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("the successful first statement is rolled back with the failed statement")
            {
                REQUIRE_FALSE(committed);
                // `restore_sync_stream_id()` may have persisted the sync-stream watermark
                // on startup; any such housekeeping statement is unrelated to this transaction.
                auto const transaction_statements = std::ranges::count_if(
                    store.captured_statements, [](merovingian::database::PreparedStatement const& statement) {
                        return statement.name != "upsert_sync_stream_watermark";
                    });
                REQUIRE(transaction_statements == 0U);
                REQUIRE(reopened.store.rooms.empty());
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Notification retention keeps the newest configured number of rows durably",
         "[database][persistence][notifications][boundary]")
{
    GIVEN("a SQLite store with a per-user notification retention cap of two")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        WHEN("three notifications are recorded for the same user")
        {
            for (auto const ordering : {1U, 2U, 3U})
            {
                REQUIRE(merovingian::database::store_notification(store,
                                                                  {"@alice:example.org",
                                                                   "!room:example.org",
                                                                   "$event" + std::to_string(ordering),
                                                                   ordering,
                                                                   1000U + ordering,
                                                                   "[]",
                                                                   {},
                                                                   false},
                                                                  2U));
            }
            auto const memory_rows = merovingian::database::list_notifications_for_user(store, "@alice:example.org");
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("only the newest two remain in memory and after reopening the database")
            {
                REQUIRE(memory_rows.size() == 2U);
                REQUIRE(memory_rows[0].event_id == "$event2");
                REQUIRE(memory_rows[1].event_id == "$event3");
                auto const durable_rows =
                    merovingian::database::list_notifications_for_user(reopened.store, "@alice:example.org");
                REQUIRE(durable_rows.size() == 2U);
                REQUIRE(durable_rows[0].event_id == "$event2");
                REQUIRE(durable_rows[1].event_id == "$event3");
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Default notification retention exceeds the previous fixed cap", "[database][persistence][notifications]")
{
    GIVEN("a SQLite store using the default notification retention policy")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        WHEN("201 notifications are recorded for one user")
        {
            for (auto ordering = 1U; ordering <= 201U; ++ordering)
            {
                REQUIRE(merovingian::database::store_notification(store, {"@alice:example.org",
                                                                          "!room:example.org",
                                                                          "$event" + std::to_string(ordering),
                                                                          ordering,
                                                                          1000U + ordering,
                                                                          "[]",
                                                                          {},
                                                                          false}));
            }

            THEN("all 201 remain available rather than being pruned at the old limit")
            {
                auto const rows = merovingian::database::list_notifications_for_user(store, "@alice:example.org");
                REQUIRE(rows.size() == 201U);
                REQUIRE(rows.front().event_id == "$event1");
                REQUIRE(rows.back().event_id == "$event201");
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Persistent store offers atomic helpers for multi-row runtime mutations",
         "[database][persistence][transaction]")
{
    GIVEN("an opened persistent store")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("a room membership and a state event are stored through transaction helpers")
        {
            auto const room_ok = merovingian::database::store_room_with_membership(
                store, {"!room-txn:example.org", "@alice:example.org"},
                {"!room-txn:example.org", "@alice:example.org"});
            auto const event_ok = merovingian::database::store_event_with_state(
                store,
                {"$state-txn:example.org", "!room-txn:example.org", "@alice:example.org",
                 R"({"type":"m.room.member","state_key":"@alice:example.org"})"},
                merovingian::database::PersistentStateEvent{"!room-txn:example.org", "m.room.member",
                                                            "@alice:example.org", "$state-txn:example.org"});

            THEN("all related rows become visible together")
            {
                REQUIRE(room_ok);
                REQUIRE(event_ok);
                REQUIRE(store.rooms.size() == 1U);
                REQUIRE(store.memberships.size() == 1U);
                REQUIRE(store.events.size() == 1U);
                REQUIRE(store.state.size() == 1U);
                REQUIRE(store.state_transitions.size() == 1U);
                // Storing a state event now records both the current_state row
                // and the state_transitions replacement row.
                REQUIRE(store.captured_statements.size() == 5U);
            }
        }
    }
}

SCENARIO("Persistent store records server signing keys and event DAG metadata", "[database][persistence][events]")
{
    GIVEN("an opened persistent store with a room")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);
        REQUIRE(merovingian::database::store_room(store, {"!room-dag:example.org", "@alice:example.org"}));

        WHEN("a runtime signing key and a signed state-linked event are stored")
        {
            auto const key_ok = merovingian::database::store_server_signing_key(
                store, {"example.org", "ed25519:auto", "public-key-base64", 32503680000000ULL});
            auto const state_event_ok = merovingian::database::store_event_with_state(
                store,
                {"$state:example.org",
                 "!room-dag:example.org",
                 "@alice:example.org",
                 R"({"type":"m.room.member","state_key":"@alice:example.org"})",
                 1U,
                 0U,
                 {},
                 {},
                 {}},
                merovingian::database::PersistentStateEvent{"!room-dag:example.org", "m.room.member",
                                                            "@alice:example.org", "$state:example.org"});
            auto const message_event_ok = merovingian::database::store_event_with_state(
                store,
                {"$message:example.org",
                 "!room-dag:example.org",
                 "@alice:example.org",
                 R"({"type":"m.room.message","state_key":""})",
                 2U,
                 0U,
                 {"$state:example.org"},
                 {"$state:example.org"},
                 {{"example.org", "ed25519:auto",
                   "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzcw"}}},
                std::nullopt);
            auto const found_key = merovingian::database::find_server_signing_key(store, "example.org", "ed25519:auto");

            THEN("the signing key edge auth and signature rows are durable")
            {
                REQUIRE(key_ok);
                REQUIRE(state_event_ok);
                REQUIRE(message_event_ok);
                REQUIRE(found_key.has_value());
                REQUIRE(found_key->server_name == "example.org");
                REQUIRE(found_key->public_key == "public-key-base64");
                REQUIRE(store.events.size() == 2U);
                REQUIRE(store.events.back().depth == 2U);
                REQUIRE(store.event_edges.size() == 1U);
                REQUIRE(store.event_auth.size() == 1U);
                REQUIRE(store.event_signatures.size() == 1U);
                REQUIRE(store.event_edges.front().prev_event_id == "$state:example.org");
                REQUIRE(store.event_auth.front().auth_event_id == "$state:example.org");
                REQUIRE(store.event_signatures.front().server_name == "example.org");
                REQUIRE(store.captured_statements.back().name == "insert_event_signature");
            }
        }
    }
}

SCENARIO("Persistent store replays outbound federation queue state after restart",
         "[database][persistence][federation]")
{
    GIVEN("a SQLite persistent store with destination retry state and a pending outbound transaction")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        auto destination = merovingian::database::PersistentFederationDestination{};
        destination.server_name = "remote.example.org";
        destination.state = "backoff";
        destination.retry_after_ts = 5000U;
        destination.last_success_ts = 1000U;
        destination.consecutive_failures = 3U;

        auto transaction = merovingian::database::PersistentFederationTransaction{};
        transaction.transaction_id = "txn-1";
        transaction.server_name = "remote.example.org";
        transaction.method = "PUT";
        transaction.target = "/_matrix/federation/v1/send/txn-1";
        transaction.origin = "origin.example.org";
        transaction.origin_server_ts = "1234";
        transaction.body = R"({"pdus":[]})";
        transaction.retry_count = 2U;
        transaction.next_retry_ts = 5000U;

        WHEN("the rows are stored and the database is reopened")
        {
            auto const destination_ok = merovingian::database::store_federation_destination(store, destination);
            auto const transaction_ok = merovingian::database::store_federation_transaction(store, transaction);
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("destination retry state and pending transaction details are hydrated for replay")
            {
                REQUIRE(destination_ok);
                REQUIRE(transaction_ok);
                REQUIRE(reopened.store.federation_destinations.size() == 1U);
                REQUIRE(reopened.store.federation_transactions.size() == 1U);
                REQUIRE(reopened.store.federation_destinations.front().server_name == "remote.example.org");
                REQUIRE(reopened.store.federation_destinations.front().state == "backoff");
                REQUIRE(reopened.store.federation_destinations.front().retry_after_ts == 5000U);
                REQUIRE(reopened.store.federation_destinations.front().last_success_ts == 1000U);
                REQUIRE(reopened.store.federation_destinations.front().consecutive_failures == 3U);
                REQUIRE(reopened.store.federation_transactions.front().transaction_id == "txn-1");
                REQUIRE(reopened.store.federation_transactions.front().server_name == "remote.example.org");
                REQUIRE(reopened.store.federation_transactions.front().body == R"({"pdus":[]})");
                REQUIRE(reopened.store.federation_transactions.front().retry_count == 2U);
                REQUIRE(reopened.store.federation_transactions.front().next_retry_ts == 5000U);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Persistent store replays policy rules and durable media blobs after restart",
         "[database][persistence][media][policy]")
{
    GIVEN("a SQLite persistent store with policy and media blob rows")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        WHEN("policy rules and blob bytes are stored and the database is reopened")
        {
            auto const policy_ok = merovingian::database::store_policy_rule(
                store, {"deny-evil", "server", "evil.example.org", "deny", "trusted policy list"});
            auto const digest = std::string(64U, 'a');
            auto const blob_ok = merovingian::database::store_media_blob(
                store, {"blob_" + digest + "_5", "blake2b", digest, 5U, "hello", 2U});
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("policy enforcement inputs and blob payloads are hydrated durably")
            {
                REQUIRE(policy_ok);
                REQUIRE(blob_ok);
                REQUIRE(reopened.store.policy_rules.size() == 1U);
                REQUIRE(reopened.store.policy_rules.front().rule_id == "deny-evil");
                REQUIRE(reopened.store.policy_rules.front().action == "deny");
                REQUIRE(reopened.store.media_blobs.size() == 1U);
                REQUIRE(reopened.store.media_blobs.front().storage_id == "blob_" + digest + "_5");
                // ADR-0119: hydration carries metadata only; the payload is read
                // from the database on demand.
                REQUIRE(reopened.store.media_blobs.front().bytes.empty());
                REQUIRE(merovingian::database::read_media_blob(merovingian::database::prepare_media_blob_read(
                            reopened.store, "blob_" + digest + "_5")) == std::optional<std::string>{"hello"});
                REQUIRE(reopened.store.media_blobs.front().ref_count == 2U);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Persistent store records durable server-blind E2EE key state", "[database][persistence][key-api]")
{
    GIVEN("an opened persistent store")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("device, one-time, fallback, cross-signing, signature, and backup keys are stored")
        {
            auto const device_ok = merovingian::database::store_device_key(
                store, {"@alice:example.org", "DEVICE1", R"({"algorithms":["m.megolm.v1.aes-sha2"]})"});
            auto const one_time_ok = merovingian::database::store_one_time_key(
                store, {"@alice:example.org", "DEVICE1", "signed_curve25519:AAA", R"({"key":"otk"})"});
            auto const fallback_ok = merovingian::database::store_fallback_key(
                store, {"@alice:example.org", "DEVICE1", "signed_curve25519:FB", R"({"key":"fallback"})"});
            auto const cross_signing_ok = merovingian::database::store_cross_signing_key(
                store, {"@alice:example.org", "master", R"({"keys":{"ed25519:master":"pub"}})"});
            auto const signature_ok = merovingian::database::store_key_signature(
                store, {"@alice:example.org", "@alice:example.org", "DEVICE1", R"({"signatures":{}})"});
            auto const backup_version_ok = merovingian::database::store_key_backup_version(
                store, {"@alice:example.org", "1", R"({"algorithm":"m.megolm_backup.v1"})"});
            auto const backup_session_ok = merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room:example.org", "SESSION1", R"({"session_data":{}})"});
            auto claimed = merovingian::database::claim_one_time_key(store, "@alice:example.org", "DEVICE1");
            auto fallback = merovingian::database::find_fallback_key(store, "@alice:example.org", "DEVICE1");
            auto fallback_again = merovingian::database::find_fallback_key(store, "@alice:example.org", "DEVICE1");

            THEN("one-time keys are consumed while fallback and backup state remain durable")
            {
                REQUIRE(device_ok);
                REQUIRE(one_time_ok);
                REQUIRE(fallback_ok);
                REQUIRE(cross_signing_ok);
                REQUIRE(signature_ok);
                REQUIRE(backup_version_ok);
                REQUIRE(backup_session_ok);
                REQUIRE(claimed.has_value());
                REQUIRE(claimed->key_id == "signed_curve25519:AAA");
                REQUIRE(store.one_time_keys.empty());
                REQUIRE(fallback.has_value());
                REQUIRE(fallback_again.has_value());
                REQUIRE(store.fallback_keys.size() == 1U);
                REQUIRE(store.device_keys.size() == 1U);
                REQUIRE(store.cross_signing_keys.size() == 1U);
                REQUIRE(store.key_signatures.size() == 1U);
                REQUIRE(store.key_backup_versions.size() == 1U);
                REQUIRE(store.key_backup_sessions.size() == 1U);
                REQUIRE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }
    }
}

SCENARIO("delete_key_backup_version removes the version from the store", "[database][key-backup]")
{
    GIVEN("a store with a key backup version")
    {
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::store_key_backup_version(
            store, {"@alice:example.org", "1", R"({"algorithm":"m.megolm_backup.v1"})"}));
        REQUIRE(store.key_backup_versions.size() == 1U);

        WHEN("the backup version is deleted")
        {
            auto const result = merovingian::database::delete_key_backup_version(store, "@alice:example.org", "1");

            THEN("the operation succeeds and the version is gone from the store")
            {
                REQUIRE(result);
                REQUIRE(store.key_backup_versions.empty());
            }
        }

        WHEN("a non-existent version is deleted")
        {
            auto const result = merovingian::database::delete_key_backup_version(store, "@alice:example.org", "99");

            THEN("the operation succeeds idempotently and the existing version is unaffected")
            {
                REQUIRE(result);
                REQUIRE(store.key_backup_versions.size() == 1U);
            }
        }
    }
}

SCENARIO("A user's key backup bytes follow every change of the sessions", "[database][key-backup][adr-0931]")
{
    GIVEN("alice with sessions in two versions, and bob with one")
    {
        namespace db = merovingian::database;
        auto store = db::PersistentStore{};
        auto const alice = std::string{"@alice:example.org"};
        REQUIRE(db::store_key_backup_version(store, {alice, "1", "{}"}));
        REQUIRE(db::store_key_backup_version(store, {alice, "2", "{}"}));
        REQUIRE(db::store_key_backup_version(store, {"@bob:example.org", "1", "{}"}));
        // Each row counts a room ID of 3 bytes, a session ID of 2 and its JSON.
        REQUIRE(db::store_key_backup_session(store, {alice, "1", "!a1", "s1", std::string(95U, 'x')}));
        REQUIRE(db::store_key_backup_session(store, {alice, "1", "!a1", "s2", std::string(195U, 'x')}));
        REQUIRE(db::store_key_backup_session(store, {alice, "1", "!a2", "s1", std::string(395U, 'x')}));
        REQUIRE(db::store_key_backup_session(store, {alice, "2", "!a1", "s1", std::string(795U, 'x')}));
        REQUIRE(db::store_key_backup_session(store, {"@bob:example.org", "1", "!a1", "s1", std::string(9U, 'x')}));

        WHEN("sessions are replaced and deleted one by one, by room, by version and with the version")
        {
            auto seen = std::vector<std::uint64_t>{db::user_key_backup_bytes(store, alice)};
            auto const look = [&](bool changed) {
                REQUIRE(changed);
                seen.push_back(db::user_key_backup_bytes(store, alice));
            };
            look(db::store_key_backup_session(store, {alice, "1", "!a1", "s1", std::string(85U, 'x')}));
            look(db::delete_key_backup_session(store, alice, "1", "!a1", "s1"));
            look(db::delete_key_backup_room_sessions(store, alice, "1", "!a1"));
            look(db::delete_key_backup_version(store, alice, "2"));
            look(db::delete_all_key_backup_sessions(store, alice, "1"));

            THEN("the total is right each time, and nobody else's rows count")
            {
                REQUIRE(seen == std::vector<std::uint64_t>{1500U, 1490U, 1400U, 1200U, 400U, 0U});
                REQUIRE(db::user_key_backup_bytes(store, "@bob:example.org") == 14U);
                REQUIRE(db::user_key_backup_bytes(store, "@carol:example.org") == 0U);
            }
        }
    }
}

// ADR-0931: the limit bounds the answer, in which a control character of an ID is six bytes.
SCENARIO("A user's rows count the bytes that an answer has to write",
         "[database][key-backup][account-data][security][adr-0931]")
{
    GIVEN("a session and an account data row whose IDs and type are control characters and quotation marks")
    {
        namespace db = merovingian::database;
        auto store = db::PersistentStore{};
        auto const alice = std::string{"@alice:example.org"};
        auto const control = std::string(10U, '\x01');
        auto const quotes = std::string(10U, '"');
        REQUIRE(db::store_key_backup_version(store, {alice, "1", "{}"}));
        REQUIRE(db::store_key_backup_session(store, {alice, "1", quotes, control, R"({"k":1})"}));

        WHEN("they are counted, and the session is deleted")
        {
            auto const session = db::user_key_backup_bytes(store, alice);
            auto const row = db::account_data_row_bytes({alice, quotes, control, R"({"k":1})"});
            REQUIRE(db::delete_key_backup_session(store, alice, "1", quotes, control));

            THEN("a control character is six bytes and a quotation mark two, and the deletion takes them all back")
            {
                REQUIRE(session == 60U + 20U + 7U);
                REQUIRE(row == 60U + 20U + 7U);
                REQUIRE(db::user_key_backup_bytes(store, alice) == 0U);
            }
        }
    }
}

SCENARIO("Key backup session helpers upsert one row per tuple and support scoped cleanup",
         "[database][persistence][key-backup][sessions]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("the same backup session tuple is stored twice with updated JSON")
        {
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room:example.org", "SESSION1", R"({"session_data":{"v":1}})"}));
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room:example.org", "SESSION1", R"({"session_data":{"v":2}})"}));

            THEN("the row is upserted in place and the payload stays sensitive")
            {
                REQUIRE(store.key_backup_sessions.size() == 1U);
                REQUIRE(store.key_backup_sessions.front().json == R"({"session_data":{"v":2}})");
                REQUIRE(store.captured_statements.size() == 2U);
                REQUIRE(store.captured_statements[0].name == "upsert_key_backup_session");
                REQUIRE(store.captured_statements[1].name == "upsert_key_backup_session");
                REQUIRE(store.captured_statements[0].parameters[4].sensitive);
                REQUIRE(store.captured_statements[1].parameters[4].sensitive);
            }
        }

        WHEN("one session, one room, or one user scope is deleted")
        {
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room-a:example.org", "SESSION1", R"({"session_data":{"v":1}})"}));
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room-a:example.org", "SESSION2", R"({"session_data":{"v":2}})"}));
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room-b:example.org", "SESSION3", R"({"session_data":{"v":3}})"}));
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@bob:example.org", "9", "!room-z:example.org", "SESSION9", R"({"session_data":{"v":9}})"}));

            REQUIRE(merovingian::database::delete_key_backup_session(store, "@alice:example.org", "1",
                                                                     "!room-a:example.org", "SESSION1"));
            REQUIRE(merovingian::database::delete_key_backup_room_sessions(store, "@alice:example.org", "1",
                                                                           "!room-a:example.org"));
            REQUIRE(merovingian::database::delete_all_key_backup_sessions(store, "@alice:example.org", "1"));

            THEN("cleanup removes only the requested scope and leaves other users untouched")
            {
                REQUIRE(store.key_backup_sessions.size() == 1U);
                REQUIRE(store.key_backup_sessions.front().user_id == "@bob:example.org");
                REQUIRE(store.key_backup_sessions.front().session_id == "SESSION9");
                REQUIRE(store.captured_statements.size() == 7U);
                REQUIRE(store.captured_statements[4].name == "delete_key_backup_session");
                REQUIRE(store.captured_statements[5].name == "delete_key_backup_room_sessions");
                REQUIRE(store.captured_statements[6].name == "delete_all_key_backup_sessions");
            }
        }

        WHEN("delete_all is scoped to a version")
        {
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room-a:example.org", "SESSION1", R"({"session_data":{"v":1}})"}));
            REQUIRE(merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "2", "!room-a:example.org", "SESSION2", R"({"session_data":{"v":2}})"}));

            REQUIRE(merovingian::database::delete_all_key_backup_sessions(store, "@alice:example.org", "1"));

            THEN("only sessions for that version are removed")
            {
                REQUIRE(store.key_backup_sessions.size() == 1U);
                REQUIRE(store.key_backup_sessions.front().version == "2");
                REQUIRE(store.key_backup_sessions.front().session_id == "SESSION2");
            }
        }

        WHEN("a backup session payload or identifier is missing")
        {
            auto const empty_payload = merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room:example.org", "SESSION1", ""});
            auto const missing_version = merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "", "!room:example.org", "SESSION1", R"({"session_data":{}})"});
            auto const missing_room = merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "", "SESSION1", R"({"session_data":{}})"});
            auto const missing_session = merovingian::database::store_key_backup_session(
                store, {"@alice:example.org", "1", "!room:example.org", "", R"({"session_data":{}})"});

            THEN("the incomplete session is rejected before it reaches the store")
            {
                REQUIRE_FALSE(empty_payload);
                REQUIRE_FALSE(missing_version);
                REQUIRE_FALSE(missing_room);
                REQUIRE_FALSE(missing_session);
                REQUIRE(store.key_backup_sessions.empty());
                REQUIRE(store.captured_statements.empty());
            }
        }
    }
}

SCENARIO("PostgreSQL connection policy rejects unsafe or ambiguous libpq inputs", "[database][postgresql]")
{
    GIVEN("empty and non-PostgreSQL connection strings")
    {
        WHEN("the connection strings are validated")
        {
            auto const empty = merovingian::database::validate_postgresql_conninfo("");
            auto const sqlite_path = merovingian::database::validate_postgresql_conninfo("/tmp/merovingian.sqlite3");
            auto const uri = merovingian::database::validate_postgresql_conninfo(
                "postgresql://merovingian:secret@db.example.org/merovingian?sslmode=verify-full");

            THEN("only explicit PostgreSQL libpq connection strings are accepted")
            {
                REQUIRE_FALSE(empty.allowed);
                REQUIRE(empty.reason == "PostgreSQL connection info must not be empty");
                REQUIRE_FALSE(sqlite_path.allowed);
                REQUIRE(sqlite_path.reason == "PostgreSQL connection info must use a PostgreSQL URI or key/value form");
                REQUIRE(uri.allowed);
            }
        }
    }
}

// Regression test for #442: unlike SqliteStore.cpp's
// create_table_if_missing_sql (covered by "create_table_sql generates DDL
// for core tables..." in test_database_schema.cpp), the PostgreSQL path
// previously concatenated table.name and columns_sql directly into DDL with
// no identifier validation or quoting. This proves the generated bootstrap
// DDL quotes every core table identifier and that no core table is silently
// dropped by the added validation.
SCENARIO("PostgreSQL schema bootstrap statements quote every core table identifier",
         "[database][postgresql][schema][security]")
{
    GIVEN("the compiled initial schema table definitions")
    {
        auto const tables = merovingian::database::initial_schema_definitions();

        WHEN("the PostgreSQL bootstrap statements are generated")
        {
            auto const statements = merovingian::database::postgresql_schema_bootstrap_statements();

            THEN("one quoted CREATE TABLE statement is produced per core table, plus the indexes and the migration "
                 "record")
            {
                REQUIRE(statements.size() ==
                        tables.size() + merovingian::database::initial_schema_indexes().size() + 1U);
                for (auto const& table : tables)
                {
                    auto const quoted_name = "\"" + std::string{table.name} + "\"";
                    auto const found = std::ranges::any_of(statements, [&](auto const& statement) {
                        return statement.sql.find("CREATE TABLE IF NOT EXISTS " + quoted_name) != std::string::npos;
                    });
                    REQUIRE(found);
                }
            }
        }
    }
}

SCENARIO("PostgreSQL connection summaries redact credentials before logging", "[database][postgresql]")
{
    GIVEN("URI and key-value libpq connection strings containing passwords")
    {
        WHEN("redacted summaries are produced")
        {
            auto const uri = merovingian::database::redact_postgresql_conninfo(
                "postgresql://merovingian:secret@db.example.org/merovingian?sslmode=verify-full");
            auto const key_value = merovingian::database::redact_postgresql_conninfo(
                "host=db.example.org dbname=merovingian user=merovingian password=secret sslmode=verify-full");

            THEN("the password material is not disclosed")
            {
                REQUIRE(uri.find("secret") == std::string::npos);
                REQUIRE(uri.find("redacted") != std::string::npos);
                REQUIRE(key_value.find("secret") == std::string::npos);
                REQUIRE(key_value.find("redacted") != std::string::npos);
                REQUIRE(key_value.find("password=") == std::string::npos);
            }
        }
    }
}

SCENARIO("PostgreSQL schema bootstrap exposes current schema statements", "[database][postgresql][migration]")
{
    GIVEN("the current schema inventory")
    {
        WHEN("PostgreSQL bootstrap statements are created")
        {
            auto const statements = merovingian::database::postgresql_schema_bootstrap_statements();
            auto const v1 = merovingian::database::initial_schema_migration();
            auto const index_count = static_cast<std::size_t>(
                std::ranges::count_if(v1.statements, [](merovingian::database::PreparedStatement const& statement) {
                    return statement.sql.starts_with("CREATE INDEX ");
                }));

            THEN("the bootstrap creates every core table and index and records the v1 migration")
            {
                // One CREATE TABLE per core table, one CREATE INDEX per v1 index,
                // plus one INSERT-on-conflict row recording the v1 ledger entry.
                REQUIRE(index_count > 0U);
                REQUIRE(statements.size() == merovingian::database::initial_schema_tables().size() + index_count + 1U);
                REQUIRE(statements.front().name == "postgresql_create_schema_migrations");
                // #442: the table identifier is now quoted (and validated as
                // a core table) rather than concatenated raw.
                REQUIRE(statements.front().sql.find(R"(CREATE TABLE IF NOT EXISTS "schema_migrations")") == 0U);
                REQUIRE(static_cast<std::size_t>(std::ranges::count_if(
                            statements, [](merovingian::database::PreparedStatement const& statement) {
                                return statement.sql.starts_with("CREATE INDEX IF NOT EXISTS ");
                            })) == index_count);
                REQUIRE(statements.back().sql.find("ON CONFLICT") != std::string::npos);
            }
        }
    }
}

SCENARIO("Physical migration files load into validated migration plans", "[database][migration][files]")
{
    GIVEN("a temporary migration file with explicit statement names")
    {
        auto const directory = merovingian::tests::unique_temporary_path("merovingian-migration-file-test", "");
        std::filesystem::create_directories(directory);
        auto const file = directory / "003_policy_rules.sql";
        {
            auto output = std::ofstream{file};
            output << "-- merovingian-migration version=3 name=policy_rules direction=upgrade\n";
            output << "-- statement create_policy_rules_extra\n";
            output << "CREATE TABLE policy_rules_extra (rule_id TEXT PRIMARY KEY)\n";
            output.close();
            REQUIRE(output.good());
        }

        WHEN("the migration directory is loaded")
        {
            auto const loaded = merovingian::database::load_migration_files(directory.string());

            THEN("the file becomes a validated migration step")
            {
                REQUIRE(loaded.ok);
                REQUIRE(loaded.steps.size() == 1U);
                REQUIRE(loaded.steps.front().version == 3U);
                REQUIRE(loaded.steps.front().name == "policy_rules");
                REQUIRE(loaded.steps.front().statements.size() == 1U);
                REQUIRE(merovingian::database::migration_step_is_valid(loaded.steps.front()).valid);
            }
        }

        std::filesystem::remove(file);
        std::filesystem::remove(directory);
    }
}

// The checked-in files are the frozen record of each step. v1 must never change once 1.0.0 shipped, nor 002 once
// 1.1.0 ships, and neither may the step the build runs: a change to a table belongs in a new numbered migration.
SCENARIO("Checked-in migrations hold exactly the steps this build runs", "[database][migration][files]")
{
    GIVEN("the repository migration directory")
    {
        auto const directory = locate_repository_migrations_directory();

        WHEN("the checked-in migration files are loaded")
        {
            REQUIRE_FALSE(directory.empty());
            auto const loaded = merovingian::database::load_migration_files(directory.string());
            auto const built = merovingian::database::upgrade_migration_catalog();

            THEN("there is one file per catalog step, statement for statement the same as the build's step")
            {
                REQUIRE(loaded.ok);
                REQUIRE(loaded.steps.size() == built.size());
                REQUIRE(built.size() == merovingian::database::current_schema_version());
                for (auto step = std::size_t{0U}; step < built.size(); ++step)
                {
                    auto const& file = loaded.steps[step];
                    INFO("step " << built[step].name);
                    REQUIRE(file.version == step + 1U);
                    REQUIRE(file.version == built[step].version);
                    REQUIRE(file.name == built[step].name);
                    REQUIRE(file.direction == merovingian::database::MigrationDirection::upgrade);
                    REQUIRE(file.statements.size() == built[step].statements.size());
                    for (auto index = std::size_t{0U}; index < built[step].statements.size(); ++index)
                    {
                        INFO("statement " << built[step].statements[index].name);
                        REQUIRE(file.statements[index].name == built[step].statements[index].name);
                        REQUIRE(file.statements[index].sql == built[step].statements[index].sql);
                    }
                }
            }
        }
    }
}

SCENARIO("An offline plan takes only the migration files between its two versions",
         "[database][migration][files][oauth][delayed-events][livekit-delegations][sticky-events][admin-totp]"
         "[registration-tokens]")
{
    GIVEN("the repository migration directory and the migration role")
    {
        auto const directory = locate_repository_migrations_directory();
        REQUIRE_FALSE(directory.empty());
        auto const loaded = merovingian::database::load_migration_files(directory.string());
        REQUIRE(loaded.ok);
        auto migration_config = merovingian::config::DatabaseConfig{};
        migration_config.role = merovingian::config::DatabaseRole::migration;

        WHEN("plans from v1 to v6 and from nothing to v7 are built from the files")
        {
            auto const plan_from = [&](std::uint32_t version) {
                return merovingian::database::build_offline_migration_plan(migration_config, version, 7U,
                                                                           loaded.steps);
            };
            auto const from_v1 = plan_from(1U);
            auto const from_v2 = plan_from(2U);
            auto const from_v3 = plan_from(3U);
            auto const from_v4 = plan_from(4U);
            auto const from_v5 = plan_from(5U);
            auto const from_v6 = plan_from(6U);
            auto const from_empty = plan_from(0U);
            auto const no_op = plan_from(7U);

            THEN("a v1 database gets 002 to 007, a v2 one 003 to 007, a v3 one 004 to 007, a v4 one 005 to 007, a "
                 "v5 one 006 and 007, a v6 one 007 alone, an empty one all seven, a v7 one nothing")
            {
                REQUIRE(from_v1.ok);
                REQUIRE(from_v1.plan.steps.size() == 6U);
                REQUIRE(from_v1.plan.steps.front().name == "oauth_tables");
                REQUIRE(from_v1.plan.steps.back().name == "registration_tokens");
                REQUIRE(from_v2.ok);
                REQUIRE(from_v2.plan.steps.size() == 5U);
                REQUIRE(from_v2.plan.steps.front().name == "delayed_events");
                REQUIRE(from_v3.ok);
                REQUIRE(from_v3.plan.steps.size() == 4U);
                REQUIRE(from_v3.plan.steps.front().name == "livekit_delegations");
                REQUIRE(from_v4.ok);
                REQUIRE(from_v4.plan.steps.size() == 3U);
                REQUIRE(from_v4.plan.steps.front().name == "sticky_events");
                REQUIRE(from_v5.ok);
                REQUIRE(from_v5.plan.steps.size() == 2U);
                REQUIRE(from_v5.plan.steps.front().name == "admin_totp_secrets");
                REQUIRE(from_v6.ok);
                REQUIRE(from_v6.plan.steps.size() == 1U);
                REQUIRE(from_v6.plan.steps.front().name == "registration_tokens");
                REQUIRE(from_empty.ok);
                REQUIRE(from_empty.plan.steps.size() == 7U);
                REQUIRE(from_empty.plan.steps.front().name == "initial_schema");
                REQUIRE(no_op.ok);
                REQUIRE(no_op.plan.steps.empty());
            }
        }
    }
}

SCENARIO("Offline migrator plans require migration database role", "[database][migration][role]")
{
    GIVEN("runtime and migration database roles")
    {
        auto runtime_config = merovingian::config::DatabaseConfig{};
        runtime_config.role = merovingian::config::DatabaseRole::runtime;
        auto migration_config = merovingian::config::DatabaseConfig{};
        migration_config.role = merovingian::config::DatabaseRole::migration;

        WHEN("migrator plans are built")
        {
            auto const runtime_plan = merovingian::database::build_offline_migration_plan(runtime_config, 0U, 1U, {});
            auto const migration_plan =
                merovingian::database::build_offline_migration_plan(migration_config, 0U, 1U, {});

            THEN("only the migration role may run schema changes")
            {
                REQUIRE_FALSE(runtime_plan.ok);
                REQUIRE(runtime_plan.reason == "database migration requires database.role=migration");
                REQUIRE(migration_plan.ok);
                REQUIRE(migration_plan.plan.target_version == 1U);
            }
        }
    }
}

SCENARIO("Database schema inventory covers the core Matrix tables", "[database][schema]")
{
    GIVEN("the initial schema inventory")
    {
        WHEN("core table membership is queried")
        {
            auto const tables = merovingian::database::initial_schema_tables();
            auto const users_definition = merovingian::database::schema_table_definition("users");
            auto const current_state_definition = merovingian::database::schema_table_definition("current_state");
            auto const room_aliases_definition = merovingian::database::schema_table_definition("room_aliases");
            auto const users_sql = users_definition.has_value()
                                       ? merovingian::database::create_table_sql(users_definition.value())
                                       : std::nullopt;
            auto const current_state_columns = current_state_definition.has_value()
                                                   ? current_state_definition.value().columns_sql
                                                   : std::string_view{};
            auto const unknown_is_core = merovingian::database::schema_table_is_core("not_a_table");

            THEN("required Matrix storage areas have table-specific definitions")
            {
                // The pre-1.0 migration chain collapsed into v1's 64 tables; migration 002 (1.1.0) adds the two
                // OAuth 2.0 tables, migration 003 (1.1.2) the delayed-events table and migration 004 the LiveKit
                // delegations table, migration 005 the two sticky-events tables, migration 006 the administrators'
                // TOTP secrets table and migration 007 the registration-tokens table.
                REQUIRE(tables.size() == 64U);
                REQUIRE(merovingian::database::current_schema_version() == 7U);
                REQUIRE(merovingian::database::current_schema_tables().size() == 72U);
                REQUIRE(users_definition.has_value());
                REQUIRE(current_state_definition.has_value());
                REQUIRE(room_aliases_definition.has_value());
                REQUIRE(users_sql.has_value());
                REQUIRE(users_sql->find("user_id TEXT PRIMARY KEY") != std::string::npos);
                REQUIRE(current_state_columns.find("PRIMARY KEY (room_id, event_type, state_key)") !=
                        std::string_view::npos);
                REQUIRE_FALSE(unknown_is_core);
            }
        }
    }
}

SCENARIO("SQLite identifier quoting and DDL allowlisting reject malicious identifiers", "[database][schema]")
{
    GIVEN("safe and malicious table identifiers")
    {
        auto const safe = merovingian::database::quote_sqlite_identifier("users");
        auto const with_underscore = merovingian::database::quote_sqlite_identifier("client_txn_ids");
        auto const empty = merovingian::database::quote_sqlite_identifier("");
        auto const with_semicolon = merovingian::database::quote_sqlite_identifier("users; DROP TABLE users;--");
        auto const with_quote = merovingian::database::quote_sqlite_identifier("bad\"name");

        WHEN("they are validated against the core table allowlist and identifier grammar")
        {
            auto const users_definition = merovingian::database::schema_table_definition("users");
            auto const malicious_definition =
                merovingian::database::SchemaTableDefinition{"users; DROP TABLE users;--", "user_id TEXT PRIMARY KEY"};
            auto const safe_sql = users_definition.has_value()
                                      ? merovingian::database::create_table_sql(users_definition.value())
                                      : std::nullopt;
            auto const malicious_sql = merovingian::database::create_table_sql(malicious_definition);
            auto const unknown_is_core = merovingian::database::schema_table_is_core("users; DROP TABLE users;--");

            THEN("safe identifiers are quoted and malicious inputs are rejected")
            {
                REQUIRE(safe.has_value());
                REQUIRE(safe.value() == "\"users\"");
                REQUIRE(with_underscore.has_value());
                REQUIRE(with_underscore.value() == "\"client_txn_ids\"");
                REQUIRE_FALSE(empty.has_value());
                REQUIRE_FALSE(with_semicolon.has_value());
                REQUIRE_FALSE(with_quote.has_value());

                REQUIRE(safe_sql.has_value());
                REQUIRE(safe_sql->find("\"users\"") != std::string::npos);
                REQUIRE_FALSE(malicious_sql.has_value());
                REQUIRE_FALSE(unknown_is_core);
            }
        }
    }
}

SCENARIO("SQLite migration step failure rolls back the ledger row", "[database][persistence][migration][sqlite]")
{
    GIVEN("a fresh SQLite file with a pre-existing core table that forces apply_pending_migrations")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);

        // Seed the file with an existing 'users' table so the store-opening
        // path takes the migration route instead of the bootstrap route.
        sqlite3* seed = nullptr;
        REQUIRE(sqlite3_open(sqlite_path.string().c_str(), &seed) == SQLITE_OK);
        REQUIRE(sqlite3_exec(seed, "CREATE TABLE users (user_id TEXT PRIMARY KEY)", nullptr, nullptr, nullptr) ==
                SQLITE_OK);
        sqlite3_close(seed);

        WHEN("opening the store and the initial migration step fails mid-step")
        {
            auto const opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());

            THEN("the store is rejected")
            {
                REQUIRE_FALSE(opened.ok);
            }

            AND_WHEN("the database is reopened to inspect the ledger")
            {
                sqlite3* raw = nullptr;
                REQUIRE(sqlite3_open(sqlite_path.string().c_str(), &raw) == SQLITE_OK);
                sqlite3_stmt* statement = nullptr;
                REQUIRE(sqlite3_prepare_v2(raw,
                                           "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = "
                                           "'schema_migrations'",
                                           -1, &statement, nullptr) == SQLITE_OK);
                auto ledger_tables = std::int64_t{0};
                if (sqlite3_step(statement) == SQLITE_ROW)
                {
                    ledger_tables = sqlite3_column_int64(statement, 0);
                }
                sqlite3_finalize(statement);
                sqlite3_close(raw);

                THEN("no migration ledger table was committed")
                {
                    REQUIRE(ledger_tables == 0);
                }
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Persistent store upserts inbound invite metadata for sync replay", "[database][persistence][invite]")
{
    GIVEN("an open store and an invited local user")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);

        auto invite = merovingian::database::PersistentInvite{
            "!remote:example.org",
            "@alice:example.org",
            "@bob:remote.example.org",
            "$invite:remote.example.org",
            R"({"event_id":"$invite:remote.example.org","type":"m.room.member","content":{"membership":"invite"}})",
            {
              R"({"type":"m.room.create","state_key":"","content":{"creator":"@bob:remote.example.org","room_version":"12"}})",
              R"({"type":"m.room.name","state_key":"","content":{"name":"Remote DM"}})", },
            7U,
        };

        WHEN("the invite is stored, updated, and queried for the invited user")
        {
            REQUIRE(merovingian::database::upsert_invite(opened.store, invite));

            invite.invite_state_events_json[1] =
                R"({"type":"m.room.name","state_key":"","content":{"name":"Remote DM Updated"}})";
            invite.stream_ordering = 8U;
            REQUIRE(merovingian::database::upsert_invite(opened.store, invite));
            auto const stored =
                merovingian::database::find_invite(opened.store, "!remote:example.org", "@alice:example.org");

            THEN("the signed invite event and stripped state round-trip through the store")
            {
                REQUIRE(stored.has_value());
                REQUIRE(stored->event_id == "$invite:remote.example.org");
                REQUIRE(stored->signed_event_json.find("\"membership\":\"invite\"") != std::string::npos);
                REQUIRE(stored->invite_state_events_json.size() == 2U);
                REQUIRE(stored->invite_state_events_json[1].find("Remote DM Updated") != std::string::npos);
                REQUIRE(stored->stream_ordering == 8U);
            }
        }
    }
}

// A knock's withdrawal goes to the server that accepted it (Server-Server API v1.19,
// "Knocking upon a room": retracted by leaving, as an invite is rejected), not to a server
// inferred from the room ID, which a version 12 room ID does not even name. The knock record
// keeps that server across a restart.
SCENARIO("A knock record keeps the server that accepted the knock across a reopen",
         "[database][persistence][invite][knock-resident]")
{
    GIVEN("a SQLite store holding a user's knock accepted by a resident server")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto record = merovingian::database::PersistentInvite{
            "!knocked:elsewhere.example.org",
            "@alice:example.org",
            "@alice:example.org",
            "$knock:example.org",
            R"({"type":"m.room.member","content":{"membership":"knock"}})",
            {},
            5U,
        };
        record.resident_server = "resident.example.org";
        REQUIRE(merovingian::database::store_membership_projection(opened.store, "!knocked:elsewhere.example.org",
                                                                   {"@alice:example.org", "knock", 5U, record}));

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const stored = merovingian::database::find_invite(reopened.store, "!knocked:elsewhere.example.org",
                                                                   "@alice:example.org");

            THEN("the knock still names the server that accepted it")
            {
                REQUIRE(stored.has_value());
                REQUIRE(stored->resident_server == "resident.example.org");
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

// A pusher keeps the device that set it, so a password change that revokes a device's
// tokens can delete what that device registered. The device survives a restart.
SCENARIO("A pusher keeps the device that set it across a reopen", "[database][persistence][push][pusher-device]")
{
    GIVEN("a SQLite store holding a pusher set from a device")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto pusher = merovingian::database::PersistentPusher{"@alice:example.org",
                                                              "org.example.app",
                                                              "key-1",
                                                              "http",
                                                              "App",
                                                              "Phone",
                                                              "",
                                                              "en",
                                                              "https://push.example.org/_matrix/push/v1/notify",
                                                              ""};
        pusher.device_id = "DEVICE2";
        REQUIRE(merovingian::database::store_pusher(opened.store, pusher));

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const stored =
                merovingian::database::find_pusher(reopened.store, "@alice:example.org", "org.example.app", "key-1");

            THEN("the pusher still names the device that set it")
            {
                REQUIRE(stored.has_value());
                REQUIRE(stored->device_id == "DEVICE2");
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Persistent store includes event depth in event statements", "[database][persistence][events]")
{
    GIVEN("an opened persistent store with a room")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);
        REQUIRE(merovingian::database::store_room(store, {"!room-depth:example.org", "@alice:example.org"}));

        WHEN("events with explicit depth are stored")
        {
            auto const event_ok = merovingian::database::store_event(store, {"$depth1:example.org",
                                                                             "!room-depth:example.org",
                                                                             "@alice:example.org",
                                                                             R"({"type":"m.room.message"})",
                                                                             1U,
                                                                             0U,
                                                                             {},
                                                                             {},
                                                                             {}});
            auto const event_ok2 = merovingian::database::store_event(store, {"$depth2:example.org",
                                                                              "!room-depth:example.org",
                                                                              "@alice:example.org",
                                                                              R"({"type":"m.room.message"})",
                                                                              5U,
                                                                              0U,
                                                                              {},
                                                                              {},
                                                                              {}});

            THEN("depth is persisted in the event row and recoverable after storage")
            {
                REQUIRE(event_ok);
                REQUIRE(event_ok2);
                REQUIRE(store.events.size() == 2U);
                REQUIRE(store.events.front().depth == 1U);
                REQUIRE(store.events.back().depth == 5U);
                REQUIRE(store.captured_statements.back().sql.find("$5") != std::string::npos);
            }
        }
    }
}

SCENARIO("Server signing key secret survives a database restart", "[database][persistence][signing-key][restart]")
{
    GIVEN("a SQLite persistent store with a server signing key that includes a stored secret")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);

        // The secret is stored as unpadded standard base64 text so that null bytes embedded
        // in raw Ed25519 key material do not truncate the value when read back via C string APIs.
        // This string decodes to binary data whose first three bytes are 0x00 0x01 0x02.
        auto constexpr stored_secret = std::string_view{"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"};
        auto const key = merovingian::database::PersistentServerSigningKey{
            "pong.example.org", "ed25519:auto", "public-key-base64", 32503680000000ULL, std::string{stored_secret}};
        auto const stored_ok = merovingian::database::store_server_signing_key(opened.store, key);

        WHEN("the database is reopened to simulate a server restart")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const found =
                merovingian::database::find_server_signing_key(reopened.store, "pong.example.org", "ed25519:auto");

            THEN("the public key and its base64-encoded secret are both hydrated from disk without truncation")
            {
                REQUIRE(stored_ok);
                REQUIRE(found.has_value());
                REQUIRE(found->public_key == "public-key-base64");
                REQUIRE(found->secret_key == stored_secret);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

// FED-1 follow-up (ADR-0083): this server verifies its own-domain events
// against the rows it generated — the ones holding a secret. A write without
// a secret (a key fetched over federation, or a retirement) must never change
// the public key of such a row, or a key fetched for our own server name
// could replace the key our own signatures are checked against.
SCENARIO("store_server_signing_key preserves an existing secret when upserted with an empty secret",
         "[database][persistence][signing-key][security][fed1]")
{
    GIVEN("an in-memory store with a signing key that has a stored secret")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;

        // Secret is stored as base64 text, matching what room_service stores via ensure_runtime_server_signing_key.
        auto constexpr original_secret = std::string_view{"c2VjcmV0LWtleS1pbi1iYXNlNjQ"};
        auto const initial_ok = merovingian::database::store_server_signing_key(
            store, {"example.org", "ed25519:auto", "pub-v1", 32503680000000ULL, std::string{original_secret}});
        REQUIRE(initial_ok);

        WHEN("the same key is upserted with a new public key but no secret")
        {
            auto const ok = merovingian::database::store_server_signing_key(
                store, {"example.org", "ed25519:auto", "pub-v2", 32503680000000ULL, {}});
            auto const found = merovingian::database::find_server_signing_key(store, "example.org", "ed25519:auto");

            THEN("the write is refused: the public key and the secret are both unchanged")
            {
                REQUIRE_FALSE(ok);
                REQUIRE(found.has_value());
                REQUIRE(found->public_key == "pub-v1");
                REQUIRE(found->secret_key == original_secret);
                REQUIRE(found->valid_until_ts == 32503680000000ULL);
            }
        }

        WHEN("the same key is retired: upserted with the same public key, no secret and a new valid_until_ts")
        {
            auto const ok = merovingian::database::store_server_signing_key(
                store, {"example.org", "ed25519:auto", "pub-v1", 1000ULL, {}});
            auto const found = merovingian::database::find_server_signing_key(store, "example.org", "ed25519:auto");

            THEN("the new validity is stored and the secret is preserved")
            {
                REQUIRE(ok);
                REQUIRE(found.has_value());
                REQUIRE(found->public_key == "pub-v1");
                REQUIRE(found->valid_until_ts == 1000ULL);
                REQUIRE(found->secret_key == original_secret);
            }
        }

        WHEN("a key for another server is stored with no secret, then refreshed with a new public key")
        {
            auto const first = merovingian::database::store_server_signing_key(
                store, {"remote.example.org", "ed25519:auto", "remote-v1", 32503680000000ULL, {}});
            auto const second = merovingian::database::store_server_signing_key(
                store, {"remote.example.org", "ed25519:auto", "remote-v2", 32503680000000ULL, {}});
            auto const found =
                merovingian::database::find_server_signing_key(store, "remote.example.org", "ed25519:auto");

            THEN("remote keys, which hold no secret, still store and refresh normally")
            {
                REQUIRE(first);
                REQUIRE(second);
                REQUIRE(found.has_value());
                REQUIRE(found->public_key == "remote-v2");
                REQUIRE(found->secret_key.empty());
            }
        }
    }
}

SCENARIO("store_server_signing_key never persists a secretless public-key change over a secret-holding row",
         "[database][persistence][signing-key][security][fed1]")
{
    GIVEN("a SQLite store with this server's own signing key, secret included")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto constexpr stored_secret = std::string_view{"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"};
        REQUIRE(merovingian::database::store_server_signing_key(
            opened.store, {"example.org", "ed25519:own", "own-public", 32503680000000ULL, std::string{stored_secret}}));

        WHEN("a secretless write tries to replace its public key and the database is reopened")
        {
            std::ignore = merovingian::database::store_server_signing_key(
                opened.store, {"example.org", "ed25519:own", "attacker-public", 32503680000000ULL, {}});
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const found =
                merovingian::database::find_server_signing_key(reopened.store, "example.org", "ed25519:own");

            THEN("the persisted row still holds the original public key and secret")
            {
                REQUIRE(found.has_value());
                REQUIRE(found->public_key == "own-public");
                REQUIRE(found->secret_key == stored_secret);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Server signing keys are looked up by server identity and key ID", "[database][persistence][signing-key]")
{
    GIVEN("an opened persistent store with signing keys for different servers")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;

        auto const key_a_ok = merovingian::database::store_server_signing_key(
            store, {"server-a.org", "ed25519:auto", "public-key-a", 32503680000000ULL});
        auto const key_b_ok = merovingian::database::store_server_signing_key(
            store, {"server-b.org", "ed25519:auto", "public-key-b", 32503680000000ULL});

        WHEN("keys are looked up by server name and key ID")
        {
            auto const found_a = merovingian::database::find_server_signing_key(store, "server-a.org", "ed25519:auto");
            auto const found_b = merovingian::database::find_server_signing_key(store, "server-b.org", "ed25519:auto");
            auto const not_found =
                merovingian::database::find_server_signing_key(store, "server-c.org", "ed25519:auto");

            THEN("each server has its own key and unrelated lookups return nothing")
            {
                REQUIRE(key_a_ok);
                REQUIRE(key_b_ok);
                REQUIRE(found_a.has_value());
                REQUIRE(found_a->server_name == "server-a.org");
                REQUIRE(found_a->public_key == "public-key-a");
                REQUIRE(found_b.has_value());
                REQUIRE(found_b->server_name == "server-b.org");
                REQUIRE(found_b->public_key == "public-key-b");
                REQUIRE_FALSE(not_found.has_value());
            }
        }
    }
}

// The remote-key resolver stores and reads server signing keys from worker
// relay threads and backfill with the runtime mutex released, so the store's
// signing-key accessors must be safe to call concurrently (0.12.13, D2).
SCENARIO("Server signing keys can be stored and looked up from many threads at once",
         "[database][persistence][signing-key][concurrency]")
{
    GIVEN("an opened persistent store and writer and reader threads released together")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;

        constexpr auto writer_count = std::size_t{4U};
        constexpr auto reader_count = std::size_t{4U};
        constexpr auto keys_per_writer = std::size_t{500U};
        auto const server_for = [](std::size_t writer) {
            return "server-" + std::to_string(writer) + ".org";
        };
        auto const key_id_for = [](std::size_t index) {
            return "ed25519:k" + std::to_string(index);
        };

        WHEN("every writer stores its own keys while readers look keys up")
        {
            auto start = std::latch{static_cast<std::ptrdiff_t>(writer_count + reader_count)};
            auto store_failures = std::vector<std::size_t>(writer_count, 0U);
            auto torn_reads = std::vector<std::size_t>(reader_count, 0U);
            {
                auto threads = merovingian::tests::JoiningThreads{};
                for (auto writer = std::size_t{0U}; writer < writer_count; ++writer)
                {
                    threads.emplace_back([&, writer]() {
                        start.arrive_and_wait();
                        for (auto index = std::size_t{0U}; index < keys_per_writer; ++index)
                        {
                            if (!merovingian::database::store_server_signing_key(
                                    store, {server_for(writer), key_id_for(index),
                                            "public-" + std::to_string(writer) + "-" + std::to_string(index),
                                            32503680000000ULL}))
                            {
                                ++store_failures[writer];
                            }
                        }
                    });
                }
                for (auto reader = std::size_t{0U}; reader < reader_count; ++reader)
                {
                    threads.emplace_back([&, reader]() {
                        start.arrive_and_wait();
                        for (auto index = std::size_t{0U}; index < keys_per_writer; ++index)
                        {
                            auto const writer = index % writer_count;
                            auto const found = merovingian::database::find_server_signing_key(store, server_for(writer),
                                                                                              key_id_for(index));
                            if (found.has_value() &&
                                found->public_key != "public-" + std::to_string(writer) + "-" + std::to_string(index))
                            {
                                ++torn_reads[reader];
                            }
                        }
                    });
                }
            }

            THEN("every key is stored exactly once and no reader saw another key's value")
            {
                for (auto const failures : store_failures)
                {
                    REQUIRE(failures == 0U);
                }
                for (auto const torn : torn_reads)
                {
                    REQUIRE(torn == 0U);
                }
                for (auto writer = std::size_t{0U}; writer < writer_count; ++writer)
                {
                    for (auto index = std::size_t{0U}; index < keys_per_writer; ++index)
                    {
                        auto const found = merovingian::database::find_server_signing_key(store, server_for(writer),
                                                                                          key_id_for(index));
                        REQUIRE(found.has_value());
                    }
                }
                REQUIRE(store.server_signing_keys.size() == writer_count * keys_per_writer);
            }
        }
    }
}

SCENARIO("SQLite migration bootstrap records the applied migration in schema_migrations",
         "[database][persistence][migration][sqlite]")
{
    GIVEN("a fresh SQLite persistent store that triggers the initial migration")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);

        WHEN("the store is opened and the initial schema migration is applied")
        {
            auto const opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(opened.ok);

            THEN("the schema_migrations row is written with the initial_schema name and upgrade direction")
            {
                // Open a separate raw connection to inspect schema_migrations
                // directly. The store's own in-memory state was populated
                // from the same migration step, so we just need to confirm
                // the row landed.
                sqlite3* raw = nullptr;
                REQUIRE(sqlite3_open(sqlite_path.string().c_str(), &raw) == SQLITE_OK);
                auto const* select_sql = "SELECT name FROM schema_migrations";
                sqlite3_stmt* statement = nullptr;
                REQUIRE(sqlite3_prepare_v2(raw, select_sql, -1, &statement, nullptr) == SQLITE_OK);
                auto saw_initial_schema = false;
                while (sqlite3_step(statement) == SQLITE_ROW)
                {
                    auto const* name = reinterpret_cast<char const*>(sqlite3_column_text(statement, 0));
                    if (name != nullptr && std::string{name} == "initial_schema")
                    {
                        saw_initial_schema = true;
                    }
                }
                sqlite3_finalize(statement);
                sqlite3_close(raw);
                REQUIRE(saw_initial_schema);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Sync stream watermark prevents sync-stream id rollback across SQLite restart",
         "[database][persistence][sync-stream][watermark][regression]")
{
    GIVEN("a SQLite persistent store that has advanced the sync stream counter")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);

        {
            auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(opened.ok);
            auto& store = opened.store;

            // Allocate several sync-stream ids through different surfaces so the
            // watermark table records a value greater than zero.
            REQUIRE(merovingian::database::store_account_data(
                store, {"@alice:example.org", "", "m.push_rules", R"({\"global\":{\"override\":[]}})", 0U}));
            REQUIRE(merovingian::database::store_account_data(
                store, {"@alice:example.org", "!room:example.org", "m.tag", R"({\"tags\":{}})", 0U}));
            REQUIRE(merovingian::database::record_device_list_change(
                store, {0U, "@alice:example.org", "@bob:example.org", "changed"}));
            REQUIRE(
                merovingian::database::upsert_presence(store, {0U, "@alice:example.org", "online", "here", 0, true}));

            REQUIRE(store.next_sync_stream_id == 4U);
        }

        WHEN("the store is reopened after all handles are dropped")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto& store = reopened.store;

            THEN("the restored counter is at least the previously persisted watermark and allocations continue "
                 "monotonically")
            {
                REQUIRE(store.next_sync_stream_id >= 4U);

                auto const next_id = merovingian::database::allocate_sync_stream_id(store);
                REQUIRE(next_id > 4U);
                REQUIRE(store.next_sync_stream_id == next_id);

                // Confirm the watermark row itself was updated to the new value.
                sqlite3* raw = nullptr;
                REQUIRE(sqlite3_open(sqlite_path.string().c_str(), &raw) == SQLITE_OK);
                auto const* select_sql = "SELECT watermark FROM sync_stream_watermark WHERE singleton = 1";
                sqlite3_stmt* statement = nullptr;
                REQUIRE(sqlite3_prepare_v2(raw, select_sql, -1, &statement, nullptr) == SQLITE_OK);
                auto watermark = std::uint64_t{0U};
                if (sqlite3_step(statement) == SQLITE_ROW)
                {
                    auto const* text = reinterpret_cast<char const*>(sqlite3_column_text(statement, 0));
                    if (text != nullptr)
                    {
                        watermark = static_cast<std::uint64_t>(std::stoull(text));
                    }
                }
                sqlite3_finalize(statement);
                sqlite3_close(raw);
                REQUIRE(watermark == next_id);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("repair_missing_state_entries creates state entries for events with state_key='' that have none",
         "[database][persistent_store][repair][regression]")
{
    GIVEN("a store with m.room.create and m.room.power_levels events stored but missing state entries, a member event "
          "with an existing state entry, and a non-state message event")
    {
        auto store = merovingian::database::PersistentStore{};
        store.open = true;
        store.backend = merovingian::database::PersistentStoreBackend::memory;

        auto const room_id = std::string{"!repair_test:example.org"};

        store.events.push_back({.event_id = "$create:example.org",
                                .room_id = room_id,
                                .sender_user_id = "@james:example.org",
                                .json = R"({"type":"m.room.create","state_key":"","content":{"room_version":"10"}})",
                                .depth = 1U,
                                .stream_ordering = 1U});
        store.events.push_back({.event_id = "$power_levels:example.org",
                                .room_id = room_id,
                                .sender_user_id = "@james:example.org",
                                .json = R"({"type":"m.room.power_levels","state_key":"","content":{}})",
                                .depth = 2U,
                                .stream_ordering = 2U});
        store.events.push_back(
            {.event_id = "$member:example.org",
             .room_id = room_id,
             .sender_user_id = "@james:example.org",
             .json = R"({"type":"m.room.member","state_key":"@james:example.org","content":{"membership":"join"}})",
             .depth = 3U,
             .stream_ordering = 3U});
        // Non-state event — no state_key field in JSON.
        store.events.push_back({.event_id = "$message:example.org",
                                .room_id = room_id,
                                .sender_user_id = "@james:example.org",
                                .json = R"({"type":"m.room.message","content":{"msgtype":"m.text","body":"hello"}})",
                                .depth = 4U,
                                .stream_ordering = 4U});

        // Member state entry exists; create/power_levels entries are missing.
        store.state.push_back({room_id, "m.room.member", "@james:example.org", "$member:example.org"});

        WHEN("repair_missing_state_entries is called")
        {
            auto const repaired = merovingian::database::repair_missing_state_entries(store);

            THEN("exactly two state entries are created for the events that had none")
            {
                REQUIRE(repaired == 2U);
            }

            THEN("the m.room.create state entry points to the create event")
            {
                auto const has_create = std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.create" && s.state_key.empty() &&
                           s.event_id == "$create:example.org";
                });
                REQUIRE(has_create);
            }

            THEN("the m.room.power_levels state entry points to the power_levels event")
            {
                auto const has_pl = std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.power_levels" && s.state_key.empty() &&
                           s.event_id == "$power_levels:example.org";
                });
                REQUIRE(has_pl);
            }

            THEN("no state entry is created for the non-state message event")
            {
                auto const has_message = std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.event_id == "$message:example.org";
                });
                REQUIRE_FALSE(has_message);
            }

            THEN("the total state entry count is three (two repaired plus the pre-existing member)")
            {
                REQUIRE(store.state.size() == 3U);
            }

            AND_WHEN("repair is called a second time")
            {
                auto const repaired_again = merovingian::database::repair_missing_state_entries(store);

                THEN("no additional entries are created because the repair is idempotent")
                {
                    REQUIRE(repaired_again == 0U);
                }
            }
        }
    }
}

// FED-1 (security audit 2026-09-29): an event stored purely as an outlier —
// an auth-chain entry from a send_join response, a backfilled event — or one
// that was rejected is kept without a current_state row on purpose. The
// start-up repair exists for events that older code stored as accepted state
// without a state row; it must not turn an outlier or a rejected event into
// the room's current state on the next restart.
SCENARIO("repair_missing_state_entries never promotes an outlier or rejected event to current state",
         "[database][persistent_store][repair][security][fed1]")
{
    GIVEN("a store holding an outlier power_levels event and a rejected member event, neither with a state row")
    {
        auto store = merovingian::database::PersistentStore{};
        store.open = true;
        store.backend = merovingian::database::PersistentStoreBackend::memory;

        auto const room_id = std::string{"!outlier_repair:example.org"};
        store.events.push_back({.event_id = "$outlier_pl:example.org",
                                .room_id = room_id,
                                .sender_user_id = "@mallory:example.org",
                                .json = R"({"type":"m.room.power_levels","state_key":"","content":{}})",
                                .depth = 1U,
                                .stream_ordering = 1U,
                                .status = "outlier"});
        store.events.push_back(
            {.event_id = "$rejected_member:example.org",
             .room_id = room_id,
             .sender_user_id = "@mallory:example.org",
             .json = R"({"type":"m.room.member","state_key":"@mallory:example.org","content":{"membership":"join"}})",
             .depth = 2U,
             .stream_ordering = 2U,
             .status = "rejected"});

        WHEN("repair_missing_state_entries is called")
        {
            auto const repaired = merovingian::database::repair_missing_state_entries(store);

            THEN("no state row is created for either event")
            {
                REQUIRE(repaired == 0U);
                REQUIRE_FALSE(std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id;
                }));
            }
        }
    }
}

SCENARIO("repair_missing_state_entries selects the highest stream_ordering event when multiple events share the "
         "same (room_id, type, state_key) tuple",
         "[database][persistent_store][repair][regression]")
{
    GIVEN("a store with an older join and a newer leave event for the same user, both missing a state entry")
    {
        auto store = merovingian::database::PersistentStore{};
        store.open = true;
        store.backend = merovingian::database::PersistentStoreBackend::memory;

        auto const room_id = std::string{"!ordering_test:example.org"};

        store.events.push_back(
            {.event_id = "$join_old:example.org",
             .room_id = room_id,
             .sender_user_id = "@alice:example.org",
             .json = R"({"type":"m.room.member","state_key":"@alice:example.org","content":{"membership":"join"}})",
             .depth = 1U,
             .stream_ordering = 1U});
        store.events.push_back(
            {.event_id = "$leave:example.org",
             .room_id = room_id,
             .sender_user_id = "@alice:example.org",
             .json = R"({"type":"m.room.member","state_key":"@alice:example.org","content":{"membership":"leave"}})",
             .depth = 2U,
             .stream_ordering = 5U});

        WHEN("repair_missing_state_entries is called")
        {
            auto const repaired = merovingian::database::repair_missing_state_entries(store);

            THEN("exactly one state entry is created for the (room, type, state_key) tuple")
            {
                REQUIRE(repaired == 1U);
            }

            THEN("the state entry points to the event with the higher stream_ordering (the leave)")
            {
                auto const has_leave = std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.member" &&
                           s.state_key == "@alice:example.org" && s.event_id == "$leave:example.org";
                });
                REQUIRE(has_leave);
            }
        }
    }
}

SCENARIO("reconstruct_event_relations populates PersistentEvent DAG fields from the flat relation tables",
         "[database][persistent_store][reload]")
{
    GIVEN("a store whose events carry empty prev_event_ids/auth_event_ids/signatures — as they do straight off "
          "disk, since the flat event_edges/event_auth/event_signatures tables are the only thing actually loaded "
          "by hydration — but whose relation tables have the linking rows")
    {
        auto store = merovingian::database::PersistentStore{};
        store.open = true;
        store.backend = merovingian::database::PersistentStoreBackend::memory;
        store.events.push_back({.event_id = "$child:example.org",
                                .room_id = "!r:example.org",
                                .sender_user_id = "@alice:example.org",
                                .json = R"({"type":"m.room.member"})",
                                .depth = 2U,
                                .stream_ordering = 2U});
        store.event_edges.push_back({"$child:example.org", "$parent:example.org"});
        store.event_auth.push_back({"$child:example.org", "$create:example.org"});
        store.event_signatures.push_back({"$child:example.org", "example.org", "ed25519:1", "sig-base64"});

        WHEN("reconstruct_event_relations is called")
        {
            merovingian::database::reconstruct_event_relations(store);

            THEN("the event's DAG fields are populated from the matching relation rows")
            {
                REQUIRE(store.events.size() == 1U);
                REQUIRE(store.events.front().prev_event_ids == std::vector<std::string>{"$parent:example.org"});
                REQUIRE(store.events.front().auth_event_ids == std::vector<std::string>{"$create:example.org"});
                REQUIRE(store.events.front().signatures.size() == 1U);
                REQUIRE(store.events.front().signatures.front().server_name == "example.org");
                REQUIRE(store.events.front().signatures.front().signature == "sig-base64");
            }
        }
    }

    GIVEN("a store whose events already carry populated DAG fields (as store_event_with_state sets them fresh)")
    {
        auto store = merovingian::database::PersistentStore{};
        store.open = true;
        store.backend = merovingian::database::PersistentStoreBackend::memory;
        store.events.push_back({.event_id = "$child:example.org",
                                .room_id = "!r:example.org",
                                .sender_user_id = "@alice:example.org",
                                .json = R"({"type":"m.room.member"})",
                                .depth = 2U,
                                .stream_ordering = 2U,
                                .prev_event_ids = {"$parent:example.org"}});
        store.event_edges.push_back({"$child:example.org", "$parent:example.org"});

        WHEN("reconstruct_event_relations is called")
        {
            merovingian::database::reconstruct_event_relations(store);

            THEN("it is idempotent — the field still reflects exactly the relation table, not a duplicate")
            {
                REQUIRE(store.events.front().prev_event_ids == std::vector<std::string>{"$parent:example.org"});
            }
        }
    }
}

SCENARIO("open_sqlite_persistent_store reconstructs event DAG relations on hydration",
         "[database][sqlite][reload][regression]")
{
    GIVEN("a SQLite store with an event that has prev_events, auth_events, and a signature")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        REQUIRE(merovingian::database::store_room(store, {"!r:example.org", "@alice:example.org"}));
        REQUIRE(
            merovingian::database::store_event(store, {.event_id = "$child:example.org",
                                                       .room_id = "!r:example.org",
                                                       .sender_user_id = "@alice:example.org",
                                                       .json = R"({"type":"m.room.member"})",
                                                       .depth = 2U,
                                                       .stream_ordering = 1U,
                                                       .prev_event_ids = {"$parent:example.org"},
                                                       .auth_event_ids = {"$create:example.org"},
                                                       .signatures = {{"example.org", "ed25519:1", "sig-base64"}}}));

        WHEN("the store is closed and reopened — the only way a fresh process (e.g. the federation worker) ever "
             "sees this data")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);
            auto const& event_it =
                std::ranges::find_if(reopened.store.events, [](merovingian::database::PersistentEvent const& e) {
                    return e.event_id == "$child:example.org";
                });

            THEN("prev_event_ids, auth_event_ids, and signatures are populated, not silently empty")
            {
                REQUIRE(event_it != reopened.store.events.end());
                REQUIRE(event_it->prev_event_ids == std::vector<std::string>{"$parent:example.org"});
                REQUIRE(event_it->auth_event_ids == std::vector<std::string>{"$create:example.org"});
                REQUIRE(event_it->signatures.size() == 1U);
                REQUIRE(event_it->signatures.front().signature == "sig-base64");
            }
        }
    }
}

SCENARIO("reload_room picks up a room committed by a different store handle on the same database",
         "[database][sqlite][reload][regression]")
{
    GIVEN("two independent store handles open on the same SQLite file — modelling the federation worker's "
          "PersistentStore (handle A, hydrated once at worker startup) and the main process's PersistentStore "
          "(handle B, which keeps writing after that point)")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened_a = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened_a.ok);
        auto& store_a = opened_a.store;

        auto opened_b = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened_b.ok);
        auto& store_b = opened_b.store;

        WHEN("a room, membership, state event, and event with relations are committed through handle B only")
        {
            REQUIRE(merovingian::database::store_room(store_b, {"!new:example.org", "@james:example.org"}));
            REQUIRE(merovingian::database::store_membership(store_b, {"!new:example.org", "@james:example.org"}) ==
                    merovingian::database::MembershipStoreResult::stored);
            REQUIRE(merovingian::database::store_event_with_state(
                store_b,
                {.event_id = "$create:example.org",
                 .room_id = "!new:example.org",
                 .sender_user_id = "@james:example.org",
                 .json = R"({"type":"m.room.create","state_key":""})",
                 .depth = 1U,
                 .stream_ordering = 1U},
                merovingian::database::PersistentStateEvent{"!new:example.org", "m.room.create", "",
                                                            "$create:example.org"}));
            REQUIRE(merovingian::database::store_event_with_state(
                store_b,
                {.event_id = "$member:example.org",
                 .room_id = "!new:example.org",
                 .sender_user_id = "@james:example.org",
                 .json = R"({"type":"m.room.member","state_key":"@james:example.org"})",
                 .depth = 2U,
                 .stream_ordering = 2U,
                 .prev_event_ids = {"$create:example.org"},
                 .auth_event_ids = {"$create:example.org"}},
                merovingian::database::PersistentStateEvent{"!new:example.org", "m.room.member", "@james:example.org",
                                                            "$member:example.org"}));

            THEN("handle A, which never saw any of this, has no knowledge of the room before reloading")
            {
                REQUIRE(std::ranges::none_of(store_a.rooms, [](merovingian::database::PersistentRoom const& r) {
                    return r.room_id == "!new:example.org";
                }));
            }

            AND_WHEN("reload_room is called on handle A for that room_id")
            {
                auto const reloaded = merovingian::database::reload_room(store_a, "!new:example.org");

                THEN("it succeeds and handle A now has the room, membership, state, and event with its DAG "
                     "relations reconstructed")
                {
                    REQUIRE(reloaded);
                    auto const room_it =
                        std::ranges::find_if(store_a.rooms, [](merovingian::database::PersistentRoom const& r) {
                            return r.room_id == "!new:example.org";
                        });
                    REQUIRE(room_it != store_a.rooms.end());
                    REQUIRE(room_it->creator_user_id == "@james:example.org");

                    auto const membership_it = std::ranges::find_if(
                        store_a.memberships, [](merovingian::database::PersistentMembership const& m) {
                            return m.room_id == "!new:example.org" && m.user_id == "@james:example.org";
                        });
                    REQUIRE(membership_it != store_a.memberships.end());
                    REQUIRE(membership_it->membership == "join");

                    REQUIRE(
                        std::ranges::count_if(store_a.state, [](merovingian::database::PersistentStateEvent const& s) {
                            return s.room_id == "!new:example.org";
                        }) == 2U);

                    auto const member_event_it =
                        std::ranges::find_if(store_a.events, [](merovingian::database::PersistentEvent const& e) {
                            return e.event_id == "$member:example.org";
                        });
                    REQUIRE(member_event_it != store_a.events.end());
                    REQUIRE(member_event_it->prev_event_ids == std::vector<std::string>{"$create:example.org"});
                    REQUIRE(member_event_it->auth_event_ids == std::vector<std::string>{"$create:example.org"});
                }
            }
        }
    }
}

SCENARIO("reload_room does not leak another room's events into the relation tables it scopes",
         "[database][sqlite][reload]")
{
    GIVEN("two rooms in the same database, each with their own events")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        REQUIRE(merovingian::database::store_room(store, {"!a:example.org", "@alice:example.org"}));
        REQUIRE(merovingian::database::store_event(store, {.event_id = "$a1:example.org",
                                                           .room_id = "!a:example.org",
                                                           .sender_user_id = "@alice:example.org",
                                                           .json = R"({"type":"m.room.create"})",
                                                           .depth = 1U,
                                                           .stream_ordering = 1U}));
        REQUIRE(merovingian::database::store_room(store, {"!b:example.org", "@bob:example.org"}));
        REQUIRE(merovingian::database::store_event(store, {.event_id = "$b1:example.org",
                                                           .room_id = "!b:example.org",
                                                           .sender_user_id = "@bob:example.org",
                                                           .json = R"({"type":"m.room.create"})",
                                                           .depth = 1U,
                                                           .stream_ordering = 2U,
                                                           .prev_event_ids = {"$a1:example.org"}}));

        WHEN("room !a is reloaded")
        {
            auto const reloaded = merovingian::database::reload_room(store, "!a:example.org");

            THEN("room !b's event is untouched and still present")
            {
                REQUIRE(reloaded);
                REQUIRE(std::ranges::any_of(store.events, [](merovingian::database::PersistentEvent const& e) {
                    return e.event_id == "$b1:example.org";
                }));
            }
        }
    }
}

SCENARIO("reload_room clears a room's rows when it no longer exists in the database", "[database][sqlite][reload]")
{
    GIVEN("a store handle that knows about a room another handle then deletes the membership rows for")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened_a = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened_a.ok);
        auto& store_a = opened_a.store;
        REQUIRE(merovingian::database::store_room(store_a, {"!gone:example.org", "@alice:example.org"}));

        auto opened_b = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened_b.ok);

        WHEN("reload_room is called for a room_id that was never persisted at all")
        {
            auto const reloaded = merovingian::database::reload_room(opened_b.store, "!never-existed:example.org");

            THEN("it succeeds (a missing room is not a failure) and adds nothing")
            {
                REQUIRE(reloaded);
                REQUIRE(std::ranges::none_of(opened_b.store.rooms, [](merovingian::database::PersistentRoom const& r) {
                    return r.room_id == "!never-existed:example.org";
                }));
            }
        }
    }
}

// Regression for #448: media_blobs.bytes was a TEXT column and the SQLite
// reader built strings with a C-string constructor, so binary payloads
// containing NUL (every real PNG/JPEG) truncated on reload. The column is now
// BLOB and reads are length-based.
SCENARIO("Persistent store round-trips binary media blob bytes containing NUL and invalid UTF-8",
         "[database][persistence][media][binary]")
{
    GIVEN("a SQLite persistent store")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        WHEN("a blob with embedded NUL and invalid UTF-8 bytes is stored and the database reopened")
        {
            auto binary = std::string{"\x89PNG"};
            binary.push_back('\0');
            binary.push_back('\0');
            binary += "\xff\xfe\x01";
            binary.push_back('\0');
            binary += "tail";

            auto const digest = std::string(64U, 'b');
            auto const blob_ok = merovingian::database::store_media_blob(
                store, {"blob_" + digest + "_" + std::to_string(binary.size()), "blake2b", digest,
                        static_cast<std::uint64_t>(binary.size()), binary, 1U});
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("every byte survives the round trip, including the NULs")
            {
                REQUIRE(blob_ok);
                REQUIRE(reopened.store.media_blobs.size() == 1U);
                auto const& row = reopened.store.media_blobs.front();
                // ADR-0119: read on demand rather than hydrated.
                REQUIRE(row.bytes.empty());
                auto const read = merovingian::database::read_media_blob(
                    merovingian::database::prepare_media_blob_read(reopened.store, row.storage_id));
                REQUIRE(read.has_value());
                REQUIRE(read->size() == binary.size());
                REQUIRE(*read == binary);
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

// M-09: PostgreSQL's execute_prepared_statement sent every parameter as a
// null-terminated C string, so media_blobs.bytes (a BYTEA column) truncated
// at any embedded NUL and could otherwise be corrupted, even though SQLite's
// length-based bind already round-trips the same bytes exactly (see the
// #448 regression above). The fix marks the bytes parameter `binary` so the
// PostgreSQL backend hex-encodes it instead of relying on a C-string
// boundary; these two scenarios cover that without needing a live database.
SCENARIO("store_media_blob marks the raw bytes parameter binary for the PostgreSQL backend",
         "[database][persistence][media][binary][postgresql]")
{
    GIVEN("an in-memory persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        // AUTH-11: the store keeps no committed statements unless capture is enabled.
        merovingian::database::enable_statement_capture(store, 256U);

        WHEN("a media blob is stored")
        {
            auto const digest = std::string(64U, 'c');
            REQUIRE(merovingian::database::store_media_blob(
                store, {"blob_" + digest + "_5", "blake2b", digest, 5U, "hello", 1U}));

            THEN("the bytes parameter is marked binary (and stays sensitive) while every text column is not (M-09)")
            {
                REQUIRE(store.captured_statements.size() == 1U);
                auto const& parameters = store.captured_statements.back().parameters;
                // INSERT INTO media_blobs VALUES (storage_id, hash_algorithm,
                // digest, size_bytes, bytes, ref_count) — bytes is index 4.
                REQUIRE(parameters.size() == 6U);
                REQUIRE(parameters[4].value == "hello");
                REQUIRE(parameters[4].binary);
                REQUIRE(parameters[4].sensitive);
                for (auto const index : {0U, 1U, 2U, 3U, 5U})
                {
                    REQUIRE_FALSE(parameters[index].binary);
                }
            }
        }
    }
}

SCENARIO("PostgreSQL bytea hex output decodes to arbitrary bytes including embedded NULs",
         "[database][persistence][postgresql][binary]")
{
    GIVEN("a payload covering every byte value, including embedded NULs and high bytes")
    {
        auto payload = std::string{};
        for (auto value = 0; value <= 255; ++value)
        {
            payload.push_back(static_cast<char>(value));
        }

        // PostgreSQL's `bytea_output = hex` text form: `\x` then lowercase hex pairs.
        auto const hex_of = [](std::string const& bytes) {
            static constexpr auto digits = std::string_view{"0123456789abcdef"};
            auto text = std::string{"\\x"};
            for (auto const character : bytes)
            {
                auto const byte = static_cast<unsigned char>(character);
                text.push_back(digits[byte >> 4U]);
                text.push_back(digits[byte & 0x0FU]);
            }
            return text;
        };

        WHEN("the server's hex text for the payload is decoded the way every bytea result column is decoded")
        {
            auto const decoded = merovingian::database::decode_postgresql_bytea_hex(hex_of(payload));

            THEN("every byte round-trips exactly, including the NUL and the high bytes")
            {
                REQUIRE(decoded.has_value());
                REQUIRE(decoded->size() == payload.size());
                REQUIRE(*decoded == payload);
            }
        }

        WHEN("upper-case hex digits are decoded")
        {
            auto const decoded = merovingian::database::decode_postgresql_bytea_hex("\\xDEADbeef");

            THEN("they decode to the same bytes as lower-case digits")
            {
                REQUIRE(decoded.has_value());
                REQUIRE(*decoded == std::string{"\xDE\xAD\xBE\xEF"});
            }
        }

        WHEN("an empty bytea value is decoded")
        {
            auto const decoded = merovingian::database::decode_postgresql_bytea_hex("\\x");

            THEN("it decodes to an empty string, which is distinct from a decode failure")
            {
                REQUIRE(decoded.has_value());
                REQUIRE(decoded->empty());
            }
        }

        WHEN("decode is given text that is not the \\x bytea prefix, or has a malformed/odd-length hex tail")
        {
            auto const no_prefix = merovingian::database::decode_postgresql_bytea_hex("not-bytea");
            auto const escape_format = merovingian::database::decode_postgresql_bytea_hex("abc\\000def");
            auto const odd_length = merovingian::database::decode_postgresql_bytea_hex("\\x0");
            auto const bad_digit = merovingian::database::decode_postgresql_bytea_hex("\\xzz");

            THEN("it fails closed with no value instead of guessing at a different encoding or returning empty bytes")
            {
                REQUIRE_FALSE(no_prefix.has_value());
                REQUIRE_FALSE(escape_format.has_value());
                REQUIRE_FALSE(odd_length.has_value());
                REQUIRE_FALSE(bad_digit.has_value());
            }
        }
    }
}

SCENARIO("A session row with a malformed expiry is treated as expired, not as never expiring",
         "[database][persistent_store][security]")
{
    GIVEN("a session row whose expires_at column is not a number")
    {
        WHEN("the expiry is parsed")
        {
            auto const parsed = merovingian::database::parse_expires_at("not-a-number");

            THEN("it carries a value rather than meaning no expiry")
            {
                REQUIRE(parsed.has_value());
            }

            THEN("that value is already in the past, so the token cannot be used")
            {
                REQUIRE(*parsed <= std::chrono::system_clock::now());
            }
        }
    }

    GIVEN("an empty expires_at column")
    {
        WHEN("it is parsed")
        {
            auto const parsed = merovingian::database::parse_expires_at("");

            THEN("it still means no expiry, so non-expiring tokens keep working")
            {
                REQUIRE_FALSE(parsed.has_value());
            }
        }
    }

    GIVEN("a well-formed expires_at column")
    {
        WHEN("it is parsed")
        {
            auto const parsed = merovingian::database::parse_expires_at("1000");

            THEN("it round-trips to the same instant")
            {
                REQUIRE(parsed.has_value());
                REQUIRE(std::chrono::duration_cast<std::chrono::milliseconds>(parsed->time_since_epoch()).count() ==
                        1000);
            }
        }
    }
}

// --- 0.12.5 security audit, finding 17 ---------------------------------------
//
// PersistentServerSigningKey.secret_key holds this server's Ed25519 signing
// secret in its at-rest form. It is a std::string, so the in-memory store held
// that material in heap memory freed without being wiped, and every copy or
// move left another unwiped buffer behind. The field cannot become a
// core::SecretBuffer without making the whole row move-only -- the store's row
// vectors and query paths depend on it being copyable -- so the row zeroises the
// field itself on destruction, on move, and before an assignment overwrites it.

SCENARIO("A persistent signing-key row erases its secret rather than leaving it in freed memory",
         "[database][persistent_store][security]")
{
    GIVEN("a signing-key row holding an at-rest secret")
    {
        auto const secret = std::string{"secretbox:v1:AAAABBBBCCCCDDDD"};

        WHEN("the row is moved from")
        {
            auto source =
                merovingian::database::PersistentServerSigningKey{"example.org", "ed25519:a0", "cHVi", 1U, secret};
            auto const moved = merovingian::database::PersistentServerSigningKey{std::move(source)};

            THEN("the destination carries the secret and the source retains nothing")
            {
                REQUIRE(moved.secret_key == secret);
                // A moved-from std::string is valid but unspecified: with the
                // small-string optimisation it can still hold the original
                // characters, which is exactly the residue this wipes.
                REQUIRE(source.secret_key.empty());
            }
        }

        WHEN("a row is assigned over another row that already held a secret")
        {
            auto target =
                merovingian::database::PersistentServerSigningKey{"example.org", "ed25519:a0", "cHVi", 1U, secret};
            auto const replacement = merovingian::database::PersistentServerSigningKey{
                "example.org", "ed25519:b1", "cHVi", 2U, "secretbox:v1:EEEEFFFF"};
            target = replacement;

            THEN("the target holds only the new secret")
            {
                REQUIRE(target.secret_key == replacement.secret_key);
                REQUIRE(target.key_id == "ed25519:b1");
            }
        }

        WHEN("a row is copied")
        {
            auto const original =
                merovingian::database::PersistentServerSigningKey{"example.org", "ed25519:a0", "cHVi", 1U, secret};
            auto const copy = original;

            THEN("both rows carry the secret independently, so the store's vectors still work")
            {
                REQUIRE(copy.secret_key == secret);
                REQUIRE(original.secret_key == secret);
            }
        }

        WHEN("a row is default-constructed")
        {
            auto const empty = merovingian::database::PersistentServerSigningKey{};

            THEN("it carries no secret")
            {
                REQUIRE(empty.secret_key.empty());
                REQUIRE(empty.valid_until_ts == 0U);
            }
        }
    }
}

// AUTH-11 (security-audit-report-2026-09-29.md): the store used to append every
// committed PreparedStatement, bound parameters included, to a vector that
// nothing trimmed. Password hashes and token hashes stayed resident for the life
// of the process. Committed statements are now retained only through an explicit,
// bounded, opt-in capture hook that is disabled by default.
SCENARIO("A store with no capture hook retains no committed statements",
         "[database][persistence][statement-capture][security][auth-11]")
{
    GIVEN("a persistent store whose statement capture was never enabled")
    {
        auto store = merovingian::database::PersistentStore{};

        WHEN("ten thousand transactions commit, some carrying sensitive parameters")
        {
            auto all_committed = true;
            for (auto i = 0; i < 10000; ++i)
            {
                auto const statement = merovingian::database::PreparedStatement{
                    "update_user_password",
                    "UPDATE users SET password_hash = $2 WHERE user_id = $1",
                    {{"@alice:example.org", false}, {"password-hash:v1:" + std::to_string(i), true}}
                };
                all_committed =
                    merovingian::database::commit_persistent_transaction(store, {statement}) && all_committed;
            }

            THEN("every commit succeeded and the retained statement count is zero")
            {
                REQUIRE(all_committed);
                REQUIRE(store.captured_statements.empty());
                REQUIRE(store.captured_statements.size() == 0U);
            }
        }
    }
}

SCENARIO("An administrator TOTP enrolment binds the sealed secret as a sensitive value",
         "[database][persistence][statement-capture][security][g3]")
{
    GIVEN("a persistent store with statement capture enabled")
    {
        auto store = merovingian::database::PersistentStore{};
        merovingian::database::enable_statement_capture(store, 16U);

        WHEN("an enrolment commits a sealed secret")
        {
            auto const committed = merovingian::database::commit_admin_totp_enrolment_with_audit(
                store, {"@admin:example.org", "totp-secretbox:v1:c2VhbGVk", 0U, 1'000U},
                {"admin", "admin.mfa_enrolled", "@admin:example.org", "@admin:example.org", "", 0U});

            THEN("the insert binds the sealed secret as sensitive, so no log of the statement holds it")
            {
                REQUIRE(committed);
                auto const insert =
                    std::ranges::find(store.captured_statements, std::string{"insert_admin_totp_secret"},
                                      &merovingian::database::PreparedStatement::name);
                REQUIRE(insert != store.captured_statements.end());
                REQUIRE(insert->parameters[1].value == "totp-secretbox:v1:c2VhbGVk");
                REQUIRE(insert->parameters[1].sensitive);
                REQUIRE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }
    }
}

SCENARIO("A store with capture enabled retains at most the configured number of recent statements",
         "[database][persistence][statement-capture][security][auth-11]")
{
    GIVEN("a persistent store with statement capture enabled at capacity 16")
    {
        auto store = merovingian::database::PersistentStore{};
        merovingian::database::enable_statement_capture(store, 16U);

        WHEN("ten thousand transactions commit")
        {
            for (auto i = 0; i < 10000; ++i)
            {
                auto const statement = merovingian::database::PreparedStatement{
                    "update_user_password",
                    "UPDATE users SET password_hash = $2 WHERE user_id = $1",
                    {{"@alice:example.org", false}, {"password-hash:v1:" + std::to_string(i), true}}
                };
                REQUIRE(merovingian::database::commit_persistent_transaction(store, {statement}));
            }

            THEN("only the sixteen most recent statements are held, and sensitive values are still redacted")
            {
                REQUIRE(store.captured_statements.size() == 16U);
                REQUIRE(store.captured_statements.back().parameters[1].value == "password-hash:v1:9999");
                REQUIRE(store.captured_statements.front().parameters[1].value == "password-hash:v1:9984");
                REQUIRE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }

        WHEN("a transaction carries a token-shaped parameter that was not marked sensitive")
        {
            auto const leaky = merovingian::database::PreparedStatement{
                "insert_access_token", "INSERT INTO access_tokens VALUES ($1)", {{"token-hash:v4:abc", false}}};
            REQUIRE(merovingian::database::commit_persistent_transaction(store, {leaky}));

            THEN("the redaction check reports the leak")
            {
                REQUIRE_FALSE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }
    }
}

SCENARIO("The statement capture hook is bounded and fails closed when disabled",
         "[database][persistence][statement-capture][security][auth-11]")
{
    GIVEN("a persistent store")
    {
        auto store = merovingian::database::PersistentStore{};

        WHEN("capture is requested with an absurd capacity")
        {
            merovingian::database::enable_statement_capture(store, std::size_t{1U} << 40U);

            THEN("the capacity is clamped to the documented maximum")
            {
                REQUIRE(store.statement_capture_capacity == merovingian::database::max_statement_capture_capacity);
            }
        }

        WHEN("capture is enabled, statements are committed, and capture is then disabled")
        {
            merovingian::database::enable_statement_capture(store, 8U);
            auto const statement = merovingian::database::PreparedStatement{
                "update_user_password",
                "UPDATE users SET password_hash = $2 WHERE user_id = $1",
                {{"@alice:example.org", false}, {"password-hash:v1:1", true}}
            };
            REQUIRE(merovingian::database::commit_persistent_transaction(store, {statement}));
            REQUIRE(store.captured_statements.size() == 1U);
            merovingian::database::enable_statement_capture(store, 0U);

            THEN("the buffer is dropped and later commits are not retained")
            {
                REQUIRE(store.captured_statements.empty());
                REQUIRE(merovingian::database::commit_persistent_transaction(store, {statement}));
                REQUIRE(store.captured_statements.empty());
            }
        }

        WHEN("the redaction check runs on a store whose capture is disabled")
        {
            THEN("it refuses to certify a buffer it never had, rather than passing vacuously")
            {
                REQUIRE_FALSE(merovingian::database::sensitive_values_are_redacted(store));
            }
        }

        WHEN("a store with capture enabled is copied")
        {
            merovingian::database::enable_statement_capture(store, 8U);
            auto const statement = merovingian::database::PreparedStatement{
                "update_user_password",
                "UPDATE users SET password_hash = $2 WHERE user_id = $1",
                {{"@alice:example.org", false}, {"password-hash:v1:1", true}}
            };
            REQUIRE(merovingian::database::commit_persistent_transaction(store, {statement}));
            auto const copy = merovingian::database::PersistentStore{store};

            THEN("the copy keeps the same bounded capture configuration")
            {
                REQUIRE(copy.statement_capture_capacity == 8U);
                REQUIRE(copy.captured_statements.size() == 1U);
            }
        }
    }
}

// AUTH-1 follow-up: the in-memory audit window is a bounded view, so code that
// must not lose old rows (the admin safety-report listing) reads the table.
SCENARIO("Audit rows outlive the in-memory window and are queryable by event-type prefix",
         "[database][persistence][sqlite][audit][auth-1]")
{
    GIVEN("a SQLite store holding earlier reports and then more rows than the window keeps")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        for (auto i = 0; i < 3; ++i)
        {
            REQUIRE(merovingian::database::append_audit_event(store, {"policy", "trust_safety.room.accept_report",
                                                                      "@reporter:example.org", "$e" + std::to_string(i),
                                                                      "spam"}));
        }
        REQUIRE(merovingian::database::append_audit_event(store, {"policy", "trust_safetyX.room", "a", "decoy", "r"}));
        REQUIRE(merovingian::database::append_audit_event(store, {"policy", "TRUST_SAFETY.room", "a", "decoy", "r"}));
        auto const flood = merovingian::database::max_in_memory_audit_events + 76U;
        for (auto i = std::size_t{0U}; i < flood; ++i)
        {
            REQUIRE(merovingian::database::append_audit_event(
                store, {"auth", "login.rejected", "<unknown>", std::to_string(i), "flood"}));
        }

        WHEN("the rows are queried by event-type prefix")
        {
            auto const found = merovingian::database::load_audit_events_by_type_prefix(store, "trust_safety.", 1000U);
            auto const limited = merovingian::database::load_audit_events_by_type_prefix(store, "trust_safety.", 2U);
            auto const wildcard = merovingian::database::load_audit_events_by_type_prefix(store, "%", 1000U);
            auto const none = merovingian::database::load_audit_events_by_type_prefix(store, "trust_safety.", 0U);

            THEN("every earlier report is found newest first, and the prefix is matched literally and exactly")
            {
                REQUIRE(store.audit_log.size() == merovingian::database::max_in_memory_audit_events);
                REQUIRE(std::ranges::none_of(store.audit_log, [](auto const& event) {
                    return event.event_type.starts_with("trust_safety.");
                }));
                REQUIRE(found.size() == 3U);
                REQUIRE(found.front().target == "$e2");
                REQUIRE(found.back().target == "$e0");
                REQUIRE(limited.size() == 2U);
                REQUIRE(limited.front().target == "$e2");
                REQUIRE(wildcard.empty());
                REQUIRE(none.empty());
            }
        }

        WHEN("the store is reopened")
        {
            auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
            REQUIRE(reopened.ok);

            THEN("the hydrated window is the newest rows in insertion order")
            {
                auto const& log = reopened.store.audit_log;
                REQUIRE(log.size() == merovingian::database::max_in_memory_audit_events);
                REQUIRE(log.front().target == "76");
                REQUIRE(log.back().target == std::to_string(flood - 1U));
            }
        }

        std::filesystem::remove(sqlite_path);
    }
}

SCENARIO("Without a database backend the prefix query falls back to the in-memory window, newest first",
         "[database][persistence][audit][auth-1]")
{
    GIVEN("an in-memory store holding interleaved report and other rows")
    {
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::append_audit_event(store, {"policy", "trust_safety.a", "x", "1", "r"}));
        REQUIRE(merovingian::database::append_audit_event(store, {"auth", "auth.login", "x", "2", "r"}));
        REQUIRE(merovingian::database::append_audit_event(store, {"policy", "trust_safety.b", "x", "3", "r"}));

        WHEN("the store is queried by prefix")
        {
            auto const found = merovingian::database::load_audit_events_by_type_prefix(store, "trust_safety.", 1000U);
            auto const limited = merovingian::database::load_audit_events_by_type_prefix(store, "trust_safety.", 1U);

            THEN("matching rows come back newest first and the limit is honoured")
            {
                REQUIRE(found.size() == 2U);
                REQUIRE(found.front().target == "3");
                REQUIRE(found.back().target == "1");
                REQUIRE(limited.size() == 1U);
                REQUIRE(limited.front().target == "3");
            }
        }
    }
}

SCENARIO("The store retains deferred PDUs, one row per event, inside fixed bounds", "[database][deferred_pdu][r03]")
{
    using merovingian::database::DeferredPduUpsert;
    using merovingian::database::PersistentDeferredPdu;

    GIVEN("an empty persistent store")
    {
        auto store = merovingian::database::PersistentStore{};
        auto const make_row = [](std::string event_id, std::string room_id, std::size_t json_bytes = 2U) {
            return PersistentDeferredPdu{
                std::move(event_id), std::move(room_id), "remote.example.org", std::string(json_bytes, 'x'), 1000, 0U};
        };

        WHEN("a PDU is retained, then retained again with a higher attempt count and a later receive time")
        {
            REQUIRE(merovingian::database::upsert_deferred_pdu(store, make_row("$a", "!r:example.org")) ==
                    DeferredPduUpsert::inserted);
            auto again = make_row("$a", "!r:example.org");
            again.attempts = 3U;
            again.received_at_ms = 9999;
            auto const second = merovingian::database::upsert_deferred_pdu(store, again);

            THEN("the second call updates the one row, keeping the first receive time")
            {
                REQUIRE(second == DeferredPduUpsert::updated);
                REQUIRE(store.deferred_pdus.size() == 1U);
                REQUIRE(store.deferred_pdus.front().attempts == 3U);
                REQUIRE(store.deferred_pdus.front().received_at_ms == 1000);
            }
        }

        WHEN("PDUs for two rooms are retained and one is removed")
        {
            REQUIRE(merovingian::database::upsert_deferred_pdu(store, make_row("$a", "!one:example.org")) ==
                    DeferredPduUpsert::inserted);
            REQUIRE(merovingian::database::upsert_deferred_pdu(store, make_row("$b", "!two:example.org")) ==
                    DeferredPduUpsert::inserted);
            auto const removed = merovingian::database::remove_deferred_pdu(store, "$a");
            auto const removed_again = merovingian::database::remove_deferred_pdu(store, "$a");

            THEN("removal reports whether a row existed, and the listings follow")
            {
                REQUIRE(removed);
                REQUIRE_FALSE(removed_again);
                REQUIRE(merovingian::database::list_deferred_pdus(store).size() == 1U);
                REQUIRE(merovingian::database::deferred_pdus_for_room(store, "!one:example.org").empty());
                REQUIRE(merovingian::database::deferred_pdus_for_room(store, "!two:example.org").size() == 1U);
            }
        }

        WHEN("one room already holds the most it may")
        {
            for (auto i = std::size_t{0U}; i < merovingian::database::max_deferred_pdus_per_room; ++i)
            {
                REQUIRE(merovingian::database::upsert_deferred_pdu(
                            store, make_row("$fill" + std::to_string(i), "!full:example.org")) ==
                        DeferredPduUpsert::inserted);
            }
            auto const refused =
                merovingian::database::upsert_deferred_pdu(store, make_row("$extra", "!full:example.org"));
            auto const other_room =
                merovingian::database::upsert_deferred_pdu(store, make_row("$elsewhere", "!free:example.org"));
            auto update = make_row("$fill0", "!full:example.org");
            update.attempts = 2U;
            auto const updated = merovingian::database::upsert_deferred_pdu(store, update);

            THEN("a new PDU for that room is refused, another room is not, and a held PDU can still be updated")
            {
                REQUIRE(refused == DeferredPduUpsert::refused_full);
                REQUIRE(other_room == DeferredPduUpsert::inserted);
                REQUIRE(updated == DeferredPduUpsert::updated);
            }
        }

        WHEN("the store holds the most PDUs it may across many rooms")
        {
            for (auto i = std::size_t{0U}; i < merovingian::database::max_deferred_pdus_total; ++i)
            {
                REQUIRE(merovingian::database::upsert_deferred_pdu(
                            store, make_row("$fill" + std::to_string(i), "!room" + std::to_string(i % 50U) +
                                                                             ":x.org")) == DeferredPduUpsert::inserted);
            }
            auto const refused =
                merovingian::database::upsert_deferred_pdu(store, make_row("$extra", "!brand-new:example.org"));

            THEN("a further PDU is refused")
            {
                REQUIRE(refused == DeferredPduUpsert::refused_full);
                REQUIRE(store.deferred_pdus.size() == merovingian::database::max_deferred_pdus_total);
            }
        }

        WHEN("the retained PDUs already hold the most JSON they may")
        {
            REQUIRE(
                merovingian::database::upsert_deferred_pdu(
                    store, make_row("$big", "!big:example.org", merovingian::database::max_deferred_pdu_json_bytes)) ==
                DeferredPduUpsert::inserted);
            auto const refused =
                merovingian::database::upsert_deferred_pdu(store, make_row("$one", "!big:example.org"));

            THEN("a further PDU is refused however small it is")
            {
                REQUIRE(refused == DeferredPduUpsert::refused_full);
            }
        }
    }
}

// Security audit run-1 (sp02.account-data-unbounded-linear-scan, ADR-0173): the PUT path checks
// the per-user cap and stores the row in one pass over the account-data mirror, under
// runtime.mutex. Only the user's own global types count; a type already held can always be
// updated; a refusal writes nothing and allocates no stream position.
SCENARIO("Global account data is stored within a per-user cap of distinct types",
         "[database][persistence][account-data][security][sp02]")
{
    GIVEN("alice holds two global types and a room tag, and bob holds a global type, with a cap of 2")
    {
        auto store = merovingian::database::PersistentStore{};
        merovingian::database::enable_statement_capture(store, 256U);
        REQUIRE(merovingian::database::store_account_data(store, {"@alice:example.org", "", "m.a", R"({})", 0U}));
        REQUIRE(merovingian::database::store_account_data(store, {"@alice:example.org", "", "m.b", R"({})", 0U}));
        REQUIRE(merovingian::database::store_account_data(
            store, {"@alice:example.org", "!room:example.org", "m.tag", R"({"tags":{}})", 0U}));
        REQUIRE(merovingian::database::store_account_data(store, {"@bob:example.org", "", "m.a", R"({})", 0U}));
        auto const rows_before = store.account_data.size();
        auto const stream_before = store.next_sync_stream_id;

        WHEN("alice stores a third global type")
        {
            auto const outcome = merovingian::database::store_global_account_data_within_cap(
                store, {"@alice:example.org", "", "m.c", R"({})", 0U}, 2U, 1048576U);

            THEN("it is refused as over the cap, and nothing is stored or allocated")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::over_cap);
                REQUIRE(store.account_data.size() == rows_before);
                REQUIRE(store.next_sync_stream_id == stream_before);
            }
        }

        WHEN("alice updates a global type she already holds")
        {
            auto const outcome = merovingian::database::store_global_account_data_within_cap(
                store, {"@alice:example.org", "", "m.b", R"({"updated":true})", 0U}, 2U, 1048576U);

            THEN("it is stored in place, without adding a row")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::stored);
                REQUIRE(store.account_data.size() == rows_before);
                auto const row = std::ranges::find_if(
                    store.account_data, [](merovingian::database::PersistentAccountData const& candidate) {
                        return candidate.user_id == "@alice:example.org" && candidate.room_id.empty() &&
                               candidate.event_type == "m.b";
                    });
                REQUIRE(row != store.account_data.end());
                REQUIRE(row->content_json == R"({"updated":true})");
                REQUIRE(row->stream_id > stream_before);
            }
        }

        WHEN("bob stores a second global type")
        {
            auto const outcome = merovingian::database::store_global_account_data_within_cap(
                store, {"@bob:example.org", "", "m.b", R"({})", 0U}, 2U, 1048576U);

            THEN("alice's rows do not count against him, so it is stored")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::stored);
                REQUIRE(store.account_data.size() == rows_before + 1U);
            }
        }

        WHEN("the row is not a global one, or is malformed")
        {
            auto const room_row = merovingian::database::store_global_account_data_within_cap(
                store, {"@alice:example.org", "!room:example.org", "m.tag", R"({})", 0U}, 2U, 1048576U);
            auto const no_type = merovingian::database::store_global_account_data_within_cap(
                store, {"@alice:example.org", "", "", R"({})", 0U}, 2U, 1048576U);

            THEN("it fails without being stored")
            {
                REQUIRE(room_row == merovingian::database::CappedAccountDataStore::failed);
                REQUIRE(no_type == merovingian::database::CappedAccountDataStore::failed);
                REQUIRE(store.account_data.size() == rows_before);
            }
        }
    }
}

// Conformance audit R10 (ADR-0197): room account data a client sets through
// PUT /user/{userId}/rooms/{roomId}/account_data/{type} is capped per (user, room) the same way.
// Only the user's own types in that one room count.
SCENARIO("Room account data is stored within a per-room cap of distinct types",
         "[database][persistence][account-data][security][r10]")
{
    GIVEN("alice holds two types in one room and one global type, and one type in another room, with a cap of 2")
    {
        auto store = merovingian::database::PersistentStore{};
        merovingian::database::enable_statement_capture(store, 256U);
        REQUIRE(merovingian::database::store_account_data(
            store, {"@alice:example.org", "!a:example.org", "m.a", R"({})", 0U}));
        REQUIRE(merovingian::database::store_account_data(
            store, {"@alice:example.org", "!a:example.org", "m.b", R"({})", 0U}));
        REQUIRE(merovingian::database::store_account_data(store, {"@alice:example.org", "", "m.c", R"({})", 0U}));
        REQUIRE(merovingian::database::store_account_data(
            store, {"@alice:example.org", "!b:example.org", "m.a", R"({})", 0U}));
        auto const rows_before = store.account_data.size();
        auto const stream_before = store.next_sync_stream_id;

        WHEN("alice stores a third type in the full room")
        {
            auto const outcome = merovingian::database::store_room_account_data_within_cap(
                store, {"@alice:example.org", "!a:example.org", "m.c", R"({})", 0U}, 2U, 1048576U);

            THEN("it is refused as over the cap, and nothing is stored or allocated")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::over_cap);
                REQUIRE(store.account_data.size() == rows_before);
                REQUIRE(store.next_sync_stream_id == stream_before);
            }
        }

        WHEN("alice updates a type she already holds in the full room")
        {
            auto const outcome = merovingian::database::store_room_account_data_within_cap(
                store, {"@alice:example.org", "!a:example.org", "m.b", R"({"updated":true})", 0U}, 2U, 1048576U);

            THEN("it is stored in place, without adding a row")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::stored);
                REQUIRE(store.account_data.size() == rows_before);
                auto const row = std::ranges::find_if(
                    store.account_data, [](merovingian::database::PersistentAccountData const& candidate) {
                        return candidate.room_id == "!a:example.org" && candidate.event_type == "m.b";
                    });
                REQUIRE(row != store.account_data.end());
                REQUIRE(row->content_json == R"({"updated":true})");
            }
        }

        WHEN("alice stores a second type in the other room")
        {
            auto const outcome = merovingian::database::store_room_account_data_within_cap(
                store, {"@alice:example.org", "!b:example.org", "m.b", R"({})", 0U}, 2U, 1048576U);

            THEN("the full room and the global row do not count against it, so it is stored")
            {
                REQUIRE(outcome == merovingian::database::CappedAccountDataStore::stored);
                REQUIRE(store.account_data.size() == rows_before + 1U);
            }
        }

        WHEN("the row is a global one, or is malformed")
        {
            auto const global_row = merovingian::database::store_room_account_data_within_cap(
                store, {"@alice:example.org", "", "m.d", R"({})", 0U}, 2U, 1048576U);
            auto const no_type = merovingian::database::store_room_account_data_within_cap(
                store, {"@alice:example.org", "!b:example.org", "", R"({})", 0U}, 2U, 1048576U);

            THEN("it fails without being stored")
            {
                REQUIRE(global_row == merovingian::database::CappedAccountDataStore::failed);
                REQUIRE(no_type == merovingian::database::CappedAccountDataStore::failed);
                REQUIRE(store.account_data.size() == rows_before);
            }
        }
    }
}

// Spec (client-server-api.md, "Transaction identifiers"): a transaction ID is scoped to a device and an
// endpoint, so another device of the same user that reuses an ID is making a new request (F-52, ADR-0380).
SCENARIO("A client transaction record is scoped to the device that made the request",
         "[database][persistence][client-txn][run2][f52]")
{
    GIVEN("a store holding alice's room send txn-1 from her device PHONE")
    {
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "!room:example.org", "m.room.message", "txn-1", "$phone", "PHONE"}));

        WHEN("her device LAPTOP looks up and then records the same transaction ID")
        {
            auto const before = merovingian::database::find_client_txn_event_id(
                store, "@alice:example.org", "LAPTOP", "!room:example.org", "m.room.message", "txn-1");
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room:example.org", "m.room.message", "txn-1", "$laptop", "LAPTOP"}));

            THEN("it was not a retransmission, and each device finds its own record")
            {
                REQUIRE_FALSE(before.has_value());
                REQUIRE(store.client_txn_ids.size() == 2U);
                REQUIRE(store.client_txn_indexed_rows == store.client_txn_ids.size());
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "PHONE", "!room:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$phone"});
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "LAPTOP", "!room:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$laptop"});
            }
        }

        WHEN("the same device records the transaction ID again")
        {
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room:example.org", "m.room.message", "txn-1", "$again", "PHONE"}));

            THEN("it is a retransmission: the first record stays and no row is added")
            {
                REQUIRE(store.client_txn_ids.size() == 1U);
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "PHONE", "!room:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$phone"});
            }
        }

        WHEN("a request with no device (an appservice token without one) uses the same transaction ID")
        {
            auto const before = merovingian::database::find_client_txn_event_id(
                store, "@alice:example.org", "", "!room:example.org", "m.room.message", "txn-1");
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room:example.org", "m.room.message", "txn-1", "$nodevice", ""}));
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "!room:example.org", "m.room.message", "txn-1", "$nodevice2", ""}));

            THEN("the empty device is a scope of its own, deterministically")
            {
                REQUIRE_FALSE(before.has_value());
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "", "!room:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$nodevice"});
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            store, "@alice:example.org", "PHONE", "!room:example.org", "m.room.message", "txn-1") ==
                        std::optional<std::string>{"$phone"});
            }
        }
    }

    GIVEN("a store holding a to-device transaction of alice's device PHONE")
    {
        auto store = merovingian::database::PersistentStore{};
        REQUIRE(merovingian::database::enqueue_to_device_messages_with_client_txn(
            store, {}, {"@alice:example.org", "", "m.room_key", "txn-1", "", "PHONE"}));

        WHEN("her device LAPTOP records the same to-device transaction ID")
        {
            REQUIRE(merovingian::database::enqueue_to_device_messages_with_client_txn(
                store, {}, {"@alice:example.org", "", "m.room_key", "txn-1", "", "LAPTOP"}));

            THEN("both are recorded, and a repeat from PHONE is still recognised")
            {
                REQUIRE(store.client_txn_ids.size() == 2U);
                REQUIRE(merovingian::database::find_client_txn_event_id(store, "@alice:example.org", "LAPTOP", "",
                                                                        "m.room_key", "txn-1")
                            .has_value());
                REQUIRE(merovingian::database::enqueue_to_device_messages_with_client_txn(
                    store, {}, {"@alice:example.org", "", "m.room_key", "txn-1", "", "PHONE"}));
                REQUIRE(store.client_txn_ids.size() == 2U);
            }
        }
    }
}

// F-54, ADR-0381: to-device transaction records are kept for 7 days; room-send records are not aged out.
SCENARIO("Old to-device transaction records are pruned from the database and the mirror, and room sends are kept",
         "[database][persistence][client-txn][run2][f54]")
{
    GIVEN("a SQLite store holding an old and a recent to-device record and an old room send, in that order")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "", "m.room_key", "old-todevice", "", "PHONE", 1000U}));
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "!room:example.org", "m.room.message", "old-send", "$sent", "PHONE", 1000U}));
        REQUIRE(merovingian::database::store_client_txn(
            store, {"@alice:example.org", "", "m.room_key", "new-todevice", "", "PHONE", 9000U}));

        WHEN("the records made before 5000 are pruned")
        {
            auto const removed = merovingian::database::prune_to_device_client_txns(store, 5000U);

            THEN("only the old to-device record is gone, and the indexes still find what is left")
            {
                REQUIRE(removed == 1U);
                REQUIRE(store.client_txn_ids.size() == 2U);
                REQUIRE(store.client_txn_indexed_rows == store.client_txn_ids.size());
                REQUIRE_FALSE(merovingian::database::find_client_txn_event_id(store, "@alice:example.org", "PHONE", "",
                                                                              "m.room_key", "old-todevice")
                                  .has_value());
                REQUIRE(merovingian::database::find_client_txn_event_id(store, "@alice:example.org", "PHONE", "",
                                                                        "m.room_key", "new-todevice")
                            .has_value());
                auto const sent = merovingian::database::find_client_txn_by_event_id(store, "$sent");
                REQUIRE(sent != nullptr);
                REQUIRE(sent->txn_id == "old-send");
            }

            THEN("the database agrees after a reopen")
            {
                auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
                REQUIRE(reopened.ok);
                REQUIRE(reopened.store.client_txn_ids.size() == 2U);
                REQUIRE_FALSE(merovingian::database::find_client_txn_event_id(reopened.store, "@alice:example.org",
                                                                              "PHONE", "", "m.room_key", "old-todevice")
                                  .has_value());
                REQUIRE(merovingian::database::find_client_txn_event_id(
                            reopened.store, "@alice:example.org", "PHONE", "!room:example.org", "m.room.message",
                            "old-send") == std::optional<std::string>{"$sent"});
                auto const kept = std::ranges::find_if(reopened.store.client_txn_ids, [](auto const& record) {
                    return record.txn_id == "new-todevice";
                });
                REQUIRE(kept != reopened.store.client_txn_ids.end());
                REQUIRE(kept->created_at_ms == 9000U);
            }
        }

        WHEN("nothing is older than the cutoff")
        {
            auto const removed = merovingian::database::prune_to_device_client_txns(store, 500U);

            THEN("nothing is removed")
            {
                REQUIRE(removed == 0U);
                REQUIRE(store.client_txn_ids.size() == 3U);
            }
        }

        WHEN("a record is stored without a time")
        {
            REQUIRE(merovingian::database::store_client_txn(
                store, {"@alice:example.org", "", "m.room_key", "stamped", "", "PHONE"}));

            THEN("the store stamps it with the current time, so the sweep keeps a fresh record")
            {
                auto const stamped = std::ranges::find_if(store.client_txn_ids, [](auto const& record) {
                    return record.txn_id == "stamped";
                });
                REQUIRE(stamped != store.client_txn_ids.end());
                REQUIRE(stamped->created_at_ms > 0U);
                auto const stamped_at = stamped->created_at_ms;
                REQUIRE(merovingian::database::prune_to_device_client_txns(store, stamped_at) == 2U);
                REQUIRE(merovingian::database::find_client_txn_event_id(store, "@alice:example.org", "PHONE", "",
                                                                        "m.room_key", "stamped")
                            .has_value());
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}

// Spec (client-server-api.md, DELETE /room_keys/version/{version}): deleting a backup deletes "all key data
// related to the backup" (F-60, ADR-0384).
SCENARIO("Deleting a key backup version deletes its sessions in the same transaction and never reissues its number",
         "[database][persistence][key-backup][run2][f60]")
{
    GIVEN("a SQLite store with backup version 1 holding a session")
    {
        auto const sqlite_path = unique_sqlite_path();
        std::filesystem::remove(sqlite_path);
        auto opened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        auto const created =
            merovingian::database::create_key_backup_version(store, "@alice:example.org", R"({"algorithm":"a"})");
        REQUIRE(created == std::optional<std::string>{"1"});
        REQUIRE(merovingian::database::store_key_backup_session(
            store, {"@alice:example.org", "1", "!room:example.org", "session-1", R"({"first_message_index":0})"}));

        WHEN("the version is deleted")
        {
            REQUIRE(merovingian::database::delete_key_backup_version(store, "@alice:example.org", "1"));

            THEN("its sessions are gone from memory and from the database")
            {
                REQUIRE(store.key_backup_versions.empty());
                REQUIRE(store.key_backup_sessions.empty());
                auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
                REQUIRE(reopened.ok);
                REQUIRE(reopened.store.key_backup_versions.empty());
                REQUIRE(reopened.store.key_backup_sessions.empty());
            }

            THEN("the next version gets a new number, also after a restart")
            {
                auto const next = merovingian::database::create_key_backup_version(store, "@alice:example.org",
                                                                                   R"({"algorithm":"b"})");
                REQUIRE(next == std::optional<std::string>{"2"});
                REQUIRE(merovingian::database::delete_key_backup_version(store, "@alice:example.org", "2"));
                auto reopened = merovingian::database::open_sqlite_persistent_store(sqlite_path.string());
                REQUIRE(reopened.ok);
                REQUIRE(merovingian::database::create_key_backup_version(reopened.store, "@alice:example.org",
                                                                         R"({"algorithm":"c"})") ==
                        std::optional<std::string>{"3"});
            }

            THEN("another user's numbering is independent")
            {
                REQUIRE(merovingian::database::create_key_backup_version(
                            store, "@bob:example.org", R"({"algorithm":"a"})") == std::optional<std::string>{"1"});
            }
        }

        WHEN("the version row is deleted behind the store's back")
        {
            // The table's own ON DELETE CASCADE removes the sessions even where the code path does not.
            auto* handle = static_cast<sqlite3*>(nullptr);
            REQUIRE(sqlite3_open(sqlite_path.string().c_str(), &handle) == SQLITE_OK);
            REQUIRE(sqlite3_exec(handle, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr) == SQLITE_OK);
            REQUIRE(sqlite3_exec(handle, "DELETE FROM key_backup_versions WHERE user_id = '@alice:example.org'",
                                 nullptr, nullptr, nullptr) == SQLITE_OK);
            auto remaining = 0;
            REQUIRE(sqlite3_exec(
                        handle, "SELECT COUNT(*) FROM key_backup_sessions",
                        [](void* out, int, char** values, char**) {
                            *static_cast<int*>(out) = std::stoi(values[0]);
                            return 0;
                        },
                        &remaining, nullptr) == SQLITE_OK);
            sqlite3_close(handle);

            THEN("no session is left in the database")
            {
                REQUIRE(remaining == 0);
            }
        }
        std::filesystem::remove(sqlite_path);
    }
}
