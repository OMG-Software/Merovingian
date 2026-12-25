// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rows of one `POST /keys/upload`, `POST /keys/claim` or `PUT /sendToDevice` commit together (ADR-0901). Each
// commit waits for the disk while the runtime lock is held, so one commit per row lets one request stop every other
// one. The cost is shown with `committed_transaction_count`, never with time.

#include "../support/RefusedSyncBatch.hpp"
#include "../support/RequireValue.hpp"
#include "../support/SqliteCloser.hpp"
#include "../support/SqliteInsertFault.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/database/OneTimeKeyClaim.hpp"
#include "merovingian/database/PersistentClientTxnRecord.hpp"
#include "merovingian/database/PersistentFallbackKey.hpp"
#include "merovingian/database/PersistentOneTimeKey.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;

constexpr auto alice = "@alice:example.org";
constexpr auto device = "DEVICE";

[[nodiscard]] auto one_time_keys(std::size_t count) -> std::vector<db::PersistentOneTimeKey>
{
    auto keys = std::vector<db::PersistentOneTimeKey>{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        keys.push_back({alice, device, "signed_curve25519:K" + std::to_string(index), R"({"key":"k"})"});
    }
    return keys;
}

[[nodiscard]] auto messages(std::size_t count) -> std::vector<db::PersistentToDeviceMessage>
{
    auto batch = std::vector<db::PersistentToDeviceMessage>{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        batch.push_back({0U, alice, "@bob:example.org", "BOB" + std::to_string(index), "m.test", "{}"});
    }
    return batch;
}

} // namespace

SCENARIO("one key upload is one transaction", "[database][keys][adr-0901]")
{
    GIVEN("a store that holds a fallback key and one of the one-time keys")
    {
        auto opened = db::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(db::store_fallback_key(store, {alice, device, "signed_curve25519:OLD", R"({"key":"old"})"}));
        REQUIRE(db::store_one_time_key(store, {alice, device, "signed_curve25519:K0", R"({"key":"first"})"}));

        WHEN("a hundred one-time keys and two fallback keys of one algorithm are stored together")
        {
            auto const before = db::committed_transaction_count(store);
            auto const stored =
                db::store_uploaded_keys(store, one_time_keys(100U),
                                        {
                                            {alice, device, "signed_curve25519:F1", R"({"key":"f1"})"},
                                            {alice, device, "signed_curve25519:F2", R"({"key":"f2"})"}
            });

            THEN("one transaction wrote them, the known key was replaced and the last fallback key is the only one")
            {
                REQUIRE(stored);
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
                REQUIRE(store.one_time_keys.size() == 100U);
                REQUIRE(store.one_time_keys.front().json == R"({"key":"k"})");
                REQUIRE(store.one_time_key_device_index.in_step(store.one_time_keys.size()));
                REQUIRE(store.fallback_keys.size() == 1U);
                REQUIRE(store.fallback_keys.front().key_id == "signed_curve25519:F2");
            }
        }

        WHEN("one key of a batch has no payload")
        {
            auto keys = one_time_keys(3U);
            keys.back().json.clear();
            auto const before = db::committed_transaction_count(store);
            auto const stored = db::store_uploaded_keys(store, std::move(keys), {});

            THEN("nothing is written")
            {
                REQUIRE(!stored);
                REQUIRE(db::committed_transaction_count(store) == before);
                REQUIRE(store.one_time_keys.size() == 1U);
            }
        }

        WHEN("an upload has no keys")
        {
            auto const before = db::committed_transaction_count(store);

            THEN("it succeeds and writes nothing")
            {
                REQUIRE(db::store_uploaded_keys(store, {}, {}));
                REQUIRE(db::committed_transaction_count(store) == before);
            }
        }
    }
}

SCENARIO("a key upload whose commit fails leaves every earlier key in place", "[database][keys][adr-0901]")
{
    GIVEN("a SQLite store that holds one key of each kind, and a database that refuses one of the new rows")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-key-batch", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(db::store_uploaded_keys(store, one_time_keys(1U),
                                        {
                                            {alice, device, "signed_curve25519:OLD", R"({"key":"old"})"}
        }));

        WHEN("a batch is stored")
        {
            auto stored = true;
            {
                auto const fault = merovingian::tests::SqliteInsertFault{path, "fallback_keys", "refuse_fallback"};
                stored = db::store_uploaded_keys(store, one_time_keys(5U),
                                                 {
                                                     {alice, device, "signed_curve25519:NEW", R"({"key":"new"})"}
                });
            }

            THEN("it is refused as a whole, in memory and in the file")
            {
                REQUIRE(!stored);
                REQUIRE(store.one_time_keys.size() == 1U);
                REQUIRE(store.fallback_keys.front().key_id == "signed_curve25519:OLD");
                opened = {};
                auto const reloaded = db::open_sqlite_persistent_store(path.string());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.one_time_keys.size() == 1U);
                REQUIRE(reloaded.store.fallback_keys.front().key_id == "signed_curve25519:OLD");
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("one key claim request is one transaction and gives no key twice", "[database][keys][adr-0901]")
{
    GIVEN("a SQLite store with three one-time keys of one device")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-key-claim", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;
        REQUIRE(db::store_uploaded_keys(store, one_time_keys(3U), {}));

        WHEN("one request claims from the device twice, and from a device and an algorithm that have none")
        {
            auto const before = db::committed_transaction_count(store);
            auto const claimed = db::claim_one_time_keys(store, {
                                                                    {alice, device,  "signed_curve25519"},
                                                                    {alice, "OTHER", "signed_curve25519"},
                                                                    {alice, device,  "curve25519"       },
                                                                    {alice, device,  ""                 }
            });

            THEN("the answers are in order, two different keys are gone from memory and file, in one transaction")
            {
                auto const& answers = merovingian::tests::require_value(claimed);
                REQUIRE(answers.size() == 4U);
                auto const& first = merovingian::tests::require_value(answers[0]);
                REQUIRE(!answers[1].has_value());
                REQUIRE(!answers[2].has_value());
                auto const& last = merovingian::tests::require_value(answers[3]);
                REQUIRE(first.key_id != last.key_id);
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
                REQUIRE(store.one_time_keys.size() == 1U);
                REQUIRE(store.one_time_key_device_index.in_step(store.one_time_keys.size()));
                auto const left = store.one_time_keys.front().key_id;
                REQUIRE(left != first.key_id);
                REQUIRE(left != last.key_id);

                opened = {};
                auto const reloaded = db::open_sqlite_persistent_store(path.string());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.one_time_keys.size() == 1U);
                REQUIRE(reloaded.store.one_time_keys.front().key_id == left);
            }
        }

        WHEN("the commit of a claim fails")
        {
            auto claimed = std::optional<std::vector<std::optional<db::PersistentOneTimeKey>>>{};
            {
                auto const fault =
                    merovingian::tests::SqliteInsertFault{path, "one_time_keys", "refuse_claim", {}, "DELETE"};
                claimed = db::claim_one_time_keys(
                    store, {
                               {alice, device, "signed_curve25519"},
                               {alice, device, "signed_curve25519"}
                });
            }

            THEN("it says so, and every key is still held")
            {
                REQUIRE(!claimed.has_value());
                REQUIRE(store.one_time_keys.size() == 3U);
            }
        }
        std::filesystem::remove(path);
    }
}

SCENARIO("one send-to-device request is one transaction", "[database][sync][to-device][adr-0901]")
{
    GIVEN("a SQLite store and a message for fifty devices")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-to-device-batch", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto& store = opened.store;

        WHEN("the messages are queued with the client's transaction ID")
        {
            auto const before = db::committed_transaction_count(store);
            auto record = db::PersistentClientTxnRecord{};
            record.user_id = alice;
            record.device_id = device;
            record.event_type = "m.test";
            record.txn_id = "t1";
            REQUIRE(db::enqueue_to_device_messages_with_client_txn(store, messages(50U), record));

            THEN("one transaction wrote them, each has its own position, and the counter does not go back")
            {
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
                auto positions = std::set<std::uint64_t>{};
                for (auto const& message : store.to_device_messages)
                {
                    positions.insert(message.stream_id);
                }
                REQUIRE(positions.size() == 50U);
                auto const newest = store.next_sync_stream_id;
                REQUIRE(*positions.rbegin() == newest);
                // The devices took their messages, so only the watermark still knows the position.
                store.to_device_messages.clear();
                opened = {};
                {
                    auto* raw = static_cast<sqlite3*>(nullptr);
                    REQUIRE(sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK);
                    auto const connection = std::unique_ptr<sqlite3, merovingian::tests::SqliteCloser>{raw};
                    REQUIRE(sqlite3_exec(raw, "DELETE FROM to_device_messages", nullptr, nullptr, nullptr) ==
                            SQLITE_OK);
                }
                auto const reloaded = db::open_sqlite_persistent_store(path.string());
                REQUIRE(reloaded.ok);
                REQUIRE(reloaded.store.next_sync_stream_id >= newest);
            }
        }

        WHEN("the messages of a federation EDU are queued")
        {
            auto const before = db::committed_transaction_count(store);
            REQUIRE(db::enqueue_to_device_messages(store, messages(50U)));

            THEN("one transaction wrote them")
            {
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
                REQUIRE(store.to_device_messages.size() == 50U);
            }
        }
        std::filesystem::remove(path);
    }
}

// ADR-0315: a sync token follows the counter in memory. When a batch was refused and only the batch carried the
// counter, a restart gave the same positions out again, and a client that held one lost the rows filed under it.
SCENARIO("a refused batch does not let a restart give its sync positions out again",
         "[database][sqlite][sync][sync-stream][to-device][adr-0901]")
{
    GIVEN("a SQLite store, and a batch with text that no database can hold")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-refused-batch", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);
        auto const batch = GENERATE(from_range(merovingian::tests::refused_sync_batches()));
        INFO(batch.name);

        WHEN("the batch is refused and the server starts again")
        {
            auto const before = opened.store.next_sync_stream_id;
            REQUIRE(!batch.write(opened.store, std::string(1U, '\0')));
            auto const given_out = opened.store.next_sync_stream_id;
            REQUIRE(given_out > before);
            opened = {};
            auto const reloaded = db::open_sqlite_persistent_store(path.string());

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

        WHEN("the same batch without that text is stored")
        {
            auto const before = db::committed_transaction_count(opened.store);
            REQUIRE(batch.write(opened.store, {}));

            THEN("the counter was written in the transaction of the rows")
            {
                REQUIRE(db::committed_transaction_count(opened.store) - before == 1U);
            }
        }
        std::filesystem::remove(path);
    }

    GIVEN("a SQLite store whose to-device table refuses the rows")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-refused-rows", ".sqlite3");
        auto opened = db::open_sqlite_persistent_store(path.string());
        REQUIRE(opened.ok);

        WHEN("a batch is rolled back by the database and the server starts again")
        {
            {
                auto const fault = merovingian::tests::SqliteInsertFault{path, "to_device_messages", "refuse_rows"};
                REQUIRE(!db::enqueue_to_device_messages(opened.store, messages(10U)));
            }
            auto const given_out = opened.store.next_sync_stream_id;
            opened = {};
            auto reloaded = db::open_sqlite_persistent_store(path.string());
            REQUIRE(reloaded.ok);

            THEN("a client that synced to that position is given a message sent after the start")
            {
                REQUIRE(db::enqueue_to_device_messages(reloaded.store, messages(1U)));
                REQUIRE(db::drain_to_device_messages(reloaded.store, "@bob:example.org", "BOB0", given_out,
                                                     reloaded.store.next_sync_stream_id)
                            .size() == 1U);
            }
        }
        std::filesystem::remove(path);
    }
}
