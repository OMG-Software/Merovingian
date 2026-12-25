// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Run-3 finding C36 (ADR-0652): an inbound m.receipt EDU is committed in one transaction, and its receipts are
// found and stored through the receipt indexes, so the work under runtime.mutex is bounded by the EDU and not by the
// receipt table. Cost is shown with the store's counters, never time.
//
// Spec: server-server-api.md, "Receipts": the m.receipt EDU carries "data" with "ts" and optional "thread_id" and an
// "event_ids" list per user.

#include "../support/E2eeCapsSupport.hpp"
#include "../support/InboundEduSupport.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/EduType.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;
using merovingian::tests::join_remote_users;

[[nodiscard]] auto deliver(merovingian::homeserver::ClientServerRuntime& runtime, std::string content)
    -> merovingian::federation::EduDispositionResult
{
    return merovingian::tests::deliver_remote_edu(runtime, merovingian::federation::EduType::receipt, "m.receipt",
                                                  std::move(content));
}

[[nodiscard]] auto receipts_for_users(std::string_view room_id, std::size_t users) -> std::string
{
    auto body = "{\"" + std::string{room_id} + R"(":{"m.read":{)";
    for (auto index = std::size_t{0U}; index < users; ++index)
    {
        body += (index == 0U ? "" : ",") + std::string{"\"@u"} + std::to_string(index) +
                R"(:remote.example.org":{"data":{"ts":1},"event_ids":["$ev1"]})";
    }
    return body + "}}}";
}

// One threaded receipt for each of `users` users, each for the event `$ev` in the thread `$t<thread>`.
[[nodiscard]] auto threaded_receipts_for_users(std::string_view room_id, std::size_t users, std::size_t thread)
    -> std::string
{
    auto body = "{\"" + std::string{room_id} + R"(":{"m.read":{)";
    for (auto index = std::size_t{0U}; index < users; ++index)
    {
        body += (index == 0U ? "\"" : ",\"") + merovingian::tests::remote_user_name(index) +
                R"(":{"data":{"ts":1,"thread_id":"$t)" + std::to_string(thread) + R"("},"event_ids":["$ev"]})";
    }
    return body + "}}}";
}

} // namespace

SCENARIO("a receipt EDU is committed in one transaction whatever the receipt table holds",
         "[receipts][c36][federation]")
{
    GIVEN("a room with 100 users of the sending server, and a table already holding 3000 other receipts")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        join_remote_users(runtime, "!busy:example.org", 100U);
        for (auto index = std::size_t{0U}; index < 3000U; ++index)
        {
            auto receipt = db::PersistentReceipt{};
            receipt.room_id = "!far" + std::to_string(index % 30U) + ":example.org";
            receipt.user_id = "@far" + std::to_string(index) + ":other.example";
            receipt.event_id = "$far";
            REQUIRE(db::store_receipt(store, std::move(receipt)));
        }

        WHEN("an EDU carrying 100 receipts is delivered")
        {
            auto const transactions = db::committed_transaction_count(store);
            auto const examined = store.receipt_rows_examined.value();
            auto const result = deliver(runtime, receipts_for_users("!busy:example.org", 100U));

            THEN("all 100 are stored by one commit, and few receipt rows were read")
            {
                REQUIRE(result.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(db::receipts_in_room(store, "!busy:example.org").size() == 100U);
                REQUIRE(db::committed_transaction_count(store) - transactions == 1U);
                REQUIRE(store.receipt_rows_examined.value() - examined <= 400U);
            }
        }

        WHEN("the same EDU is delivered again")
        {
            REQUIRE(deliver(runtime, receipts_for_users("!busy:example.org", 100U)).status ==
                    merovingian::federation::EduDispositionStatus::accepted);
            auto const transactions = db::committed_transaction_count(store);
            REQUIRE(deliver(runtime, receipts_for_users("!busy:example.org", 100U)).status ==
                    merovingian::federation::EduDispositionStatus::accepted);

            THEN("the receipts are replaced, not added, in one commit")
            {
                REQUIRE(db::receipts_in_room(store, "!busy:example.org").size() == 100U);
                REQUIRE(db::committed_transaction_count(store) - transactions == 1U);
            }
        }
    }
}

SCENARIO("a receipt whose thread_id is neither main nor an event ID is dropped alone",
         "[receipts][federation][security]")
{
    GIVEN("a room with four users of the sending server")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        join_remote_users(runtime, "!busy:example.org", 4U);
        auto const receipt = [](std::string_view user, std::string_view thread_id) {
            return "\"@" + std::string{user} + R"(:remote.example.org":{"data":{"ts":1,"thread_id":")" +
                   std::string{thread_id} + R"("},"event_ids":["$ev1"]})";
        };

        WHEN("one EDU carries main, an event ID, a NUL and another string")
        {
            auto const content = std::string{R"({"!busy:example.org":{"m.read":{)"} + receipt("u0", R"(\u0000)") + ',' +
                                 receipt("u1", "not-an-event") + ',' + receipt("u2", "main") + ',' +
                                 receipt("u3", "$root") + "}}}";
            auto const result = deliver(runtime, content);

            THEN("the EDU is accepted and only the two well-formed receipts are stored")
            {
                REQUIRE(result.status == merovingian::federation::EduDispositionStatus::accepted);
                auto const stored = db::receipts_in_room(store, "!busy:example.org");
                REQUIRE(stored.size() == 2U);
                for (auto const& row : stored)
                {
                    REQUIRE((row->thread_id == "main" || row->thread_id == "$root"));
                }
            }
        }
    }
}

// GHSA-whr9-r4hc-cm9g (ADR-0959): the work of an EDU is bounded by its receipts, not by the receipts its users hold.
SCENARIO("a receipt EDU touches only the rows that it adds, replaces or evicts",
         "[receipts][federation][security][adr-0959]")
{
    GIVEN("100 users of the sending server, each holding the most threaded receipts one user may in a room")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const room = std::string{"!busy:example.org"};
        constexpr auto users = std::size_t{100U};
        join_remote_users(runtime, room, users);
        for (auto thread = std::size_t{0U}; thread < db::max_threaded_receipt_rows_per_user_room; ++thread)
        {
            auto batch = std::vector<db::PersistentReceipt>{};
            for (auto user = std::size_t{0U}; user < users; ++user)
            {
                auto receipt = db::PersistentReceipt{};
                receipt.room_id = room;
                receipt.user_id = merovingian::tests::remote_user_name(user);
                receipt.event_id = "$ev";
                receipt.thread_id = "$t" + std::to_string(thread);
                batch.push_back(std::move(receipt));
            }
            auto const stored = db::store_receipts(store, std::move(batch), 0U);
            REQUIRE(stored);
        }
        auto const held = store.receipts.size();
        REQUIRE(held == users * db::max_threaded_receipt_rows_per_user_room);
        // An erase moves the last row into the gap, so the places whose row changed show how many rows an EDU touched.
        auto const position_of_each = [&store] {
            auto keys = std::vector<std::string>{};
            for (auto const& row : store.receipts)
            {
                keys.push_back(row.user_id + row.thread_id);
            }
            return keys;
        };
        auto const before = position_of_each();
        auto const moved_rows = [&] {
            auto const after = position_of_each();
            auto moved = std::size_t{0U};
            for (auto index = std::size_t{0U}; index < std::min(before.size(), after.size()); ++index)
            {
                moved += before[index] == after[index] ? 0U : 1U;
            }
            return moved;
        };
        auto const holds = [&store, &room](std::size_t user, std::string const& thread) {
            auto key = db::PersistentReceipt{};
            key.room_id = room;
            key.user_id = merovingian::tests::remote_user_name(user);
            key.thread_id = thread;
            return db::has_receipt(store, key);
        };

        WHEN("an EDU has a receipt of each user in one more thread")
        {
            auto const commits = db::committed_transaction_count(store);
            auto const examined = store.receipt_rows_examined.value();
            auto const result = deliver(runtime, threaded_receipts_for_users(room, users, 9999U));
            auto const read = store.receipt_rows_examined.value() - examined;

            THEN("all are stored, each evicts its user's oldest one, and no other row is read or moved")
            {
                REQUIRE(result.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(db::committed_transaction_count(store) - commits == 1U);
                REQUIRE(store.receipts.size() == held);
                for (auto user = std::size_t{0U}; user < users; ++user)
                {
                    // Only the oldest one makes room: the next oldest is still there.
                    REQUIRE(holds(user, "$t9999"));
                    REQUIRE_FALSE(holds(user, "$t0"));
                    REQUIRE(holds(user, "$t1"));
                }
                REQUIRE(read <= 4U * users);
                REQUIRE(moved_rows() <= 3U * users);
            }
        }

        WHEN("an EDU moves the receipt that each user has in a thread")
        {
            auto const examined = store.receipt_rows_examined.value();
            auto const result = deliver(runtime, threaded_receipts_for_users(room, users, 5U));
            auto const read = store.receipt_rows_examined.value() - examined;

            THEN("each is replaced where it is, and it is then its user's newest")
            {
                REQUIRE(result.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(moved_rows() == 0U);
                REQUIRE(read <= 4U * users);
                // Six more threads evict the five that are older and then the next one, never the replaced one.
                for (auto thread = std::size_t{1000U}; thread < 1006U; ++thread)
                {
                    REQUIRE(deliver(runtime, threaded_receipts_for_users(room, 1U, thread)).status ==
                            merovingian::federation::EduDispositionStatus::accepted);
                }
                REQUIRE(holds(0U, "$t5"));
                REQUIRE_FALSE(holds(0U, "$t4"));
                REQUIRE_FALSE(holds(0U, "$t6"));
                REQUIRE(holds(0U, "$t7"));
            }
        }
    }
}
