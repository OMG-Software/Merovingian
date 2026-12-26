// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// P5 (ADR-0441). An event used to commit one federation_transactions row per remote server, each followed by a
// linear search of the queue, and SQLite syncs every commit. The destinations of one event are now enqueued as a
// batch committed in one transaction: durable before anything can be sent, all or none, and still bounded by the
// queue depth and each destination's share of it (ADR-0177).

#include "FederationSigningTestSupport.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/federation/DispatchQueueEntry.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/http/OutboundClient.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace
{

[[nodiscard]] auto batch_transaction(std::string id, std::string destination)
    -> merovingian::federation::OutboundTransaction
{
    auto transaction = merovingian::federation::OutboundTransaction{};
    transaction.transaction_id = std::move(id);
    transaction.destination = std::move(destination);
    transaction.method = "PUT";
    transaction.target = "/_matrix/federation/v1/send/x";
    transaction.origin = "origin.example.org";
    transaction.body = R"({"pdus":[]})";
    return transaction;
}

[[nodiscard]] auto batch_config() -> merovingian::federation::DispatchWorkerConfig
{
    auto config = merovingian::federation::DispatchWorkerConfig{};
    config.origin = "origin.example.org";
    config.key_id = "ed25519:auto";
    config.secret_key = merovingian::federation::test::secret_key_buffer(
        merovingian::federation::test::keypair_from_seed("deterministic-test-token"));
    config.max_queue_depth = 16U;
    config.idle_poll = std::chrono::milliseconds{5};
    return config;
}

[[nodiscard]] auto destinations(std::size_t count) -> std::vector<merovingian::federation::OutboundTransaction>
{
    auto batch = std::vector<merovingian::federation::OutboundTransaction>{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        batch.push_back(batch_transaction("txn-" + std::to_string(index), "server" + std::to_string(index) + ".org"));
    }
    return batch;
}

} // namespace

SCENARIO("a batch of destinations is queued in one durable commit", "[federation][dispatch-worker][batch][p5]")
{
    GIVEN("a worker with a persistent store and an idle queue")
    {
        // A real persistent store, so the rows and committed transactions the batch produces can be
        // counted directly.
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto client = merovingian::http::OutboundClient{};
        // The resolver always finds nothing, so no transaction can be delivered while the test runs: what is
        // counted is only what was queued.
        auto worker = merovingian::federation::DispatchWorker{
            batch_config(),
            client,
            merovingian::federation::DispatchResolver{[](std::string_view) {
                return std::optional<merovingian::federation::ServerDiscoveryResult>{};
            }},
            {},
            {},
            &opened.store};

        WHEN("an event is queued to eight servers at once")
        {
            // The commit count is read before and after, because one shared commit, not eight, is the point of a
            // batch.
            auto const commits_before = merovingian::database::committed_transaction_count(opened.store);
            auto const accepted = worker.enqueue_batch(destinations(8U));

            THEN("every destination is accepted and the rows share one committed transaction")
            {
                REQUIRE(accepted.size() == 8U);
                CHECK(std::ranges::all_of(accepted, [](bool ok) {
                    return ok;
                }));
                CHECK(merovingian::database::committed_transaction_count(opened.store) - commits_before == 1U);
            }
            THEN("each row is on disk before anything could be sent, and the queue counts them")
            {
                CHECK(opened.store.federation_transactions.size() == 8U);
                CHECK(worker.summary().enqueued == 8U);
                CHECK(worker.summary().pending == 8U);
            }
        }

        WHEN("the commit of a batch fails")
        {
            // The next persist fails. A batch has one commit, so that single failure must undo every row of it.
            merovingian::database::force_next_persist_failures(opened.store, 1U);
            auto const accepted = worker.enqueue_batch(destinations(3U));

            THEN("nothing is half queued: no destination is accepted, stored or pending")
            {
                REQUIRE(accepted.size() == 3U);
                CHECK_FALSE(std::ranges::any_of(accepted, [](bool ok) {
                    return ok;
                }));
                CHECK(opened.store.federation_transactions.empty());
                CHECK(worker.summary().pending == 0U);
                CHECK(worker.summary().enqueued == 0U);
            }
        }

        WHEN("a batch holds a malformed transaction beside good ones")
        {
            auto batch = destinations(3U);
            // An empty body makes the middle transaction invalid, while its neighbours stay valid.
            batch[1].body.clear();
            auto const accepted = worker.enqueue_batch(std::move(batch));

            THEN("only the malformed one is refused")
            {
                REQUIRE(accepted.size() == 3U);
                CHECK(accepted[0]);
                CHECK_FALSE(accepted[1]);
                CHECK(accepted[2]);
                CHECK(opened.store.federation_transactions.size() == 2U);
            }
        }

        WHEN("a batch is larger than the room left in the queue")
        {
            // The queue depth is 16 in batch_config, so four of the twenty cannot fit.
            auto const accepted = worker.enqueue_batch(destinations(20U));

            THEN("the queue depth bound still holds, counting the batch's own earlier members")
            {
                auto const taken = static_cast<std::size_t>(std::ranges::count(accepted, true));
                CHECK(taken == 16U);
                CHECK(opened.store.federation_transactions.size() == 16U);
                CHECK(worker.summary().rejected == 4U);
            }
        }
    }

    GIVEN("a worker whose destinations may hold one queued transaction each")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto config = batch_config();
        // One queued transaction per destination, so a second to the same server in one batch must be refused.
        config.max_pending_per_destination = 1U;
        auto client = merovingian::http::OutboundClient{};
        auto worker = merovingian::federation::DispatchWorker{
            std::move(config),
            client,
            merovingian::federation::DispatchResolver{[](std::string_view) {
                return std::optional<merovingian::federation::ServerDiscoveryResult>{};
            }},
            {},
            {},
            &opened.store};

        WHEN("a batch names the same destination twice")
        {
            auto batch = std::vector<merovingian::federation::OutboundTransaction>{};
            // Both transactions in the batch go to one destination. The share has to count the batch's own
            // earlier members, since the second is judged in the same call as the first.
            batch.push_back(batch_transaction("a", "same.org"));
            batch.push_back(batch_transaction("b", "same.org"));
            auto const accepted = worker.enqueue_batch(std::move(batch));

            THEN("the destination's share is enforced inside the batch")
            {
                REQUIRE(accepted.size() == 2U);
                CHECK(accepted[0]);
                CHECK_FALSE(accepted[1]);
                CHECK(opened.store.federation_transactions.size() == 1U);
            }
        }
    }
}

SCENARIO("the body that a batch shares is read once", "[federation][dispatch-worker][batch][adr-0945]")
{
    GIVEN("the queue entry of a leave, marked so that a copy of what was read shows")
    {
        auto const leave = [](std::string const& user) {
            auto transaction = batch_transaction("leave", "server.org");
            transaction.target = "/_matrix/federation/v1/send/x";
            transaction.body = R"({"pdus":[{"type":"m.room.member","room_id":"!r:x.org","state_key":")" + user +
                               R"(","content":{"membership":"leave"}}]})";
            return transaction;
        };
        auto first = merovingian::federation::make_dispatch_queue_entry(leave("@a:x.org"));
        REQUIRE(first.memberships.size() == 1U);
        first.memberships.front().user_id = "@marked:x.org";

        WHEN("an entry with the same body, one with another body and an invite with the same body follow it")
        {
            auto const same = merovingian::federation::make_dispatch_queue_entry(leave("@a:x.org"), &first);
            auto const other = merovingian::federation::make_dispatch_queue_entry(leave("@b:x.org"), &first);
            auto invite = leave("@a:x.org");
            invite.target = "/_matrix/federation/v2/invite/!r:x.org/$e";
            auto const not_a_send = merovingian::federation::make_dispatch_queue_entry(std::move(invite), &first);

            THEN("only the first takes over what was read")
            {
                REQUIRE(same.memberships.size() == 1U);
                CHECK(same.memberships.front().user_id == "@marked:x.org");
                REQUIRE(other.memberships.size() == 1U);
                CHECK(other.memberships.front().user_id == "@b:x.org");
                CHECK(not_a_send.memberships.empty());
            }
        }
    }
}

SCENARIO("a stored federation transaction is found by its ID, replaced in place and deleted",
         "[database][federation][batch][p5]")
{
    GIVEN("a store holding three queued transactions")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        auto const row = [](std::string id, std::string destination, std::uint32_t retries) {
            return merovingian::database::PersistentFederationTransaction{
                std::move(id), std::move(destination), "PUT", "/x", "origin.example.org", "1", "{}", retries, 0U};
        };
        REQUIRE(merovingian::database::store_federation_transaction(store, row("a", "a.org", 0U)));
        REQUIRE(merovingian::database::store_federation_transaction(store, row("b", "b.org", 0U)));
        REQUIRE(merovingian::database::store_federation_transaction(store, row("c", "c.org", 0U)));

        WHEN("a retry count is updated and the first row is deleted")
        {
            REQUIRE(merovingian::database::store_federation_transaction(store, row("b", "b.org", 4U)));
            REQUIRE(merovingian::database::delete_federation_transaction(store, "a"));

            THEN("the update replaced the row, the delete removed only its row, and later lookups still find theirs")
            {
                REQUIRE(store.federation_transactions.size() == 2U);
                REQUIRE(merovingian::database::store_federation_transaction(store, row("c", "c.org", 7U)));
                REQUIRE(store.federation_transactions.size() == 2U);
                auto retries = std::vector<std::uint32_t>{};
                for (auto const& stored : store.federation_transactions)
                {
                    retries.push_back(stored.retry_count);
                }
                CHECK(std::ranges::count(retries, 4U) == 1);
                CHECK(std::ranges::count(retries, 7U) == 1);
            }
        }

        WHEN("a batch holds a malformed row")
        {
            auto bad = row("d", "d.org", 0U);
            bad.body.clear();
            auto batch = std::vector<merovingian::database::PersistentFederationTransaction>{};
            batch.push_back(row("e", "e.org", 0U));
            batch.push_back(std::move(bad));

            THEN("it is refused whole and nothing is added")
            {
                CHECK_FALSE(merovingian::database::store_federation_transactions(store, std::move(batch)));
                CHECK(store.federation_transactions.size() == 3U);
            }
        }
    }
}

// GHSA-vc68-4w8q-825x, ADR-0963. One user's typing, receipts and device changes go to every server of their rooms. They
// used to fill the whole queue, and an event of another user that then found no place was never sent.
SCENARIO("Typing, receipts and device changes leave a quarter of the queue to events and to-device messages",
         "[federation][dispatch-worker][batch][security][adr-0963]")
{
    using namespace merovingian;
    auto const edus_for = [](std::string id, std::string destination) {
        auto transaction = batch_transaction(std::move(id), std::move(destination));
        transaction.body = R"({"edus":[{}],"origin":"origin.example.org","origin_server_ts":1,"pdus":[]})";
        return transaction;
    };
    auto const event_for = [](std::string id, std::string destination) {
        auto transaction = batch_transaction(std::move(id), std::move(destination));
        transaction.body = R"({"edus":[],"origin":"origin.example.org","origin_server_ts":1,"pdus":[{}]})";
        return transaction;
    };

    auto const room_key_for = [](std::string id, std::string destination) {
        auto transaction = batch_transaction(std::move(id), std::move(destination));
        transaction.body = R"({"edus":[{"content":{},"edu_type":"m.direct_to_device"}],"origin":"origin.example.org",)"
                           R"("origin_server_ts":1,"pdus":[]})";
        return transaction;
    };
    // Its content only looks like a to-device message.
    auto const disguised_for = [](std::string id, std::string destination) {
        auto transaction = batch_transaction(std::move(id), std::move(destination));
        transaction.body = R"({"edus":[{"content":{"keys":{"edu_type":"m.direct_to_device"}},)"
                           R"("edu_type":"m.device_list_update"}],"origin":"origin.example.org",)"
                           R"("origin_server_ts":1,"pdus":[]})";
        return transaction;
    };

    GIVEN("a queue of 64 places, and 100 servers that answered last time")
    {
        auto opened = database::open_persistent_store();
        REQUIRE(opened.ok);
        for (auto index = 0; index < 100; ++index)
        {
            REQUIRE(database::store_federation_destination(
                opened.store, {"server" + std::to_string(index) + ".org", "ok", 0U, 1000U, 0U}));
        }
        auto client = http::OutboundClient{};
        auto config = batch_config();
        config.max_queue_depth = 64U;
        config.max_pending_per_destination = 16U;
        auto worker = federation::DispatchWorker{std::move(config),
                                                 client,
                                                 federation::DispatchResolver{[](std::string_view) {
                                                     return std::optional<federation::ServerDiscoveryResult>{};
                                                 }},
                                                 {},
                                                 {},
                                                 &opened.store};

        // The worker learns here which servers answered.
        REQUIRE(worker.replay_pending() == 0U);

        WHEN("one user's EDUs are offered for all of the servers, and then another user's event for twenty")
        {
            auto edus = std::vector<federation::OutboundTransaction>{};
            for (auto index = 0; index < 100; ++index)
            {
                edus.push_back(edus_for("edu-" + std::to_string(index), "server" + std::to_string(index) + ".org"));
            }
            auto events = std::vector<federation::OutboundTransaction>{};
            for (auto index = 0; index < 20; ++index)
            {
                events.push_back(
                    event_for("event-" + std::to_string(index), "server" + std::to_string(99 - index) + ".org"));
            }
            auto const edus_taken = std::ranges::count(worker.enqueue_batch(std::move(edus)), true);
            auto const events_taken = std::ranges::count(worker.enqueue_batch(std::move(events)), true);

            THEN("the EDUs get three quarters of the queue, and the events the rest")
            {
                CHECK(edus_taken == 48);
                CHECK(events_taken == 16);
                CHECK(worker.summary().pending == 64U);
            }
        }

        WHEN("one server is offered more EDUs than its share, and then an event")
        {
            auto taken = 0;
            for (auto index = 0; index < 20; ++index)
            {
                taken += worker.enqueue(edus_for("edu-" + std::to_string(index), "server0.org")) ? 1 : 0;
            }
            auto const event = worker.enqueue(event_for("event", "server0.org"));
            auto const disguised = worker.enqueue(disguised_for("disguised", "server0.org"));
            auto const room_key = worker.enqueue(room_key_for("key", "server0.org"));

            THEN("the EDUs get three quarters of its share, and the event and a room key are taken")
            {
                CHECK(taken == 12);
                CHECK(event);
                CHECK_FALSE(disguised);
                CHECK(room_key);
            }
        }
    }

    // ADR-0621: a destination whose backoff has ended is due a try, and only a try can show that it has recovered.
    GIVEN("a queue of 64 places, 40 servers that failed last time and one more that is due a try")
    {
        auto opened = database::open_persistent_store();
        REQUIRE(opened.ok);
        constexpr auto never = std::uint64_t{4'000'000'000'000U};
        for (auto index = 0; index < 40; ++index)
        {
            REQUIRE(database::store_federation_destination(
                opened.store, {"failing" + std::to_string(index) + ".org", "retry", never, 1000U, 1U}));
        }
        REQUIRE(database::store_federation_destination(opened.store, {"due.org", "retry", 1U, 1000U, 1U}));
        auto client = http::OutboundClient{};
        auto config = batch_config();
        config.max_queue_depth = 64U;
        config.max_pending_per_destination = 16U;
        auto worker = federation::DispatchWorker{std::move(config),
                                                 client,
                                                 federation::DispatchResolver{[](std::string_view) {
                                                     return std::optional<federation::ServerDiscoveryResult>{};
                                                 }},
                                                 {},
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        auto taken = 0;
        for (auto index = 0; index < 40; ++index)
        {
            taken +=
                worker.enqueue(edus_for("edu-" + std::to_string(index), "failing" + std::to_string(index) + ".org"))
                    ? 1
                    : 0;
        }
        REQUIRE(taken == 24);

        WHEN("EDUs are all there is to send to it")
        {
            auto const first = worker.enqueue(edus_for("due-1", "due.org"));
            auto const second = worker.enqueue(edus_for("due-2", "due.org"));

            THEN("one transaction of them is taken, as its try")
            {
                CHECK(first);
                CHECK_FALSE(second);
            }
        }
    }
}
