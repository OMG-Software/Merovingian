// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Release-gate audit, resource-exhaustion.dispatch-worker.sixteen-dead-destinations-fill-shared-outbound-queue
// (ADR-0621). A destination's share (ADR-0177) bounds one peer, not the number of peers, so sixteen peers that stop
// answering held the whole queue for weeks and every other peer's transactions were refused. Destinations that are
// failing now hold at most half of the queue between them, and their transactions leave past an age.
//
// ADR-0946, resource-exhaustion.send-to-device.unbounded-remote-destinations: a name nobody had tried yet counted as
// live, so a burst of invented ones still took the whole queue and every thread, for hours. A destination now has to
// have answered the last attempt to use the other half, and those that did go first.

#include "FederationSigningTestSupport.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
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
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <semaphore>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace federation = merovingian::federation;

constexpr auto start_ms = std::uint64_t{1'000'000'000U};
constexpr auto day_ms = std::uint64_t{24U * 60U * 60U * 1000U};
constexpr auto live_peer = std::string_view{"live.example.org"};

// Each a domain of its own, so that the bound of a domain (ADR-0946) does not stand in for the one a case is about.
[[nodiscard]] auto dead_peer(std::size_t index) -> std::string
{
    return "dead" + std::to_string(index) + ".example";
}

[[nodiscard]] auto transaction_for(std::string destination, std::size_t serial) -> federation::OutboundTransaction
{
    auto transaction = federation::OutboundTransaction{};
    transaction.transaction_id = destination + "-" + std::to_string(serial);
    transaction.target = "/_matrix/federation/v1/send/" + transaction.transaction_id;
    transaction.destination = std::move(destination);
    transaction.method = "PUT";
    transaction.origin = "origin.example.org";
    transaction.body = R"({"pdus":[]})";
    return transaction;
}

[[nodiscard]] auto config_with_depth(std::size_t depth) -> federation::DispatchWorkerConfig
{
    auto config = federation::DispatchWorkerConfig{};
    config.origin = "origin.example.org";
    config.key_id = "ed25519:auto";
    config.secret_key = federation::test::secret_key_buffer(federation::test::keypair_from_seed("failing-share-seed"));
    config.max_queue_depth = depth;
    config.max_retries = 1000U;
    return config;
}

// Queue 16 with a destination share of 8, so the failing share is 8: left to itself a destination's share is at least
// 16, and the failing share is never below it.
[[nodiscard]] auto config_with_failing_share_of_eight() -> federation::DispatchWorkerConfig
{
    auto config = config_with_depth(16U);
    config.max_pending_per_destination = 8U;
    return config;
}

// Every peer fails discovery, so nothing reaches the network. The attempts made on each are counted.
struct CountingPeers final
{
    [[nodiscard]] auto resolver() -> federation::DispatchResolver
    {
        return [this](std::string_view server_name) -> std::optional<federation::ServerDiscoveryResult> {
            ++m_attempts[std::string{server_name}];
            m_order.emplace_back(server_name);
            return std::nullopt;
        };
    }

    [[nodiscard]] auto of(std::string_view server_name) const -> std::size_t
    {
        auto const found = m_attempts.find(server_name);
        return found == m_attempts.end() ? 0U : found->second;
    }

    // Every server an attempt was made on, in the order of the attempts.
    [[nodiscard]] auto order() const -> std::vector<std::string> const&
    {
        return m_order;
    }

private:
    std::map<std::string, std::size_t, std::less<>> m_attempts{};
    std::vector<std::string> m_order{};
};

// Queues `each` transactions for `peers` dead destinations and makes each fail once.
auto fill_and_fail(federation::DispatchWorker& worker, std::size_t peers, std::size_t each) -> void
{
    for (auto peer = std::size_t{0U}; peer < peers; ++peer)
    {
        for (auto serial = std::size_t{0U}; serial < each; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for(dead_peer(peer), serial)));
        }
    }
    for (auto peer = std::size_t{0U}; peer < peers; ++peer)
    {
        REQUIRE(worker.run_once());
    }
}

// A store that remembers `names` as destinations whose last attempt succeeded, as a server that has run for a while
// has.
[[nodiscard]] auto store_with_proven(std::initializer_list<std::string> names)
    -> merovingian::database::PersistentStoreOpenResult
{
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    for (auto const& name : names)
    {
        REQUIRE(merovingian::database::store_federation_destination(opened.store, {name, "ok", 0U, start_ms, 0U}));
    }
    return opened;
}

} // namespace

SCENARIO("Sixteen dead destinations leave room in the queue for a live one",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    GIVEN("the production queue with sixteen destinations that answered last time, each at its share, and all failing "
          "now")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = store_with_proven({std::string{live_peer}});
        for (auto peer = std::size_t{0U}; peer < 16U; ++peer)
        {
            REQUIRE(merovingian::database::store_federation_destination(opened.store,
                                                                        {dead_peer(peer), "ok", 0U, start_ms, 0U}));
        }
        auto worker = federation::DispatchWorker{config_with_depth(4096U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        auto accepted = std::vector<std::size_t>(16U, 0U);
        for (auto peer = std::size_t{0U}; peer < 16U; ++peer)
        {
            for (auto serial = std::size_t{0U}; serial < 256U; ++serial)
            {
                accepted[peer] += worker.enqueue(transaction_for(dead_peer(peer), serial)) ? 1U : 0U;
            }
        }
        for (auto peer = std::size_t{0U}; peer < 16U; ++peer)
        {
            REQUIRE(worker.run_once());
        }

        WHEN("the queue is looked at after each has failed once")
        {
            auto const summary = worker.summary();

            THEN("the last one left as many slots free as it took, and together they hold exactly half of the queue")
            {
                auto expected = std::vector<std::size_t>(16U, 256U);
                expected.back() = 128U;
                REQUIRE(accepted == expected);
                REQUIRE(summary.enqueued == 3968U);
                REQUIRE(summary.dropped == 1920U);
                REQUIRE(summary.pending == 2048U);
            }
        }

        WHEN("a live destination is offered a transaction and a dead one another")
        {
            auto const rejected_before = worker.summary().rejected;
            auto const live = worker.enqueue(transaction_for(std::string{live_peer}, 0U));
            auto const dead = worker.enqueue(transaction_for(dead_peer(0U), 999U));

            THEN("the live one is admitted and attempted, and the dead one is refused and counted")
            {
                REQUIRE(live);
                REQUIRE(!dead);
                REQUIRE(worker.summary().rejected == rejected_before + 1U);
                REQUIRE(worker.run_once());
                REQUIRE(peers.of(live_peer) == 1U);
            }
        }
    }

    GIVEN("the production queue, one destination that answered last time, and 4096 names nobody has tried")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = store_with_proven({std::string{live_peer}});
        auto worker = federation::DispatchWorker{config_with_depth(4096U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        auto batch = std::vector<federation::OutboundTransaction>{};
        for (auto name = std::size_t{0U}; name < 4096U; ++name)
        {
            batch.push_back(transaction_for(dead_peer(name), 0U));
        }

        WHEN("all the names are queued at once, and then a transaction for the destination that answers")
        {
            auto const accepted = worker.enqueue_batch(std::move(batch));
            auto const live = worker.enqueue(transaction_for(std::string{live_peer}, 0U));
            REQUIRE(worker.run_once());

            THEN("the names get half of the queue, and the other destination is admitted and goes before them all")
            {
                REQUIRE(static_cast<std::size_t>(std::ranges::count(accepted, true)) == 2048U);
                REQUIRE(live);
                REQUIRE(peers.order() == std::vector<std::string>{std::string{live_peer}});
            }
        }
    }

    GIVEN("names that never answered holding the whole share, past their backoff")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};
        fill_and_fail(worker, 8U, 1U);
        now += std::uint64_t{60U} * 60U * 1000U;

        WHEN("each is offered another transaction")
        {
            auto accepted = std::size_t{0U};
            for (auto peer = std::size_t{0U}; peer < 8U; ++peer)
            {
                accepted += worker.enqueue(transaction_for(dead_peer(peer), 1U)) ? 1U : 0U;
            }

            THEN("none is admitted: the one each has queued is its next try")
            {
                REQUIRE(accepted == 0U);
                REQUIRE(worker.summary().pending == 8U);
            }
        }
    }

    GIVEN("a destination that answered before with six transactions queued, among names that hold the whole share")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = store_with_proven({std::string{live_peer}});
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        for (auto name = std::size_t{0U}; name < 8U; ++name)
        {
            REQUIRE(worker.enqueue(transaction_for(dead_peer(name), 0U)));
        }
        for (auto serial = std::size_t{0U}; serial < 6U; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for(std::string{live_peer}, serial)));
        }

        WHEN("it fails once, and after its backoff the worker takes the next transaction due")
        {
            REQUIRE(worker.run_once());
            auto const live_rows = std::ranges::count_if(opened.store.federation_transactions, [](auto const& row) {
                return row.server_name == live_peer;
            });
            // Well within the 60 s after which the names' turn would come.
            now += std::uint64_t{10U} * 1000U;
            REQUIRE(worker.run_once());

            THEN("it keeps half of the share, the names give up the rest, and its retry goes before their first tries")
            {
                REQUIRE(worker.summary().pending == 8U);
                REQUIRE(live_rows == 4);
                REQUIRE(peers.order() == std::vector<std::string>{std::string{live_peer}, std::string{live_peer}});
            }
        }
    }

    GIVEN("a queue of 64 and three dead destinations that together hold less than half of it")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto worker = federation::DispatchWorker{config_with_depth(64U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};
        fill_and_fail(worker, 3U, 10U);

        WHEN("each has failed once")
        {
            auto const before = worker.summary();
            // One below the failing share of 32, then at it.
            auto const up_to_share = worker.enqueue(transaction_for(dead_peer(0U), 100U)) &&
                                     worker.enqueue(transaction_for(dead_peer(1U), 100U));
            auto const past_share = worker.enqueue(transaction_for(dead_peer(2U), 100U));

            THEN("nothing is dropped, and they are admitted up to the failing share and no further")
            {
                REQUIRE(before.dropped == 0U);
                REQUIRE(before.pending == 30U);
                REQUIRE(up_to_share);
                REQUIRE(!past_share);
                REQUIRE(worker.summary().pending == 32U);
            }
        }
    }

    GIVEN("the failing share spent, and a destination that answered before and has nothing queued, failing until now")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        REQUIRE(merovingian::database::store_federation_destination(
            opened.store, {std::string{live_peer}, "backoff", start_ms + 1000U, start_ms - 1000U, 3U}));
        // These answered before as well, and none holds more than one: others would have to make room.
        for (auto peer = std::size_t{0U}; peer < 8U; ++peer)
        {
            REQUIRE(merovingian::database::store_federation_destination(opened.store,
                                                                        {dead_peer(peer), "ok", 0U, start_ms, 0U}));
        }
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        fill_and_fail(worker, 8U, 1U);
        REQUIRE(!worker.enqueue(transaction_for(std::string{live_peer}, 0U)));

        WHEN("it is offered two transactions after its backoff")
        {
            now = start_ms + 1000U;
            auto const admitted = worker.enqueue(transaction_for(std::string{live_peer}, 1U));
            auto const second = worker.enqueue(transaction_for(std::string{live_peer}, 2U));

            THEN("one is admitted, because only a try can show that it has recovered")
            {
                REQUIRE(admitted);
                REQUIRE(!second);
                REQUIRE(worker.summary().pending == 9U);
            }
        }
    }
}

// The attempts of dead names take up to 40 s each. On four threads they left none for anybody else.
SCENARIO("Destinations that never answered cannot hold every delivery thread",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    GIVEN("a worker with four threads, four names whose attempts stall, and one destination that answered last time")
    {
        auto stalled = std::counting_semaphore<16>{0};
        auto release = std::counting_semaphore<64>{0};
        auto live_tried = std::counting_semaphore<16>{0};
        auto client = merovingian::http::OutboundClient{};
        auto opened = store_with_proven({std::string{live_peer}});
        auto config = config_with_depth(64U);
        config.delivery_threads = 4U;
        auto worker = federation::DispatchWorker{
            std::move(config),
            client,
            [&](std::string_view server_name) -> std::optional<federation::ServerDiscoveryResult> {
                if (server_name == live_peer)
                {
                    live_tried.release();
                    return std::nullopt;
                }
                stalled.release();
                std::ignore = release.try_acquire_for(std::chrono::seconds{30});
                return std::nullopt;
            },
            {},
            {},
            &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        for (auto name = std::size_t{0U}; name < 4U; ++name)
        {
            REQUIRE(worker.enqueue(transaction_for(dead_peer(name), 0U)));
        }
        worker.start();
        auto three_stalled = true;
        for (auto attempt = 0; attempt < 3; ++attempt)
        {
            three_stalled = stalled.try_acquire_for(std::chrono::seconds{30}) && three_stalled;
        }

        WHEN("a transaction for the destination that answers is queued while the names hold their threads")
        {
            auto const queued = worker.enqueue(transaction_for(std::string{live_peer}, 0U));
            auto const tried = live_tried.try_acquire_for(std::chrono::seconds{10});
            auto const fourth_stalled = stalled.try_acquire();
            release.release(64);
            worker.request_shutdown();
            worker.join();

            THEN("the thread kept for it delivers it, though a fourth name was waiting first")
            {
                REQUIRE(three_stalled);
                REQUIRE(queued);
                REQUIRE(tried);
                REQUIRE(!fourth_stalled);
            }
        }
    }
}

// ADR-0946. With a strict order of the classes, and the oldest first within each, an attacker's names that were always
// due kept everybody behind them for as long as they liked. Each attempt here stalls for the 40 s it can take, but
// those to the server the case is about, so "how many attempts until its turn" is what its operator would wait for.
SCENARIO("No destination waits behind names that stall for as long as there are any",
         "[federation][dispatch-worker][dispatch-failing-share][dispatch-turns][security]")
{
    // The clock moves only when the worker tries a server, so waits here are simulated and not slept.
    auto now = start_ms;
    // The servers in the order the worker tried them.
    auto order = std::vector<std::string>{};
    auto client = merovingian::http::OutboundClient{};
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    auto& store = opened.store;
    auto const make_worker = [&] {
        auto config = config_with_depth(64U);
        config.max_retries = 32U;
        return federation::DispatchWorker{std::move(config),
                                          client,
                                          [&](std::string_view server_name) {
                                              order.emplace_back(server_name);
                                              // 10 s of discovery and 30 s of attempt: the most one try takes.
                                              now += 40'000U;
                                              return std::optional<federation::ServerDiscoveryResult>{};
                                          },
                                          [&now] {
                                              return now;
                                          },
                                          {},
                                          &store};
    };
    auto const attempts_until = [&order](federation::DispatchWorker& worker, std::string const& server) {
        order.clear();
        while (order.size() < 200U && (order.empty() || order.back() != server) && worker.run_once())
        {
        }
        // 1000 stands for no turn at all, so that every bound below fails for a server that never gets one.
        return order.empty() || order.back() != server ? std::size_t{1000U} : order.size();
    };
    auto const knows = [&store](std::string const& name, std::uint64_t last_success) {
        return merovingian::database::store_federation_destination(store, {name, "ok", 0U, last_success, 0U});
    };

    GIVEN("one domain's 64 names, which all answered once, and a server that answers regularly")
    {
        for (auto index = 0; index < 64; ++index)
        {
            REQUIRE(knows("a" + std::to_string(index) + ".evil.example", start_ms));
        }
        REQUIRE(knows("honest.example", start_ms));
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);

        WHEN("all the names are queued, and then a transaction for the server")
        {
            for (auto index = 0; index < 64; ++index)
            {
                std::ignore = worker.enqueue(transaction_for("a" + std::to_string(index) + ".evil.example", 0U));
            }
            auto const held = worker.summary().pending;
            auto const honest = worker.enqueue(transaction_for("honest.example", 0U));

            THEN("the domain gets half of the queue, and the server its turn after two attempts at most")
            {
                // The names are proven, so it is the bound of their domain that stops them: no more than is still free.
                REQUIRE(held == 32U);
                REQUIRE(honest);
                REQUIRE(attempts_until(worker, "honest.example") <= 3U);
            }
        }
    }

    GIVEN("40 names of as many domains, which all answered once, and a server that answered since")
    {
        for (auto index = 0; index < 40; ++index)
        {
            REQUIRE(knows("a" + std::to_string(index) + ".evil", start_ms - 2U));
        }
        REQUIRE(knows("honest.example", start_ms - 1U));
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        for (auto index = 0; index < 40; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for("a" + std::to_string(index) + ".evil", 0U)));
        }

        WHEN("a transaction for the server is queued behind them")
        {
            REQUIRE(worker.enqueue(transaction_for("honest.example", 0U)));

            THEN("it does not wait for them all")
            {
                // Its later success gives it the turn: once the class has waited 60 s, every other turn of it goes
                // to the destination that answered most recently.
                REQUIRE(attempts_until(worker, "honest.example") <= 6U);
            }
        }
    }

    GIVEN("20 names that answered before and now stall, so that one of them is always due")
    {
        for (auto index = 0; index < 20; ++index)
        {
            REQUIRE(knows("a" + std::to_string(index) + ".evil", start_ms));
        }
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        for (auto index = 0; index < 20; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for("a" + std::to_string(index) + ".evil", 0U)));
        }
        for (auto index = 0; index < 20; ++index)
        {
            REQUIRE(worker.run_once());
        }

        WHEN("a server that was never contacted gets its first transaction")
        {
            REQUIRE(worker.enqueue(transaction_for("new.example", 0U)));

            THEN("its turn comes although they have answered before and it has not")
            {
                // Its class goes after theirs. It gets a turn because a class that has waited 60 s goes first.
                REQUIRE(attempts_until(worker, "new.example") <= 6U);
            }
        }
    }

    GIVEN("30 invented names nobody has tried")
    {
        auto worker = make_worker();
        for (auto index = 0; index < 30; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for("a" + std::to_string(index) + ".evil", 0U)));
        }

        WHEN("a server that was never contacted gets its first transaction")
        {
            REQUIRE(worker.enqueue(transaction_for("new.example", 0U)));

            THEN("it does not wait for them all")
            {
                REQUIRE(attempts_until(worker, "new.example") <= 6U);
            }
        }
    }
}

SCENARIO("Names that had their try in vain give up their place",
         "[federation][dispatch-worker][dispatch-failing-share][dispatch-turns][security]")
{
    auto now = start_ms;
    auto peers = CountingPeers{};
    auto client = merovingian::http::OutboundClient{};
    auto opened = store_with_proven({std::string{live_peer}});
    auto worker = federation::DispatchWorker{config_with_depth(64U),
                                             client,
                                             peers.resolver(),
                                             [&now] {
                                                 return now;
                                             },
                                             {},
                                             &opened.store};
    REQUIRE(worker.replay_pending() == 0U);
    auto const invented = [](std::size_t index) {
        return "a" + std::to_string(index) + ".evil";
    };

    GIVEN("32 invented names that hold the whole share of the unproven, one of which has failed")
    {
        for (auto index = std::size_t{0U}; index < 32U; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for(invented(index), 0U)));
        }
        REQUIRE(worker.run_once());
        auto const failed = peers.order().front();

        WHEN("two servers that were never contacted get a transaction")
        {
            auto const first = worker.enqueue(transaction_for("new.example", 0U));
            auto const second = worker.enqueue(transaction_for("newer.example", 0U));

            THEN("the first takes the place of the name that failed, and the second finds none")
            {
                REQUIRE(first);
                REQUIRE(!second);
                REQUIRE(worker.summary().pending == 32U);
                REQUIRE(std::ranges::none_of(opened.store.federation_transactions, [&failed](auto const& row) {
                    return row.server_name == failed;
                }));
            }
        }

        WHEN("a name that has a place is offered another transaction")
        {
            THEN("nobody makes room for it")
            {
                REQUIRE(!worker.enqueue(transaction_for(invented(31U), 1U)));
                REQUIRE(worker.summary().dropped == 0U);
            }
        }
    }

    GIVEN("a peer that answered before with four transactions, and one domain's 28 names that did too, all failing now")
    {
        for (auto index = std::size_t{0U}; index < 28U; ++index)
        {
            auto const name = "n" + std::to_string(index) + ".evil.example";
            REQUIRE(merovingian::database::store_federation_destination(opened.store, {name, "ok", 0U, 5U, 0U}));
        }
        REQUIRE(merovingian::database::store_federation_destination(opened.store, {"down.example", "ok", 0U, 5U, 0U}));
        auto second = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(second.replay_pending() == 0U);
        for (auto serial = std::size_t{0U}; serial < 4U; ++serial)
        {
            REQUIRE(second.enqueue(transaction_for("down.example", serial)));
        }
        for (auto index = std::size_t{0U}; index < 28U; ++index)
        {
            std::ignore = second.enqueue(transaction_for("n" + std::to_string(index) + ".evil.example", 0U));
        }

        WHEN("all of them have failed once")
        {
            while (second.run_once())
            {
            }

            THEN("the domain with the most names gives up the most, and the peer keeps its four")
            {
                REQUIRE(second.summary().pending == 8U);
                REQUIRE(std::ranges::count_if(opened.store.federation_transactions, [](auto const& row) {
                            return row.server_name == "down.example";
                        }) == 4);
            }
        }
    }
}

// ADR-0946. A domain's bound alone keeps its honest servers out as well: many real ones have a name under a host's or a
// dynamic DNS provider's domain, where an attacker can have any number.
SCENARIO("A server finds a place in a domain that somebody fills with names",
         "[federation][dispatch-worker][dispatch-failing-share][dispatch-turns][security]")
{
    // The clock moves only when the worker tries a server, so waits here are simulated and not slept.
    auto now = start_ms;
    auto client = merovingian::http::OutboundClient{};
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    // The worker reads what it knows of a server from the store, so a test writes a server's past there.
    auto& store = opened.store;
    // Every attempt is noted, so a test can count the turns that others get before a server does.
    // Names under "evil" stall for the 40 s an attempt can take; nobody else is reached either, but that is quick.
    auto order = std::vector<std::string>{};
    auto const make_worker = [&] {
        auto config = config_with_depth(64U);
        config.max_retries = 32U;
        return federation::DispatchWorker{std::move(config),
                                          client,
                                          [&](std::string_view server_name) {
                                              order.emplace_back(server_name);
                                              now += server_name.contains("evil") ? 40'000U : 50U;
                                              return std::optional<federation::ServerDiscoveryResult>{};
                                          },
                                          [&now] {
                                              return now;
                                          },
                                          {},
                                          &store};
    };
    auto const knows = [&store](std::string const& name, std::uint64_t last_success) {
        return merovingian::database::store_federation_destination(store, {name, "ok", 0U, last_success, 0U});
    };
    auto const evil = [](std::size_t index) {
        return "a" + std::to_string(index) + ".evil.shared.example";
    };
    auto const attempts_until = [&order](federation::DispatchWorker& worker, std::string const& server) {
        order.clear();
        while (order.size() < 200U && (order.empty() || order.back() != server) && worker.run_once())
        {
        }
        return order.empty() || order.back() != server ? std::size_t{1000U} : order.size();
    };
    auto const has_place = [&store](std::string const& server) {
        return std::ranges::any_of(store.federation_transactions, [&server](auto const& row) {
            return row.server_name == server;
        });
    };

    GIVEN("invented names of one domain that hold all it may have of the unproven share")
    {
        REQUIRE(knows("other.example", start_ms));
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        REQUIRE(worker.enqueue(transaction_for("elsewhere.example", 0U)));
        for (auto index = std::size_t{0U}; index < 40U; ++index)
        {
            std::ignore = worker.enqueue(transaction_for(evil(index), 0U));
        }
        // The domain is stopped at 16 slots, although places of the share are still free.
        auto const held = worker.summary().pending;

        WHEN("a server of that domain that was never contacted gets a transaction, and then a second")
        {
            auto const first = worker.enqueue(transaction_for("honest.shared.example", 0U));
            // Room is made only for a destination that holds nothing, so the second gets none.
            auto const second = worker.enqueue(transaction_for("honest.shared.example", 1U));

            THEN("the first takes a place of its own domain, not of another, and the second gets none")
            {
                REQUIRE(first);
                REQUIRE(!second);
                REQUIRE(worker.summary().pending == held);
                REQUIRE(has_place("elsewhere.example"));
                REQUIRE(attempts_until(worker, "honest.shared.example") <= 8U);
            }
        }
    }

    GIVEN("names of one domain that answer now and then, and a server there that answered since, both proven")
    {
        for (auto index = std::size_t{0U}; index < 40U; ++index)
        {
            REQUIRE(knows(evil(index), start_ms - 100U + index));
        }
        REQUIRE(knows("honest.shared.example", start_ms));
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        for (auto index = std::size_t{0U}; index < 40U; ++index)
        {
            std::ignore = worker.enqueue(transaction_for(evil(index), 0U));
        }

        WHEN("the server gets a transaction while they are all proven, again once one stalled, and the names twenty "
             "more")
        {
            // All forty are proven here, and what was accepted for a proven server is not given to another.
            auto const too_early = worker.enqueue(transaction_for("honest.shared.example", 0U));
            // The name that now fails is no longer proven, so its place can be given.
            REQUIRE(worker.run_once());
            auto const honest = worker.enqueue(transaction_for("honest.shared.example", 1U));
            for (auto index = std::size_t{0U}; index < 20U; ++index)
            {
                std::ignore = worker.enqueue(transaction_for(evil(index), 1U));
            }

            THEN("it gets the place of the one that stalled, keeps it, and does not wait for them all")
            {
                REQUIRE(!too_early);
                REQUIRE(honest);
                REQUIRE(has_place("honest.shared.example"));
                REQUIRE(attempts_until(worker, "honest.shared.example") <= 8U);
            }
        }
    }

    GIVEN("two servers of a domain, one with four transactions queued and one with sixteen, which hold all it may have")
    {
        for (auto const* name : {"few.shared.example", "many.shared.example"})
        {
            REQUIRE(knows(name, start_ms - 1U));
        }
        // Of 40 slots the two hold 20, as many as are free, which is the bound of their domain.
        auto config = config_with_depth(40U);
        auto worker = federation::DispatchWorker{std::move(config),
                                                 client,
                                                 {},
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &store};
        REQUIRE(worker.replay_pending() == 0U);
        for (auto serial = std::size_t{0U}; serial < 4U; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for("few.shared.example", serial)));
        }
        for (auto serial = std::size_t{0U}; serial < 16U; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for("many.shared.example", serial)));
        }

        WHEN("a third server there gets a transaction")
        {
            auto const third = worker.enqueue(transaction_for("third.shared.example", 0U));

            THEN("it is refused, because both answered last time and keep what was accepted for them")
            {
                REQUIRE(!third);
                REQUIRE(worker.summary().pending == 20U);
                REQUIRE(worker.summary().dropped == 0U);
            }
        }
    }

    GIVEN("one address with many ports, each a server name, that hold all their network may have")
    {
        auto worker = make_worker();
        for (auto port = std::size_t{0U}; port < 40U; ++port)
        {
            // A port makes another server name, but not another network.
            std::ignore = worker.enqueue(transaction_for("203.0.113.5:" + std::to_string(1000U + port), 0U));
        }
        auto const held = worker.summary().pending;

        WHEN("servers at an address of another network and of the same one get a transaction")
        {
            auto const other_network = worker.enqueue(transaction_for("198.51.100.7", 0U));
            auto const after_other = worker.summary().pending;
            auto const same_network = worker.enqueue(transaction_for("203.0.113.77", 0U));

            THEN("the one gets a free place, and the other one of its network's")
            {
                REQUIRE(held == 16U);
                REQUIRE(other_network);
                REQUIRE(after_other == held + 1U);
                REQUIRE(same_network);
                REQUIRE(worker.summary().pending == held + 1U);
            }
        }
    }
}

// ADR-0924 rests on this: a limit for one request does not stop a user who sends many of them.
SCENARIO("Sixteen requests to servers that never answer leave the queue to the others",
         "[federation][dispatch-worker][dispatch-failing-share][dispatch-turns][security]")
{
    // Together they ask for 4096 places, which is every place of the production queue.
    constexpr auto requests = std::size_t{16U};
    constexpr auto servers_each = std::size_t{256U};
    // The clock moves only when the worker tries a server, so waits here are simulated and not slept.
    auto now = start_ms;
    auto client = merovingian::http::OutboundClient{};
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    for (auto index = std::size_t{0U}; index < 16U; ++index)
    {
        REQUIRE(merovingian::database::store_federation_destination(
            opened.store, {"live" + std::to_string(index) + ".example", "ok", 0U, start_ms, 0U}));
    }
    // Nobody answers. An attempt on an invented name takes the 40 s it can.
    auto order = std::vector<std::string>{};
    auto worker = federation::DispatchWorker{config_with_depth(4096U),
                                             client,
                                             [&](std::string_view server_name) {
                                                 order.emplace_back(server_name);
                                                 now += server_name.starts_with("dead") ? 40'000U : 50U;
                                                 return std::optional<federation::ServerDiscoveryResult>{};
                                             },
                                             [&now] {
                                                 return now;
                                             },
                                             {},
                                             &opened.store};
    REQUIRE(worker.replay_pending() == 0U);
    // One user's requests, each to 256 servers of as many domains, with a try of one of them after each.
    auto const send_requests = [&](std::string const& body) {
        for (auto request = std::size_t{0U}; request < requests; ++request)
        {
            auto batch = std::vector<federation::OutboundTransaction>{};
            for (auto server = std::size_t{0U}; server < servers_each; ++server)
            {
                batch.push_back(transaction_for(dead_peer(request * servers_each + server), 0U));
                batch.back().body = body;
            }
            std::ignore = worker.enqueue_batch(std::move(batch));
            REQUIRE(worker.run_once());
        }
    };
    auto const attempts_until = [&](std::string const& server) {
        order.clear();
        while (order.size() < 200U && (order.empty() || order.back() != server) && worker.run_once())
        {
        }
        return order.empty() || order.back() != server ? std::size_t{1000U} : order.size();
    };

    GIVEN("the production queue after sixteen requests with small messages")
    {
        send_requests(R"({"edus":[],"pdus":[]})");
        auto const held = worker.summary().pending;

        WHEN("a server that was never contacted gets its first transaction")
        {
            auto const accepted = worker.enqueue(transaction_for("new.example", 0U));

            THEN("it has a place and does not wait for them all")
            {
                REQUIRE(accepted);
                REQUIRE(attempts_until("new.example") <= 8U);
            }
        }

        WHEN("sixteen servers that answered last time get 100 transactions each")
        {
            auto accepted = std::size_t{0U};
            for (auto serial = std::size_t{0U}; serial < 100U; ++serial)
            {
                for (auto index = std::size_t{0U}; index < 16U; ++index)
                {
                    accepted +=
                        worker.enqueue(transaction_for("live" + std::to_string(index) + ".example", serial)) ? 1U : 0U;
                }
            }

            THEN("the requests hold half of the queue, and the servers get their places and go first")
            {
                REQUIRE(held <= 2048U);
                REQUIRE(held > 2000U);
                REQUIRE(accepted == 1600U);
                REQUIRE(attempts_until("live15.example") <= 17U);
            }
        }
    }

    GIVEN("the production queue after sixteen requests with messages of 100 KB")
    {
        send_requests(R"({"edus":[],"pad":")" + std::string(std::size_t{100U} * 1024U, 'x') + R"(","pdus":[]})");

        WHEN("the bodies they left in the queue are added up, and a server that answered last time gets a transaction")
        {
            auto bytes = std::size_t{0U};
            for (auto const& row : opened.store.federation_transactions)
            {
                bytes += row.body.size();
            }

            THEN("they are no more than half of the 128 MiB the queue may hold, and the server is admitted")
            {
                // A body takes a slot for each 32 KiB it starts, so 2048 slots hold 64 MiB at most, whatever its size.
                REQUIRE(bytes > 0U);
                REQUIRE(bytes <= 64U * 1024U * 1024U);
                REQUIRE(worker.enqueue(transaction_for("live0.example", 0U)));
            }
        }
    }
}

// ADR-0946. Names of many domains that nobody has tried yet give no place to a server by the other rules.
SCENARIO("A domain that holds nothing takes one place from a domain that holds several",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    constexpr auto attacker_domains = std::size_t{200U};
    constexpr auto share = std::size_t{256U};

    GIVEN("invented names of 200 domains that fill the unproven share, and a failing server that answered before")
    {
        auto now = start_ms;
        auto client = merovingian::http::OutboundClient{};
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        REQUIRE(merovingian::database::store_federation_destination(
            opened.store, {"down.example", "backoff", start_ms + day_ms, start_ms - 1U, 3U}));
        auto worker = federation::DispatchWorker{config_with_depth(2U * share),
                                                 client,
                                                 {},
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        for (auto serial = std::size_t{0U}; serial < 4U; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for("down.example", serial)));
        }
        for (auto name = std::size_t{0U}; name < 3U * attacker_domains; ++name)
        {
            std::ignore = worker.enqueue(transaction_for(
                "n" + std::to_string(name) + ".evil" + std::to_string(name % attacker_domains) + ".example", 0U));
        }
        REQUIRE(worker.summary().pending == share);

        WHEN("one server after another that was never contacted, each of its own domain, gets a transaction")
        {
            auto accepted = std::vector<bool>{};
            for (auto index = std::size_t{0U}; index < 100U; ++index)
            {
                accepted.push_back(worker.enqueue(transaction_for("new" + std::to_string(index) + ".example", 0U)));
            }
            auto held = std::map<std::string, std::size_t>{};
            for (auto const& row : opened.store.federation_transactions)
            {
                auto const invented = row.server_name.contains(".evil");
                ++held[invented ? row.server_name.substr(row.server_name.find('.') + 1U) : row.server_name];
            }

            THEN("each gets one while a domain holds two, no domain loses its last, and the share does not grow")
            {
                constexpr auto surplus = share - 4U - attacker_domains;
                REQUIRE(static_cast<std::size_t>(std::ranges::count(accepted, true)) == surplus);
                REQUIRE(std::ranges::is_partitioned(accepted, std::identity{}));
                REQUIRE(worker.summary().pending == share);
                REQUIRE(held.at("down.example") == 4U);
                REQUIRE(held.size() == attacker_domains + surplus + 1U);
            }
        }
    }

    GIVEN("sixteen domains that hold one transaction of two slots each and so the whole share")
    {
        auto now = start_ms;
        auto client = merovingian::http::OutboundClient{};
        auto config = config_with_depth(64U);
        auto worker = federation::DispatchWorker{std::move(config),
                                                 client,
                                                 {},
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};
        auto const of_two_slots = [](std::string const& destination) {
            auto transaction = transaction_for(destination, 0U);
            transaction.body = R"({"pad":")" + std::string(federation::dispatch_slot_body_bytes, 'x') + R"("})";
            return transaction;
        };
        for (auto peer = std::size_t{0U}; peer < 16U; ++peer)
        {
            REQUIRE(worker.enqueue(of_two_slots(dead_peer(peer))));
        }

        WHEN("servers of other domains get a transaction as large, and then one of a single slot")
        {
            auto const as_large = worker.enqueue(of_two_slots("new1.example"));
            auto const dropped = worker.summary().dropped;
            auto const smaller = worker.enqueue(transaction_for("new2.example", 0U));

            THEN("only the smaller one finds room, or new domains could push each other's transactions out for ever")
            {
                REQUIRE(!as_large);
                REQUIRE(dropped == 0U);
                REQUIRE(smaller);
                REQUIRE(worker.summary().dropped == 1U);
            }
        }
    }
}

// ADR-0948. Whoever can invent names under a server's domain could otherwise have deleted what waits for that server.
SCENARIO("What was accepted for a server that answers is not given to another",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    auto now = start_ms;
    auto client = merovingian::http::OutboundClient{};
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    auto const knows = [&opened](std::string const& name) {
        return merovingian::database::store_federation_destination(opened.store, {name, "ok", 0U, start_ms, 0U});
    };
    auto const make_worker = [&](std::size_t depth) {
        return federation::DispatchWorker{config_with_depth(depth),
                                          client,
                                          {},
                                          [&now] {
                                              return now;
                                          },
                                          {},
                                          &opened.store};
    };
    auto const rows_of = [&opened](std::string_view server) {
        return std::ranges::count_if(opened.store.federation_transactions, [server](auto const& row) {
            return row.server_name == server;
        });
    };

    GIVEN("a full queue and a full unproven share, with 150 transactions for a server that answered last time")
    {
        auto honest = std::vector<federation::OutboundTransaction>{};
        REQUIRE(knows("big.example"));
        for (auto serial = std::size_t{0U}; serial < 150U; ++serial)
        {
            honest.push_back(transaction_for("big.example", serial));
        }
        for (auto index = std::size_t{0U}; index < 2048U - 150U; ++index)
        {
            auto const name = "live" + std::to_string(index) + ".example";
            REQUIRE(knows(name));
            honest.push_back(transaction_for(name, 0U));
        }
        auto worker = make_worker(4096U);
        REQUIRE(worker.replay_pending() == 0U);
        auto const honest_accepted = worker.enqueue_batch(std::move(honest));
        REQUIRE(std::ranges::count(honest_accepted, true) == 2048);
        auto invented = std::vector<federation::OutboundTransaction>{};
        for (auto index = std::size_t{0U}; index < 2048U; ++index)
        {
            invented.push_back(
                transaction_for("n" + std::to_string(index) + ".evil" + std::to_string(index % 100U) + ".example", 0U));
        }
        auto const invented_accepted = worker.enqueue_batch(std::move(invented));
        REQUIRE(std::ranges::count(invented_accepted, true) == 2048);

        WHEN("300 invented names under the server's domain get a transaction, one by one")
        {
            auto accepted = std::size_t{0U};
            for (auto index = std::size_t{0U}; index < 300U; ++index)
            {
                // Each finds its domain at its bound. Such a domain gives only its own, and all it holds is proven.
                accepted += worker.enqueue(transaction_for("x" + std::to_string(index) + ".big.example", 0U)) ? 1U : 0U;
            }

            THEN("the server keeps all 150, and nobody else loses anything either")
            {
                REQUIRE(rows_of("big.example") == 150);
                REQUIRE(accepted == 0U);
                REQUIRE(worker.summary().dropped == 0U);
            }
        }
    }

    GIVEN("a domain above its part, with 28 transactions for servers that answer and three for names nobody has tried")
    {
        for (auto const* name : {"one.shared.example", "two.shared.example", "third.shared.example"})
        {
            REQUIRE(knows(name));
        }
        for (auto index = std::size_t{0U}; index < 20U; ++index)
        {
            REQUIRE(knows("live" + std::to_string(index) + ".example"));
        }
        auto worker = make_worker(64U);
        REQUIRE(worker.replay_pending() == 0U);
        for (auto serial = std::size_t{0U}; serial < 14U; ++serial)
        {
            REQUIRE(worker.enqueue(transaction_for("one.shared.example", serial)));
            REQUIRE(worker.enqueue(transaction_for("two.shared.example", serial)));
        }
        for (auto index = std::size_t{0U}; index < 3U; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for("n" + std::to_string(index) + ".shared.example", 0U)));
        }
        for (auto index = std::size_t{0U}; index < 20U; ++index)
        {
            REQUIRE(worker.enqueue(transaction_for("live" + std::to_string(index) + ".example", 0U)));
        }

        WHEN("a third server that answers gets a transaction of four slots, for which the three are not enough room")
        {
            // The domain holds 31 slots and the queue has 13 free, so the domain is far above its bound.
            auto large = transaction_for("third.shared.example", 0U);
            // Three slots of padding and the JSON around it start a fourth: one more than the three names hold.
            large.body = R"({"pad":")" + std::string(3U * federation::dispatch_slot_body_bytes, 'x') + R"("})";
            auto const third = worker.enqueue(std::move(large));

            THEN("it is refused, and the three keep their places")
            {
                REQUIRE(!third);
                REQUIRE(worker.summary().dropped == 0U);
                REQUIRE(worker.summary().pending == 51U);
            }
        }

        WHEN("the third server gets a transaction of one slot")
        {
            auto const third = worker.enqueue(transaction_for("third.shared.example", 0U));

            THEN("it gets the place of one of the three, and the domain holds as much as before")
            {
                REQUIRE(third);
                REQUIRE(worker.summary().dropped == 1U);
                REQUIRE(worker.summary().pending == 51U);
                REQUIRE(rows_of("one.shared.example") == 14);
                REQUIRE(rows_of("two.shared.example") == 14);
            }
        }
    }
}

// ADR-0948. The bound of a domain is what is free of the share, and each transaction it gave raised it by one: a domain
// far above its bound gave about half of what it held for a single newcomer. Nothing brings back a room key lost so.
SCENARIO("A newcomer takes no more from its domain than the place it needs",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    auto now = start_ms;
    auto client = merovingian::http::OutboundClient{};
    auto opened = merovingian::database::open_persistent_store();
    REQUIRE(opened.ok);
    auto const knows = [&opened](std::string const& name, std::uint32_t failures) {
        // Both kinds answered before. One with failures is also in a backoff that ends a day from now.
        return merovingian::database::store_federation_destination(
            opened.store,
            {name, failures == 0U ? "ok" : "backoff", failures == 0U ? 0U : start_ms + day_ms, start_ms, failures});
    };
    auto const rows_of = [&opened](std::string_view server) {
        return std::ranges::count_if(opened.store.federation_transactions, [server](auto const& row) {
            return row.server_name == server;
        });
    };
    auto const make_worker = [&] {
        return federation::DispatchWorker{config_with_depth(4096U),
                                          client,
                                          {},
                                          [&now] {
                                              return now;
                                          },
                                          {},
                                          &opened.store};
    };

    GIVEN("a failing server that answered before with 256 transactions, and the rest of the share held by names of "
          "other domains")
    {
        REQUIRE(knows("matrix.shared.example", 3U));
        REQUIRE(knows("other.shared.example", 0U));
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        auto held = std::vector<federation::OutboundTransaction>{};
        for (auto serial = std::size_t{0U}; serial < 256U; ++serial)
        {
            held.push_back(transaction_for("matrix.shared.example", serial));
        }
        for (auto name = std::size_t{0U}; name < 2048U - 256U; ++name)
        {
            held.push_back(transaction_for(dead_peer(name), 0U));
        }
        auto const held_accepted = worker.enqueue_batch(std::move(held));
        REQUIRE(std::ranges::count(held_accepted, true) == 2048);

        WHEN("one batch names 128 servers of its domain that never answered")
        {
            auto invented = std::vector<federation::OutboundTransaction>{};
            for (auto name = std::size_t{0U}; name < 128U; ++name)
            {
                invented.push_back(transaction_for("n" + std::to_string(name) + ".shared.example", 0U));
            }
            auto const accepted = worker.enqueue_batch(std::move(invented));

            THEN("they are refused, and nothing that was accepted is lost")
            {
                REQUIRE(std::ranges::count(accepted, true) == 0);
                REQUIRE(rows_of("matrix.shared.example") == 256);
                REQUIRE(worker.summary().dropped == 0U);
            }
        }

        WHEN("a server of its domain that answered last time gets a transaction while the queue is full")
        {
            auto live = std::vector<federation::OutboundTransaction>{};
            for (auto index = std::size_t{0U}; index < 2048U; ++index)
            {
                auto const name = "live" + std::to_string(index) + ".example";
                REQUIRE(knows(name, 0U));
                live.push_back(transaction_for(name, 0U));
            }
            // Read with the stored destinations, so by a worker that starts now.
            auto restarted = make_worker();
            REQUIRE(restarted.replay_pending() == 2048U);
            auto const live_accepted = restarted.enqueue_batch(std::move(live));
            // The live ones take the half that was free, so the queue is full.
            REQUIRE(std::ranges::count(live_accepted, true) == 2048);
            auto const accepted = restarted.enqueue(transaction_for("other.shared.example", 0U));

            THEN("the failing one gives up one place for it and no more")
            {
                REQUIRE(accepted);
                REQUIRE(rows_of("matrix.shared.example") == 255);
                REQUIRE(restarted.summary().dropped == 1U);
            }
        }
    }

    GIVEN("a full share with forty names of one domain that never answered, more than its bound is now")
    {
        auto worker = make_worker();
        auto held = std::vector<federation::OutboundTransaction>{};
        for (auto name = std::size_t{0U}; name < 40U; ++name)
        {
            held.push_back(transaction_for("n" + std::to_string(name) + ".shared.example", 0U));
        }
        for (auto name = std::size_t{0U}; name < 2048U - 40U; ++name)
        {
            held.push_back(transaction_for(dead_peer(name), 0U));
        }
        auto const held_accepted = worker.enqueue_batch(std::move(held));
        REQUIRE(std::ranges::count(held_accepted, true) == 2048);

        WHEN("another server there that never answered gets a transaction")
        {
            // With the share full a domain may hold its minimum, 32 slots, so this one is above its bound.
            auto const accepted = worker.enqueue(transaction_for("honest.shared.example", 0U));

            THEN("it gets the place of one of them")
            {
                REQUIRE(accepted);
                REQUIRE(worker.summary().dropped == 1U);
                REQUIRE(worker.summary().pending == 2048U);
            }
        }
    }

    GIVEN("a full share: 1280 slots of five failing servers that answered before, and 768 of names that never did")
    {
        auto held = std::vector<federation::OutboundTransaction>{};
        for (auto server = std::size_t{0U}; server < 5U; ++server)
        {
            auto const name = "down" + std::to_string(server) + ".example";
            REQUIRE(knows(name, 3U));
            for (auto serial = std::size_t{0U}; serial < 256U; ++serial)
            {
                held.push_back(transaction_for(name, serial));
            }
        }
        for (auto name = std::size_t{0U}; name < 768U; ++name)
        {
            held.push_back(transaction_for(dead_peer(name), 0U));
        }
        auto worker = make_worker();
        REQUIRE(worker.replay_pending() == 0U);
        auto const held_accepted = worker.enqueue_batch(std::move(held));
        REQUIRE(std::ranges::count(held_accepted, true) == 2048);

        WHEN("one batch names 400 servers of other domains that never answered")
        {
            auto names = std::vector<federation::OutboundTransaction>{};
            for (auto name = std::size_t{0U}; name < 400U; ++name)
            {
                names.push_back(transaction_for("new" + std::to_string(name) + ".example", 0U));
            }
            auto const accepted = worker.enqueue_batch(std::move(names));

            THEN("the batch's own members count: they get places until both groups hold half of the share")
            {
                // The group that answered before gives one slot for each new name until both hold 1024. After that the
                // other group is not smaller, and each of its domains holds one slot only, which it keeps.
                REQUIRE(std::ranges::count(accepted, true) == 256);
                auto kept = std::ptrdiff_t{0};
                for (auto server = std::size_t{0U}; server < 5U; ++server)
                {
                    kept += rows_of("down" + std::to_string(server) + ".example");
                }
                REQUIRE(kept == 1024);
                REQUIRE(worker.summary().dropped == 256U);
            }
        }
    }
}

SCENARIO("Room is made for those that need it, not for the whole batch",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    GIVEN("a full unproven share of names that failed, and twenty servers that answered last time")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        for (auto index = std::size_t{0U}; index < 20U; ++index)
        {
            REQUIRE(merovingian::database::store_federation_destination(
                opened.store, {"live" + std::to_string(index) + ".example", "ok", 0U, start_ms, 0U}));
        }
        auto worker = federation::DispatchWorker{config_with_depth(64U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        fill_and_fail(worker, 32U, 1U);

        WHEN("one batch holds a transaction for a new server and one for each of the twenty")
        {
            auto batch = std::vector<federation::OutboundTransaction>{};
            batch.push_back(transaction_for("new.example", 0U));
            for (auto index = std::size_t{0U}; index < 20U; ++index)
            {
                batch.push_back(transaction_for("live" + std::to_string(index) + ".example", 0U));
            }
            auto const accepted = worker.enqueue_batch(std::move(batch));

            THEN("all are admitted, and one transaction gave up its place")
            {
                REQUIRE(std::ranges::count(accepted, true) == 21);
                REQUIRE(worker.summary().dropped == 1U);
                REQUIRE(worker.summary().pending == 52U);
            }
        }
    }
}

SCENARIO("A new transaction does not pass an older one of its server that waits for a place",
         "[federation][dispatch-worker][dispatch-failing-share][persistence]")
{
    GIVEN("after a restart, a server that is backing off, whose older transaction waits while others fill the share")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto const store_row = [&opened](std::string const& id, std::string const& name, std::uint64_t stamp,
                                         std::uint64_t next_retry = 0U) {
            return merovingian::database::store_federation_transaction(
                opened.store, {id, name, "PUT", "/_matrix/federation/v1/send/" + id, "origin.example.org",
                               std::to_string(stamp), R"({"pdus":[]})", 0U, next_retry});
        };
        for (auto const* name : {"dead0.example", "dead1.example"})
        {
            REQUIRE(merovingian::database::store_federation_destination(opened.store,
                                                                        {name, "backoff", start_ms + day_ms, 1U, 9U}));
        }
        REQUIRE(merovingian::database::store_federation_destination(
            opened.store, {"peer.example", "backoff", start_ms + 100U, 1U, 1U}));
        for (auto index = std::size_t{0U}; index < 8U; ++index)
        {
            REQUIRE(store_row("a" + std::to_string(index), "dead" + std::to_string(index % 2U) + ".example",
                              start_ms - 100U + index, start_ms + day_ms));
        }
        REQUIRE(store_row("older", "peer.example", start_ms - 50U));
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 8U);

        WHEN("its backoff ends, and a new transaction for it is queued before anybody looks at the old one")
        {
            // Refused, but it makes the worker look at the waiting rows while the server is still backing off.
            REQUIRE(!worker.enqueue(transaction_for("dead0.example", 0U)));
            now += 200U;
            auto const accepted = worker.enqueue(transaction_for("peer.example", 0U));
            auto const pending = worker.summary().pending;
            REQUIRE(worker.run_once());
            auto const first_tried = std::ranges::find_if(opened.store.federation_transactions, [](auto const& row) {
                return row.server_name == "peer.example" && row.retry_count == 1U;
            });

            THEN("the old one gets the place and goes first, and the new one waits in its stead")
            {
                REQUIRE(accepted);
                REQUIRE(pending == 9U);
                REQUIRE(first_tried != opened.store.federation_transactions.end());
                REQUIRE(first_tried->transaction_id == "older");
            }
        }
    }
}

SCENARIO("Rows that wait for a place get it when the queue empties without a delivery",
         "[federation][dispatch-worker][dispatch-failing-share][persistence]")
{
    GIVEN("after a restart, old rows of two failing names that fill the share, and one row for a name nobody tried")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto const store_row = [&opened](std::string const& id, std::string const& name, std::uint64_t retry_at) {
            return merovingian::database::store_federation_transaction(
                opened.store, {id, name, "PUT", "/_matrix/federation/v1/send/" + id, "origin.example.org",
                               std::to_string(start_ms), R"({"pdus":[]})", 0U, retry_at});
        };
        for (auto index = std::size_t{0U}; index < 8U; ++index)
        {
            auto const name = "dead" + std::to_string(index % 2U) + ".test";
            REQUIRE(merovingian::database::store_federation_destination(
                opened.store, {name, "backoff", start_ms + 2U * day_ms, 0U, 9U}));
            REQUIRE(store_row("a" + std::to_string(index), name, start_ms + 2U * day_ms));
        }
        REQUIRE(store_row("b", "untried.example", 0U));
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 8U);

        WHEN("the old rows pass the age limit")
        {
            now += day_ms + std::uint64_t{60U} * 1000U + 1U;
            auto const ran = worker.run_once();

            THEN("the waiting one is tried")
            {
                REQUIRE(ran);
                REQUIRE(peers.order() == std::vector<std::string>{"untried.example"});
            }
        }
    }
}

SCENARIO("One failing destination keeps its own share on a queue too small to divide",
         "[federation][dispatch-worker][dispatch-failing-share]")
{
    GIVEN("a queue of four, all of it held by one destination")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto worker = federation::DispatchWorker{config_with_depth(4U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};

        WHEN("that destination fails")
        {
            fill_and_fail(worker, 1U, 4U);

            THEN("it loses nothing, because the failing share bounds many destinations and not one")
            {
                REQUIRE(worker.summary().dropped == 0U);
                REQUIRE(worker.summary().pending == 4U);
            }
        }
    }
}

SCENARIO("A failing destination's transactions leave past an age and are retried until then",
         "[federation][dispatch-worker][dispatch-failing-share][security]")
{
    GIVEN("a failing destination with three queued transactions and a live one that has not been tried")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto config = config_with_depth(64U);
        auto worker = federation::DispatchWorker{std::move(config),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};
        fill_and_fail(worker, 1U, 3U);

        WHEN("just under a day has passed, driving the worker as time goes by")
        {
            for (auto step = std::uint64_t{0U}; step < 287U; ++step)
            {
                now += 5U * 60U * 1000U;
                std::ignore = worker.run_once();
            }
            now = start_ms + day_ms;
            std::ignore = worker.run_once();

            THEN("nothing has been dropped, and the destination's oldest kept being retried")
            {
                REQUIRE(worker.summary().dropped == 0U);
                REQUIRE(worker.summary().pending == 3U);
                REQUIRE(peers.of(dead_peer(0U)) > 200U);
            }
        }

        WHEN("more than a day has passed")
        {
            now = start_ms + day_ms + 60U * 1000U + 1U;
            std::ignore = worker.run_once();

            THEN("all three are gone")
            {
                REQUIRE(worker.summary().dropped == 3U);
                REQUIRE(worker.summary().pending == 0U);
            }
        }
    }

    GIVEN("a transaction for a destination that has never failed, behind a failing one that is not due")
    {
        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto worker = federation::DispatchWorker{config_with_depth(64U),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {}};
        auto transaction = transaction_for(std::string{live_peer}, 0U);
        // Not due for two days, so the worker does not try it: the destination never fails.
        transaction.next_retry_ts = start_ms + 2U * day_ms;
        REQUIRE(worker.enqueue(std::move(transaction)));

        WHEN("more than a day has passed")
        {
            now = start_ms + day_ms + 60U * 1000U + 1U;
            std::ignore = worker.run_once();

            THEN("it is kept, because only a failing destination's transactions age out")
            {
                REQUIRE(worker.summary().dropped == 0U);
                REQUIRE(worker.summary().pending == 1U);
            }
        }
    }
}

SCENARIO("A restart does not bring the dead destinations' transactions back over the failing share",
         "[federation][dispatch-worker][dispatch-failing-share][persistence][security]")
{
    GIVEN("durable rows for two failing destinations past the failing share, and one for a live destination")
    {
        auto opened = merovingian::database::open_persistent_store();
        REQUIRE(opened.ok);
        auto& store = opened.store;
        auto const row_ts = std::to_string(start_ms);
        for (auto peer = std::size_t{0U}; peer < 2U; ++peer)
        {
            REQUIRE(merovingian::database::store_federation_destination(
                store, {dead_peer(peer), "backoff", start_ms + 1000U, 0U, 5U}));
            for (auto serial = std::size_t{0U}; serial < 10U; ++serial)
            {
                auto const id = dead_peer(peer) + "-" + std::to_string(serial);
                REQUIRE(merovingian::database::store_federation_transaction(
                    store, {id, dead_peer(peer), "PUT", "/_matrix/federation/v1/send/" + id, "origin.example.org",
                            row_ts, R"({"pdus":[]})", 0U, start_ms + 1000U}));
            }
        }
        REQUIRE(merovingian::database::store_federation_destination(store,
                                                                    {std::string{live_peer}, "ok", 0U, start_ms, 0U}));
        REQUIRE(merovingian::database::store_federation_transaction(
            store, {"live-0", std::string{live_peer}, "PUT", "/_matrix/federation/v1/send/live-0", "origin.example.org",
                    row_ts, R"({"pdus":[]})", 0U, 0U}));

        auto now = start_ms;
        auto peers = CountingPeers{};
        auto client = merovingian::http::OutboundClient{};
        auto worker = federation::DispatchWorker{config_with_failing_share_of_eight(),
                                                 client,
                                                 peers.resolver(),
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &store};

        WHEN("the rows are replayed")
        {
            auto const replayed = worker.replay_pending();

            THEN("the failing destinations get the failing share, the live row is queued, and the rest wait")
            {
                REQUIRE(replayed == 9U);
                REQUIRE(worker.summary().pending == 9U);
                REQUIRE(store.federation_transactions.size() == 21U);
            }
        }

        WHEN("the rows are replayed and more than a day passes")
        {
            std::ignore = worker.replay_pending();
            now = start_ms + day_ms + 60U * 1000U + 1U;
            std::ignore = worker.run_once();

            THEN("the failing destinations' rows are gone from the queue, the parked list and the database")
            {
                REQUIRE(worker.summary().dropped == 20U);
                REQUIRE(store.federation_transactions.size() == 1U);
                REQUIRE(store.federation_transactions.front().transaction_id == "live-0");
            }
        }
    }
}
