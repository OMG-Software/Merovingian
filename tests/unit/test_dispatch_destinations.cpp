// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// ADR-0947, resource-exhaustion.dispatch-destinations.records-never-removed-or-bounded. The worker kept a record of
// every name a transaction was ever queued for, in memory and in the database: any text of any length, for ever. A few
// hundred 1 MB names ended the server, and ended it again at every start. A destination is now a valid server name, one
// that never answered is forgotten with its last transaction, the rest are bounded, and the queue is bounded in bytes
// too.

#include "FederationSigningTestSupport.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/http/OutboundClient.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace database = merovingian::database;
namespace federation = merovingian::federation;

constexpr auto start_ms = std::uint64_t{1'000'000'000U};
constexpr auto kib = std::size_t{1024U};

[[nodiscard]] auto transaction_for(std::string id, std::string destination,
                                   std::size_t body_bytes = 11U) -> federation::OutboundTransaction
{
    auto transaction = federation::OutboundTransaction{};
    transaction.target = "/_matrix/federation/v1/send/" + id;
    transaction.transaction_id = std::move(id);
    transaction.destination = std::move(destination);
    transaction.method = "PUT";
    transaction.origin = "origin.example.org";
    transaction.body = std::string(body_bytes, ' ');
    return transaction;
}

[[nodiscard]] auto worker_config() -> federation::DispatchWorkerConfig
{
    auto config = federation::DispatchWorkerConfig{};
    config.origin = "origin.example.org";
    config.key_id = "ed25519:auto";
    config.secret_key = federation::test::secret_key_buffer(federation::test::keypair_from_seed("destinations-seed"));
    config.max_queue_depth = 64U;
    config.max_retries = 2U;
    return config;
}

// A durable queue whose every destination fails discovery, on a clock the test moves.
class UnreachableNetwork final
{
public:
    [[nodiscard]] auto worker(federation::DispatchWorkerConfig config = worker_config()) -> federation::DispatchWorker
    {
        return federation::DispatchWorker{std::move(config),
                                          m_client,
                                          [this](std::string_view server_name) {
                                              m_attempted.emplace_back(server_name);
                                              return std::optional<federation::ServerDiscoveryResult>{};
                                          },
                                          [this] {
                                              return m_now;
                                          },
                                          {},
                                          &m_opened.store};
    }

    [[nodiscard]] auto stored_names() const -> std::vector<std::string>
    {
        auto names = std::vector<std::string>{};
        for (auto const& row : m_opened.store.federation_destinations)
        {
            names.push_back(row.server_name);
        }
        std::ranges::sort(names);
        return names;
    }

    [[nodiscard]] auto opened() -> database::PersistentStoreOpenResult&
    {
        return m_opened;
    }

    // The clock of the worker, which the test moves.
    [[nodiscard]] auto now() -> std::uint64_t&
    {
        return m_now;
    }

    // The servers whose discovery was asked for, in order.
    [[nodiscard]] auto attempted() const -> std::vector<std::string> const&
    {
        return m_attempted;
    }

private:
    database::PersistentStoreOpenResult m_opened{database::open_persistent_store()};
    merovingian::http::OutboundClient m_client{};
    std::uint64_t m_now{start_ms};
    std::vector<std::string> m_attempted{};
};

} // namespace

// Spec: Matrix v1.19 appendices, "Server Name" (hostname [ ":" port ]) and "User Identifiers" (at most 255 bytes with
// the server name). URL: ../../docs/matrix-v1.19-spec/appendices.md#server-name
SCENARIO("A transaction for a destination that is no server name is refused before it is stored",
         "[federation][dispatch-worker][dispatch-destinations][security]")
{
    GIVEN("a worker with a durable queue")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        auto worker = network.worker();

        WHEN("names that cannot be a server's are offered, among them one of 1 MB, beside good ones")
        {
            auto batch = std::vector<federation::OutboundTransaction>{};
            batch.push_back(transaction_for("long", std::string(1024U * kib, 'a')));
            batch.push_back(transaction_for("past-limit", std::string(256U, 'a')));
            batch.push_back(transaction_for("space", "two words.example.org"));
            batch.push_back(transaction_for("slash", "example.org/path"));
            batch.push_back(transaction_for("newline", "example.org\nInjected"));
            batch.push_back(transaction_for("at-limit", std::string(255U, 'a')));
            batch.push_back(transaction_for("port", "example.org:8448"));
            batch.push_back(transaction_for("address", "[2001:db8::1]:8448"));
            auto const accepted = worker.enqueue_batch(std::move(batch));

            THEN("only the server names are queued and stored")
            {
                REQUIRE(accepted == std::vector<bool>{false, false, false, false, false, true, true, true});
                REQUIRE(network.opened().store.federation_transactions.size() == 3U);
            }
        }
    }

    GIVEN("rows an older version stored: a name that is no server name, with a transaction, and a good one")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        auto const bad = std::string(300U, 'a');
        REQUIRE(database::store_federation_destination(network.opened().store, {bad, "backoff", 5000U, 0U, 3U}));
        for (auto const& name : {bad, std::string{"good.example.org"}})
        {
            REQUIRE(database::store_federation_transaction(
                network.opened().store, {name, name, "PUT", "/_matrix/federation/v1/send/x", "origin.example.org",
                                         std::to_string(start_ms), "{}", 0U, 0U}));
        }
        auto worker = network.worker();

        WHEN("they are replayed")
        {
            auto const replayed = worker.replay_pending();

            THEN("the bad name's rows are gone from both tables, and the good one is queued")
            {
                REQUIRE(replayed == 1U);
                REQUIRE(network.stored_names().empty());
                REQUIRE(network.opened().store.federation_transactions.size() == 1U);
                REQUIRE(network.opened().store.federation_transactions.front().server_name == "good.example.org");
            }
        }
    }
}

SCENARIO("A destination that never answered is forgotten with its last transaction",
         "[federation][dispatch-worker][dispatch-destinations][security]")
{
    GIVEN("a destination that never answered and one that did, each with a transaction that fails")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        REQUIRE(database::store_federation_destination(network.opened().store,
                                                       {"real.example.org", "ok", 0U, start_ms - 1000U, 0U}));
        auto worker = network.worker();
        REQUIRE(worker.replay_pending() == 0U);
        REQUIRE(worker.enqueue(transaction_for("a", "real.example.org")));
        REQUIRE(worker.enqueue(transaction_for("b", "invented.example.org")));
        REQUIRE(worker.run_once());
        REQUIRE(worker.run_once());

        WHEN("their transactions are still queued")
        {
            THEN("both are remembered, so both keep their backoff")
            {
                REQUIRE(network.stored_names() == std::vector<std::string>{"invented.example.org", "real.example.org"});
            }
        }

        WHEN("their transactions have used up their tries")
        {
            network.now() += 3'600'000U;
            REQUIRE(worker.run_once());
            REQUIRE(worker.run_once());

            THEN("only the one that answered before is remembered")
            {
                REQUIRE(worker.summary().dropped == 2U);
                REQUIRE(network.stored_names() == std::vector<std::string>{"real.example.org"});
            }
        }

        WHEN("their transactions pass the age limit instead")
        {
            network.now() += std::uint64_t{25U} * 3'600'000U;
            std::ignore = worker.run_once();

            THEN("only the one that answered before is remembered")
            {
                REQUIRE(network.opened().store.federation_transactions.empty());
                REQUIRE(network.stored_names() == std::vector<std::string>{"real.example.org"});
            }
        }
    }

    GIVEN("destinations an older version left behind without a transaction, and one with a transaction that failed")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        auto& store = network.opened().store;
        for (auto index = 0; index < 50; ++index)
        {
            REQUIRE(database::store_federation_destination(
                store, {"left" + std::to_string(index) + ".example.org", "backoff", start_ms, 0U, 32U}));
        }
        REQUIRE(
            database::store_federation_destination(store, {"busy.example.org", "backoff", start_ms + 60'000U, 0U, 4U}));
        REQUIRE(database::store_federation_transaction(store,
                                                       {"t", "busy.example.org", "PUT", "/_matrix/federation/v1/send/t",
                                                        "origin.example.org", std::to_string(start_ms), "{}", 0U, 0U}));
        auto worker = network.worker();

        WHEN("the server starts and runs before and after the backoff of the one with work")
        {
            REQUIRE(worker.replay_pending() == 1U);
            auto const names = network.stored_names();
            std::ignore = worker.run_once();
            auto const attempted_early = network.attempted().size();
            network.now() += 60'000U;
            REQUIRE(worker.run_once());

            THEN("the others are gone from the database, and it kept its backoff over the restart")
            {
                REQUIRE(names == std::vector<std::string>{"busy.example.org"});
                REQUIRE(attempted_early == 0U);
                REQUIRE(network.attempted().size() == 1U);
                REQUIRE(store.federation_destinations.front().consecutive_failures == 5U);
            }
        }
    }
}

SCENARIO("The number of remembered destinations is bounded",
         "[federation][dispatch-worker][dispatch-destinations][security]")
{
    GIVEN("five destinations that answered, the one that answered first with a transaction queued, and room for three")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        for (auto index = std::uint64_t{0U}; index < 5U; ++index)
        {
            REQUIRE(database::store_federation_destination(
                network.opened().store, {"d" + std::to_string(index) + ".example.org", "ok", 0U, 1000U + index, 0U}));
        }
        REQUIRE(database::store_federation_transaction(
            network.opened().store, {"t", "d0.example.org", "PUT", "/_matrix/federation/v1/send/t",
                                     "origin.example.org", std::to_string(start_ms), "{}", 0U, start_ms + 1000U}));
        auto config = worker_config();
        config.max_remembered_destinations = 3U;
        auto worker = network.worker(std::move(config));

        WHEN("they are loaded")
        {
            REQUIRE(worker.replay_pending() == 1U);

            THEN("the one that answered longest ago goes, but not the one with work")
            {
                REQUIRE(network.stored_names() == std::vector<std::string>{"d0.example.org", "d2.example.org",
                                                                           "d3.example.org", "d4.example.org"});
            }
        }
    }
}

SCENARIO("The outbound queue is bounded in bytes as well as in transactions",
         "[federation][dispatch-worker][dispatch-destinations][bounds][security]")
{
    GIVEN("a queue of 64 slots of 32 KiB and ten destinations of as many domains that answered last time")
    {
        auto network = UnreachableNetwork{};
        REQUIRE(network.opened().ok);
        for (auto index = 0; index < 10; ++index)
        {
            REQUIRE(database::store_federation_destination(
                network.opened().store, {"d" + std::to_string(index) + ".example", "ok", 0U, start_ms, 0U}));
        }
        auto worker = network.worker();
        REQUIRE(worker.replay_pending() == 0U);

        WHEN("each is offered four bodies of 256 KiB, which take eight slots each")
        {
            auto accepted = std::vector<std::size_t>{};
            for (auto index = 0; index < 10; ++index)
            {
                auto taken = std::size_t{0U};
                for (auto serial = 0; serial < 4; ++serial)
                {
                    taken += worker.enqueue(transaction_for(std::to_string(index) + "-" + std::to_string(serial),
                                                            "d" + std::to_string(index) + ".example", 256U * kib))
                                 ? 1U
                                 : 0U;
                }
                accepted.push_back(taken);
            }

            THEN("a destination gets its share of sixteen slots, and all of them the 2 MiB of the queue")
            {
                REQUIRE(accepted == std::vector<std::size_t>{2U, 2U, 2U, 2U, 0U, 0U, 0U, 0U, 0U, 0U});
                REQUIRE(worker.summary().pending == 8U);
            }

            AND_WHEN("the queued ones have been dropped")
            {
                network.now() += 1U;
                while (worker.summary().pending > 0U && network.attempted().size() < 1000U)
                {
                    network.now() += 3'600'000U;
                    std::ignore = worker.run_once();
                }

                THEN("their slots are free again")
                {
                    REQUIRE(worker.summary().pending == 0U);
                    for (auto serial = 0; serial < 16; ++serial)
                    {
                        REQUIRE(worker.enqueue(transaction_for("again" + std::to_string(serial), "d0.example")));
                    }
                }
            }
        }

        WHEN("one is offered seventeen ordinary transactions and one that ends exactly on a slot")
        {
            REQUIRE(worker.enqueue(transaction_for("full", "d0.example.org", 32U * kib)));
            auto taken = std::size_t{0U};
            for (auto serial = 0; serial < 17; ++serial)
            {
                taken += worker.enqueue(transaction_for("small" + std::to_string(serial), "d0.example.org")) ? 1U : 0U;
            }

            THEN("each took one slot")
            {
                REQUIRE(taken == 15U);
            }
        }
    }
}
