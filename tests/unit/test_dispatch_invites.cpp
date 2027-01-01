// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// ADR-0945, federation.outbound-queue.failing-invite-holds-back-all-traffic-to-one-server. An invite in the outbound
// queue was ordered, retried and judged like a room transaction, so one that a server kept refusing held back every
// message, ban and receipt for that server for 2.2 hours. Transactions no longer wait for an invite, a refusal is
// final, and an invite is never delivered after the event that withdrew it.

#include "../support/FreeParseMemory.hpp"
#include "../support/ScopedThreadJoin.hpp"
#include "../support/TlsMockServer.hpp"
#include "FederationSigningTestSupport.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/PersistentFederationDestination.hpp"
#include "merovingian/database/PersistentFederationTransaction.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/federation/ServerDiscoveryResult.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/http/OutboundClient.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <semaphore>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace core = merovingian::core;
namespace database = merovingian::database;
namespace federation = merovingian::federation;
namespace tls_mock = merovingian::tests::tls_mock;

constexpr auto peer = std::string_view{"peer.example.org"};
constexpr auto start_ms = std::uint64_t{1'000'000'000U};
constexpr auto backoff_limit_ms = std::uint64_t{300'000U};

[[nodiscard]] auto member_event(std::string_view user_id, std::string_view membership,
                                std::string_view room_id = "!room:origin.example.org") -> std::string
{
    return R"({"content":{"membership":")" + std::string{membership} + R"("},"room_id":")" + std::string{room_id} +
           R"(","sender":"@alice:origin.example.org","state_key":")" + std::string{user_id} +
           R"(","type":"m.room.member"})";
}

// `id` is the durable key, and for a `/send` also the end of its target, by which the mock peer tells requests apart.
[[nodiscard]] auto invite(std::string id, std::string destination,
                          std::string_view user_id) -> federation::OutboundTransaction
{
    auto transaction = federation::OutboundTransaction{};
    transaction.target = "/_matrix/federation/v2/invite/!room:origin.example.org/$" + id;
    transaction.transaction_id = std::move(id);
    transaction.destination = std::move(destination);
    transaction.method = "PUT";
    transaction.origin = "origin.example.org";
    transaction.body =
        R"({"event":)" + member_event(user_id, "invite") + R"(,"invite_room_state":[],"room_version":"10"})";
    return transaction;
}

[[nodiscard]] auto sending(std::string id, std::string destination,
                           std::string const& pdu = {}) -> federation::OutboundTransaction
{
    auto transaction = federation::OutboundTransaction{};
    transaction.target = "/_matrix/federation/v1/send/" + id;
    transaction.transaction_id = std::move(id);
    transaction.destination = std::move(destination);
    transaction.method = "PUT";
    transaction.origin = "origin.example.org";
    transaction.body = R"({"edus":[],"origin":"origin.example.org","origin_server_ts":1,"pdus":[)" + pdu + "]}";
    return transaction;
}

[[nodiscard]] auto worker_config() -> federation::DispatchWorkerConfig
{
    auto config = federation::DispatchWorkerConfig{};
    config.origin = "origin.example.org";
    config.key_id = "ed25519:auto";
    config.secret_key = federation::test::secret_key_buffer(federation::test::keypair_from_seed("invite-lane-seed"));
    config.max_queue_depth = 64U;
    config.max_retries = 32U;
    return config;
}

[[nodiscard]] auto answer(std::string const& status_line) -> std::string
{
    return tls_mock::json_http_response(status_line, "{}");
}

// A real HTTPS peer that gives each scripted answer once, to the request whose target holds the answer's text, and a
// worker with a durable queue on a clock the test moves. Only the server `peer` is reached; every other name fails
// discovery.
class ScriptedPeer final
{
public:
    explicit ScriptedPeer(std::vector<std::pair<std::string, std::string>> script)
        : m_script{std::move(script)}
    {
        REQUIRE(m_opened.ok);
        REQUIRE(m_tls.ok());
        REQUIRE(m_acceptor.bind("127.0.0.1", 0U).ok);
        m_port = m_acceptor.bound_port();
        restart();
        m_server = std::thread{[this] {
            tls_mock::run_path_dispatch_tls_server(m_acceptor, *m_tls.context, m_script, &m_requests);
        }};
    }
    ~ScriptedPeer()
    {
        join_server();
    }

    ScriptedPeer(ScriptedPeer const&) = delete;
    auto operator=(ScriptedPeer const&) -> ScriptedPeer& = delete;
    ScriptedPeer(ScriptedPeer&&) = delete;
    auto operator=(ScriptedPeer&&) -> ScriptedPeer& = delete;

    // A new worker over the same database, as after a restart.
    auto restart() -> void
    {
        auto config = worker_config();
        config.trusted_ca_pem = m_certificate.certificate_pem;
        m_worker = std::make_unique<federation::DispatchWorker>(
            std::move(config), m_client,
            [this](std::string_view server_name) -> std::optional<federation::ServerDiscoveryResult> {
                m_now += m_attempt_ms;
                if (server_name != peer || m_unreachable)
                {
                    return std::nullopt;
                }
                auto discovery = federation::ServerDiscoveryResult{};
                discovery.server_name = std::string{server_name};
                discovery.resolved_host = "localhost";
                discovery.tls_server_name = "localhost";
                discovery.resolved_port = m_port;
                discovery.pinned_addresses = {"127.0.0.1"};
                discovery.discovery_allowed = true;
                return discovery;
            },
            [this] {
                return m_now;
            },
            federation::DispatchSleep{}, &m_opened.store);
        std::ignore = m_worker->replay_pending();
    }

    auto wait(std::uint64_t milliseconds) -> void
    {
        m_now += milliseconds;
    }
    auto set_unreachable(bool unreachable) -> void
    {
        m_unreachable = unreachable;
    }

    // How long each attempt takes on the test's clock.
    auto set_attempt_time(std::uint64_t milliseconds) -> void
    {
        m_attempt_ms = milliseconds;
    }

    // Runs until nothing is due, and answers how many attempts that took.
    auto run_all_due() -> std::size_t
    {
        auto attempts = std::size_t{0U};
        while (attempts < 100U && m_worker->run_once())
        {
            ++attempts;
        }
        return attempts;
    }

    [[nodiscard]] auto worker() -> federation::DispatchWorker&
    {
        return *m_worker;
    }
    [[nodiscard]] auto store() -> database::PersistentStore&
    {
        return m_opened.store;
    }

    // The last part of each request's target, in the order the peer received them. Ends the mock peer.
    [[nodiscard]] auto received() -> std::vector<std::string>
    {
        join_server();
        auto names = std::vector<std::string>{};
        for (auto const& request : m_requests)
        {
            auto const target = request.substr(0U, request.find(" HTTP/"));
            names.push_back(target.substr(target.find_last_of("/$") + 1U));
        }
        return names;
    }

private:
    auto join_server() -> void
    {
        if (m_server.joinable())
        {
            m_server.join();
        }
    }

    std::uint64_t m_attempt_ms{0U};
    std::vector<std::pair<std::string, std::string>> m_script;
    database::PersistentStoreOpenResult m_opened{database::open_persistent_store()};
    merovingian::tests::tls_mock::TlsTestCertificate m_certificate{tls_mock::write_test_tls_certificate("localhost")};
    decltype(merovingian::homeserver::make_tls_server_context("", "")) m_tls{
        merovingian::homeserver::make_tls_server_context(m_certificate.certificate_file,
                                                         m_certificate.private_key_file)};
    merovingian::net::TcpAcceptor m_acceptor{};
    std::uint16_t m_port{0U};
    std::vector<std::string> m_requests{};
    std::thread m_server{};
    merovingian::http::OutboundClient m_client{};
    std::uint64_t m_now{start_ms};
    bool m_unreachable{false};
    std::unique_ptr<federation::DispatchWorker> m_worker{};
};

// A worker with a durable queue whose every destination fails discovery, on a clock the test moves.
class SilentNetwork final
{
public:
    [[nodiscard]] auto worker(std::size_t depth = 64U) -> federation::DispatchWorker
    {
        auto config = worker_config();
        config.max_queue_depth = depth;
        return federation::DispatchWorker{std::move(config),
                                          m_client,
                                          {},
                                          [this] {
                                              return m_now;
                                          },
                                          {},
                                          &m_opened.store};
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

private:
    database::PersistentStoreOpenResult m_opened{database::open_persistent_store()};
    merovingian::http::OutboundClient m_client{};
    std::uint64_t m_now{start_ms};
};

[[nodiscard]] auto has_row(database::PersistentStore const& store, std::string_view id) -> bool
{
    return std::ranges::any_of(store.federation_transactions, [id](auto const& row) {
        return row.transaction_id == id;
    });
}

} // namespace

SCENARIO("An invite the other server refuses is tried once and holds nothing back",
         "[federation][dispatch-worker][dispatch-invite][security]")
{
    GIVEN("a queued invite the server answers 404, and a transaction for the same server behind it")
    {
        auto scripted = ScriptedPeer{
            {{"/invite/", answer("404 Not Found")}, {"/send/message", answer("200 OK")}}
        };
        REQUIRE(scripted.worker().enqueue(invite("refused", std::string{peer}, "@nobody:peer.example.org")));
        REQUIRE(scripted.worker().enqueue(sending("message", std::string{peer})));

        WHEN("the worker does what is due")
        {
            auto const attempts = scripted.run_all_due();

            THEN("the invite is gone after one try, the transaction is delivered, and no failure is counted")
            {
                REQUIRE(attempts == 2U);
                REQUIRE(scripted.received() == std::vector<std::string>{"refused", "message"});
                auto const summary = scripted.worker().summary();
                REQUIRE(summary.delivered == 1U);
                REQUIRE(summary.dropped == 1U);
                REQUIRE(summary.failed == 0U);
                REQUIRE(summary.pending == 0U);
                REQUIRE(scripted.store().federation_transactions.empty());
            }
        }
    }
}

SCENARIO("An invite that fails waits by itself while the server's transactions go on",
         "[federation][dispatch-worker][dispatch-invite][security]")
{
    for (auto const* status : {"500 Internal Server Error", "408 Request Timeout", "429 Too Many Requests"})
    {
        GIVEN(std::string{"a queued invite the server answers "} + status + " at first, and two transactions behind it")
        {
            auto scripted = ScriptedPeer{
                {{"/invite/", answer(status)},
                 {"/send/one", answer("200 OK")},
                 {"/send/two", answer("200 OK")},
                 {"/invite/", answer("200 OK")}}
            };
            REQUIRE(scripted.worker().enqueue(invite("failing", std::string{peer}, "@bob:peer.example.org")));
            REQUIRE(scripted.worker().enqueue(sending("one", std::string{peer})));
            REQUIRE(scripted.worker().enqueue(sending("two", std::string{peer})));

            WHEN("the worker does what is due, and again after the invite's backoff")
            {
                std::ignore = scripted.run_all_due();
                auto const at_once = scripted.worker().summary();
                auto const failures = scripted.store().federation_destinations.front().consecutive_failures;
                scripted.wait(backoff_limit_ms);
                std::ignore = scripted.run_all_due();

                THEN("both transactions went at once, the server is not counted as failing, and the invite is retried")
                {
                    REQUIRE(at_once.delivered == 2U);
                    REQUIRE(at_once.pending == 1U);
                    REQUIRE(failures == 0U);
                    REQUIRE(scripted.received() == std::vector<std::string>{"failing", "one", "two", "failing"});
                    REQUIRE(scripted.worker().summary().delivered == 3U);
                }
            }
        }
    }

    GIVEN("an invite whose first try reaches nobody, and a transaction queued when the server is back")
    {
        auto scripted = ScriptedPeer{{{"/send/message", answer("200 OK")}}};
        scripted.set_unreachable(true);
        REQUIRE(scripted.worker().enqueue(invite("early", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(scripted.worker().run_once());
        scripted.set_unreachable(false);
        REQUIRE(scripted.worker().enqueue(sending("message", std::string{peer})));

        WHEN("the worker does what is due")
        {
            std::ignore = scripted.run_all_due();

            THEN("the transaction is delivered while the invite still waits")
            {
                REQUIRE(scripted.received() == std::vector<std::string>{"message"});
                REQUIRE(scripted.worker().summary().delivered == 1U);
                REQUIRE(scripted.worker().summary().pending == 1U);
            }
        }
    }
}

SCENARIO("An invite is never delivered after the event that withdrew it",
         "[federation][dispatch-worker][dispatch-invite][security]")
{
    GIVEN("an invite that failed once, its withdrawal, and a second invite for the same user")
    {
        auto scripted = ScriptedPeer{
            {{"/invite/", answer("500 Internal Server Error")},
             {"/send/kick", answer("200 OK")},
             {"second", answer("200 OK")}}
        };
        REQUIRE(scripted.worker().enqueue(invite("first", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(scripted.worker().run_once());
        REQUIRE(scripted.worker().enqueue(
            sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave"))));
        REQUIRE(scripted.worker().enqueue(invite("second", std::string{peer}, "@bob:peer.example.org")));

        WHEN("the worker does what is due, then again after every backoff")
        {
            std::ignore = scripted.run_all_due();
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the first invite is dropped with its row, and the second goes after the withdrawal")
            {
                REQUIRE(scripted.received() == std::vector<std::string>{"first", "kick", "second"});
                REQUIRE(scripted.worker().summary().dropped == 1U);
                REQUIRE(scripted.worker().summary().pending == 0U);
                REQUIRE(scripted.store().federation_transactions.empty());
            }
        }

        WHEN("the server restarts before the withdrawal goes, and the database gives the rows back in another order")
        {
            // As PostgreSQL does, whose rows come ordered by their random transaction ID.
            std::ranges::reverse(scripted.store().federation_transactions);
            database::rebuild_federation_transaction_index(scripted.store());
            scripted.restart();
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the order is the one they were queued in")
            {
                REQUIRE(scripted.received() == std::vector<std::string>{"first", "kick", "second"});
                REQUIRE(scripted.store().federation_transactions.empty());
            }
        }

        WHEN("the database refuses to delete the first invite")
        {
            database::force_next_persist_failures(scripted.store(), 1U);
            // A delete that fails puts the withdrawal back with a backoff of its own, so nothing at all goes yet.
            auto const attempts = scripted.run_all_due();
            auto const kept = has_row(scripted.store(), "first");
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the withdrawal waits until it is deleted, or a restart would send the invite after it")
            {
                REQUIRE(attempts == 0U);
                REQUIRE(kept);
                REQUIRE(scripted.received() == std::vector<std::string>{"first", "kick", "second"});
            }
        }
    }

    GIVEN("a withdrawal the server does not take yet, and a new invite for the same user behind it")
    {
        auto scripted = ScriptedPeer{
            {{"/send/kick", answer("500 Internal Server Error")},
             {"/send/kick", answer("200 OK")},
             {"/invite/", answer("200 OK")}}
        };
        REQUIRE(scripted.worker().enqueue(
            sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave"))));
        REQUIRE(scripted.worker().enqueue(invite("new", std::string{peer}, "@bob:peer.example.org")));

        WHEN("the worker does what is due, then again after the backoff")
        {
            auto const attempts = scripted.run_all_due();
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the invite waits for the older withdrawal")
            {
                REQUIRE(attempts == 1U);
                REQUIRE(scripted.received() == std::vector<std::string>{"kick", "kick", "new"});
            }
        }
    }

    GIVEN("a failed invite, and transactions that do not withdraw it")
    {
        auto scripted = ScriptedPeer{
            {{"/invite/", answer("500 Internal Server Error")},
             {"/send/other-user", answer("200 OK")},
             {"/send/other-room", answer("200 OK")},
             {"/send/own-event", answer("200 OK")},
             {"/invite/", answer("200 OK")}}
        };
        REQUIRE(scripted.worker().enqueue(invite("wanted", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(scripted.worker().run_once());
        REQUIRE(scripted.worker().enqueue(
            sending("other-user", std::string{peer}, member_event("@eve:peer.example.org", "ban"))));
        REQUIRE(scripted.worker().enqueue(sending(
            "other-room", std::string{peer}, member_event("@bob:peer.example.org", "leave", "!b:origin.example.org"))));
        // A server that is in the room gets the invite itself as a room event too.
        REQUIRE(scripted.worker().enqueue(
            sending("own-event", std::string{peer}, member_event("@bob:peer.example.org", "invite"))));

        WHEN("the worker does what is due, then again after the backoff")
        {
            std::ignore = scripted.run_all_due();
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the invite is still delivered")
            {
                REQUIRE(scripted.received() ==
                        std::vector<std::string>{"wanted", "other-user", "other-room", "own-event", "wanted"});
                REQUIRE(scripted.worker().summary().dropped == 0U);
            }
        }
    }
}

SCENARIO("A withdrawal and the invite it withdraws leave the queue together",
         "[federation][dispatch-worker][dispatch-invite][security]")
{
    GIVEN("a failed invite for a server that holds its whole share of transactions")
    {
        auto network = SilentNetwork{};
        auto worker = network.worker(128U);
        REQUIRE(worker.enqueue(invite("invite", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(worker.run_once());
        for (auto index = std::size_t{0U}; index < 16U; ++index)
        {
            REQUIRE(worker.enqueue(sending("s" + std::to_string(index), std::string{peer})));
        }
        REQUIRE(has_row(network.opened().store, "invite"));

        WHEN("the withdrawal is refused for want of a place")
        {
            auto const accepted =
                worker.enqueue(sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave")));

            THEN("the invite is dropped all the same")
            {
                REQUIRE(!accepted);
                REQUIRE(!has_row(network.opened().store, "invite"));
                REQUIRE(worker.summary().pending == 16U);
            }
        }
    }

    GIVEN("a failed invite, and a database that refuses the next write")
    {
        auto network = SilentNetwork{};
        auto worker = network.worker();
        REQUIRE(worker.enqueue(invite("invite", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(worker.run_once());
        database::force_next_persist_failures(network.opened().store, 1U);

        WHEN("the withdrawal cannot be stored")
        {
            auto const accepted =
                worker.enqueue(sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave")));

            THEN("the invite is dropped all the same")
            {
                REQUIRE(!accepted);
                REQUIRE(!has_row(network.opened().store, "invite"));
                REQUIRE(worker.summary().pending == 0U);
            }
        }
    }

    GIVEN("a server that answered before, with a failed invite and its withdrawal queued last, and 32 invented names")
    {
        auto network = SilentNetwork{};
        REQUIRE(database::store_federation_destination(network.opened().store,
                                                       {std::string{peer}, "ok", 0U, start_ms - 1U, 0U}));
        auto worker = network.worker();
        REQUIRE(worker.replay_pending() == 0U);
        REQUIRE(worker.enqueue(invite("invite", std::string{peer}, "@bob:peer.example.org")));
        REQUIRE(worker.run_once());
        for (auto index = std::size_t{0U}; index < 15U; ++index)
        {
            REQUIRE(worker.enqueue(sending("s" + std::to_string(index), std::string{peer})));
        }
        REQUIRE(worker.enqueue(sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave"))));
        for (auto index = std::size_t{0U}; index < 31U; ++index)
        {
            auto const name = "x" + std::to_string(index);
            REQUIRE(worker.enqueue(sending(name, name + ".test")));
        }

        WHEN("the server fails, and its newest transactions are cut to its part of the share")
        {
            REQUIRE(worker.run_once());

            THEN("the invite went with the withdrawal")
            {
                REQUIRE(!has_row(network.opened().store, "kick"));
                REQUIRE(!has_row(network.opened().store, "invite"));
                REQUIRE(has_row(network.opened().store, "s0"));
            }
        }
    }
}

SCENARIO("An invite waits only for the transactions that are older than it",
         "[federation][dispatch-worker][dispatch-invite][persistence][security]")
{
    GIVEN("after a restart, invites for two servers that fill the unproven share, each with a later transaction")
    {
        auto network = SilentNetwork{};
        auto& store = network.opened().store;
        auto stamp = start_ms - 1000U;
        auto const servers = std::vector<std::string>{"one.example", "two.example"};
        for (auto const& server : servers)
        {
            REQUIRE(database::store_federation_destination(store, {server, "backoff", start_ms - 1U, 1U, 1U}));
            for (auto index = std::size_t{0U}; index < 16U; ++index)
            {
                auto row = invite(server + std::to_string(index), server, "@bob:" + server);
                REQUIRE(database::store_federation_transaction(store, {row.transaction_id, server, row.method,
                                                                       row.target, row.origin, std::to_string(++stamp),
                                                                       row.body, 0U, 0U}));
            }
        }
        for (auto const& server : servers)
        {
            auto row = sending("later-" + server, server);
            REQUIRE(
                database::store_federation_transaction(store, {row.transaction_id, server, row.method, row.target,
                                                               row.origin, std::to_string(++stamp), row.body, 0U, 0U}));
        }
        auto worker = network.worker();

        WHEN("the rows are replayed and the worker runs")
        {
            auto const replayed = worker.replay_pending();
            auto const ran = worker.run_once() && worker.run_once();

            THEN("the transactions have their place, and both servers are tried")
            {
                REQUIRE(replayed == 34U);
                REQUIRE(ran);
            }
        }
    }

    GIVEN("after a restart, a slow server's share of transactions and a withdrawal that waits for a place")
    {
        auto script = std::vector<std::pair<std::string, std::string>>(17U, {"/send/", answer("200 OK")});
        script.emplace_back("/invite/", answer("200 OK"));
        auto scripted = ScriptedPeer{std::move(script)};
        REQUIRE(database::store_federation_destination(scripted.store(), {std::string{peer}, "ok", 0U, 1U, 0U}));
        auto expected = std::vector<std::string>{};
        for (auto index = std::size_t{0U}; index < 17U; ++index)
        {
            auto const row = index < 16U
                                 ? sending("m" + std::to_string(index), std::string{peer})
                                 : sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave"));
            REQUIRE(database::store_federation_transaction(
                scripted.store(), {row.transaction_id, row.destination, row.method, row.target, row.origin,
                                   std::to_string(start_ms - 1000U + index), row.body, 0U, 0U}));
            expected.push_back(row.transaction_id);
        }
        expected.emplace_back("again");
        scripted.restart();
        // A slow server's transactions go after invites (ADR-0720), so only their age keeps these two in order.
        scripted.set_attempt_time(3000U);

        WHEN("the user is invited again before the withdrawal has its place")
        {
            REQUIRE(scripted.worker().enqueue(invite("again", std::string{peer}, "@bob:peer.example.org")));
            std::ignore = scripted.run_all_due();

            THEN("the withdrawal still goes before the new invite")
            {
                REQUIRE(scripted.received() == expected);
            }
        }
    }
}

SCENARIO("An invite whose retry cannot be stored can still be withdrawn",
         "[federation][dispatch-worker][dispatch-invite][persistence][security]")
{
    GIVEN("an invite that fails while the database refuses the write, and its withdrawal")
    {
        auto scripted = ScriptedPeer{{{"/send/kick", answer("200 OK")}}};
        scripted.set_unreachable(true);
        REQUIRE(scripted.worker().enqueue(invite("first", std::string{peer}, "@bob:peer.example.org")));
        database::force_next_persist_failures(scripted.store(), 1U);
        REQUIRE(scripted.worker().run_once());
        auto const pending = scripted.worker().summary().pending;
        scripted.set_unreachable(false);
        REQUIRE(scripted.worker().enqueue(
            sending("kick", std::string{peer}, member_event("@bob:peer.example.org", "leave"))));

        WHEN("the withdrawal is delivered and the server restarts")
        {
            std::ignore = scripted.run_all_due();
            scripted.restart();
            scripted.wait(backoff_limit_ms);
            std::ignore = scripted.run_all_due();

            THEN("the invite is not sent after it")
            {
                REQUIRE(pending == 1U);
                REQUIRE(!has_row(scripted.store(), "first"));
                REQUIRE(scripted.received() == std::vector<std::string>{"kick"});
            }
        }
    }
}

// ADR-0945: a body is read once in its life in the queue. Every withdrawal that was refused, cut or too old read the
// bodies of all the server's invites again, up to 15 s under the worker's mutex. The reads are counted, not timed
// (ADR-0995): a body this costly needs parse memory (ADR-0910), so while there is none each read of one is a refusal.
SCENARIO("A withdrawal that leaves the queue does not read what is queued again",
         "[federation][dispatch-worker][dispatch-invite][security]")
{
    GIVEN("costly invites and withdrawals of one server that fill its share, and no memory left to read one again")
    {
        auto const costly = [](std::string event) {
            constexpr auto content = std::string_view{R"({"content":{)"};
            REQUIRE(event.starts_with(content));
            constexpr auto cost_of_a_value = merovingian::canonicaljson::parse_cost_bytes(0U, 1U);
            auto values = std::string{"0"};
            for (auto count = std::uint64_t{0U}; count < core::unmetered_parse_cost / cost_of_a_value; ++count)
            {
                values += ",0";
            }
            return event.insert(content.size(), R"("costly":[)" + values + "],");
        };
        auto const user = [](std::string_view kind, std::size_t index) {
            return "@" + std::string{kind} + std::to_string(index) + ":peer.example.org";
        };
        auto network = SilentNetwork{};
        auto worker = network.worker(1024U);
        REQUIRE(database::store_federation_destination(network.opened().store,
                                                       {std::string{peer}, "backoff", start_ms + 1U, 1U, 1U}));
        REQUIRE(worker.replay_pending() == 0U);
        for (auto index = std::size_t{0U}; index < 4U; ++index)
        {
            auto const number = std::to_string(index);
            auto transaction = invite("i" + number, std::string{peer}, user("invited", index));
            transaction.body = R"({"event":)" + costly(member_event(user("invited", index), "invite")) + "}";
            auto const queued = worker.enqueue(std::move(transaction));
            REQUIRE(queued);
            REQUIRE(worker.enqueue(
                sending("k" + number, std::string{peer}, costly(member_event(user("other", index), "leave")))));
        }
        auto is_full = false;
        for (auto index = std::size_t{0U}; index < 1024U && !is_full; ++index)
        {
            is_full = !worker.enqueue(sending("small" + std::to_string(index), std::string{peer}));
        }
        REQUIRE(is_full);

        auto memory = std::optional<core::ParseMemoryPermit>{};
        REQUIRE(merovingian::tests::take_free_parse_memory(memory));
        auto const before_control = core::ParseMemoryGate::refusals_on_this_thread();
        REQUIRE(merovingian::canonicaljson::parse_lossless(costly(member_event(user("other", 0U), "leave"))).error ==
                merovingian::canonicaljson::ParseError::memory_unavailable);
        auto const before = core::ParseMemoryGate::refusals_on_this_thread();
        REQUIRE(before == before_control + 1U);

        WHEN("a withdrawal of one of the invites is refused")
        {
            auto const queued =
                worker.enqueue(sending("more", std::string{peer}, member_event(user("invited", 0U), "leave")));

            THEN("that invite is gone, the others are not, and no queued body was read")
            {
                REQUIRE(!queued);
                REQUIRE(!has_row(network.opened().store, "i0"));
                REQUIRE(has_row(network.opened().store, "i1"));
                REQUIRE(core::ParseMemoryGate::refusals_on_this_thread() == before);
            }
        }

        WHEN("all of them become too old")
        {
            network.now() += std::uint64_t{25U} * 60U * 60U * 1000U;
            std::ignore = worker.run_once();

            THEN("the queue is empty and no queued body was read")
            {
                REQUIRE(worker.summary().pending == 0U);
                REQUIRE(network.opened().store.federation_transactions.empty());
                REQUIRE(core::ParseMemoryGate::refusals_on_this_thread() == before);
            }
        }
    }
}

// The hole the first fix of this defect would have opened: a failed invite that counts for no share lets invites to
// servers that take no connection fill the whole queue.
SCENARIO("Invites hold at most the share of the destinations that do not answer",
         "[federation][dispatch-worker][dispatch-invite][dispatch-failing-share][security]")
{
    GIVEN("a queue of 64, a server that answered before, and an invite for each of 64 dead servers")
    {
        auto opened = database::open_persistent_store();
        REQUIRE(opened.ok);
        REQUIRE(database::store_federation_destination(opened.store, {std::string{peer}, "ok", 0U, start_ms, 0U}));
        auto client = merovingian::http::OutboundClient{};
        auto now = start_ms;
        auto worker = federation::DispatchWorker{worker_config(),
                                                 client,
                                                 [](std::string_view) {
                                                     return std::optional<federation::ServerDiscoveryResult>{};
                                                 },
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        auto accepted = std::size_t{0U};
        for (auto index = std::size_t{0U}; index < 64U; ++index)
        {
            auto const server = "dead" + std::to_string(index) + ".example";
            accepted += worker.enqueue(invite("i" + std::to_string(index), server, "@u:" + server)) ? 1U : 0U;
        }

        WHEN("each has failed, and more invites are offered, to dead servers and to the one that answers")
        {
            for (auto index = std::size_t{0U}; index < accepted; ++index)
            {
                REQUIRE(worker.run_once());
            }
            now += backoff_limit_ms;
            // dead0 has its invite queued already, so nobody makes room for a second one.
            auto const dead = worker.enqueue(invite("late", "dead0.example", "@v:dead0.example"));
            // An invite is not proven, whoever it goes to, so this one needs the place of a failed one.
            auto const live = worker.enqueue(invite("live", std::string{peer}, "@bob:peer.example.org"));

            THEN("the invites keep to half of the queue, one that failed in vain makes room for the server that has "
                 "none, "
                 "and the other half takes transactions")
            {
                REQUIRE(accepted == 32U);
                REQUIRE(!dead);
                REQUIRE(live);
                REQUIRE(worker.summary().pending == 32U);
                // Sixteen is one destination's whole share, and the other half of the queue still takes all of it.
                for (auto index = std::size_t{0U}; index < 16U; ++index)
                {
                    REQUIRE(worker.enqueue(sending("s" + std::to_string(index), std::string{peer})));
                }
            }
        }
    }

    GIVEN("sixteen invites for one server that answers, which is that server's share")
    {
        auto opened = database::open_persistent_store();
        REQUIRE(opened.ok);
        auto client = merovingian::http::OutboundClient{};
        REQUIRE(database::store_federation_destination(opened.store, {std::string{peer}, "ok", 0U, start_ms, 0U}));
        auto worker = federation::DispatchWorker{worker_config(), client, {}, {}, {}, &opened.store};
        REQUIRE(worker.replay_pending() == 0U);
        for (auto index = std::size_t{0U}; index < 16U; ++index)
        {
            REQUIRE(worker.enqueue(invite("i" + std::to_string(index), std::string{peer}, "@bob:peer.example.org")));
        }

        WHEN("another invite and a transaction are offered for it")
        {
            auto const another = worker.enqueue(invite("late", std::string{peer}, "@bob:peer.example.org"));
            auto const message = worker.enqueue(sending("message", std::string{peer}));

            THEN("the invite is refused, and the transaction is not refused for the invites' sake")
            {
                REQUIRE(!another);
                REQUIRE(message);
            }
        }
    }

    GIVEN("a failed invite for a dead server")
    {
        auto opened = database::open_persistent_store();
        REQUIRE(opened.ok);
        auto client = merovingian::http::OutboundClient{};
        auto now = start_ms;
        auto worker = federation::DispatchWorker{worker_config(),
                                                 client,
                                                 {},
                                                 [&now] {
                                                     return now;
                                                 },
                                                 {},
                                                 &opened.store};
        REQUIRE(worker.enqueue(invite("old", "dead.example.org", "@u:dead.example.org")));
        REQUIRE(worker.run_once());

        WHEN("more than a day has passed")
        {
            // Past the age limit of a day, and past the minute after which the queue is walked for it again.
            now += 24U * 60U * 60U * 1000U + 60U * 1000U + 1U;
            std::ignore = worker.run_once();

            THEN("it has left the queue and the database")
            {
                REQUIRE(worker.summary().dropped == 1U);
                REQUIRE(opened.store.federation_transactions.empty());
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
// The order of an invite and its withdrawal, and ADR-0354's one thread for each destination, both rest on this.
SCENARIO("An invite in flight still keeps its server's transactions from starting beside it",
         "[federation][dispatch-worker][dispatch-invite]")
{
    GIVEN("a worker with four threads, an invite whose attempt stalls, and transactions for that server and another")
    {
        auto stalled = std::counting_semaphore<8>{0};
        auto release = std::counting_semaphore<8>{0};
        auto other_tried = std::counting_semaphore<8>{0};
        auto peer_attempts = std::atomic<std::size_t>{0U};
        auto client = merovingian::http::OutboundClient{};
        auto config = worker_config();
        config.delivery_threads = 4U;
        auto worker = federation::DispatchWorker{
            std::move(config),
            client,
            [&](std::string_view server_name) -> std::optional<federation::ServerDiscoveryResult> {
                if (server_name != peer)
                {
                    other_tried.release();
                    return std::nullopt;
                }
                if (peer_attempts.fetch_add(1U) == 0U)
                {
                    stalled.release();
                    std::ignore = release.try_acquire_for(std::chrono::seconds{30});
                }
                return std::nullopt;
            },
            {},
            {}};
        REQUIRE(worker.enqueue(invite("slow", std::string{peer}, "@bob:peer.example.org")));
        worker.start();
        auto const started = stalled.try_acquire_for(std::chrono::seconds{30});

        WHEN("a transaction for each server is queued while the invite's attempt runs")
        {
            auto const same = worker.enqueue(sending("same", std::string{peer}));
            auto const other = worker.enqueue(sending("other", "other.example.org"));
            auto const other_went = other_tried.try_acquire_for(std::chrono::seconds{30});
            auto const attempts_meanwhile = peer_attempts.load();
            release.release(8);
            worker.request_shutdown();
            worker.join();

            THEN("only the other server's transaction starts")
            {
                REQUIRE(started);
                REQUIRE(same);
                REQUIRE(other);
                REQUIRE(other_went);
                REQUIRE(attempts_meanwhile == 1U);
            }
        }
    }
}
