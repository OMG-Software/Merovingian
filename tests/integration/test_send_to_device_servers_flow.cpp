// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// PUT /sendToDevice takes a small share of the outbound queue that all users share (ADR-0924). A client may name any
// server, so one request that named thousands of invented ones filled the queue, and nothing any other user sent left
// this server for more than a day. Servers that share a room with the sender are not limited: a bridge sends the key of
// a room to all its members in one request.
//
// Spec: Matrix Client-Server API v1.19, "Send-to-Device messaging"
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#send-to-device-messaging

#include "../support/E2eeCapsSupport.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace
{

namespace db = merovingian::database;
namespace fed = merovingian::federation;
using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::LocalHttpResponse;

// A dispatch worker that is never started, so what is queued stays in the queue and in its durable table.
auto install_unstarted_dispatch_worker(ClientServerRuntime& runtime, std::size_t max_queue_depth) -> void
{
    auto config = fed::DispatchWorkerConfig{};
    config.origin = runtime.homeserver.config.server().server_name;
    config.key_id = "ed25519:test";
    config.max_queue_depth = max_queue_depth;
    runtime.homeserver.dispatch_worker = std::make_unique<fed::DispatchWorker>(
        std::move(config), *runtime.homeserver.outbound_client,
        [](std::string_view) {
            return std::optional<fed::ServerDiscoveryResult>{};
        },
        fed::DispatchClock{}, fed::DispatchSleep{}, &runtime.homeserver.database.persistent_store);
}

// A send body for alice's own device and one user on each of `servers` servers.
[[nodiscard]] auto body_for(std::size_t servers, std::string_view extra = {}) -> std::string
{
    auto body = std::string{R"({"messages":{"@alice:example.org":{"DEVICE1":{"k":1}})"};
    for (auto index = std::size_t{0U}; index < servers; ++index)
    {
        body += R"(,"@bob:s)" + std::to_string(index) + R"(.example.net":{"DEV":{"k":1},"DEV2":{"k":1}})";
    }
    return body + std::string{extra} + "}}";
}

[[nodiscard]] auto send(ClientServerRuntime& runtime, std::string const& token, std::string_view txn, std::string body)
    -> LocalHttpResponse
{
    return merovingian::homeserver::handle_client_server_request(
               runtime,
               {"PUT", "/_matrix/client/v3/sendToDevice/m.test/" + std::string{txn}, token, std::move(body)})
        .response;
}

[[nodiscard]] auto is_recorded(ClientServerRuntime const& runtime, std::string_view txn) -> bool
{
    return db::find_client_txn_event_id(runtime.homeserver.database.persistent_store, "@alice:example.org", "DEVICE1",
                                        "", "m.test", txn)
        .has_value();
}

} // namespace

SCENARIO("one sendToDevice request names at most 256 remote servers that share no room with the sender",
         "[integration][federation][to-device][security][adr-0924]")
{
    GIVEN("alice, logged in, and an outbound queue of 4096 transactions, as the server has")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        install_unstarted_dispatch_worker(runtime, 4096U);
        auto& worker = *runtime.homeserver.dispatch_worker;

        WHEN("a request names 5000 servers")
        {
            auto const response = send(runtime, token, "wide", body_for(5000U));

            THEN("it is refused with 413, nothing is queued or stored, and other servers can still be sent to")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(response.body.find("M_TOO_LARGE") != std::string::npos);
                REQUIRE(worker.summary().pending == 0U);
                REQUIRE(store.federation_transactions.empty());
                REQUIRE(store.to_device_messages.empty());
                REQUIRE(!is_recorded(runtime, "wide"));
                auto transaction = fed::make_outbound_transaction(
                    "live.example.net", "PUT", "/_matrix/federation/v1/send/t", "example.org", "{}");
                transaction.transaction_id = "t";
                auto const queued = worker.enqueue(std::move(transaction));
                REQUIRE(queued);
            }
        }

        WHEN("a request names 257 servers")
        {
            auto const response = send(runtime, token, "over", body_for(257U));

            THEN("it is refused with 413 and nothing is queued")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(worker.summary().pending == 0U);
            }
        }

        WHEN("a request names 256 servers")
        {
            auto const before = db::committed_transaction_count(store);
            auto const response = send(runtime, token, "full", body_for(256U));
            auto const commits = db::committed_transaction_count(store) - before;

            THEN("each server is queued one EDU with both devices, with one commit for all of them")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(worker.summary().pending == 256U);
                REQUIRE(store.federation_transactions.size() == 256U);
                REQUIRE(std::ranges::all_of(store.federation_transactions, [](auto const& row) {
                    return row.body.find(R"("DEV":)") != std::string::npos &&
                           row.body.find(R"("DEV2":)") != std::string::npos;
                }));
                // One for the queue, one for the local message with the transaction record.
                REQUIRE(commits == 2U);
                REQUIRE(store.to_device_messages.size() == 1U);
                REQUIRE(is_recorded(runtime, "full"));
            }
        }

        WHEN("a request names users whose server part is no server name")
        {
            auto const response =
                send(runtime, token, "names",
                     body_for(1U, R"(,"@bob:not a name":{"DEV":{"k":1}},"@bob:x/../y":{"DEV":{"k":1}})"));

            THEN("they are passed over and take no place in the queue")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(store.federation_transactions.size() == 1U);
                REQUIRE(store.federation_transactions.front().server_name == "s0.example.net");
            }
        }
    }
}

SCENARIO("a sendToDevice request reaches every server that shares a room with the sender",
         "[integration][federation][to-device][security][adr-0924]")
{
    GIVEN("alice, joined to a room with users of 300 other servers, and to none with 257 more")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        install_unstarted_dispatch_worker(runtime, 4096U);
        auto& worker = *runtime.homeserver.dispatch_worker;
        auto const alice_is = [&store](db::PersistentMembership membership) {
            auto const stored = db::store_membership(store, std::move(membership));
            REQUIRE(stored == db::MembershipStoreResult::stored);
        };
        // The users body_for() names, as members of `room`, or `user` of the same servers.
        auto const join_servers = [&store](std::string const& room, std::string const& membership,
                                           std::string const& user = "@bob") {
            for (auto index = std::size_t{0U}; index < 300U; ++index)
            {
                REQUIRE(db::store_membership(
                            store, {room, user + ":s" + std::to_string(index) + ".example.net", membership, 1U}) ==
                        db::MembershipStoreResult::stored);
            }
        };
        auto const strangers = [](std::size_t count) {
            auto extra = std::string{};
            for (auto index = std::size_t{0U}; index < count; ++index)
            {
                extra += R"(,"@x:stranger)" + std::to_string(index) + R"(.example.net":{"DEV":{}})";
            }
            return extra;
        };

        WHEN("she sends to a user of each server of the room and to 256 strangers besides")
        {
            alice_is({"!big:example.org", "@alice:example.org", "join", 1U});
            join_servers("!big:example.org", "join");
            auto const shared = send(runtime, token, "shared", body_for(300U));
            auto const pending = worker.summary().pending;
            auto const mixed = send(runtime, token, "mixed", body_for(300U, strangers(256U)));

            THEN("both are accepted and every server is queued its message")
            {
                REQUIRE(shared.status == 200U);
                REQUIRE(pending == 300U);
                REQUIRE(mixed.status == 200U);
                REQUIRE(worker.summary().pending == 300U + 556U);
            }
        }

        WHEN("she sends to the servers of the room and to 257 strangers besides")
        {
            alice_is({"!big:example.org", "@alice:example.org", "join", 1U});
            join_servers("!big:example.org", "join");
            auto const response = send(runtime, token, "over", body_for(300U, strangers(257U)));

            THEN("it is refused with 413 and nothing is queued")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(worker.summary().pending == 0U);
            }
        }

        WHEN("the members of the room on those servers are other users than she writes to")
        {
            alice_is({"!big:example.org", "@alice:example.org", "join", 1U});
            join_servers("!big:example.org", "join", "@carol");
            auto const response = send(runtime, token, "others", body_for(300U));

            THEN("the servers count as strangers, and the request is refused")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(worker.summary().pending == 0U);
            }
        }

        WHEN("she has left the room, or the others have")
        {
            alice_is({"!left:example.org", "@alice:example.org", "leave", 1U});
            join_servers("!left:example.org", "join");
            alice_is({"!empty:example.org", "@alice:example.org", "join", 1U});
            join_servers("!empty:example.org", "leave");
            auto const response = send(runtime, token, "left", body_for(300U));

            THEN("the servers are strangers, and the request is refused")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(worker.summary().pending == 0U);
            }
        }
    }
}

// The check runs under the runtime lock and its answer can be a cheap 413, so a client can repeat it at will: what it
// reads must not grow with the rooms of the sender or of the users named.
SCENARIO("telling the strangers of a sendToDevice request reads a bounded number of memberships",
         "[integration][federation][to-device][security][adr-0924]")
{
    GIVEN("alice, logged in")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        install_unstarted_dispatch_worker(runtime, 4096U);
        auto const join = [&store](std::string const& room, std::string const& user) {
            REQUIRE(db::store_membership(store, {room, user, "join", 1U}) == db::MembershipStoreResult::stored);
        };

        WHEN("she is in a room of 5000 members and names 5000 invented servers")
        {
            join("!big:example.org", "@alice:example.org");
            for (auto member = std::size_t{0U}; member < 5000U; ++member)
            {
                join("!big:example.org", "@m" + std::to_string(member) + ":big.example.net");
            }
            auto const before = store.membership_rows_examined.value();
            auto const response = send(runtime, token, "invented", body_for(5000U));
            auto const examined = store.membership_rows_examined.value() - before;

            THEN("it is refused without a look at the members of her room")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(examined <= 10U);
            }
        }

        WHEN("she names the users of 520 servers, each of whom shares a room with her and is in 400 more")
        {
            join("!big:example.org", "@alice:example.org");
            for (auto server = std::size_t{0U}; server < 520U; ++server)
            {
                auto const user = "@bob:s" + std::to_string(server) + ".example.net";
                for (auto room = std::size_t{0U}; room < 400U; ++room)
                {
                    join("!r" + std::to_string(room) + ":example.net", user);
                }
                join("!big:example.org", user);
            }
            auto const before = store.membership_rows_examined.value();
            auto const response = send(runtime, token, "busy", body_for(520U));
            auto const examined = store.membership_rows_examined.value() - before;

            THEN("the reading ends at its limit, and the servers that are left count as strangers")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(examined <= 100000U + 401U + 10U);
            }
        }
    }
}

// R02 (ADR-0164): 200 only when every remote EDU is queued, or a lost message would look like a sent one.
SCENARIO("a sendToDevice request whose servers do not all fit the queue answers 500 and can be sent again",
         "[integration][federation][to-device][security][adr-0924][adr-0164]")
{
    GIVEN("alice, logged in, and an outbound queue with room for three transactions")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        install_unstarted_dispatch_worker(runtime, 3U);

        WHEN("she sends to five servers and to her own device, and sends again once the queue has room")
        {
            auto const first = send(runtime, token, "retry", body_for(5U));
            auto const queued_first = store.federation_transactions.size();
            auto const stored_first = store.to_device_messages.size();
            auto const recorded_first = is_recorded(runtime, "retry");
            install_unstarted_dispatch_worker(runtime, 100U);
            auto const second = send(runtime, token, "retry", body_for(5U));

            THEN("the first answers 500 with nothing local stored, and the second is processed")
            {
                REQUIRE(first.status == 500U);
                REQUIRE(queued_first > 0U);
                REQUIRE(queued_first < 5U);
                REQUIRE(stored_first == 0U);
                REQUIRE(!recorded_first);
                REQUIRE(second.status == 200U);
                REQUIRE(store.federation_transactions.size() == queued_first + 5U);
                REQUIRE(store.to_device_messages.size() == 1U);
                REQUIRE(is_recorded(runtime, "retry"));
            }
        }
    }
}
