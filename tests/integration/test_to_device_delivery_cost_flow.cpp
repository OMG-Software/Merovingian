// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// A to-device message to "*" is one delivery for each device, so a message of 200 bytes can ask for 1000 of them. It is
// one commit whatever their number (ADR-0901), and the deliveries count against a budget of their sender, because the
// limits on requests and EDUs count messages only (GHSA-pf76-hhg6-c7hp, ADR-0961).
//
// Spec: Matrix Server-Server API v1.19, "Send-to-device messaging"; Client-Server API v1.19, "Rate limiting"
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#send-to-device-messaging

#include "../support/E2eeCapsSupport.hpp"
#include "../support/InboundEduSupport.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"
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

namespace
{

namespace db = merovingian::database;
using merovingian::federation::EduDispositionStatus;
using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::LocalHttpResponse;

constexpr auto devices = std::size_t{200U};
// The deliveries one sender may ask for in a minute.
constexpr auto budget = std::size_t{12'000U};

// Gives alice, who has the device of her registration and DEVICE1, 198 more.
auto give_alice_devices(ClientServerRuntime& runtime) -> void
{
    auto& store = runtime.homeserver.database.persistent_store;
    for (auto index = std::size_t{2U}; index < devices; ++index)
    {
        REQUIRE(db::store_device(store, {"@alice:example.org", "MORE" + std::to_string(index), "phone"}));
    }
}

[[nodiscard]] auto from_server(ClientServerRuntime& runtime, std::string const& id,
                               std::string_view sender = "@bob:remote.example.org")
    -> merovingian::federation::EduDispositionResult
{
    return merovingian::tests::deliver_remote_edu(
        runtime, merovingian::federation::EduType::direct_to_device, "m.direct_to_device",
        R"({"sender":")" + std::string{sender} + R"(","type":"m.test","message_id":")" + id +
            R"(","messages":{"@alice:example.org":{"*":{"k":1}}}})");
}

[[nodiscard]] auto from_client(ClientServerRuntime& runtime, std::string const& token, std::string const& txn)
    -> LocalHttpResponse
{
    return merovingian::homeserver::handle_client_server_request(
               runtime, {"PUT", "/_matrix/client/v3/sendToDevice/m.test/" + txn, token,
                         R"({"messages":{"@alice:example.org":{"*":{"k":1}}}})"})
        .response;
}

[[nodiscard]] auto positions_ascend(db::PersistentStore const& store) -> bool
{
    return std::ranges::adjacent_find(store.to_device_messages, [](auto const& left, auto const& right) {
               return left.stream_id >= right.stream_id;
           }) == store.to_device_messages.end();
}

} // namespace

SCENARIO("a to-device message to every device of a user is one commit",
         "[integration][to-device][federation][security]")
{
    GIVEN("alice, who has 200 devices")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        give_alice_devices(runtime);
        auto const before = db::committed_transaction_count(store);

        WHEN("another server sends a message to all of them")
        {
            auto const result = from_server(runtime, "one");

            THEN("200 messages are queued in order of their positions, with one commit")
            {
                REQUIRE(result.status == EduDispositionStatus::accepted);
                REQUIRE(store.to_device_messages.size() == devices);
                REQUIRE(positions_ascend(store));
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
            }
        }

        WHEN("a client sends a message to all of them")
        {
            auto const response = from_client(runtime, token, "one");

            THEN("200 messages are queued in order of their positions, with one commit")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(store.to_device_messages.size() == devices);
                REQUIRE(positions_ascend(store));
                REQUIRE(db::committed_transaction_count(store) - before == 1U);
            }
        }
    }
}

SCENARIO("the to-device deliveries that a sender asks for are limited, not only its messages",
         "[integration][to-device][federation][security][adr-0961]")
{
    GIVEN("alice, who has 200 devices")
    {
        auto started = merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        give_alice_devices(runtime);

        WHEN("another server uses up the deliveries of a minute, and then sends one message more")
        {
            for (auto sent = std::size_t{0U}; sent < budget; sent += devices)
            {
                REQUIRE(from_server(runtime, "m" + std::to_string(sent)).status == EduDispositionStatus::accepted);
            }
            auto const before = db::committed_transaction_count(store);
            auto const over = from_server(runtime, "over");
            // Another user of the same server is the same sender.
            auto const other_user = from_server(runtime, "over", "@eve:remote.example.org");

            THEN("it is not accepted and nothing is written, while a message it repeats and a local user pass")
            {
                REQUIRE(over.status != EduDispositionStatus::accepted);
                REQUIRE(other_user.status != EduDispositionStatus::accepted);
                REQUIRE(db::committed_transaction_count(store) == before);
                REQUIRE(from_server(runtime, "m0").status == EduDispositionStatus::accepted);
                REQUIRE(from_client(runtime, token, "local").status == 200U);
            }
        }

        WHEN("a minute's worth of a client's messages cannot be stored, and it sends them again")
        {
            for (auto sent = std::size_t{0U}; sent < budget; sent += devices)
            {
                db::force_persist_failure_for_statement(store, "insert_client_txn_id");
                REQUIRE(from_client(runtime, token, "f" + std::to_string(sent)).status == 500U);
            }
            REQUIRE(store.to_device_messages.empty());
            auto const again = from_client(runtime, token, "f0");

            THEN("they have used up nothing: what was not stored is not charged")
            {
                REQUIRE(again.status == 200U);
                REQUIRE(store.to_device_messages.size() == devices);
            }
        }

        WHEN("a minute's worth of another server's messages cannot be stored, and it sends them again")
        {
            for (auto sent = std::size_t{0U}; sent < budget; sent += devices)
            {
                db::force_persist_failure_for_statement(store, "insert_to_device_message");
                REQUIRE(from_server(runtime, "f" + std::to_string(sent)).status != EduDispositionStatus::accepted);
            }
            REQUIRE(store.to_device_messages.empty());
            auto const again = from_server(runtime, "f0");

            THEN("they have used up nothing either")
            {
                REQUIRE(again.status == EduDispositionStatus::accepted);
                REQUIRE(store.to_device_messages.size() == devices);
            }
        }

        WHEN("a client uses up the deliveries of a minute, and then sends one message more")
        {
            for (auto sent = std::size_t{0U}; sent < budget; sent += devices)
            {
                REQUIRE(from_client(runtime, token, "t" + std::to_string(sent)).status == 200U);
            }
            auto const before = db::committed_transaction_count(store);
            auto const over = from_client(runtime, token, "over");

            THEN("it is refused with 429 and a time to wait, nothing is written, and a repeated request is answered")
            {
                REQUIRE(over.status == 429U);
                REQUIRE(over.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(over.body.find("retry_after_ms") != std::string::npos);
                REQUIRE(db::committed_transaction_count(store) == before);
                REQUIRE_FALSE(db::find_client_txn_event_id(store, "@alice:example.org", "DEVICE1", "", "m.test", "over")
                                  .has_value());
                REQUIRE(from_client(runtime, token, "t0").status == 200U);
                REQUIRE(from_server(runtime, "remote").status == EduDispositionStatus::accepted);
            }
        }
    }
}
