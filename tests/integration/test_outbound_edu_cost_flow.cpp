// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// What typing, receipts, presence and device changes cost for the servers of a room (GHSA-vc68-4w8q-825x). A request
// makes a fixed number of commits, takes one place in the outbound queue for each server, however many EDUs it has for
// it, and takes none when it changes nothing (ADR-0962). A place is what other users' events need.
//
// Spec: Matrix Server-Server API v1.19, "Transactions" (at most 100 EDUs), "Typing Notifications", "Device Management"
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#transactions

#include "../support/CrossSigningFixture.hpp"
#include "../support/E2eeCapsSupport.hpp"
#include "merovingian/database/PersistentDeviceKey.hpp"
#include "merovingian/database/PersistentPresence.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/DispatchWorker.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/PresenceService.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
namespace fed = merovingian::federation;
using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::ClientServerStartResult;

constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto room = std::string_view{"!busy:example.org"};
constexpr auto servers = std::size_t{40U};

// What a request did.
struct Cost final
{
    unsigned status{0U};
    std::size_t commits{0U};
    // Transactions it put in the outbound queue.
    std::size_t queued{0U};
};

// alice, who has five devices, four of them with keys and DEVICE1 the one in use, in a room with users of 40 servers.
// The dispatch worker is never started, so what is queued stays in its durable table.
struct Fixture final
{
    Fixture()
        : m_started{merovingian::homeserver::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U))}
    {
        REQUIRE(m_started.started);
        use_queue_of(4096U);
        m_token = merovingian::tests::register_and_login_alice(runtime());
        add_room(room);
        for (auto const* const device : {"DEVICE1", "DEVICE2", "DEVICE3", "DEVICE4"})
        {
            if (std::string_view{device} != "DEVICE1")
            {
                std::ignore = log_in(device);
            }
            REQUIRE(
                db::store_device_key(store(), {std::string{alice}, device,
                                               R"({"algorithms":[],"device_id":")" + std::string{device} +
                                                   R"(","keys":{},"signatures":{},"user_id":"@alice:example.org"})"}));
        }
    }

    [[nodiscard]] auto runtime() -> ClientServerRuntime&
    {
        return m_started.runtime;
    }

    [[nodiscard]] auto store() -> db::PersistentStore&
    {
        return m_started.runtime.homeserver.database.persistent_store;
    }

    // Starts with an empty queue of `places`.
    auto use_queue_of(std::size_t places) -> void
    {
        auto config = fed::DispatchWorkerConfig{};
        config.origin = runtime().homeserver.config.server().server_name;
        config.key_id = "ed25519:test";
        config.max_queue_depth = places;
        runtime().homeserver.dispatch_worker = std::make_unique<fed::DispatchWorker>(
            std::move(config), *runtime().homeserver.outbound_client,
            [](std::string_view) {
                return std::optional<fed::ServerDiscoveryResult>{};
            },
            fed::DispatchClock{}, fed::DispatchSleep{}, &store());
    }

    auto add_room(std::string_view room_id) -> void
    {
        auto added = merovingian::homeserver::LocalRoom{};
        added.room_id = room_id;
        added.creator_user_id = alice;
        std::ignore = added.members.add(std::string{alice});
        for (auto index = std::size_t{0U}; index < servers; ++index)
        {
            std::ignore = added.members.add("@bob:s" + std::to_string(index) + ".example.net");
        }
        runtime().homeserver.database.rooms.push_back(std::move(added));
    }

    [[nodiscard]] auto log_in(std::string_view device) -> std::string
    {
        auto const answer = merovingian::homeserver::handle_client_server_request(
            runtime(), {"POST",
                        "/_matrix/client/v3/login",
                        {},
                        R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},)"
                        R"("password":"CorrectHorse7!","device_id":")" +
                            std::string{device} + "\"}"});
        REQUIRE(answer.response.status == 200U);
        return merovingian::tests::access_token_from(answer.response.body);
    }

    template <typename Action>
    [[nodiscard]] auto cost_of(Action const& action) -> Cost
    {
        auto const commits = db::committed_transaction_count(store());
        auto const queued = store().federation_transactions.size();
        auto const status = action();
        return {status, static_cast<std::size_t>(db::committed_transaction_count(store()) - commits),
                store().federation_transactions.size() - queued};
    }

    [[nodiscard]] auto call(std::string method, std::string target, std::string body) -> Cost
    {
        return cost_of([&] {
            return static_cast<unsigned>(
                merovingian::homeserver::handle_client_server_request(
                    runtime(), {std::move(method), std::move(target), m_token, std::move(body)})
                    .response.status);
        });
    }

    [[nodiscard]] auto typing(bool on, std::string_view room_id = room) -> Cost
    {
        return call("PUT", "/_matrix/client/v3/rooms/" + std::string{room_id} + "/typing/" + std::string{alice},
                    on ? R"({"typing":true,"timeout":30000})" : R"({"typing":false})");
    }

    // How often `text` is in the bodies queued for the first server.
    [[nodiscard]] auto count_for_one_server(std::string_view text) -> std::size_t
    {
        auto count = std::size_t{0U};
        for (auto const& row : store().federation_transactions)
        {
            for (auto at = row.body.find(text); row.server_name == "s0.example.net" && at != std::string::npos;
                 at = row.body.find(text, at + 1U))
            {
                ++count;
            }
        }
        return count;
    }

    [[nodiscard]] auto token() const -> std::string const&
    {
        return m_token;
    }

private:
    ClientServerStartResult m_started;
    std::string m_token{};
};

} // namespace

SCENARIO("a typing notification that changes nothing is not sent", "[integration][federation][edu][security][adr-0962]")
{
    GIVEN("alice in a room with 40 servers")
    {
        auto fixture = Fixture{};

        WHEN("she is not typing and says so")
        {
            auto const cost = fixture.typing(false);

            THEN("no server is told")
            {
                REQUIRE(cost.status == 200U);
                REQUIRE(cost.queued == 0U);
            }
        }

        WHEN("she types, says so again at once, stops, and says that again")
        {
            auto const started = fixture.typing(true);
            auto const repeated = fixture.typing(true);
            auto const stopped = fixture.typing(false);
            auto const stopped_again = fixture.typing(false);

            THEN("each server is told once that she types and once that she stopped")
            {
                REQUIRE(started.queued == servers);
                REQUIRE(started.commits <= 3U);
                REQUIRE(repeated.status == 200U);
                REQUIRE(repeated.queued == 0U);
                REQUIRE(stopped.queued == servers);
                REQUIRE(stopped_again.queued == 0U);
            }
        }

        WHEN("she still types when the servers were told a while ago")
        {
            REQUIRE(fixture.typing(true).queued == servers);
            fixture.runtime().homeserver.typing_users.front().announced_at -=
                merovingian::homeserver::typing_announcement_interval;
            auto const later = fixture.typing(true);

            THEN("they are told again, because each forgets it by itself")
            {
                REQUIRE(later.queued == servers);
                REQUIRE(fixture.count_for_one_server(R"("typing":true)") == 2U);
            }
        }

        WHEN("she types in five rooms with the same servers, and all five end by themselves")
        {
            for (auto index = 0; index < 5; ++index)
            {
                auto const id = "!r" + std::to_string(index) + ":example.org";
                fixture.add_room(id);
                REQUIRE(fixture.typing(true, id).status == 200U);
            }
            auto const cost = fixture.cost_of([&fixture] {
                std::ignore = merovingian::homeserver::expire_typing_notifications(
                    fixture.runtime(), std::chrono::steady_clock::now() + std::chrono::minutes{5});
                return 200U;
            });

            THEN("each server gets one transaction that says so for every room, for a fixed number of commits")
            {
                REQUIRE(fixture.count_for_one_server(R"("typing":false)") == 5U);
                REQUIRE(cost.queued == servers);
                REQUIRE(cost.commits <= 2U);
            }
        }
    }
}

SCENARIO("a receipt that is stored already is not stored or sent again",
         "[integration][federation][edu][receipts][security][adr-0962]")
{
    GIVEN("alice in a room with 40 servers")
    {
        auto fixture = Fixture{};
        auto const receipt =
            std::string{"/_matrix/client/v3/rooms/!busy:example.org/receipt/m.read/$event:example.org"};
        auto const markers = std::string{"/_matrix/client/v3/rooms/!busy:example.org/read_markers"};

        WHEN("she sends one twice, then with /read_markers, and then one for another event")
        {
            auto const first = fixture.call("POST", receipt, "{}");
            auto const again = fixture.call("POST", receipt, "{}");
            auto const by_marker = fixture.call("POST", markers, R"({"m.read":"$event:example.org"})");
            auto const next = fixture.call("POST", markers, R"({"m.read":"$later:example.org"})");

            THEN("only the first and the last are stored and sent")
            {
                REQUIRE(first.queued == servers);
                REQUIRE(first.commits <= 3U);
                REQUIRE(again.status == 200U);
                REQUIRE(again.queued == 0U);
                REQUIRE(again.commits == 0U);
                REQUIRE(by_marker.status == 200U);
                REQUIRE(by_marker.queued == 0U);
                REQUIRE(by_marker.commits == 0U);
                REQUIRE(next.queued == servers);
            }
        }
    }
}

SCENARIO("a device change takes one place in the outbound queue for each server, whatever the number of devices",
         "[integration][federation][edu][device-list-update][security][adr-0962]")
{
    GIVEN("alice, who has five devices, in a room with 40 servers")
    {
        auto fixture = Fixture{};
        auto const signatures = std::string{"/_matrix/client/v3/keys/signatures/upload"};
        auto const signature = std::string{R"({"@alice:example.org":{"DEVICE2":{"device_id":"DEVICE2"}}})"};
        auto const name = std::string{"/_matrix/client/v3/devices/DEVICE2"};

        WHEN("she uploads no signatures")
        {
            auto const cost = fixture.call("POST", signatures, "{}");

            THEN("no server is told, for a fixed number of commits")
            {
                REQUIRE(cost.status == 200U);
                REQUIRE(cost.queued == 0U);
                REQUIRE(cost.commits <= 2U); // the audit row of every key request, and the local device change
            }
        }

        // A queue place is what other users' messages need too, so its count must follow the servers and never the
        // devices.
        WHEN("she uploads a signature, and the same one again")
        {
            auto const first = fixture.call("POST", signatures, signature);
            auto const again = fixture.call("POST", signatures, signature);

            THEN("each server gets one transaction with an EDU for each device, once")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(first.queued == servers);
                REQUIRE(first.commits <= 4U);
                REQUIRE(fixture.count_for_one_server(R"("edu_type":"m.device_list_update")") == 5U);
                REQUIRE(fixture.count_for_one_server(R"("device_id":"DEVICE4")") >= 1U);
                REQUIRE(again.status == 200U);
                REQUIRE(again.queued == 0U);
                REQUIRE(again.commits <= 1U);
            }
        }

        WHEN("she gives a device a name, and the same name again")
        {
            auto const first = fixture.call("PUT", name, R"({"display_name":"phone"})");
            auto const again = fixture.call("PUT", name, R"({"display_name":"phone"})");

            THEN("the servers are told once")
            {
                REQUIRE(first.queued == servers);
                REQUIRE(again.status == 200U);
                REQUIRE(again.queued == 0U);
            }
        }

        // What was stored but not sent must not count as told, or the repeat would be taken for no change.
        WHEN("the queue has too few places when she uploads a signature, and she uploads it again when it has")
        {
            fixture.use_queue_of(1U);
            auto const refused = fixture.call("POST", signatures, signature);
            fixture.use_queue_of(4096U);
            auto const again = fixture.call("POST", signatures, signature);

            THEN("the servers are told by the second one, although it stores nothing new")
            {
                REQUIRE(refused.queued <= 1U);
                REQUIRE(again.queued == servers);
            }
        }

        // The join tells a new server of her devices, but the queue may have no place for that.
        WHEN(
            "another server shares a room with her, was not told by the join, and she repeats what she uploaded before")
        {
            auto const renamed = std::string{R"({"display_name":"phone"})"};
            auto const keys =
                std::string{R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":)"
                            R"(["m.olm.v1.curve25519-aes-sha2"],"keys":{"curve25519:DEVICE1":"curve25519-public",)"
                            R"("ed25519:DEVICE1":"ed25519-public"},"signatures":{}}})"};
            auto const cross_signing =
                merovingian::tests::fresh_cross_signing_upload_body("@alice:example.org", true, false, false);
            auto const upload_all = [&] {
                return std::array{fixture.call("POST", "/_matrix/client/v3/keys/upload", keys),
                                  fixture.call("POST", "/_matrix/client/v3/keys/device_signing/upload", cross_signing),
                                  fixture.call("POST", signatures, signature), fixture.call("PUT", name, renamed)};
            };
            auto const before = upload_all();
            std::ignore = fixture.runtime().homeserver.database.rooms.back().members.add("@eve:late.example.net");
            auto const after = upload_all();
            auto const again = upload_all();

            THEN("each repeat tells the servers once, the new one too, and then no more")
            {
                for (auto index = std::size_t{0U}; index < before.size(); ++index)
                {
                    CAPTURE(index);
                    REQUIRE(before.at(index).status == 200U);
                    REQUIRE(before.at(index).queued == servers);
                    REQUIRE(after.at(index).status == 200U);
                    REQUIRE(after.at(index).queued == servers + 1U);
                    REQUIRE(again.at(index).status == 200U);
                    REQUIRE(again.at(index).queued == 0U);
                }
            }
        }

        // Neither join changes who shares a room with her, so a client that repeats it must cost the other servers
        // nothing.
        WHEN("she joins a room that she is in already, by both routes")
        {
            auto const created = merovingian::homeserver::handle_client_server_request(
                fixture.runtime(), {"POST", "/_matrix/client/v3/createRoom", fixture.token(), "{}"});
            REQUIRE(created.response.status == 200U);
            auto& joined_room = fixture.runtime().homeserver.database.rooms.back();
            std::ignore = joined_room.members.add("@bob:s0.example.net");
            auto const joined = fixture.call("POST", "/_matrix/client/v3/rooms/" + joined_room.room_id + "/join", "{}");
            auto const by_id = fixture.call("POST", "/_matrix/client/v3/join/" + joined_room.room_id, "{}");

            THEN("no server is told of her devices")
            {
                REQUIRE(joined.status == 200U);
                REQUIRE(by_id.status == 200U);
                REQUIRE(fixture.count_for_one_server("m.device_list_update") == 0U);
            }
        }

        WHEN("she uploads the keys of a device, and the same ones again")
        {
            auto const upload =
                std::string{R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":)"
                            R"(["m.olm.v1.curve25519-aes-sha2"],"keys":{"curve25519:DEVICE1":"curve25519-public",)"
                            R"("ed25519:DEVICE1":"ed25519-public"},"signatures":{}}})"};
            auto const first = fixture.call("POST", "/_matrix/client/v3/keys/upload", upload);
            auto const again = fixture.call("POST", "/_matrix/client/v3/keys/upload", upload);

            THEN("the servers are told once")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(first.queued == servers);
                REQUIRE(again.status == 200U);
                REQUIRE(again.queued == 0U);
            }
        }

        WHEN("she uploads cross-signing keys, and the same ones again")
        {
            auto const upload =
                merovingian::tests::fresh_cross_signing_upload_body("@alice:example.org", true, false, false);
            auto const first = fixture.call("POST", "/_matrix/client/v3/keys/device_signing/upload", upload);
            auto const again = fixture.call("POST", "/_matrix/client/v3/keys/device_signing/upload", upload);

            THEN("the servers are told once, of the devices and the keys in one transaction")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(first.queued == servers);
                REQUIRE(fixture.count_for_one_server("m.signing_key_update") == 1U);
                REQUIRE(again.status == 200U);
                REQUIRE(again.queued == 0U);
            }
        }

        // Every device ends at once here, and each EDU names the one before it in its prev_id.
        WHEN("she logs out everywhere")
        {
            auto const cost = fixture.call("POST", "/_matrix/client/v3/logout/all", "{}");

            THEN("each server gets one transaction, with every device in it, each after the one that its EDU names")
            {
                REQUIRE(cost.status == 200U);
                REQUIRE(cost.queued == servers);
                REQUIRE(fixture.count_for_one_server(R"("deleted":true)") == 5U);
                REQUIRE(fixture.count_for_one_server(R"("prev_id":[])") == 1U);
            }
        }
    }
}

SCENARIO("a pass of the idle sweep takes one place in the outbound queue for each server",
         "[integration][federation][edu][presence][security][adr-0962]")
{
    GIVEN("five idle users in a room with 40 servers")
    {
        auto fixture = Fixture{};
        auto& members = fixture.runtime().homeserver.database.rooms.back().members;
        for (auto index = 0; index < 5; ++index)
        {
            auto row = db::PersistentPresence{};
            row.user_id = "@idle" + std::to_string(index) + ":example.org";
            row.presence = "online";
            row.observed_at_ms = merovingian::homeserver::presence_now_ms() - 600'000;
            std::ignore = members.add(row.user_id);
            auto const stored = db::upsert_presence(fixture.store(), std::move(row));
            REQUIRE(stored);
        }

        WHEN("the sweep runs")
        {
            auto const cost = fixture.cost_of([&fixture] {
                std::ignore = merovingian::homeserver::run_presence_idle_sweep(fixture.runtime());
                return 200U;
            });

            THEN("each server gets one transaction about all five, for two commits")
            {
                REQUIRE(fixture.count_for_one_server(R"("presence":"unavailable")") == 5U);
                REQUIRE(cost.queued == servers);
                REQUIRE(cost.commits <= 2U);
            }
        }
    }
}
