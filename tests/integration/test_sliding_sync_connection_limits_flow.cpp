// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Security audit run-1 (ADR-0975): everything that a sliding sync connection keeps is counted, a user and the server
// have a limit each, and the connections of a device end with the device.

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/sync/SlidingSyncConnectionKey.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace
{

namespace hs = merovingian::homeserver;

[[nodiscard]] auto test_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

[[nodiscard]] auto member_of(std::string const& body, std::string_view name) -> std::string
{
    auto const key = '"' + std::string{name} + R"(":")";
    auto const at = body.find(key);
    REQUIRE(at != std::string::npos);
    auto const start = at + key.size();
    return body.substr(start, body.find('"', start) - start);
}

auto register_user(hs::ClientServerRuntime& rt, std::string const& name) -> void
{
    rt.rate_limit_engine.reset();
    REQUIRE(
        hs::handle_client_server_request(
            rt,
            {"POST", "/_matrix/client/v3/register", {}, merovingian::tests::registration_json(name, "CorrectHorse7!")})
            .response.status == 200U);
}

[[nodiscard]] auto login(hs::ClientServerRuntime& rt, std::string const& name, std::string const& device) -> std::string
{
    rt.rate_limit_engine.reset();
    auto const answer = hs::handle_client_server_request(
        rt, {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":")" + name +
                 R"("},"password":"CorrectHorse7!","device_id":")" + device + R"("})"});
    REQUIRE(answer.response.status == 200U);
    return member_of(answer.response.body, "access_token");
}

auto create_rooms(hs::ClientServerRuntime& rt, std::string const& token, std::size_t count) -> void
{
    for (auto number = std::size_t{0U}; number < count; ++number)
    {
        rt.rate_limit_engine.reset();
        REQUIRE(hs::handle_client_server_request(rt, {"POST", "/_matrix/client/v3/createRoom", token, "{}"})
                    .response.status == 200U);
    }
}

[[nodiscard]] auto sync_once(hs::ClientServerRuntime& rt, std::string const& token, std::string const& body,
                             std::string const& pos = {}) -> hs::LocalHttpResponse
{
    rt.rate_limit_engine.reset();
    auto const target = "/_matrix/client/unstable/org.matrix.msc4186/sync" + (pos.empty() ? "" : "?pos=" + pos);
    return hs::handle_client_server_request(rt, {"POST", target, token, body}, /*can_wait=*/false).response;
}

// `lists` lists without a range, so each holds every room.
[[nodiscard]] auto many_lists(std::string_view conn_id, std::size_t lists) -> std::string
{
    auto body = R"({"conn_id":")" + std::string{conn_id} + R"(","lists":{)";
    for (auto number = std::size_t{0U}; number < lists; ++number)
    {
        body += (number == 0U ? "" : ",") + ('"' + std::to_string(number)) + R"(":{"timeline_limit":1})";
    }
    return body + "}}";
}

[[nodiscard]] auto account_post(hs::ClientServerRuntime& rt, std::string const& target, std::string const& token,
                                std::string const& body) -> std::uint16_t
{
    rt.rate_limit_engine.reset();
    return hs::handle_client_server_request(rt, {"POST", target, token, body}).response.status;
}

} // namespace

SCENARIO("A room subscription that is not a room ID is refused and nothing of it is kept",
         "[homeserver][sliding-sync][retained-size][security][integration]")
{
    GIVEN("a user with a device")
    {
        auto started = hs::start_client_server(test_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        register_user(rt, "alice");
        auto const token = login(rt, "alice", "PHONE");

        WHEN("a request subscribes to 100 names of 10 KB, with the account data extension")
        {
            auto body =
                std::string{R"({"conn_id":"c","extensions":{"account_data":{"enabled":true}},"room_subscriptions":{)"};
            for (auto number = 100; number < 200; ++number)
            {
                body += (number == 100 ? "\"!" : ",\"!") + std::to_string(number) + std::string(10'000U, 'r') +
                        R"(":{"timeline_limit":1})";
            }
            auto const answer = sync_once(rt, token, body + "}}");

            THEN("it is refused, and no connection was made")
            {
                REQUIRE(answer.status == 400U);
                REQUIRE(answer.body.contains("M_INVALID_PARAM"));
                REQUIRE(rt.homeserver.sliding_sync_connections.empty());
            }
        }
    }
}

SCENARIO("The sliding sync connections of a device end with it",
         "[homeserver][sliding-sync][retained-size][security][integration]")
{
    GIVEN("a user with a connection on each of three devices, and another user with one")
    {
        auto started = hs::start_client_server(test_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        register_user(rt, "alice");
        register_user(rt, "bob");
        auto const phone = login(rt, "alice", "PHONE");
        auto const laptop = login(rt, "alice", "LAPTOP");
        auto const tablet = login(rt, "alice", "TABLET");
        auto const other = login(rt, "bob", "PHONE");
        for (auto const& token : {phone, laptop, tablet})
        {
            REQUIRE(sync_once(rt, token, many_lists("c", 1U)).status == 200U);
        }
        auto const other_first = sync_once(rt, other, many_lists("c", 1U));
        REQUIRE(other_first.status == 200U);
        auto const other_pos = member_of(other_first.body, "pos");
        // Bob's device has the same ID as one of Alice's: an ID alone must not decide which connections end.
        auto const& connections = rt.homeserver.sliding_sync_connections;
        REQUIRE(connections.size() == 4U);

        WHEN("one device is logged out")
        {
            REQUIRE(account_post(rt, "/_matrix/client/v3/logout", phone, "{}") == 200U);

            THEN("its connection is gone and the others are not")
            {
                REQUIRE(connections.size() == 3U);
                // The index must let go of it too, or it grows with every login.
                REQUIRE(connections.index_size() == 3U);
            }
        }
        WHEN("the user logs out everywhere")
        {
            REQUIRE(account_post(rt, "/_matrix/client/v3/logout/all", phone, "{}") == 200U);

            THEN("only the other user's connection is left")
            {
                REQUIRE(connections.size() == 1U);
            }
        }
        WHEN("one device deletes another")
        {
            auto const auth = std::string{R"("auth":{"type":"m.login.password","identifier":{"type":"m.id.user",)"
                                          R"("user":"alice"},"password":"CorrectHorse7!","session":")"};
            auto const asked = hs::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/delete_devices", phone, R"({"devices":["LAPTOP"]})"});
            REQUIRE(asked.response.status == 401U);
            REQUIRE(account_post(rt, "/_matrix/client/v3/delete_devices", phone,
                                 R"({"devices":["LAPTOP"],)" + auth + member_of(asked.response.body, "session") +
                                     R"("}})") == 200U);

            THEN("the deleted device's connection is gone")
            {
                REQUIRE(connections.size() == 3U);
            }
        }
        WHEN("the password is changed and the other devices are signed out")
        {
            auto const auth = std::string{R"("auth":{"type":"m.login.password","identifier":{"type":"m.id.user",)"
                                          R"("user":"alice"},"password":"CorrectHorse7!","session":")"};
            auto const change = std::string{R"({"new_password":"BrandNewPass9!","logout_devices":true)"};
            auto const asked = hs::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/account/password", phone, change + "}"});
            REQUIRE(asked.response.status == 401U);
            REQUIRE(account_post(rt, "/_matrix/client/v3/account/password", phone,
                                 change + "," + auth + member_of(asked.response.body, "session") + R"("}})") == 200U);

            THEN("this device keeps its connection and the other two lose theirs")
            {
                REQUIRE(connections.size() == 2U);
            }
        }
        // The other user's connection is still known: a request that names its position goes on from there.
        auto const other_goes_on = [&] {
            return sync_once(rt, other, many_lists("c", 1U), other_pos).status == 200U;
        };
        WHEN("a refresh token that was used before is used again")
        {
            auto const first = hs::issue_refresh_token_for_session(rt.homeserver, "@alice:example.org", "PHONE");
            REQUIRE(first.ok);
            auto const second = hs::refresh_local_session(rt.homeserver, first.value);
            REQUIRE(second.ok);
            // The answer may have been lost while the new pair is unused, so it is used first.
            REQUIRE(hs::refresh_local_session(rt.homeserver, second.refresh_token).ok);
            REQUIRE(connections.size() == 4U);
            REQUIRE_FALSE(hs::refresh_local_session(rt.homeserver, first.value).ok);

            THEN("the device's connection is gone and the others are not")
            {
                REQUIRE(connections.size() == 3U);
                REQUIRE(other_goes_on());
            }
        }
        WHEN("the account is deactivated")
        {
            REQUIRE(hs::deactivate_local_user(rt.homeserver, phone).ok);

            THEN("only the other user's connection is left")
            {
                REQUIRE(connections.size() == 1U);
                REQUIRE(other_goes_on());
            }
        }
        WHEN("the password is set without a session, and the devices are signed out")
        {
            REQUIRE(hs::reset_local_user_password(rt.homeserver, "@alice:example.org", "BrandNewPass9!", true).ok);

            THEN("only the other user's connection is left")
            {
                REQUIRE(connections.size() == 1U);
                REQUIRE(other_goes_on());
            }
        }
    }
}

SCENARIO("A user with many rooms is served, and the connections of all its devices stay within a limit",
         "[homeserver][sliding-sync][retained-size][security][integration]")
{
    GIVEN("a user in 60 rooms with three devices")
    {
        auto started = hs::start_client_server(test_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        register_user(rt, "alice");
        auto tokens = std::vector<std::string>{};
        for (auto const* device : {"PHONE", "LAPTOP", "TABLET"})
        {
            tokens.push_back(login(rt, "alice", device));
        }
        create_rooms(rt, tokens.front(), 60U);
        auto const& connections = rt.homeserver.sliding_sync_connections;
        auto const alice = merovingian::sync::sliding_sync_user_prefix("@alice:example.org");

        WHEN("each device opens four connections of 20 lists that hold every room")
        {
            for (auto const& token : tokens)
            {
                for (auto const* conn : {"1", "2", "3", "4"})
                {
                    auto const first = sync_once(rt, token, many_lists(conn, 20U));
                    REQUIRE(first.status == 200U);
                    REQUIRE(sync_once(rt, token, many_lists(conn, 20U), member_of(first.body, "pos")).status == 200U);
                }
            }

            THEN("all are kept, and the windows cost four bytes a place and not a room ID")
            {
                REQUIRE(connections.size() == 12U);
                REQUIRE(connections.retained_bytes_of(alice) < 12U * 100'000U);
            }
        }
        WHEN("the user's limit has room for only a few such connections")
        {
            auto const probe = sync_once(rt, tokens.front(), many_lists("probe", 20U));
            REQUIRE(probe.status == 200U);
            auto const limit = connections.retained_bytes_of(alice) * 4U;
            rt.limits.sliding_sync.retained_state_bytes_per_user = limit;
            for (auto const& token : tokens)
            {
                for (auto const* conn : {"1", "2", "3", "4"})
                {
                    REQUIRE(sync_once(rt, token, many_lists(conn, 20U)).status == 200U);
                    REQUIRE(connections.retained_bytes_of(alice) <= limit);
                }
            }

            THEN("the connections unused for the longest time gave way, and one of them starts again in full")
            {
                REQUIRE(connections.size() < 12U);
                auto const again = sync_once(rt, tokens.front(), many_lists("probe", 1U), member_of(probe.body, "pos"));
                REQUIRE(again.status == 200U);
                REQUIRE(again.body.contains(R"("initial":true)"));
            }
        }
        WHEN("one connection alone would keep more than the user's limit")
        {
            rt.limits.sliding_sync.retained_state_bytes_per_user = 20'000U;
            auto const answer = sync_once(rt, tokens.front(), many_lists("1", 20U));

            THEN("it is refused and not kept")
            {
                REQUIRE(answer.status == 400U);
                REQUIRE(connections.empty());
            }
        }
    }
}
