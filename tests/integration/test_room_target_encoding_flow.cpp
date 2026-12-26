// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The dispatcher rewrites some client requests into a target for the local router, which decodes it again. The action
// and the room that a request is authorised for are the ones that run: a room ID that holds `/`, `?` or `%` never
// becomes another path, and the services behind the router refuse a suspended user themselves.

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/RemoteRoomFixture.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/RoomService.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace
{

namespace config = merovingian::config;
namespace core = merovingian::core;
namespace hs = merovingian::homeserver;
namespace remote_room = merovingian::tests::remote_room;

[[nodiscard]] auto server_config() -> config::Config
{
    auto server = config::ServerConfig{};
    server.server_name = remote_room::local_server;
    auto security = config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {std::move(server), config::ListenersConfig{},        merovingian::tests::in_memory_database_config(),
            security,          config::ClientRateLimitsConfig{}, config::LogModulesConfig{}};
}

[[nodiscard]] auto send(hs::ClientServerRuntime& runtime, std::string method, std::string target, std::string token,
                        std::string body) -> hs::LocalHttpResponse
{
    return hs::handle_client_server_request(runtime,
                                            {std::move(method), std::move(target), std::move(token), std::move(body)})
        .response;
}

[[nodiscard]] auto rooms_path(std::string_view room_id, std::string_view rest) -> std::string
{
    return "/_matrix/client/v3/rooms/" + core::percent_encode_path_component(room_id) + std::string{rest};
}

[[nodiscard]] auto events_in(hs::ClientServerRuntime const& runtime, std::string_view room_id) -> std::size_t
{
    return static_cast<std::size_t>(
        std::ranges::count_if(runtime.homeserver.database.persistent_store.events, [room_id](auto const& event) {
            return event.room_id == room_id;
        }));
}

[[nodiscard]] auto is_joined(hs::ClientServerRuntime const& runtime, std::string_view room_id, std::string_view user_id)
    -> bool
{
    return std::ranges::any_of(runtime.homeserver.database.persistent_store.memberships, [&](auto const& membership) {
        return membership.room_id == room_id && membership.user_id == user_id && membership.membership == "join";
    });
}

// The value of a string member of a flat JSON answer.
[[nodiscard]] auto member(std::string const& body, std::string_view name) -> std::string
{
    auto const marker = "\"" + std::string{name} + "\":\"";
    auto const at = body.find(marker);
    if (at == std::string::npos)
    {
        return {};
    }
    auto const start = at + marker.size();
    return body.substr(start, body.find('"', start) - start);
}

// A room of the version whose IDs the creating server chooses freely, with the local administrator and a user of
// another server in it.
auto seed_joined_room(hs::ClientServerRuntime& runtime, std::string const& room_id) -> void
{
    remote_room::seed_room_with_genesis_state_group(runtime.homeserver, room_id);
    runtime.homeserver.database.rooms.back().members.emplace_back(remote_room::local_admin);
}

auto suspend(hs::ClientServerRuntime& runtime, std::string_view user_id) -> void
{
    REQUIRE(hs::set_local_user_moderation(runtime.homeserver, remote_room::local_admin, user_id, true, false,
                                          "moderation.test", "test")
                .ok);
}

} // namespace

SCENARIO("A write to a room whose ID looks like a path lands in that room only",
         "[integration][homeserver][rooms][security]")
{
    GIVEN("a user in an ordinary room and in one that another server named after it")
    {
        auto started = hs::start_client_server(server_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.rate_limit_engine.reset();
        REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "admin", "CorrectHorse7!").ok);
        auto const login = hs::login_local_user_by_id(runtime.homeserver, remote_room::local_admin, "DEVICE1");
        REQUIRE(login.ok);
        auto const victim = std::string{"!private:local.example.org"};
        seed_joined_room(runtime, victim);
        // The rest of each path that the target of the same request would be cut to.
        for (auto const* tail : {"/send?:remote.example.org", "/state?:remote.example.org", "/join?:remote.example.org",
                                 "%2Fsend%3F:remote.example.org"})
        {
            seed_joined_room(runtime, victim + tail);
        }
        auto const events_before = events_in(runtime, victim);

        WHEN("the user sends, sets state and redacts in each of those rooms")
        {
            THEN("every event is in the room that was named, and none in the ordinary one")
            {
                for (auto const* tail : {"/send?:remote.example.org", "/state?:remote.example.org",
                                         "/join?:remote.example.org", "%2Fsend%3F:remote.example.org"})
                {
                    auto const room = victim + tail;
                    INFO("room " << room);
                    auto const before = events_in(runtime, room);
                    auto const sent = send(runtime, "PUT", rooms_path(room, "/send/m.room.message/t1"), login.value,
                                           R"({"msgtype":"m.text","body":"for this room"})");
                    INFO(sent.body);
                    REQUIRE(sent.status == 200U);
                    auto const state = send(runtime, "PUT", rooms_path(room, "/state/m.room.topic/"), login.value,
                                            R"({"topic":"of this room"})");
                    INFO(state.body);
                    REQUIRE(state.status == 200U);
                    auto const event_id = core::percent_encode_path_component(member(sent.body, "event_id"));
                    auto const redacted =
                        send(runtime, "PUT", rooms_path(room, "/redact/" + event_id + "/t2"), login.value, "{}");
                    INFO(redacted.body);
                    REQUIRE(redacted.status == 200U);
                    REQUIRE(events_in(runtime, room) == before + 3U);
                    REQUIRE(events_in(runtime, victim) == events_before);
                }
            }
        }

        WHEN("the user joins such a room again, as an alias of another server can lead to")
        {
            auto const room = victim + "/send?:remote.example.org";
            auto const joined =
                send(runtime, "POST", "/_matrix/client/v3/join/" + core::percent_encode_path_component(room),
                     login.value, "{}");

            THEN("the join is of that room, and the ordinary one has no new event")
            {
                INFO(joined.body);
                REQUIRE(joined.status == 200U);
                REQUIRE(member(joined.body, "room_id") == room);
                REQUIRE(events_in(runtime, victim) == events_before);
            }
        }

        WHEN("the user upgrades such a room")
        {
            auto const room = victim + "/state?:remote.example.org";
            auto const before = events_in(runtime, room);
            auto const upgraded =
                send(runtime, "POST", rooms_path(room, "/upgrade"), login.value, R"({"new_version":"11"})");

            THEN("the tombstone is not in the ordinary room")
            {
                INFO(upgraded.body);
                REQUIRE(upgraded.status == 200U);
                REQUIRE(events_in(runtime, room) > before);
                REQUIRE(events_in(runtime, victim) == events_before);
            }
        }
    }
}

SCENARIO("A suspended user does not join a room through the redaction endpoint",
         "[integration][homeserver][rooms][suspension][security]")
{
    GIVEN("a public room, and a suspended user who once wrote in a room of their own")
    {
        auto started = hs::start_client_server(server_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.rate_limit_engine.reset();
        REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "admin", "CorrectHorse7!").ok);
        auto const admin = hs::login_local_user_by_id(runtime.homeserver, remote_room::local_admin, "DEVICE1");
        REQUIRE(admin.ok);
        auto const mallory = hs::register_local_user(runtime.homeserver, "mallory", "CorrectHorse7!",
                                                     merovingian::tests::registration_token);
        REQUIRE(mallory.ok);
        auto const login = hs::login_local_user_by_id(runtime.homeserver, mallory.value, "DEVICE1");
        REQUIRE(login.ok);
        auto const create = [&](std::string const& token) {
            auto const created =
                send(runtime, "POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"public_chat"})");
            REQUIRE(created.status == 200U);
            return member(created.body, "room_id");
        };
        auto const public_room = create(admin.value);
        auto const own_room = create(login.value);
        auto const sent = send(runtime, "PUT", rooms_path(own_room, "/send/m.room.message/t1"), login.value,
                               R"({"msgtype":"m.text","body":"mine"})");
        REQUIRE(sent.status == 200U);
        auto const own_event = core::percent_encode_path_component(member(sent.body, "event_id"));
        suspend(runtime, mallory.value);

        WHEN("the user redacts that event in a room named after the join of the public one")
        {
            auto const answer = send(runtime, "PUT", rooms_path(public_room + "/join?", "/redact/" + own_event + "/t2"),
                                     login.value, "{}");

            THEN("the request is refused, and the user is not in the public room")
            {
                REQUIRE(answer.status != 200U);
                REQUIRE_FALSE(is_joined(runtime, public_room, mallory.value));
            }
        }

        WHEN("the user names their own event, but another room")
        {
            auto const answer =
                send(runtime, "PUT", rooms_path(public_room, "/redact/" + own_event + "/t3"), login.value, "{}");

            THEN("it does not count as an event of their own there")
            {
                REQUIRE(answer.status == 403U);
                REQUIRE(member(answer.body, "errcode") == "M_USER_SUSPENDED");
            }
        }

        WHEN("the join is asked of the room service itself")
        {
            auto const joined = hs::join_room(runtime.homeserver, login.value, public_room);

            THEN("it refuses too, whatever the request looked like")
            {
                REQUIRE_FALSE(joined.ok);
                REQUIRE(joined.status == 403U);
                REQUIRE(joined.errcode == "M_USER_SUSPENDED");
                REQUIRE_FALSE(is_joined(runtime, public_room, mallory.value));
            }
        }

        WHEN("the account is locked, suspended as well or not, and the join is asked of the room service itself")
        {
            for (auto const suspended : {false, true})
            {
                REQUIRE(hs::set_local_user_moderation(runtime.homeserver, remote_room::local_admin, mallory.value,
                                                      suspended, true, "moderation.test", "test")
                            .ok);
                auto const joined = hs::join_room(runtime.homeserver, login.value, public_room);
                CHECK_FALSE(joined.ok);
                CHECK(joined.status == 401U);
                CHECK(joined.errcode == "M_USER_LOCKED");
            }

            THEN("it refuses each time, and the user is not in the room")
            {
                REQUIRE_FALSE(is_joined(runtime, public_room, mallory.value));
            }
        }

        WHEN("the user redacts it in its own room")
        {
            auto const answer =
                send(runtime, "PUT", rooms_path(own_room, "/redact/" + own_event + "/t4"), login.value, "{}");

            THEN("that is allowed, as the specification says")
            {
                REQUIRE(answer.status == 200U);
            }
        }
    }
}
