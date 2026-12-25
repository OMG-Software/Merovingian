// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// ADR-0981: the room directory keeps what it read of each room's state. A request without an account cannot make the
// server parse a room again, and every change of a room is visible in the next answer, to clients and to servers.

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/federation/PublicRoomsRequest.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/PublicRooms.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace config = merovingian::config;
namespace hs = merovingian::homeserver;

[[nodiscard]] auto server_config() -> config::Config
{
    auto security = config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {config::ServerConfig{},
            config::ListenersConfig{},
            merovingian::tests::in_memory_database_config(),
            security,
            config::ClientRateLimitsConfig{},
            config::LogModulesConfig{}};
}

// The body of a request that must succeed.
[[nodiscard]] auto call(hs::ClientServerRuntime& runtime, std::string method, std::string target, std::string token,
                        std::string body) -> std::string
{
    auto const answer = hs::handle_client_server_request(
        runtime, {std::move(method), std::move(target), std::move(token), std::move(body)});
    INFO(answer.response.body);
    REQUIRE(answer.response.status == 200U);
    return answer.response.body;
}

[[nodiscard]] auto member(std::string const& body, std::string_view name) -> std::string
{
    auto const answer = merovingian::tests::parse_object(body);
    auto const* const value = merovingian::tests::string_member(answer, name);
    REQUIRE(value != nullptr);
    return *value;
}

// What the client endpoints list, without an account and in a search for spaces, and what the federation endpoint
// lists. All must agree on the room.
[[nodiscard]] auto listing(hs::ClientServerRuntime& runtime, std::string const& token) -> std::string
{
    auto const listed = call(runtime, "GET", "/_matrix/client/v3/publicRooms", {}, {});
    CHECK(call(runtime, "POST", "/_matrix/client/v3/publicRooms", token, "{}") == listed);
    CHECK(call(runtime, "POST", "/_matrix/client/v3/publicRooms", token, R"({"filter":{"room_types":["m.space"]}})") ==
          listed);
    CHECK(hs::serve_federation_public_rooms(runtime.homeserver, merovingian::federation::PublicRoomsRequest{}) ==
          listed);
    return listed;
}

} // namespace

SCENARIO("The room directory parses a room once and shows each change of it at once",
         "[integration][public_rooms][security][adr-0981]")
{
    GIVEN("a published space with a name and a topic, which was listed")
    {
        auto started = hs::start_client_server(server_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.rate_limit_engine.reset();
        REQUIRE(hs::bootstrap_admin_user(runtime.homeserver, "admin", "CorrectHorse7!").ok);
        auto const token = hs::login_local_user_by_id(runtime.homeserver, "@admin:example.org", "DEVICE1").value;
        auto const room_id =
            member(call(runtime, "POST", "/_matrix/client/v3/createRoom", token,
                        R"({"preset":"public_chat","visibility":"public","name":"First name","topic":"First topic",)"
                        R"("creation_content":{"type":"m.space"}})"),
                   "room_id");
        auto const room = "/_matrix/client/v3/rooms/" + merovingian::core::percent_encode_path_component(room_id);
        auto const& summaries = runtime.homeserver.public_room_summaries;
        auto const first = listing(runtime, token);
        REQUIRE(first.contains(R"("name":"First name")"));
        REQUIRE(first.contains(R"("topic":"First topic")"));
        auto const parsed = summaries.parsed_events();
        REQUIRE(parsed > 0U);

        WHEN("it is listed again")
        {
            auto const again = listing(runtime, token);

            THEN("no event is parsed")
            {
                CHECK(again == first);
                CHECK(summaries.parsed_events() == parsed);
            }
        }

        WHEN("the name changes")
        {
            std::ignore = call(runtime, "PUT", room + "/state/m.room.name", token, R"({"name":"Second name"})");
            auto const changed = listing(runtime, token);

            THEN("the new name is listed, and only its event was parsed")
            {
                CHECK(changed.contains(R"("name":"Second name")"));
                CHECK_FALSE(changed.contains("First name"));
                CHECK(changed.contains(R"("topic":"First topic")"));
                CHECK(summaries.parsed_events() == parsed + 1U);
            }
        }

        WHEN("the event of the topic is redacted")
        {
            auto const event_id = member(
                call(runtime, "PUT", room + "/state/m.room.topic", token, R"({"topic":"Second topic"})"), "event_id");
            REQUIRE(listing(runtime, token).contains("Second topic"));
            std::ignore = call(runtime, "PUT",
                               room + "/redact/" + merovingian::core::percent_encode_path_component(event_id) + "/t1",
                               token, "{}");
            auto const redacted = listing(runtime, token);

            THEN("the topic is gone and the name is not")
            {
                CHECK_FALSE(redacted.contains(R"("topic":)"));
                CHECK(redacted.contains(R"("name":"First name")"));
            }
        }

        WHEN("a user joins and sends a message, which moves the room's state revision")
        {
            std::ignore = call(runtime, "POST", "/_matrix/client/v3/register", {},
                               merovingian::tests::registration_json("bob", "CorrectHorse7!"));
            auto const bob = hs::login_local_user_by_id(runtime.homeserver, "@bob:example.org", "DEVICE2").value;
            std::ignore = call(runtime, "POST", room + "/join", bob, "{}");
            std::ignore =
                call(runtime, "PUT", room + "/send/m.room.message/m1", bob, R"({"body":"b","msgtype":"m.text"})");
            auto const joined = listing(runtime, token);

            THEN("the member is counted and no event is parsed")
            {
                CHECK(joined.contains(R"("num_joined_members":2)"));
                CHECK(summaries.parsed_events() == parsed);
            }
        }
    }
}
