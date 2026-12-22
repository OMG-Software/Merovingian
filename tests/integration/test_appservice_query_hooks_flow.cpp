// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |        APPLICATION SERVICE USER / ROOM-ALIAS QUERY HOOKS                 |
// |                                                                         |
// |  Spec: Matrix Application Service API v1.19, "User IDs" and             |
// |        "Room Aliases".                                                  |
// |  URL:  ../../docs/matrix-v1.19-spec/application-service-api.md          |
// |                                                                         |
// |  When an identifier inside an appservice's namespace is unknown         |
// |  locally, the homeserver asks that appservice before answering 404 —    |
// |  a bridge materialises users and rooms on demand, so a flat 404 makes   |
// |  the namespace pointless. These drive a real local mock appservice and  |
// |  assert on the bytes the homeserver actually put on the wire, because   |
// |  the outbound half existed as dead code before and still compiled.      |
// +-------------------------------------------------------------------------+

#include "../support/MasterKey.hpp"
#include "../support/OwnerReadOnlyFile.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/ScopedThreadJoin.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace
{

using namespace merovingian::tests;

// One-shot plain-HTTP mock appservice: accepts a single connection, reads the
// request headers, replies, and closes. `captured_request` stays empty when no
// connection ever arrives, which is how the "must not be queried" cases assert
// that the homeserver kept quiet.
auto run_one_shot_appservice_server(merovingian::net::TcpAcceptor& acceptor, std::string const& http_response,
                                    std::string* captured_request) noexcept -> void
{
    auto const client_fd = tls_mock::accept_loopback(acceptor, 2000);
    if (client_fd < 0)
    {
        return;
    }
    auto buffer = std::array<char, 8192>{};
    auto request_bytes = std::string{};
    while (request_bytes.find("\r\n\r\n") == std::string::npos)
    {
        auto const bytes_read = ::read(client_fd, buffer.data(), buffer.size());
        if (bytes_read <= 0)
        {
            break;
        }
        request_bytes.append(buffer.data(), static_cast<std::size_t>(bytes_read));
        if (static_cast<std::size_t>(bytes_read) < buffer.size())
        {
            break;
        }
    }
    if (captured_request != nullptr)
    {
        *captured_request = request_bytes;
    }
    std::ignore = ::write(client_fd, http_response.data(), http_response.size());
    ::close(client_fd);
}

// A registration claiming `@_bridge_.*` users and `#_bridge_.*` aliases.
[[nodiscard]] auto config_with_namespaced_appservice(std::filesystem::path const& registration_path,
                                                     std::uint16_t mock_port) -> merovingian::config::Config
{
    {
        auto out = std::ofstream{registration_path, std::ios::binary};
        out << R"({
            "id": "bridge",
            "url": "http://127.0.0.1:)"
            << mock_port << R"(",
            "as_token": "as-token-value",
            "hs_token": "hs-token-value",
            "sender_localpart": "_bridge_bot",
            "namespaces": {
                "users": [{"exclusive": true, "regex": "@_bridge_.*"}],
                "aliases": [{"exclusive": true, "regex": "#_bridge_.*"}],
                "rooms": []
            },
            "protocols": []
        })";
        out.close();
        REQUIRE(out.good());
    }
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    enable_token_registration(security);
    auto config = merovingian::config::Config{
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
    merovingian::tests::make_owner_read_only(registration_path);
    config.appservice().registration_files = {registration_path.string()};
    return config;
}

[[nodiscard]] auto register_and_login(merovingian::homeserver::ClientServerRuntime& runtime,
                                      std::string const& localpart) -> std::string
{
    auto const reg = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/register", {}, registration_json(localpart, "CorrectHorse7!")});
    REQUIRE(reg.response.status == 200U);
    auto const token_key = std::string{"\"access_token\":\""};
    auto const start = reg.response.body.find(token_key);
    REQUIRE(start != std::string::npos);
    auto const value_start = start + token_key.size();
    auto const value_end = reg.response.body.find('"', value_start);
    REQUIRE(value_end != std::string::npos);
    return reg.response.body.substr(value_start, value_end - value_start);
}

} // namespace

SCENARIO("an unknown room alias inside an appservice namespace is queried before 404",
         "[appservice][integration][queryhooks]")
{
    GIVEN("an appservice claiming #_bridge_.* and a mock server that declines the alias")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-queryhook-alias", ".json");
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        auto started = merovingian::homeserver::start_client_server(config_with_namespaced_appservice(path, port));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login(runtime, "alice");

        auto captured = std::string{};
        auto server_thread = std::thread{[&] {
            run_one_shot_appservice_server(acceptor, tls_mock::json_http_response("404 Not Found", "{}"), &captured);
        }};
        auto const join = tls_mock::ScopedThreadJoin{server_thread};

        WHEN("a client resolves an alias in that namespace that the homeserver does not know")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/directory/room/%23_bridge_chan%3Aexample.org", token, {}});
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the homeserver asked the owning appservice for it")
            {
                REQUIRE(captured.find("/_matrix/app/v1/rooms/") != std::string::npos);
            }

            THEN("the query carried the appservice's hs_token")
            {
                // The hs_token authenticates the homeserver TO the appservice;
                // a bridge must be able to tell a real homeserver call from an
                // attacker's, so its absence would be a security defect, not a
                // cosmetic one.
                REQUIRE(captured.find("hs-token-value") != std::string::npos);
            }

            THEN("a declining appservice still yields 404, not a transport error")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// ADR-0613: no identifier over 255 bytes reaches a namespace's regular expression from these unauthenticated routes.
SCENARIO("A lookup naming an identifier over 255 bytes is refused before any appservice is asked",
         "[appservice][integration][queryhooks][security][gate-m]")
{
    GIVEN("an appservice claiming #_bridge_.* and @_bridge_.*, and a mock server")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-queryhook-long", ".json");
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        auto started = merovingian::homeserver::start_client_server(config_with_namespaced_appservice(path, port));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login(runtime, "alice");
        auto const suffix = std::string{":example.org"};
        auto const of_length = [&suffix](std::string const& prefix, std::size_t bytes) {
            return prefix + std::string(bytes - prefix.size() - suffix.size(), 'a') + suffix;
        };
        auto const encoded = [](std::string value) {
            value.replace(0U, 1U, value.front() == '#' ? "%23" : "%40");
            value.replace(value.find(':'), 1U, "%3A");
            return value;
        };

        WHEN("an alias of 256 bytes is resolved")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime,
                {"GET", "/_matrix/client/v3/directory/room/" + encoded(of_length("#_bridge_", 256U)), token, {}});

            THEN("it is 400 M_INVALID_PARAM")
            {
                CHECK(response.response.status == 400U);
                CHECK(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        WHEN("a user ID of 256 bytes is looked up, for the profile and for one field")
        {
            auto const target = encoded(of_length("@_bridge_", 256U));
            auto const profile = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/profile/" + target, {}, {}});
            auto const field = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/profile/" + target + "/displayname", {}, {}});

            THEN("both are 400 M_INVALID_PARAM")
            {
                CHECK(profile.response.status == 400U);
                CHECK(profile.response.body.find("M_INVALID_PARAM") != std::string::npos);
                CHECK(field.response.status == 400U);
            }
        }

        WHEN("an alias of exactly 255 bytes is resolved")
        {
            auto captured = std::string{};
            auto server_thread = std::thread{[&] {
                run_one_shot_appservice_server(acceptor, tls_mock::json_http_response("404 Not Found", "{}"),
                                               &captured);
            }};
            auto const join = tls_mock::ScopedThreadJoin{server_thread};
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime,
                {"GET", "/_matrix/client/v3/directory/room/" + encoded(of_length("#_bridge_", 255U)), token, {}});
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the owning appservice is asked as for any other alias in its namespace")
            {
                CHECK(captured.find("/_matrix/app/v1/rooms/") != std::string::npos);
                CHECK(response.response.status == 404U);
            }
        }
    }
}

SCENARIO("an unknown alias outside every appservice namespace is not sent to any appservice",
         "[appservice][integration][queryhooks][security]")
{
    GIVEN("the same appservice, claiming only #_bridge_.*")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-queryhook-alias-outside", ".json");
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        auto started = merovingian::homeserver::start_client_server(config_with_namespaced_appservice(path, port));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login(runtime, "alice");

        auto captured = std::string{};
        auto server_thread = std::thread{[&] {
            run_one_shot_appservice_server(acceptor, tls_mock::json_http_response("200 OK", "{}"), &captured);
        }};
        auto const join = tls_mock::ScopedThreadJoin{server_thread};

        WHEN("a client resolves an unrelated unknown alias")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/directory/room/%23nobody%3Aexample.org", token, {}});
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("no appservice was contacted")
            {
                // Querying outside an appservice's namespace would tell a
                // bridge which aliases unrelated clients are looking up.
                REQUIRE(captured.empty());
            }

            THEN("the client still gets 404")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

SCENARIO("an unknown user inside an appservice namespace is queried before 404",
         "[appservice][integration][queryhooks]")
{
    GIVEN("an appservice claiming @_bridge_.* and a mock server that declines the user")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-queryhook-user", ".json");
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        auto started = merovingian::homeserver::start_client_server(config_with_namespaced_appservice(path, port));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login(runtime, "alice");

        auto captured = std::string{};
        auto server_thread = std::thread{[&] {
            run_one_shot_appservice_server(acceptor, tls_mock::json_http_response("404 Not Found", "{}"), &captured);
        }};
        auto const join = tls_mock::ScopedThreadJoin{server_thread};

        WHEN("a client fetches the profile of an unknown user in that namespace")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/profile/%40_bridge_alice%3Aexample.org", token, {}});
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the homeserver asked the owning appservice for it")
            {
                REQUIRE(captured.find("/_matrix/app/v1/users/") != std::string::npos);
            }

            THEN("a declining appservice still yields 404")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}
