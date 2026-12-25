// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Run-3 C19 (ADR-0671). A client's POST /keys/query looped over every row of the device-key table once for each
// requested local user that asked for all devices, and capped nothing, so a request of 25,000 users cost
// users x table rows under the runtime lock. Policy: the requested user's own device-key rows are read through the
// index (`device_table_rows_examined` counts them), and a query naming more than
// `federation::max_key_request_entries` users and devices is 413 M_TOO_LARGE before any lookup.
//
// Spec: client-server-api.md, POST /keys/query (states no size limit; 413 M_TOO_LARGE is the spec's code for a
// request the server refuses as too large).

#include "../support/E2eeCapsSupport.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/database/PersistentDeviceKey.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/KeyQuery.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/TestOnlyForcedOutboundResolution.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <array>
#include <charconv>
#include <cstddef>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>

namespace
{

namespace hs = merovingian::homeserver;
using merovingian::tests::caps_config;
using merovingian::tests::register_and_login_alice;

[[nodiscard]] auto device_key_json(std::string_view user, std::string_view device) -> std::string
{
    return std::string{R"({"algorithms":["m.megolm.v1.aes-sha2"],"device_id":")"} + std::string{device} +
           R"(","keys":{"ed25519:)" + std::string{device} + R"(":"key"},"user_id":")" + std::string{user} + R"("})";
}

auto add_device_keys(hs::ClientServerRuntime& runtime, std::string const& user, std::size_t devices) -> void
{
    for (auto index = std::size_t{0U}; index < devices; ++index)
    {
        auto const device = "K" + std::to_string(index);
        REQUIRE(merovingian::database::store_device_key(runtime.homeserver.database.persistent_store,
                                                        {user, device, device_key_json(user, device)}));
    }
}

[[nodiscard]] auto post(hs::ClientServerRuntime& runtime, std::string const& token, std::string_view path,
                        std::string body) -> hs::LocalHttpResponse
{
    return hs::handle_client_server_request(runtime, {"POST", std::string{path}, token, std::move(body)}).response;
}

// {"<section>":{"@u0:example.org":<value>, ...}} naming `count` local users.
[[nodiscard]] auto request_naming(std::string_view section, std::size_t count, std::string_view value) -> std::string
{
    auto body = std::string{"{\""} + std::string{section} + "\":{";
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        body += index == 0U ? "" : ",";
        body += "\"@u" + std::to_string(index) + ":example.org\":" + std::string{value};
    }
    body += "}}";
    return body;
}

constexpr auto cap = merovingian::federation::max_key_request_entries;

[[nodiscard]] auto occurrences(std::string_view text, std::string_view part) -> std::size_t
{
    auto count = std::size_t{0U};
    for (auto at = text.find(part); at != std::string_view::npos; at = text.find(part, at + part.size()))
    {
        ++count;
    }
    return count;
}

// {"device_keys":{"<user>":["K0", ... `repeats` times, "K1"]}}
[[nodiscard]] auto query_repeating_k0(std::string_view user, std::size_t repeats) -> std::string
{
    auto body = std::string{R"({"device_keys":{")"} + std::string{user} + R"(":[)";
    for (auto index = std::size_t{0U}; index < repeats; ++index)
    {
        body += R"("K0",)";
    }
    return body + R"("K1"]}})";
}

// Answers one HTTPS request with an empty key query answer and returns that request, its body included.
[[nodiscard]] auto answer_one_key_query(merovingian::net::TcpAcceptor& acceptor,
                                        hs::TlsServerContext& context) -> std::string
{
    auto const descriptor = merovingian::tests::tls_mock::accept_loopback(acceptor, 5000);
    if (descriptor < 0)
    {
        return {};
    }
    auto const owned = merovingian::core::SocketHandle{descriptor};
    auto accepted = hs::accept_tls_connection(context, descriptor, 5000);
    if (!accepted.connection.has_value())
    {
        return {};
    }
    auto request = std::string{};
    auto buffer = std::array<char, 8192>{};
    auto wanted = std::string::npos;
    while (request.size() < wanted)
    {
        auto const count = accepted.connection->read(buffer.data(), buffer.size());
        if (count <= 0)
        {
            break;
        }
        request.append(buffer.data(), static_cast<std::size_t>(count));
        auto const header_end = request.find("\r\n\r\n");
        if (wanted == std::string::npos && header_end != std::string::npos)
        {
            auto constexpr name = std::string_view{"Content-Length: "};
            auto length = std::size_t{0U};
            if (auto const at = request.find(name); at != std::string::npos)
            {
                std::ignore = std::from_chars(request.data() + at + name.size(), request.data() + header_end, length);
            }
            wanted = header_end + 4U + length;
        }
    }
    std::ignore =
        accepted.connection->write(merovingian::tests::tls_mock::json_http_response("200 OK", R"({"device_keys":{}})"));
    return request;
}

} // namespace

SCENARIO("a client key query reads the requested user's own device keys, not the whole table",
         "[homeserver][client-server][e2ee][cost][security][c19]")
{
    GIVEN("many other users' device keys and one user with three device keys and no device rows")
    {
        auto started = hs::start_client_server(caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login_alice(runtime);
        for (auto index = std::size_t{0U}; index < 300U; ++index)
        {
            add_device_keys(runtime, "@other" + std::to_string(index) + ":example.org", 2U);
        }
        add_device_keys(runtime, "@ghost:example.org", 3U);
        auto const& store = runtime.homeserver.database.persistent_store;

        WHEN("the user is queried for all of their devices")
        {
            auto const before = store.device_table_rows_examined.value();
            auto const response =
                post(runtime, token, "/_matrix/client/v3/keys/query", R"({"device_keys":{"@ghost:example.org":[]}})");

            THEN("their three devices are answered and exactly their three rows were read")
            {
                REQUIRE(response.status == 200U);
                for (auto const* device : {"K0", "K1", "K2"})
                {
                    REQUIRE(response.body.find(std::string{"\"device_id\":\""} + device + "\"") != std::string::npos);
                }
                REQUIRE(store.device_table_rows_examined.value() - before == 3U);
            }
        }
    }
}

SCENARIO("a client key query naming more than the entry cap is refused whole",
         "[homeserver][client-server][e2ee][cost][security][c19]")
{
    GIVEN("a logged-in user")
    {
        auto started = hs::start_client_server(caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login_alice(runtime);

        WHEN("a query names one user more than the cap")
        {
            auto const refused =
                post(runtime, token, "/_matrix/client/v3/keys/query", request_naming("device_keys", cap + 1U, "[]"));
            auto const served =
                post(runtime, token, "/_matrix/client/v3/keys/query", request_naming("device_keys", cap, "[]"));

            THEN("it is 413 M_TOO_LARGE, and a query at the cap is served")
            {
                REQUIRE(refused.status == 413U);
                REQUIRE(refused.body.find("M_TOO_LARGE") != std::string::npos);
                REQUIRE(served.status == 200U);
            }
        }
    }
}

// Each repeat of a device used to add that device's whole document (up to 16 KiB) to the answer and a scan of every
// device this server knows; the entry cap counts entries, not what they produce (ADR-0912).
SCENARIO("a client key query answers each named device once, however often the list repeats it",
         "[homeserver][client-server][e2ee][cost][security]")
{
    GIVEN("a local user with two devices")
    {
        auto started = hs::start_client_server(caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login_alice(runtime);
        add_device_keys(runtime, "@ghost:example.org", 2U);
        auto const& store = runtime.homeserver.database.persistent_store;

        WHEN("one of them is named 5,000 times and the other once")
        {
            auto const before = store.device_table_rows_examined.value();
            auto const once =
                post(runtime, token, "/_matrix/client/v3/keys/query", query_repeating_k0("@ghost:example.org", 1U));
            auto const rows_once = store.device_table_rows_examined.value() - before;
            auto const repeated =
                post(runtime, token, "/_matrix/client/v3/keys/query", query_repeating_k0("@ghost:example.org", 5'000U));
            auto const rows_repeated = store.device_table_rows_examined.value() - before - rows_once;

            THEN("the answer is the one a list without repeats gets, for the same number of rows read")
            {
                REQUIRE(once.status == 200U);
                REQUIRE(repeated.status == 200U);
                CHECK(occurrences(repeated.body, R"("device_id":"K0")") == 1U);
                CHECK(occurrences(repeated.body, R"("device_id":"K1")") == 1U);
                CHECK((repeated.body == once.body));
                CHECK(rows_repeated == rows_once);
            }
        }
    }
}

SCENARIO("a client key query asks another server for each named device once",
         "[homeserver][client-server][federation][e2ee][cost][security]")
{
    GIVEN("a reachable server on which a user has devices")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = hs::start_client_server(caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = register_and_login_alice(runtime);
        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto context = hs::make_tls_server_context(certificate.certificate_file, certificate.private_key_file);
        REQUIRE(context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        runtime.homeserver.test_forced_outbound_resolution["peer.example.net"] = hs::TestOnlyForcedOutboundResolution{
            "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};

        WHEN("a client names one of the user's devices 200 times and another once")
        {
            auto request = std::string{};
            auto server = std::thread{[&] {
                request = answer_one_key_query(acceptor, *context.context);
            }};
            auto const response = post(runtime, token, "/_matrix/client/v3/keys/query",
                                       query_repeating_k0("@ghost:peer.example.net", 200U));
            server.join();

            THEN("the request to that server names each of them once")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(request.find("/_matrix/federation/v1/user/keys/query") != std::string::npos);
                CHECK(occurrences(request, R"("K0")") == 1U);
                CHECK(occurrences(request, R"("K1")") == 1U);
            }
        }
    }
}
