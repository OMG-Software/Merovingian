// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/FreeParseMemory.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
//
// The space hierarchy across federation, end to end.
//
// A space can link to rooms this server holds no state for. The client
// hierarchy must ask the servers named in the link's `via` for them
// (`GET /_matrix/federation/v1/hierarchy/{roomId}`), keep what that server says
// only for what the requesting user may see, and never let the remote answer
// widen what a local user is shown.
//
// Spec: Matrix Client-Server API v1.19, GET /_matrix/client/v1/rooms/{roomId}/hierarchy
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidhierarchy
//       ("In the case where the server does not have access to the state of a child room, it can
//       request the information over federation with the GET /hierarchy API.")
// Spec: Matrix Server-Server API v1.19, GET /_matrix/federation/v1/hierarchy/{roomId}
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1hierarchyroomid
//
// The same federation route answers GET /_matrix/client/v1/room_summary/{roomIdOrAlias}?via=... for
// a room this server holds no state for (G13); Matrix v1.19 defines no federation summary
// endpoint, so the hierarchy's `room` chunk is the summary.
// Spec: Matrix Client-Server API v1.19, GET /_matrix/client/v1/room_summary/{roomIdOrAlias}
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1room_summaryroomidoralias
//       (`via`: "The servers to attempt to request the summary from when the local server cannot
//       generate it")

#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TlsMockServer.hpp"
#include "../support/TlsTestCertificate.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/homeserver/ClientOutboundProxy.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/homeserver/SpaceHierarchy.hpp"
#include "merovingian/homeserver/SpaceHierarchyRequest.hpp"
#include "merovingian/homeserver/SpaceHierarchyResult.hpp"
#include "merovingian/homeserver/TestOnlyForcedOutboundResolution.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/homeserver/TlsServerContextResult.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sodium.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

using namespace merovingian::tests;

namespace
{

using merovingian::homeserver::ClientServerRuntime;

constexpr auto remote_server = std::string_view{"remote.example.org"};
constexpr auto client_address = std::string_view{"198.51.100.9"};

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

[[nodiscard]] auto request(ClientServerRuntime& runtime, std::string method, std::string target,
                           std::string const& token, std::string body = {})
    -> merovingian::homeserver::LocalHttpResponse
{
    auto http_request = merovingian::homeserver::LocalHttpRequest{};
    http_request.method = std::move(method);
    http_request.target = std::move(target);
    http_request.access_token = token;
    http_request.body = std::move(body);
    http_request.remote_addr = std::string{client_address};
    return merovingian::homeserver::handle_client_server_request(runtime, http_request).response;
}

[[nodiscard]] auto register_user(ClientServerRuntime& runtime, std::string_view localpart) -> std::string
{
    auto const registration = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST",
                  "/_matrix/client/v3/register",
                  {},
                  merovingian::tests::registration_json(localpart, "CorrectHorse7!")});
    REQUIRE(registration.response.status == 200U);
    auto const body = parse_object(registration.response.body);
    auto const* token = string_member(body, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

[[nodiscard]] auto create_space(ClientServerRuntime& runtime, std::string const& token) -> std::string
{
    auto const response = request(runtime, "POST", "/_matrix/client/v3/createRoom", token,
                                  R"({"preset":"public_chat","creation_content":{"type":"m.space"},"name":"Space"})");
    REQUIRE(response.status == 200U);
    auto const body = parse_object(response.body);
    auto const* room_id = string_member(body, "room_id");
    REQUIRE(room_id != nullptr);
    return *room_id;
}

auto link_child(ClientServerRuntime& runtime, std::string const& token, std::string const& space,
                std::string_view child, bool suggested = false) -> void
{
    auto const target = "/_matrix/client/v3/rooms/" + merovingian::core::percent_encode_path_component(space) +
                        "/state/m.space.child/" + merovingian::core::percent_encode_path_component(child);
    auto const body = std::string{R"({"via":[")"} + std::string{remote_server} + R"("],"suggested":)" +
                      (suggested ? "true" : "false") + "}";
    auto const response = request(runtime, "PUT", target, token, body);
    REQUIRE(response.status == 200U);
}

[[nodiscard]] auto hierarchy(ClientServerRuntime& runtime, std::string const& token, std::string const& space,
                             std::string const& query = {}) -> merovingian::homeserver::LocalHttpResponse
{
    return request(runtime, "GET",
                   "/_matrix/client/v1/rooms/" + merovingian::core::percent_encode_path_component(space) +
                       "/hierarchy" + query,
                   token);
}

[[nodiscard]] auto room_ids(merovingian::homeserver::LocalHttpResponse const& response) -> std::vector<std::string>
{
    REQUIRE(response.status == 200U);
    auto const body = parse_object(response.body);
    auto const* rooms = object_member_as_array(body, "rooms");
    REQUIRE(rooms != nullptr);
    auto ids = std::vector<std::string>{};
    for (auto const& room : *rooms)
    {
        auto const* object = std::get_if<merovingian::canonicaljson::Object>(&room.storage());
        REQUIRE(object != nullptr);
        ids.push_back(*string_member(*object, "room_id"));
    }
    return ids;
}

[[nodiscard]] auto contains(std::vector<std::string> const& ids, std::string_view wanted) -> bool
{
    return std::ranges::find(ids, wanted) != ids.end();
}

// What a remote server says about one room, in the federation hierarchy's chunk shape.
[[nodiscard]] auto summary_json(std::string_view room_id, std::string_view join_rule, bool world_readable,
                                std::string_view extra = {}) -> std::string
{
    return std::string{R"({"room_id":")"} + std::string{room_id} +
           R"(","num_joined_members":3,"guest_can_join":false,"world_readable":)" +
           (world_readable ? "true" : "false") + R"(,"join_rule":")" + std::string{join_rule} +
           R"(","name":"Remote Room")" + (extra.empty() ? "" : "," + std::string{extra}) + "}";
}

[[nodiscard]] auto hierarchy_response(std::string const& room, std::string const& children = "[]",
                                      std::string const& inaccessible = "[]") -> std::string
{
    return tls_mock::json_http_response("200 OK", R"({"room":)" + room + R"(,"children":)" + children +
                                                      R"(,"inaccessible_children":)" + inaccessible + "}");
}

[[nodiscard]] auto not_found_response() -> std::string
{
    return tls_mock::json_http_response("404 Not Found", R"({"errcode":"M_NOT_FOUND","error":"Room not found"})");
}

// A federation peer answering `GET /hierarchy/{roomId}`, one connection per
// response, the response chosen by a substring of the request line. Built and
// asserted on the test's own thread; only the serving runs on another.
class RemoteServer final
{
public:
    RemoteServer(ClientServerRuntime& runtime, std::vector<std::pair<std::string, std::string>> responses)
        : m_responses{std::move(responses)}
        , m_certificate{tls_mock::write_test_tls_certificate()}
        , m_tls{merovingian::homeserver::make_tls_server_context(m_certificate.certificate_file,
                                                                 m_certificate.private_key_file)}
    {
        REQUIRE(m_tls.ok());
        REQUIRE(m_acceptor.bind("127.0.0.1", 0U).ok);
        runtime.homeserver.test_forced_outbound_resolution[std::string{remote_server}] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", m_acceptor.bound_port(), {"127.0.0.1"}, m_certificate.certificate_pem};
        m_thread = std::thread{[this]() {
            tls_mock::run_path_dispatch_tls_server(m_acceptor, *m_tls.context, m_responses, &m_captured);
        }};
    }

    ~RemoteServer()
    {
        std::ignore = finish();
    }

    RemoteServer(RemoteServer const&) = delete;
    auto operator=(RemoteServer const&) -> RemoteServer& = delete;
    RemoteServer(RemoteServer&&) = delete;
    auto operator=(RemoteServer&&) -> RemoteServer& = delete;

    // Joins the serving thread; the requests it saw are readable afterwards.
    [[nodiscard]] auto finish() -> std::vector<std::string> const&
    {
        if (m_thread.joinable())
        {
            m_thread.join();
        }
        return m_captured;
    }

private:
    std::vector<std::pair<std::string, std::string>> m_responses;
    tls_mock::TlsTestCertificate m_certificate;
    merovingian::homeserver::TlsServerContextResult m_tls;
    merovingian::net::TcpAcceptor m_acceptor{};
    std::vector<std::string> m_captured{};
    std::thread m_thread{};
};

} // namespace

SCENARIO("A child room on another server appears in the hierarchy", "[integration][space-hierarchy][federation]")
{
    GIVEN("alice's space links to a public room that lives on another server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!remoteroom:remote.example.org", "public", false))}}};
            auto const response = hierarchy(runtime, alice, space);
            auto const& seen = remote.finish();

            THEN("the remote room is listed with the details its server gave")
            {
                auto const ids = room_ids(response);
                REQUIRE(contains(ids, space));
                REQUIRE(contains(ids, "!remoteroom:remote.example.org"));
                REQUIRE(response.body.find("Remote Room") != std::string::npos);
            }

            AND_THEN("exactly one federation request was made, to the hierarchy endpoint, without suggested_only")
            {
                REQUIRE(seen.size() == 1U);
                REQUIRE(seen.front().find("GET /_matrix/federation/v1/hierarchy/") == 0U);
                REQUIRE(seen.front().find("suggested_only") == std::string::npos);
            }
        }

        WHEN("alice asks for the suggested rooms only and the link is not suggested")
        {
            auto remote = RemoteServer{runtime, {}};
            auto const response = hierarchy(runtime, alice, space, "?suggested_only=true");
            auto const& seen = remote.finish();

            THEN("the remote room is neither listed nor asked for")
            {
                auto const ids = room_ids(response);
                REQUIRE_FALSE(contains(ids, "!remoteroom:remote.example.org"));
                REQUIRE(seen.empty());
            }
        }
    }

    GIVEN("a suggested link to a room on another server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org", true);

        WHEN("alice asks for the suggested rooms only")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!remoteroom:remote.example.org", "public", false))}}};
            auto const response = hierarchy(runtime, alice, space, "?suggested_only=true");
            auto const& seen = remote.finish();

            THEN("the remote server is asked for suggested rooms only, and the room is listed")
            {
                REQUIRE(contains(room_ids(response), "!remoteroom:remote.example.org"));
                REQUIRE(seen.size() == 1U);
                REQUIRE(seen.front().find("suggested_only=true") != std::string::npos);
            }
        }
    }
}

SCENARIO("A remote answer never widens what the requesting user may see",
         "[integration][space-hierarchy][federation][restricted]")
{
    GIVEN("a space linked to a restricted room on another server, and a user who is not in the space")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const bob = register_user(runtime, "bob");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");
        auto const restricted = summary_json("!remoteroom:remote.example.org", "restricted", false,
                                             R"("allowed_room_ids":[")" + space + R"("])");

        WHEN("alice, who is joined to the space, asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", hierarchy_response(restricted)}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("the restricted room is listed, since she meets its condition")
            {
                // Spec: restricted rooms are returned "provided the user meets one of the specified conditions".
                REQUIRE(contains(room_ids(response), "!remoteroom:remote.example.org"));
            }
        }

        WHEN("bob, who is not in the space, asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", hierarchy_response(restricted)}}};
            auto const response = hierarchy(runtime, bob, space);
            std::ignore = remote.finish();

            THEN("the restricted room is not listed, though the remote server returned it")
            {
                auto const ids = room_ids(response);
                REQUIRE(contains(ids, space));
                REQUIRE_FALSE(contains(ids, "!remoteroom:remote.example.org"));
            }
        }
    }

    GIVEN("a space linked to an invite-only room that a misbehaving remote server returns anyway")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!remoteroom:remote.example.org", "invite", false))}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("the private room is not listed")
            {
                REQUIRE_FALSE(contains(room_ids(response), "!remoteroom:remote.example.org"));
            }
        }
    }

    GIVEN("a space linked to a room that the remote server answers with another room's summary")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!someother:remote.example.org", "public", true))}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("neither room is listed")
            {
                auto const ids = room_ids(response);
                REQUIRE_FALSE(contains(ids, "!remoteroom:remote.example.org"));
                REQUIRE_FALSE(contains(ids, "!someother:remote.example.org"));
            }
        }
    }
}

SCENARIO("A remote server that cannot or will not answer leaves the rest of the hierarchy intact",
         "[integration][space-hierarchy][federation]")
{
    GIVEN("a space linked to a room on another server that answers 404")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", not_found_response()}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("the request succeeds with the space alone")
            {
                auto const ids = room_ids(response);
                REQUIRE(ids.size() == 1U);
                REQUIRE(ids.front() == space);
            }
        }
    }

    GIVEN("a space linked to a room on another server, with the client's outbound budget already in use")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");
        // One call per client, so the slot held here is the client's whole share (ADR-0751's default is three).
        runtime.homeserver.client_outbound_proxy_policy.per_client_cap = 1U;
        auto const held =
            merovingian::homeserver::admit_client_outbound_proxy(runtime.homeserver, std::string{client_address});
        REQUIRE(held.has_value());

        WHEN("alice asks for the hierarchy")
        {
            auto const response = hierarchy(runtime, alice, space);

            THEN("it is refused with 429 M_LIMIT_EXCEEDED and no outbound call is made")
            {
                // ADR-0079: a client request that calls another server takes a slot first.
                REQUIRE(response.status == 429U);
                auto const body = parse_object(response.body);
                REQUIRE(*string_member(body, "errcode") == "M_LIMIT_EXCEEDED");
            }
        }
    }
}

SCENARIO("A space on another server is walked and its children are not asked for again",
         "[integration][space-hierarchy][federation]")
{
    GIVEN("alice's space links to a space on another server, which links to a room on that server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remotespace:remote.example.org");

        auto const child_link = std::string{
            R"([{"content":{"via":["remote.example.org"]},"origin_server_ts":1,"sender":"@r:remote.example.org",)"
            R"("state_key":"!remotechild:remote.example.org","type":"m.space.child"}])"};
        auto const remote_space = summary_json("!remotespace:remote.example.org", "public", false,
                                               R"("room_type":"m.space","children_state":)" + child_link);
        // The remote server also lists a room nothing links to; it must not appear.
        auto const children = "[" + summary_json("!remotechild:remote.example.org", "public", false) + "," +
                              summary_json("!smuggled:remote.example.org", "public", true) + "]";

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remotespace", hierarchy_response(remote_space, children)}}};
            auto const response = hierarchy(runtime, alice, space);
            auto const& seen = remote.finish();

            THEN("both remote rooms are listed, from one federation request")
            {
                auto const ids = room_ids(response);
                REQUIRE(contains(ids, "!remotespace:remote.example.org"));
                REQUIRE(contains(ids, "!remotechild:remote.example.org"));
                REQUIRE(seen.size() == 1U);
            }

            AND_THEN("a room the remote server listed but no space links to is not shown")
            {
                REQUIRE_FALSE(contains(room_ids(response), "!smuggled:remote.example.org"));
            }
        }
    }
}

// Spec: `from` is "A pagination token from a previous result". The token names the next room and its servers, so a page
// that starts inside a remote space asks for that room only, and for the space when it goes on after it (ADR-0902).
SCENARIO("Paging goes on inside a space on another server", "[integration][space-hierarchy][federation][pagination]")
{
    GIVEN("alice's space links to a remote space that links to two rooms on that server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remotespace:remote.example.org");

        auto const link = [](std::string_view child) {
            return R"({"content":{"via":["remote.example.org"]},"origin_server_ts":1,"sender":"@r:remote.example.org",)"
                   R"("state_key":")" +
                   std::string{child} + R"(","type":"m.space.child"})";
        };
        auto const remote_space =
            summary_json("!remotespace:remote.example.org", "public", false,
                         R"("room_type":"m.space","children_state":[)" + link("!first:remote.example.org") + "," +
                             link("!second:remote.example.org") + "]");
        auto const answer =
            hierarchy_response(remote_space, "[" + summary_json("!first:remote.example.org", "public", false) + "," +
                                                 summary_json("!second:remote.example.org", "public", false) + "]");

        WHEN("alice follows the tree one room at a time")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remotespace", answer},
                  {"first", hierarchy_response(summary_json("!first:remote.example.org", "public", false))},
                  {"remotespace", answer}}
            };
            auto listed = std::vector<std::string>{};
            auto query = std::string{"?limit=1"};
            for (auto page = 0; page < 6; ++page)
            {
                auto const response = hierarchy(runtime, alice, space, query);
                for (auto& id : room_ids(response))
                {
                    listed.push_back(std::move(id));
                }
                auto const body = parse_object(response.body);
                auto const* next = string_member(body, "next_batch");
                if (next == nullptr)
                {
                    break;
                }
                query = "?limit=1&from=" + merovingian::core::percent_encode_path_component(*next);
            }
            auto const& seen = remote.finish();

            THEN("each room is listed once, in the order of the tree")
            {
                REQUIRE(listed == std::vector<std::string>{space, "!remotespace:remote.example.org",
                                                           "!first:remote.example.org", "!second:remote.example.org"});
                REQUIRE(seen.size() == 3U);
            }
        }
    }
}

// One answer may cost more than the budget has left, or no page could get past a large one. The spaces above it are not
// asked for again, so that is one answer for a request at any depth (ADR-0902).
SCENARIO("A page reads one oversized remote answer at most, however deep in remote spaces it starts",
         "[integration][space-hierarchy][federation][byte-budget]")
{
    GIVEN("alice's space leads to four remote spaces, each in the one before, that answer with 1.9 MB each")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        auto const remote_id = [](int level) {
            return "!level" + std::to_string(level) + "z:remote.example.org";
        };
        link_child(runtime, alice, space, remote_id(1));

        constexpr auto levels = 4;
        // Each answer is larger than max_hierarchy_state_bytes, so reading one spends all that a page may read.
        auto const answer = [&remote_id](int level) {
            auto const link = R"({"content":{"via":["remote.example.org"]},"origin_server_ts":1,)"
                              R"("sender":"@r:remote.example.org","type":"m.space.child","state_key":")" +
                              remote_id(level + 1) + R"("})";
            return std::pair{"level" + std::to_string(level) + "z",
                             hierarchy_response(summary_json(remote_id(level), "public", false,
                                                             R"("room_type":"m.space","children_state":[)" +
                                                                 (level < levels ? link : "") + R"(],"x":")" +
                                                                 std::string(1'900'000U, 'x') + R"(")"))};
        };

        WHEN("a token says that links are left in every space above the last one")
        {
            // The last space is read, and the one above it is asked for and refused. None of the others is asked for.
            auto remote = RemoteServer{
                runtime, {answer(levels), answer(levels - 1)}
            };
            auto stack = R"({"room_id":")" + space + R"(","via":[],"link":0})";
            for (auto level = 1; level < levels; ++level)
            {
                stack += R"(,{"room_id":")" + remote_id(level) + R"(","via":["remote.example.org"],"link":0})";
            }
            auto request = merovingian::homeserver::SpaceHierarchyRequest{space};
            request.max_depth = 10U;
            request.client_key = std::string{client_address};
            request.from = merovingian::crypto::base64_urlsafe_encode(
                R"({"max_depth":10,"room_id":")" + space + R"(","spaces":"","suggested_only":false,"visits":0,"at":)" +
                R"({"room_id":")" + remote_id(levels) + R"(","via":["remote.example.org"]},"stack":[)" + stack + "]}");
            auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
            auto const result = merovingian::homeserver::handle_client_space_hierarchy(runtime.homeserver,
                                                                                       "@alice:example.org", request);

            THEN("one answer is read, and the page ends there")
            {
                REQUIRE(room_ids({result.status, result.body}) == std::vector<std::string>{remote_id(levels)});
                REQUIRE(result.state_bytes_read > 1'900'000U);
                REQUIRE(result.state_bytes_read < 2U * 1'900'000U);
                REQUIRE(result.body.find("next_batch") != std::string::npos);
                REQUIRE(remote.finish().size() == 2U);
            }
        }

        WHEN("alice follows the tree")
        {
            // Each answer is refused by the page before, and read by the page that starts at it.
            auto responses = std::vector<std::pair<std::string, std::string>>{};
            for (auto level = 1; level <= levels; ++level)
            {
                responses.push_back(answer(level));
                responses.push_back(answer(level));
            }
            auto remote = RemoteServer{runtime, std::move(responses)};
            auto listed = std::vector<std::string>{};
            auto most_bytes = std::size_t{0U};
            auto request = merovingian::homeserver::SpaceHierarchyRequest{space};
            request.max_depth = 10U;
            request.client_key = std::string{client_address};
            for (auto page = 0; page < 10; ++page)
            {
                auto const result = std::invoke([&] {
                    auto const guard = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
                    return merovingian::homeserver::handle_client_space_hierarchy(runtime.homeserver,
                                                                                  "@alice:example.org", request);
                });
                most_bytes = std::max(most_bytes, result.state_bytes_read);
                for (auto& id : room_ids({result.status, result.body}))
                {
                    listed.push_back(std::move(id));
                }
                auto const body = parse_object(result.body);
                auto const* next = string_member(body, "next_batch");
                if (next == nullptr)
                {
                    break;
                }
                request.from = *next;
            }

            THEN("no page reads two of the answers, and every space is listed once")
            {
                REQUIRE(most_bytes > 1'900'000U);
                REQUIRE(most_bytes < 2U * 1'900'000U);
                REQUIRE(listed ==
                        std::vector<std::string>{space, remote_id(1), remote_id(2), remote_id(3), remote_id(4)});
                REQUIRE(remote.finish().size() == 2U * levels);
            }
        }
    }
}

// The outbound requests of one page are limited (ADR-0260): what is past the limit is for the next page.
SCENARIO("Rooms past the remote requests of one page are on the next page",
         "[integration][space-hierarchy][federation][pagination]")
{
    GIVEN("alice's space links to a remote space with 30 rooms it says nothing about")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!rootz:remote.example.org");

        auto links = std::string{};
        auto responses = std::vector<std::pair<std::string, std::string>>{};
        for (auto child = 0; child < 30; ++child)
        {
            auto const id = "!kid" + std::to_string(child) + "z:remote.example.org";
            links +=
                (child == 0 ? "" : ",") + (R"({"content":{"via":["remote.example.org"]},"origin_server_ts":1,)"
                                           R"("sender":"@r:remote.example.org","type":"m.space.child","state_key":")" +
                                           id + R"("})");
            responses.emplace_back("kid" + std::to_string(child) + "z",
                                   hierarchy_response(summary_json(id, "public", false)));
        }
        auto const root = hierarchy_response(summary_json("!rootz:remote.example.org", "public", false,
                                                          R"("room_type":"m.space","children_state":[)" + links + "]"));
        // Once for each of the two pages.
        responses.emplace_back("rootz", root);
        responses.emplace_back("rootz", root);

        WHEN("alice follows the tree")
        {
            auto remote = RemoteServer{runtime, std::move(responses)};
            auto listed = std::vector<std::string>{};
            auto query = std::string{};
            for (auto page = 0; page < 4; ++page)
            {
                auto const response = hierarchy(runtime, alice, space, query);
                for (auto& id : room_ids(response))
                {
                    listed.push_back(std::move(id));
                }
                auto const body = parse_object(response.body);
                auto const* next = string_member(body, "next_batch");
                if (next == nullptr)
                {
                    break;
                }
                query = "?from=" + merovingian::core::percent_encode_path_component(*next);
            }

            THEN("all 32 rooms are listed, each once")
            {
                REQUIRE(listed.size() == 32U);
                std::ranges::sort(listed);
                REQUIRE(std::ranges::adjacent_find(listed) == listed.end());
                REQUIRE(remote.finish().size() == 32U);
            }
        }
    }
}

// The outbound requests of one page share one deadline (ADR-0260). A room that is left when it has passed is not absent
// (ADR-0902), also when it is the server asked for that room that used the time up.
SCENARIO("A room whose only server uses up the time of a page is asked for again by the next page",
         "[integration][space-hierarchy][federation][pagination]")
{
    GIVEN("a user of a space, and a server that takes connections and does not answer")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        auto& deadline_seconds = runtime.homeserver.client_outbound_proxy_policy.directory_deadline_seconds;
        auto const usual_deadline = deadline_seconds;
        auto& resolutions = runtime.homeserver.test_forced_outbound_resolution;
        auto const slow_server = std::string{"slow.example.org"};
        auto silent = merovingian::net::TcpAcceptor{};
        REQUIRE(silent.bind("127.0.0.1", 0U).ok);
        auto const to_silent = merovingian::homeserver::TestOnlyForcedOutboundResolution{
            "localhost", silent.bound_port(), {"127.0.0.1"}, {}};
        auto const next_of = [](merovingian::homeserver::LocalHttpResponse const& response) {
            auto const body = parse_object(response.body);
            auto const* next = string_member(body, "next_batch");
            return next == nullptr ? std::string{} : merovingian::core::percent_encode_path_component(*next);
        };

        WHEN("a room of the space is on that server, which answers again when the next page is asked for")
        {
            link_child(runtime, alice, space, "!remoteroom:remote.example.org");
            resolutions[std::string{remote_server}] = to_silent;
            deadline_seconds = 1U;
            auto const first = hierarchy(runtime, alice, space);
            deadline_seconds = usual_deadline;
            auto const next = next_of(first);
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!remoteroom:remote.example.org", "public", false))}}};
            auto const second = hierarchy(runtime, alice, space, "?from=" + next);

            THEN("the first page ends before the room, and the second lists it")
            {
                CHECK(room_ids(first) == std::vector{space});
                REQUIRE_FALSE(next.empty());
                CHECK(room_ids(second) == std::vector<std::string>{"!remoteroom:remote.example.org"});
                CHECK(next_of(second).empty());
            }
        }

        WHEN("a page goes on in a space of that server after another room, and so does the next page")
        {
            auto const link = [](std::string_view child) {
                return R"({"content":{"via":["remote.example.org"]},"origin_server_ts":1,)"
                       R"("sender":"@r:remote.example.org","type":"m.space.child","state_key":")" +
                       std::string{child} + R"("})";
            };
            auto const remote_space = hierarchy_response(
                summary_json("!remotespace:remote.example.org", "public", false,
                             R"("room_type":"m.space","children_state":[)" + link("!first:remote.example.org") + "," +
                                 link("!second:remote.example.org") + "]"),
                "[" + summary_json("!second:remote.example.org", "public", false) + "]");
            // The page starts at the first room of the remote space. It asks for the space when it goes on after it.
            auto const from = merovingian::crypto::base64_urlsafe_encode(
                R"({"max_depth":3,"room_id":")" + space + R"(","spaces":"","suggested_only":false,"visits":2,)" +
                R"("at":{"room_id":"!first:remote.example.org","via":["remote.example.org"]},"stack":[{"room_id":")" +
                space + R"(","via":[]},{"room_id":"!remotespace:remote.example.org","via":[")" + slow_server +
                R"("],"link":1}]})");
            REQUIRE(from.has_value());
            resolutions[slow_server] = to_silent;
            // Enough for the first room, whose server answers at once.
            deadline_seconds = 3U;
            auto const first = std::invoke([&] {
                auto remote = RemoteServer{
                    runtime,
                    {{"first", hierarchy_response(summary_json("!first:remote.example.org", "public", false))}}};
                return hierarchy(runtime, alice, space,
                                 "?from=" + merovingian::core::percent_encode_path_component(*from));
            });
            deadline_seconds = usual_deadline;
            auto const next = next_of(first);
            auto remote = RemoteServer{runtime, {{"remotespace", remote_space}}};
            // The slow server's name now leads to the server that answers.
            resolutions[slow_server] = resolutions.at(std::string{remote_server});
            auto const second = hierarchy(runtime, alice, space, "?from=" + next);

            THEN("the rest of the space is on the second page")
            {
                CHECK(room_ids(first) == std::vector<std::string>{"!first:remote.example.org"});
                REQUIRE_FALSE(next.empty());
                CHECK(room_ids(second) == std::vector<std::string>{"!second:remote.example.org"});
                CHECK(next_of(second).empty());
            }
        }

        WHEN("the server never answers, and alice asks for page after page")
        {
            link_child(runtime, alice, space, "!remoteroom:remote.example.org");
            resolutions[std::string{remote_server}] = to_silent;
            deadline_seconds = 1U;
            auto listed = std::vector<std::string>{};
            auto pages = 0;
            auto query = std::string{};
            for (auto more = true; more && pages < 5; ++pages)
            {
                auto const response = hierarchy(runtime, alice, space, query);
                for (auto& id : room_ids(response))
                {
                    listed.push_back(std::move(id));
                }
                auto const next = next_of(response);
                query = "?from=" + next;
                more = !next.empty();
            }

            THEN("the page that starts at the room gives it up, so paging ends")
            {
                CHECK(pages == 2);
                CHECK(listed == std::vector{space});
            }
        }
    }
}

// A room can be known only from the answer about its parent, so a page that starts at it asks that server (ADR-0902).
SCENARIO("A page that starts at a described room asks the server that described it",
         "[integration][space-hierarchy][federation][pagination]")
{
    GIVEN("alice's space links to a remote space whose links name only a server that is gone")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.homeserver.test_forced_outbound_resolution["dead.example.org"] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{"localhost", 1U, {"127.0.0.1"}, {}};
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!rootz:remote.example.org");

        auto const kid = [](int position) {
            return "!kid" + std::to_string(position) + "z:gone.example.org";
        };
        auto links = std::string{};
        auto kids = std::string{};
        for (auto position = 0; position < 10; ++position)
        {
            auto const comma = std::string{position == 0 ? "" : ","};
            links += comma + (R"({"content":{"via":["dead.example.org"]},"origin_server_ts":1,)"
                              R"("sender":"@r:remote.example.org","type":"m.space.child","state_key":")" +
                              kid(position) + R"("})");
            kids += comma + summary_json(kid(position), "public", false);
        }
        auto const root =
            std::pair{std::string{"rootz"},
                      hierarchy_response(summary_json("!rootz:remote.example.org", "public", false,
                                                      R"("room_type":"m.space","children_state":[)" + links + "]"),
                                         "[" + kids + "]")};
        auto const about = [&kid](int position) {
            return std::pair{"kid" + std::to_string(position) + "z",
                             hierarchy_response(summary_json(kid(position), "public", false))};
        };

        WHEN("alice follows the tree three rooms at a time")
        {
            // Pages two to four start at the rooms 1, 4 and 7, and go on in the remote space.
            auto remote = RemoteServer{
                runtime, {root, about(1), root, about(4), root, about(7), root}
            };
            auto listed = std::vector<std::string>{};
            auto query = std::string{"?limit=3"};
            for (auto page = 0; page < 8; ++page)
            {
                auto const response = hierarchy(runtime, alice, space, query);
                for (auto& id : room_ids(response))
                {
                    listed.push_back(std::move(id));
                }
                auto const body = parse_object(response.body);
                auto const* next = string_member(body, "next_batch");
                if (next == nullptr)
                {
                    break;
                }
                query = "?limit=3&from=" + merovingian::core::percent_encode_path_component(*next);
            }

            THEN("all twelve rooms are listed, each once")
            {
                REQUIRE(listed.size() == 12U);
                std::ranges::sort(listed);
                REQUIRE(std::ranges::adjacent_find(listed) == listed.end());
            }
        }
    }
}

// Spec: a `restricted` room is shown "provided the user meets one of the specified conditions". An answer larger than
// the budget must leave enough of it to find that out (ADR-0902).
SCENARIO("A large remote answer leaves enough of the budget to check who may see the room",
         "[integration][space-hierarchy][room-summary][federation][byte-budget]")
{
    GIVEN("a remote room restricted to members of alice's space, whose server answers with 1.1 MB")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const bob = register_user(runtime, "bob");
        auto const space = create_space(runtime, alice);
        auto const answer =
            std::pair{std::string{"remoteroom"},
                      hierarchy_response(summary_json("!remoteroom:remote.example.org", "restricted", false,
                                                      R"("allowed_room_ids":[")" + space + R"("],"x":")" +
                                                          std::string(1'100'000U, 'x') + R"(")"))};
        auto const summary = "/_matrix/client/v1/room_summary/" +
                             merovingian::core::percent_encode_path_component("!remoteroom:remote.example.org") +
                             "?via=remote.example.org";

        WHEN("alice, who is in the space, and bob, who is not, ask for its summary")
        {
            auto remote = RemoteServer{
                runtime, {answer, answer}
            };
            auto const to_alice = request(runtime, "GET", summary, alice);
            auto const to_bob = request(runtime, "GET", summary, bob);

            THEN("only alice gets it")
            {
                REQUIRE(to_alice.status == 200U);
                REQUIRE(to_bob.status == 404U);
            }
        }

        WHEN("alice follows her space, which links to it")
        {
            link_child(runtime, alice, space, "!remoteroom:remote.example.org");
            auto remote = RemoteServer{
                runtime, {answer, answer}
            };
            auto const first = hierarchy(runtime, alice, space);
            auto const body = parse_object(first.body);
            auto const* next = string_member(body, "next_batch");
            REQUIRE(next != nullptr);
            auto const second =
                hierarchy(runtime, alice, space, "?from=" + merovingian::core::percent_encode_path_component(*next));

            THEN("the room is on the page that can read the answer")
            {
                REQUIRE(room_ids(second) == std::vector<std::string>{"!remoteroom:remote.example.org"});
            }
        }
    }
}

// An answer is read into memory whole, so its size is capped (ADR-0902).
SCENARIO("A remote hierarchy answer over the cap is not used", "[integration][space-hierarchy][federation]")
{
    GIVEN("alice's space links to a remote room whose server answers with 3 MiB")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");
        auto const answer =
            hierarchy_response(summary_json("!remoteroom:remote.example.org", "public", false,
                                            R"("x":")" + std::string(std::size_t{3U} * 1024U * 1024U, 'x') + R"(")"));

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", answer}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("her own space is answered without that room")
            {
                REQUIRE(room_ids(response) == std::vector<std::string>{space});
            }
        }
    }
}

// The time and memory a parse takes go by the values, so their number is capped as well (ADR-0981).
SCENARIO("A remote hierarchy answer with more values than a list of rooms has is not used",
         "[integration][space-hierarchy][federation][security][adr-0981]")
{
    GIVEN("alice's space links to a remote room whose server answers with 300,000 numbers in 600 KB")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        link_child(runtime, alice, space, "!remoteroom:remote.example.org");
        auto numbers = std::string{"0"};
        for (auto count = 1; count < 300'000; ++count)
        {
            numbers += ",0";
        }
        auto const answer = hierarchy_response(
            summary_json("!remoteroom:remote.example.org", "public", false, R"("x":[)" + numbers + "]"));

        WHEN("alice asks for the hierarchy")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", answer}}};
            auto const response = hierarchy(runtime, alice, space);
            std::ignore = remote.finish();

            THEN("her own space is answered without that room")
            {
                REQUIRE(room_ids(response) == std::vector<std::string>{space});
            }
        }
    }
}

// ADR-0910: a shortage of this server's memory says nothing of the room.
SCENARIO("A remote answer that cannot be parsed for want of memory is not taken for an absent room",
         "[integration][space-hierarchy][room-summary][federation][parse-memory]")
{
    GIVEN("a space with a room on another server, whose answer needs leave to be parsed while others hold the memory")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);
        auto const room = std::string{"!remoteroom:remote.example.org"};
        link_child(runtime, alice, space, room);
        auto numbers = std::string{"[0"};
        for (auto index = 0; index < 250000; ++index)
        {
            numbers += ",0";
        }
        auto const answer = hierarchy_response(summary_json(room, "public", false, R"("x":)" + numbers + "]"));
        auto const ask = [&](bool summary) {
            auto remote = RemoteServer{runtime, {{"remoteroom", answer}}};
            return summary
                       ? request(runtime, "GET",
                                 "/_matrix/client/v1/room_summary/" +
                                     merovingian::core::percent_encode_path_component(room) + "?via=remote.example.org",
                                 alice)
                       : hierarchy(runtime, alice, space);
        };
        auto const summary = GENERATE(false, true);
        CAPTURE(summary);

        WHEN("alice asks, and asks again once there is memory")
        {
            auto others = std::optional<merovingian::core::ParseMemoryPermit>{};
            REQUIRE(merovingian::tests::take_free_parse_memory(others));
            auto const refused = ask(summary);
            others.reset();
            auto const answered = ask(summary);

            THEN("she is told to come back, and then the room is there")
            {
                REQUIRE(refused.status == 429U);
                REQUIRE(refused.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(answered.status == 200U);
                REQUIRE(answered.body.find(room) != std::string::npos);
            }
        }
    }
}

namespace
{

[[nodiscard]] auto room_summary(ClientServerRuntime& runtime, std::string const& token, std::string_view room_id,
                                std::string const& query = {}) -> merovingian::homeserver::LocalHttpResponse
{
    return request(
        runtime, "GET",
        "/_matrix/client/v1/room_summary/" + merovingian::core::percent_encode_path_component(room_id) + query, token);
}

constexpr auto summary_room = std::string_view{"!remoteroom:remote.example.org"};
constexpr auto summary_via = std::string_view{"?via=remote.example.org"};

[[nodiscard]] auto errcode_of(merovingian::homeserver::LocalHttpResponse const& response) -> std::string
{
    auto const body = parse_object(response.body);
    auto const* errcode = string_member(body, "errcode");
    return errcode == nullptr ? std::string{} : *errcode;
}

} // namespace

SCENARIO("A room summary for a room on another server is asked for from the via servers",
         "[integration][room-summary][federation][g13]")
{
    GIVEN("alice, who is in no room, and a public room on another server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");

        WHEN("alice asks for its summary with a via naming that server")
        {
            auto remote = RemoteServer{runtime,
                                       {{"remoteroom", hierarchy_response(summary_json(summary_room, "public", false,
                                                                                       R"("topic":"Remote topic")"))}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            auto const& seen = remote.finish();

            THEN("the summary is the remote room's chunk, with no children_state and no membership")
            {
                REQUIRE(response.status == 200U);
                auto const body = parse_object(response.body);
                REQUIRE(*string_member(body, "room_id") == summary_room);
                REQUIRE(*string_member(body, "name") == "Remote Room");
                REQUIRE(*string_member(body, "topic") == "Remote topic");
                REQUIRE(object_member(body, "children_state") == nullptr);
                REQUIRE(object_member(body, "membership") == nullptr);
            }

            AND_THEN("one request was made, to the federation hierarchy endpoint")
            {
                REQUIRE(seen.size() == 1U);
                REQUIRE(seen.front().find("GET /_matrix/federation/v1/hierarchy/") == 0U);
            }
        }

        WHEN("a caller without a token asks for the same public room")
        {
            auto remote = RemoteServer{
                runtime, {{"remoteroom", hierarchy_response(summary_json(summary_room, "public", false))}}};
            auto const response = room_summary(runtime, {}, summary_room, std::string{summary_via});
            auto const& seen = remote.finish();

            THEN("it is served, because a public room may be read without authentication")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(seen.size() == 1U);
            }
        }

        WHEN("the remote server answers a summary for a different room")
        {
            auto remote = RemoteServer{
                runtime,
                {{"remoteroom", hierarchy_response(summary_json("!other:remote.example.org", "public", true))}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("nothing is shown")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(response.body.find("other") == std::string::npos);
            }
        }

        WHEN("the remote server does not know the room")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", not_found_response()}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("the answer is 404 M_NOT_FOUND")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(errcode_of(response) == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("A remote room summary is shown only to a caller who may see the room",
         "[integration][room-summary][federation][restricted][g13]")
{
    GIVEN("an invite-only room on another server that the remote server describes anyway")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const answer = hierarchy_response(summary_json(summary_room, "invite", false));

        WHEN("alice asks for its summary")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", answer}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("it is 404 and the body does not carry the room's data")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(errcode_of(response) == "M_NOT_FOUND");
                REQUIRE(response.body.find("Remote Room") == std::string::npos);
            }
        }

        WHEN("a caller without a token asks for its summary")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", answer}}};
            auto const response = room_summary(runtime, {}, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("it is the 401 M_MISSING_TOKEN any private room gets, without the room's data")
            {
                REQUIRE(response.status == 401U);
                REQUIRE(errcode_of(response) == "M_MISSING_TOKEN");
                REQUIRE(response.body.find("Remote Room") == std::string::npos);
            }
        }
    }

    GIVEN("a restricted room on another server whose join rule names alice's space, and bob who is not in it")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const bob = register_user(runtime, "bob");
        auto const space = create_space(runtime, alice);
        auto const restricted = hierarchy_response(
            summary_json(summary_room, "restricted", false, R"("allowed_room_ids":[")" + space + R"("])"));

        WHEN("alice, who is joined to the allowed room, asks for its summary")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", restricted}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("the summary is shown, with the allowed room IDs")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.find("allowed_room_ids") != std::string::npos);
            }
        }

        WHEN("bob asks for its summary")
        {
            auto remote = RemoteServer{runtime, {{"remoteroom", restricted}}};
            auto const response = room_summary(runtime, bob, summary_room, std::string{summary_via});
            std::ignore = remote.finish();

            THEN("it is 404 and the room's data is not revealed")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(response.body.find("Remote Room") == std::string::npos);
            }
        }
    }
}

SCENARIO("Local state beats a remote answer for a room summary", "[integration][room-summary][federation][g13]")
{
    GIVEN("a room this server holds, and a via server that would describe it differently")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        auto const space = create_space(runtime, alice);

        WHEN("alice asks for the summary with a via")
        {
            auto remote = RemoteServer{runtime, {{"%21", hierarchy_response(summary_json(space, "public", false))}}};
            auto const response = room_summary(runtime, alice, space, std::string{summary_via});
            auto const& seen = remote.finish();

            THEN("the local state answers and no server is asked")
            {
                REQUIRE(response.status == 200U);
                auto const body = parse_object(response.body);
                REQUIRE(*string_member(body, "name") == "Space");
                REQUIRE(*string_member(body, "membership") == "join");
                REQUIRE(seen.empty());
            }
        }
    }
}

SCENARIO("A room summary request that calls another server is bounded", "[integration][room-summary][federation][g13]")
{
    GIVEN("a client whose outbound budget is already in use")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");
        // One call per client, so the slot held here is the client's whole share (ADR-0751's default is three).
        runtime.homeserver.client_outbound_proxy_policy.per_client_cap = 1U;
        auto const held =
            merovingian::homeserver::admit_client_outbound_proxy(runtime.homeserver, std::string{client_address});
        REQUIRE(held.has_value());

        WHEN("alice asks for a room on another server")
        {
            auto remote = RemoteServer{
                runtime, {{"remoteroom", hierarchy_response(summary_json(summary_room, "public", false))}}};
            auto const response = room_summary(runtime, alice, summary_room, std::string{summary_via});
            auto const& seen = remote.finish();

            THEN("it is 429 M_LIMIT_EXCEEDED at once and no outbound call is made")
            {
                REQUIRE(response.status == 429U);
                REQUIRE(errcode_of(response) == "M_LIMIT_EXCEEDED");
                REQUIRE(seen.empty());
            }
        }

        WHEN("a caller without a token asks for a room on another server")
        {
            auto remote = RemoteServer{
                runtime, {{"remoteroom", hierarchy_response(summary_json(summary_room, "public", false))}}};
            auto const response = room_summary(runtime, {}, summary_room, std::string{summary_via});
            auto const& seen = remote.finish();

            THEN("it is 429 M_LIMIT_EXCEEDED at once and no outbound call is made")
            {
                REQUIRE(response.status == 429U);
                REQUIRE(errcode_of(response) == "M_LIMIT_EXCEEDED");
                REQUIRE(seen.empty());
            }
        }
    }
}

SCENARIO("A room summary refuses a via that is not a server name", "[integration][room-summary][federation][g13]")
{
    GIVEN("alice and a remote server that would answer")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");

        WHEN("a via entry is not a valid server name")
        {
            auto remote = RemoteServer{
                runtime, {{"remoteroom", hierarchy_response(summary_json(summary_room, "public", false))}}};
            auto const response =
                room_summary(runtime, alice, summary_room, "?via=remote.example.org&via=evil.example.org%2Fpath%3Fx");
            auto const& seen = remote.finish();

            THEN("the request is 400 M_INVALID_PARAM and no server is asked")
            {
                REQUIRE(response.status == 400U);
                REQUIRE(errcode_of(response) == "M_INVALID_PARAM");
                REQUIRE(seen.empty());
            }
        }

        WHEN("the only via is this server's own name")
        {
            auto remote = RemoteServer{runtime, {}};
            auto const response = room_summary(runtime, alice, summary_room,
                                               "?via=" + std::string{runtime.homeserver.config.server().server_name});
            auto const& seen = remote.finish();

            THEN("this server is never its own remote target: 404, no outbound call")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(seen.empty());
            }
        }
    }
}

SCENARIO("A room summary for an unknown room with no via is still not found",
         "[integration][room-summary][federation][g13]")
{
    GIVEN("a room this server holds no state for")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_user(runtime, "alice");

        WHEN("alice and a caller without a token ask for it without a via")
        {
            auto remote = RemoteServer{runtime, {}};
            auto const authenticated = room_summary(runtime, alice, summary_room);
            auto const anonymous = room_summary(runtime, {}, summary_room);
            auto const& seen = remote.finish();

            THEN("alice gets 404, the other caller 401, and no server is asked")
            {
                REQUIRE(authenticated.status == 404U);
                REQUIRE(anonymous.status == 401U);
                REQUIRE(seen.empty());
            }
        }
    }
}
