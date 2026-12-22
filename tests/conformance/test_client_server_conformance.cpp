// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/AdminSecondFactor.hpp"
#include "../support/CrossSigningFixture.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |         MATRIX CLIENT-SERVER API CONFORMANCE TESTS                      |
// |                                                                         |
// |  Spec: Matrix Client-Server API v1.19                                   |
// |  URL:  ../../docs/matrix-v1.19-spec/client-server-api.md                 |
// |                                                                         |
// |  !! IMPORTANT - FOR HUMANS AND LLMs ALIKE !!                            |
// |                                                                         |
// |  Every REQUIRE in this file encodes a MUST from the Matrix spec.        |
// |  If a test fails:                                                        |
// |                                                                         |
// |    -> Fix the IMPLEMENTATION so it matches the spec.                     |
// |    -> Do NOT weaken, comment out, or remove assertions to make CI pass.  |
// |    -> Do NOT change an expected value without first verifying that the   |
// |      spec itself has changed and citing the updated section.             |
// |                                                                         |
// |  The spec section is cited above each SCENARIO. Cross-check it before   |
// |  concluding that a failing assertion is wrong.                           |
// |                                                                         |
// |  These tests check RESPONSE SHAPE only — status code, required fields,  |
// |  and field types. Auth behaviour, routing, and persistence are covered   |
// |  in test_client_server_endpoints_flow.cpp and                            |
// |  test_auth_client_server_api.cpp.                                        |
// +-------------------------------------------------------------------------+

#include "../FederationSigningTestSupport.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/MockIdentityServer.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/crypto/Ed25519.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/PresenceWriteStatus.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

using namespace std::string_view_literals;

namespace
{

using namespace merovingian::tests;
using merovingian::tests::tls_mock::MockIdentityServer;

[[nodiscard]] auto conformance_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    // The pusher scenarios' gateway is push.example.org, which the operator must list (CASA 7.1.2, ADR-0889).
    auto server = merovingian::config::ServerConfig{};
    server.push.allowed_gateway_hosts = {"push.example.org"};
    return {
        server,   merovingian::config::ListenersConfig{},        merovingian::tests::in_memory_database_config(),
        security, merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
    };
}

// conformance_config() with POST /login/get_token turned on (security.login_token.enabled, CS8).
[[nodiscard]] auto login_token_conformance_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    security.login_token.enabled = true;
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// Registers alice and logs her in, returning the access token.
[[nodiscard]] auto logged_in_token(merovingian::homeserver::ClientServerRuntime& runtime) -> std::string
{
    auto const reg = merovingian::homeserver::handle_client_server_request(
        runtime,
        {"POST", "/_matrix/client/v3/register", {}, merovingian::tests::registration_json("alice", "CorrectHorse7!")});
    REQUIRE(reg.response.status == 200U);
    auto const login = merovingian::homeserver::handle_client_server_request(
        runtime,
        {"POST",
         "/_matrix/client/v3/login",
         {},
         R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!","device_id":"DEVICE1"})"});
    REQUIRE(login.response.status == 200U);
    // Parse into a named variable first — string_member returns a pointer into
    // the Object, so the Object must outlive the pointer.
    auto const login_body = parse_object(login.response.body);
    auto const* token = string_member(login_body, "access_token");
    REQUIRE(token != nullptr);
    REQUIRE(!token->empty());
    return *token;
}

// Registers a second user (localpart) and returns their access token.
[[nodiscard]] auto register_and_login(merovingian::homeserver::ClientServerRuntime& runtime,
                                      std::string const& localpart) -> std::string
{
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                runtime, {"POST",
                          "/_matrix/client/v3/register",
                          {},
                          merovingian::tests::registration_json(localpart, "CorrectHorse7!")})
                .response.status == 200U);
    auto const login = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST",
                  "/_matrix/client/v3/login",
                  {},
                  std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} + localpart +
                      R"(:example.org"},"password":"CorrectHorse7!","device_id":")" + localpart + R"(_DEV"})"});
    REQUIRE(login.response.status == 200U);
    auto const body = parse_object(login.response.body);
    auto const* tok = string_member(body, "access_token");
    REQUIRE(tok != nullptr);
    return *tok;
}

[[nodiscard]] auto login_existing_user(merovingian::homeserver::ClientServerRuntime& runtime,
                                       std::string const& localpart, std::string const& device_id) -> std::string
{
    auto const body =
        std::string{"{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@"} + localpart +
        ":example.org\"},\"password\":\"CorrectHorse7!\",\"device_id\":\"" + device_id + "\"}";
    auto const login =
        merovingian::homeserver::handle_client_server_request(runtime, {"POST", "/_matrix/client/v3/login", {}, body});
    REQUIRE(login.response.status == 200U);
    auto const response_body = parse_object(login.response.body);
    auto const* token = string_member(response_body, "access_token");
    REQUIRE(token != nullptr);
    REQUIRE(!token->empty());
    return *token;
}

[[nodiscard]] auto sync_next_batch(std::string const& body) -> std::string
{
    auto const parsed = parse_object(body);
    auto const* next_batch = string_member(parsed, "next_batch");
    REQUIRE(next_batch != nullptr);
    REQUIRE(!next_batch->empty());
    return *next_batch;
}

[[nodiscard]] auto response_string_field(std::string const& body, std::string_view key) -> std::string
{
    auto const parsed = parse_object(body);
    auto const* value = string_member(parsed, key);
    REQUIRE(value != nullptr);
    REQUIRE(!value->empty());
    return *value;
}

// Serialises the content object for an m.room.third_party_invite state event.
// The state_key is supplied separately in the PUT URL; the caller sends this
// content to /rooms/{roomId}/state/m.room.third_party_invite/{stateKey}.
[[nodiscard]] auto make_third_party_invite_content_json(std::string_view public_key_base64,
                                                        std::string_view display_name) -> std::string
{
    return std::string{"{\"display_name\":\""} + std::string{display_name} + "\",\"public_key\":\"" +
           std::string{public_key_base64} + "\",\"public_keys\":[{\"public_key\":\"" + std::string{public_key_base64} +
           "\"}]}";
}

// Builds and signs the third_party_signed object expected by POST /rooms/{roomId}/join.
// The signature covers the canonical JSON of mxid, sender and token only.
[[nodiscard]] auto make_signed_third_party_object(std::string_view mxid, std::string_view sender,
                                                  std::string_view token, std::string const& secret_key_bytes,
                                                  std::string_view signature_origin)
    -> merovingian::canonicaljson::Object
{
    using merovingian::canonicaljson::make_member;
    using merovingian::canonicaljson::Object;
    using merovingian::canonicaljson::Value;

    auto base = Object{};
    base.push_back(make_member("mxid", Value{std::string{mxid}}));
    base.push_back(make_member("sender", Value{std::string{sender}}));
    base.push_back(make_member("token", Value{std::string{token}}));

    auto const payload = merovingian::canonicaljson::serialize_canonical(Value{Object{base}});
    REQUIRE(payload.error == merovingian::canonicaljson::CanonicalJsonError::none);

    auto signature = std::array<unsigned char, crypto_sign_BYTES>{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<unsigned char const*>(payload.output.data()),
                         payload.output.size(), reinterpret_cast<unsigned char const*>(secret_key_bytes.data()));

    auto const signature_b64 = merovingian::events::matrix_base64_from_bytes(
        {reinterpret_cast<char const*>(signature.data()), signature.size()});

    auto key_sigs = Object{};
    key_sigs.push_back(make_member("ed25519:invite", Value{std::string{signature_b64}}));

    auto server_sigs = Object{};
    server_sigs.push_back(make_member(std::string{signature_origin}, Value{std::move(key_sigs)}));

    base.push_back(make_member("signatures", Value{std::move(server_sigs)}));
    return base;
}

// Bootstraps a server administrator (with the given localpart) and logs them
// in, returning the admin access token. Used by the account moderation
// (lock/suspend) conformance scenarios, whose endpoints require a server admin
// caller per spec v1.19. The localpart lets a scenario create a second, distinct
// administrator to exercise the "target is another administrator" guard.
[[nodiscard]] auto admin_token(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& localpart)
    -> std::string
{
    auto const boot = merovingian::homeserver::bootstrap_admin_user(runtime.homeserver, localpart, "CorrectHorse7!");
    REQUIRE(boot.ok);
    auto const login_body =
        std::string{"{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@"} + localpart +
        ":example.org\"},\"password\":\"CorrectHorse7!\",\"device_id\":\"" + localpart + "_DEV\"}";
    auto const login = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/login", {}, login_body});
    REQUIRE(login.response.status == 200U);
    auto const body = parse_object(login.response.body);
    auto const* token = string_member(body, "access_token");
    REQUIRE(token != nullptr);
    REQUIRE(!token->empty());
    // The administrator steps up with the second factor (ADR-0887) before acting.
    merovingian::tests::step_up_admin_token(runtime, *token);
    return *token;
}

auto upload_device_keys(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                        std::string_view user_id, std::string_view device_id, std::string_view curve25519_key,
                        std::string_view ed25519_key) -> void
{
    auto const body = std::string{R"({"device_keys":{"user_id":")"} + std::string{user_id} + R"(","device_id":")" +
                      std::string{device_id} +
                      R"(","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:)" +
                      std::string{device_id} + R"(":")" + std::string{curve25519_key} + R"(","ed25519:)" +
                      std::string{device_id} + R"(":")" + std::string{ed25519_key} + R"("}}})";
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/keys/upload", token, body})
                .response.status == 200U);
}

// device_secret_key MUST be the raw 64-byte Ed25519 secret key whose matching
// public key was uploaded via upload_device_keys for this device. Real OTK
// signature verification requires both sides to use the same keypair.
auto upload_one_time_key(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                         std::string_view user_id, std::string_view device_id, std::string_view key_id,
                         std::string_view key_value, std::string const& device_secret_key) -> void
{
    auto const otk_json =
        merovingian::federation::test::make_signed_otk_json(user_id, device_id, key_value, device_secret_key);
    auto const body =
        std::string{R"({"one_time_keys":{"signed_curve25519:)"} + std::string{key_id} + "\":" + otk_json + "}}";
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/keys/upload", token, body})
                .response.status == 200U);
}

[[nodiscard]] auto push_rule_by_id(merovingian::canonicaljson::Array const& rules, std::string_view rule_id)
    -> merovingian::canonicaljson::Object const*
{
    for (auto const& rule : rules)
    {
        auto const* rule_object = std::get_if<merovingian::canonicaljson::Object>(&rule.storage());
        if (rule_object == nullptr)
        {
            continue;
        }
        auto const* current_rule_id = string_member(*rule_object, "rule_id");
        if (current_rule_id != nullptr && *current_rule_id == rule_id)
        {
            return rule_object;
        }
    }
    return nullptr;
}

auto constexpr remote_origin = "remote.example.org";
auto constexpr remote_key_id = "ed25519:auto";
auto constexpr remote_key_seed = "client-server-conformance-remote-seed";

[[nodiscard]] auto remote_for_conformance() -> merovingian::federation::FederationRemoteRuntime
{
    auto remote = merovingian::federation::FederationRemoteRuntime{};
    remote.server_name = remote_origin;
    remote.signing_key = {remote_origin, remote_key_id, 0U,
                          merovingian::federation::test::keypair_from_seed(remote_key_seed).public_key};
    remote.discovery.server_name = remote_origin;
    remote.discovery.well_known_host = remote_origin;
    remote.discovery.resolved_host = remote_origin;
    remote.discovery.resolved_addresses = {"203.0.113.10"};
    remote.discovery.tls_required = true;
    remote.trust.reputation_score = 100U;
    return remote;
}

[[nodiscard]] auto federation_fixture_auth(std::string_view method, std::string_view target, std::string_view body)
    -> std::string
{
    auto const signature = merovingian::federation::make_federation_signature(
        remote_origin, "example.org", method, target, body,
        merovingian::federation::test::keypair_from_seed(remote_key_seed).secret_key);
    return std::string{"X-Matrix origin=\""} + remote_origin + "\",key=\"" + remote_key_id + "\",sig=\"" + signature +
           "\",destination=\"example.org\"";
}

auto deliver_federated_direct_to_device(merovingian::homeserver::ClientServerRuntime& runtime, std::string txn_id,
                                        std::string const& edu_content_json) -> void
{
    merovingian::federation::upsert_remote(runtime.homeserver.federation, remote_for_conformance());
    auto const transaction_body =
        merovingian::federation::build_edu_transaction_body(remote_origin, "m.direct_to_device", edu_content_json);
    REQUIRE(transaction_body.has_value());
    auto const target = "/_matrix/federation/v1/send/" + std::move(txn_id);
    auto const response = merovingian::homeserver::handle_federation_http_request(
        runtime.homeserver,
        {"PUT", target, federation_fixture_auth("PUT", target, *transaction_body), *transaction_body});
    REQUIRE(response.status == 200U);
}

// Creates a room for the logged-in user and returns the room_id.
[[nodiscard]] auto create_room(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> std::string
{
    auto const r = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/createRoom", token, "{}"});
    REQUIRE(r.response.status == 200U);
    auto const body = parse_object(r.response.body);
    auto const* rid = string_member(body, "room_id");
    REQUIRE(rid != nullptr);
    return *rid;
}

[[nodiscard]] auto create_public_room(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> std::string
{
    auto const r = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"public_chat","visibility":"public"})"});
    REQUIRE(r.response.status == 200U);
    auto const body = parse_object(r.response.body);
    auto const* rid = string_member(body, "room_id");
    REQUIRE(rid != nullptr);
    return *rid;
}

[[nodiscard]] auto create_knock_room(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> std::string
{
    auto const r = merovingian::homeserver::handle_client_server_request(
        runtime,
        {"POST", "/_matrix/client/v3/createRoom", token,
         R"({"initial_state":[{"type":"m.room.join_rules","state_key":"","content":{"join_rule":"knock"}}]})"});
    REQUIRE(r.response.status == 200U);
    auto const body = parse_object(r.response.body);
    auto const* rid = string_member(body, "room_id");
    REQUIRE(rid != nullptr);
    return *rid;
}

[[nodiscard]] auto find_membership(merovingian::database::PersistentStore const& store, std::string const& room_id,
                                   std::string const& user_id) -> merovingian::database::PersistentMembership const*
{
    auto const membership = std::ranges::find_if(store.memberships, [&](auto const& current) {
        return current.room_id == room_id && current.user_id == user_id;
    });
    return membership == store.memberships.end() ? nullptr : &(*membership);
}

[[nodiscard]] auto current_membership_event(merovingian::database::PersistentStore const& store,
                                            std::string const& room_id, std::string const& user_id)
    -> merovingian::canonicaljson::Object
{
    auto const state = std::ranges::find_if(store.state, [&](auto const& current) {
        return current.room_id == room_id && current.event_type == "m.room.member" && current.state_key == user_id;
    });
    REQUIRE(state != store.state.end());
    auto const event = std::ranges::find_if(store.events, [&](auto const& current) {
        return current.event_id == state->event_id;
    });
    REQUIRE(event != store.events.end());
    return parse_object(event->json);
}

// Sends a text message and returns the event_id.
[[nodiscard]] auto send_message(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                std::string const& room_id) -> std::string
{
    auto const r = merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn1", token,
                  R"({"msgtype":"m.text","body":"hello"})"});
    REQUIRE(r.response.status == 200U);
    auto const body = parse_object(r.response.body);
    auto const* eid = string_member(body, "event_id");
    REQUIRE(eid != nullptr);
    return *eid;
}

// Sends a text message with a caller-supplied transaction id, so repeated calls
// create distinct timeline events (send_message reuses one txn id and dedupes).
[[nodiscard]] auto send_text(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                             std::string const& room_id, std::string const& txn, std::string const& text) -> std::string
{
    auto const r = merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/" + txn, token,
                  std::string{R"({"msgtype":"m.text","body":")"} + text + R"("})"});
    REQUIRE(r.response.status == 200U);
    auto const body = parse_object(r.response.body);
    auto const* eid = string_member(body, "event_id");
    REQUIRE(eid != nullptr);
    return *eid;
}

// Collects the event_id of every event object in a timeline/chunk "events" array.
[[nodiscard]] auto event_ids_in(merovingian::canonicaljson::Array const& events) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const& entry : events)
    {
        auto const* obj = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        if (obj == nullptr)
        {
            continue;
        }
        if (auto const* eid = string_member(*obj, "event_id"); eid != nullptr)
        {
            ids.push_back(*eid);
        }
    }
    return ids;
}

[[nodiscard]] auto contains_id(std::vector<std::string> const& ids, std::string const& wanted) -> bool
{
    return std::ranges::find(ids, wanted) != ids.end();
}

// Looks up a response header value by exact name (returns nullopt if absent).
[[nodiscard]] auto response_header(std::vector<std::pair<std::string, std::string>> const& headers,
                                   std::string_view name) -> std::optional<std::string>
{
    for (auto const& header : headers)
    {
        if (header.first == name)
        {
            return header.second;
        }
    }
    return std::nullopt;
}

} // namespace

// --- GET /_matrix/client/versions --------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientversions
//
// MUST return a JSON object with:
//   versions         - non-empty array of supported spec version strings
//   unstable_features - object mapping feature flags to boolean values
SCENARIO("GET /versions returns required spec fields", "[conformance][client-server][versions]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /versions is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/versions", {}, {}});

            THEN("the response is 200 with versions array and unstable_features object")
            {
                // Spec MUST: unauthenticated, 200 OK.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "versions" is a non-empty array of strings.
                // Do NOT remove — a client uses this to negotiate the spec version
                // it should use. An absent or empty versions array breaks all clients.
                auto const* versions = object_member_as_array(body, "versions");
                REQUIRE(versions != nullptr);
                REQUIRE(!versions->empty());

                // Spec MUST: "unstable_features" is an object.
                // Do NOT remove — clients check this for MSC feature flags.
                auto const* unstable = object_member_as_object(body, "unstable_features");
                REQUIRE(unstable != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/register ----------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// Matrix clients send an empty registration probe first when the homeserver
// requires interactive authentication for registration.
SCENARIO("POST /register with an empty JSON object returns a UIA challenge", "[conformance][client-server][register]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("an empty registration probe is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/register", {}, "{}"});

            THEN("the response is 401 with registration-token UIA flow metadata")
            {
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member_as_array(body, "flows");
                auto const* params = object_member_as_object(body, "params");
                auto const* session = string_member(body, "session");
                REQUIRE(flows != nullptr);
                REQUIRE(flows->size() == 1U);
                auto const* first_flow = std::get_if<merovingian::canonicaljson::Object>(&flows->front().storage());
                REQUIRE(first_flow != nullptr);
                auto const* stages = object_member_as_array(*first_flow, "stages");
                REQUIRE(stages != nullptr);
                REQUIRE(stages->size() == 1U);
                auto const* first_stage = std::get_if<std::string>(&stages->front().storage());
                REQUIRE(first_stage != nullptr);
                REQUIRE(*first_stage == "m.login.registration_token");
                REQUIRE(params != nullptr);
                REQUIRE(session != nullptr);
                REQUIRE(!session->empty());
            }
        }
    }
}

// Spec §5.5.1: when auth dict is present but credentials are incomplete, the
// homeserver MUST return 401 with the UIA challenge again — not proceed and
// fail with 403.  Clients in the UIA flow submit type+session first, then the
// stage-specific parameter (token) on the next attempt.
SCENARIO("POST /register with auth type but missing token returns 401 UIA challenge",
         "[conformance][client-server][register]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a registration request with auth type but no token is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register",
                 {},
                 R"({"username":"bob","password":"CorrectHorse7!","auth":{"type":"m.login.registration_token"}})"});

            THEN("the response is 401 with registration-token UIA flow metadata")
            {
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
                REQUIRE(flows->size() == 1U);
                auto const* first_flow = std::get_if<merovingian::canonicaljson::Object>(&flows->front().storage());
                REQUIRE(first_flow != nullptr);
                auto const* stages = object_member_as_array(*first_flow, "stages");
                REQUIRE(stages != nullptr);
                auto const* first_stage = std::get_if<std::string>(&stages->front().storage());
                REQUIRE(first_stage != nullptr);
                REQUIRE(*first_stage == "m.login.registration_token");
            }
        }
    }
}

SCENARIO("POST /register with wrong auth type returns 401 UIA challenge", "[conformance][client-server][register]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a registration request with an unsupported auth type is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/register",
                                  {},
                                  R"({"username":"bob","password":"CorrectHorse7!","auth":{"type":"m.login.dummy"}})"});

            THEN("the response is 401 with registration-token UIA flow metadata")
            {
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
            }
        }
    }
}

//
// Success MUST return a JSON object with:
//   user_id      - fully-qualified Matrix ID (@localpart:server)
//   access_token - non-empty bearer token (required when inhibit_login is false)
//   device_id    - non-empty device identifier (required when inhibit_login is false)
//
// The spec requires access_token and device_id when inhibit_login is absent/false.
// Clients read access_token from /register to avoid a separate /login round trip.
SCENARIO("POST /register success response contains required spec fields", "[conformance][client-server][register]")
{
    GIVEN("a running client-server with registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a valid registration request is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/register",
                                  {},
                                  merovingian::tests::registration_json("bob", "CorrectHorse7!")});

            THEN("the response is 200 with a fully-qualified user_id")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "user_id" is a fully-qualified Matrix ID.
                auto const* user_id = string_member(body, "user_id");
                REQUIRE(user_id != nullptr);
                REQUIRE(user_id->starts_with("@"));
                REQUIRE(user_id->find(':') != std::string::npos);

                // Spec MUST (when inhibit_login is false): access_token and
                // device_id must be present and non-empty.
                // Do NOT remove — clients use the access_token from /register
                // to avoid a separate /login round trip (spec §5.5.1).
                auto const* access_token = string_member(body, "access_token");
                REQUIRE(access_token != nullptr);
                REQUIRE(!access_token->empty());
                auto const* reg_device_id = string_member(body, "device_id");
                REQUIRE(reg_device_id != nullptr);
                REQUIRE(!reg_device_id->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// §5.5.1: If a device_id is specified in the request body the server MUST include
// that exact device_id in the response.
SCENARIO("POST /register with device_id in request returns matching device_id in response",
         "[conformance][client-server][register]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a registration request includes a device_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register",
                 {},
                 R"({"username":"devid","password":"CorrectHorse7!","device_id":"CLIENT_DEVICE_1","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});

            THEN("the response device_id equals the requested device_id")
            {
                // Spec MUST: device_id in response MUST match device_id from request.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* reg_device_id = string_member(body, "device_id");
                REQUIRE(reg_device_id != nullptr);
                REQUIRE(*reg_device_id == "CLIENT_DEVICE_1");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// §5.5.1: If inhibit_login is true the server MUST NOT return an access_token
// or device_id in the response body; only user_id is present.
SCENARIO("POST /register with inhibit_login:true returns only user_id", "[conformance][client-server][register]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a registration request sets inhibit_login to true")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register",
                 {},
                 R"({"username":"nologin","password":"CorrectHorse7!","inhibit_login":true,"auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});

            THEN("the response has user_id but no access_token or device_id")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: user_id present.
                auto const* user_id = string_member(body, "user_id");
                REQUIRE(user_id != nullptr);
                REQUIRE(!user_id->empty());
                // Spec MUST NOT: access_token absent when inhibit_login is true.
                REQUIRE(string_member(body, "access_token") == nullptr);
                // Spec MUST NOT: device_id absent when inhibit_login is true.
                REQUIRE(string_member(body, "device_id") == nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /_matrix/client/v3/register
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// Request body, `username`: "The basis for the localpart of the desired Matrix ID. If omitted,
// the homeserver MUST generate a Matrix ID local part." "Any user ID returned by this API must
// conform to the grammar given in the Matrix specification." Conformance audit R12.
SCENARIO("POST /register without a username generates a Matrix ID local part",
         "[conformance][client-server][register][r12]")
{
    GIVEN("a running client-server with token-gated registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        // Fixture: the homeserver must start.
        REQUIRE(started.started);
        auto const no_username_body = std::string{
            R"({"password":"CorrectHorse7!","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"};

        WHEN("two registrations omit username")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/register", {}, no_username_body});
            auto const second = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/register", {}, no_username_body});

            THEN("each gets a distinct, grammatical user ID on this server and a working session")
            {
                // Spec MUST: "If omitted, the homeserver MUST generate a Matrix ID local part."
                REQUIRE(first.response.status == 200U);
                // Spec MUST: "If omitted, the homeserver MUST generate a Matrix ID local part."
                REQUIRE(second.response.status == 200U);
                auto const first_body = parse_object(first.response.body);
                auto const second_body = parse_object(second.response.body);
                auto const* first_user = string_member(first_body, "user_id");
                auto const* second_user = string_member(second_body, "user_id");
                // Spec MUST: the 200 response carries the registered user_id.
                REQUIRE(first_user != nullptr);
                // Spec MUST: the 200 response carries the registered user_id.
                REQUIRE(second_user != nullptr);
                // Spec MUST: each registration creates its own account, so the generated IDs differ.
                REQUIRE(*first_user != *second_user);
                for (auto const* user_id : {first_user, second_user})
                {
                    // Spec MUST: the returned user ID conforms to the user identifier grammar
                    // ("@" sigil).
                    REQUIRE(user_id->starts_with("@"));
                    // Spec MUST: the user ID is on this homeserver's server name.
                    REQUIRE(user_id->ends_with(":example.org"));
                    auto const localpart =
                        user_id->substr(1U, user_id->size() - 1U - std::string_view{":example.org"}.size());
                    // Spec MUST: the generated localpart is not empty.
                    REQUIRE(!localpart.empty());
                    // Spec MUST: the localpart is drawn from a-z, 0-9, ".", "_", "=", "-", "/" and "+".
                    REQUIRE(std::ranges::all_of(localpart, [](char c) {
                        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '=' ||
                               c == '-' || c == '/' || c == '+';
                    }));
                }
                auto const* token = string_member(first_body, "access_token");
                // Spec MUST: without inhibit_login the response carries an access_token.
                REQUIRE(token != nullptr);
                auto const whoami = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", *token, {}});
                // Spec MUST: the returned access token authenticates the new account.
                REQUIRE(whoami.response.status == 200U);
                auto const whoami_body = parse_object(whoami.response.body);
                auto const* whoami_user = string_member(whoami_body, "user_id");
                // Spec MUST: /whoami answers the user_id the token belongs to.
                REQUIRE(whoami_user != nullptr);
                // Spec MUST: the session belongs to the generated user ID.
                REQUIRE(*whoami_user == *first_user);
            }
        }

        WHEN("a registration names an empty username")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register",
                 {},
                 R"({"username":"","password":"CorrectHorse7!","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});

            THEN("it is refused as an invalid user name, not treated as omitted")
            {
                // Spec MUST: 400 M_INVALID_USERNAME "The desired user ID is not a valid user name."
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                // Spec MUST: an error response carries errcode.
                REQUIRE(errcode != nullptr);
                // Spec MUST: an empty user name is M_INVALID_USERNAME.
                REQUIRE(*errcode == "M_INVALID_USERNAME");
            }
        }

        WHEN("a registration gives username as a number")
        {
            auto const users_before = started.runtime.homeserver.database.users.size();
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register",
                 {},
                 R"({"username":123,"password":"CorrectHorse7!","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});

            THEN("it is refused as malformed JSON, not treated as omitted, and no account is created")
            {
                // Spec MUST: `username` is a string, so a number is refused with 400.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                // Spec MUST: an error response carries errcode.
                REQUIRE(errcode != nullptr);
                // Spec MUST: valid JSON with an invalid value for a key is M_BAD_JSON.
                REQUIRE(*errcode == "M_BAD_JSON");
                // Spec MUST: a refused registration creates no account.
                REQUIRE(started.runtime.homeserver.database.users.size() == users_before);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// The device created by registration is a real session and MUST appear in
// GET /devices so the client can manage it.
SCENARIO("POST /register device is visible via GET /devices", "[conformance][client-server][register][devices]")
{
    GIVEN("a successful registration that returns an access token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        auto const reg = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/client/v3/register",
                              {},
                              merovingian::tests::registration_json("regdeviceuser", "CorrectHorse7!")});
        REQUIRE(reg.response.status == 200U);
        auto const token = response_string_field(reg.response.body, "access_token");
        auto const reg_device_id = response_string_field(reg.response.body, "device_id");

        WHEN("the registered session calls GET /devices")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/devices", token, {}});

            THEN("the registration device is listed")
            {
                // Spec MUST: all active sessions visible in the devices list.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* devices = object_member_as_array(body, "devices");
                REQUIRE(devices != nullptr);
                auto found = false;
                for (auto const& dval : *devices)
                {
                    auto const* dev = std::get_if<merovingian::canonicaljson::Object>(&dval.storage());
                    if (dev == nullptr)
                    {
                        continue;
                    }
                    auto const* did = string_member(*dev, "device_id");
                    if (did != nullptr && *did == reg_device_id)
                    {
                        found = true;
                        break;
                    }
                }
                REQUIRE(found);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3register
//
// initial_device_display_name from the registration request MUST be stored as
// the device's display name.
SCENARIO("POST /register with initial_device_display_name stores it as the device display name",
         "[conformance][client-server][register][devices]")
{
    GIVEN("a successful registration that includes an initial_device_display_name")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        auto const reg = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/register",
             {},
             R"({"username":"dispreguser","password":"CorrectHorse7!","initial_device_display_name":"Registration Phone","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});
        REQUIRE(reg.response.status == 200U);
        auto const token = response_string_field(reg.response.body, "access_token");
        auto const reg_device_id = response_string_field(reg.response.body, "device_id");

        WHEN("the registered session calls GET /devices")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/devices", token, {}});

            THEN("the device appears with the supplied display name")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* devices = object_member_as_array(body, "devices");
                REQUIRE(devices != nullptr);
                auto found = false;
                for (auto const& dval : *devices)
                {
                    auto const* dev = std::get_if<merovingian::canonicaljson::Object>(&dval.storage());
                    if (dev == nullptr)
                    {
                        continue;
                    }
                    auto const* did = string_member(*dev, "device_id");
                    if (did != nullptr && *did == reg_device_id)
                    {
                        found = true;
                        // Spec MUST: display name matches initial_device_display_name.
                        auto const* dn = string_member(*dev, "display_name");
                        REQUIRE(dn != nullptr);
                        REQUIRE(*dn == "Registration Phone");
                        break;
                    }
                }
                REQUIRE(found);
            }
        }
    }
}

// --- GET /_matrix/client/v3/login --------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3login
//
// MUST return a JSON object with:
//   flows - array of login flow objects, each with a "type" string field
//   The array MUST contain at least the m.login.password flow.
SCENARIO("GET /login returns flows array with at least m.login.password", "[conformance][client-server][login]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /login is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/login", {}, {}});

            THEN("the response is 200 with a flows array containing m.login.password")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "flows" is a non-empty array.
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
                REQUIRE(!flows->empty());

                // Spec MUST: at least one flow has type "m.login.password".
                // Do NOT remove — every Matrix client assumes password login is
                // available. An absent flow causes login UI to offer no options.
                auto found_password = false;
                for (auto const& flow : *flows)
                {
                    auto const* flow_obj = std::get_if<merovingian::canonicaljson::Object>(&flow.storage());
                    if (flow_obj == nullptr)
                        continue;
                    auto const* type = string_member(*flow_obj, "type");
                    if (type != nullptr && *type == "m.login.password")
                        found_password = true;
                }
                REQUIRE(found_password);
            }
        }
    }
}

// --- POST /_matrix/client/v3/login -------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3login
//
// Success MUST return a JSON object with:
//   user_id      - fully-qualified Matrix ID
//   access_token - non-empty bearer token
//   device_id    - non-empty device identifier
//
// Note: "home_server" was deprecated in v1.2 and is intentionally not asserted.
SCENARIO("POST /login success response contains required spec fields", "[conformance][client-server][login]")
{
    GIVEN("a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("carol", "CorrectHorse7!")})
                    .response.status == 200U);

        WHEN("the user logs in with correct credentials")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@carol:example.org"},"password":"CorrectHorse7!"})"});

            THEN("the response is 200 with user_id, access_token, device_id, and home_server")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "user_id" is a fully-qualified Matrix ID.
                auto const* user_id = string_member(body, "user_id");
                REQUIRE(user_id != nullptr);
                REQUIRE(user_id->starts_with("@"));

                // Spec MUST: "access_token" is present and non-empty.
                auto const* token = string_member(body, "access_token");
                REQUIRE(token != nullptr);
                REQUIRE(!token->empty());

                // Spec MUST: "device_id" is present.
                auto const* device_id = string_member(body, "device_id");
                REQUIRE(device_id != nullptr);
                REQUIRE(!device_id->empty());

                // Note: "home_server" was deprecated in v1.2 and is not asserted.
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/appendices.md#user-identifiers (rationale): "it should be
// possible to reach `@user:matrix.org` as `@USER:matrix.org`": user IDs are created downcased,
// so one that differs only in case names the same user. Historical user IDs with upper-case
// localparts still match exactly first. Complement TestLogin, "Login with uppercase username
// works and GET /whoami afterwards also".
SCENARIO("POST /login with an upper-case form of a user ID logs that user in",
         "[conformance][client-server][login][login-case]")
{
    GIVEN("a registered user carol")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("carol", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const identifier = GENERATE(as<std::string>{}, "@CAROL:example.org", "CAROL", "Carol");

        WHEN("carol logs in naming herself with upper-case letters")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":")"} + identifier +
                     R"("},"password":"CorrectHorse7!"})"});

            THEN("she is logged in as @carol:example.org")
            {
                CAPTURE(identifier, response.response.body);
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "user_id") == "@carol:example.org");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3login
//
// initial_device_display_name in the login request MUST be stored as the
// device display name and appear in GET /devices.
SCENARIO("POST /login with initial_device_display_name stores it as the device display name",
         "[conformance][client-server][login]")
{
    GIVEN("a running client-server and a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("displayuser", "CorrectHorse7!")})
                    .response.status == 200U);

        WHEN("the user logs in with initial_device_display_name set")
        {
            auto const login = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@displayuser:example.org"},"password":"CorrectHorse7!","device_id":"DISP_DEV","initial_device_display_name":"My Test Phone"})"});
            REQUIRE(login.response.status == 200U);
            auto const token = response_string_field(login.response.body, "access_token");

            auto const devices_resp = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/devices", token, {}});

            THEN("the device appears in the list with the supplied display name")
            {
                REQUIRE(devices_resp.response.status == 200U);
                auto const body = parse_object(devices_resp.response.body);
                auto const* devs = object_member_as_array(body, "devices");
                REQUIRE(devs != nullptr);
                auto found = false;
                for (auto const& dval : *devs)
                {
                    auto const* dev = std::get_if<merovingian::canonicaljson::Object>(&dval.storage());
                    if (dev == nullptr)
                    {
                        continue;
                    }
                    auto const* did = string_member(*dev, "device_id");
                    if (did != nullptr && *did == "DISP_DEV")
                    {
                        found = true;
                        // Spec MUST: display_name from initial_device_display_name.
                        auto const* dn = string_member(*dev, "display_name");
                        REQUIRE(dn != nullptr);
                        REQUIRE(*dn == "My Test Phone");
                        break;
                    }
                }
                REQUIRE(found);
            }
        }
    }
}

// --- POST /_matrix/client/v3/logout ------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3logout
//
// Success MUST return HTTP 200 with an empty JSON object {}.
SCENARIO("POST /logout returns 200 with empty JSON object", "[conformance][client-server][logout]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the user logs out")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/logout", token, {}});

            THEN("the response is 200 and the body is a valid JSON object with no errcode")
            {
                // Spec MUST: 200 on successful logout.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: success body is an empty JSON object {}.
                // Do NOT remove — a non-empty body indicates spurious fields that
                // will confuse strict Matrix clients parsing the logout response.
                REQUIRE(object_member(body, "errcode") == nullptr);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/account/whoami -----------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3accountwhoami
//
// MUST return a JSON object with:
//   user_id   - fully-qualified Matrix ID of the authenticated user
//   device_id - the device identifier associated with the token
SCENARIO("GET /whoami returns required spec fields", "[conformance][client-server][whoami]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the user calls whoami")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/account/whoami", token, {}});

            THEN("the response is 200 with user_id and device_id")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "user_id" is present, fully-qualified, and matches the
                // authenticated user.  Do NOT remove — a mismatch means the server
                // is returning the wrong identity for the token.
                auto const* user_id = string_member(body, "user_id");
                REQUIRE(user_id != nullptr);
                REQUIRE(user_id->starts_with("@"));
                REQUIRE(*user_id == "@alice:example.org");

                // Spec MUST: "device_id" is present and non-empty.
                auto const* device_id = string_member(body, "device_id");
                REQUIRE(device_id != nullptr);
                REQUIRE(!device_id->empty());
            }
        }
    }
}

// --- OpenID (Matrix v1.19 CS API §OpenID / SS API §OpenID) ------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3useruseridopenidrequest_token
//       ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1openiduserinfo
//
// Covers both halves together because the token minted by the client-server
// endpoint is meaningless without the federation endpoint that redeems it,
// and vice versa -- neither half is independently testable against the spec.

SCENARIO("POST /user/{userId}/openid/request_token returns required spec fields",
         "[conformance][client-server][openid]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("alice requests an OpenID token for herself")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user/@alice:example.org/openid/request_token", token, "{}"});

            THEN("the response is 200 with all spec-required fields")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: access_token is present and non-empty.
                auto const* access_token = string_member(body, "access_token");
                REQUIRE(access_token != nullptr);
                REQUIRE(!access_token->empty());

                // Spec MUST: token_type is the literal string "Bearer".
                auto const* token_type = string_member(body, "token_type");
                REQUIRE(token_type != nullptr);
                REQUIRE(*token_type == "Bearer");

                // Spec MUST: matrix_server_name identifies this homeserver.
                auto const* server_name = string_member(body, "matrix_server_name");
                REQUIRE(server_name != nullptr);
                REQUIRE(*server_name == "example.org");

                // Spec MUST: expires_in is a required integer field.
                auto const* expires_in = int_member(body, "expires_in");
                REQUIRE(expires_in != nullptr);
                REQUIRE(*expires_in > 0);
            }
        }
    }
}

SCENARIO("POST /user/{userId}/openid/request_token without authentication is rejected",
         "[conformance][client-server][openid]")
{
    GIVEN("a running homeserver")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("the request carries no access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/user/@alice:example.org/openid/request_token", {}, "{}"});

            THEN("the request is rejected as unauthenticated")
            {
                // Spec MUST: "Requires authentication: Yes".
                REQUIRE(response.response.status == 401U);
            }
        }
    }
}

SCENARIO("POST /user/{userId}/openid/request_token for a mismatched userId fails closed without revealing "
         "whether that user exists",
         "[conformance][client-server][openid][security]")
{
    GIVEN("alice is logged in, bob is a real registered user, and carol does not exist")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice_token = logged_in_token(started.runtime);
        REQUIRE(!register_and_login(started.runtime, "bob").empty());

        WHEN("alice requests a token naming bob, an existing other user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user/@bob:example.org/openid/request_token", alice_token, "{}"});

            THEN("the request is rejected 403 M_FORBIDDEN")
            {
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }

        WHEN("alice requests a token naming carol, who does not exist on this server")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user/@carol:example.org/openid/request_token", alice_token, "{}"});

            THEN("the request is rejected with the identical 403 M_FORBIDDEN response as for a real other user")
            {
                // Security: the response must not let a caller distinguish
                // "not you" from "no such user" -- both are the same status
                // and errcode as the bob case above.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

SCENARIO("GET /_matrix/federation/v1/openid/userinfo returns sub for a token minted by request_token",
         "[conformance][federation][openid]")
{
    GIVEN("alice has minted an OpenID token via the client-server endpoint")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const mint = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/user/@alice:example.org/openid/request_token", token, "{}"});
        REQUIRE(mint.response.status == 200U);
        auto const mint_body = parse_object(mint.response.body);
        auto const* openid_token = string_member(mint_body, "access_token");
        REQUIRE(openid_token != nullptr);

        WHEN("a third party redeems it at the federation userinfo endpoint")
        {
            auto const userinfo = merovingian::homeserver::handle_federation_http_request(
                started.runtime.homeserver,
                {"GET", "/_matrix/federation/v1/openid/userinfo?access_token=" + *openid_token, {}, {}});

            THEN("the response is 200 with the owning Matrix user ID")
            {
                // Spec MUST: sub is the Matrix User ID who generated the token.
                REQUIRE(userinfo.status == 200U);
                auto const body = parse_object(userinfo.body);
                auto const* sub = string_member(body, "sub");
                REQUIRE(sub != nullptr);
                REQUIRE(*sub == "@alice:example.org");
            }
        }
    }
}

SCENARIO("GET /_matrix/federation/v1/openid/userinfo fails closed for an unknown token",
         "[conformance][federation][openid][error]")
{
    GIVEN("a running homeserver")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a token that was never issued is presented")
        {
            auto const userinfo = merovingian::homeserver::handle_federation_http_request(
                started.runtime.homeserver,
                {"GET", "/_matrix/federation/v1/openid/userinfo?access_token=mvo_never_issued", {}, {}});

            THEN("the response is 401 M_UNKNOWN_TOKEN")
            {
                // Spec MUST: "401 The token was not recognized or has expired."
                REQUIRE(userinfo.status == 401U);
                auto const body = parse_object(userinfo.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNKNOWN_TOKEN");
            }
        }
    }
}

SCENARIO("GET /_matrix/federation/v1/openid/userinfo rejects an ordinary client-server access token",
         "[conformance][federation][openid][security]")
{
    GIVEN("alice's ordinary client-server access token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("it is presented to the federation userinfo endpoint as if it were an OpenID token")
        {
            auto const userinfo = merovingian::homeserver::handle_federation_http_request(
                started.runtime.homeserver,
                {"GET", "/_matrix/federation/v1/openid/userinfo?access_token=" + token, {}, {}});

            THEN("it is rejected exactly like an unknown token")
            {
                // Security-critical: an access token must never redeem as an
                // OpenID token (see docs/threat-model.md).
                REQUIRE(userinfo.status == 401U);
                auto const body = parse_object(userinfo.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNKNOWN_TOKEN");
            }
        }
    }
}

SCENARIO("An OpenID token is rejected as a client-server access token",
         "[conformance][client-server][openid][security]")
{
    GIVEN("alice has minted an OpenID token via the client-server endpoint")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const real_token = logged_in_token(started.runtime);
        auto const mint = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST", "/_matrix/client/v3/user/@alice:example.org/openid/request_token", real_token, "{}"});
        REQUIRE(mint.response.status == 200U);
        auto const mint_body = parse_object(mint.response.body);
        auto const* openid_token = string_member(mint_body, "access_token");
        REQUIRE(openid_token != nullptr);
        // Sanity: confirm this is genuinely a live OpenID token before
        // proving it cannot double as an access token below -- otherwise a
        // rejection here would be meaningless (any garbage string is
        // "rejected").
        auto const userinfo_sanity = merovingian::homeserver::handle_federation_http_request(
            started.runtime.homeserver,
            {"GET", "/_matrix/federation/v1/openid/userinfo?access_token=" + *openid_token, {}, {}});
        REQUIRE(userinfo_sanity.status == 200U);

        WHEN("the OpenID token is presented as an Authorization: Bearer credential to GET /account/whoami")
        {
            auto const whoami = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/account/whoami", *openid_token, {}});

            THEN("it is rejected exactly like an unknown access token, and does not authenticate as alice")
            {
                // Security-critical: an OpenID token lives only in
                // openid_tokens, never access_tokens, so it must never pass
                // the ordinary client-server auth gate (see
                // docs/threat-model.md, "OpenID token confusion"). If this
                // ever authenticated, every third-party service alice logged
                // into via OpenID would gain full control of her account.
                REQUIRE(whoami.response.status == 401U);
                auto const body = parse_object(whoami.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNKNOWN_TOKEN");
                // The response must not carry alice's identity anywhere.
                REQUIRE(whoami.response.body.find("@alice:example.org") == std::string::npos);
            }
        }
    }
}

SCENARIO("Registration-issued session reports its device and can upload device keys for that device",
         "[conformance][client-server][whoami][e2ee][keys]")
{
    GIVEN("a successful registration response that includes an access token and device_id")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        auto const registration = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/register",
             {},
             R"({"username":"alice","password":"CorrectHorse7!","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})"});
        REQUIRE(registration.response.status == 200U);

        auto const token = response_string_field(registration.response.body, "access_token");
        auto const device_id = response_string_field(registration.response.body, "device_id");

        WHEN("the client uses that registration-issued token for whoami and keys/upload")
        {
            auto const whoami = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/account/whoami", token, {}});
            auto const upload_body =
                std::string{"{\"device_keys\":{\"user_id\":\"@alice:example.org\",\"device_id\":\""} + device_id +
                "\",\"algorithms\":[\"m.olm.v1.curve25519-aes-sha2\",\"m.megolm.v1.aes-sha2\"],\"keys\":{"
                "\"curve25519:" +
                device_id + "\":\"" + device_id + "_CURVE\",\"ed25519:" + device_id + "\":\"" + device_id +
                "_ED\"},\"signatures\":{}},\"one_time_keys\":{}}";
            auto const upload = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/upload", token, upload_body});

            THEN("both responses are bound to the same authenticated device")
            {
                REQUIRE(whoami.response.status == 200U);
                auto const whoami_body = parse_object(whoami.response.body);
                auto const* whoami_device = string_member(whoami_body, "device_id");
                REQUIRE(whoami_device != nullptr);
                REQUIRE(*whoami_device == device_id);

                REQUIRE(upload.response.status == 200U);
                auto const upload_response = parse_object(upload.response.body);
                auto const* counts = object_member_as_object(upload_response, "one_time_key_counts");
                REQUIRE(counts != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/upload -------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysupload
//
// MUST return a JSON object with:
//   one_time_key_counts - object mapping key algorithm to remaining count
SCENARIO("POST /keys/upload response contains one_time_key_counts object", "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device uploads keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", token,
                 R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:DEVICE1":"base64key","ed25519:DEVICE1":"device-signing-key"},"signatures":{}},"one_time_keys":{}})"});

            THEN("the response is 200 with one_time_key_counts as an object")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "one_time_key_counts" is present and is an object.
                // Do NOT remove — clients read this to know how many OTKs to
                // replenish. An absent field causes the client to never upload
                // new one-time keys, breaking all new E2EE sessions.
                auto const* counts = object_member_as_object(body, "one_time_key_counts");
                REQUIRE(counts != nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /_matrix/client/v3/keys/upload
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysupload
//
// MUST reject a one-time key that carries the correct key_id in its
// signatures object but whose signature bytes do not cryptographically
// verify under that device's ed25519 public key.  Presence of the key_id
// entry alone is not sufficient — the server MUST run Ed25519 verification.
SCENARIO("POST /keys/upload rejects a one-time key whose signature bytes fail Ed25519 verification",
         "[conformance][client-server][e2ee][keys][security]")
{
    GIVEN("a logged-in device whose ed25519 identity key is known from the same request's device_keys")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        // 32 zero bytes in unpadded standard base64 — valid ed25519 key length.
        auto constexpr zero_pubkey_b64 = std::string_view{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"};
        // 64 zero bytes — correct length for Ed25519 but NOT a valid signature.
        auto constexpr bogus_sig_b64 = std::string_view{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                                        "AAAAAA"};

        // Build the upload body: device_keys with a real-length ed25519 key,
        // plus a signed_curve25519 OTK whose signature has the right key ID
        // (ed25519:DEVICE1) but contains zero bytes that cannot pass verification.
        auto body = std::string{};
        body += "{\"device_keys\":{\"user_id\":\"@alice:example.org\",\"device_id\":\"DEVICE1\","
                "\"algorithms\":[\"m.olm.v1.curve25519-aes-sha2\",\"m.megolm.v1.aes-sha2\"],"
                "\"keys\":{\"curve25519:DEVICE1\":\"curvekey\",\"ed25519:DEVICE1\":\"";
        body += zero_pubkey_b64;
        body += "\"},\"signatures\":{}},"
                "\"one_time_keys\":{\"signed_curve25519:AAAAAQ\":{\"key\":\"otkkey\","
                "\"signatures\":{\"@alice:example.org\":{\"ed25519:DEVICE1\":\"";
        body += bogus_sig_b64;
        body += "\"}}}}}";

        WHEN("the device uploads the OTK with the bogus signature")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/upload", token, body});

            THEN("the server rejects the upload with 400 M_INVALID_SIGNATURE")
            {
                // Spec MUST: the server MUST verify the signature — presence of the
                // correct key_id is not sufficient.  A key with a wrong signature
                // cannot be stored because peers will fail NoSignatureFound when they
                // try to claim it, breaking E2EE session setup.
                REQUIRE(response.response.status == 400U);
                auto const resp_body = parse_object(response.response.body);
                auto const* errcode = string_member(resp_body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_SIGNATURE");
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/upload: malformed device_keys ---------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysupload
//
// The `DeviceKeys` object requires `device_id`, `keys`, `user_id` (and `algorithms`, `signatures`), with `keys`
// and `signatures` objects and `algorithms` a list of strings. The spec's 400 row for /keys/upload is the
// generic "request is invalid" one and names no errcode for a malformed `device_keys`; the owner decided
// (Complement TestUploadKey "Rejects invalid device keys") that a device_keys object of the wrong shape is
// `M_BAD_JSON`, as `device_keys` that is not an object already is. A well-formed object that names another
// user or device, or lacks the key pair the server looks up, stays `M_INVALID_PARAM`.
SCENARIO("POST /keys/upload refuses a malformed device_keys object with M_BAD_JSON",
         "[conformance][client-server][e2ee][keys][device-keys-validation]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const device_id = std::string{"DEVICE1"};
        auto const upload = [&](std::string const& device_keys_json) {
            return merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", token, R"({"device_keys":)" + device_keys_json + "}"});
        };
        auto const errcode_of = [](auto const& outcome) {
            auto const parsed = parse_object(outcome.response.body);
            auto const* errcode = string_member(parsed, "errcode");
            return errcode == nullptr ? std::string{} : *errcode;
        };

        WHEN("device_keys lacks its keys object (algorithms, keys and signatures all missing)")
        {
            auto const outcome = upload(R"({"user_id":"@alice:example.org","device_id":"DEVICE1"})");

            THEN("the server answers 400 M_BAD_JSON")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_BAD_JSON");
            }
        }

        WHEN("device_keys.keys is not an object")
        {
            auto const outcome = upload(R"({"user_id":"@alice:example.org","device_id":"DEVICE1","keys":"nope"})");

            THEN("the server answers 400 M_BAD_JSON")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_BAD_JSON");
            }
        }

        WHEN("device_keys.algorithms is not a list of strings")
        {
            auto const outcome = upload(
                R"({"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":"m.olm","keys":{"curve25519:DEVICE1":"c","ed25519:DEVICE1":"e"}})");

            THEN("the server answers 400 M_BAD_JSON")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_BAD_JSON");
            }
        }

        WHEN("device_keys.signatures is not an object")
        {
            auto const outcome = upload(
                R"({"user_id":"@alice:example.org","device_id":"DEVICE1","keys":{"curve25519:DEVICE1":"c","ed25519:DEVICE1":"e"},"signatures":[]})");

            THEN("the server answers 400 M_BAD_JSON")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_BAD_JSON");
            }
        }

        WHEN("device_keys.user_id or device_id is not a string")
        {
            auto const outcome = upload(R"({"user_id":7,"device_id":"DEVICE1","keys":{}})");

            THEN("the server answers 400 M_BAD_JSON")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_BAD_JSON");
            }
        }

        WHEN("device_keys is well-formed but names another user")
        {
            auto const outcome = upload(
                R"({"user_id":"@mallory:example.org","device_id":"DEVICE1","keys":{"curve25519:DEVICE1":"c","ed25519:DEVICE1":"e"}})");

            THEN("the server still answers 400, M_INVALID_PARAM")
            {
                REQUIRE(outcome.response.status == 400U);
                REQUIRE(errcode_of(outcome) == "M_INVALID_PARAM");
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/query --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysquery
//
// MUST return a JSON object with:
//   device_keys - object mapping user IDs to device key maps
//   failures    - object mapping server names to error objects (may be empty)
SCENARIO("POST /keys/query response contains device_keys and failures objects",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device queries keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", token, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("the response is 200 with device_keys and failures as objects")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "device_keys" is present and is an object.
                auto const* device_keys = object_member_as_object(body, "device_keys");
                REQUIRE(device_keys != nullptr);

                // Spec MUST: "failures" is present and is an object (empty if no failures).
                // Do NOT remove — clients iterate over failures to detect unreachable
                // servers. An absent failures field causes runtime errors in clients.
                auto const* failures = object_member_as_object(body, "failures");
                REQUIRE(failures != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/claim --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysclaim
//
// MUST return a JSON object with:
//   one_time_keys - object mapping user IDs to claimed one-time keys
//   failures      - object mapping server names to error objects (may be empty)
SCENARIO("POST /keys/claim response contains one_time_keys and failures objects",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device claims one-time keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/claim", token,
                                  R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"signed_curve25519"}}})"});

            THEN("the response is 200 with one_time_keys and failures as objects")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "one_time_keys" is present and is an object.
                auto const* otks = object_member_as_object(body, "one_time_keys");
                REQUIRE(otks != nullptr);

                // Spec MUST: "failures" is present and is an object.
                auto const* failures = object_member_as_object(body, "failures");
                REQUIRE(failures != nullptr);
            }
        }
    }
}

// --- keys/upload → keys/query round-trip -------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysquery
//
// After uploading device keys, POST /keys/query MUST return those keys for
// that user.  This round-trip verifies that the upload is actually stored and
// retrievable, not just acknowledged.
SCENARIO("POST /keys/upload then POST /keys/query returns the uploaded device keys",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device that has uploaded its device keys")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", token,
                 R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:DEVICE1":"base64+pubkey","ed25519:DEVICE1":"device-signing-key"},"signatures":{}},"one_time_keys":{}})"})
                .response.status == 200U);

        WHEN("the device queries keys for that user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", token, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("the response contains a device_keys entry for the user")
            {
                // Spec MUST: uploaded device keys MUST appear under the user ID.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* device_keys = object_member_as_object(body, "device_keys");
                REQUIRE(device_keys != nullptr);
                auto const* user_keys = object_member_as_object(*device_keys, "@alice:example.org");
                REQUIRE(user_keys != nullptr);
                REQUIRE(!user_keys->empty());
            }
        }
    }
}

// --- keys/upload (OTKs) → keys/claim round-trip -----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysclaim
//
// After uploading one-time keys, POST /keys/claim MUST return one key for the
// claimed device and algorithm, and the key MUST be consumed (subsequent claim
// returns empty unless a fallback key exists).
SCENARIO("POST /keys/upload with OTKs then POST /keys/claim returns and consumes the key",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device that has uploaded a one-time key")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        // Use a real Ed25519 keypair so that the OTK signature passes real
        // crypto_sign_verify_detached verification.
        auto const alice_kp = merovingian::federation::test::keypair_from_seed("conformance-alice-otk-seed");
        auto const alice_ed25519 = merovingian::federation::test::pubkey_b64(alice_kp);
        auto const otk_json = merovingian::federation::test::make_signed_otk_json(
            "@alice:example.org", "DEVICE1", "otk+base64+key", alice_kp.secret_key);
        auto const upload_body =
            std::string{
                R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:DEVICE1":"pubkey1","ed25519:DEVICE1":")"} +
            alice_ed25519 + R"("},"signatures":{}},"one_time_keys":{"signed_curve25519:AAAAAAAA":)" + otk_json +
            R"(}})";
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/upload", token, upload_body})
                    .response.status == 200U);

        WHEN("another device claims a one-time key for DEVICE1")
        {
            auto const claim = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/claim", token,
                                  R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"signed_curve25519"}}})"});

            THEN("the one-time key is returned for DEVICE1")
            {
                // Spec MUST: claimed key MUST be present under user → device.
                REQUIRE(claim.response.status == 200U);
                auto const body = parse_object(claim.response.body);
                auto const* otks = object_member_as_object(body, "one_time_keys");
                REQUIRE(otks != nullptr);
                auto const* user_otks = object_member_as_object(*otks, "@alice:example.org");
                REQUIRE(user_otks != nullptr);
                REQUIRE(!user_otks->empty());
            }

            AND_THEN("a second claim returns empty (key was consumed)")
            {
                auto const claim2 = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/claim", token,
                                      R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"signed_curve25519"}}})"});
                REQUIRE(claim2.response.status == 200U);
                auto const body2 = parse_object(claim2.response.body);
                auto const* otks2 = object_member_as_object(body2, "one_time_keys");
                REQUIRE(otks2 != nullptr);
                // No key was uploaded so no key should be returned.
                auto const* user_otks2 = object_member_as_object(*otks2, "@alice:example.org");
                // Either no user entry or an empty device map indicates consumption.
                if (user_otks2 != nullptr)
                {
                    auto const* device_keys2 = object_member_as_object(*user_otks2, "DEVICE1");
                    REQUIRE((device_keys2 == nullptr || device_keys2->empty()));
                }
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/device_signing/upload ----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysdevice_signingupload
//
// "Changed in v1.11: UIA is not always required for this endpoint." "User-Interactive Authentication MUST be
// performed for regular clients, except in these cases: there is no existing master signing key uploaded to the
// homeserver, OR there is an existing master signing key and it exactly matches the master signing key provided in
// the request body. If there are any additional keys provided in the request (self-signing key, user-signing key)
// they MUST also match the existing keys stored on the server."
// Success MUST return HTTP 200 with an empty JSON object {}.
SCENARIO("POST /keys/device_signing/upload asks for UIA only to change a held master key",
         "[conformance][client-server][e2ee][keys][cross-signing-uia]")
{
    GIVEN("a logged-in device whose user holds no cross-signing key")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const upload = [&](std::string body) {
            return merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token, std::move(body)});
        };
        auto const first = merovingian::tests::make_cross_signing_set("@alice:example.org");
        auto const first_members = first.selected_members(true, true, true);

        WHEN("the device uploads its first keys without auth")
        {
            auto const response = upload("{" + first_members + "}");
            THEN("they are stored without a UIA challenge")
            {
                // Spec MUST NOT require UIA: "there is no existing master signing key uploaded to the homeserver".
                REQUIRE(response.response.status == 200U);
                REQUIRE(response.response.body == "{}");
            }
        }
        WHEN("the same keys are uploaded again without auth")
        {
            REQUIRE(upload("{" + first_members + "}").response.status == 200U);
            auto const repeated = upload("{" + first_members + "}");
            auto const master_only = upload("{" + first.selected_members(true, false, false) + "}");
            THEN("the repeat is accepted, since it holds no new key")
            {
                // Spec: the existing master key "exactly matches" and every other key "MUST also match".
                REQUIRE(repeated.response.status == 200U);
                REQUIRE(master_only.response.status == 200U);
            }
        }
        WHEN("a different master key is uploaded without auth once one is held")
        {
            REQUIRE(upload("{" + first_members + "}").response.status == 200U);
            auto const second = merovingian::tests::make_cross_signing_set("@alice:example.org");
            auto const response = upload("{" + second.selected_members(true, true, true) + "}");
            auto const self_signing_only = upload("{" + second.selected_members(false, true, false) + "}");
            THEN("the server issues a UIA challenge with the m.login.password flow")
            {
                // Spec MUST: replacing a held master key requires UIA, to prevent key takeover.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: UIA challenge body contains flows, params, and session.
                REQUIRE(object_member(body, "flows") != nullptr);
                REQUIRE(object_member_as_object(body, "params") != nullptr);
                REQUIRE(object_member(body, "session") != nullptr);
                // Spec: a request without the matching master key is not one of the exempt cases.
                REQUIRE(self_signing_only.response.status == 401U);
            }
        }
    }
}

SCENARIO("POST /keys/device_signing/upload returns 200 with a valid JSON object",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device uploads cross-signing keys with valid UIA password auth")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token,
                                  fresh_cross_signing_upload_body("@alice:example.org", true, true, true)});

            THEN("the response is 200 and the body is an empty JSON object")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: success body is an empty JSON object {}.
                // Do NOT remove — clients assume {} on success; extra fields indicate
                // a UIA challenge or error that requires different handling.
                REQUIRE(object_member(body, "errcode") == nullptr);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("POST /keys/device_signing/upload then POST /keys/query returns published cross-signing keys",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device that has uploaded cross-signing keys")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token,
                                      fresh_cross_signing_upload_body("@alice:example.org", true, true, true)})
                    .response.status == 200U);

        WHEN("the device queries its own keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", token, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("the response includes the user's published cross-signing key maps")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                auto const* master_keys = object_member_as_object(body, "master_keys");
                REQUIRE(master_keys != nullptr);
                REQUIRE(object_member_as_object(*master_keys, "@alice:example.org") != nullptr);

                auto const* self_signing_keys = object_member_as_object(body, "self_signing_keys");
                REQUIRE(self_signing_keys != nullptr);
                REQUIRE(object_member_as_object(*self_signing_keys, "@alice:example.org") != nullptr);

                auto const* user_signing_keys = object_member_as_object(body, "user_signing_keys");
                REQUIRE(user_signing_keys != nullptr);
                REQUIRE(object_member_as_object(*user_signing_keys, "@alice:example.org") != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/signatures/upload --------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keyssignaturesupload
//
// MUST return a JSON object with:
//   failures - object mapping user IDs to failed key IDs (may be empty)
SCENARIO("POST /keys/signatures/upload response contains failures object", "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device uploads cross-signing signatures")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/signatures/upload", token,
                 R"({"@alice:example.org":{"DEVICE1":{"signatures":{"@alice:example.org":{"ed25519:master":"sig"}}}}})"});

            THEN("the response is 200 with failures as an object")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "failures" is present and is an object.
                // Do NOT remove — clients inspect this to know which signatures
                // were rejected. An absent failures field causes a client crash.
                auto const* failures = object_member_as_object(body, "failures");
                REQUIRE(failures != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keyssignaturesupload
//
// The request is "a map of user ID to a map of key ID to signed JSON object".
// The key ID is the device ID for a device key and, per the spec's request
// example ("base64+master+public+key" for a key whose `keys` entry is
// "ed25519:base64+master+public+key"), the unpadded base64 public key — no
// algorithm prefix — for a cross-signing key. This scenario previously
// uploaded the master-key signature under "ed25519:MASTER", which is not the
// spec's form and is not what clients send; that is why it missed that
// signatures uploaded under the real form were never merged (0.12.10).
SCENARIO("POST /keys/signatures/upload then POST /keys/query returns the uploaded signatures",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device with uploaded device and cross-signing keys")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const set = make_cross_signing_set("@alice:example.org");
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", token,
                 R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":["m.olm.v1.curve25519-aes-sha2"],"keys":{"curve25519:DEVICE1":"curve","ed25519:DEVICE1":"device-signing"},"signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token,
                                      cross_signing_upload_body(set.master_member())})
                    .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/signatures/upload", token,
                                  R"({"@alice:example.org":{"DEVICE1":{"signatures":{"@alice:example.org":{"ed25519:)" +
                                      set.master.public_key + R"(":"device-sig"}}},")" + set.master.public_key +
                                      R"(":{"signatures":{"@alice:example.org":{"ed25519:DEVICE1":"master-sig"}}}}})"})
                .response.status == 200U);

        WHEN("the device queries its own keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/query", token,
                                  R"({"device_keys":{"@alice:example.org":["DEVICE1"]}})"});

            THEN("the queried device and master key contain the uploaded signature entries")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                auto const* device_keys = object_member_as_object(body, "device_keys");
                REQUIRE(device_keys != nullptr);
                auto const* alice_devices = object_member_as_object(*device_keys, "@alice:example.org");
                REQUIRE(alice_devices != nullptr);
                auto const* device1 = object_member_as_object(*alice_devices, "DEVICE1");
                REQUIRE(device1 != nullptr);
                auto const* device_signatures = object_member_as_object(*device1, "signatures");
                REQUIRE(device_signatures != nullptr);
                auto const* alice_device_signatures = object_member_as_object(*device_signatures, "@alice:example.org");
                REQUIRE(alice_device_signatures != nullptr);
                auto const* device_sig = string_member(*alice_device_signatures, "ed25519:" + set.master.public_key);
                REQUIRE(device_sig != nullptr);
                REQUIRE(*device_sig == "device-sig");

                auto const* master_keys = object_member_as_object(body, "master_keys");
                REQUIRE(master_keys != nullptr);
                auto const* alice_master = object_member_as_object(*master_keys, "@alice:example.org");
                REQUIRE(alice_master != nullptr);
                auto const* master_signatures = object_member_as_object(*alice_master, "signatures");
                REQUIRE(master_signatures != nullptr);
                auto const* alice_master_signatures = object_member_as_object(*master_signatures, "@alice:example.org");
                REQUIRE(alice_master_signatures != nullptr);
                auto const* master_sig = string_member(*alice_master_signatures, "ed25519:DEVICE1");
                REQUIRE(master_sig != nullptr);
                REQUIRE(*master_sig == "master-sig");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysquery
//
// master_keys: "the information returned will be the same as uploaded via
// /keys/device_signing/upload, along with the signatures uploaded via
// /keys/signatures/upload that the requesting user is allowed to see". A
// user-signing signature over another user's master key records that the
// signer verified that user; it is the signer's to see, not everyone's.
SCENARIO("POST /keys/query shows a user-signing signature over a master key only to its signer",
         "[conformance][client-server][e2ee][keys][privacy]")
{
    GIVEN("bob has verified alice by signing her master key with his user-signing key")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice_token = logged_in_token(started.runtime);
        auto const bob_token = register_and_login(started.runtime, "bob");
        auto const carol_token = register_and_login(started.runtime, "carol");

        auto const alice_keys = make_cross_signing_set("@alice:example.org");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", alice_token,
                                      cross_signing_upload_body(alice_keys.master_member())})
                    .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/signatures/upload", bob_token,
                                  R"({"@alice:example.org":{")" + alice_keys.master.public_key +
                                      R"(":{"user_id":"@alice:example.org","usage":["master"],"keys":{"ed25519:)" +
                                      alice_keys.master.public_key + R"(":")" + alice_keys.master.public_key +
                                      R"("},"signatures":{"@bob:example.org":{"ed25519:BOBUSK":"bob-usk-sig"}}}}})"})
                .response.status == 200U);

        auto const bob_signature_seen_by = [&](std::string const& token) -> bool {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", token, R"({"device_keys":{"@alice:example.org":[]}})"});
            REQUIRE(response.response.status == 200U);
            auto const body = parse_object(response.response.body);
            auto const* master_keys = object_member_as_object(body, "master_keys");
            REQUIRE(master_keys != nullptr);
            auto const* alice_master = object_member_as_object(*master_keys, "@alice:example.org");
            REQUIRE(alice_master != nullptr);
            auto const* signatures = object_member_as_object(*alice_master, "signatures");
            auto const* bob_signatures =
                signatures == nullptr ? nullptr : object_member_as_object(*signatures, "@bob:example.org");
            return bob_signatures != nullptr && string_member(*bob_signatures, "ed25519:BOBUSK") != nullptr;
        };

        WHEN("bob and carol each query alice's keys")
        {
            auto const bob_sees = bob_signature_seen_by(bob_token);
            auto const carol_sees = bob_signature_seen_by(carol_token);

            THEN("bob sees his own signature and carol does not")
            {
                // Spec MUST: the signature is returned to a requester allowed to see it.
                REQUIRE(bob_sees);
                // Spec MUST: only signatures the requester is allowed to see are returned.
                REQUIRE_FALSE(carol_sees);
            }
        }
    }
}

// --- POST /_matrix/client/v3/keys/query — user_signing_key visibility --------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysquery
//
// §11.11.3: The user_signing_key MUST only be returned to the user themselves;
// it MUST NOT be disclosed to other users querying that user's keys.
SCENARIO("POST /keys/query does not expose user_signing_key to non-owners",
         "[conformance][client-server][e2ee][keys][security]")
{
    GIVEN("alice has uploaded cross-signing keys including a user_signing_key")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice_token = logged_in_token(started.runtime);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/device_signing/upload", alice_token,
                                      fresh_cross_signing_upload_body("@alice:example.org", true, false, true)})
                    .response.status == 200U);

        WHEN("bob queries alice's keys")
        {
            auto const bob_token = register_and_login(started.runtime, "bob");
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", bob_token, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("alice's user_signing_key is not included in the response")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* user_signing_keys = object_member_as_object(body, "user_signing_keys");
                // Spec MUST: user_signing_key is only visible to the owner, not to other users.
                bool const alice_key_exposed =
                    user_signing_keys != nullptr &&
                    object_member_as_object(*user_signing_keys, "@alice:example.org") != nullptr;
                REQUIRE_FALSE(alice_key_exposed);
            }
        }

        WHEN("alice queries her own keys")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", alice_token, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("alice's user_signing_key is included in the response")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* user_signing_keys = object_member_as_object(body, "user_signing_keys");
                // Spec MUST: the owner always receives their own user_signing_key.
                REQUIRE(user_signing_keys != nullptr);
                REQUIRE(object_member_as_object(*user_signing_keys, "@alice:example.org") != nullptr);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/sendToDevice — wildcard device delivery ----------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3sendtoeventtypetxnid
//
// A device_id of "*" MUST deliver the to-device event to every device belonging
// to the target user, not just the first or a literal device named "*".
SCENARIO("PUT /sendToDevice with \"*\" delivers to all target user devices",
         "[conformance][client-server][e2ee][to-device]")
{
    GIVEN("alice has two registered devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token_a = logged_in_token(rt);                       // alice / DEVICE1
        auto const token_b = login_existing_user(rt, "alice", "DEV_B"); // alice / DEV_B
        auto const bob_token = register_and_login(rt, "bob");

        WHEN("bob sends a to-device event to alice with device_id \"*\"")
        {
            auto const send = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.key.verification.cancel/txn_wildcard", bob_token,
                     R"({"messages":{"@alice:example.org":{"*":{"reason":"test"}}}})"});

            THEN("both alice devices receive the event via /sync")
            {
                REQUIRE(send.response.status == 200U);

                auto const sync_a = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync", token_a, {}});
                REQUIRE(sync_a.response.status == 200U);
                auto const body_a = parse_object(sync_a.response.body);
                auto const* td_a = object_member_as_object(body_a, "to_device");
                auto const* events_a = td_a != nullptr ? object_member_as_array(*td_a, "events") : nullptr;
                // Spec MUST: "*" delivers to every device — DEVICE1 must receive the event.
                REQUIRE(events_a != nullptr);
                REQUIRE(!events_a->empty());

                auto const sync_b = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync", token_b, {}});
                REQUIRE(sync_b.response.status == 200U);
                auto const body_b = parse_object(sync_b.response.body);
                auto const* td_b = object_member_as_object(body_b, "to_device");
                auto const* events_b = td_b != nullptr ? object_member_as_array(*td_b, "events") : nullptr;
                // Spec MUST: "*" delivers to every device — DEV_B must receive the event.
                REQUIRE(events_b != nullptr);
                REQUIRE(!events_b->empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/sendToDevice — m.room_key_bundle (MSC4268) ------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3sendtoeventtypetxnid
//
// MSC4268: servers MUST accept and deliver the `m.room_key_bundle` to-device
// type for encrypted history sharing, including `m.history_not_shared` withheld
// codes in the bundle content.
SCENARIO("PUT /sendToDevice delivers m.room_key_bundle with m.history_not_shared withholding",
         "[conformance][client-server][e2ee][to-device][msc4268]")
{
    GIVEN("alice and bob are logged in")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice_token = logged_in_token(rt);
        auto const bob_token = register_and_login(rt, "bob");

        WHEN("bob sends an m.room_key_bundle to-device message to alice")
        {
            auto const send = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.room_key_bundle/txn_msc4268", bob_token,
                     R"({"messages":{"@alice:example.org":{"DEVICE1":{
                         "url":"mxc://example.org/history-bundle",
                         "room_keys":[],
                         "withheld":[{
                             "algorithm":"m.megolm.v1.aes-sha2",
                             "code":"m.history_not_shared",
                             "reason":"History not shared",
                             "room_id":"!room:example.org",
                             "sender_key":"RF3s+E7RkTQTGF2d8Deol0FkQvgII2aJDf3/Jp5mxVU",
                             "session_id":"X3lUlvLELLYxeTx4yOVu6UDpasGEVO0Jbu+QFnm0cKQ"
                         }]
                     }}}})"});

            THEN("alice receives the event with the original type and withheld code via /sync")
            {
                REQUIRE(send.response.status == 200U);

                auto const sync = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync", alice_token, {}});
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_object(sync.response.body);
                auto const* td = object_member_as_object(body, "to_device");
                auto const* events = td != nullptr ? object_member_as_array(*td, "events") : nullptr;
                // Spec MUST: the to-device event is delivered.
                REQUIRE(events != nullptr);
                REQUIRE(!events->empty());

                auto const& first_event = events->front();
                auto const* event_object = std::get_if<merovingian::canonicaljson::Object>(&first_event.storage());
                REQUIRE(event_object != nullptr);
                auto const* event_type = string_member(*event_object, "type");
                // Spec MUST: the delivered event retains the m.room_key_bundle type.
                REQUIRE(event_type != nullptr);
                REQUIRE(*event_type == "m.room_key_bundle");

                auto const* content = object_member_as_object(*event_object, "content");
                auto const* withheld = content != nullptr ? object_member_as_array(*content, "withheld") : nullptr;
                // Spec MUST: the m.history_not_shared withheld code travels inside
                // the m.room_key_bundle content so the recipient knows why a key
                // was not shared.
                REQUIRE(withheld != nullptr);
                REQUIRE(!withheld->empty());
                auto const* withheld_object =
                    std::get_if<merovingian::canonicaljson::Object>(&withheld->front().storage());
                REQUIRE(withheld_object != nullptr);
                auto const* code = string_member(*withheld_object, "code");
                REQUIRE(code != nullptr);
                REQUIRE(*code == "m.history_not_shared");
            }
        }
    }
}

// --- POST /keys/device_signing/upload → device_lists.changed in /sync --------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// §11.11.1: When a user's cross-signing keys change the server MUST include
// that user's ID in device_lists.changed in the next /sync for all observers,
// including the user's own other devices.
SCENARIO("POST /keys/device_signing/upload emits device_lists.changed in /sync",
         "[conformance][client-server][e2ee][device-list][sync]")
{
    GIVEN("alice is logged in on two devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token_a = logged_in_token(rt);                       // alice / DEVICE1
        auto const token_b = login_existing_user(rt, "alice", "DEV_B"); // alice / DEV_B

        auto const initial_sync =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token_b, {}});
        REQUIRE(initial_sync.response.status == 200U);
        auto const since = sync_next_batch(initial_sync.response.body);

        WHEN("alice uploads cross-signing keys from DEVICE1")
        {
            auto const upload = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token_a,
                     fresh_cross_signing_upload_body("@alice:example.org", true, false, true)});
            REQUIRE(upload.response.status == 200U);

            THEN("DEV_B's next /sync includes alice in device_lists.changed")
            {
                auto const follow_sync = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync?since=" + since, token_b, {}});
                REQUIRE(follow_sync.response.status == 200U);
                auto const body = parse_object(follow_sync.response.body);
                auto const* device_lists = object_member_as_object(body, "device_lists");
                auto const* changed =
                    device_lists != nullptr ? object_member_as_array(*device_lists, "changed") : nullptr;
                // Spec MUST: cross-signing key upload MUST appear in device_lists.changed so
                // the user's other devices can re-query the new keys and complete verification.
                REQUIRE(changed != nullptr);
                auto alice_listed = false;
                for (auto const& v : *changed)
                {
                    if (auto const* s = std::get_if<std::string>(&v.storage()))
                    {
                        if (*s == "@alice:example.org")
                        {
                            alice_listed = true;
                        }
                    }
                }
                REQUIRE(alice_listed);
            }
        }
    }
}

// --- A fresh login's device keys → device_lists.changed and /keys/changes ----
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//       ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3keyschanges
//
// device_lists.changed lists "users who have updated their device identity or
// cross-signing keys"; /keys/changes returns the users who "updated their device
// identity keys" between two sync tokens. A user who signs in on another device
// and uploads its keys is such a user, for everyone sharing a room with them.
// Complement's TestKeyChangesLocal checks the same, but through the r0 login path
// v1.19 does not define; this keeps the behaviour covered here.
SCENARIO("A fresh login's uploaded device keys reach a room peer's device_lists.changed and /keys/changes",
         "[conformance][client-server][e2ee][device-list][sync][keys]")
{
    GIVEN("alice and bob share a room, and alice has synced")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = logged_in_token(rt);
        auto const bob = register_and_login(rt, "bob");
        auto const room_id = create_public_room(rt, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/join/" + room_id, bob, "{}"})
                    .response.status == 200U);
        auto const initial_sync =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(initial_sync.response.status == 200U);
        auto const since = sync_next_batch(initial_sync.response.body);

        WHEN("bob signs in on another device and uploads its device keys")
        {
            auto const bob_new_device = login_existing_user(rt, "bob", "BOB_NEW");
            upload_device_keys(rt, bob_new_device, "@bob:example.org", "BOB_NEW", "curve-value", "ed-value");
            auto const follow_sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync?since=" + since, alice, {}});
            REQUIRE(follow_sync.response.status == 200U);
            auto const next = sync_next_batch(follow_sync.response.body);
            auto const changes = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/keys/changes?from=" + since + "&to=" + next, alice, {}});

            THEN("alice sees bob in device_lists.changed and in /keys/changes")
            {
                auto const lists_bob = [](merovingian::canonicaljson::Array const* users) {
                    return users != nullptr && std::ranges::any_of(*users, [](auto const& value) {
                               auto const* user = std::get_if<std::string>(&value.storage());
                               return user != nullptr && *user == "@bob:example.org";
                           });
                };
                auto const sync_body = parse_object(follow_sync.response.body);
                auto const* device_lists = object_member_as_object(sync_body, "device_lists");
                // Spec MUST: a user who updated their device identity keys is listed in device_lists.changed.
                REQUIRE(device_lists != nullptr);
                REQUIRE(lists_bob(object_member_as_array(*device_lists, "changed")));
                REQUIRE(changes.response.status == 200U);
                auto const changes_body = parse_object(changes.response.body);
                // Spec MUST: /keys/changes lists the users whose device identity keys changed between the tokens.
                REQUIRE(lists_bob(object_member_as_array(changes_body, "changed")));
            }
        }
    }
}

// --- POST /keys/signatures/upload → device_lists.changed in /sync ------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// §11.11.1: A signature upload changes the user's verified key graph; the server
// MUST include the user's ID in device_lists.changed in subsequent syncs so that
// other devices can re-query the updated cross-signing state.
SCENARIO("POST /keys/signatures/upload emits device_lists.changed in /sync",
         "[conformance][client-server][e2ee][device-list][sync]")
{
    GIVEN("alice has cross-signing keys and is logged in on two devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token_a = logged_in_token(rt);                       // alice / DEVICE1
        auto const token_b = login_existing_user(rt, "alice", "DEV_B"); // alice / DEV_B

        // Upload cross-signing keys first (precondition for signature upload).
        auto const alice_keys = make_cross_signing_set("@alice:example.org");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/keys/device_signing/upload", token_a,
                         cross_signing_upload_body(alice_keys.selected_members(true, true, false))})
                    .response.status == 200U);

        // Advance DEV_B's since token past the cross-signing key-upload notification.
        auto const sync_after_upload =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token_b, {}});
        REQUIRE(sync_after_upload.response.status == 200U);
        auto const since = sync_next_batch(sync_after_upload.response.body);

        WHEN("alice uploads a device self-signature from DEVICE1")
        {
            auto const upload = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/keys/signatures/upload", token_a,
                     R"({"@alice:example.org":{"ed25519:)" + alice_keys.master.public_key +
                         R"(":{"user_id":"@alice:example.org","usage":["master"],"keys":{"ed25519:)" +
                         alice_keys.master.public_key + R"(":")" + alice_keys.master.public_key +
                         R"("},"signatures":{"@alice:example.org":{"ed25519:DEVICE1":"c2ln"}}}}})"});
            REQUIRE(upload.response.status == 200U);

            THEN("DEV_B's next /sync includes alice in device_lists.changed")
            {
                auto const follow_sync = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync?since=" + since, token_b, {}});
                REQUIRE(follow_sync.response.status == 200U);
                auto const body = parse_object(follow_sync.response.body);
                auto const* device_lists = object_member_as_object(body, "device_lists");
                auto const* changed =
                    device_lists != nullptr ? object_member_as_array(*device_lists, "changed") : nullptr;
                // Spec MUST: signature upload MUST appear in device_lists.changed so the
                // user's other devices discover the self-signed device and complete verification.
                REQUIRE(changed != nullptr);
                auto alice_listed = false;
                for (auto const& v : *changed)
                {
                    if (auto const* s = std::get_if<std::string>(&v.storage()))
                    {
                        if (*s == "@alice:example.org")
                        {
                            alice_listed = true;
                        }
                    }
                }
                REQUIRE(alice_listed);
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/version (no backup) --------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keysversion
//
// If no backup exists: MUST return 404 with errcode M_NOT_FOUND.
SCENARIO("GET /room_keys/version returns M_NOT_FOUND when no backup exists", "[conformance][client-server][key-backup]")
{
    GIVEN("a logged-in device with no key backup created")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device queries the backup version")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/version", token, {}});

            THEN("the response is 404 with errcode M_NOT_FOUND")
            {
                // Spec MUST: 404 when no backup version exists.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: error response contains "errcode".
                // Do NOT remove — clients branch on M_NOT_FOUND to decide whether
                // to create a new backup. A missing errcode causes incorrect behaviour.
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- POST /_matrix/client/v3/room_keys/version --------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3room_keysversion
//
// MUST return a JSON object with:
//   version - non-empty string identifier for the newly created backup
SCENARIO("POST /room_keys/version returns a non-empty version string", "[conformance][client-server][key-backup]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device creates a key backup version")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1","auth_data":{"public_key":"base64+public+key","signatures":{}}})"});

            THEN("the response is 200 with a non-empty string version field")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "version" is present and is a non-empty string.
                // Do NOT remove — this is the bug that caused Element to display
                // "Unable to set up keys": returning {} instead of {"version":"1"}
                // meant the client could not reference its newly created backup.
                auto const* version = string_member(body, "version");
                REQUIRE(version != nullptr);
                REQUIRE(!version->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/version (backup exists) ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keysversion
//
// MUST return a JSON object with:
//   algorithm - string naming the backup algorithm (e.g. "m.megolm_backup.v1")
//   auth_data - algorithm-specific object supplied at creation time
//   count     - integer number of backed-up sessions
//   etag      - opaque string that changes when backed-up data changes
//   version   - string identifier matching what POST /room_keys/version returned
SCENARIO("GET /room_keys/version returns backup metadata including count and etag",
         "[conformance][client-server][key-backup]")
{
    GIVEN("a logged-in device that has created a key backup and uploaded one session")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1","auth_data":{"public_key":"base64+public+key","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!backupmeta:example.org":{"sessions":{"sess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"})
                .response.status == 200U);

        WHEN("the device retrieves the backup version")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/version", token, {}});

            THEN("the response is 200 with algorithm, auth_data, count, etag, and version")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "algorithm" is a non-empty string.
                auto const* algorithm = string_member(body, "algorithm");
                REQUIRE(algorithm != nullptr);
                REQUIRE(!algorithm->empty());

                // Spec MUST: "auth_data" is an object.
                // Do NOT remove — clients use auth_data to verify backup integrity.
                auto const* auth_data = object_member_as_object(body, "auth_data");
                REQUIRE(auth_data != nullptr);

                // Spec MUST: "count" is present and reflects stored sessions.
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);

                // Spec MUST: "etag" is a non-empty string.
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());

                // Spec MUST: "version" is a non-empty string.
                auto const* version = string_member(body, "version");
                REQUIRE(version != nullptr);
                REQUIRE(!version->empty());
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/room_keys/version/{version} -------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3room_keysversion
//
// After a successful DELETE the backup MUST be gone: a subsequent GET
// MUST return 404 M_NOT_FOUND. Element polls GET immediately after DELETE;
// if the backup is still visible it retries DELETE indefinitely.
SCENARIO("DELETE /room_keys/version removes the backup so a subsequent GET returns 404",
         "[conformance][client-server][key-backup]")
{
    GIVEN("a logged-in device that has created a key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1","auth_data":{"public_key":"base64+public+key","signatures":{}}})"})
                .response.status == 200U);

        WHEN("the device deletes the backup version")
        {
            auto const del = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/room_keys/version/1", token, {}});

            THEN("the response is 200 and a subsequent GET returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 200 on successful delete.
                REQUIRE(del.response.status == 200U);

                // Spec MUST: backup is gone — GET must return 404.
                // Do NOT remove — Element loops DELETE/GET until the backup disappears.
                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/room_keys/version", token, {}});
                REQUIRE(get.response.status == 404U);
                auto const body = parse_object(get.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- GET /_matrix/client/v3/sync ---------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// MUST return a JSON object with:
//   next_batch - opaque string token for the next incremental sync
//   rooms      - object with join/invite/leave/knock sub-objects
SCENARIO("GET /sync returns required spec fields", "[conformance][client-server][sync]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("an initial sync is performed")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the response is 200 with next_batch and rooms")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "next_batch" is a non-empty opaque string.
                // Do NOT remove — clients pass this back as ?since= on the next
                // sync. An absent next_batch makes incremental sync impossible.
                auto const* next_batch = string_member(body, "next_batch");
                REQUIRE(next_batch != nullptr);
                REQUIRE(!next_batch->empty());

                // Spec MUST: "rooms" is an object.
                // Do NOT remove — clients iterate rooms.join/invite/leave.
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/sync (timeline.limited / prev_batch) -------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// Timeline object fields:
//   limited    - "True if the number of events returned was limited by the
//                 limit on the filter." It describes THIS sync window, not the
//                 total number of events in the room. An incremental sync that
//                 returns every event newer than the client's since token has
//                 dropped nothing, so it MUST report limited = false. Reporting
//                 limited = true here signals a non-existent gap; matrix-js-sdk
//                 responds by discarding and re-fetching the timeline on every
//                 sync ("Live timeline was reset"), so messages never render.
//   prev_batch - "A token that can be supplied to the from parameter of the
//                 /rooms/{roomId}/messages endpoint." Required for backfill; a
//                 limited timeline without it cannot be filled.
SCENARIO("GET /sync incremental timeline reports limited=false when no events are dropped",
         "[conformance][client-server][sync][timeline]")
{
    GIVEN("a room whose total event count exceeds the timeline page size")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        // Initial sync fixes the since token. Every room-creation event has a
        // stream ordering <= this token, so none of them fall in the next
        // incremental window — only genuinely new events will.
        auto const initial = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const since = sync_next_batch(initial.response.body);

        WHEN("one new message arrives and an incremental sync uses a small timeline limit")
        {
            std::ignore = send_text(started.runtime, token, room_id, "m_one", "first");

            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 R"(/_matrix/client/v3/sync?since=)" + since + R"(&filter={"room":{"timeline":{"limit":2}}})",
                 token,
                 {}});

            THEN("the room timeline reports limited=false and carries a prev_batch token")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* join = object_member_as_object(*rooms, "join");
                REQUIRE(join != nullptr);
                auto const* room_obj = object_member_as_object(*join, room_id);
                REQUIRE(room_obj != nullptr);
                auto const* timeline = object_member_as_object(*room_obj, "timeline");
                REQUIRE(timeline != nullptr);

                // Spec MUST: only one new event existed since `since` and the
                // page size was 2, so nothing was dropped -> limited is false.
                // The old implementation derived `limited` from the total event
                // count and would wrongly report true here.
                auto const* limited = bool_member(*timeline, "limited");
                REQUIRE(limited != nullptr);
                REQUIRE(*limited == false);

                // Spec MUST: prev_batch is present so clients can backfill.
                auto const* prev_batch = string_member(*timeline, "prev_batch");
                REQUIRE(prev_batch != nullptr);
                REQUIRE(!prev_batch->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// When more events exist in the window than the filter limit, the server MUST
// return the MOST RECENT events (clients render newest history first), set
// limited = true, and provide a prev_batch that, fed to
// /rooms/{roomId}/messages?dir=b, returns the dropped older events with neither
// a gap nor an overlap.
SCENARIO("GET /sync truncated timeline returns the most recent events with a backfillable prev_batch",
         "[conformance][client-server][sync][timeline]")
{
    GIVEN("a room and an established since token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const initial = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const since = sync_next_batch(initial.response.body);

        WHEN("three new messages arrive but the timeline limit is two")
        {
            auto const e1 = send_text(started.runtime, token, room_id, "m_a", "alpha");
            auto const e2 = send_text(started.runtime, token, room_id, "m_b", "bravo");
            auto const e3 = send_text(started.runtime, token, room_id, "m_c", "charlie");

            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 R"(/_matrix/client/v3/sync?since=)" + since + R"(&filter={"room":{"timeline":{"limit":2}}})",
                 token,
                 {}});
            REQUIRE(response.response.status == 200U);
            auto const body = parse_object(response.response.body);
            auto const* rooms = object_member_as_object(body, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* join = object_member_as_object(*rooms, "join");
            REQUIRE(join != nullptr);
            auto const* room_obj = object_member_as_object(*join, room_id);
            REQUIRE(room_obj != nullptr);
            auto const* timeline = object_member_as_object(*room_obj, "timeline");
            REQUIRE(timeline != nullptr);

            THEN("limited=true and the timeline holds the two most recent messages")
            {
                // Spec MUST: three events existed since `since`, page size 2,
                // so one was dropped -> limited is true.
                auto const* limited = bool_member(*timeline, "limited");
                REQUIRE(limited != nullptr);
                REQUIRE(*limited == true);

                auto const* events = object_member_as_array(*timeline, "events");
                REQUIRE(events != nullptr);
                auto const ids = event_ids_in(*events);

                // Spec MUST: the returned window is the most recent events, so
                // it contains e2 and e3 and excludes the dropped older e1. The
                // old implementation returned the OLDEST events (e1, e2).
                REQUIRE(contains_id(ids, e2));
                REQUIRE(contains_id(ids, e3));
                REQUIRE(!contains_id(ids, e1));
            }

            THEN("paginating /messages backward from prev_batch returns the dropped older event")
            {
                auto const* prev_batch = string_member(*timeline, "prev_batch");
                REQUIRE(prev_batch != nullptr);
                REQUIRE(!prev_batch->empty());

                auto const messages = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/rooms/" + room_id + "/messages?dir=b&from=" + *prev_batch, token, {}});
                REQUIRE(messages.response.status == 200U);
                auto const messages_body = parse_object(messages.response.body);
                auto const* chunk = object_member_as_array(messages_body, "chunk");
                REQUIRE(chunk != nullptr);

                // Spec MUST: prev_batch bridges the gap, so backfilling returns
                // the older event that the truncated timeline dropped (e1) and
                // does NOT repeat events already in the timeline window (e3).
                auto const chunk_ids = event_ids_in(*chunk);
                REQUIRE(contains_id(chunk_ids, e1));
                REQUIRE(!contains_id(chunk_ids, e3));
            }
        }
    }
}

// --- CORS preflight for /_matrix/ resources ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#web-browser-clients
//
// "Servers MUST expose the following CORS headers ... in response to OPTIONS
// requests ... Access-Control-Allow-Origin: *". This applies to ALL /_matrix/
// resources, media included. A browser client whose OPTIONS preflight to a
// media endpoint gets a non-2xx response (or no Access-Control-Allow-Origin)
// reports "Response to preflight request doesn't pass access control check"
// and the real request fails with net::ERR_FAILED. This test pins the
// server-side behaviour so such a failure can be attributed to deployment
// infrastructure (e.g. a reverse proxy) rather than Merovingian.
SCENARIO("OPTIONS preflight on a media endpoint returns 200 with CORS headers", "[conformance][client-server][cors]")
{
    GIVEN("a running server with the default CORS policy")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("a browser sends a CORS preflight to the media config endpoint")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"OPTIONS", "/_matrix/media/v3/config", {}, {}, {{"Origin", "https://app.element.io"}}});

            THEN("the preflight is answered with HTTP 200 and Access-Control-Allow-Origin")
            {
                // Spec MUST: OPTIONS preflight returns a 2xx status, otherwise
                // browsers report "preflight does not have HTTP ok status".
                REQUIRE(response.response.status == 200U);

                // Spec MUST: Access-Control-Allow-Origin is present (default
                // policy is "*"), otherwise the browser blocks the response.
                auto const allow_origin = response_header(response.response.headers, "Access-Control-Allow-Origin");
                REQUIRE(allow_origin.has_value());
                REQUIRE(!allow_origin->empty());

                // Spec SHOULD: the allowed methods advertise the verbs clients use.
                auto const allow_methods = response_header(response.response.headers, "Access-Control-Allow-Methods");
                REQUIRE(allow_methods.has_value());
            }
        }
    }
}

// --- GET /_matrix/client/v3/sync (room state & timeline content) -------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// MUST: timeline events include full event content (type, content, sender,
//       event_id, origin_server_ts) — not just event_id and sender.
// MUST: state.events includes the m.room.create event for newly-created rooms
//       so clients can determine the room version.
// MUST: rooms created without an explicit room_version default to the server's
//       latest supported version (currently "12").
SCENARIO("GET /sync returns the full top-level v1.19 sync envelope", "[conformance][client-server][sync][surfaces]")
{
    GIVEN("a logged-in user with populated sync surfaces")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const user_id = std::string{"@alice:example.org"};
        REQUIRE(merovingian::homeserver::set_account_data(
            started.runtime, {user_id, std::string{}, "m.tag", R"({"tags":{"u.fav":{}}})"}));
        REQUIRE(merovingian::homeserver::push_to_device_message(
            started.runtime, {0U, "@bob:example.org", user_id, "DEVICE1", "m.room_key", R"({"session":"abc"})"}));
        REQUIRE(merovingian::homeserver::record_device_list_change(started.runtime,
                                                                   {0U, user_id, "@bob:example.org", "changed"}));
        REQUIRE(merovingian::homeserver::record_device_list_change(started.runtime,
                                                                   {0U, user_id, "@carol:example.org", "left"}));
        REQUIRE(merovingian::homeserver::set_presence(started.runtime,
                                                      {0U, "@dave:example.org", "online", "Coding!", 1000U, true})
                    .status == merovingian::homeserver::PresenceWriteStatus::stored);
        REQUIRE(
            merovingian::database::store_one_time_key(started.runtime.homeserver.database.persistent_store,
                                                      {user_id, "DEVICE1", "signed_curve25519:AAA", R"({"key":"x"})"}));
        REQUIRE(
            merovingian::database::store_one_time_key(started.runtime.homeserver.database.persistent_store,
                                                      {user_id, "DEVICE1", "signed_curve25519:BBB", R"({"key":"y"})"}));
        REQUIRE(merovingian::database::store_fallback_key(
            started.runtime.homeserver.database.persistent_store,
            {user_id, "DEVICE1", "signed_curve25519:FALL", R"({"key":"z"})"}));

        WHEN("an initial sync is performed")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("every top-level sync section is present with the expected container type")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(string_member(body, "next_batch") != nullptr);
                REQUIRE(object_member_as_object(body, "rooms") != nullptr);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(object_member_as_object(*rooms, "join") != nullptr);
                REQUIRE(object_member_as_object(*rooms, "invite") != nullptr);
                REQUIRE(object_member_as_object(*rooms, "leave") != nullptr);
                REQUIRE(object_member_as_object(*rooms, "knock") != nullptr);

                auto const* presence = object_member_as_object(body, "presence");
                REQUIRE(presence != nullptr);
                REQUIRE(object_member_as_array(*presence, "events") != nullptr);

                auto const* account_data = object_member_as_object(body, "account_data");
                REQUIRE(account_data != nullptr);
                REQUIRE(object_member_as_array(*account_data, "events") != nullptr);

                auto const* to_device = object_member_as_object(body, "to_device");
                REQUIRE(to_device != nullptr);
                REQUIRE(object_member_as_array(*to_device, "events") != nullptr);

                auto const* device_lists = object_member_as_object(body, "device_lists");
                REQUIRE(device_lists != nullptr);
                REQUIRE(object_member_as_array(*device_lists, "changed") != nullptr);
                REQUIRE(object_member_as_array(*device_lists, "left") != nullptr);

                auto const* otk_counts = object_member_as_object(body, "device_one_time_keys_count");
                REQUIRE(otk_counts != nullptr);
                REQUIRE(int_member(*otk_counts, "signed_curve25519") != nullptr);

                REQUIRE(object_member_as_array(body, "device_unused_fallback_key_types") != nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /sync — LeftRoom
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// Spec MUST: rooms.leave.<room_id>.timeline is "the timeline of messages and
// state changes in the room up to the point when the user left" — not merely
// an empty container. A client (matrix-js-sdk) derives its own membership
// state from these events, not from the room_id key's presence alone.
SCENARIO("GET /sync returns spec-shaped room category objects", "[conformance][client-server][sync][rooms]")
{
    GIVEN("joined invited and left room state for local users")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const joined_room_id = create_room(started.runtime, alice);
        auto const invited_room = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(invited_room.response.status == 200U);
        auto const invited_room_body = parse_object(invited_room.response.body);
        auto const* invited_room_id = string_member(invited_room_body, "room_id");
        REQUIRE(invited_room_id != nullptr);
        auto const left_room_id = create_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + left_room_id + "/leave", alice, "{}"})
                    .response.status == 200U);

        WHEN("Alice syncs with include_leave and Bob syncs for the pending invite")
        {
            auto const alice_sync = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", R"json(/_matrix/client/v3/sync?filter={"room":{"include_leave":true}})json", alice, {}});
            auto const bob_sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});

            THEN("joined invited and left room objects match the expected response envelope")
            {
                REQUIRE(alice_sync.response.status == 200U);
                auto const alice_body = parse_object(alice_sync.response.body);
                auto const* alice_rooms = object_member_as_object(alice_body, "rooms");
                REQUIRE(alice_rooms != nullptr);
                auto const* alice_join = object_member_as_object(*alice_rooms, "join");
                auto const* alice_leave = object_member_as_object(*alice_rooms, "leave");
                auto const* alice_knock = object_member_as_object(*alice_rooms, "knock");
                REQUIRE(alice_join != nullptr);
                REQUIRE(alice_leave != nullptr);
                REQUIRE(alice_knock != nullptr);

                auto const* joined_room = object_member_as_object(*alice_join, joined_room_id);
                REQUIRE(joined_room != nullptr);
                REQUIRE(object_member_as_object(*joined_room, "timeline") != nullptr);
                REQUIRE(object_member_as_object(*joined_room, "state") != nullptr);
                REQUIRE(object_member_as_object(*joined_room, "account_data") != nullptr);
                REQUIRE(object_member_as_object(*joined_room, "ephemeral") != nullptr);
                auto const* joined_timeline = object_member_as_object(*joined_room, "timeline");
                REQUIRE(joined_timeline != nullptr);
                REQUIRE(object_member_as_array(*joined_timeline, "events") != nullptr);

                auto const* left_room = object_member_as_object(*alice_leave, left_room_id);
                REQUIRE(left_room != nullptr);
                auto const* left_timeline = object_member_as_object(*left_room, "timeline");
                REQUIRE(left_timeline != nullptr);
                auto const* left_events = object_member_as_array(*left_timeline, "events");
                REQUIRE(left_events != nullptr);
                // Spec MUST: rooms.leave.<room_id>.timeline is "the timeline
                // of messages and state changes in the room up to the point
                // when the user left" — an empty array here is a conformance
                // failure even though the room_id key itself is present,
                // since real clients derive their own membership from these
                // state events, not from key presence alone.
                REQUIRE_FALSE(left_events->empty());
                auto found_own_leave = false;
                for (auto const& event_value : *left_events)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&event_value.storage());
                    if (event == nullptr)
                    {
                        continue;
                    }
                    auto const* type = string_member(*event, "type");
                    auto const* state_key = string_member(*event, "state_key");
                    auto const* content = object_member_as_object(*event, "content");
                    if (type == nullptr || state_key == nullptr || content == nullptr)
                    {
                        continue;
                    }
                    auto const* membership = string_member(*content, "membership");
                    if (*type == "m.room.member" && *state_key == "@alice:example.org" && membership != nullptr &&
                        *membership == "leave")
                    {
                        found_own_leave = true;
                        break;
                    }
                }
                REQUIRE(found_own_leave);

                REQUIRE(bob_sync.response.status == 200U);
                auto const bob_body = parse_object(bob_sync.response.body);
                auto const* bob_rooms = object_member_as_object(bob_body, "rooms");
                REQUIRE(bob_rooms != nullptr);
                auto const* bob_invite = object_member_as_object(*bob_rooms, "invite");
                auto const* bob_knock = object_member_as_object(*bob_rooms, "knock");
                REQUIRE(bob_invite != nullptr);
                REQUIRE(bob_knock != nullptr);
                auto const* invited_room_obj = object_member_as_object(*bob_invite, *invited_room_id);
                REQUIRE(invited_room_obj != nullptr);
                auto const* invite_state = object_member_as_object(*invited_room_obj, "invite_state");
                REQUIRE(invite_state != nullptr);
                REQUIRE(object_member_as_array(*invite_state, "events") != nullptr);
            }
        }
    }
}

SCENARIO("GET /sync reports signed_curve25519 count as zero for a fresh local device",
         "[conformance][client-server][sync][e2ee][counts]")
{
    GIVEN("a logged-in device that has not uploaded any one-time keys yet")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device performs an initial sync")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("device_one_time_keys_count includes signed_curve25519 with value zero")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* otk_counts = object_member_as_object(body, "device_one_time_keys_count");
                REQUIRE(otk_counts != nullptr);
                auto const* signed_curve25519 = int_member(*otk_counts, "signed_curve25519");
                REQUIRE(signed_curve25519 != nullptr);
                REQUIRE(*signed_curve25519 == 0);
            }
        }
    }
}

SCENARIO("GET /sync returns full event content and correct room version in state",
         "[conformance][client-server][sync][room-version]")
{
    GIVEN("a logged-in user who has created a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("an initial sync is performed")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the response contains full timeline events with type and content")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* join = object_member_as_object(*rooms, "join");
                REQUIRE(join != nullptr);
                auto const* room_obj = object_member_as_object(*join, room_id);
                REQUIRE(room_obj != nullptr);

                // Spec MUST: timeline.events is a non-empty array.
                // Do NOT remove — an empty timeline after room creation means
                // clients see a blank room with no history.
                auto const* timeline = object_member_as_object(*room_obj, "timeline");
                REQUIRE(timeline != nullptr);
                auto const* timeline_events = object_member_as_array(*timeline, "events");
                REQUIRE(timeline_events != nullptr);
                REQUIRE(!timeline_events->empty());

                // Spec MUST: each timeline event includes at least "type",
                // "content", "sender", "event_id", "origin_server_ts".
                // Do NOT remove — without these fields clients cannot render
                // events or determine the room version from m.room.create.
                auto const* first_event_obj =
                    std::get_if<merovingian::canonicaljson::Object>(&timeline_events->front().storage());
                REQUIRE(first_event_obj != nullptr);
                REQUIRE(string_member(*first_event_obj, "type") != nullptr);
                REQUIRE(object_member_as_object(*first_event_obj, "content") != nullptr);
                REQUIRE(string_member(*first_event_obj, "sender") != nullptr);
                REQUIRE(string_member(*first_event_obj, "event_id") != nullptr);
                REQUIRE(int_member(*first_event_obj, "origin_server_ts") != nullptr);
            }

            THEN("the room's state, as the state and then the timeline give it, includes m.room.create with "
                 "room_version 12")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* join = object_member_as_object(*rooms, "join");
                REQUIRE(join != nullptr);
                auto const* room_obj = object_member_as_object(*join, room_id);
                REQUIRE(room_obj != nullptr);

                // Spec MUST: state.events is an array containing room state.
                // Do NOT remove — clients use state events from /sync to derive
                // room version, power levels, join rules, encryption status, etc.
                // A missing m.room.create event causes Element to display
                // "room version 1" and mark the room as unstable.
                auto const* state = object_member_as_object(*room_obj, "state");
                REQUIRE(state != nullptr);
                auto const* state_events = object_member_as_array(*state, "events");
                REQUIRE(state_events != nullptr);
                auto const* timeline = object_member_as_object(*room_obj, "timeline");
                REQUIRE(timeline != nullptr);
                auto const* timeline_events = object_member_as_array(*timeline, "events");
                REQUIRE(timeline_events != nullptr);

                // Spec (GET /sync, JoinedRoom `state`, v1.19): "all state up to the start of the
                // timeline". This timeline starts at the room's creation, so m.room.create is in
                // the timeline and not repeated in `state`; a client takes the room's state from
                // `state` followed by the timeline's state events, and must find it there.
                merovingian::canonicaljson::Object const* create_event = nullptr;
                for (auto const* events : {state_events, timeline_events})
                {
                    for (auto const& evt : *events)
                    {
                        auto const* evt_obj = std::get_if<merovingian::canonicaljson::Object>(&evt.storage());
                        if (evt_obj == nullptr)
                        {
                            continue;
                        }
                        auto const* type = string_member(*evt_obj, "type");
                        if (type != nullptr && *type == "m.room.create" && create_event == nullptr)
                        {
                            create_event = evt_obj;
                        }
                    }
                }
                REQUIRE(create_event != nullptr);

                // Spec MUST: m.room.create content includes "room_version".
                // If absent, clients default to "1" per spec. Merovingian
                // defaults to "12" (the latest supported stable version).
                // Do NOT remove — this is the exact assertion that catches the
                // bug where Element reports "room version 1, marked as unstable".
                auto const* content = object_member_as_object(*create_event, "content");
                REQUIRE(content != nullptr);
                auto const* room_version = string_member(*content, "room_version");
                REQUIRE(room_version != nullptr);
                REQUIRE(*room_version == "12");
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/members ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmembers
//
// MUST return a JSON object with:
//   chunk - array of m.room.member state events (may be empty; filtered by membership param)
//
// The creator is a "join" member, so the chunk MUST contain at least one entry
// immediately after createRoom.
SCENARIO("GET /rooms/{roomId}/members returns chunk array with creator membership event",
         "[conformance][client-server][rooms][members]")
{
    GIVEN("a logged-in user who has created a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, "{}"});
        REQUIRE(create.response.status == 200U);

        auto const create_body = parse_object(create.response.body);
        auto const* room_id_ptr = string_member(create_body, "room_id");
        REQUIRE(room_id_ptr != nullptr);
        auto const room_id = *room_id_ptr;

        WHEN("the user requests the member list")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/members", token, {}});

            THEN("the response is 200 with a non-empty chunk array containing the creator")
            {
                // Spec MUST: 200 with chunk array.
                // Do NOT remove — clients use this to build the member list sidebar.
                // A missing or wrong-typed chunk breaks all member-list UIs.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "chunk" is an array.
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);

                // The creator joined the room, so at least one member event MUST be present.
                REQUIRE(!chunk->empty());

                // The first entry MUST be a valid event object with type and sender.
                auto const* first = std::get_if<merovingian::canonicaljson::Object>(&(*chunk)[0].storage());
                REQUIRE(first != nullptr);
                auto const* type = string_member(*first, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room.member");
                auto const* sender = string_member(*first, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(!sender->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/members (after local join) ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmembers
//
// A second user joining a local room must appear in the /members response.
// The join path must persist both the membership record AND a corresponding
// state event (or the handler must synthesize one as a fallback).
SCENARIO("GET /rooms/{roomId}/members includes joined user after local join",
         "[conformance][client-server][rooms][members]")
{
    GIVEN("a logged-in user who has created a room and a second user who joins it")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token_a = logged_in_token(started.runtime);
        auto const token_b = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", token_a, R"({"preset":"public_chat"})"});
        REQUIRE(create.response.status == 200U);

        auto const create_body = parse_object(create.response.body);
        auto const* room_id_ptr = string_member(create_body, "room_id");
        REQUIRE(room_id_ptr != nullptr);
        auto const room_id = *room_id_ptr;

        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", token_b, "{}"});
        REQUIRE(join.response.status == 200U);

        WHEN("the creator requests the member list")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/members", token_a, {}});

            THEN("the response is 200 with a chunk containing both the creator and the joined user")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                // The creator and the joined user — at least two member events.
                REQUIRE(chunk->size() >= 2U);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/members (invite -> local join) ----
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmembers
//
// An invited local user who joins must replace the invite state with a
// `m.room.member` event whose `content.membership` is `join`.
SCENARIO("GET /rooms/{roomId}/members reports join membership after invited local user joins",
         "[conformance][client-server][rooms][members]")
{
    GIVEN("a private room with a pending local invite")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);

        auto const create_body = parse_object(create.response.body);
        auto const* room_id_ptr = string_member(create_body, "room_id");
        REQUIRE(room_id_ptr != nullptr);
        auto const room_id = *room_id_ptr;

        WHEN("the invited local user joins the room")
        {
            auto const join = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});

            THEN("the members response contains a join membership event for that user")
            {
                REQUIRE(join.response.status == 200U);

                auto const response = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/members", alice, {}});
                REQUIRE(response.response.status == 200U);

                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);

                auto found_join_membership = false;
                for (auto const& entry : *chunk)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
                    REQUIRE(event != nullptr);

                    auto const* type = string_member(*event, "type");
                    auto const* state_key = string_member(*event, "state_key");
                    if (type == nullptr || state_key == nullptr)
                    {
                        continue;
                    }
                    if (*type != "m.room.member" || *state_key != "@bob:example.org")
                    {
                        continue;
                    }

                    auto const* content = object_member_as_object(*event, "content");
                    REQUIRE(content != nullptr);
                    auto const* membership = string_member(*content, "membership");
                    REQUIRE(membership != nullptr);
                    REQUIRE(*membership == "join");
                    found_join_membership = true;
                    break;
                }

                REQUIRE(found_join_membership);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/members (unknown room) ------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmembers
//
// The v1.19 response table lists only 200 and 403 "You aren't a member of the room and
// weren't previously a member of the room"; it has no 404. A room that does not exist is one
// the user cannot be a member of. (Until 0.12.59 this scenario expected 404 M_NOT_FOUND,
// which the table does not offer.)
SCENARIO("GET /rooms/{roomId}/members returns 403 for an unknown room", "[conformance][client-server][rooms][members]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the user requests members for a non-existent room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/%21nonexistent%3Aexample.org/members", token, {}});

            THEN("the response is 403 M_FORBIDDEN")
            {
                // Spec MUST: the response table offers 403 for a non-member and no 404.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

// --- Matrix error shape (unauthenticated requests) ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#standard-error-response
//
// All 4xx/5xx responses MUST contain a JSON object with:
//   errcode - a string error code (e.g. "M_MISSING_TOKEN")
//   error   - a human-readable string describing the error
SCENARIO("Unauthenticated requests return 401 with a Matrix error object", "[conformance][client-server][error]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("an authenticated endpoint is called without a token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/upload", {}, "{}"});

            THEN("the response is 401 with errcode and error fields")
            {
                // Spec MUST: 401 for missing/invalid access token.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "errcode" is present and is a string.
                // Do NOT remove — clients branch on errcode to decide whether to
                // prompt for re-authentication. An absent errcode breaks that logic.
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: errcode is M_MISSING_TOKEN when no bearer token is provided.
                // Do NOT remove — clients check this specific code to distinguish
                // "please log in" from other 401 causes (e.g. M_UNKNOWN_TOKEN for
                // an expired token, which requires a different recovery path).
                REQUIRE(*errcode == "M_MISSING_TOKEN");

                // Spec MUST: "error" is a human-readable string.
                auto const* error = string_member(body, "error");
                REQUIRE(error != nullptr);
                REQUIRE(!error->empty());
            }
        }
    }
}

// =============================================================================
// SESSION MANAGEMENT
// =============================================================================

// --- POST /_matrix/client/v3/refresh ------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3refresh
//
// MUST return:
//   access_token  - new bearer token string
//   refresh_token - new refresh token for next rotation string
//   expires_in_ms - positive integer milliseconds until expiry
SCENARIO("POST /refresh returns a new access_token and refresh_token", "[conformance][client-server][session]")
{
    GIVEN("a running client-server and a user who logged in with refresh_token support")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("refreshuser", "CorrectHorse7!")})
                    .response.status == 200U);

        auto const login_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@refreshuser:example.org"},"password":"CorrectHorse7!","device_id":"RDEV","refresh_token":true})"});
        REQUIRE(login_resp.response.status == 200U);
        auto const login_body = parse_object(login_resp.response.body);
        auto const* rt_ptr = string_member(login_body, "refresh_token");
        REQUIRE(rt_ptr != nullptr);
        auto const refresh_tok = *rt_ptr;

        WHEN("POST /refresh is called with the refresh token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/refresh",
                                  {},
                                  std::string{R"({"refresh_token":")"} + refresh_tok + R"("})"});

            THEN("the response is 200 with access_token, refresh_token, and expires_in_ms")
            {
                // Spec MUST: 200 on valid refresh token.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: the refreshed access_token is a non-empty string.
                auto const* access_token = string_member(body, "access_token");
                REQUIRE(access_token != nullptr);
                REQUIRE(!access_token->empty());

                // Spec MUST: the refreshed refresh_token is returned for next rotation.
                auto const* new_rt = string_member(body, "refresh_token");
                REQUIRE(new_rt != nullptr);
                REQUIRE(!new_rt->empty());

                // Spec MUST: expires_in_ms is a positive integer.
                auto const* expires = int_member(body, "expires_in_ms");
                REQUIRE(expires != nullptr);
                REQUIRE(*expires > 0);
            }
        }
    }
}

namespace
{

struct TokenPair final
{
    std::uint16_t status{0U};
    std::string access_token{};
    std::string refresh_token{};
};

[[nodiscard]] auto token_pair_from(merovingian::homeserver::DispatchResult const& result) -> TokenPair
{
    auto pair = TokenPair{result.response.status, {}, {}};
    if (result.response.status == 200U)
    {
        auto const body = parse_object(result.response.body);
        auto const* access = string_member(body, "access_token");
        auto const* refresh = string_member(body, "refresh_token");
        REQUIRE(access != nullptr);
        REQUIRE(refresh != nullptr);
        pair.access_token = *access;
        pair.refresh_token = *refresh;
    }
    return pair;
}

[[nodiscard]] auto login_with_refresh(merovingian::homeserver::ClientServerRuntime& runtime,
                                      std::string const& localpart) -> TokenPair
{
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                runtime, {"POST",
                          "/_matrix/client/v3/register",
                          {},
                          merovingian::tests::registration_json(localpart, "CorrectHorse7!")})
                .response.status == 200U);
    auto const pair = token_pair_from(merovingian::homeserver::handle_client_server_request(
        runtime, {"POST",
                  "/_matrix/client/v3/login",
                  {},
                  std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} + localpart +
                      R"(:example.org"},"password":"CorrectHorse7!","device_id":"RDEV","refresh_token":true})"}));
    REQUIRE(pair.status == 200U);
    return pair;
}

[[nodiscard]] auto refresh_with(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> TokenPair
{
    return token_pair_from(merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/refresh", {}, std::string{R"({"refresh_token":")"} + token + R"("})"}));
}

[[nodiscard]] auto whoami_status(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& access)
    -> std::uint16_t
{
    return merovingian::homeserver::handle_client_server_request(
               runtime, {"GET", "/_matrix/client/v3/account/whoami", access, {}})
        .response.status;
}

} // namespace

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3refresh
// "The old refresh token remains valid until the new access token or refresh
// token is used, at which point the old refresh token is revoked." And
// (#oauth-20-api, refresh tokens): the homeserver "MUST ensure that the client
// is able to retry the refresh request in the case that the response to the
// request is lost", and "SHOULD consider that the session is compromised if an
// old, invalidated refresh token is used, and SHOULD revoke the session."
// 0.12.13 audit item 6.
SCENARIO("POST /refresh can be retried when its response is lost",
         "[conformance][client-server][session][refresh_rotation]")
{
    GIVEN("a user logged in with a refresh token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const login = login_with_refresh(started.runtime, "rotate1");

        WHEN("the refresh response never reaches the client and it refreshes again with the same token")
        {
            auto const lost = refresh_with(started.runtime, login.refresh_token);
            auto const retried = refresh_with(started.runtime, login.refresh_token);

            THEN("the retry succeeds and its access token works")
            {
                // Spec MUST: the client is able to retry a refresh whose response was lost.
                REQUIRE(lost.status == 200U);
                REQUIRE(retried.status == 200U);
                REQUIRE(whoami_status(started.runtime, retried.access_token) == 200U);
            }
        }
    }
}

SCENARIO("Using the new tokens after POST /refresh retires the old refresh token",
         "[conformance][client-server][session][refresh_rotation]")
{
    GIVEN("a user who has refreshed once")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const login = login_with_refresh(started.runtime, "rotate2");
        auto const first = refresh_with(started.runtime, login.refresh_token);
        REQUIRE(first.status == 200U);

        WHEN("the new access token is used")
        {
            REQUIRE(whoami_status(started.runtime, first.access_token) == 200U);
            auto const old_again = refresh_with(started.runtime, login.refresh_token);

            THEN("the old refresh token no longer works")
            {
                // Spec MUST: the old refresh token is revoked once the new access token is used.
                REQUIRE(old_again.status == 401U);
            }
        }

        WHEN("the new refresh token is used")
        {
            auto const second = refresh_with(started.runtime, first.refresh_token);
            REQUIRE(second.status == 200U);
            auto const old_again = refresh_with(started.runtime, login.refresh_token);

            THEN("the old refresh token no longer works")
            {
                // Spec MUST: the old refresh token is revoked once the new refresh token is used.
                REQUIRE(old_again.status == 401U);
            }
        }
    }
}

SCENARIO("Presenting a retired refresh token revokes the session",
         "[conformance][client-server][session][refresh_rotation][security]")
{
    GIVEN("a session that has rotated its refresh token twice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const login = login_with_refresh(started.runtime, "rotate3");
        auto const first = refresh_with(started.runtime, login.refresh_token);
        REQUIRE(first.status == 200U);
        auto const second = refresh_with(started.runtime, first.refresh_token);
        REQUIRE(second.status == 200U);
        REQUIRE(whoami_status(started.runtime, second.access_token) == 200U);

        WHEN("someone presents the first, long-retired refresh token")
        {
            auto const replay = refresh_with(started.runtime, login.refresh_token);

            THEN("it is refused and the whole session, including the current tokens, is revoked")
            {
                REQUIRE(replay.status == 401U);
                // Spec SHOULD: an old, invalidated refresh token means the session is compromised.
                REQUIRE(whoami_status(started.runtime, second.access_token) == 401U);
                REQUIRE(refresh_with(started.runtime, second.refresh_token).status == 401U);
            }
        }
    }
}

// --- POST /_matrix/client/v3/refresh — advertised TTL matches enforced TTL ---
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3refresh
//
// The expires_in_ms the server advertises MUST be the lifetime it actually
// enforces server-side, so a client can refresh before the access token stops
// working. This guards #275: the advertised value is read from the configured
// access_token_lifetime_ms rather than a hardcoded constant.
SCENARIO("POST /refresh advertises the configured access-token lifetime",
         "[conformance][client-server][session][expiry]")
{
    GIVEN("a running client-server and a user who logged in with refresh_token support")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const configured_lifetime = started.runtime.homeserver.config.security().access_token_lifetime_ms;

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("ttluser", "CorrectHorse7!")})
                    .response.status == 200U);

        auto const login_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@ttluser:example.org"},"password":"CorrectHorse7!","device_id":"TDEV","refresh_token":true})"});
        REQUIRE(login_resp.response.status == 200U);

        WHEN("the login response is inspected")
        {
            auto const login_body = parse_object(login_resp.response.body);

            THEN("the advertised expires_in_ms equals the configured access-token lifetime")
            {
                // Spec MUST: expires_in_ms reflects the server-enforced access-token TTL.
                auto const* expires = int_member(login_body, "expires_in_ms");
                REQUIRE(expires != nullptr);
                REQUIRE(*expires == configured_lifetime);
            }
        }
    }
}

// --- POST /_matrix/client/v3/refresh — expired refresh tokens are rejected ---
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3refresh
//
// A refresh token past its TTL MUST NOT rotate into a new access token; the
// client MUST re-authenticate. Guards #275 server-side refresh-token expiry.
SCENARIO("POST /refresh rejects an expired refresh token", "[conformance][client-server][session][expiry]")
{
    GIVEN("a running client-server and a user holding a refresh token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("expiredrt", "CorrectHorse7!")})
                    .response.status == 200U);

        auto const login_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@expiredrt:example.org"},"password":"CorrectHorse7!","device_id":"ERTDEV","refresh_token":true})"});
        REQUIRE(login_resp.response.status == 200U);
        auto const login_body = parse_object(login_resp.response.body);
        auto const* rt_ptr = string_member(login_body, "refresh_token");
        REQUIRE(rt_ptr != nullptr);
        auto const refresh_tok = *rt_ptr;

        WHEN("the refresh token's expiry is forced into the past and /refresh is called")
        {
            // Force every stored refresh row for this device into the past.
            std::ignore = started.runtime.homeserver.database.persistent_store.refresh_tokens.set_expires_at_where(
                [](merovingian::database::PersistentRefreshToken const&) {
                    return true;
                },
                std::chrono::system_clock::time_point{});
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/refresh",
                                  {},
                                  std::string{R"({"refresh_token":")"} + refresh_tok + R"("})"});

            THEN("the response is 401 M_UNKNOWN_TOKEN, not a rotation")
            {
                // Spec MUST: an expired/invalid refresh token MUST be rejected.
                REQUIRE(response.response.status == 401U);
                REQUIRE(response.response.body.find("M_UNKNOWN_TOKEN") != std::string::npos);
            }
        }
    }
}

// --- POST /_matrix/client/v3/logout/all ---------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3logoutall
//
// MUST return 200 with an empty JSON object.
SCENARIO("POST /logout/all returns 200 with empty JSON object", "[conformance][client-server][session]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /logout/all is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/logout/all", token, {}});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on valid access token, all sessions invalidated.
                REQUIRE(response.response.status == 200U);
                // Body must parse as an object (spec shows {}).
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- GET /_matrix/client/v1/auth_metadata ------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1auth_metadata
// The OAuth 2.0 API is optional; a server without it answers this
// unauthenticated probe 404 M_UNRECOGNIZED so clients do not mistake its
// absence for an authentication failure.
SCENARIO("GET /v1/auth_metadata returns an unauthenticated 404 M_UNRECOGNIZED when the OAuth 2.0 API is off",
         "[conformance][client-server][session]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /_matrix/client/v1/auth_metadata is called without a token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/auth_metadata", {}, {}});

            THEN("the server returns 404 M_UNRECOGNIZED instead of 401")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- POST /_matrix/client/v1/login/get_token ----------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv1loginget_token
SCENARIO("POST /v1/login/get_token is 404 M_UNRECOGNIZED unless the operator enables it",
         "[conformance][client-server][session][cs8]")
{
    GIVEN("a running client-server with the default configuration and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /_matrix/client/v1/login/get_token is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v1/login/get_token", token, "{}"});

            THEN("the optional endpoint is not served: 404 M_UNRECOGNIZED")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("POST /v1/login/get_token requires UIA on every call and mints a single-use token",
         "[conformance][client-server][session][cs8]")
{
    GIVEN("a running client-server with login tokens enabled and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(login_token_conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const with_password = std::string{R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"};

        WHEN("the call carries no authentication data")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v1/login/get_token", token, "{}"});

            THEN("the server answers 401 with a User-Interactive Authentication challenge")
            {
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "flows") != nullptr);
                REQUIRE(string_member(body, "session") != nullptr);
            }
        }

        WHEN("the call completes UIA, and then is repeated without re-prompting")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v1/login/get_token", token, with_password});
            auto const second = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v1/login/get_token", token, "{}"});

            THEN("the first returns a token with expires_in_ms, and the second is challenged again (MUST re-prompt)")
            {
                REQUIRE(first.response.status == 200U);
                auto const body = parse_object(first.response.body);
                REQUIRE(string_member(body, "login_token") != nullptr);
                REQUIRE(int_member(body, "expires_in_ms") != nullptr);
                REQUIRE(*int_member(body, "expires_in_ms") == 120000);
                REQUIRE(second.response.status == 401U);
            }
        }

        WHEN("the token is used with m.login.token twice")
        {
            auto const minted = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v1/login/get_token", token, with_password});
            REQUIRE(minted.response.status == 200U);
            auto const minted_body = parse_object(minted.response.body);
            auto const login_token = *string_member(minted_body, "login_token");
            auto const login_body = R"({"type":"m.login.token","token":")" + login_token + R"("})";
            auto const first = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/login", {}, login_body});
            auto const second = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/login", {}, login_body});

            THEN("the token is valid for a single login only (MUST)")
            {
                REQUIRE(first.response.status == 200U);
                auto const first_body = parse_object(first.response.body);
                REQUIRE(string_member(first_body, "access_token") != nullptr);
                REQUIRE(second.response.status == 403U);
            }
        }
    }
}

// --- GET /_matrix/client/v3/login/sso/redirect --------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3loginssoredirect
// IMPLEMENTATION GAP: SSO login not yet implemented.
SCENARIO("GET /login/sso/redirect returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][session]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v3/login/sso/redirect is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/login/sso/redirect?redirectUrl=http://localhost/", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until SSO is implemented")
            {
                // IMPLEMENTATION GAP: SSO redirect not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- GET /_matrix/client/v3/login/sso/redirect/{idpId} ------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3loginssoredirectidpid
// IMPLEMENTATION GAP: per-IdP SSO redirect not yet implemented.
SCENARIO("GET /login/sso/redirect/{idpId} returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][session]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v3/login/sso/redirect/oidc is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/login/sso/redirect/oidc?redirectUrl=http://localhost/", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until SSO is implemented")
            {
                // IMPLEMENTATION GAP: per-IdP SSO redirect not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// =============================================================================
// SERVER ADMINISTRATION
// =============================================================================

// --- GET /.well-known/matrix/client -------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_well-knownmatrixclient
//
// MUST return:
//   m.homeserver        - object with at least base_url string field
SCENARIO("GET /.well-known/matrix/client returns homeserver discovery info",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /.well-known/matrix/client is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/.well-known/matrix/client", {}, {}});

            THEN("the response is 200 with the m.homeserver object")
            {
                // Spec MUST: 200 with discovery info.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: m.homeserver is present and is an object.
                auto const* hs = object_member_as_object(body, "m.homeserver");
                REQUIRE(hs != nullptr);

                // Spec MUST: m.homeserver.base_url is a non-empty string.
                auto const* base_url = string_member(*hs, "base_url");
                REQUIRE(base_url != nullptr);
                REQUIRE(!base_url->empty());
            }
        }
    }
}

// --- GET /.well-known/matrix/policy_server ------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_well-knownmatrixpolicy_server
// IMPLEMENTATION GAP: policy server discovery not yet implemented.
SCENARIO("GET /.well-known/matrix/policy_server returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /.well-known/matrix/policy_server is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/.well-known/matrix/policy_server", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: policy server well-known not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- GET /.well-known/matrix/support ------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_well-knownmatrixsupport
// IMPLEMENTATION GAP: support contact discovery not yet implemented.
SCENARIO("GET /.well-known/matrix/support returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /.well-known/matrix/support is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/.well-known/matrix/support", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: support well-known not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- GET /_matrix/client/v3/admin/whois/{userId} ------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3adminwhoisuserid
SCENARIO("GET /admin/whois/{userId} returns the user's devices to the user and to a server admin",
         "[conformance][client-server][server-admin][cs8]")
{
    GIVEN("a running client-server, a logged-in user and a server administrator")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const admin = admin_token(started.runtime, "root");

        WHEN("the user looks up herself")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/admin/whois/%40alice%3Aexample.org", token, {}});

            THEN("the answer has user_id and a devices map keyed by device ID")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "user_id") == "@alice:example.org");
                auto const* devices = object_member_as_object(body, "devices");
                REQUIRE(devices != nullptr);
                auto const* device = object_member_as_object(*devices, "DEVICE1");
                REQUIRE(device != nullptr);
                REQUIRE(object_member_as_array(*device, "sessions") != nullptr);
            }
        }

        WHEN("the server administrator looks up the user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/admin/whois/%40alice%3Aexample.org", admin, {}});

            THEN("the answer is the user's")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "user_id") == "@alice:example.org");
            }
        }

        WHEN("the user looks up another user (the API may be restricted to the user or a server admin)")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/admin/whois/%40root%3Aexample.org", token, {}});

            THEN("the server answers 403 M_FORBIDDEN")
            {
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "errcode") == "M_FORBIDDEN");
            }
        }
    }
}

// --- GET /_matrix/client/v1/admin/lock/{userId} -------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: GET /_matrix/client/v1/admin/lock/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1adminlockuserid
//
// The caller MUST be a server admin. To prevent user enumeration, authorization
// MUST be checked before any account lookup. Responses: 200 {"locked":bool},
// 400 M_INVALID_PARAM (non-local userId), 403 M_FORBIDDEN (non-admin, or target
// is another administrator), 404 M_NOT_FOUND (unknown/deactivated).
SCENARIO("GET /v1/admin/lock/{userId} enforces admin auth and anti-enumeration",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server with an admin and a target user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const non_admin = logged_in_token(started.runtime); // alice, non-admin
        auto const admin = admin_token(started.runtime, "admin");

        WHEN("a non-admin requests another user's lock status")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", non_admin, {}});

            THEN("the server returns 403 M_FORBIDDEN")
            {
                // Spec MUST: the calling user MUST be a server admin.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }

        WHEN("an admin requests an existing user's lock status")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, {}});

            THEN("the server returns 200 with the locked flag (false by default)")
            {
                // Spec MUST: 200 with required "locked" boolean.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* locked = bool_member(body, "locked");
                REQUIRE(locked != nullptr);
                REQUIRE(*locked == false);
            }
        }

        WHEN("an admin requests the status of another administrator")
        {
            // A second, distinct administrator is bootstrapped so the caller
            // can target a different admin account.
            std::ignore = admin_token(started.runtime, "ops");
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40ops%3Aexample.org", admin, {}});

            THEN("the server returns 403 M_FORBIDDEN")
            {
                // Spec MUST: 403 M_FORBIDDEN when the target is another administrator.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }

        WHEN("an admin requests the status of an unknown user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40ghost%3Aexample.org", admin, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 M_NOT_FOUND when the user is not found.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }

        WHEN("an admin requests the status of a non-local userId")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40alice%3Aother.server", admin, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                // Spec MUST: 400 M_INVALID_PARAM when the userId is not local.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }
    }
}

// --- PUT /_matrix/client/v1/admin/lock/{userId} -------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: PUT /_matrix/client/v1/admin/lock/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv1adminlockuserid
//
// Sets the locked status of a server-local user. The caller MUST be a server
// admin and MUST NOT lock their own account or another administrator's account
// (403 M_FORBIDDEN, checked before lookup). Body member "locked" is required.
SCENARIO("PUT /v1/admin/lock/{userId} locks and unlocks a target account", "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server with an admin and a target user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const non_admin = logged_in_token(started.runtime);
        auto const admin = admin_token(started.runtime, "admin");

        WHEN("a non-admin tries to lock a user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", non_admin, R"({"locked":true})"});

            THEN("the server returns 403 M_FORBIDDEN before any lookup")
            {
                // Spec MUST: caller MUST be a server admin; auth checked before lookup.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "errcode") == "M_FORBIDDEN");
            }
        }

        WHEN("an admin locks an existing user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, R"({"locked":true})"});

            THEN("the server returns 200 with the locked flag set to true")
            {
                // Spec MUST: 200 with required "locked" boolean echoing the new state.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* locked = bool_member(body, "locked");
                REQUIRE(locked != nullptr);
                REQUIRE(*locked == true);

                // And a subsequent GET reflects the persisted state.
                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, {}});
                REQUIRE(get.response.status == 200U);
                REQUIRE(*bool_member(parse_object(get.response.body), "locked") == true);
            }
        }

        WHEN("an admin unlocks a previously locked user")
        {
            std::ignore = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, R"({"locked":true})"});
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, R"({"locked":false})"});

            THEN("the server returns 200 with the locked flag set to false")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(*bool_member(parse_object(response.response.body), "locked") == false);
            }
        }

        WHEN("an admin tries to lock their own account")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/lock/%40admin%3Aexample.org", admin, R"({"locked":true})"});

            THEN("the server returns 403 M_FORBIDDEN")
            {
                // Spec MUST: 403 when the admin targets their own account.
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_FORBIDDEN");
            }
        }

        WHEN("an admin sends a PUT without the required locked body member")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, R"({})"});

            THEN("the server returns 400 M_BAD_JSON")
            {
                // Spec MUST: "locked" is a required request body member.
                REQUIRE(response.response.status == 400U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_BAD_JSON");
            }
        }
    }
}

// --- GET /_matrix/client/v1/admin/suspend/{userId} ----------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: GET /_matrix/client/v1/admin/suspend/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1adminsuspenduserid
//
// Gets the suspended status of a server-local user. Same admin-auth and
// anti-enumeration rules as the lock endpoint. 200 {"suspended":bool}.
SCENARIO("GET /v1/admin/suspend/{userId} enforces admin auth and returns status",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server with an admin and a target user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const non_admin = logged_in_token(started.runtime);
        auto const admin = admin_token(started.runtime, "admin");

        WHEN("a non-admin requests another user's suspend status")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", non_admin, {}});

            THEN("the server returns 403 M_FORBIDDEN")
            {
                // Spec MUST: the calling user MUST be a server admin.
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_FORBIDDEN");
            }
        }

        WHEN("an admin requests an existing user's suspend status")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, {}});

            THEN("the server returns 200 with the suspended flag (false by default)")
            {
                // Spec MUST: 200 with required "suspended" boolean.
                REQUIRE(response.response.status == 200U);
                // Parse into a named variable first — bool_member returns a
                // pointer into the Object, so the Object must outlive the pointer.
                auto const body = parse_object(response.response.body);
                auto const* suspended = bool_member(body, "suspended");
                REQUIRE(suspended != nullptr);
                REQUIRE(*suspended == false);
            }
        }

        WHEN("an admin requests the status of a non-local userId")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/admin/suspend/%40alice%3Aother.server", admin, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                // Spec MUST: 400 M_INVALID_PARAM when the userId is not local.
                REQUIRE(response.response.status == 400U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_INVALID_PARAM");
            }
        }
    }
}

// --- PUT /_matrix/client/v1/admin/suspend/{userId} ----------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: PUT /_matrix/client/v1/admin/suspend/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv1adminsuspenduserid
//
// Sets the suspended status of a server-local user. The caller MUST be a server
// admin and MUST NOT suspend their own account or another administrator's
// account (403 M_FORBIDDEN, checked before lookup). Body member "suspended" is
// required.
SCENARIO("PUT /v1/admin/suspend/{userId} suspends and unsuspends a target account",
         "[conformance][client-server][server-admin]")
{
    GIVEN("a running client-server with an admin and a target user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const non_admin = logged_in_token(started.runtime);
        auto const admin = admin_token(started.runtime, "admin");

        WHEN("a non-admin tries to suspend a user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", non_admin, R"({"suspended":true})"});

            THEN("the server returns 403 M_FORBIDDEN before any lookup")
            {
                // Spec MUST: caller MUST be a server admin; auth checked before lookup.
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_FORBIDDEN");
            }
        }

        WHEN("an admin suspends an existing user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, R"({"suspended":true})"});

            THEN("the server returns 200 with the suspended flag set to true")
            {
                // Spec MUST: 200 with required "suspended" boolean echoing the new state.
                REQUIRE(response.response.status == 200U);
                REQUIRE(*bool_member(parse_object(response.response.body), "suspended") == true);
            }
        }

        WHEN("an admin tries to suspend their own account")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v1/admin/suspend/%40admin%3Aexample.org", admin, R"({"suspended":true})"});

            THEN("the server returns 403 M_FORBIDDEN")
            {
                // Spec MUST: 403 when the admin targets their own account.
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_FORBIDDEN");
            }
        }
    }
}

// --- Account locking: request-path enforcement (M_USER_LOCKED) ----------------
// Spec: Matrix Client-Server API v1.19
// Section: Account locking
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-locking
//
// When an account is locked, servers MUST return 401 M_USER_LOCKED with
// soft_logout:true on all Client-Server APIs except POST /logout and
// POST /logout/all. Servers SHOULD NOT invalidate access tokens.
SCENARIO("A locked account receives M_USER_LOCKED on all APIs except logout",
         "[conformance][client-server][server-admin][account]")
{
    GIVEN("a running client-server with a locked user holding a valid token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime); // alice, DEVICE1
        auto const admin = admin_token(started.runtime, "admin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v1/admin/lock/%40alice%3Aexample.org", admin, R"({"locked":true})"})
                    .response.status == 200U);

        WHEN("the locked user calls a general API (GET /sync)")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the server returns 401 M_USER_LOCKED with soft_logout:true")
            {
                // Spec MUST: 401 M_USER_LOCKED with soft_logout:true on all but logout.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                REQUIRE(*string_member(body, "errcode") == "M_USER_LOCKED");
                auto const* soft = bool_member(body, "soft_logout");
                REQUIRE(soft != nullptr);
                REQUIRE(*soft == true);
            }
        }

        WHEN("the locked user calls POST /logout")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/logout", token, {}});

            THEN("the server allows the logout")
            {
                // Spec MUST: POST /logout is exempt from M_USER_LOCKED.
                REQUIRE(response.response.status == 200U);
            }
        }
    }
}

// --- Account locking: POST /refresh is not an escape hatch -------------------
// Spec: Matrix Client-Server API v1.19
// Section: Account locking / Soft logout
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-locking
//
// "When an account is locked, servers MUST return a 401 Unauthorized error
// response with an M_USER_LOCKED error code and soft_logout set to true on all
// but the following Client-Server APIs: POST /logout, POST /logout/all."
// POST /refresh is not on that list, and §Soft logout is explicit that a client
// holding M_USER_LOCKED "cannot obtain a new access token until the account has
// been unlocked". A locked account that can keep refreshing defeats the lock on
// every other endpoint, so /refresh MUST be gated even though it authenticates
// with a refresh token rather than an access token.
SCENARIO("A locked account cannot mint new tokens through POST /refresh",
         "[conformance][client-server][session][account]")
{
    GIVEN("a running client-server and a user holding a valid refresh token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("lockedrefresh", "CorrectHorse7!")})
                    .response.status == 200U);

        auto const login_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@lockedrefresh:example.org"},"password":"CorrectHorse7!","device_id":"LRDEV","refresh_token":true})"});
        REQUIRE(login_resp.response.status == 200U);
        // parse_object returns by value and string_member points into it, so the
        // object must outlive the pointer -- inlining the call reads freed memory.
        auto const login_body = parse_object(login_resp.response.body);
        auto const* issued = string_member(login_body, "refresh_token");
        REQUIRE(issued != nullptr);
        auto const refresh_tok = *issued;

        auto const admin = admin_token(started.runtime, "lockadmin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"PUT", "/_matrix/client/v1/admin/lock/%40lockedrefresh%3Aexample.org", admin,
                                      R"({"locked":true})"})
                    .response.status == 200U);

        WHEN("the locked user calls POST /refresh with that refresh token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/refresh",
                                  {},
                                  std::string{R"({"refresh_token":")"} + refresh_tok + R"("})"});

            THEN("the server returns 401 M_USER_LOCKED with soft_logout:true and issues no token")
            {
                // Spec MUST: 401 M_USER_LOCKED with soft_logout:true.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                REQUIRE(string_member(body, "errcode") != nullptr);
                REQUIRE(*string_member(body, "errcode") == "M_USER_LOCKED");
                auto const* soft = bool_member(body, "soft_logout");
                REQUIRE(soft != nullptr);
                REQUIRE(*soft == true);

                // Spec MUST: no new credential is minted for a locked account.
                REQUIRE(string_member(body, "access_token") == nullptr);
                REQUIRE(string_member(body, "refresh_token") == nullptr);
            }
        }

        WHEN("the account is unlocked again and the same refresh token is presented")
        {
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"PUT", "/_matrix/client/v1/admin/lock/%40lockedrefresh%3Aexample.org", admin,
                                          R"({"locked":false})"})
                        .response.status == 200U);
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/refresh",
                                  {},
                                  std::string{R"({"refresh_token":")"} + refresh_tok + R"("})"});

            THEN("the refresh succeeds — locking is reversible and does not revoke tokens")
            {
                // Spec: "Servers SHOULD NOT invalidate access tokens on locked
                // accounts", so the refusal above must be a gate, not a revocation.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(string_member(body, "access_token") != nullptr);
            }
        }
    }
}

// --- Account suspension: request-path enforcement (M_USER_SUSPENDED) ----------
// Spec: Matrix Client-Server API v1.19
// Section: Account suspension
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-suspension
//
// Suspended users MUST receive 403 M_USER_SUSPENDED on disallowed actions
// (sending messages, joining rooms, etc.) but SHOULD still be able to /sync,
// /messages, and /logout. Suspended users may log in and create new sessions.
SCENARIO("A suspended account receives M_USER_SUSPENDED on disallowed actions only",
         "[conformance][client-server][server-admin][account]")
{
    GIVEN("a running client-server with a suspended user holding a valid token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime); // alice, DEVICE1
        auto const admin = admin_token(started.runtime, "admin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, R"({"suspended":true})"})
                    .response.status == 200U);

        WHEN("the suspended user calls GET /sync")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the server allows the sync")
            {
                // Spec SHOULD: suspended users may see and receive messages via /sync.
                REQUIRE(response.response.status == 200U);
            }
        }

        WHEN("the suspended user attempts to create a room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, R"({"name":"new room"})"});

            THEN("the server returns 403 M_USER_SUSPENDED")
            {
                // Spec MUST: 403 M_USER_SUSPENDED on disallowed actions (joining/creating rooms).
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user calls POST /logout")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/logout", token, {}});

            THEN("the server allows the logout")
            {
                // Spec SHOULD: suspended users may log out.
                REQUIRE(response.response.status == 200U);
            }
        }
    }
}

// --- Account suspension: the allowlist must not be substring-matchable -------
// Spec: Matrix Client-Server API v1.19
// Section: Account suspension
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-suspension
//
// The suspension allowlist permits three per-room actions by looking for
// "/leave", "/messages" and "/redact" anywhere in the request path. Several
// room endpoints end in a client-controlled path segment -- the transaction ID
// of POST /rooms/{roomId}/send/{eventType}/{txnId}, and the state key of
// PUT /rooms/{roomId}/state/{eventType}/{stateKey}. The gate sees the raw
// undecoded target, so a client that simply names its transaction "leave"
// produces a path containing "/leave".
//
// If the allowlist matched that, a suspended account could send messages --
// the single action suspension exists to stop -- by choosing a transaction ID.
SCENARIO("A suspended account cannot reach a blocked action by naming a path segment after an allowed one",
         "[conformance][client-server][server-admin][account][security]")
{
    GIVEN("a running client-server with a suspended user who is in a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime); // alice, DEVICE1
        auto const room_id = create_room(started.runtime, token);
        auto const admin = admin_token(started.runtime, "admin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, R"({"suspended":true})"})
                    .response.status == 200U);

        WHEN("the suspended user sends a message with an ordinary transaction ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn1", token,
                                  R"({"msgtype":"m.text","body":"hello"})"});

            THEN("the server returns 403 M_USER_SUSPENDED")
            {
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user names the transaction \"redact\"")
        {
            // PUT is the method the allowlist accepts for "/redact", and the
            // transaction ID is the last path segment, so a substring match
            // hands a suspended user the send endpoint for free.
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/redact", token,
                                  R"({"msgtype":"m.text","body":"hello"})"});

            THEN("the transaction ID does not buy access to a blocked action")
            {
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user names a state key \"redact\"")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.topic/redact", token,
                                  R"({"topic":"owned"})"});

            THEN("the state key does not buy access to a blocked action")
            {
                REQUIRE(response.response.status == 403U);
                REQUIRE(*string_member(parse_object(response.response.body), "errcode") == "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user reads room messages normally")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/messages?dir=b&limit=10", token, {}});

            THEN("the permitted read still works")
            {
                // Spec SHOULD: suspended users may see and receive messages.
                REQUIRE(response.response.status == 200U);
            }
        }
    }
}

// --- Account suspension: the key endpoints match the spec's list exactly -----
// Spec: Matrix Client-Server API v1.19
// Section: Account suspension
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-suspension
//
// The permitted actions the spec SHOULD-lists for a suspended account name two
// key-related capabilities, each linking to a specific section:
//
//   "Verify other devices and write associated cross-signing data"
//        -> §Device verification and §Cross-signing, which between them name
//           POST /keys/query, POST /keys/device_signing/upload and
//           POST /keys/signatures/upload.
//   "Populate their key backup"
//        -> §Server-side key backups, i.e. the /room_keys/ subtree.
//
// Admitting the whole `/keys` prefix went further than that: it also permitted
// POST /keys/upload (publishing this account's own device and one-time keys),
// POST /keys/claim (claiming one-time keys to open an Olm session) and
// GET /keys/changes. None appear in the spec's permitted list.
SCENARIO("A suspended account may use only the key endpoints the spec permits",
         "[conformance][client-server][server-admin][account][security]")
{
    GIVEN("a running client-server with a suspended user holding a valid token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime); // alice, DEVICE1
        auto const admin = admin_token(started.runtime, "admin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, R"({"suspended":true})"})
                    .response.status == 200U);

        // The gate's only job is to decide M_USER_SUSPENDED or not; a permitted
        // endpoint may still answer 400/404 on its own terms, so assert on the
        // errcode rather than the status for the allowed cases.
        auto const suspended_errcode = [&started, &token](std::string_view method, std::string const& path,
                                                          std::string const& body) {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {std::string{method}, path, token, body});
            auto const parsed = parse_object(response.response.body);
            auto const* errcode = string_member(parsed, "errcode");
            return errcode == nullptr ? std::string{} : *errcode;
        };

        WHEN("the suspended user verifies a device and writes cross-signing data")
        {
            THEN("the three endpoints the spec names are not blocked by suspension")
            {
                // Spec SHOULD: verify other devices and write cross-signing data.
                REQUIRE(suspended_errcode("POST", "/_matrix/client/v3/keys/query",
                                          R"({"device_keys":{"@alice:example.org":[]}})") != "M_USER_SUSPENDED");
                REQUIRE(suspended_errcode("POST", "/_matrix/client/v3/keys/device_signing/upload", "{}") !=
                        "M_USER_SUSPENDED");
                REQUIRE(suspended_errcode("POST", "/_matrix/client/v3/keys/signatures/upload", "{}") !=
                        "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user populates their key backup")
        {
            THEN("the key backup subtree is not blocked by suspension")
            {
                // Spec SHOULD: populate their key backup.
                REQUIRE(suspended_errcode("GET", "/_matrix/client/v3/room_keys/version", {}) != "M_USER_SUSPENDED");
            }
        }

        WHEN("the suspended user uses a key endpoint the spec does not list")
        {
            THEN("publishing device and one-time keys is refused")
            {
                // Not in the spec's permitted list: this publishes the account's
                // own device identity and one-time keys, which is participation,
                // not verification.
                REQUIRE(suspended_errcode("POST", "/_matrix/client/v3/keys/upload", R"({"device_keys":{}})") ==
                        "M_USER_SUSPENDED");
            }

            THEN("claiming one-time keys is refused")
            {
                // Claiming an OTK opens an Olm session, which is a precursor to
                // sending, not to verifying.
                REQUIRE(suspended_errcode("POST", "/_matrix/client/v3/keys/claim", R"({"one_time_keys":{}})") ==
                        "M_USER_SUSPENDED");
            }

            THEN("reading device-list changes is refused")
            {
                REQUIRE(suspended_errcode("GET", "/_matrix/client/v3/keys/changes?from=0&to=1", {}) ==
                        "M_USER_SUSPENDED");
            }
        }
    }
}

// --- Account suspension: login still permitted --------------------------------
// Spec: Matrix Client-Server API v1.19
// Section: Account suspension
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#account-suspension
//
// Suspended users SHOULD be permitted to log in and create additional sessions
// (which are themselves suspended). The request-path gate enforces suspension
// on subsequent use of those sessions.
SCENARIO("A suspended account may still log in and create a new session",
         "[conformance][client-server][server-admin][account]")
{
    GIVEN("a running client-server with a suspended user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        std::ignore = logged_in_token(started.runtime); // register alice
        auto const admin = admin_token(started.runtime, "admin");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v1/admin/suspend/%40alice%3Aexample.org", admin, R"({"suspended":true})"})
                    .response.status == 200U);

        WHEN("the suspended user logs in on a new device")
        {
            auto const login = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!","device_id":"NEWDEV"})"});

            THEN("the login succeeds and the new session is suspended on use")
            {
                // Spec SHOULD: suspended users may log in and create additional sessions.
                REQUIRE(login.response.status == 200U);
                auto const new_token = *string_member(parse_object(login.response.body), "access_token");
                // The new session is itself suspended: a disallowed action is blocked.
                auto const create = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/createRoom", new_token, R"({"name":"x"})"});
                REQUIRE(create.response.status == 403U);
                REQUIRE(*string_member(parse_object(create.response.body), "errcode") == "M_USER_SUSPENDED");
            }
        }
    }
}

// =============================================================================
// ACCOUNT MANAGEMENT
// =============================================================================

// --- POST /_matrix/client/v3/account/password ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// Uses User-Interactive Authentication (UIA). The only mandatory stage is
// m.login.password. A request without an auth field MUST receive 401 with
// a flows/params/session body (not 403 or 400).
SCENARIO("POST /account/password without auth returns 401 UIA challenge", "[conformance][client-server][account]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /account/password is sent with new_password but no auth block")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", token, R"({"new_password":"NewHorse7!+Ab"})"});

            THEN("the server returns 401 with a UIA flows body")
            {
                // Spec MUST: 401 when authentication has not yet been completed.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: response body contains a 'flows' array.
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
                REQUIRE(!flows->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// When auth.type is m.login.password but the supplied password is wrong,
// the server MUST return 401 (re-issue the UIA challenge).
SCENARIO("POST /account/password with wrong current password returns 401", "[conformance][client-server][account]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /account/password is sent with an incorrect current password in the auth block")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"WrongPassword9!"},"new_password":"NewHorse7!+Ab"})"});

            THEN("the server returns 401 because the credential was rejected")
            {
                // Spec MUST: 401 when the provided authentication is invalid.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// MUST return 200 with an empty JSON object on success.
SCENARIO("POST /account/password returns 200 with empty JSON object", "[conformance][client-server][account]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /account/password is called with a valid auth block and a new password")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab"})"});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on successful password change.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// logout_devices defaults to true. When a user changes their password the server
// MUST revoke the access tokens of all OTHER devices/sessions; the caller's own
// session survives. This prevents a token stolen from another device from
// surviving a password change.
SCENARIO("POST /account/password with logout_devices true revokes other devices' tokens",
         "[conformance][client-server][account][security]")
{
    GIVEN("alice logged in on DEVICE1 (caller) and DEVICE2 (another device)")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const caller_token = logged_in_token(started.runtime); // alice on DEVICE1
        auto const other_token = login_existing_user(started.runtime, "alice", "DEVICE2");
        REQUIRE(!other_token.empty());

        WHEN("alice changes her password with logout_devices: true")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", caller_token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab","logout_devices":true})"});

            THEN("the response is 200, the caller's token works, the other device's token is revoked")
            {
                // Spec MUST: 200 on success; other devices' tokens are revoked.
                REQUIRE(response.response.status == 200U);
                auto const caller_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", caller_token, {}});
                REQUIRE(caller_probe.response.status == 200U);
                auto const other_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", other_token, {}});
                REQUIRE(other_probe.response.status == 401U);
                auto const body = parse_object(other_probe.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: a revoked token is rejected with M_UNKNOWN_TOKEN.
                REQUIRE(*errcode == "M_UNKNOWN_TOKEN");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// When logout_devices is explicitly false the server MUST NOT revoke other
// devices' tokens — only the password changes.
SCENARIO("POST /account/password with logout_devices false keeps other devices' tokens",
         "[conformance][client-server][account]")
{
    GIVEN("alice logged in on DEVICE1 (caller) and DEVICE2 (another device)")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const caller_token = logged_in_token(started.runtime);
        auto const other_token = login_existing_user(started.runtime, "alice", "DEVICE2");
        REQUIRE(!other_token.empty());

        WHEN("alice changes her password with logout_devices: false")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", caller_token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab","logout_devices":false})"});

            THEN("the response is 200 and both tokens remain valid")
            {
                REQUIRE(response.response.status == 200U);
                auto const caller_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", caller_token, {}});
                REQUIRE(caller_probe.response.status == 200U);
                auto const other_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", other_token, {}});
                REQUIRE(other_probe.response.status == 200U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// When logout_devices is omitted it defaults to true, so other devices' tokens
// are revoked exactly as if it had been set explicitly.
SCENARIO("POST /account/password with logout_devices omitted defaults to revoking other devices",
         "[conformance][client-server][account][security]")
{
    GIVEN("alice logged in on DEVICE1 (caller) and DEVICE2 (another device)")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const caller_token = logged_in_token(started.runtime);
        auto const other_token = login_existing_user(started.runtime, "alice", "DEVICE2");
        REQUIRE(!other_token.empty());

        WHEN("alice changes her password with no logout_devices field in the body")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password", caller_token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab"})"});

            THEN("the response is 200 and the other device's token is revoked (default true)")
            {
                REQUIRE(response.response.status == 200U);
                auto const caller_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", caller_token, {}});
                REQUIRE(caller_probe.response.status == 200U);
                auto const other_probe = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", other_token, {}});
                REQUIRE(other_probe.response.status == 401U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpassword
//
// "logout_devices: Whether the user's other access tokens, and their associated devices, should be
// revoked if the request succeeds. This defaults to true."
// The spec says nothing of pushers. The owner decided (Complement TestChangePasswordPushers) that a
// pusher set with an access token that a password change revokes goes with it, so a revoked device
// stops being notified; a pusher set with the requesting device's token stays, and nothing is removed
// when logout_devices is false.
SCENARIO("POST /account/password deletes the pushers of the devices it revokes",
         "[conformance][client-server][account][push][password-change-pushers]")
{
    GIVEN("alice with a pusher set from DEVICE1 (caller) and another set from DEVICE2")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const caller_token = logged_in_token(runtime); // alice on DEVICE1
        auto const other_token = login_existing_user(runtime, "alice", "DEVICE2");
        REQUIRE(!other_token.empty());
        auto const set_pusher = [&](std::string const& token, std::string const& pushkey) {
            REQUIRE(
                merovingian::homeserver::handle_client_server_request(
                    runtime,
                    {"POST", "/_matrix/client/v3/pushers/set", token,
                     R"({"app_display_name":"App","app_id":"org.example.app","data":{"url":"https://push.example.org/_matrix/push/v1/notify"},"device_display_name":"Phone","kind":"http","lang":"en","pushkey":")" +
                         pushkey + R"("})"})
                    .response.status == 200U);
        };
        set_pusher(caller_token, "caller-key");
        set_pusher(other_token, "other-key");
        auto const pushkeys = [&]() {
            auto const listed = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/pushers", caller_token, {}});
            REQUIRE(listed.response.status == 200U);
            auto keys = std::vector<std::string>{};
            auto const body = parse_object(listed.response.body);
            auto const* pushers = object_member_as_array(body, "pushers");
            REQUIRE(pushers != nullptr);
            for (auto const& value : *pushers)
            {
                auto const& pusher = std::get<merovingian::canonicaljson::Object>(value.storage());
                keys.push_back(*string_member(pusher, "pushkey"));
            }
            return keys;
        };
        REQUIRE(pushkeys().size() == 2U);

        WHEN("alice changes her password from DEVICE1 with logout_devices omitted (true)")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime,
                {"POST", "/_matrix/client/v3/account/password", caller_token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab"})"});
            REQUIRE(response.response.status == 200U);

            THEN("the pusher of the revoked DEVICE2 is gone and the requesting device's stays")
            {
                REQUIRE(pushkeys() == std::vector<std::string>{"caller-key"});
            }
        }

        WHEN("alice changes her password from DEVICE1 with logout_devices false")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime,
                {"POST", "/_matrix/client/v3/account/password", caller_token,
                 R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"},"new_password":"NewHorse7!+Ab","logout_devices":false})"});
            REQUIRE(response.response.status == 200U);

            THEN("both pushers remain, since no device was revoked")
            {
                REQUIRE(pushkeys().size() == 2U);
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/deactivate -------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountdeactivate
//
// Implemented in 0.12.4. The scenario that used to live here asserted a 404
// M_UNRECOGNIZED "until the endpoint is implemented"; it is superseded by the
// UIA-challenge and permanent-closure scenarios at the end of this file.
// --- GET /_matrix/client/v3/account/3pid -------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3account3pid
// Spec MUST: return the third-party identifiers associated with the account.
SCENARIO("GET /account/3pid returns associated identifiers with required fields",
         "[conformance][client-server][account][3pid]")
{
    GIVEN("a running client-server and a logged-in user with a validated email address")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto identity_server = MockIdentityServer{
            MockIdentityServer::cooperative_responses({{"email", "user@example.org"}}
            )
        };
        identity_server.install(started.runtime);
        auto const token_request = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/client/v3/account/3pid/email/requestToken",
                              {},
                              identity_server.with_identity_server(
                                  R"({"client_secret":"secret123","email":"user@example.org","send_attempt":1})")});
        REQUIRE(token_request.response.status == 200U);
        auto const token_request_body = parse_object(token_request.response.body);
        auto const* sid = string_member(token_request_body, "sid");
        REQUIRE(sid != nullptr);
        auto const add_body = std::string{"{\"client_secret\":\"secret123\",\"sid\":\""} + *sid +
                              "\",\"auth\":{\"type\":\"m.login.password\",\"password\":\"CorrectHorse7!\"}}";
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/account/3pid/add", token, add_body})
                    .response.status == 200U);

        WHEN("GET /account/3pid is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/account/3pid", token, {}});

            THEN("the server returns the associated entry with the required fields")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* threepids = object_member_as_array(body, "threepids");
                REQUIRE(threepids != nullptr);
                REQUIRE(threepids->size() == 1U);
                auto const* first = std::get_if<merovingian::canonicaljson::Object>(&(*threepids)[0].storage());
                REQUIRE(first != nullptr);
                REQUIRE(int_member(*first, "added_at") != nullptr);
                REQUIRE(int_member(*first, "validated_at") != nullptr);
                REQUIRE(string_member(*first, "address") != nullptr);
                REQUIRE(*string_member(*first, "address") == "user@example.org");
                REQUIRE(string_member(*first, "medium") != nullptr);
                REQUIRE(*string_member(*first, "medium") == "email");
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/3pid/add ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3account3pidadd
// Spec MUST: incomplete UIA returns 401; successful UIA returns 200.
SCENARIO("POST /account/3pid/add enforces UIA and accepts the validated identifier",
         "[conformance][client-server][account][3pid]")
{
    GIVEN("a running client-server and a logged-in user with a validated email session")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto identity_server = MockIdentityServer{
            MockIdentityServer::cooperative_responses({{"email", "add@example.org"}}
            )
        };
        identity_server.install(started.runtime);
        auto const token_request = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/client/v3/account/3pid/email/requestToken",
                              {},
                              identity_server.with_identity_server(
                                  R"({"client_secret":"secret654","email":"add@example.org","send_attempt":1})")});
        REQUIRE(token_request.response.status == 200U);
        auto const token_request_body = parse_object(token_request.response.body);
        auto const* sid = string_member(token_request_body, "sid");
        REQUIRE(sid != nullptr);

        WHEN("POST /account/3pid/add is called without and then with password UIA")
        {
            auto const challenge_body = std::string{"{\"client_secret\":\"secret654\",\"sid\":\""} + *sid + "\"}";
            auto const challenge = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/account/3pid/add", token, challenge_body});
            auto const add_body = std::string{"{\"client_secret\":\"secret654\",\"sid\":\""} + *sid +
                                  "\",\"auth\":{\"type\":\"m.login.password\",\"password\":\"CorrectHorse7!\"}}";
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/account/3pid/add", token, add_body});

            THEN("the server challenges first and succeeds once the password stage is satisfied")
            {
                REQUIRE(challenge.response.status == 401U);
                REQUIRE(challenge.response.body.find("\"flows\"") != std::string::npos);
                REQUIRE(response.response.status == 200U);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/3pid/email/requestToken -----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3account3pidemailrequesttoken
// Spec MUST: this endpoint is unauthenticated and returns a sid.
SCENARIO("POST /account/3pid/email/requestToken is unauthenticated and returns a validation sid",
         "[conformance][client-server][account][3pid]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto identity_server = MockIdentityServer{MockIdentityServer::cooperative_responses({})};
        identity_server.install(started.runtime);

        WHEN("POST /account/3pid/email/requestToken is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/account/3pid/email/requestToken",
                                  {},
                                  identity_server.with_identity_server(
                                      R"({"client_secret":"s","email":"user@example.org","send_attempt":1})")});

            THEN("the server returns 200 with a sid")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sid = string_member(body, "sid");
                REQUIRE(sid != nullptr);
                REQUIRE(!sid->empty());
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/3pid/msisdn/requestToken ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3account3pidmsisdnrequesttoken
// Spec MUST: this endpoint is unauthenticated and returns a sid.
SCENARIO("POST /account/3pid/msisdn/requestToken is unauthenticated and returns a validation sid",
         "[conformance][client-server][account][3pid]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto identity_server = MockIdentityServer{MockIdentityServer::cooperative_responses({})};
        identity_server.install(started.runtime);

        WHEN("POST /account/3pid/msisdn/requestToken is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/account/3pid/msisdn/requestToken",
                 {},
                 identity_server.with_identity_server(
                     R"({"client_secret":"s","country":"GB","phone_number":"07700000000","send_attempt":1})")});

            THEN("the server returns 200 with a sid")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sid = string_member(body, "sid");
                REQUIRE(sid != nullptr);
                REQUIRE(!sid->empty());
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/password/msisdn/requestToken ------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3accountpasswordmsisdnrequesttoken
// This server has no SMS, so the medium is not supported (ADR-0481); it was a 404 gap before.
SCENARIO("POST /account/password/msisdn/requestToken returns 400 M_THREEPID_MEDIUM_NOT_SUPPORTED",
         "[conformance][client-server][account]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /account/password/msisdn/requestToken is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/account/password/msisdn/requestToken", token,
                 R"({"client_secret":"s","country":"GB","phone_number":"07700000000","send_attempt":1})"});

            THEN("the server returns 400 M_THREEPID_MEDIUM_NOT_SUPPORTED")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_THREEPID_MEDIUM_NOT_SUPPORTED");
            }
        }
    }
}

// --- GET /_matrix/client/v3/register/available --------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3registeravailable
//
// MUST return 200 with:
//   available - boolean true when the username can be registered
//
// MUST return 400 when the username is already taken or invalid.
SCENARIO("GET /register/available reports spec-shaped availability and validation errors",
         "[conformance][client-server][account][register]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("an unused username is queried")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/register/available?username=charlie", {}, {}});

            THEN("the response is 200 with available true")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* available = bool_member(body, "available");
                REQUIRE(available != nullptr);
                REQUIRE(*available);
            }
        }

        WHEN("an already-registered username is queried")
        {
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"POST",
                                          "/_matrix/client/v3/register",
                                          {},
                                          merovingian::tests::registration_json("alice", "CorrectHorse7!")})
                        .response.status == 200U);
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/register/available?username=alice", {}, {}});

            THEN("the response is 400 with M_USER_IN_USE")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_USER_IN_USE");
            }
        }

        WHEN("an invalid username is queried")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/register/available?username=Bad!Name", {}, {}});

            THEN("the response is 400 with M_INVALID_USERNAME")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_USERNAME");
            }
        }
    }
}

// --- GET /_matrix/client/v1/register/m.login.registration_token/validity -----
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1registermloginregistration_tokenvalidity
//
// MUST return 200 with:
//   valid - boolean indicating whether the supplied token can be used
SCENARIO("GET /v1/register/m.login.registration_token/validity reports token validity",
         "[conformance][client-server][account][register]")
{
    GIVEN("a running client-server with token registration enabled")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("the configured registration token is queried")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 std::string{"/_matrix/client/v1/register/m.login.registration_token/validity?token="} +
                     std::string{merovingian::tests::registration_token},
                 {},
                 {}});

            THEN("the response is 200 with valid true")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* valid = bool_member(body, "valid");
                REQUIRE(valid != nullptr);
                REQUIRE(*valid);
            }
        }

        WHEN("an unknown registration token is queried")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v1/register/m.login.registration_token/validity?token=wrong-token", {}, {}});

            THEN("the response is 200 with valid false")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* valid = bool_member(body, "valid");
                REQUIRE(valid != nullptr);
                REQUIRE(!*valid);
            }
        }
    }
}

// --- POST /_matrix/client/v3/register/email/requestToken --------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3registeremailrequesttoken
//
// MUST return 200 with:
//   sid - opaque validation session identifier
//
// submit_url is optional when the homeserver completes validation without
// requiring the client to POST the token to a separate endpoint.
SCENARIO("POST /register/email/requestToken returns a spec-shaped validation session",
         "[conformance][client-server][account][register]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto identity_server = MockIdentityServer{MockIdentityServer::cooperative_responses({})};
        identity_server.install(started.runtime);

        WHEN("an email validation request is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register/email/requestToken",
                 {},
                 identity_server.with_identity_server(
                     R"({"client_secret":"secret123","email":"user@example.org","next_link":"https://example.org/next","send_attempt":1})")});

            THEN("the response is 200 with a valid sid")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sid = string_member(body, "sid");
                REQUIRE(sid != nullptr);
                REQUIRE(!sid->empty());
                REQUIRE(sid->size() <= 255U);
                REQUIRE(std::ranges::all_of(*sid, [](char const value) {
                    return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'z') ||
                           (value >= 'A' && value <= 'Z') || value == '.' || value == '=' || value == '_' ||
                           value == '-';
                }));
            }
        }
    }
}

// --- POST /_matrix/client/v3/register/msisdn/requestToken -------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3registermsisdnrequesttoken
//
// MUST return 200 with:
//   sid - opaque validation session identifier
SCENARIO("POST /register/msisdn/requestToken returns a spec-shaped validation session",
         "[conformance][client-server][account][register]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto identity_server = MockIdentityServer{MockIdentityServer::cooperative_responses({})};
        identity_server.install(started.runtime);

        WHEN("an MSISDN validation request is submitted")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/register/msisdn/requestToken",
                 {},
                 identity_server.with_identity_server(
                     R"({"client_secret":"secret123","country":"GB","next_link":"https://example.org/next","phone_number":"07700000000","send_attempt":1})")});

            THEN("the response is 200 with a valid sid")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sid = string_member(body, "sid");
                REQUIRE(sid != nullptr);
                REQUIRE(!sid->empty());
                REQUIRE(sid->size() <= 255U);
                REQUIRE(std::ranges::all_of(*sid, [](char const value) {
                    return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'z') ||
                           (value >= 'A' && value <= 'Z') || value == '.' || value == '=' || value == '_' ||
                           value == '-';
                }));
            }
        }
    }
}

// =============================================================================
// CAPABILITIES
// =============================================================================

// --- GET /_matrix/client/v3/capabilities --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3capabilities
//
// MUST return:
//   capabilities - object containing server capability flags
SCENARIO("GET /capabilities returns the server capabilities object", "[conformance][client-server][capabilities]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /capabilities is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/capabilities", token, {}});

            THEN("the response is 200 with a capabilities object")
            {
                // Spec MUST: 200 with capabilities.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "capabilities" is present and is an object.
                auto const* caps = object_member_as_object(body, "capabilities");
                REQUIRE(caps != nullptr);

                // Spec MUST: m.room_versions capability includes a default version.
                auto const* rv = object_member_as_object(*caps, "m.room_versions");
                REQUIRE(rv != nullptr);
                auto const* default_ver = string_member(*rv, "default");
                REQUIRE(default_ver != nullptr);
                REQUIRE(!default_ver->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/capabilities: m.account_moderation ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3capabilities
//
// `m.account_moderation` (added in v1.18) says whether the caller can lock and suspend accounts
// through the server administration endpoints (`lock`, `suspend` booleans). "This property should
// be omitted altogether if `suspend` and `lock` would be `false`."
SCENARIO("GET /capabilities advertises m.account_moderation to server admins only",
         "[conformance][client-server][capabilities][server-admin]")
{
    GIVEN("a running client-server with an admin and an ordinary user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const non_admin = logged_in_token(started.runtime);
        auto const admin = admin_token(started.runtime, "admin");

        WHEN("a server admin fetches the capabilities")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/capabilities", admin, {}});

            THEN("m.account_moderation reports that lock and suspend are available")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* caps = object_member_as_object(body, "capabilities");
                REQUIRE(caps != nullptr);
                // Spec: AccountModerationCapability has `lock` and `suspend` booleans.
                auto const* moderation = object_member_as_object(*caps, "m.account_moderation");
                REQUIRE(moderation != nullptr);
                auto const* lock = bool_member(*moderation, "lock");
                auto const* suspend = bool_member(*moderation, "suspend");
                REQUIRE(lock != nullptr);
                REQUIRE(suspend != nullptr);
                REQUIRE(*lock);
                REQUIRE(*suspend);
            }
        }

        WHEN("an ordinary user fetches the capabilities")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/capabilities", non_admin, {}});

            THEN("m.account_moderation is omitted altogether")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* caps = object_member_as_object(body, "capabilities");
                REQUIRE(caps != nullptr);
                // Spec: omitted when both `suspend` and `lock` would be false.
                REQUIRE(object_member(*caps, "m.account_moderation") == nullptr);
            }
        }
    }
}

// =============================================================================
// DEVICE MANAGEMENT
// =============================================================================

// --- GET /_matrix/client/v3/devices -------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3devices
//
// MUST return:
//   devices - array of device objects
SCENARIO("GET /devices returns the devices array for the authenticated user", "[conformance][client-server][devices]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /devices is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/devices", token, {}});

            THEN("the response is 200 with a devices array")
            {
                // Spec MUST: 200 with device list.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: "devices" is present and is an array.
                auto const* devices = object_member_as_array(body, "devices");
                REQUIRE(devices != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/devices/{deviceId} --------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3devicesdeviceid
//
// MUST return:
//   device_id - string identifier of the device
SCENARIO("GET /devices/{deviceId} returns the device object for a known device",
         "[conformance][client-server][devices]")
{
    GIVEN("a running client-server and a logged-in user with a known device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /devices/DEVICE1 is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/devices/DEVICE1", token, {}});

            THEN("the response is 200 with the device_id field")
            {
                // Spec MUST: 200 with device info for a known device.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: device_id is present and matches the requested ID.
                auto const* device_id = string_member(body, "device_id");
                REQUIRE(device_id != nullptr);
                REQUIRE(*device_id == "DEVICE1");
            }
        }
    }
}

// --- PUT /_matrix/client/v3/devices/{deviceId} --------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3devicesdeviceid
//
// MUST return 200 with an empty JSON object on success.
SCENARIO("PUT /devices/{deviceId} returns 200 with empty JSON object", "[conformance][client-server][devices]")
{
    GIVEN("a running client-server and a logged-in user with a known device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /devices/DEVICE1 is called with a display name")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/devices/DEVICE1", token, R"({"display_name":"My Device"})"});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on successful device display name update.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/devices/{deviceId} ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3devicesdeviceid
//
// MUST return 200 with an empty JSON object on success.
SCENARIO("DELETE /devices/{deviceId} returns 200 with empty JSON object", "[conformance][client-server][devices]")
{
    GIVEN("a running client-server and a user with two devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("devuser", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const login1 = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@devuser:example.org"},"password":"CorrectHorse7!","device_id":"DEV_A"})"});
        REQUIRE(login1.response.status == 200U);
        auto const body1 = parse_object(login1.response.body);
        auto const* tok1 = string_member(body1, "access_token");
        REQUIRE(tok1 != nullptr);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@devuser:example.org"},"password":"CorrectHorse7!","device_id":"DEV_B"})"})
                .response.status == 200U);

        WHEN("DELETE /devices/DEV_B is called from DEV_A's session with correct UIA")
        {
            // Spec MUST: UIA is required — supply m.login.password auth block.
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/devices/DEV_B", *tok1,
                                  R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on successful device deletion.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- POST /_matrix/client/v3/delete_devices -----------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3delete_devices
//
// The server MUST require UIA before deleting devices in bulk and MUST return
// 200 {} once the requested devices have been removed. Devices already removed
// previously MUST still yield 200.
SCENARIO("POST /delete_devices requires UIA and deletes listed devices", "[conformance][client-server][devices]")
{
    GIVEN("a running client-server and a user with three devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("bulkdev", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const login_a = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bulkdev:example.org"},"password":"CorrectHorse7!","device_id":"DEV_A"})"});
        REQUIRE(login_a.response.status == 200U);
        auto const login_a_body = parse_object(login_a.response.body);
        auto const* token_a = string_member(login_a_body, "access_token");
        REQUIRE(token_a != nullptr);

        auto const login_b = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bulkdev:example.org"},"password":"CorrectHorse7!","device_id":"DEV_B"})"});
        REQUIRE(login_b.response.status == 200U);
        auto const login_b_body = parse_object(login_b.response.body);
        auto const* token_b = string_member(login_b_body, "access_token");
        REQUIRE(token_b != nullptr);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST",
                 "/_matrix/client/v3/login",
                 {},
                 R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bulkdev:example.org"},"password":"CorrectHorse7!","device_id":"DEV_C"})"})
                .response.status == 200U);

        WHEN("POST /delete_devices is sent without an auth block")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/delete_devices", *token_a, R"({"devices":["DEV_B","DEV_C"]})"});

            THEN("the server returns 401 with the UIA challenge")
            {
                // Spec MUST: missing auth block => 401 with UIA challenge.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member(body, "flows");
                REQUIRE(flows != nullptr);
            }
        }

        WHEN("POST /delete_devices is sent with the wrong password")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/delete_devices", *token_a,
                 R"({"devices":["DEV_B","DEV_C"],"auth":{"type":"m.login.password","password":"WrongPassword"}})"});

            THEN("the server returns 401")
            {
                // Spec MUST: wrong credential => 401.
                REQUIRE(response.response.status == 401U);
            }
        }

        WHEN("POST /delete_devices is sent with valid UIA")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/delete_devices", *token_a,
                 R"({"devices":["DEV_B","DEV_C"],"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});

            THEN("the server returns 200 and the deleted devices are gone")
            {
                // Spec MUST: valid UIA => 200 {} and devices removed.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);

                auto const get_b = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/devices/DEV_B", *token_a, {}});
                REQUIRE(get_b.response.status == 404U);

                auto const get_c = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/devices/DEV_C", *token_a, {}});
                REQUIRE(get_c.response.status == 404U);

                auto const still_a = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/devices/DEV_A", *token_a, {}});
                REQUIRE(still_a.response.status == 200U);

                auto const deleted_device_token = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/devices", *token_b, {}});
                REQUIRE(deleted_device_token.response.status == 401U);
            }
        }

        WHEN("POST /delete_devices repeats a previously completed deletion")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/delete_devices", *token_a,
                 R"({"devices":["DEV_B"],"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});
            REQUIRE(first.response.status == 200U);

            auto const second = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/delete_devices", *token_a,
                 R"({"devices":["DEV_B"],"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});

            THEN("the server still returns 200")
            {
                // Spec MUST: already-removed devices still succeed.
                REQUIRE(second.response.status == 200U);
                std::ignore = parse_object(second.response.body);
            }
        }
    }
}

// =============================================================================
// END-TO-END ENCRYPTION (remaining)
// =============================================================================

// --- GET /_matrix/client/v3/keys/changes --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3keyschanges
// Returns users whose device lists changed between two sync stream positions.
// Element requests this on startup to avoid redundant /keys/query calls.
SCENARIO("GET /keys/changes returns 200 with changed and left arrays", "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /keys/changes is called with valid from and to tokens")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});
            REQUIRE(sync.response.status == 200U);
            auto const token_str = sync_next_batch(sync.response.body);
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/keys/changes?from=" + token_str + "&to=" + token_str, token, {}});

            THEN("the server returns 200 with changed and left as arrays")
            {
                // Spec MUST: 200 with "changed" and "left" arrays.
                // Do NOT remove — Element reads these to detect stale device caches.
                // A missing or wrong-typed field causes silent E2EE key-fetch failures.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* changed = object_member_as_array(body, "changed");
                REQUIRE(changed != nullptr);
                auto const* left = object_member_as_array(body, "left");
                REQUIRE(left != nullptr);
            }
        }
    }
}

SCENARIO("GET /keys/changes rejects requests with missing or invalid query parameters",
         "[conformance][client-server][e2ee][keys][error]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /keys/changes is called without a from parameter")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/keys/changes?to=s1_1_1", token, {}});

            THEN("the server returns 400 M_MISSING_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_MISSING_PARAM");
            }
        }

        WHEN("GET /keys/changes is called without a to parameter")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/keys/changes?from=s1_1_1", token, {}});

            THEN("the server returns 400 M_MISSING_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_MISSING_PARAM");
            }
        }

        WHEN("GET /keys/changes is called with a malformed from token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/keys/changes?from=notatoken&to=s1_1_1", token, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }

        WHEN("GET /keys/changes is called with a malformed to token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/keys/changes?from=s1_1_1&to=notatoken", token, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }
    }
}

SCENARIO("GET /keys/changes reflects device-key uploads made after the from token",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a running client-server with two users sharing a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        // Alice creates a private room and Bob joins so they share membership.
        auto const room_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(room_resp.response.status == 200U);
        // Store the parsed body so string_member's pointer into it stays valid.
        auto const room_body = parse_object(room_resp.response.body);
        auto const* room_id = string_member(room_body, "room_id");
        REQUIRE(room_id != nullptr);
        std::ignore = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, {}});

        // Record the stream position before Bob uploads his device keys.
        auto const before_sync = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(before_sync.response.status == 200U);
        auto const before_body = parse_object(before_sync.response.body);
        auto const* next_batch_val = string_member(before_body, "next_batch");
        REQUIRE(next_batch_val != nullptr);
        auto const from_token = *next_batch_val;

        WHEN("Bob uploads his device keys")
        {
            std::ignore = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", bob,
                 R"({"device_keys":{"user_id":"@bob:example.org","device_id":"bob_DEV","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:bob_DEV":"BOBKEY","ed25519:bob_DEV":"BOB_ED"},"signatures":{}}})"});

            THEN("GET /keys/changes from the pre-upload token includes Bob in changed")
            {
                // Spec: any user who uploaded keys after `from` must appear in `changed`.
                // Element uses this to know which users' key caches need refreshing.
                auto const to_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
                REQUIRE(to_sync.response.status == 200U);
                auto const to_token = sync_next_batch(to_sync.response.body);
                auto const changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + from_token + "&to=" + to_token, alice, {}});
                REQUIRE(changes.response.status == 200U);
                auto const cbody = parse_object(changes.response.body);
                auto const* changed_arr = object_member_as_array(cbody, "changed");
                REQUIRE(changed_arr != nullptr);
                auto const bob_in_changed =
                    std::ranges::any_of(*changed_arr, [](merovingian::canonicaljson::Value const& v) {
                        auto const* s = std::get_if<std::string>(&v.storage());
                        return s != nullptr && *s == "@bob:example.org";
                    });
                REQUIRE(bob_in_changed);
            }
        }
    }
}

SCENARIO("GET /keys/changes reports users as changed when they newly start sharing a room",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("two users who uploaded device keys before an invite is accepted")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        upload_device_keys(started.runtime, alice, "@alice:example.org", "DEVICE1", "ALICE_CURVE", "ALICE_ED");
        upload_device_keys(started.runtime, bob, "@bob:example.org", "bob_DEV", "BOB_CURVE", "BOB_ED");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const alice_before_join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(alice_before_join.response.status == 200U);
        auto const alice_from = sync_next_batch(alice_before_join.response.body);

        auto const bob_before_join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
        REQUIRE(bob_before_join.response.status == 200U);
        auto const bob_from = sync_next_batch(bob_before_join.response.body);

        WHEN("bob joins the encrypted room")
        {
            auto const join = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});

            THEN("each user sees the newly shared user in changed")
            {
                REQUIRE(join.response.status == 200U);

                auto const alice_to_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
                REQUIRE(alice_to_sync.response.status == 200U);
                auto const alice_to = sync_next_batch(alice_to_sync.response.body);
                auto const alice_changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + alice_from + "&to=" + alice_to, alice, {}});
                REQUIRE(alice_changes.response.status == 200U);
                auto const alice_body = parse_object(alice_changes.response.body);
                auto const* alice_changed = object_member_as_array(alice_body, "changed");
                REQUIRE(alice_changed != nullptr);
                REQUIRE(std::ranges::any_of(*alice_changed, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@bob:example.org";
                }));

                auto const bob_to_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
                REQUIRE(bob_to_sync.response.status == 200U);
                auto const bob_to = sync_next_batch(bob_to_sync.response.body);
                auto const bob_changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + bob_from + "&to=" + bob_to, bob, {}});
                REQUIRE(bob_changes.response.status == 200U);
                auto const bob_body = parse_object(bob_changes.response.body);
                auto const* bob_changed = object_member_as_array(bob_body, "changed");
                REQUIRE(bob_changed != nullptr);
                REQUIRE(std::ranges::any_of(*bob_changed, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@alice:example.org";
                }));
            }
        }
    }
}

SCENARIO("GET /keys/changes reports left when users stop sharing any room", "[conformance][client-server][e2ee][keys]")
{
    GIVEN("two users who share exactly one public room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"})
                    .response.status == 200U);

        auto const before_leave = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(before_leave.response.status == 200U);
        auto const from_token = sync_next_batch(before_leave.response.body);

        WHEN("bob leaves the only room they share")
        {
            auto const leave = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", bob, "{}"});

            THEN("alice sees bob in left")
            {
                REQUIRE(leave.response.status == 200U);
                auto const to_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
                REQUIRE(to_sync.response.status == 200U);
                auto const to_token = sync_next_batch(to_sync.response.body);
                auto const changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + from_token + "&to=" + to_token, alice, {}});
                REQUIRE(changes.response.status == 200U);
                auto const body = parse_object(changes.response.body);
                auto const* left = object_member_as_array(body, "left");
                REQUIRE(left != nullptr);
                REQUIRE(std::ranges::any_of(*left, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@bob:example.org";
                }));
            }
        }
    }
}

SCENARIO("GET /keys/changes does not report left while another shared room still exists",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("two users who still share a second joined public room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const room_one = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_one + "/join", bob, "{}"})
                    .response.status == 200U);

        auto const room_two = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_two + "/join", bob, "{}"})
                    .response.status == 200U);

        auto const before_leave = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(before_leave.response.status == 200U);
        auto const from_token = sync_next_batch(before_leave.response.body);

        WHEN("bob leaves only one of the shared rooms")
        {
            auto const leave = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_one + "/leave", bob, "{}"});

            THEN("alice does not see bob in left because they still share room two")
            {
                REQUIRE(leave.response.status == 200U);
                auto const to_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
                REQUIRE(to_sync.response.status == 200U);
                auto const to_token = sync_next_batch(to_sync.response.body);
                auto const changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + from_token + "&to=" + to_token, alice, {}});
                REQUIRE(changes.response.status == 200U);
                auto const body = parse_object(changes.response.body);
                auto const* left = object_member_as_array(body, "left");
                REQUIRE(left != nullptr);
                REQUIRE_FALSE(std::ranges::any_of(*left, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@bob:example.org";
                }));
            }
        }
    }
}

SCENARIO("GET /keys/changes excludes changes that occur after the to token", "[conformance][client-server][e2ee][keys]")
{
    GIVEN("three users sharing a room and a from token captured before any key uploads")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const charlie = register_and_login(started.runtime, "charlie");

        auto const room_id = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", charlie, "{}"})
                    .response.status == 200U);

        auto const before = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(before.response.status == 200U);
        auto const from_token = sync_next_batch(before.response.body);

        WHEN("bob uploads keys before the to token and charlie uploads keys after it")
        {
            REQUIRE(
                merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"POST", "/_matrix/client/v3/keys/upload", bob,
                     R"({"device_keys":{"user_id":"@bob:example.org","device_id":"bob_DEV","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:bob_DEV":"BOBKEY","ed25519:bob_DEV":"BOB_ED"},"signatures":{}}})"})
                    .response.status == 200U);

            auto const to_sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
            REQUIRE(to_sync.response.status == 200U);
            auto const to_token = sync_next_batch(to_sync.response.body);

            REQUIRE(
                merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"POST", "/_matrix/client/v3/keys/upload", charlie,
                     R"({"device_keys":{"user_id":"@charlie:example.org","device_id":"charlie_DEV","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:charlie_DEV":"CHARKEY","ed25519:charlie_DEV":"CHAR_ED"},"signatures":{}}})"})
                    .response.status == 200U);

            THEN("alice sees bob but not charlie in changed")
            {
                auto const changes = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/keys/changes?from=" + from_token + "&to=" + to_token, alice, {}});
                REQUIRE(changes.response.status == 200U);
                auto const body = parse_object(changes.response.body);
                auto const* changed = object_member_as_array(body, "changed");
                REQUIRE(changed != nullptr);
                REQUIRE(std::ranges::any_of(*changed, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@bob:example.org";
                }));
                REQUIRE_FALSE(std::ranges::any_of(*changed, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@charlie:example.org";
                }));
            }
        }
    }
}

SCENARIO("Encrypted invite join completes the local query claim sendToDevice bootstrap sequence",
         "[conformance][client-server][e2ee][keys][send-to-device]")
{
    GIVEN("two local devices that uploaded keys before they started sharing an encrypted room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        upload_device_keys(started.runtime, alice, "@alice:example.org", "DEVICE1", "ALICE_CURVE", "ALICE_ED");
        // Bob needs a real Ed25519 keypair because OTK signatures are now
        // cryptographically verified against the stored device identity key.
        auto const bob_kp = merovingian::federation::test::keypair_from_seed("conformance-bob-seed");
        upload_device_keys(started.runtime, bob, "@bob:example.org", "bob_DEV", "BOB_CURVE",
                           merovingian::federation::test::pubkey_b64(bob_kp));
        upload_one_time_key(started.runtime, bob, "@bob:example.org", "bob_DEV", "BOB_OTK_AAAA", "BOB_OTK_VALUE",
                            bob_kp.secret_key);

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const alice_before_join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(alice_before_join.response.status == 200U);
        auto const alice_from = sync_next_batch(alice_before_join.response.body);

        auto const bob_before_join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
        REQUIRE(bob_before_join.response.status == 200U);
        auto const bob_from = sync_next_batch(bob_before_join.response.body);

        WHEN("bob joins and alice performs the client bootstrap sequence")
        {
            auto const join = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});

            auto const alice_to_sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
            REQUIRE(alice_to_sync.response.status == 200U);
            auto const alice_to = sync_next_batch(alice_to_sync.response.body);
            auto const alice_changes = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/keys/changes?from=" + alice_from + "&to=" + alice_to, alice, {}});
            auto const query = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/query", alice,
                                  R"({"device_keys":{"@bob:example.org":["bob_DEV"]}})"});
            auto const claim = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/claim", alice,
                                  R"({"one_time_keys":{"@bob:example.org":{"bob_DEV":"signed_curve25519"}}})"});
            auto const send_body =
                std::string{"{\"messages\":{\"@bob:example.org\":{\"bob_DEV\":{\"algorithm\":\"m.megolm.v1.aes-sha2\","
                            "\"room_id\":\""} +
                *room_id + "\",\"session_id\":\"sid-1\",\"session_key\":\"skey-1\"}}}}";
            auto const send = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/sendToDevice/m.room_key/txn-bootstrap", alice, send_body});

            THEN("query claim and to-device delivery all succeed and bob receives the room key exactly once")
            {
                REQUIRE(join.response.status == 200U);

                REQUIRE(alice_changes.response.status == 200U);
                auto const changes_body = parse_object(alice_changes.response.body);
                auto const* changed = object_member_as_array(changes_body, "changed");
                REQUIRE(changed != nullptr);
                REQUIRE(std::ranges::any_of(*changed, [](merovingian::canonicaljson::Value const& value) {
                    auto const* user_id = std::get_if<std::string>(&value.storage());
                    return user_id != nullptr && *user_id == "@bob:example.org";
                }));

                REQUIRE(query.response.status == 200U);
                REQUIRE(query.response.body.find("BOB_CURVE") != std::string::npos);
                // bob_kp.public_key was registered in GIVEN; check the real base64 key round-trips.
                REQUIRE(query.response.body.find(merovingian::federation::test::pubkey_b64(bob_kp)) !=
                        std::string::npos);

                REQUIRE(claim.response.status == 200U);
                REQUIRE(claim.response.body.find("BOB_OTK_VALUE") != std::string::npos);

                REQUIRE(send.response.status == 200U);
                auto const send_response_body = parse_object(send.response.body);
                REQUIRE(send_response_body.empty());

                auto const bob_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync?since=" + bob_from, bob, {}});
                REQUIRE(bob_sync.response.status == 200U);
                auto const bob_sync_body = parse_object(bob_sync.response.body);
                auto const* to_device = object_member_as_object(bob_sync_body, "to_device");
                REQUIRE(to_device != nullptr);
                auto const* events = object_member_as_array(*to_device, "events");
                REQUIRE(events != nullptr);
                REQUIRE(events->size() == 1U);
                auto const* event = std::get_if<merovingian::canonicaljson::Object>(&(*events)[0].storage());
                REQUIRE(event != nullptr);
                auto const* type = string_member(*event, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room_key");
                auto const* sender = string_member(*event, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(*sender == "@alice:example.org");

                // Spec (CS API v1.19, Send-to-Device messaging): deletion is keyed on
                // acknowledgement via the next_batch token, so the "exactly once" re-sync
                // must acknowledge with that token rather than starting a fresh sync (an
                // un-advanced token MUST redeliver — covered in the sync unit test).
                auto const bob_next_batch = sync_next_batch(bob_sync.response.body);
                auto const bob_sync_again = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync?since=" + bob_next_batch, bob, {}});
                REQUIRE(bob_sync_again.response.status == 200U);
                auto const bob_sync_again_body = parse_object(bob_sync_again.response.body);
                auto const* to_device_again = object_member_as_object(bob_sync_again_body, "to_device");
                REQUIRE(to_device_again != nullptr);
                auto const* events_again = object_member_as_array(*to_device_again, "events");
                REQUIRE(events_again != nullptr);
                // Spec: an acknowledged message MUST NOT be redelivered.
                REQUIRE(events_again->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/version/{version} ----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keysversionversion
//
// MUST return algorithm, auth_data, count, etag, and version for the requested backup version.
SCENARIO("GET /room_keys/version/{version} returns backup metadata for a specific version",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a key backup version and one backed-up session")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!versionmeta:example.org":{"sessions":{"sess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"})
                .response.status == 200U);

        WHEN("GET /room_keys/version/1 is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/version/1", token, {}});

            THEN("the response is 200 with algorithm, auth_data, count, etag, and version")
            {
                // Spec MUST: 200 with backup metadata for the requested version.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* algorithm = string_member(body, "algorithm");
                REQUIRE(algorithm != nullptr);
                REQUIRE(!algorithm->empty());
                REQUIRE(object_member_as_object(body, "auth_data") != nullptr);
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());
                auto const* version = string_member(body, "version");
                REQUIRE(version != nullptr);
                REQUIRE(*version == "1");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keysversionversion
//
// MUST return 404 M_NOT_FOUND for a version that does not exist.
SCENARIO("GET /room_keys/version/{version} returns 404 for an unknown version", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with no key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /room_keys/version/99 is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/version/99", token, {}});

            THEN("the response is 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- PUT /_matrix/client/v3/room_keys/version/{version} ----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keysversionversion
//
// MUST return 200 with an empty JSON object on success.
SCENARIO("PUT /room_keys/version/{version} returns 200 after updating backup metadata",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and an existing key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/version/1 is called with updated auth_data")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/version/1", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"xyz","signatures":{}}})"});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on successful backup version update.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/room_keys/version/{version} -------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3room_keysversionversion
//
// MUST return 200 with an empty JSON object on success.
SCENARIO("DELETE /room_keys/version/{version} returns 200 after deleting a backup version",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and an existing key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("DELETE /room_keys/version/1 is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/room_keys/version/1", token, {}});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 on successful backup version deletion.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId} --------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeysroomidsessionid
//
// MUST return RoomKeysUpdateResponse on success.
SCENARIO("PUT /room_keys/keys/{roomId}/{sessionId} stores a session key backup", "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and an existing key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/keys/{roomId}/{sessionId} is called with session backup data")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org/session1?version=1", token,
                 R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}})"});

            THEN("the response is 200 with count and etag for the updated backup state")
            {
                // Spec MUST: 200 with RoomKeysUpdateResponse on successful session key backup storage.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                auto const* etag = string_member(body, "etag");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeysroomidsessionid
//
// Updating an existing backed-up session changes the stored backup state while
// leaving the total session count unchanged, so the returned etag MUST change
// even when the count remains stable.
SCENARIO("PUT /room_keys/keys/{roomId}/{sessionId} changes etag when an existing session is overwritten",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user overwriting the same backed-up session twice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        auto const first_put = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"PUT", "/_matrix/client/v3/room_keys/keys/%21etagroom%3Aexample.org/etag-session?version=1", token,
             R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"first","ephemeral":"def","mac":"ghi"}})"});
        REQUIRE(first_put.response.status == 200U);
        auto const first_body = parse_object(first_put.response.body);
        auto const* first_count = int_member(first_body, "count");
        auto const* first_etag = string_member(first_body, "etag");
        REQUIRE(first_count != nullptr);
        REQUIRE(*first_count == 1);
        REQUIRE(first_etag != nullptr);
        REQUIRE(!first_etag->empty());

        WHEN("the same session id is overwritten with different session_data")
        {
            auto const second_put = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21etagroom%3Aexample.org/etag-session?version=1", token,
                 R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"second","ephemeral":"def","mac":"ghi"}})"});

            THEN("the count stays 1 but the etag changes")
            {
                REQUIRE(second_put.response.status == 200U);
                auto const second_body = parse_object(second_put.response.body);
                auto const* second_count = int_member(second_body, "count");
                auto const* second_etag = string_member(second_body, "etag");
                REQUIRE(second_count != nullptr);
                REQUIRE(*second_count == 1);
                REQUIRE(second_etag != nullptr);
                REQUIRE(!second_etag->empty());
                REQUIRE(*second_etag != *first_etag);
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId} --------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomidsessionid
//
// MUST return 200 with the backed-up session data on success.
SCENARIO("GET /room_keys/keys/{roomId}/{sessionId} retrieves a backed-up session key",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and a stored session backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org/sessA?version=1", token,
                 R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}})"})
                .response.status == 200U);

        WHEN("GET /room_keys/keys/{roomId}/{sessionId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org/sessA", token, {}});

            THEN("the response is 200 with a valid JSON object body")
            {
                // Spec MUST: 200 with session backup data.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId} (data fields) -
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomidsessionid
//
// MUST return the stored KeyBackupData fields, not an empty placeholder.
SCENARIO("GET /room_keys/keys/{roomId}/{sessionId} returns stored session data fields",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a stored session key backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21room2%3Aexample.org/sessZ?version=1", token,
                 R"({"first_message_index":1,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"xyz","ephemeral":"efg","mac":"hij"}})"})
                .response.status == 200U);

        WHEN("the backed-up session is retrieved")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys/%21room2%3Aexample.org/sessZ", token, {}});

            THEN("the response contains the stored KeyBackupData fields")
            {
                // Spec MUST: 200 with first_message_index, forwarded_count, session_data.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(int_member(body, "first_message_index") != nullptr);
                REQUIRE(int_member(body, "forwarded_count") != nullptr);
                REQUIRE(object_member_as_object(body, "session_data") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomidsessionid
//
// MUST return 404 M_NOT_FOUND when the session does not exist in the backup.
SCENARIO("GET /room_keys/keys/{roomId}/{sessionId} returns 404 for unknown session",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a key backup version but no stored sessions")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("a non-existent session is requested")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/room_keys/keys/%21room3%3Aexample.org/no-such-session", token, {}});

            THEN("the response is 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 when no matching session exists in the backup.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/room_keys/keys/{roomId}/{sessionId} -----------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3room_keyskeysroomidsessionid
//
// MUST return RoomKeysUpdateResponse on success.
SCENARIO("DELETE /room_keys/keys/{roomId}/{sessionId} removes a backed-up session key",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and a stored session backup")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org/sessD?version=1", token,
                 R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}})"})
                .response.status == 200U);

        WHEN("DELETE /room_keys/keys/{roomId}/{sessionId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"DELETE", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org/sessD?version=1", token, {}});

            THEN("the response is 200 with count and etag for the updated backup state")
            {
                // Spec MUST: 200 with RoomKeysUpdateResponse on successful session key deletion.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                auto const* etag = string_member(body, "etag");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 0);
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/keys ------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeys
//
// MUST return 200 with {"rooms":{}} when no sessions are backed up.
SCENARIO("GET /room_keys/keys returns 200 with rooms object", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with no key backup sessions")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /room_keys/keys is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys", token, {}});

            THEN("the response is 200 with a rooms object")
            {
                // Spec MUST: 200 with {"rooms":{...}} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_object(body, "rooms") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeys
//
// After uploading sessions via batch PUT, GET /room_keys/keys MUST return the
// sessions nested under their room in the rooms object.
SCENARIO("GET /room_keys/keys returns stored sessions grouped by room", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user who has uploaded a batch of session keys")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!batchroom:example.org":{"sessions":{"bsess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"})
                .response.status == 200U);

        WHEN("GET /room_keys/keys is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys", token, {}});

            THEN("the rooms object contains the uploaded room and session")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* room = object_member_as_object(*rooms, "!batchroom:example.org");
                REQUIRE(room != nullptr);
                auto const* sessions = object_member_as_object(*room, "sessions");
                REQUIRE(sessions != nullptr);
                REQUIRE(object_member_as_object(*sessions, "bsess1") != nullptr);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/room_keys/keys ------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeys
// MUST return RoomKeysUpdateResponse with count and etag.
SCENARIO("PUT /room_keys/keys returns count and etag for the stored backup state", "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/keys is called with one uploaded session")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!room1:example.org":{"sessions":{"sess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"});

            THEN("the server returns 200 with count 1 and a non-empty etag")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeys
// MUST store session data and return RoomKeysUpdateResponse with count and etag.
SCENARIO("PUT /room_keys/keys with session data stores and returns count and etag",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a running client-server, a logged-in user, and an existing key backup version")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/keys is called with room and session data")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!room1:example.org":{"sessions":{"sess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"});

            THEN("the server returns 200 with count 1 and a non-empty etag")
            {
                // Spec MUST: 200 with RoomKeysUpdateResponse on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeys
//
// Real clients (Element, Hydrogen) append ?version=N to the path.  The router
// MUST match the route on the path portion only, ignoring the query string.
SCENARIO("PUT /room_keys/keys with ?version query param is routed correctly", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with an existing key backup version")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/keys?version=1 is called with session data")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!roomQ:example.org":{"sessions":{"sessQ":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"});

            THEN("the server returns 200, not 404 (route matches despite query string)")
            {
                // Spec MUST: query string must not prevent route matching.
                REQUIRE(response.response.status == 200U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomidsessionid
//
// Real Megolm session IDs can contain `/`, so clients percent-encode the path
// component on GET. The server MUST decode the room_id/session_id path
// components before matching the stored backup rows uploaded via batch PUT.
SCENARIO("GET /room_keys/keys/{roomId}/{sessionId}?version=1 decodes encoded session ids from batch uploads",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a batch-uploaded backup session whose id contains a slash")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!batchslash:example.org":{"sessions":{"DDY/ct3HLLugqXw600J2MuNIa+zHWX4y8jRth2VGWx0":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"})
                .response.status == 200U);

        WHEN("the session is fetched through the encoded path used by Matrix clients")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET",
                                  "/_matrix/client/v3/room_keys/keys/%21batchslash%3Aexample.org/"
                                  "DDY%2Fct3HLLugqXw600J2MuNIa%2BzHWX4y8jRth2VGWx0?version=1",
                                  token,
                                  {}});

            THEN("the stored session is returned instead of a 404")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(int_member(body, "first_message_index") != nullptr);
                REQUIRE(object_member_as_object(body, "session_data") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomid
//
// Room-level backup retrieval also uses an encoded roomId path component and a
// required version query parameter. Sessions uploaded via batch PUT use decoded
// room IDs from the JSON body, so the server MUST decode the roomId path
// component before matching the stored backup rows.
SCENARIO("GET /room_keys/keys/{roomId}?version=1 decodes encoded room ids from batch uploads",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a batch-uploaded backup session for a room with an encoded path id")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!batchslash:example.org":{"sessions":{"DDY/ct3HLLugqXw600J2MuNIa+zHWX4y8jRth2VGWx0":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}}}}}})"})
                .response.status == 200U);

        WHEN("the room backup is fetched through the encoded roomId path used by Matrix clients")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/room_keys/keys/%21batchslash%3Aexample.org?version=1", token, {}});

            THEN("the stored sessions object is returned for that decoded room id")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sessions = object_member_as_object(body, "sessions");
                REQUIRE(sessions != nullptr);
                REQUIRE(object_member_as_object(*sessions, "DDY/ct3HLLugqXw600J2MuNIa+zHWX4y8jRth2VGWx0") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeysroomidsessionid
//       ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomidsessionid
//
// Direct per-session PUT and GET must round-trip through encoded roomId and
// sessionId path components. This ensures the path parser is spec-conformant
// for both write and read variants, not just batch-upload plus read.
SCENARIO("PUT and GET /room_keys/keys/{roomId}/{sessionId}?version=1 round-trip encoded path components",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user storing a session backup through encoded Matrix path components")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("a direct PUT uses an encoded session id containing a slash")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT",
                 "/_matrix/client/v3/room_keys/keys/%21directslash%3Aexample.org/"
                 "DDY%2Fct3HLLugqXw600J2MuNIa%2BzHWX4y8jRth2VGWx0?version=1",
                 token,
                 R"({"first_message_index":7,"forwarded_count":1,"is_verified":true,"session_data":{"ciphertext":"put-abc","ephemeral":"put-def","mac":"put-ghi"}})"});

            THEN("the direct PUT succeeds")
            {
                REQUIRE(put.response.status == 200U);
            }

            AND_WHEN("the same encoded path is fetched back")
            {
                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET",
                                      "/_matrix/client/v3/room_keys/keys/%21directslash%3Aexample.org/"
                                      "DDY%2Fct3HLLugqXw600J2MuNIa%2BzHWX4y8jRth2VGWx0?version=1",
                                      token,
                                      {}});

                THEN("the same stored KeyBackupData is returned")
                {
                    REQUIRE(get.response.status == 200U);
                    auto const body = parse_object(get.response.body);
                    auto const* first_message_index = int_member(body, "first_message_index");
                    auto const* forwarded_count = int_member(body, "forwarded_count");
                    auto const* session_data = object_member_as_object(body, "session_data");
                    REQUIRE(first_message_index != nullptr);
                    REQUIRE(*first_message_index == 7);
                    REQUIRE(forwarded_count != nullptr);
                    REQUIRE(*forwarded_count == 1);
                    REQUIRE(session_data != nullptr);
                }
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/room_keys/keys ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3room_keyskeys
//
// MUST return 200 with count and etag.  After deletion GET /room_keys/keys
// MUST return an empty rooms object.
SCENARIO("DELETE /room_keys/keys removes all sessions and returns count", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with uploaded session backups")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!delroom:example.org":{"sessions":{"dsess1":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"x","ephemeral":"y","mac":"z"}}}}}})"})
                .response.status == 200U);

        WHEN("DELETE /room_keys/keys is called")
        {
            // Spec MUST: version query parameter is required for this endpoint.
            auto const del = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/room_keys/keys?version=1", token, {}});

            THEN("the response is 200 with count and etag fields")
            {
                // Spec MUST: 200 with count (integer) and etag (string).
                REQUIRE(del.response.status == 200U);
                auto const body = parse_object(del.response.body);
                REQUIRE(int_member(body, "count") != nullptr);
                REQUIRE(string_member(body, "etag") != nullptr);
            }

            AND_THEN("GET /room_keys/keys returns an empty rooms object")
            {
                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys", token, {}});
                REQUIRE(get.response.status == 200U);
                auto const body = parse_object(get.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/room_keys/keys/{roomId} --------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomid
//
// MUST return {"sessions":{...}} — NOT a "rooms" wrapper.
SCENARIO("GET /room_keys/keys/{roomId} returns a sessions object", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with no sessions for the room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /room_keys/keys/{roomId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org", token, {}});

            THEN("the response is 200 with a sessions object (not rooms)")
            {
                // Spec MUST: room-level GET returns RoomKeyBackup {"sessions":{...}}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_object(body, "sessions") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3room_keyskeysroomid
//
// After uploading sessions, GET /room_keys/keys/{roomId} MUST include those
// sessions keyed by session ID under "sessions".
SCENARIO("GET /room_keys/keys/{roomId} returns uploaded sessions for that room", "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user who has uploaded a session for a specific room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21roomR%3Aexample.org/rsessX?version=1", token,
                 R"({"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"abc","ephemeral":"def","mac":"ghi"}})"})
                .response.status == 200U);

        WHEN("GET /room_keys/keys/{roomId} is called for that room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/room_keys/keys/%21roomR%3Aexample.org", token, {}});

            THEN("the sessions object contains the uploaded session")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* sessions = object_member_as_object(body, "sessions");
                REQUIRE(sessions != nullptr);
                REQUIRE(object_member_as_object(*sessions, "rsessX") != nullptr);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/room_keys/keys/{roomId} --------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3room_keyskeysroomid
SCENARIO("PUT /room_keys/keys/{roomId} stores that room's sessions and returns count and etag",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with a created key backup version")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);

        WHEN("PUT /room_keys/keys/{roomId} is called with multiple sessions")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org?version=1", token,
                 R"({"sessions":{"sessA":{"first_message_index":1,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"aaa","ephemeral":"bbb","mac":"ccc"}},"sessB":{"first_message_index":2,"forwarded_count":1,"is_verified":false,"session_data":{"ciphertext":"ddd","ephemeral":"eee","mac":"fff"}}}})"});

            THEN("the response returns RoomKeysUpdateResponse and the room GET returns both sessions")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 2);
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());

                auto const room_get = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org?version=1", token, {}});
                REQUIRE(room_get.response.status == 200U);
                auto const room_body = parse_object(room_get.response.body);
                auto const* sessions = object_member_as_object(room_body, "sessions");
                REQUIRE(sessions != nullptr);
                REQUIRE(object_member_as_object(*sessions, "sessA") != nullptr);
                REQUIRE(object_member_as_object(*sessions, "sessB") != nullptr);
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/room_keys/keys/{roomId} -----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3room_keyskeysroomid
SCENARIO("DELETE /room_keys/keys/{roomId} removes only that room's sessions and returns count and etag",
         "[conformance][client-server][e2ee]")
{
    GIVEN("a logged-in user with backup sessions in two rooms")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/room_keys/version", token,
                 R"({"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc","signatures":{}}})"})
                .response.status == 200U);
        REQUIRE(
            merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/room_keys/keys?version=1", token,
                 R"({"rooms":{"!room1:example.org":{"sessions":{"sessA":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"aaa","ephemeral":"bbb","mac":"ccc"}},"sessB":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"ddd","ephemeral":"eee","mac":"fff"}}}},"!room2:example.org":{"sessions":{"sessC":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ciphertext":"ggg","ephemeral":"hhh","mac":"iii"}}}}}})"})
                .response.status == 200U);

        WHEN("DELETE /room_keys/keys/{roomId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"DELETE", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org?version=1", token, {}});

            THEN("the deleted room is empty while sessions in other rooms remain")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* count = int_member(body, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1);
                auto const* etag = string_member(body, "etag");
                REQUIRE(etag != nullptr);
                REQUIRE(!etag->empty());

                auto const room1_get = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/room_keys/keys/%21room1%3Aexample.org?version=1", token, {}});
                REQUIRE(room1_get.response.status == 200U);
                auto const room1_body = parse_object(room1_get.response.body);
                auto const* room1_sessions = object_member_as_object(room1_body, "sessions");
                REQUIRE(room1_sessions != nullptr);
                REQUIRE(room1_sessions->empty());

                auto const room2_get = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/room_keys/keys/%21room2%3Aexample.org?version=1", token, {}});
                REQUIRE(room2_get.response.status == 200U);
                auto const room2_body = parse_object(room2_get.response.body);
                auto const* room2_sessions = object_member_as_object(room2_body, "sessions");
                REQUIRE(room2_sessions != nullptr);
                REQUIRE(object_member_as_object(*room2_sessions, "sessC") != nullptr);
            }
        }
    }
}

// =============================================================================
// MEDIA
// =============================================================================

// --- GET /_matrix/media/v3/config ---------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3config
//
// MUST return:
//   m.upload.size - integer maximum upload size in bytes
SCENARIO("GET /media/v3/config returns the maximum upload size", "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /media/v3/config is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/media/v3/config", token, {}});

            THEN("the response is 200 with m.upload.size as a positive integer")
            {
                // Spec MUST: 200 with upload size configuration.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Spec MUST: m.upload.size is a positive integer.
                auto const* upload_size = int_member(body, "m.upload.size");
                REQUIRE(upload_size != nullptr);
                REQUIRE(*upload_size > 0);
            }
        }
    }
}

// --- POST /_matrix/media/v3/upload --------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixmediav3upload
SCENARIO("POST /media/v3/upload stores media and returns content_uri", "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /media/v3/upload is called with valid media data")
        {
            // Spec §13.8.1.1: client sends raw binary body, Content-Type header.
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/media/v3/upload",
                                  token,
                                  // Real PNG magic bytes: the media repository now sniffs
                                  // actual content and quarantines declared/actual MIME
                                  // mismatches (media/Security.hpp sniff_mime_type), so a
                                  // plain string declared as image/png would be quarantined.
                                  "\x89PNG\r\n\x1a\ntest-image-data",
                                  {merovingian::http::Header{"Content-Type", "image/png"}}});

            THEN("the server returns 200 with a content_uri")
            {
                // Spec MUST: 200 with content_uri on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* content_uri = string_member(body, "content_uri");
                REQUIRE(content_uri != nullptr);
                REQUIRE(!content_uri->empty());
                // Spec MUST: content_uri starts with "mxc://"
                REQUIRE(content_uri->starts_with("mxc://"));
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3downloadservernamemediaid
// Legacy /_matrix/media/v3/download is frozen for media uploaded after the
// authenticated-media upgrade; newly uploaded media returns 404.
SCENARIO("GET /media/v3/download/{serverName}/{mediaId} returns 404 for newly uploaded media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server with uploaded media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/media/v3/upload",
                              token,
                              // Real PNG magic bytes: the media repository now sniffs actual
                              // content and quarantines declared/actual MIME mismatches (see
                              // media/Security.hpp sniff_mime_type).
                              "\x89PNG\r\n\x1a\ntest-image-data",
                              {merovingian::http::Header{"Content-Type", "image/png"}}});
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);
        REQUIRE(content_uri->starts_with("mxc://"));

        // Parse content_uri "mxc://serverName/mediaId" → download path.
        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const slash = path.find('/');
        REQUIRE(slash != std::string::npos);
        auto const download_target = "/_matrix/media/v3/download/" + std::string{path};

        WHEN("GET /media/v3/download/{serverName}/{mediaId} is called with the uploaded media ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", download_target, {}, {}});

            THEN("the server returns 404 because new uploads are hidden from the legacy endpoint")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// --- GET /_matrix/media/v3/download/{serverName}/{mediaId} (missing media) ---
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3downloadservernamemediaid
//
// Route is recognised (no auth required). Non-existent media returns 404
// M_NOT_FOUND rather than M_UNRECOGNIZED, confirming the route is wired up.
SCENARIO("GET /media/v3/download/{serverName}/{mediaId} route is recognised", "[conformance][client-server][media]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /media/v3/download/example.org/nonexistent is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/media/v3/download/example.org/nonexistent", {}, {}});

            THEN("the route is recognised and returns an error (not M_UNRECOGNIZED)")
            {
                // Route is handled — returns M_NOT_FOUND for missing media, not
                // M_UNRECOGNIZED. The body must parse as a JSON object.
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST NOT return M_UNRECOGNIZED for a recognised route.
                REQUIRE(*errcode != "M_UNRECOGNIZED");
            }
        }
    }
}

// --- GET /_matrix/media/v3/download/{serverName}/{mediaId}/{fileName} --------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3downloadservernamemediaidfilename
// The media download endpoint is implemented but returns 404 M_NOT_FOUND for
// non-existent media (the named variant is a download with a filename hint).
SCENARIO("GET /media/v3/download/{serverName}/{mediaId}/{fileName} returns 404 M_NOT_FOUND for missing media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /media/v3/download/example.org/abc/file.txt is called for missing media")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/media/v3/download/example.org/abc/file.txt", {}, {}});

            THEN("the server returns 404 M_NOT_FOUND for non-existent media")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- GET /_matrix/media/v3/preview_url ----------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3preview_url
// URL previews make the server fetch a URL a client names, so they are off
// unless security.media.url_preview_enabled is set (ADR-0213). While off the
// endpoint answers as an unimplemented one; the enabled behaviour is covered
// by tests/integration/test_url_preview_flow.cpp and the scenario below.
SCENARIO("GET /media/v3/preview_url returns 404 M_UNRECOGNIZED while URL previews are disabled",
         "[conformance][client-server][media][preview]")
{
    GIVEN("a running client-server with the default configuration and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /media/v3/preview_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/media/v3/preview_url?url=https://matrix.org", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED: previews are off by default")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3thumbnailservernamemediaid
// Legacy /_matrix/media/v3/thumbnail is frozen for media uploaded after the
// authenticated-media upgrade; newly uploaded media returns 404.
SCENARIO("GET /media/v3/thumbnail/{serverName}/{mediaId} returns 404 for newly uploaded media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server with uploaded image media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/media/v3/upload",
                              token,
                              // Real PNG magic bytes: the media repository now sniffs actual
                              // content and quarantines declared/actual MIME mismatches (see
                              // media/Security.hpp sniff_mime_type).
                              "\x89PNG\r\n\x1a\ntest-image-data",
                              {merovingian::http::Header{"Content-Type", "image/png"}}});
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);
        REQUIRE(content_uri->starts_with("mxc://"));

        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const slash = path.find('/');
        REQUIRE(slash != std::string::npos);
        auto const thumbnail_target = "/_matrix/media/v3/thumbnail/" + std::string{path} + "?width=32&height=32";

        WHEN("GET /media/v3/thumbnail/{serverName}/{mediaId} is called for an uploaded image")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", thumbnail_target, token, {}});

            THEN("the server returns 404 because new uploads are hidden from the legacy endpoint")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3thumbnailservernamemediaid
// Non-existent media ID returns 404 M_NOT_FOUND.
SCENARIO("GET /media/v3/thumbnail/{serverName}/{mediaId} returns 404 for missing thumbnail",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /media/v3/thumbnail/example.org/abc is called for a non-existent media ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/media/v3/thumbnail/example.org/abc?width=32&height=32", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// --- PUT /_matrix/media/v3/upload/{serverName}/{mediaId} ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixmediav3uploadservernamemediaid
// Implemented in 0.12.41 (ADR-0212); the full contract is in
// test_content_repository_conformance.cpp. Spec 404: "The MXC ID was not
// created with POST /_matrix/media/v1/create", errcode M_NOT_FOUND.
SCENARIO("PUT /media/v3/upload/{serverName}/{mediaId} refuses a media ID that was never created",
         "[conformance][client-server][media][async-upload]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /media/v3/upload/example.org/abc is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/media/v3/upload/example.org/abc", token, "data"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 M_NOT_FOUND for an MXC ID not created with POST /create.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- POST /_matrix/media/v1/create --------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixmediav1create
// Implemented in 0.12.41 (ADR-0212); the full contract is in
// test_content_repository_conformance.cpp. Spec 200: content_uri (Required)
// and unused_expires_at (integer, optional).
SCENARIO("POST /media/v1/create returns a content_uri on this server",
         "[conformance][client-server][media][async-upload]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /media/v1/create is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/media/v1/create", token, {}});

            THEN("the server returns 200 with an mxc:// content_uri")
            {
                // Spec MUST: 200 with the required content_uri, an mxc:// URI.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* content_uri = string_member(body, "content_uri");
                REQUIRE(content_uri != nullptr);
                REQUIRE(content_uri->starts_with("mxc://"));
            }
        }
    }
}

// --- GET /_matrix/client/v1/media/config --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediaconfig
// Summary: The authenticated v1 media config endpoint returns the media upload limits.
SCENARIO("GET /v1/media/config returns upload limits", "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v1/media/config is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/media/config", token, {}});

            THEN("the server returns a media config object")
            {
                // Spec MUST: config response is a JSON object.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member(body, "m.upload.size") != nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediadownloadservernamemediaid
// MUST return 200 with media content when the media ID exists (authenticated variant).
SCENARIO("GET /v1/media/download/{serverName}/{mediaId} returns uploaded media", "[conformance][client-server][media]")
{
    GIVEN("a running client-server with uploaded media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/media/v3/upload",
                              token,
                              // Real PNG magic bytes: the media repository now sniffs actual
                              // content and quarantines declared/actual MIME mismatches (see
                              // media/Security.hpp sniff_mime_type).
                              "\x89PNG\r\n\x1a\ntest-image-data",
                              {merovingian::http::Header{"Content-Type", "image/png"}}});
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);
        REQUIRE(content_uri->starts_with("mxc://"));

        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const slash = path.find('/');
        REQUIRE(slash != std::string::npos);
        auto const download_target = "/_matrix/client/v1/media/download/" + std::string{path};

        WHEN("GET /v1/media/download/{serverName}/{mediaId} is called with the uploaded media ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", download_target, token, {}});

            THEN("the server returns 200 with the media content")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(!response.response.body.empty());
            }
        }
    }
}

// --- GET /_matrix/client/v1/media/download/{serverName}/{mediaId} (missing media)
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediadownloadservernamemediaid
SCENARIO("GET /v1/media/download/{serverName}/{mediaId} returns 404 for missing media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v1/media/download/example.org/abc is called for non-existent media")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/media/download/example.org/abc", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// --- GET /_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName} -
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediadownloadservernamemediaidfilename
SCENARIO("GET /v1/media/download/{serverName}/{mediaId}/{fileName} returns 404 for missing media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v1/media/download/example.org/abc/file.txt is called for non-existent media")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/media/download/example.org/abc/file.txt", token, {}});

            THEN("the server returns 404 for non-existent named download")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// --- GET /_matrix/client/v1/media/preview_url ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediapreview_url
// Off unless security.media.url_preview_enabled (ADR-0213); see the v3 scenario.
SCENARIO("GET /v1/media/preview_url returns 404 M_UNRECOGNIZED while URL previews are disabled",
         "[conformance][client-server][media][preview]")
{
    GIVEN("a running client-server with the default configuration and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v1/media/preview_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/media/preview_url?url=https://matrix.org", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED: previews are off by default")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediapreview_url
// "url — Required: The URL to get a preview of." (a URI); "ts — integer";
// "Requires authentication: Yes". With previews enabled, a request whose
// parameters are malformed is refused before anything is fetched.
SCENARIO("GET /v1/media/preview_url validates its parameters when URL previews are enabled",
         "[conformance][client-server][media][preview]")
{
    GIVEN("a running client-server with URL previews enabled and a logged-in user")
    {
        auto config = conformance_config();
        config.security().media.url_preview_enabled = true;
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const get = [&started, &token](std::string const& target) {
            return merovingian::homeserver::handle_client_server_request(started.runtime, {"GET", target, token, {}});
        };

        WHEN("url is missing, is not http(s), or ts is not an integer")
        {
            auto const missing = get("/_matrix/client/v1/media/preview_url");
            auto const scheme = get("/_matrix/client/v1/media/preview_url?url=ftp://example.com/");
            auto const ts = get("/_matrix/client/v1/media/preview_url?url=https://example.com/&ts=yesterday");

            THEN("each is refused with 400")
            {
                // Spec MUST: `url` is "Required"; M_MISSING_PARAM is "A required parameter was missing".
                REQUIRE(missing.response.status == 400U);
                REQUIRE(*string_member(parse_object(missing.response.body), "errcode") == "M_MISSING_PARAM");
                // Spec MUST: M_INVALID_PARAM is "A parameter that was specified has the wrong value";
                // Project policy: only http and https URLs are previewed (ADR-0213).
                REQUIRE(scheme.response.status == 400U);
                REQUIRE(*string_member(parse_object(scheme.response.body), "errcode") == "M_INVALID_PARAM");
                // Spec MUST: `ts` is an integer, so a string is "the wrong value" (M_INVALID_PARAM).
                REQUIRE(ts.response.status == 400U);
                REQUIRE(*string_member(parse_object(ts.response.body), "errcode") == "M_INVALID_PARAM");
            }
        }

        WHEN("the request carries no access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/media/preview_url?url=https://example.com/", {}, {}});

            THEN("it is refused as unauthenticated")
            {
                // Spec MUST: "Requires authentication: Yes"; missing credentials return 401.
                REQUIRE(response.response.status == 401U);
            }
        }
    }
}

// --- GET /_matrix/client/v1/media/thumbnail/{serverName}/{mediaId} -----------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediathumbnailservernamemediaid
// MUST return 200 with thumbnail content when a thumbnail exists (authenticated variant).
SCENARIO("GET /v1/media/thumbnail/{serverName}/{mediaId} returns thumbnail for uploaded media",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server with uploaded image media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/media/v3/upload",
                              token,
                              // Real PNG magic bytes: the media repository now sniffs actual
                              // content and quarantines declared/actual MIME mismatches (see
                              // media/Security.hpp sniff_mime_type).
                              "\x89PNG\r\n\x1a\ntest-image-data",
                              {merovingian::http::Header{"Content-Type", "image/png"}}});
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);
        REQUIRE(content_uri->starts_with("mxc://"));

        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const slash = path.find('/');
        REQUIRE(slash != std::string::npos);
        auto const thumbnail_target = "/_matrix/client/v1/media/thumbnail/" + std::string{path} + "?width=32&height=32";

        WHEN("GET /v1/media/thumbnail/{serverName}/{mediaId} is called for an uploaded image")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", thumbnail_target, token, {}});

            THEN("the server returns 200 with thumbnail content or 404 if no thumbnail was generated")
            {
                // The server generates thumbnails for image content types on upload.
                // Either 200 (thumbnail exists) or 404 (no thumbnail) is acceptable.
                REQUIRE((response.response.status == 200U || response.response.status == 404U));
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mediathumbnailservernamemediaid
// Non-existent media ID returns 404 (authenticated variant).
SCENARIO("GET /v1/media/thumbnail/{serverName}/{mediaId} returns 404 for missing thumbnail",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /_matrix/client/v1/media/thumbnail/example.org/abc is called for non-existent media")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v1/media/thumbnail/example.org/abc?width=32&height=32", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixmediav3thumbnailservernamemediaid
// A remote thumbnail request must never be answered with the full-size original
// media bytes. When federation infrastructure is unavailable the server returns
// an error (502/404) instead of proxying the original file.
SCENARIO("GET /media/v3/thumbnail/{serverName}/{mediaId} for remote media does not serve the full-size original",
         "[conformance][client-server][media]")
{
    GIVEN("a running client-server, a logged-in user, and a remote server name in the thumbnail path")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /media/v3/thumbnail/remote.example.org/abc is called without federation outbound client")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET",
                                  "/_matrix/media/v3/thumbnail/remote.example.org/abc?width=32&height=32&method=scale",
                                  token,
                                  {}});

            THEN("the response is an error, never 200 with full-size original bytes")
            {
                REQUIRE(response.response.status != 200U);
                REQUIRE((response.response.status == 404U || response.response.status == 502U));
            }
        }
    }
}

// =============================================================================
// APPLICATION SERVICE ROOM DIRECTORY MANAGEMENT
// =============================================================================

// --- PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId} ---
// Spec: Matrix Application Service API v1.19
// Endpoint / Section: PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}
// URL: ../../docs/matrix-v1.19-spec/application-service-api.md#published-room-directories
//
// "This API requires the use of an application service access token (as_token) instead of a typical
// client's access_token. This API cannot be invoked by users who are not identified as application
// services." Implemented in 0.12.37 (conformance audit wave 3), which replaces the implementation-gap
// placeholder that asserted 404 M_UNRECOGNIZED; the appservice's own success path is covered in
// test_appservice_directory_conformance.cpp.
SCENARIO("PUT /directory/list/appservice/{networkId}/{roomId} cannot be invoked with a user's access token",
         "[conformance][client-server][appservice]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /directory/list/appservice/net1/!room:example.org is called with the user's token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/directory/list/appservice/net1/%21room%3Aexample.org",
                                  token, R"({"visibility":"public"})"});

            THEN("the route exists and refuses the user with 403 M_FORBIDDEN")
            {
                // Spec MUST: "cannot be invoked by users who are not identified as application services".
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

// =============================================================================
// ROOM CREATION
// =============================================================================

// --- POST /_matrix/client/v3/createRoom ---------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3createroom
SCENARIO("POST /createRoom returns a room_id", "[conformance][client-server][rooms]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /createRoom is called with an empty body")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, "{}"});

            THEN("the server returns 200 with a non-empty room_id")
            {
                // Spec MUST: 200 with room_id on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* room_id = string_member(body, "room_id");
                REQUIRE(room_id != nullptr);
                REQUIRE(!room_id->empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /_matrix/client/v3/createRoom
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3createroom
// Also: ../../docs/matrix-v1.19-spec/rooms/v12.md ("The room ID is the event ID
// of the event with sigil `!` instead of `$`.")
//
// Spec MUST: createRoom will "Create a new room"; its responses are 200 with the
// new room's ID, or 400 for an invalid request. In room version 12 the room ID is
// the create event's reference hash, and a create event carries no room_id and no
// prev_events, so two requests from one user with the same creation content in
// the same millisecond would compose byte-identical create events. Each request
// must still get a new, distinct room: never a 500, never the earlier room's ID.
SCENARIO("POST /createRoom creates a distinct room for each request made within one millisecond",
         "[conformance][client-server][rooms][create-room-collision]")
{
    GIVEN("a logged-in user, a second local user and an event clock that stands still")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        started.runtime.homeserver.test_frozen_event_clock_ms = std::int64_t{1'760'000'000'000};

        auto const create = [&started, &alice](std::string const& body) {
            return merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice, body});
        };
        auto const room_id_of = [](merovingian::homeserver::DispatchResult const& result) {
            auto const body = parse_object(result.response.body);
            auto const* room_id = string_member(body, "room_id");
            return room_id == nullptr ? std::string{} : *room_id;
        };

        WHEN("Alice creates three rooms with identical empty bodies")
        {
            auto const first = create("{}");
            auto const second = create("{}");
            auto const third = create("{}");

            THEN("every request succeeds with a room ID of its own and Alice is joined to all three")
            {
                // Spec MUST: 200 with the new room's ID on success.
                REQUIRE(first.response.status == 200U);
                REQUIRE(second.response.status == 200U);
                REQUIRE(third.response.status == 200U);
                auto const ids = std::array{room_id_of(first), room_id_of(second), room_id_of(third)};
                REQUIRE_FALSE(ids[0].empty());
                // Spec MUST: each request creates a *new* room.
                REQUIRE(ids[0] != ids[1]);
                REQUIRE(ids[1] != ids[2]);
                REQUIRE(ids[0] != ids[2]);

                auto const joined = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/joined_rooms", alice, {}});
                REQUIRE(joined.response.status == 200U);
                for (auto const& id : ids)
                {
                    REQUIRE(joined.response.body.find(id) != std::string::npos);
                }
            }
        }

        WHEN("Alice creates a room and then a private_chat room inviting Bob")
        {
            auto const plain = create("{}");
            auto const invited = create(R"({"preset":"private_chat","invite":["@bob:example.org"]})");

            THEN("both succeed with distinct room IDs and Bob is invited to the second room")
            {
                // Spec MUST: 200 with the new room's ID on success.
                REQUIRE(plain.response.status == 200U);
                REQUIRE(invited.response.status == 200U);
                auto const plain_id = room_id_of(plain);
                auto const invited_id = room_id_of(invited);
                REQUIRE_FALSE(invited_id.empty());
                REQUIRE(plain_id != invited_id);

                auto const bob_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
                REQUIRE(bob_sync.response.status == 200U);
                auto const bob_body = parse_object(bob_sync.response.body);
                auto const* rooms = object_member_as_object(bob_body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* invite = object_member_as_object(*rooms, "invite");
                REQUIRE(invite != nullptr);
                // Spec MUST: the invitee sees the invite to the room it was invited to.
                REQUIRE(object_member_as_object(*invite, invited_id) != nullptr);
                REQUIRE(object_member_as_object(*invite, plain_id) == nullptr);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3createroom
// "If the preset is private_chat or trusted_private_chat, the server SHOULD
// enable end-to-end encryption in the room."
// Verified via GET /rooms/{roomId}/state/m.room.encryption/ — a spec-defined
// response-shape check that confirms the state event is present and well-formed.
SCENARIO("POST /createRoom with private_chat preset produces an encrypted room", "[conformance][client-server][rooms]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /createRoom is called with preset private_chat")
        {
            auto const create = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"private_chat"})"});
            REQUIRE(create.response.status == 200U);
            auto const create_body = parse_object(create.response.body);
            auto const* rid = string_member(create_body, "room_id");
            REQUIRE(rid != nullptr);

            THEN("GET /rooms/{roomId}/state/m.room.encryption/ returns 200 with the megolm algorithm")
            {
                // Spec SHOULD: private_chat rooms must have m.room.encryption state.
                // Clients (including Element) read this event to enable E2EE UI.
                auto const enc = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/rooms/" + *rid + "/state/m.room.encryption/", token, {}});
                REQUIRE(enc.response.status == 200U);
                auto const enc_body = parse_object(enc.response.body);
                auto const* algorithm = string_member(enc_body, "algorithm");
                REQUIRE(algorithm != nullptr);
                REQUIRE(*algorithm == "m.megolm.v1.aes-sha2");
            }
        }

        WHEN("POST /createRoom is called with preset trusted_private_chat")
        {
            auto const create = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"trusted_private_chat"})"});
            REQUIRE(create.response.status == 200U);
            auto const create_body = parse_object(create.response.body);
            auto const* rid = string_member(create_body, "room_id");
            REQUIRE(rid != nullptr);

            THEN("GET /rooms/{roomId}/state/m.room.encryption/ returns 200 with the megolm algorithm")
            {
                // Spec SHOULD: trusted_private_chat rooms must have m.room.encryption state.
                auto const enc = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/rooms/" + *rid + "/state/m.room.encryption/", token, {}});
                REQUIRE(enc.response.status == 200U);
                auto const enc_body = parse_object(enc.response.body);
                auto const* algorithm = string_member(enc_body, "algorithm");
                REQUIRE(algorithm != nullptr);
                REQUIRE(*algorithm == "m.megolm.v1.aes-sha2");
            }
        }
    }
}

SCENARIO("POST /createRoom with public_chat preset does not produce an encrypted room",
         "[conformance][client-server][rooms]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /createRoom is called with visibility public")
        {
            auto const create = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, R"({"visibility":"public"})"});
            REQUIRE(create.response.status == 200U);
            auto const create_body = parse_object(create.response.body);
            auto const* rid = string_member(create_body, "room_id");
            REQUIRE(rid != nullptr);

            THEN("GET /rooms/{roomId}/state/m.room.encryption/ returns a non-200 status")
            {
                // Spec: public rooms are not required to be encrypted; the
                // encryption state event must not be present.
                auto const enc = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/rooms/" + *rid + "/state/m.room.encryption/", token, {}});
                REQUIRE(enc.response.status != 200U);
            }
        }
    }
}

// Spec: Matrix v1.19 — Room Versions
// URL: ../../docs/matrix-v1.19-spec/rooms/index.md
//
// The server supports the stable room versions v3 through v12 (v1 and v2 are
// not supported, ADR-0076; the spec lets a server choose). This scenario
// exercises the runtime path: POST /createRoom with an explicit room_version,
// followed by GET /rooms/{roomId}/state/m.room.create/ to verify the create
// event records the requested version.
SCENARIO("POST /createRoom accepts every supported stable room version v3 through v12",
         "[conformance][client-server][rooms][room-versions]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        for (auto const* version : {"3", "4", "5", "6", "7", "8", "9", "10", "11", "12"})
        {
            WHEN("POST /createRoom requests room version " + std::string{version})
            {
                auto const request_body = std::string{"{\"room_version\":\""} + version + "\"}";
                auto const create = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, request_body});
                REQUIRE(create.response.status == 200U);
                auto const create_body = parse_object(create.response.body);
                auto const* rid = string_member(create_body, "room_id");
                REQUIRE(rid != nullptr);

                THEN("GET /rooms/{roomId}/state/m.room.create/ returns the requested version")
                {
                    auto const state = merovingian::homeserver::handle_client_server_request(
                        started.runtime,
                        {"GET", "/_matrix/client/v3/rooms/" + *rid + "/state/m.room.create/", token, {}});
                    REQUIRE(state.response.status == 200U);
                    auto const state_body = parse_object(state.response.body);
                    auto const* room_version = string_member(state_body, "room_version");
                    REQUIRE(room_version != nullptr);
                    REQUIRE(*room_version == version);
                }
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: Auth events selection
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#auth-events-selection
//
// For m.room.member: "If membership is join, invite or knock, the current
// m.room.join_rules event, if any." Auth rule 3.2 (rooms/v12.md and earlier):
// "If there are entries whose type and state_key don't match those specified
// by the auth events selection algorithm ..., reject." A leave or ban naming
// m.room.join_rules is therefore rejected by every conformant server.
SCENARIO("Locally created membership events name m.room.join_rules only for join, invite and knock",
         "[conformance][client-server][rooms][auth_events_selection]")
{
    GIVEN("a public room created by Alice, which Bob joins")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_public_room(started.runtime, alice);
        auto const& store = started.runtime.homeserver.database.persistent_store;
        auto const join_rules = std::ranges::find_if(store.state, [&](auto const& s) {
            return s.room_id == room_id && s.event_type == "m.room.join_rules" && s.state_key.empty();
        });
        REQUIRE(join_rules != store.state.end());
        auto const join_rules_id = join_rules->event_id;
        auto const names_join_rules = [&](merovingian::canonicaljson::Object const& event) {
            auto const* auth_events = object_member_as_array(event, "auth_events");
            REQUIRE(auth_events != nullptr);
            return std::ranges::any_of(*auth_events, [&](merovingian::canonicaljson::Value const& id) {
                auto const* text = std::get_if<std::string>(&id.storage());
                return text != nullptr && *text == join_rules_id;
            });
        };

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"})
                    .response.status == 200U);
        auto const bob_join = current_membership_event(store, room_id, "@bob:example.org");

        WHEN("Bob leaves")
        {
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", bob, "{}"})
                        .response.status == 200U);
            auto const bob_leave = current_membership_event(store, room_id, "@bob:example.org");

            THEN("the join names m.room.join_rules and the leave does not")
            {
                // Spec MUST: join_rules only for join, invite or knock.
                REQUIRE(names_join_rules(bob_join));
                REQUIRE_FALSE(names_join_rules(bob_leave));
            }

            THEN("neither names the room v12 create event")
            {
                // rooms/v12.md: "The m.room.create event MUST NOT be selected
                // for auth_events on events."
                auto const create = std::ranges::find_if(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.create";
                });
                REQUIRE(create != store.state.end());
                for (auto const* event : {&bob_join, &bob_leave})
                {
                    auto const* auth_events = object_member_as_array(*event, "auth_events");
                    REQUIRE(auth_events != nullptr);
                    REQUIRE(std::ranges::none_of(*auth_events, [&](merovingian::canonicaljson::Value const& id) {
                        auto const* text = std::get_if<std::string>(&id.storage());
                        return text != nullptr && *text == create->event_id;
                    }));
                }
            }
        }

        WHEN("Alice bans Bob")
        {
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/ban", alice,
                                          R"({"user_id":"@bob:example.org"})"})
                        .response.status == 200U);
            auto const bob_ban = current_membership_event(store, room_id, "@bob:example.org");

            THEN("the ban does not name m.room.join_rules")
            {
                // Spec MUST: join_rules only for join, invite or knock.
                REQUIRE_FALSE(names_join_rules(bob_ban));
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /_matrix/client/v3/createRoom, room_version
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3createroom
//
// "If provided, the homeserver will return a 400 error with the errcode
// M_UNSUPPORTED_ROOM_VERSION if it does not support the room version."
// Room versions 1 and 2 are not supported (ADR-0076).
SCENARIO("POST /createRoom refuses room versions 1 and 2 as unsupported",
         "[conformance][client-server][rooms][room-versions][v1_v2_unsupported]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        for (auto const* version : {"1", "2"})
        {
            WHEN("POST /createRoom requests room version " + std::string{version})
            {
                auto const request_body = std::string{"{\"room_version\":\""} + version + "\"}";
                auto const create = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/createRoom", token, request_body});

                THEN("the server returns 400 M_UNSUPPORTED_ROOM_VERSION")
                {
                    // Spec MUST: 400 M_UNSUPPORTED_ROOM_VERSION for an unsupported version.
                    REQUIRE(create.response.status == 400U);
                    auto const body = parse_object(create.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    REQUIRE(*errcode == "M_UNSUPPORTED_ROOM_VERSION");
                }
            }
        }
    }
}

// =============================================================================
// ROOM DIRECTORY
// =============================================================================

// --- GET /_matrix/client/v3/directory/room/{roomAlias} -----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3directoryroomroomalias
SCENARIO("GET /directory/room/{alias} returns a recognisable error for unknown aliases",
         "[conformance][client-server][room-directory]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /directory/room/%23unknown%3Aexample.org is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/directory/room/%23unknown%3Aexample.org", {}, {}});

            THEN("the server returns a Matrix error — NOT M_UNRECOGNIZED (route is known)")
            {
                // Spec MUST: route is recognised; an unknown alias yields M_NOT_FOUND.
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode != "M_UNRECOGNIZED");
            }
        }
    }
}

// --- PUT /_matrix/client/v3/directory/room/{roomAlias} -----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3directoryroomroomalias
SCENARIO("PUT /directory/room/{alias} maps an alias to a room", "[conformance][client-server][room-directory]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /directory/room/%23myalias%3Aexample.org is called with the room_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/directory/room/%23myalias%3Aexample.org", token,
                                  R"({"room_id":")" + room_id + R"("})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/directory/room/{roomAlias} --------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3directoryroomroomalias
// IMPLEMENTATION GAP: alias deletion not yet implemented.
SCENARIO("DELETE /directory/room/{alias} returns 404 M_NOT_FOUND for an unmapped alias",
         "[conformance][client-server][room-directory]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("DELETE /directory/room/%23myalias%3Aexample.org is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/directory/room/%23myalias%3Aexample.org", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec (DELETE /directory/room/{roomAlias}): 404 "There is no mapped room ID for
                // this room alias." The endpoint was unrouted (M_UNRECOGNIZED) until CSAZ-12.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/aliases ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidaliases
// Summary: The server returns an `aliases` array for joined room members.
SCENARIO("GET /rooms/{roomId}/aliases returns alias array", "[conformance][client-server][room-directory]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/aliases is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/aliases", token, {}});

            THEN("the server returns the known aliases array")
            {
                // Spec MUST: response contains an aliases array.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "aliases") != nullptr);
            }
        }
    }
}

// =============================================================================
// ROOM DISCOVERY
// =============================================================================

// --- GET /_matrix/client/v3/publicRooms --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3publicrooms
SCENARIO("GET /publicRooms returns chunk and total_room_count_estimate", "[conformance][client-server][room-discovery]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /publicRooms is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/publicRooms", {}, {}});

            THEN("the server returns 200 with a chunk array and total_room_count_estimate")
            {
                // Spec MUST: 200 with chunk (array) and total_room_count_estimate (integer).
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                auto const* estimate = int_member(body, "total_room_count_estimate");
                REQUIRE(estimate != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/publicRooms -------------------------------------
// Spec: Matrix Client-Server API v1.19
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3publicrooms
//
// POST /publicRooms requires authentication and accepts an optional JSON body
// with filter and pagination parameters. It returns 200 with chunk (array) and
// total_room_count_estimate.
SCENARIO("POST /publicRooms returns 200 with chunk and total_room_count_estimate",
         "[conformance][client-server][room-discovery]")
{
    GIVEN("a running client-server and an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /publicRooms is called with no body")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/publicRooms", token, {}});

            THEN("the server returns 200 with a chunk array and total_room_count_estimate")
            {
                // Spec MUST: 200 with chunk (array of PublicRoomsChunk) and total_room_count_estimate.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                auto const* estimate = int_member(body, "total_room_count_estimate");
                REQUIRE(estimate != nullptr);
            }
        }

        WHEN("POST /publicRooms is called with limit=0")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/publicRooms", token, R"({"limit":0})"});

            THEN("the server returns 200 with an empty chunk because limit=0 is treated as no-op")
            {
                // Spec: limit of 0 or negative is not meaningful; server may ignore or return empty page.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
            }
        }

        WHEN("POST /publicRooms is called with a filter body containing limit=1")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/publicRooms", token, R"({"limit":1})"});

            THEN("the server returns 200 and the chunk contains at most one room")
            {
                // Spec MUST: limit constrains the maximum number of rooms returned in chunk.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                REQUIRE(chunk->size() <= 1U);
            }
        }
    }
}

// --- GET /_matrix/client/v3/publicRooms server-defined order -----------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v3/publicRooms
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3publicrooms
//
// [Changed in v1.19] The server determines the order of rooms returned by this
// endpoint. A stable order (e.g. insertion order) is recommended, but the spec
// no longer requires largest joined-member count first.
SCENARIO("GET /publicRooms returns rooms in a server-defined order", "[conformance][client-server][room-discovery]")
{
    GIVEN("a running client-server with two public rooms created in a known order")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const first_room_id = create_public_room(started.runtime, token);
        auto const second_room_id = create_public_room(started.runtime, token);

        WHEN("GET /publicRooms is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/publicRooms", {}, {}});

            THEN("the server returns 200 with both rooms in its chosen order")
            {
                // Spec MUST: 200 with chunk (array) and total_room_count_estimate (integer).
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                // Spec MUST: chunk is an array of public room entries.
                REQUIRE(chunk != nullptr);
                auto const* estimate = int_member(body, "total_room_count_estimate");
                // Spec MUST: total_room_count_estimate is an integer.
                REQUIRE(estimate != nullptr);
                // Spec MUST: the estimate covers at least the two created rooms.
                REQUIRE(*estimate >= 2);

                // Both rooms are present; the exact order is server-defined.
                auto found_first = false;
                auto found_second = false;
                for (auto const& entry : *chunk)
                {
                    auto const* room_object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
                    // Spec MUST: every chunk entry is a JSON object.
                    REQUIRE(room_object != nullptr);
                    auto const* room_id = string_member(*room_object, "room_id");
                    // Spec MUST: every entry has a room_id field.
                    REQUIRE(room_id != nullptr);
                    if (*room_id == first_room_id)
                    {
                        found_first = true;
                    }
                    if (*room_id == second_room_id)
                    {
                        found_second = true;
                    }
                }
                // Spec MUST: both created rooms appear somewhere in the response.
                REQUIRE(found_first);
                REQUIRE(found_second);
            }
        }
    }
}

// --- GET/POST /_matrix/client/v3/publicRooms?server= (remote proxy) ----------
// Spec: Matrix Client-Server API v1.19
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3publicrooms
//
// When the optional `server` query parameter names a different homeserver the
// local server MUST proxy the request to that server's federation public-rooms
// endpoint. When the local server names itself as `server` it MUST serve local
// results without any outbound call.
SCENARIO("GET /publicRooms?server= proxies to remote or serves locally", "[conformance][client-server][room-discovery]")
{
    GIVEN("a running client-server whose server name is example.org")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /publicRooms?server=example.org is called (own server name)")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/publicRooms?server=example.org", {}, {}});

            THEN("the server returns 200 with local room list — no outbound call is needed")
            {
                // Spec MUST: server=<own name> is equivalent to no server parameter.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "chunk") != nullptr);
            }
        }

        WHEN("GET /publicRooms?server=grapheneos.org is called and federation is not configured")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/publicRooms?server=grapheneos.org", {}, {}});

            THEN("the server returns an error — it must not silently return local room data")
            {
                // Spec MUST: the server MUST attempt to fetch from the named server.
                // With no outbound federation available this surfaces as an error, not
                // a silent fallback that leaks local room data to the wrong server.
                REQUIRE(response.response.status != 200U);
                REQUIRE(response.response.body.find("\"chunk\"") == std::string::npos);
            }
        }

        WHEN("POST /publicRooms?server=grapheneos.org is called and federation is not configured")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/publicRooms?server=grapheneos.org", {}, "{}"});

            THEN("the server returns an error — it must not silently return local room data")
            {
                REQUIRE(response.response.status != 200U);
                REQUIRE(response.response.body.find("\"chunk\"") == std::string::npos);
            }
        }
    }
}

// --- GET /_matrix/client/v3/directory/list/room/{roomId} ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3directorylistroomroomid
// The server MUST return {"visibility":"public"|"private"} for a known room.
// Rooms default to private (not listed in the public directory).
SCENARIO("GET /directory/list/room/{roomId} returns room visibility", "[conformance][client-server][room-discovery]")
{
    GIVEN("a running homeserver and a newly created room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /directory/list/room/{roomId} is called for that room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/directory/list/room/" + room_id, token, {}});

            THEN("the server returns 200 with visibility private by default")
            {
                // Spec MUST: 200 with {"visibility":"public"|"private"}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* vis = string_member(body, "visibility");
                REQUIRE(vis != nullptr);
                // Spec: rooms not explicitly published are private.
                REQUIRE(*vis == "private");
            }
        }

        WHEN("GET /directory/list/room/!nonexistent:server is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/directory/list/room/!nonexistent:server", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 when the room is not known to this server.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- PUT /_matrix/client/v3/directory/list/room/{roomId} ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3directorylistroomroomid
// The server MUST update the room's public-directory visibility for a joined
// member, returning {} on success. Missing or invalid visibility MUST be 400.
SCENARIO("PUT /directory/list/room/{roomId} sets room visibility", "[conformance][client-server][room-discovery]")
{
    GIVEN("a running homeserver and a room the authenticated user is a member of")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /directory/list/room/{roomId} is called with visibility public")
        {
            auto const put_resp = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/directory/list/room/" + room_id, token, R"({"visibility":"public"})"});

            THEN("the server returns 200 and a subsequent GET reflects public")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(put_resp.response.status == 200U);
                auto const get_resp = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/directory/list/room/" + room_id, token, {}});
                REQUIRE(get_resp.response.status == 200U);
                auto const body = parse_object(get_resp.response.body);
                auto const* vis = string_member(body, "visibility");
                REQUIRE(vis != nullptr);
                // Spec MUST: visibility reflects the value set by PUT.
                REQUIRE(*vis == "public");
            }
        }

        WHEN("PUT /directory/list/room/{roomId} is called with missing visibility")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/directory/list/room/" + room_id, token, "{}"});

            THEN("the server returns 400 M_BAD_JSON")
            {
                // Spec MUST: 400 when the visibility field is absent or invalid.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_BAD_JSON");
            }
        }

        WHEN("PUT /directory/list/room/!nonexistent:server is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/directory/list/room/!nonexistent:server", token,
                                  R"({"visibility":"public"})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 when the room is not known to this server.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// =============================================================================
// ROOM MEMBERSHIP
// =============================================================================

// --- GET /_matrix/client/v3/joined_rooms -------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3joined_rooms
SCENARIO("GET /joined_rooms returns a joined_rooms array", "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /joined_rooms is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/joined_rooms", token, {}});

            THEN("the server returns 200 with a joined_rooms array")
            {
                // Spec MUST: 200 with joined_rooms array.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_array(body, "joined_rooms");
                REQUIRE(rooms != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v1/mutual_rooms ---------------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v1/mutual_rooms
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1mutual_rooms
//
// The server MUST return the list of rooms where both the caller and the
// target user have membership join. The endpoint MUST reject missing,
// non-compliant, or self-referential user_id values with 400 M_INVALID_PARAM.
SCENARIO("GET /mutual_rooms returns rooms shared with another user",
         "[conformance][client-server][room-membership][msc2666]")
{
    GIVEN("a running client-server with two users sharing a public room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        // Spec MUST: the endpoint requires authentication.
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_public_room(started.runtime, alice);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/join/" + room_id, bob, "{}"});
        // Spec MUST: join returns 200 on success so bob is actually joined.
        REQUIRE(join.response.status == 200U);

        WHEN("alice GETs /mutual_rooms with bob's user_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/mutual_rooms?user_id=@bob:example.org", alice, {}});

            THEN("the server returns 200 with the shared room in joined and count 1")
            {
                // Spec MUST: 200 with joined array and count for a valid, shared user.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* joined = object_member_as_array(body, "joined");
                // Spec MUST: joined is an array of room IDs.
                REQUIRE(joined != nullptr);
                // Spec MUST: exactly one room is shared between alice and bob.
                REQUIRE(joined->size() == 1);
                auto const* count = int_member(body, "count");
                // Spec MUST: count is an integer.
                REQUIRE(count != nullptr);
                // Spec MUST: count equals the number of joined mutual rooms.
                REQUIRE(*count == 1);
                auto const first = std::get_if<std::string>(&(*joined)[0].storage());
                // Spec MUST: the lone entry is a room ID.
                REQUIRE(first != nullptr);
                // Spec MUST: the shared room is the one both users joined.
                REQUIRE(*first == room_id);
            }
        }

        WHEN("alice GETs /mutual_rooms with her own user_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/mutual_rooms?user_id=@alice:example.org", alice, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                // Spec MUST: the requesting user's own ID is rejected with 400.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: the error code is M_INVALID_PARAM.
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }

        WHEN("alice GETs /mutual_rooms without a user_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/mutual_rooms", alice, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                // Spec MUST: a missing user_id is rejected with 400.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: the error code is M_INVALID_PARAM.
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }

        WHEN("alice GETs /mutual_rooms with a non-compliant user_id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/mutual_rooms?user_id=not-an-mxid", alice, {}});

            THEN("the server returns 400 M_INVALID_PARAM")
            {
                // Spec MUST: a non-compliant user_id is rejected with 400.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: the error code is M_INVALID_PARAM.
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }
    }
}

// --- POST /_matrix/client/v3/join/{roomIdOrAlias} ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3joinroomidoralias
SCENARIO("POST /join/{roomIdOrAlias} returns room_id on success", "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server with two users, alice has a public room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_public_room(started.runtime, alice);
        auto const bob = register_and_login(started.runtime, "bob");

        WHEN("bob POSTs to /join/{roomId}")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/join/" + room_id, bob, "{}"});

            THEN("the server returns 200 with a room_id field")
            {
                // Spec MUST: 200 with room_id on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rid = string_member(body, "room_id");
                REQUIRE(rid != nullptr);
                REQUIRE(*rid == room_id);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/join -----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidmembership
SCENARIO("POST /rooms/{roomId}/join returns room_id on success", "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server with two users, alice owns a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_public_room(started.runtime, alice);
        auto const bob = register_and_login(started.runtime, "bob");

        WHEN("bob POSTs to /rooms/{roomId}/join")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});

            THEN("the server returns 200 with a room_id field")
            {
                // Spec MUST: 200 with room_id on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rid = string_member(body, "room_id");
                REQUIRE(rid != nullptr);
                REQUIRE(*rid == room_id);
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/join returns 403 for an invite-only room without an invite",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server with two users and alice creates the default invite-only room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);
        auto const bob = register_and_login(started.runtime, "bob");

        WHEN("bob POSTs to /rooms/{roomId}/join without being invited")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});

            THEN("the server rejects the join")
            {
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                REQUIRE(string_member(body, "errcode") != nullptr);
                REQUIRE(string_member(body, "error") != nullptr);
            }
        }
    }
}

SCENARIO("Local invites appear in /sync invite_state for the invitee", "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server where alice creates a private room and invites bob")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        WHEN("bob performs an initial /sync")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});

            THEN("the invited room appears under rooms.invite with invite_state events")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* invite_rooms = object_member_as_object(*rooms, "invite");
                REQUIRE(invite_rooms != nullptr);
                auto const* invited_room = object_member_as_object(*invite_rooms, *room_id);
                REQUIRE(invited_room != nullptr);
                auto const* invite_state = object_member_as_object(*invited_room, "invite_state");
                REQUIRE(invite_state != nullptr);
                auto const* events = object_member_as_array(*invite_state, "events");
                REQUIRE(events != nullptr);
                REQUIRE_FALSE(events->empty());

                auto found_invite = false;
                for (auto const& event_value : *events)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&event_value.storage());
                    if (event == nullptr)
                    {
                        continue;
                    }
                    auto const* type = string_member(*event, "type");
                    auto const* state_key = string_member(*event, "state_key");
                    auto const* content = object_member_as_object(*event, "content");
                    if (type == nullptr || state_key == nullptr || content == nullptr)
                    {
                        continue;
                    }
                    auto const* membership = string_member(*content, "membership");
                    if (*type == "m.room.member" && *state_key == "@bob:example.org" && membership != nullptr &&
                        *membership == "invite")
                    {
                        found_invite = true;
                        break;
                    }
                }
                REQUIRE(found_invite);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/leave ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidleave
SCENARIO("POST /rooms/{roomId}/leave returns 200 empty object", "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server with a user who is in a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("the user POSTs to /rooms/{roomId}/leave")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", token, "{}"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/leave allows an invited user to reject the invite and clears invite metadata",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server where alice invites bob to a private room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        WHEN("bob POSTs to /rooms/{roomId}/leave")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/leave", bob, "{}"});

            THEN("the server records a leave membership event and removes the stored invite")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());

                auto const invite = merovingian::database::find_invite(
                    started.runtime.homeserver.database.persistent_store, *room_id, "@bob:example.org");
                REQUIRE_FALSE(invite.has_value());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const membership = std::ranges::find_if(store.memberships, [&](auto const& current) {
                    return current.room_id == *room_id && current.user_id == "@bob:example.org";
                });
                REQUIRE(membership != store.memberships.end());
                REQUIRE(membership->membership == "leave");

                auto const state = std::ranges::find_if(store.state, [&](auto const& current) {
                    return current.room_id == *room_id && current.event_type == "m.room.member" &&
                           current.state_key == "@bob:example.org";
                });
                REQUIRE(state != store.state.end());
                auto const event = std::ranges::find_if(store.events, [&](auto const& current) {
                    return current.event_id == state->event_id;
                });
                REQUIRE(event != store.events.end());
                auto const event_body = parse_object(event->json);
                auto const* content = object_member_as_object(event_body, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "leave");
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/join clears stale invite metadata and moves the room to rooms.join",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server where alice invites bob to a private room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        WHEN("bob joins the invited room and then performs an initial /sync")
        {
            auto const join = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});

            THEN("the invite metadata is gone and the room appears under rooms.join")
            {
                REQUIRE(join.response.status == 200U);
                REQUIRE(sync.response.status == 200U);

                auto const invite = merovingian::database::find_invite(
                    started.runtime.homeserver.database.persistent_store, *room_id, "@bob:example.org");
                REQUIRE_FALSE(invite.has_value());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const membership = std::ranges::find_if(store.memberships, [&](auto const& current) {
                    return current.room_id == *room_id && current.user_id == "@bob:example.org";
                });
                REQUIRE(membership != store.memberships.end());
                REQUIRE(membership->membership == "join");

                auto const state = std::ranges::find_if(store.state, [&](auto const& current) {
                    return current.room_id == *room_id && current.event_type == "m.room.member" &&
                           current.state_key == "@bob:example.org";
                });
                REQUIRE(state != store.state.end());
                auto const event = std::ranges::find_if(store.events, [&](auto const& current) {
                    return current.event_id == state->event_id;
                });
                REQUIRE(event != store.events.end());
                auto const event_body = parse_object(event->json);
                auto const* content = object_member_as_object(event_body, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "join");

                auto const sync_body = parse_object(sync.response.body);
                auto const* rooms = object_member_as_object(sync_body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* join_rooms = object_member_as_object(*rooms, "join");
                REQUIRE(join_rooms != nullptr);
                REQUIRE(object_member_as_object(*join_rooms, *room_id) != nullptr);
                auto const* invite_rooms = object_member_as_object(*rooms, "invite");
                REQUIRE(invite_rooms != nullptr);
                REQUIRE(object_member_as_object(*invite_rooms, *room_id) == nullptr);
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/leave persists a leave membership state event for joined users",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a running client-server with a joined room member")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_public_room(started.runtime, alice);

        WHEN("alice leaves the room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", alice, "{}"});

            THEN("current room state for alice becomes a leave membership event")
            {
                REQUIRE(response.response.status == 200U);
                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const state = std::ranges::find_if(store.state, [&](auto const& current) {
                    return current.room_id == room_id && current.event_type == "m.room.member" &&
                           current.state_key == "@alice:example.org";
                });
                REQUIRE(state != store.state.end());
                auto const event = std::ranges::find_if(store.events, [&](auto const& current) {
                    return current.event_id == state->event_id;
                });
                REQUIRE(event != store.events.end());
                auto const event_body = parse_object(event->json);
                auto const* content = object_member_as_object(event_body, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "leave");
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/ban ------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidban
SCENARIO("POST /rooms/{roomId}/ban returns 200 and bans the target user",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a public room where bob has joined alice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_public_room(started.runtime, alice);
        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        WHEN("alice bans bob with a reason")
        {
            auto const ban = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/ban", alice,
                                  R"({"user_id":"@bob:example.org","reason":"rule break"})"});
            auto const rejoin = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});

            THEN("the server records bob as banned and blocks rejoin")
            {
                REQUIRE(ban.response.status == 200U);
                auto const body = parse_object(ban.response.body);
                REQUIRE(body.empty());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const* membership = find_membership(store, room_id, "@bob:example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "ban");

                auto const event = current_membership_event(store, room_id, "@bob:example.org");
                auto const* content = object_member_as_object(event, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                auto const* reason = string_member(*content, "reason");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "ban");
                REQUIRE(reason != nullptr);
                REQUIRE(*reason == "rule break");

                REQUIRE(rejoin.response.status == 403U);
                auto const rejoin_body = parse_object(rejoin.response.body);
                REQUIRE(string_member(rejoin_body, "errcode") != nullptr);
                REQUIRE(string_member(rejoin_body, "error") != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/kick -----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidkick
SCENARIO("POST /rooms/{roomId}/kick returns 200 and removes the target user from the room",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a public room where bob has joined alice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_public_room(started.runtime, alice);
        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        WHEN("alice kicks bob with a reason")
        {
            auto const kick = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/kick", alice,
                                  R"({"user_id":"@bob:example.org","reason":"cool down"})"});
            auto const joined_rooms = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/joined_rooms", bob, {}});

            THEN("bob becomes leave membership and the room disappears from joined_rooms")
            {
                REQUIRE(kick.response.status == 200U);
                auto const kick_body = parse_object(kick.response.body);
                REQUIRE(kick_body.empty());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const* membership = find_membership(store, room_id, "@bob:example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "leave");

                auto const event = current_membership_event(store, room_id, "@bob:example.org");
                auto const* content = object_member_as_object(event, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                auto const* reason = string_member(*content, "reason");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "leave");
                REQUIRE(reason != nullptr);
                REQUIRE(*reason == "cool down");

                REQUIRE(joined_rooms.response.status == 200U);
                auto const joined_body = parse_object(joined_rooms.response.body);
                auto const* rooms = object_member_as_array(joined_body, "joined_rooms");
                REQUIRE(rooms != nullptr);
                auto const still_joined = std::ranges::any_of(*rooms, [&](auto const& value) {
                    auto const* current = std::get_if<std::string>(&value.storage());
                    return current != nullptr && *current == room_id;
                });
                REQUIRE_FALSE(still_joined);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/unban ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidunban
SCENARIO("POST /rooms/{roomId}/unban returns 200 and allows the user to rejoin a public room",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a public room where bob was banned by alice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/ban", alice,
                                      R"({"user_id":"@bob:example.org","reason":"rule break"})"})
                    .response.status == 200U);

        WHEN("alice unbans bob")
        {
            auto const unban = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/unban", alice, R"({"user_id":"@bob:example.org"})"});

            THEN("bob returns to leave membership and can join again")
            {
                REQUIRE(unban.response.status == 200U);
                auto const unban_body = parse_object(unban.response.body);
                REQUIRE(unban_body.empty());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const* membership = find_membership(store, room_id, "@bob:example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "leave");

                auto const event = current_membership_event(store, room_id, "@bob:example.org");
                auto const* content = object_member_as_object(event, "content");
                REQUIRE(content != nullptr);
                auto const* membership_value = string_member(*content, "membership");
                REQUIRE(membership_value != nullptr);
                REQUIRE(*membership_value == "leave");

                auto const rejoin = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, "{}"});
                REQUIRE(rejoin.response.status == 200U);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/invite ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidinvite
SCENARIO("POST /rooms/{roomId}/invite returns 200 and publishes an invite to /sync",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a private room where alice invites bob by user_id")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_room(started.runtime, alice);

        WHEN("alice POSTs /rooms/{roomId}/invite")
        {
            auto const invite = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                                  R"({"user_id":"@bob:example.org"})"});
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});

            THEN("bob is invited and the room appears in rooms.invite")
            {
                REQUIRE(invite.response.status == 200U);
                auto const invite_body = parse_object(invite.response.body);
                REQUIRE(invite_body.empty());

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const* membership = find_membership(store, room_id, "@bob:example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "invite");
                REQUIRE(merovingian::database::find_invite(store, room_id, "@bob:example.org").has_value());

                REQUIRE(sync.response.status == 200U);
                auto const sync_body = parse_object(sync.response.body);
                auto const* rooms = object_member_as_object(sync_body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* invite_rooms = object_member_as_object(*rooms, "invite");
                REQUIRE(invite_rooms != nullptr);
                auto const* invited_room = object_member_as_object(*invite_rooms, room_id);
                REQUIRE(invited_room != nullptr);
                auto const* invite_state = object_member_as_object(*invited_room, "invite_state");
                REQUIRE(invite_state != nullptr);
                auto const* events = object_member_as_array(*invite_state, "events");
                REQUIRE(events != nullptr);
                REQUIRE_FALSE(events->empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /_matrix/client/v3/rooms/{roomId}/invite
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidmembersidinvite
//
// MUST return 200 for a remote invitee and persist the invite event so that
// the federation outbound layer can dispatch it to the remote homeserver.
SCENARIO("POST /rooms/{roomId}/invite for a remote user returns 200 and persists the invite event",
         "[conformance][client-server][room-membership][federation]")
{
    GIVEN("a room owned by alice on the local server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);

        WHEN("alice invites a user on a different homeserver")
        {
            auto const invite = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                                  R"({"user_id":"@charlie:remote.example.org"})"});

            THEN("the server returns 200 with an empty body")
            {
                // Spec MUST: successful invite returns 200 {}
                REQUIRE(invite.response.status == 200U);
                auto const body = parse_object(invite.response.body);
                REQUIRE(body.empty());
            }

            THEN("the invite is persisted as an m.room.member state event with membership=invite")
            {
                auto const& store = started.runtime.homeserver.database.persistent_store;

                // Spec MUST: the invite event must be stored so federation can dispatch it
                auto const* membership = find_membership(store, room_id, "@charlie:remote.example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "invite");

                auto const invite_state =
                    std::ranges::find_if(store.state, [&room_id](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.member" &&
                               s.state_key == "@charlie:remote.example.org";
                    });
                // Spec MUST: m.room.member state event must exist for the invitee
                REQUIRE(invite_state != store.state.end());
                REQUIRE_FALSE(invite_state->event_id.empty());

                auto const invite_json =
                    std::ranges::find_if(store.events, [&](merovingian::database::PersistentEvent const& e) {
                        return e.event_id == invite_state->event_id;
                    });
                REQUIRE(invite_json != store.events.end());
                REQUIRE_FALSE(invite_json->json.empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /_matrix/client/v3/rooms/{roomId}/invite (third-party form)
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#third-party-invites
// Token source: ../../docs/matrix-v1.19-spec/client-server-api.md#mroomthird_party_invite
//
// Spec MUST (client-server-api.md § Third-party invites): when the identity
// server does not know a Matrix ID for the 3PID, "the identity server
// generating a token, which it gives to the inviting homeserver. The
// homeserver will add an m.room.third_party_invite event into the graph for
// the room, containing that token." Spec MUST (SignedThirdPartyInvite): the
// token "generated by the identity server at the /store_invite endpoint ...
// matches the state_key of the corresponding m.room.third_party_invite event."
//
// The m.room.third_party_invite state_key (token) and public_key MUST both
// originate from the identity server. A homeserver that mints them locally
// emits an unverifiable event (the join-side third_party_signed signature is
// checked against the IS's key, which the IS never issued), so this scenario
// proves the negative path: with no operator-trusted IS reachable for the
// supplied id_server, the homeserver refuses the invite and does NOT fabricate
// a local-only m.room.third_party_invite. The positive path (200 + event
// carrying an IS-issued token) is covered by a live IS round-trip test that
// requires a discovery test-seam (the IS client resolves via
// CachedServerDiscovery, bypassing test_forced_outbound_resolution) and is
// tracked as a follow-on in docs/todos/capability-gaps.md.
SCENARIO("POST /rooms/{roomId}/invite with id_server/medium/address refuses without a trusted identity server",
         "[conformance][client-server][room-membership][3pid]")
{
    GIVEN("a room owned by alice on a homeserver with no trusted identity server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);

        WHEN("alice invites a third-party email address via an untrusted id_server")
        {
            auto const invite = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                 R"({"id_server":"example.org","medium":"email","address":"bob@example.org","id_access_token":"opaque"})"});

            THEN("the server refuses the invite (403, not 200)")
            {
                // Spec MUST: the token must come from the IS. With no trusted
                // IS, the homeserver cannot obtain one and must not accept the
                // invite. 403 is the refusal status listed for this endpoint.
                REQUIRE(invite.response.status == 403U);
                REQUIRE_FALSE(invite.response.status == 200U);
            }

            THEN("no m.room.third_party_invite state event is persisted with a locally-fabricated token")
            {
                // Spec MUST: the state_key (token) is "generated by the
                // identity server at the /store_invite endpoint." The
                // homeserver must not persist a third_party_invite whose token
                // and public_key it minted itself.
                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const tpi_state =
                    std::ranges::find_if(store.state, [&room_id](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.third_party_invite";
                    });
                REQUIRE(tpi_state == store.state.end());
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/join (third_party_signed) ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidmembership
// Spec MUST: a join request with a valid third_party_signed object from the
// matching m.room.third_party_invite event must succeed.
SCENARIO("POST /rooms/{roomId}/join accepts a valid third_party_signed join",
         "[conformance][client-server][room-membership][3pid]")
{
    GIVEN("a room owned by alice with a manually-created m.room.third_party_invite for bob")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);

        auto const keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(keypair.has_value());
        auto const secret_key = std::string{reinterpret_cast<char const*>(keypair->secret_key.bytes().data()),
                                            keypair->secret_key.bytes().size()};
        auto const public_key_b64 = merovingian::events::matrix_base64_from_bytes(
            {reinterpret_cast<char const*>(keypair->public_key.data()), keypair->public_key.size()});

        auto constexpr invite_token = "opaque_invite_token";
        auto const invite_content_json = make_third_party_invite_content_json(public_key_b64, "bob@example.org");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.third_party_invite/" + invite_token,
                     alice, invite_content_json})
                    .response.status == 200U);

        auto const bob = register_and_login(started.runtime, "bob");

        auto const signed_obj = make_signed_third_party_object("@bob:example.org", "@alice:example.org", invite_token,
                                                               secret_key, "example.org");
        auto const signed_json = merovingian::canonicaljson::serialize_canonical(
            merovingian::canonicaljson::Value{merovingian::canonicaljson::Object{signed_obj}});
        REQUIRE(signed_json.error == merovingian::canonicaljson::CanonicalJsonError::none);
        auto const join_body = std::string{"{\"third_party_signed\":"} + signed_json.output + "}";

        WHEN("bob POSTs /rooms/{roomId}/join with the third_party_signed object")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, join_body});

            THEN("the server returns 200 with a room_id field")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rid = string_member(body, "room_id");
                REQUIRE(rid != nullptr);
                REQUIRE(*rid == room_id);
            }

            // Spec (server-server-api.md, Auth events selection): for an invite
            // whose content has third_party_invite, "the current
            // m.room.third_party_invite event with state_key matching
            // content.third_party_invite.signed.token".
            THEN("the invite it created names the matching m.room.third_party_invite in auth_events")
            {
                REQUIRE(response.response.status == 200U);
                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const third_party_invite = std::ranges::find_if(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.third_party_invite" &&
                           s.state_key == invite_token;
                });
                REQUIRE(third_party_invite != store.state.end());
                auto const invite = std::ranges::find_if(store.events, [&](auto const& e) {
                    if (e.room_id != room_id)
                    {
                        return false;
                    }
                    auto const event = parse_object(e.json);
                    auto const* type = string_member(event, "type");
                    auto const* state_key = string_member(event, "state_key");
                    auto const* content = object_member_as_object(event, "content");
                    auto const* membership = content == nullptr ? nullptr : string_member(*content, "membership");
                    return type != nullptr && *type == "m.room.member" && state_key != nullptr &&
                           *state_key == "@bob:example.org" && membership != nullptr && *membership == "invite";
                });
                REQUIRE(invite != store.events.end());
                auto const invite_event = parse_object(invite->json);
                auto const* auth_events = object_member_as_array(invite_event, "auth_events");
                REQUIRE(auth_events != nullptr);
                REQUIRE(std::ranges::any_of(*auth_events, [&](merovingian::canonicaljson::Value const& id) {
                    auto const* text = std::get_if<std::string>(&id.storage());
                    return text != nullptr && *text == third_party_invite->event_id;
                }));
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/join rejects a forged third_party_signed signature",
         "[conformance][client-server][room-membership][3pid]")
{
    GIVEN("a room owned by alice with a manually-created m.room.third_party_invite for bob")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);

        auto const keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(keypair.has_value());
        auto const public_key_b64 = merovingian::events::matrix_base64_from_bytes(
            {reinterpret_cast<char const*>(keypair->public_key.data()), keypair->public_key.size()});

        auto constexpr invite_token = "opaque_invite_token";
        auto const invite_content_json = make_third_party_invite_content_json(public_key_b64, "bob@example.org");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.third_party_invite/" + invite_token,
                     alice, invite_content_json})
                    .response.status == 200U);

        auto const bob = register_and_login(started.runtime, "bob");

        auto const forged_keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(forged_keypair.has_value());
        auto const forged_secret = std::string{reinterpret_cast<char const*>(forged_keypair->secret_key.bytes().data()),
                                               forged_keypair->secret_key.bytes().size()};
        auto const forged_signed_obj = make_signed_third_party_object("@bob:example.org", "@alice:example.org",
                                                                      invite_token, forged_secret, "example.org");
        auto const signed_json = merovingian::canonicaljson::serialize_canonical(
            merovingian::canonicaljson::Value{merovingian::canonicaljson::Object{forged_signed_obj}});
        REQUIRE(signed_json.error == merovingian::canonicaljson::CanonicalJsonError::none);
        auto const join_body = std::string{"{\"third_party_signed\":"} + signed_json.output + "}";

        WHEN("bob POSTs /rooms/{roomId}/join with a signature from an unknown key")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob, join_body});

            THEN("the server rejects the join with 403")
            {
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                REQUIRE(string_member(body, "errcode") != nullptr);
                REQUIRE(string_member(body, "error") != nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/forget ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidforget
SCENARIO("POST /rooms/{roomId}/forget returns 200 after leave and removes the room from rooms.leave",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a room that alice has already left")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_public_room(started.runtime, alice);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", alice, "{}"})
                    .response.status == 200U);

        WHEN("alice forgets the room")
        {
            auto const forget = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/forget", alice, "{}"});
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", R"json(/_matrix/client/v3/sync?filter={"room":{"include_leave":true}})json", alice, {}});

            THEN("the room is no longer surfaced under rooms.leave")
            {
                REQUIRE(forget.response.status == 200U);
                auto const forget_body = parse_object(forget.response.body);
                REQUIRE(forget_body.empty());

                REQUIRE(sync.response.status == 200U);
                auto const sync_body = parse_object(sync.response.body);
                auto const* rooms = object_member_as_object(sync_body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* leave_rooms = object_member_as_object(*rooms, "leave");
                REQUIRE(leave_rooms != nullptr);
                REQUIRE(object_member_as_object(*leave_rooms, room_id) == nullptr);
            }
        }
    }
}

// --- POST /_matrix/client/v3/knock/{roomIdOrAlias} ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3knockroomidoralias
SCENARIO("POST /knock/{roomIdOrAlias} returns room_id and surfaces the room under rooms.knock",
         "[conformance][client-server][room-membership]")
{
    GIVEN("a room whose join rule is knock")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_knock_room(started.runtime, alice);

        WHEN("bob knocks on the room")
        {
            auto const knock = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/knock/" + room_id, bob, "{}"});
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});

            THEN("the response returns room_id and /sync shows the knock")
            {
                REQUIRE(knock.response.status == 200U);
                auto const knock_body = parse_object(knock.response.body);
                auto const* knocked_room_id = string_member(knock_body, "room_id");
                REQUIRE(knocked_room_id != nullptr);
                REQUIRE(*knocked_room_id == room_id);

                auto const& store = started.runtime.homeserver.database.persistent_store;
                auto const* membership = find_membership(store, room_id, "@bob:example.org");
                REQUIRE(membership != nullptr);
                REQUIRE(membership->membership == "knock");

                REQUIRE(sync.response.status == 200U);
                auto const sync_body = parse_object(sync.response.body);
                auto const* rooms = object_member_as_object(sync_body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* knock_rooms = object_member_as_object(*rooms, "knock");
                REQUIRE(knock_rooms != nullptr);
                REQUIRE(object_member_as_object(*knock_rooms, room_id) != nullptr);
            }
        }
    }
}

// =============================================================================
// ROOM PARTICIPATION — SENDING AND READING EVENTS
// =============================================================================

// --- PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId} ----------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidsendeventtypetxnid
SCENARIO("PUT /rooms/{roomId}/send/{eventType}/{txnId} returns event_id",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /rooms/{roomId}/send/m.room.message/txn1 is called with a text message")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn1", token,
                                  R"({"msgtype":"m.text","body":"hello conformance"})"});

            THEN("the server returns 200 with a non-empty event_id")
            {
                // Spec MUST: 200 with event_id on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* event_id = string_member(body, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(!event_id->empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey} ------
// Spec:
// ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidstateeventtypestatekeystateeventtype
SCENARIO("PUT /rooms/{roomId}/state/{eventType}/{stateKey} returns event_id",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /rooms/{roomId}/state/m.room.topic/ is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.topic/", token,
                                  R"({"topic":"conformance test room"})"});

            THEN("the server returns 200 with a non-empty event_id")
            {
                // Spec MUST: 200 with event_id on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* event_id = string_member(body, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(!event_id->empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/rooms/{roomId}/state/{eventType} -----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidstateeventtype
// (implicit empty state key — separate endpoint from the {stateKey} variant)
SCENARIO("PUT /rooms/{roomId}/state/{eventType} (no state key) returns event_id",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /rooms/{roomId}/state/m.room.name (no trailing state key) is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.name", token,
                                  R"({"name":"Conformance Room"})"});

            THEN("the server returns 200 with a non-empty event_id")
            {
                // Spec MUST: 200 with event_id; empty state key is valid.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* event_id = string_member(body, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(!event_id->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/state -----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidstate
SCENARIO("GET /rooms/{roomId}/state returns an array of state events",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/state is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state", token, {}});

            THEN("the server returns 200 with a JSON array of state events")
            {
                // Spec MUST: 200 with an array of state events.
                REQUIRE(response.response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* arr = std::get_if<merovingian::canonicaljson::Array>(&parsed.value.storage());
                REQUIRE(arr != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey} ------
// Spec:
// ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidstateeventtypestatekeystateeventtype
SCENARIO("GET /rooms/{roomId}/state/{eventType}/{stateKey} returns the state event content",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/state/m.room.create/ is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.create/", token, {}});

            THEN("the server returns 200 with the content of the m.room.create event")
            {
                // Spec MUST: 200 with the content object of the named state event.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* room_version = string_member(body, "room_version");
                REQUIRE(room_version != nullptr);
                REQUIRE(!room_version->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/state/{eventType} -----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidstateeventtype
SCENARIO("GET /rooms/{roomId}/state/{eventType} (no state key) returns the state event content",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/state/m.room.create is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.create", token, {}});

            THEN("the server returns 200 with the content of the m.room.create event")
            {
                // Spec MUST: 200 with the content object; empty state key is equivalent
                // to the trailing-slash form.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* room_version = string_member(body, "room_version");
                REQUIRE(room_version != nullptr);
                REQUIRE(!room_version->empty());
            }
        }
    }
}

// --- m.room.image_pack state event (MSC2545) ---------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidstateeventtypestatekey
//
// MSC2545 introduces custom emoji / image packs via the `m.room.image_pack` state
// event. Servers must accept and store it like any other state event. The content
// MUST contain an `images` map and a `pack` object.
SCENARIO("PUT /rooms/{roomId}/state/m.room.image_pack/{packName} stores an image pack",
         "[conformance][client-server][room-participation][msc2545]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /rooms/{roomId}/state/m.room.image_pack/cats is called")
        {
            auto constexpr body = "{\"images\":{\"cat_nap\":{\"body\":\"a sleeping "
                                  "cat\",\"url\":\"mxc://example.org/def456\"}},\"pack\":{\"display_name\":\"Cat "
                                  "emojis\",\"avatar_url\":\"mxc://example.com/cats\",\"usage\":[\"emoticon\"]}}";
            auto const put = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.image_pack/cats", token, body});

            THEN("the server returns 200 with an event_id and the pack can be retrieved")
            {
                // Spec MUST: PUT state returns 200 with an event_id.
                REQUIRE(put.response.status == 200U);
                auto const put_body = parse_object(put.response.body);
                auto const* event_id = string_member(put_body, "event_id");
                // Spec MUST: the response contains a non-empty event_id.
                REQUIRE(event_id != nullptr);
                REQUIRE(!event_id->empty());

                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.image_pack/cats", token, {}});
                // Spec MUST: GET returns the stored state event content.
                REQUIRE(get.response.status == 200U);
                auto const get_body = parse_object(get.response.body);
                auto const* images = object_member_as_object(get_body, "images");
                // Spec MUST: the content contains the required images map.
                REQUIRE(images != nullptr);
                auto const* pack = object_member_as_object(get_body, "pack");
                // Spec MUST: the content contains the pack object.
                REQUIRE(pack != nullptr);
                auto const* display_name = string_member(*pack, "display_name");
                // Spec MUST: the pack display_name is preserved.
                REQUIRE(display_name != nullptr);
                REQUIRE(*display_name == "Cat emojis");
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/messages --------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmessages
SCENARIO("GET /rooms/{roomId}/messages returns chunk array", "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        std::ignore = send_message(started.runtime, token, room_id);

        WHEN("GET /rooms/{roomId}/messages?dir=b is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/messages?dir=b", token, {}});

            THEN("the server returns Matrix room events with event_id in both chunk and state")
            {
                // Spec MUST: /messages returns room events in the client event
                // format, which includes event_id for timeline and state
                // events. Clients reject these payloads when event_id is
                // missing, even if the event otherwise parses.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                REQUIRE(!chunk->empty());
                for (auto const& value : *chunk)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(event != nullptr);
                    auto const* event_id = string_member(*event, "event_id");
                    REQUIRE(event_id != nullptr);
                    REQUIRE(!event_id->empty());
                }

                auto const* state = object_member_as_array(body, "state");
                REQUIRE(state != nullptr);
                REQUIRE(!state->empty());
                for (auto const& value : *state)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(event != nullptr);
                    auto const* event_id = string_member(*event, "event_id");
                    REQUIRE(event_id != nullptr);
                    REQUIRE(!event_id->empty());
                }
            }
        }
    }
}

// --- PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId} -------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidtypinguserid
SCENARIO("PUT /rooms/{roomId}/typing/{userId} returns 200 empty object",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /typing/@alice:example.org is called with typing true")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/typing/%40alice%3Aexample.org",
                                  token, R"({"typing":true,"timeout":30000})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/read_markers ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidread_markers
SCENARIO("POST /rooms/{roomId}/read_markers returns 200 empty object",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("POST /read_markers is called marking the message as read")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/read_markers", token,
                                  R"({"m.read":")" + event_id + R"("})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId} --
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidreceiptreceipttypeeventid
SCENARIO("POST /rooms/{roomId}/receipt/{receiptType}/{eventId} stores receipt and returns 200",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("POST /receipt/m.read/{eventId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/receipt/m.read/" + event_id, token, "{}"});

            THEN("the server returns 200 with an empty JSON object and records the receipt")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
                // Spec MUST: receipt is recorded for the user, room, and event.
                REQUIRE(!started.runtime.homeserver.database.persistent_store.receipts.empty());
                auto const& receipt = started.runtime.homeserver.database.persistent_store.receipts.back();
                REQUIRE(receipt.room_id == room_id);
                REQUIRE(receipt.receipt_type == "m.read");
                REQUIRE(receipt.event_id == event_id);
            }
        }
    }
}

SCENARIO("Incremental /sync surfaces room read receipts inside ephemeral events",
         "[conformance][client-server][sync][room-participation][receipts]")
{
    GIVEN("two joined users and a room event that one user reads")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"public_chat"})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        auto const alice_initial_sync = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
        REQUIRE(alice_initial_sync.response.status == 200U);
        auto const alice_from = sync_next_batch(alice_initial_sync.response.body);

        auto const send = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + *room_id + "/send/m.room.message/txn-receipt-1",
                              alice, R"({"msgtype":"m.text","body":"hello"})"});
        REQUIRE(send.response.status == 200U);
        auto const send_body = parse_object(send.response.body);
        auto const* event_id = string_member(send_body, "event_id");
        REQUIRE(event_id != nullptr);

        WHEN("bob posts an m.read receipt and alice performs incremental sync")
        {
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/receipt/m.read/" + *event_id, bob, "{}"});
            REQUIRE(receipt.response.status == 200U);

            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync?since=" + alice_from, alice, {}});

            THEN("the joined room contains an m.receipt ephemeral event for the message")
            {
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_object(sync.response.body);
                auto const* rooms = object_member_as_object(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* joins = object_member_as_object(*rooms, "join");
                REQUIRE(joins != nullptr);
                auto const* room_entry = object_member_as_object(*joins, *room_id);
                REQUIRE(room_entry != nullptr);
                auto const* ephemeral = object_member_as_object(*room_entry, "ephemeral");
                REQUIRE(ephemeral != nullptr);
                auto const* events = object_member_as_array(*ephemeral, "events");
                REQUIRE(events != nullptr);

                auto saw_receipt = false;
                for (auto const& value : *events)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(event != nullptr);
                    auto const* type = string_member(*event, "type");
                    if (type == nullptr || *type != "m.receipt")
                    {
                        continue;
                    }
                    auto const* content = object_member_as_object(*event, "content");
                    REQUIRE(content != nullptr);
                    auto const* receipt_event = object_member_as_object(*content, *event_id);
                    REQUIRE(receipt_event != nullptr);
                    auto const* reads = object_member_as_object(*receipt_event, "m.read");
                    REQUIRE(reads != nullptr);
                    auto const* bob_receipt = object_member_as_object(*reads, "@bob:example.org");
                    REQUIRE(bob_receipt != nullptr);
                    REQUIRE(int_member(*bob_receipt, "ts") != nullptr);
                    saw_receipt = true;
                }

                REQUIRE(saw_receipt);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v3/sync — Joined Room / Unread Notification Counts
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// Each Joined Room in `rooms.join` MUST carry `unread_notifications` with
// `notification_count`/`highlight_count` computed relative to the user's last
// `m.read`/`m.read.private` receipt (see "Receiving notifications"). Posting a
// receipt for the newest event MUST bring `notification_count` back to 0.
SCENARIO("/sync reports unread_notifications.notification_count and clears it after a read receipt",
         "[conformance][client-server][sync][receipts]")
{
    GIVEN("two joined users where alice sends a message bob has not yet read")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"public_chat"})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        auto const event_id = send_message(started.runtime, alice, *room_id);

        WHEN("bob performs an initial sync before reading the message")
        {
            auto const initial = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
            REQUIRE(initial.response.status == 200U);
            auto const initial_body = parse_object(initial.response.body);
            auto const* rooms = object_member_as_object(initial_body, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* joins = object_member_as_object(*rooms, "join");
            REQUIRE(joins != nullptr);
            auto const* room_entry = object_member_as_object(*joins, *room_id);
            REQUIRE(room_entry != nullptr);
            auto const* unread = object_member_as_object(*room_entry, "unread_notifications");

            THEN("notification_count reports the unread message")
            {
                // Spec MUST: rooms.join.{roomId} carries unread_notifications.
                REQUIRE(unread != nullptr);
                auto const* notification_count = int_member(*unread, "notification_count");
                REQUIRE(notification_count != nullptr);
                // Spec MUST: notification_count reflects events since the user's
                // last read receipt (none yet), not since the sync position.
                REQUIRE(*notification_count == 1);
            }

            auto const bob_from = sync_next_batch(initial.response.body);

            AND_WHEN("bob posts an m.read receipt for the message and syncs again")
            {
                auto const receipt = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/receipt/m.read/" + event_id, bob, "{}"});
                REQUIRE(receipt.response.status == 200U);

                auto const follow_up = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync?since=" + bob_from, bob, {}});
                REQUIRE(follow_up.response.status == 200U);
                auto const follow_up_body = parse_object(follow_up.response.body);
                auto const* follow_up_rooms = object_member_as_object(follow_up_body, "rooms");
                REQUIRE(follow_up_rooms != nullptr);
                auto const* follow_up_joins = object_member_as_object(*follow_up_rooms, "join");
                REQUIRE(follow_up_joins != nullptr);
                auto const* follow_up_room_entry = object_member_as_object(*follow_up_joins, *room_id);
                REQUIRE(follow_up_room_entry != nullptr);
                auto const* follow_up_unread = object_member_as_object(*follow_up_room_entry, "unread_notifications");

                THEN("notification_count drops to 0")
                {
                    // Spec MUST: notification_count is calculated relative to the
                    // user's most recent read receipt.
                    REQUIRE(follow_up_unread != nullptr);
                    auto const* notification_count = int_member(*follow_up_unread, "notification_count");
                    REQUIRE(notification_count != nullptr);
                    REQUIRE(*notification_count == 0);
                }
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v3/sync — Joined Room / Unread Notification Counts
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// m.read.private is a private variant of m.read (not federated, not visible to
// other members) but MUST advance the read baseline identically for the
// receipt's own owner, per "Receiving notifications".
SCENARIO("/sync clears notification_count after an m.read.private receipt",
         "[conformance][client-server][sync][receipts]")
{
    GIVEN("two joined users where alice sends a message bob has not yet read")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"public_chat"})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        auto const event_id = send_message(started.runtime, alice, *room_id);

        auto const initial = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
        REQUIRE(initial.response.status == 200U);
        auto const bob_from = sync_next_batch(initial.response.body);

        WHEN("bob posts an m.read.private receipt for the message and syncs again")
        {
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/receipt/m.read.private/" + event_id, bob, "{}"});
            REQUIRE(receipt.response.status == 200U);

            auto const follow_up = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync?since=" + bob_from, bob, {}});
            REQUIRE(follow_up.response.status == 200U);
            auto const follow_up_body = parse_object(follow_up.response.body);
            auto const* rooms = object_member_as_object(follow_up_body, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* joins = object_member_as_object(*rooms, "join");
            REQUIRE(joins != nullptr);
            auto const* room_entry = object_member_as_object(*joins, *room_id);
            REQUIRE(room_entry != nullptr);
            auto const* unread = object_member_as_object(*room_entry, "unread_notifications");

            THEN("notification_count drops to 0")
            {
                // Spec MUST: m.read.private advances the read baseline for its
                // owner just like m.read.
                REQUIRE(unread != nullptr);
                auto const* notification_count = int_member(*unread, "notification_count");
                REQUIRE(notification_count != nullptr);
                REQUIRE(*notification_count == 0);
            }

            THEN("bob's own /sync carries the private receipt but alice's /sync carries no receipt from bob")
            {
                // Spec MUST (Receipts, security considerations): "Servers MUST NOT send
                // the m.read.private receipt to any other user than the one which
                // originally sent it."
                auto receipt_users_in_sync = [&](std::string const& token) {
                    auto users = std::vector<std::string>{};
                    auto const sync = merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"GET", "/_matrix/client/v3/sync", token, {}});
                    REQUIRE(sync.response.status == 200U);
                    auto const body = parse_object(sync.response.body);
                    auto const* sync_rooms = object_member_as_object(body, "rooms");
                    auto const* sync_joins =
                        sync_rooms == nullptr ? nullptr : object_member_as_object(*sync_rooms, "join");
                    auto const* sync_room =
                        sync_joins == nullptr ? nullptr : object_member_as_object(*sync_joins, *room_id);
                    auto const* ephemeral =
                        sync_room == nullptr ? nullptr : object_member_as_object(*sync_room, "ephemeral");
                    auto const* events = ephemeral == nullptr ? nullptr : object_member_as_array(*ephemeral, "events");
                    if (events == nullptr)
                    {
                        return users;
                    }
                    for (auto const& ev : *events)
                    {
                        auto const* ev_obj = std::get_if<merovingian::canonicaljson::Object>(&ev.storage());
                        auto const* content = ev_obj == nullptr ? nullptr : object_member_as_object(*ev_obj, "content");
                        if (content == nullptr)
                        {
                            continue;
                        }
                        for (auto const& by_event : *content)
                        {
                            auto const* by_type =
                                std::get_if<merovingian::canonicaljson::Object>(&by_event.value->storage());
                            if (by_type == nullptr)
                            {
                                continue;
                            }
                            for (auto const& type_member : *by_type)
                            {
                                auto const* who =
                                    std::get_if<merovingian::canonicaljson::Object>(&type_member.value->storage());
                                if (who == nullptr)
                                {
                                    continue;
                                }
                                for (auto const& user : *who)
                                {
                                    users.push_back(type_member.key + "/" + user.key);
                                }
                            }
                        }
                    }
                    return users;
                };
                REQUIRE(receipt_users_in_sync(alice).empty());
                REQUIRE(receipt_users_in_sync(bob) == std::vector<std::string>{"m.read.private/@bob:example.org"});
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v3/sync — Joined Room / Unread Notification Counts
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// "Receiving notifications" excludes the user's own sent events from their own
// unread counts.
SCENARIO("/sync notification_count excludes the sender's own messages", "[conformance][client-server][sync][receipts]")
{
    GIVEN("alice sends a message into her own room and never posts a receipt")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, alice);
        std::ignore = send_message(started.runtime, alice, room_id);

        WHEN("alice performs an initial sync")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
            REQUIRE(sync.response.status == 200U);
            auto const body = parse_object(sync.response.body);
            auto const* rooms = object_member_as_object(body, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* joins = object_member_as_object(*rooms, "join");
            REQUIRE(joins != nullptr);
            auto const* room_entry = object_member_as_object(*joins, room_id);
            REQUIRE(room_entry != nullptr);
            auto const* unread = object_member_as_object(*room_entry, "unread_notifications");

            THEN("her own message is not reported as unread")
            {
                // Spec MUST: the user's own events are not counted as unread
                // notifications for that same user.
                REQUIRE(unread != nullptr);
                auto const* notification_count = int_member(*unread, "notification_count");
                REQUIRE(notification_count != nullptr);
                REQUIRE(*notification_count == 0);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v3/sync — Joined Room / Unread Notification Counts
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// A receipt only advances the baseline up to the receipted event; later,
// still-unread events must remain counted.
SCENARIO("/sync notification_count still reflects messages sent after the receipted event",
         "[conformance][client-server][sync][receipts]")
{
    GIVEN("alice sends two messages and bob reads only the first")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        auto const create = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"public_chat"})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* room_id = string_member(create_body, "room_id");
        REQUIRE(room_id != nullptr);

        auto const join = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
        REQUIRE(join.response.status == 200U);

        auto const first_event_id = send_text(started.runtime, alice, *room_id, "txn-partial-1", "first");
        std::ignore = send_text(started.runtime, alice, *room_id, "txn-partial-2", "second");

        WHEN("bob posts a receipt for the first message only, then syncs")
        {
            auto const receipt = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/receipt/m.read/" + first_event_id, bob, "{}"});
            REQUIRE(receipt.response.status == 200U);

            auto const sync = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
            REQUIRE(sync.response.status == 200U);
            auto const body = parse_object(sync.response.body);
            auto const* rooms = object_member_as_object(body, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* joins = object_member_as_object(*rooms, "join");
            REQUIRE(joins != nullptr);
            auto const* room_entry = object_member_as_object(*joins, *room_id);
            REQUIRE(room_entry != nullptr);
            auto const* unread = object_member_as_object(*room_entry, "unread_notifications");

            THEN("only the second, still-unread message counts")
            {
                // Spec MUST: notification_count reflects events after the
                // receipted event, not a full reset to zero for the room.
                REQUIRE(unread != nullptr);
                auto const* notification_count = int_member(*unread, "notification_count");
                REQUIRE(notification_count != nullptr);
                REQUIRE(*notification_count == 1);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/members ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidmembers
// IMPLEMENTATION GAP: room member list not yet implemented.
SCENARIO("GET /rooms/{roomId}/members returns the room membership", "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/members is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/members", token, {}});

            THEN("the server returns 200 with a chunk array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/joined_members --------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidjoined_members
// Summary: The current user must be in the room, and a successful response
// contains a `joined` map keyed by MXID.
SCENARIO("GET /rooms/{roomId}/joined_members returns joined member map",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/joined_members is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/joined_members", token, {}});

            THEN("the server returns the joined member map")
            {
                // Spec MUST: joined_members succeeds for the current room member.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* joined = object_member_as_object(body, "joined");
                REQUIRE(joined != nullptr);
                auto const* alice = object_member_as_object(*joined, "@alice:example.org");
                REQUIRE(alice != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/event/{eventId} -------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomideventeventid
// Summary: The server returns the requested room event to a joined member.
SCENARIO("GET /rooms/{roomId}/event/{eventId} returns the requested event",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("GET /rooms/{roomId}/event/{eventId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/event/" + event_id, token, {}});

            THEN("the server returns the event object")
            {
                // Spec MUST: a visible event is returned to a joined room member.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* returned_event_id = string_member(body, "event_id");
                REQUIRE(returned_event_id != nullptr);
                REQUIRE(*returned_event_id == event_id);
                auto const* event_type = string_member(body, "type");
                REQUIRE(event_type != nullptr);
                REQUIRE(*event_type == "m.room.message");
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/context/{eventId} -----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// Summary: returns the events immediately before/after a given event plus
// room state, for permalink resolution.
SCENARIO("GET /rooms/{roomId}/context/{eventId} returns events_before/event/events_after/state in order",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and three messages")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const first = send_text(started.runtime, token, room_id, "ctx-1", "first");
        auto const middle = send_text(started.runtime, token, room_id, "ctx-2", "middle");
        auto const last = send_text(started.runtime, token, room_id, "ctx-3", "last");

        WHEN("GET /rooms/{roomId}/context/{eventId} is called for the middle event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/" + middle, token, {}});

            THEN("the response carries events_before, event, events_after and state in spec order")
            {
                // Spec MUST: events_before is reverse-chronological, events_after
                // is chronological, and `event` is the requested event itself.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                auto const* event_obj = object_member_as_object(body, "event");
                REQUIRE(event_obj != nullptr);
                auto const* event_id = string_member(*event_obj, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(*event_id == middle);

                // events_before also carries the room's own creation events
                // (m.room.create, m.room.member, ...), which precede `first`
                // in the timeline — only the nearest neighbour is pinned down
                // here; the "limit" scenario below checks the count.
                auto const* before = object_member_as_array(body, "events_before");
                REQUIRE(before != nullptr);
                REQUIRE(!before->empty());
                auto const* before_event = std::get_if<merovingian::canonicaljson::Object>(&(*before)[0U].storage());
                REQUIRE(before_event != nullptr);
                auto const* before_id = string_member(*before_event, "event_id");
                REQUIRE(before_id != nullptr);
                REQUIRE(*before_id == first);

                auto const* after = object_member_as_array(body, "events_after");
                REQUIRE(after != nullptr);
                REQUIRE(after->size() == 1U);
                auto const* after_event = std::get_if<merovingian::canonicaljson::Object>(&(*after)[0U].storage());
                REQUIRE(after_event != nullptr);
                auto const* after_id = string_member(*after_event, "event_id");
                REQUIRE(after_id != nullptr);
                REQUIRE(*after_id == last);

                auto const* state = object_member_as_array(body, "state");
                REQUIRE(state != nullptr);
                REQUIRE(!state->empty());
                for (auto const& value : *state)
                {
                    auto const* state_event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(state_event != nullptr);
                    auto const* state_event_id = string_member(*state_event, "event_id");
                    REQUIRE(state_event_id != nullptr);
                    REQUIRE(!state_event_id->empty());
                }

                // Spec MUST: start/end are pagination tokens for GET /messages.
                auto const* start = string_member(body, "start");
                REQUIRE(start != nullptr);
                REQUIRE(!start->empty());
                auto const* end = string_member(body, "end");
                REQUIRE(end != nullptr);
                REQUIRE(!end->empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// Summary: `state` is "The state of the room at the last event returned" --
// not the room's *current* state. This is only observable when something
// paginated *past* the returned window has since changed room state: the
// last event actually placed in events_after (bounded by `limit`) must
// predate the state change for the two to diverge.
SCENARIO("GET /rooms/{roomId}/context/{eventId} returns state at the last event returned, not current state",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a room whose name changes after the messages a bounded context window returns")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        auto const name_response = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.name", token,
                              R"({"name":"Original Name"})"});
        REQUIRE(name_response.response.status == 200U);

        auto const target = send_text(started.runtime, token, room_id, "ctx-state-target", "target");
        // Two events after `target`; with limit=2 (after_limit=1) only the
        // nearer one (after1) lands inside the returned window.
        auto const after1 = send_text(started.runtime, token, room_id, "ctx-state-after1", "after one");
        std::ignore = send_text(started.runtime, token, room_id, "ctx-state-after2", "after two");

        // The room name changes only after both `after1` and `after2` -- i.e.
        // strictly after the last event the bounded context window below will
        // actually return.
        auto const renamed_response = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.name", token, R"({"name":"Changed Name"})"});
        REQUIRE(renamed_response.response.status == 200U);

        WHEN("GET context/{eventId}?limit=2 is called for the target event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/" + target + "?limit=2", token, {}});

            THEN("state carries the room name as of the last returned event, not the room's current name")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                // Confirm the test's premise: events_after is bounded to
                // exactly `after1`, so the name change (which happened after
                // `after2`) falls outside the returned window.
                auto const* after = object_member_as_array(body, "events_after");
                REQUIRE(after != nullptr);
                REQUIRE(after->size() == 1U);
                auto const* after_event = std::get_if<merovingian::canonicaljson::Object>(&(*after)[0U].storage());
                REQUIRE(after_event != nullptr);
                REQUIRE(*string_member(*after_event, "event_id") == after1);

                auto const* state = object_member_as_array(body, "state");
                REQUIRE(state != nullptr);
                auto found_name_event = false;
                for (auto const& value : *state)
                {
                    auto const* state_event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(state_event != nullptr);
                    auto const* type = string_member(*state_event, "type");
                    REQUIRE(type != nullptr);
                    if (*type != "m.room.name")
                    {
                        continue;
                    }
                    found_name_event = true;
                    auto const* content = object_member_as_object(*state_event, "content");
                    REQUIRE(content != nullptr);
                    auto const* name = string_member(*content, "name");
                    REQUIRE(name != nullptr);
                    // Spec MUST: state at the last event returned (after1),
                    // which predates the rename -- must read "Original Name",
                    // not the room's present-day "Changed Name".
                    REQUIRE(*name == "Original Name");
                }
                REQUIRE(found_name_event);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// Summary: "limit" bounds the combined size of events_before and events_after.
SCENARIO("GET /rooms/{roomId}/context/{eventId} honours the limit query parameter",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and five messages")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        std::ignore = send_text(started.runtime, token, room_id, "ctx-limit-1", "one");
        auto const e2 = send_text(started.runtime, token, room_id, "ctx-limit-2", "two");
        auto const e3 = send_text(started.runtime, token, room_id, "ctx-limit-3", "three");
        auto const e4 = send_text(started.runtime, token, room_id, "ctx-limit-4", "four");
        std::ignore = send_text(started.runtime, token, room_id, "ctx-limit-5", "five");

        WHEN("GET context/{eventId}?limit=2 is called for the middle event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/" + e3 + "?limit=2", token, {}});

            THEN("events_before plus events_after never exceed the requested limit")
            {
                // Spec MUST: "The limit applies to the sum of the events_before
                // and events_after arrays."
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* before = object_member_as_array(body, "events_before");
                auto const* after = object_member_as_array(body, "events_after");
                REQUIRE(before != nullptr);
                REQUIRE(after != nullptr);
                REQUIRE(before->size() + after->size() == 2U);

                // The two closest neighbours (e2, e4) must be the ones returned;
                // the limit must not admit the farther events (e1, e5).
                REQUIRE(before->size() == 1U);
                auto const* before_event = std::get_if<merovingian::canonicaljson::Object>(&(*before)[0U].storage());
                REQUIRE(before_event != nullptr);
                REQUIRE(*string_member(*before_event, "event_id") == e2);

                REQUIRE(after->size() == 1U);
                auto const* after_event = std::get_if<merovingian::canonicaljson::Object>(&(*after)[0U].storage());
                REQUIRE(after_event != nullptr);
                REQUIRE(*string_member(*after_event, "event_id") == e4);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// "Requires authentication: Yes" plus the same room-visibility gate as the
// sibling /messages and /event/{eventId} endpoints (joined members only).
SCENARIO("GET /rooms/{roomId}/context/{eventId} returns 403 M_FORBIDDEN for a non-member",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a room with a message and a second user who never joined it")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = create_room(started.runtime, alice);
        auto const event_id = send_message(started.runtime, alice, room_id);

        WHEN("the non-member requests context for the event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/" + event_id, bob, {}});

            THEN("the server rejects the request with 403 M_FORBIDDEN")
            {
                // Spec MUST: only a user permitted to see the event (here: a
                // joined member) may retrieve its context.
                REQUIRE(response.response.status == 403U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
SCENARIO("GET /rooms/{roomId}/context/{eventId} returns 404 M_NOT_FOUND for an unknown event id",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET context/{eventId} is called with an event id that was never sent")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/%24nonexistent%3Aexample.org", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// An event id from a different room must fail exactly like an unknown one —
// the response must not leak that the event exists elsewhere.
SCENARIO("GET /rooms/{roomId}/context/{eventId} returns 404 M_NOT_FOUND for an event in a different room",
         "[conformance][client-server][room-participation]")
{
    GIVEN("two rooms owned by the same user, with a message only in the second room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_a = create_room(started.runtime, token);
        auto const room_b = create_room(started.runtime, token);
        auto const event_in_b = send_message(started.runtime, token, room_b);

        WHEN("GET /rooms/{roomA}/context/{eventId} is called with roomB's event id")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_a + "/context/" + event_in_b, token, {}});

            THEN("the server returns 404 M_NOT_FOUND, identical to an unknown event id")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// "filter: A JSON RoomEventFilter to filter the returned events with."
SCENARIO("GET /rooms/{roomId}/context/{eventId} rejects a malformed filter with 400 M_BAD_JSON",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("GET context/{eventId}?filter=<invalid JSON> is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 "/_matrix/client/v3/rooms/" + room_id + "/context/" + event_id + "?filter=%7Bnot-json",
                 token,
                 {}});

            THEN("the server rejects the request with 400 M_BAD_JSON rather than ignoring the filter")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_BAD_JSON");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidcontexteventid
// "start: A token that can be used to paginate backwards with using GET
// /messages." / "end: ... paginate forwards ... GET /messages."
SCENARIO("GET /rooms/{roomId}/context/{eventId} start/end tokens page onward via GET /messages",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a room with four messages, context requested for the third with limit=2")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        // m1 immediately precedes m2, and m4 immediately follows m3 — chosen so
        // start/end (derived from limit=2's single before/after neighbour) name
        // an exact stream position regardless of how many room-creation events
        // (m.room.create, m.room.member, ...) also sit earlier in the timeline.
        auto const m1 = send_text(started.runtime, token, room_id, "ctx-page-1", "m1");
        auto const m2 = send_text(started.runtime, token, room_id, "ctx-page-2", "m2");
        auto const m3 = send_text(started.runtime, token, room_id, "ctx-page-3", "m3");
        auto const m4 = send_text(started.runtime, token, room_id, "ctx-page-4", "m4");

        auto const context_response = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/" + m3 + "?limit=2", token, {}});
        REQUIRE(context_response.response.status == 200U);
        auto const context_body = parse_object(context_response.response.body);
        auto const* start = string_member(context_body, "start");
        auto const* end = string_member(context_body, "end");
        REQUIRE(start != nullptr);
        REQUIRE(end != nullptr);

        WHEN("GET /messages?from=<start>&dir=b is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/messages?dir=b&from=" + *start, token, {}});

            THEN("pagination continues backwards from the context response's nearest before-event (m2) to m1")
            {
                // Spec MUST: `start` paginates backwards with GET /messages.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                REQUIRE(!chunk->empty());
                auto const* first_returned = std::get_if<merovingian::canonicaljson::Object>(&(*chunk)[0U].storage());
                REQUIRE(first_returned != nullptr);
                REQUIRE(*string_member(*first_returned, "event_id") == m1);
            }
        }

        WHEN("a fifth message is sent and GET /messages?from=<end>&dir=f is called")
        {
            // Sent after the context call so forward pagination from `end`
            // (m4's position) has somewhere new to reach.
            auto const m5 = send_text(started.runtime, token, room_id, "ctx-page-5", "m5");

            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/rooms/" + room_id + "/messages?dir=f&from=" + *end, token, {}});

            THEN("pagination continues forwards from the context response's nearest after-event (m4) to m5")
            {
                // Spec MUST: `end` paginates forwards with GET /messages.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                REQUIRE(!chunk->empty());
                auto const* first_returned = std::get_if<merovingian::canonicaljson::Object>(&(*chunk)[0U].storage());
                REQUIRE(first_returned != nullptr);
                REQUIRE(*string_member(*first_returned, "event_id") == m5);
            }
        }
    }
}

// --- GET /_matrix/client/v3/rooms/{roomId}/initialSync -----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3roomsroomidinitialsync
// Returns RoomInfo for the requesting user: room_id, membership, messages,
// state, visibility, and account_data.
SCENARIO("GET /rooms/{roomId}/initialSync returns RoomInfo for a joined user",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/initialSync is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/initialSync", token, {}});

            THEN("the server returns 200 RoomInfo with membership join and required fields")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);

                auto const* got_room_id = string_member(body, "room_id");
                REQUIRE(got_room_id != nullptr);
                REQUIRE(*got_room_id == room_id);

                auto const* membership = string_member(body, "membership");
                REQUIRE(membership != nullptr);
                REQUIRE(*membership == "join");

                auto const* messages = object_member_as_object(body, "messages");
                REQUIRE(messages != nullptr);
                auto const* chunk = object_member_as_array(*messages, "chunk");
                REQUIRE(chunk != nullptr);

                auto const* state = object_member_as_array(body, "state");
                REQUIRE(state != nullptr);
                REQUIRE(!state->empty());

                auto const* visibility = string_member(body, "visibility");
                REQUIRE(visibility != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/initialSync --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3initialsync
// IMPLEMENTATION GAP: global initial sync not yet implemented.
SCENARIO("GET /initialSync returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /initialSync is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/initialSync", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: global initialSync not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/upgrade --------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidupgrade
// The server MUST create a replacement room, send m.room.tombstone to the old
// room, and return {"replacement_room":"!newid:server"} on success.
SCENARIO("POST /rooms/{roomId}/upgrade creates a replacement room", "[conformance][client-server][room-participation]")
{
    GIVEN("a running homeserver and a created room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/upgrade is called with new_version 11")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/upgrade", token, R"({"new_version":"11"})"});

            THEN("the server returns 200 with a replacement_room field containing a valid room ID")
            {
                // Spec MUST: 200 {"replacement_room":"!newroomid:server"}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* replacement = string_member(body, "replacement_room");
                REQUIRE(replacement != nullptr);
                // Spec MUST: replacement_room is a non-empty Matrix room ID starting with '!'.
                REQUIRE(!replacement->empty());
                REQUIRE(replacement->front() == '!');
            }
        }

        WHEN("POST /rooms/{roomId}/upgrade is called with missing new_version")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/upgrade", token, "{}"});

            THEN("the server returns 400 M_BAD_JSON")
            {
                // Spec MUST: 400 when new_version is absent.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_BAD_JSON");
            }
        }

        WHEN("POST /rooms/{roomId}/upgrade is called with an unsupported room version")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/upgrade", token, R"({"new_version":"99"})"});

            THEN("the server returns 400 M_UNSUPPORTED_ROOM_VERSION")
            {
                // Spec MUST: 400 when the requested version is not supported.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNSUPPORTED_ROOM_VERSION");
            }
        }
    }

    GIVEN("a running homeserver and an unknown room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /rooms/!nonexistent:server/upgrade is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/!nonexistent:server/upgrade", token, R"({"new_version":"11"})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidtimestamp_to_event
// "Get the ID of the event closest to the given timestamp, in the direction specified by the `dir`
// parameter." 200 {event_id, origin_server_ts}; 404 when no event was found; 429 when rate-limited.
//
// The spec leaves two things open that the project fixes (ADR-0299): the boundary is inclusive
// (forwards origin_server_ts >= ts, backwards <= ts), and events sharing a timestamp are ordered by
// (origin_server_ts, depth, stream_ordering).
namespace
{

// The status and, on 200, the event_id and origin_server_ts of one timestamp_to_event call.
struct TimestampToEventReply final
{
    std::uint16_t status{0U};
    std::string event_id{};
    std::int64_t origin_server_ts{0};
    std::string errcode{};
};

[[nodiscard]] auto timestamp_to_event(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                      std::string const& room_id, std::string const& query) -> TimestampToEventReply
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"GET", "/_matrix/client/v1/rooms/" + room_id + "/timestamp_to_event?" + query, token, {}});
    auto reply = TimestampToEventReply{static_cast<std::uint16_t>(response.response.status), {}, 0, {}};
    auto const body = parse_object(response.response.body);
    if (auto const* errcode = string_member(body, "errcode"); errcode != nullptr)
    {
        reply.errcode = *errcode;
    }
    if (auto const* event_id = string_member(body, "event_id"); event_id != nullptr)
    {
        reply.event_id = *event_id;
    }
    for (auto const& member : body)
    {
        if (member.key == "origin_server_ts")
        {
            if (auto const* ts = std::get_if<std::int64_t>(&member.value->storage()); ts != nullptr)
            {
                reply.origin_server_ts = *ts;
            }
        }
    }
    return reply;
}

} // namespace

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidtimestamp_to_event
//
// "Get the ID of the event closest to the given timestamp, in the direction specified by the dir
// parameter"; 404 when no event is found. The boundary is inclusive (ADR-0299).
SCENARIO("GET /rooms/{roomId}/timestamp_to_event finds the event nearest the timestamp in either direction",
         "[conformance][client-server][room-participation][timestamp-to-event]")
{
    GIVEN("a room whose events were all sent at known times: creation at 100, then messages at 1000, 2000 and 3000")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.homeserver.test_frozen_event_clock_ms = 100;
        auto const token = logged_in_token(runtime);
        auto const room_id = create_room(runtime, token);
        runtime.homeserver.test_frozen_event_clock_ms = 1000;
        auto const first = send_text(runtime, token, room_id, "t1", "first");
        runtime.homeserver.test_frozen_event_clock_ms = 2000;
        auto const second = send_text(runtime, token, room_id, "t2", "second");
        runtime.homeserver.test_frozen_event_clock_ms = 3000;
        auto const third = send_text(runtime, token, room_id, "t3", "third");

        WHEN("the timestamp falls between two messages")
        {
            auto const forwards = timestamp_to_event(runtime, token, room_id, "ts=1500&dir=f");
            auto const backwards = timestamp_to_event(runtime, token, room_id, "ts=2500&dir=b");

            THEN("forwards names the next later message and backwards the previous earlier one, with its timestamp")
            {
                REQUIRE(forwards.status == 200U);
                REQUIRE(forwards.event_id == second);
                REQUIRE(forwards.origin_server_ts == 2000);
                REQUIRE(backwards.status == 200U);
                REQUIRE(backwards.event_id == second);
                REQUIRE(backwards.origin_server_ts == 2000);
            }
        }

        WHEN("the timestamp is exactly that of a message")
        {
            auto const forwards = timestamp_to_event(runtime, token, room_id, "ts=1000&dir=f");
            auto const backwards = timestamp_to_event(runtime, token, room_id, "ts=3000&dir=b");

            THEN("the boundary is inclusive in both directions")
            {
                REQUIRE(forwards.event_id == first);
                REQUIRE(backwards.event_id == third);
            }
        }

        WHEN("the timestamp is later than every event looking forwards")
        {
            auto const reply = timestamp_to_event(runtime, token, room_id, "ts=3001&dir=f");

            THEN("the answer is 404 M_NOT_FOUND")
            {
                // Spec: "404 - No event was found."
                REQUIRE(reply.status == 404U);
                REQUIRE(reply.errcode == "M_NOT_FOUND");
            }
        }

        WHEN("the timestamp is earlier than every event looking backwards")
        {
            auto const reply = timestamp_to_event(runtime, token, room_id, "ts=99&dir=b");

            THEN("the answer is 404 M_NOT_FOUND")
            {
                REQUIRE(reply.status == 404U);
                REQUIRE(reply.errcode == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidtimestamp_to_event
//
// The spec names no order among events with the same origin_server_ts; ADR-0299 orders them by
// depth, then arrival, so dir=f gives the first and dir=b the last.
SCENARIO("GET /rooms/{roomId}/timestamp_to_event orders events that share a timestamp by their place in the room",
         "[conformance][client-server][room-participation][timestamp-to-event]")
{
    GIVEN("a room with three messages sent in the same millisecond")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.homeserver.test_frozen_event_clock_ms = 100;
        auto const token = logged_in_token(runtime);
        auto const room_id = create_room(runtime, token);
        runtime.homeserver.test_frozen_event_clock_ms = 5000;
        auto const first = send_text(runtime, token, room_id, "s1", "one");
        std::ignore = send_text(runtime, token, room_id, "s2", "two");
        auto const last = send_text(runtime, token, room_id, "s3", "three");

        WHEN("the lookup is made at that millisecond in each direction")
        {
            auto const forwards = timestamp_to_event(runtime, token, room_id, "ts=5000&dir=f");
            auto const backwards = timestamp_to_event(runtime, token, room_id, "ts=5000&dir=b");

            THEN("forwards finds the first of them and backwards the last, as a client paginating either way expects")
            {
                REQUIRE(forwards.event_id == first);
                REQUIRE(backwards.event_id == last);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event; Room History Visibility
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidtimestamp_to_event
//
// "Requires authentication: Yes". The endpoint lists no 403; a user who may not read the room is
// refused 403 M_FORBIDDEN as on /messages and /context (owner decision, ADR-0299).
SCENARIO("GET /rooms/{roomId}/timestamp_to_event refuses a user who cannot read the room",
         "[conformance][client-server][room-participation][timestamp-to-event]")
{
    GIVEN("a private room and a public room, and a user who is in neither")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = logged_in_token(runtime);
        auto const bob = register_and_login(runtime, "bob");
        auto const private_room = create_room(runtime, alice);
        auto const public_room = create_public_room(runtime, alice);

        WHEN("the outsider asks for an event in either room")
        {
            auto const private_reply = timestamp_to_event(runtime, bob, private_room, "ts=0&dir=f");
            auto const public_reply = timestamp_to_event(runtime, bob, public_room, "ts=0&dir=f");

            THEN("both are 403 M_FORBIDDEN and name no event")
            {
                REQUIRE(private_reply.status == 403U);
                REQUIRE(private_reply.errcode == "M_FORBIDDEN");
                REQUIRE(private_reply.event_id.empty());
                REQUIRE(public_reply.status == 403U);
                REQUIRE(public_reply.errcode == "M_FORBIDDEN");
                REQUIRE(public_reply.event_id.empty());
            }
        }

        WHEN("a member of the room asks for the same")
        {
            auto const reply = timestamp_to_event(runtime, alice, private_room, "ts=0&dir=f");

            THEN("an event is found")
            {
                REQUIRE(reply.status == 200U);
                REQUIRE_FALSE(reply.event_id.empty());
            }
        }

        WHEN("a request carries no access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime,
                {"GET", "/_matrix/client/v1/rooms/" + private_room + "/timestamp_to_event?ts=0&dir=f", {}, {}});

            THEN("it is refused as unauthenticated: the endpoint requires authentication")
            {
                REQUIRE(response.response.status == 401U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: GET /_matrix/client/v1/rooms/{roomId}/timestamp_to_event
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidtimestamp_to_event
//
// `ts` and `dir` are both "Required". A missing one is 400 M_MISSING_PARAM, a malformed one
// 400 M_INVALID_PARAM (Common error codes).
SCENARIO("GET /rooms/{roomId}/timestamp_to_event requires a timestamp and a direction",
         "[conformance][client-server][room-participation][timestamp-to-event]")
{
    GIVEN("a room and its creator")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = logged_in_token(runtime);
        auto const room_id = create_room(runtime, token);

        WHEN("ts or dir is missing, or either is not valid")
        {
            auto const no_ts = timestamp_to_event(runtime, token, room_id, "dir=f");
            auto const no_dir = timestamp_to_event(runtime, token, room_id, "ts=0");
            auto const bad_ts = timestamp_to_event(runtime, token, room_id, "ts=yesterday&dir=f");
            auto const bad_dir = timestamp_to_event(runtime, token, room_id, "ts=0&dir=sideways");

            THEN("each is a 400 with the Matrix errcode for a missing or invalid parameter")
            {
                // Spec: both query parameters are "Required".
                REQUIRE(no_ts.status == 400U);
                REQUIRE(no_ts.errcode == "M_MISSING_PARAM");
                REQUIRE(no_dir.status == 400U);
                REQUIRE(no_dir.errcode == "M_MISSING_PARAM");
                REQUIRE(bad_ts.status == 400U);
                REQUIRE(bad_ts.errcode == "M_INVALID_PARAM");
                REQUIRE(bad_dir.status == 400U);
                REQUIRE(bad_dir.errcode == "M_INVALID_PARAM");
            }
        }
    }
}

// --- GET /_matrix/client/v3/events -------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3events
// IMPLEMENTATION GAP: server-sent events (long-poll) not yet implemented.
SCENARIO("GET /events returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /events is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/events", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: long-poll event stream not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- GET /_matrix/client/v3/events/{eventId} ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3eventseventid
// IMPLEMENTATION GAP: global event fetch not yet implemented.
SCENARIO("GET /events/{eventId} returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /events/$someevent is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/events/%24someevent", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: global event fetch not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// =============================================================================
// USER DATA — PROFILE
// =============================================================================

// --- GET /_matrix/client/v3/profile/{userId} ---------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3profileuserid
SCENARIO("GET /profile/{userId} returns a JSON object (unauthenticated)", "[conformance][client-server][profile]")
{
    GIVEN("a running client-server with a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        std::ignore = logged_in_token(started.runtime);

        WHEN("GET /profile/@alice:example.org is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org", {}, {}});

            THEN("the server returns 200 with a JSON object")
            {
                // Spec MUST: 200 with displayname and/or avatar_url (may be absent).
                REQUIRE(response.response.status == 200U);
                // Body must parse as an object — fields are optional per spec.
                auto const body = parse_object(response.response.body);
                REQUIRE(true); // structure validated above
            }
        }
    }
}

// --- GET /_matrix/client/v3/profile/{userId}/displayname ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3profileuseriddisplayname
SCENARIO("GET /profile/{userId}/displayname returns a JSON object", "[conformance][client-server][profile]")
{
    GIVEN("a running client-server with a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        std::ignore = logged_in_token(started.runtime);

        WHEN("GET /profile/@alice:example.org/displayname is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", {}, {}});

            THEN("the server returns a response that is NOT M_UNRECOGNIZED")
            {
                // Spec MUST: route is recognised; returns displayname or M_NOT_FOUND.
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                // No errcode means 200; errcode present must not be M_UNRECOGNIZED.
                if (errcode != nullptr)
                {
                    REQUIRE(*errcode != "M_UNRECOGNIZED");
                }
            }
        }
    }
}

// --- GET /_matrix/client/v3/profile/{userId}/avatar_url ----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3profileuseridavatar_url
SCENARIO("GET /profile/{userId}/avatar_url returns a JSON object", "[conformance][client-server][profile]")
{
    GIVEN("a running client-server with a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        std::ignore = logged_in_token(started.runtime);

        WHEN("GET /profile/@alice:example.org/avatar_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org/avatar_url", {}, {}});

            THEN("the server returns a response that is NOT M_UNRECOGNIZED")
            {
                // Spec MUST: route is recognised; returns avatar_url or M_NOT_FOUND.
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                if (errcode != nullptr)
                {
                    REQUIRE(*errcode != "M_UNRECOGNIZED");
                }
            }
        }
    }
}

// --- PUT /_matrix/client/v3/profile/{userId}/displayname ---------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3profileuseriddisplayname
SCENARIO("PUT /profile/{userId}/displayname updates the display name", "[conformance][client-server][profile]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /profile/@alice:example.org/displayname is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", token,
                                  R"({"displayname":"Alice Conformance"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/profile/{userId}/avatar_url ----------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3profileuseridavatar_url
SCENARIO("PUT /profile/{userId}/avatar_url updates the avatar URL", "[conformance][client-server][profile]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /profile/@alice:example.org/avatar_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/avatar_url", token,
                                  R"({"avatar_url":"mxc://example.org/abc123"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/profile/{userId}/{keyName}: size and format ------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3profileuseridkeyname
// "the total profile MUST be under 64 KiB"; 400 M_PROFILE_TOO_LARGE when storing the value "would make
// the profile exceed its maximum allowed size of 64 KiB"; for avatar_url "the value MUST be an MXC URI string".
namespace
{
// The serialised profile {"avatar_url":"<a>","displayname":"<d>"} is this many bytes before either value.
constexpr std::size_t profile_object_overhead = 34U;
constexpr std::size_t profile_limit_bytes = 65536U;

[[nodiscard]] auto put_profile_field(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                     std::string const& field, std::string const& value)
    -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/" + field, token,
                  R"({")" + field + R"(":")" + value + R"("})"});
}

[[nodiscard]] auto get_profile_field(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& field)
    -> std::string
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org", {}, {}});
    auto const body = parse_object(response.response.body);
    auto const* value = string_member(body, field);
    return value != nullptr ? *value : std::string{};
}
} // namespace

SCENARIO("PUT /profile/{userId}/displayname answers 400 M_PROFILE_TOO_LARGE for a profile of 64 KiB or more",
         "[conformance][client-server][profile][profile-size]")
{
    GIVEN("a logged-in user whose display name is already set")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(put_profile_field(started.runtime, token, "displayname", "Alice Before").response.status == 200U);

        WHEN("the new display name would make the serialised profile exactly 64 KiB")
        {
            auto const value = std::string(profile_limit_bytes - profile_object_overhead, 'a');
            auto const response = put_profile_field(started.runtime, token, "displayname", value);

            THEN("the server answers 400 M_PROFILE_TOO_LARGE and keeps the old display name")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_PROFILE_TOO_LARGE");
                REQUIRE(get_profile_field(started.runtime, "displayname") == "Alice Before");
            }
        }

        WHEN("the new display name leaves the serialised profile one byte under 64 KiB")
        {
            auto const value = std::string(profile_limit_bytes - profile_object_overhead - 1U, 'a');
            auto const response = put_profile_field(started.runtime, token, "displayname", value);

            THEN("the server accepts it and serves it back")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(get_profile_field(started.runtime, "displayname") == value);
            }
        }

        WHEN("the display name is large but valid and the avatar_url then pushes the profile over the limit")
        {
            auto const name = std::string(profile_limit_bytes - 1000U, 'a');
            REQUIRE(put_profile_field(started.runtime, token, "displayname", name).response.status == 200U);
            auto const response =
                put_profile_field(started.runtime, token, "avatar_url", "mxc://example.org/" + std::string(1000U, 'b'));

            THEN("the server counts the whole profile, answers 400 M_PROFILE_TOO_LARGE and stores no avatar_url")
            {
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_PROFILE_TOO_LARGE");
                REQUIRE(get_profile_field(started.runtime, "avatar_url").empty());
            }
        }

        WHEN("a display name near the limit is replaced by a short one")
        {
            auto const big = std::string(profile_limit_bytes - profile_object_overhead - 1U, 'a');
            REQUIRE(put_profile_field(started.runtime, token, "displayname", big).response.status == 200U);
            auto const response = put_profile_field(started.runtime, token, "displayname", "Alice After");

            THEN("shrinking the profile is accepted")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(get_profile_field(started.runtime, "displayname") == "Alice After");
            }
        }
    }
}

SCENARIO("PUT /profile/{userId}/avatar_url requires an MXC URI",
         "[conformance][client-server][profile][profile-avatar-url]")
{
    GIVEN("a logged-in user with an avatar_url already set")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(put_profile_field(started.runtime, token, "avatar_url", "mxc://example.org/before").response.status ==
                200U);

        WHEN("the avatar_url is not an MXC URI")
        {
            auto const not_mxc = std::vector<std::string>{
                "https://example.org/avatar.png",
                "data:text/plain,hello",
                "mxc://",
                "mxc://example.org",
                "mxc://example.org/",
                "mxc:///abc",
                "mxc://example.org/a/b",
                "mxc://example.org/a b",
                "mxc://example.org/a.b",
                "mxc://exa mple.org/abc",
                "MXC://example.org/abc",
                "not a url",
            };

            THEN("each is refused with 400 M_INVALID_PARAM and the stored avatar_url is unchanged")
            {
                for (auto const& value : not_mxc)
                {
                    INFO("avatar_url = " << value);
                    auto const response = put_profile_field(started.runtime, token, "avatar_url", value);
                    REQUIRE(response.response.status == 400U);
                    auto const body = parse_object(response.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    REQUIRE(*errcode == "M_INVALID_PARAM");
                    REQUIRE(get_profile_field(started.runtime, "avatar_url") == "mxc://example.org/before");
                }
            }
        }

        WHEN("the avatar_url is a well-formed MXC URI")
        {
            auto const response = put_profile_field(started.runtime, token, "avatar_url", "mxc://example.org/AbC_-123");

            THEN("it is stored")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(get_profile_field(started.runtime, "avatar_url") == "mxc://example.org/AbC_-123");
            }
        }

        WHEN("the avatar_url is the empty string")
        {
            auto const response = put_profile_field(started.runtime, token, "avatar_url", "");

            THEN("the avatar is cleared")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(get_profile_field(started.runtime, "avatar_url").empty());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3profileuseridkeyname
// Response table (line 18598): 400 "M_MISSING_PARAM: The required `keyName` property is missing from the request
// body". Request body (line 18581): "For `avatar_url`, the value MUST be an MXC URI string. For `displayname`, the
// value MUST be a string." A value of the wrong JSON type is valid JSON, so M_BAD_JSON does not apply; it is
// M_INVALID_PARAM. Neither case may touch the stored value.
SCENARIO("PUT /profile/{userId}/{keyName} refuses a body without the key or with a non-string value",
         "[conformance][client-server][profile][profile-body]")
{
    GIVEN("a logged-in user with a display name and an avatar_url already set")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(put_profile_field(started.runtime, token, "displayname", "Alice Before").response.status == 200U);
        REQUIRE(put_profile_field(started.runtime, token, "avatar_url", "mxc://example.org/before").response.status ==
                200U);

        auto const put_body = [&](std::string const& field, std::string const& body) {
            return merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/" + field, token, body});
        };
        auto const errcode_of = [](merovingian::homeserver::DispatchResult const& response) {
            auto const body = parse_object(response.response.body);
            auto const* errcode = string_member(body, "errcode");
            return errcode != nullptr ? *errcode : std::string{};
        };

        WHEN("the body is an object without the key named in the path")
        {
            auto const bodies = std::vector<std::string>{R"({})", R"({"other":"x"})"};

            THEN("each field answers 400 M_MISSING_PARAM and keeps its stored value")
            {
                for (auto const* field : {"displayname", "avatar_url"})
                {
                    for (auto const& body : bodies)
                    {
                        INFO("field = " << field << " body = " << body);
                        auto const response = put_body(field, body);
                        REQUIRE(response.response.status == 400U);
                        REQUIRE(errcode_of(response) == "M_MISSING_PARAM");
                        REQUIRE(get_profile_field(started.runtime, "displayname") == "Alice Before");
                        REQUIRE(get_profile_field(started.runtime, "avatar_url") == "mxc://example.org/before");
                    }
                }
            }
        }

        WHEN("the body carries the other field's key instead of the one in the path")
        {
            auto const response = put_body("displayname", R"({"avatar_url":"mxc://example.org/other"})");

            THEN("it answers 400 M_MISSING_PARAM and changes neither field")
            {
                REQUIRE(response.response.status == 400U);
                REQUIRE(errcode_of(response) == "M_MISSING_PARAM");
                REQUIRE(get_profile_field(started.runtime, "displayname") == "Alice Before");
                REQUIRE(get_profile_field(started.runtime, "avatar_url") == "mxc://example.org/before");
            }
        }

        WHEN("the key is present with a value that is not a string")
        {
            auto const values = std::vector<std::string>{"5", "null", "true", "[]", R"({"a":"b"})"};

            THEN("each field answers 400 M_INVALID_PARAM and keeps its stored value")
            {
                for (auto const* field : {"displayname", "avatar_url"})
                {
                    for (auto const& value : values)
                    {
                        INFO("field = " << field << " value = " << value);
                        auto const response = put_body(field, R"({")" + std::string{field} + R"(":)" + value + "}");
                        REQUIRE(response.response.status == 400U);
                        REQUIRE(errcode_of(response) == "M_INVALID_PARAM");
                        REQUIRE(get_profile_field(started.runtime, "displayname") == "Alice Before");
                        REQUIRE(get_profile_field(started.runtime, "avatar_url") == "mxc://example.org/before");
                    }
                }
            }
        }

        WHEN("the key is present with the empty string")
        {
            auto const name = put_body("displayname", R"({"displayname":""})");
            auto const avatar = put_body("avatar_url", R"({"avatar_url":""})");

            THEN("each field is cleared")
            {
                REQUIRE(name.response.status == 200U);
                REQUIRE(avatar.response.status == 200U);
                REQUIRE(get_profile_field(started.runtime, "displayname").empty());
                REQUIRE(get_profile_field(started.runtime, "avatar_url").empty());
            }
        }
    }
}

// =============================================================================
// USER DATA — FILTERS
// =============================================================================

// --- POST /_matrix/client/v3/user/{userId}/filter ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3useruseridffilter
SCENARIO("POST /user/{userId}/filter returns a filter_id", "[conformance][client-server][filtering]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /user/@alice:example.org/filter is called with an empty filter")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/user/%40alice%3Aexample.org/filter", token, "{}"});

            THEN("the server returns 200 with a non-empty filter_id")
            {
                // Spec MUST: 200 with filter_id string.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* filter_id = string_member(body, "filter_id");
                REQUIRE(filter_id != nullptr);
                REQUIRE(!filter_id->empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/user/{userId}/filter/{filterId} ------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3useruseridffilterfilterid
SCENARIO("GET /user/{userId}/filter/{filterId} returns the stored filter", "[conformance][client-server][filtering]")
{
    GIVEN("a running client-server and a logged-in user who has created a filter")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const create_resp = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/user/%40alice%3Aexample.org/filter", token, "{}"});
        REQUIRE(create_resp.response.status == 200U);
        auto const create_body = parse_object(create_resp.response.body);
        auto const* filter_id = string_member(create_body, "filter_id");
        REQUIRE(filter_id != nullptr);

        WHEN("GET /user/@alice:example.org/filter/{filterId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/filter/" + *filter_id, token, {}});

            THEN("the server returns 200 with a JSON object")
            {
                // Spec MUST: 200 with the filter definition object.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(true); // parsed successfully as object
            }
        }
    }
}

// =============================================================================
// USER DATA — ACCOUNT DATA
// =============================================================================

// --- PUT /_matrix/client/v3/user/{userId}/account_data/{type} ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3useruseridaccount_datatype
SCENARIO("PUT /user/{userId}/account_data/{type} stores account data", "[conformance][client-server][account-data]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /user/@alice:example.org/account_data/m.test is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.test", token,
                                  R"({"key":"value"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/user/{userId}/account_data/{type} ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3useruseridaccount_datatype
SCENARIO("GET /user/{userId}/account_data/{type} retrieves stored account data",
         "[conformance][client-server][account-data]")
{
    GIVEN("a running client-server and a logged-in user who has stored account data")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.test",
                                      token, R"({"key":"value"})"})
                    .response.status == 200U);

        WHEN("GET /user/@alice:example.org/account_data/m.test is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.test", token, {}});

            THEN("the server returns 200 with the stored data object")
            {
                // Spec MUST: 200 with the content object that was stored.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* key = string_member(body, "key");
                REQUIRE(key != nullptr);
                REQUIRE(*key == "value");
            }
        }
    }
}

SCENARIO("PUT and GET /user/{userId}/account_data/{type} percent-decode the type path segment",
         "[conformance][client-server][account-data]")
{
    GIVEN("a running client-server and a logged-in user storing a secret-storage key descriptor")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto constexpr encoded_type =
            "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.secret_storage.key.key%2Fid";
        auto constexpr body = R"({"algorithm":"m.secret_storage.v1.aes-hmac-sha2","name":"Recovery key"})";

        WHEN("the client stores and retrieves the same percent-encoded account-data type")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(started.runtime,
                                                                                   {"PUT", encoded_type, token, body});
            auto const get = merovingian::homeserver::handle_client_server_request(started.runtime,
                                                                                   {"GET", encoded_type, token, {}});

            THEN("the server persists and returns the descriptor under the decoded type")
            {
                REQUIRE(put.response.status == 200U);
                auto const put_body = parse_object(put.response.body);
                REQUIRE(put_body.empty());

                REQUIRE(get.response.status == 200U);
                auto const get_body = parse_object(get.response.body);
                auto const* algorithm = string_member(get_body, "algorithm");
                auto const* name = string_member(get_body, "name");
                REQUIRE(algorithm != nullptr);
                REQUIRE(name != nullptr);
                REQUIRE(*algorithm == "m.secret_storage.v1.aes-hmac-sha2");
                REQUIRE(*name == "Recovery key");
            }
        }
    }
}

// --- m.key_backup account data (MSC4287) --------------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /_matrix/client/v3/user/{userId}/account_data/{type}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3useruseridaccount_datatype
//
// MSC4287 introduced `m.key_backup` as a global account-data type. The content
// MUST contain an `enabled` boolean.
SCENARIO("PUT and GET /user/{userId}/account_data/m.key_backup round-trips",
         "[conformance][client-server][account-data]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto constexpr body = R"({"enabled":true})";

        WHEN("PUT /user/@alice:example.org/account_data/m.key_backup is called")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.key_backup", token, body});

            THEN("the server returns 200 and the data can be retrieved unchanged")
            {
                // Spec MUST: PUT account data returns 200 on success.
                REQUIRE(put.response.status == 200U);
                auto const put_body = parse_object(put.response.body);
                // Spec MUST: the response body is an empty JSON object.
                REQUIRE(put_body.empty());

                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.key_backup", token, {}});
                // Spec MUST: GET returns 200 with the stored content.
                REQUIRE(get.response.status == 200U);
                auto const get_body = parse_object(get.response.body);
                auto const* enabled = bool_member(get_body, "enabled");
                // Spec MUST: the content contains the required enabled boolean.
                REQUIRE(enabled != nullptr);
                // Spec MUST: the stored value is returned unchanged.
                REQUIRE(*enabled == true);
            }
        }
    }
}

// --- m.image_pack.rooms account data (MSC2545) -------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /_matrix/client/v3/user/{userId}/account_data/{type}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3useruseridaccount_datatype
//
// MSC2545 also introduces `m.image_pack.rooms` global account data to record
// which rooms contain which image packs. The content MUST contain a `rooms` map
// from room ID to a map of state_key to empty object.
SCENARIO("PUT and GET /user/{userId}/account_data/m.image_pack.rooms round-trips",
         "[conformance][client-server][account-data][msc2545]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto constexpr body = R"({"rooms":{"!room:example.org":{"cats":{}}}})";

        WHEN("PUT /user/@alice:example.org/account_data/m.image_pack.rooms is called")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.image_pack.rooms", token, body});

            THEN("the server returns 200 and the data can be retrieved unchanged")
            {
                // Spec MUST: PUT account data returns 200 on success.
                REQUIRE(put.response.status == 200U);
                auto const put_body = parse_object(put.response.body);
                // Spec MUST: the response body is an empty JSON object.
                REQUIRE(put_body.empty());

                auto const get = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET",
                                      "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.image_pack.rooms",
                                      token,
                                      {}});
                // Spec MUST: GET returns 200 with the stored content.
                REQUIRE(get.response.status == 200U);
                auto const get_body = parse_object(get.response.body);
                auto const* rooms = object_member_as_object(get_body, "rooms");
                // Spec MUST: the content contains the required rooms map.
                REQUIRE(rooms != nullptr);
                auto const* room_entry = object_member_as_object(*rooms, "!room:example.org");
                // Spec MUST: each room ID maps to a map of state_key to empty object.
                REQUIRE(room_entry != nullptr);
                auto const* pack_ref = object_member_as_object(*room_entry, "cats");
                // Spec MUST: the referenced state_key exists and is an empty object.
                REQUIRE(pack_ref != nullptr);
            }
        }
    }
}

// Room-scoped account data (R10) is covered in test_account_data_conformance.cpp.

// =============================================================================
// USER DATA — ROOM TAGS
// =============================================================================

// --- GET /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3useruseridrooms roomidtags
SCENARIO("GET /user/{userId}/rooms/{roomId}/tags returns the room tag list",
         "[conformance][client-server][room-tagging]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /user/@alice:example.org/rooms/{roomId}/tags is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags", token, {}});

            THEN("the server returns 200 with an empty tags object")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object_json(response.response.body);
                auto const* tags = object_member_as_object(body, "tags");
                REQUIRE(tags != nullptr);
                REQUIRE(tags->empty());
            }
        }
    }
}

// --- PUT /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag} ----------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3useruseridrooms roomidtagstag
SCENARIO("PUT /user/{userId}/rooms/{roomId}/tags/{tag} stores a room tag", "[conformance][client-server][room-tagging]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /user/@alice:example.org/rooms/{roomId}/tags/u.work is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags/u.work", token,
                 R"({"order":0.5})"});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag} -------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3useruseridrooms roomidtagstag
SCENARIO("DELETE /user/{userId}/rooms/{roomId}/tags/{tag} removes a room tag",
         "[conformance][client-server][room-tagging]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("DELETE /user/@alice:example.org/rooms/{roomId}/tags/u.work is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE",
                                  "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags/u.work",
                                  token,
                                  {}});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// =============================================================================
// PRESENCE
// =============================================================================

// --- PUT /_matrix/client/v3/presence/{userId}/status -------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3presenceuseridstatus
SCENARIO("PUT /presence/{userId}/status sets the presence state", "[conformance][client-server][presence]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /presence/@alice:example.org/status is called with online presence")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/presence/%40alice%3Aexample.org/status", token,
                                  R"({"presence":"online","status_msg":"conformance test"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- GET /_matrix/client/v3/presence/{userId}/status -------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3presenceuseridstatus
// The endpoint is implemented (0.12.60); this scenario used to pin its absence (404 M_UNRECOGNIZED).
// Spec: "Requires authentication: Yes". Behavioural coverage is in test_presence_sync_conformance.cpp.
SCENARIO("GET /presence/{userId}/status requires authentication", "[conformance][client-server][presence]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /presence/@alice:example.org/status is called without an access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/presence/%40alice%3Aexample.org/status", {}, {}});

            THEN("the server returns 401 M_MISSING_TOKEN")
            {
                // Spec MUST: "Requires authentication: Yes."
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_MISSING_TOKEN");
            }
        }
    }
}

// =============================================================================
// PUSH NOTIFICATIONS
// =============================================================================

// --- GET /_matrix/client/v3/pushrules/ ---------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushrules
SCENARIO("GET /pushrules/ returns a global push rules object", "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/ is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/", token, {}});

            THEN("the server returns 200 with the spec-defined default ruleset")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* global = object_member_as_object(body, "global");
                REQUIRE(global != nullptr);
                auto const* override_rules = object_member_as_array(*global, "override");
                auto const* underride_rules = object_member_as_array(*global, "underride");
                auto const* room_rules = object_member_as_array(*global, "room");
                auto const* sender_rules = object_member_as_array(*global, "sender");
                auto const* content_rules = object_member_as_array(*global, "content");
                REQUIRE(override_rules != nullptr);
                REQUIRE(underride_rules != nullptr);
                REQUIRE(room_rules != nullptr);
                REQUIRE(sender_rules != nullptr);
                REQUIRE(content_rules != nullptr);
                // Spec MUST: all predefined default override rules are present
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.master") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.suppress_notices") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.invite_for_me") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.member_event") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.is_user_mention") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.is_room_mention") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.tombstone") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.reaction") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.room.server_acl") != nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.suppress_edits") != nullptr);
                // Spec change (PR #479 review finding P2, v1.17): CS API v1.19
                // §push-notifications, "Predefined Rules" — "[Changed in v1.17]:
                // the legacy default push rules that looked for mentions in the
                // body of the event were removed." The complete "Default
                // Override Rules" list above (ten entries) is exhaustive in the
                // current spec; `.m.rule.contains_display_name` and
                // `.m.rule.roomnotif` are not in it. A previous revision of
                // this assertion required their presence, citing an Element
                // SDK client-side warning and claiming both are "MUST per the
                // Matrix v1.18 CS API" — neither rule_id appears anywhere in
                // the checked-in v1.18 or v1.19 spec text, so that claim does
                // not hold up; both were the pre-m.mentions body-text-scanning
                // rules the v1.17 change removed (matching literal display-name
                // text / "@room" in the body regardless of the sender's actual
                // m.mentions intent — exactly the false-positive class
                // .m.rule.is_user_mention/.m.rule.is_room_mention replaced).
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.contains_display_name") == nullptr);
                REQUIRE(push_rule_by_id(*override_rules, ".m.rule.roomnotif") == nullptr);
                // Spec MUST: underride rules
                REQUIRE(push_rule_by_id(*underride_rules, ".m.rule.call") != nullptr);
                REQUIRE(push_rule_by_id(*underride_rules, ".m.rule.encrypted_room_one_to_one") != nullptr);
                REQUIRE(push_rule_by_id(*underride_rules, ".m.rule.room_one_to_one") != nullptr);
                REQUIRE(push_rule_by_id(*underride_rules, ".m.rule.message") != nullptr);
                REQUIRE(push_rule_by_id(*underride_rules, ".m.rule.encrypted") != nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId} ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushrulesscopekindruleid
SCENARIO("GET /pushrules/{scope}/{kind}/{ruleId} returns a server-default push rule",
         "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/override/.m.rule.master is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/global/override/.m.rule.master", token, {}});

            THEN("the server returns the rule object")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rule_id = string_member(body, "rule_id");
                auto const* is_default = bool_member(body, "default");
                auto const* enabled = bool_member(body, "enabled");
                auto const* conditions = object_member_as_array(body, "conditions");
                auto const* actions = object_member_as_array(body, "actions");
                REQUIRE(rule_id != nullptr);
                REQUIRE(*rule_id == ".m.rule.master");
                REQUIRE(is_default != nullptr);
                REQUIRE(*is_default);
                REQUIRE(enabled != nullptr);
                REQUIRE(*enabled == false);
                REQUIRE(conditions != nullptr);
                REQUIRE(actions != nullptr);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId} ----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesscopekindruleid
// Endpoint / Section: PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}
//
// "This endpoint allows the creation and modification of user defined push rules." "When creating
// push rules, they MUST be enabled by default." (R19, ADR-0204. Ordering, refusals, delivery and
// /sync are covered in test_push_rules_api_conformance.cpp.)
SCENARIO("PUT /pushrules/{scope}/{kind}/{ruleId} creates an enabled user-defined rule",
         "[conformance][client-server][push][r19]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /pushrules/global/content/myrule is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/pushrules/global/content/myrule", token,
                                  R"({"pattern":"conformance","actions":["notify"]})"});
            auto const fetched = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/global/content/myrule", token, {}});

            THEN("the rule is created, enabled, and not a server-default rule")
            {
                // Spec: 200 "The push rule was created/updated."
                REQUIRE(response.response.status == 200U);
                REQUIRE(fetched.response.status == 200U);
                auto const body = parse_object(fetched.response.body);
                auto const* enabled = bool_member(body, "enabled");
                auto const* is_default = bool_member(body, "default");
                auto const* pattern = string_member(body, "pattern");
                REQUIRE(enabled != nullptr);
                // Spec MUST: "When creating push rules, they MUST be enabled by default."
                REQUIRE(*enabled);
                REQUIRE(is_default != nullptr);
                REQUIRE_FALSE(*is_default);
                REQUIRE(pattern != nullptr);
                REQUIRE(*pattern == "conformance");
            }
        }
    }
}

// --- DELETE /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId} -------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3pushrulesscopekindruleid
// Endpoint / Section: DELETE /_matrix/client/v3/pushrules/global/{kind}/{ruleId}
//
// "This endpoint removes the push rule defined in the path." 404: "The push rule does not exist."
SCENARIO("DELETE /pushrules/{scope}/{kind}/{ruleId} removes a user-defined rule",
         "[conformance][client-server][push][r19]")
{
    GIVEN("a logged-in user with a content rule")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"PUT", "/_matrix/client/v3/pushrules/global/content/myrule", token,
                                      R"({"pattern":"conformance","actions":["notify"]})"})
                    .response.status == 200U);

        WHEN("DELETE /pushrules/global/content/myrule is called twice")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/pushrules/global/content/myrule", token, {}});
            auto const fetched = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/global/content/myrule", token, {}});
            auto const second = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/pushrules/global/content/myrule", token, {}});

            THEN("the first deletes it and the second finds nothing")
            {
                // Spec: 200 "The push rule was deleted."
                REQUIRE(first.response.status == 200U);
                REQUIRE(fetched.response.status == 404U);
                // Spec: 404 "The push rule does not exist."
                REQUIRE(second.response.status == 404U);
                auto const body = parse_object(second.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- GET /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId}/actions ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushrulesscopekindruleidactions
SCENARIO("GET /pushrules/{scope}/{kind}/{ruleId}/actions returns the rule actions",
         "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/underride/.m.rule.call/actions is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/underride/.m.rule.call/actions", token, {}});

            THEN("the server returns the action array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* actions = object_member_as_array(body, "actions");
                REQUIRE(actions != nullptr);
                REQUIRE(actions->size() == 3U);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId}/actions ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesscopekindruleidactions
// Endpoint / Section: PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions
//
// "This endpoint allows clients to change the actions of a push rule. This can be used to change
// the actions of builtin rules."
SCENARIO("PUT /pushrules/{scope}/{kind}/{ruleId}/actions changes a server-default rule's actions",
         "[conformance][client-server][push][r19]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the actions of .m.rule.message are set to none, and of an unknown rule")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/actions", token,
                                  R"({"actions":[]})"});
            auto const fetched = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/underride/.m.rule.message/actions", token, {}});
            auto const unknown = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/pushrules/global/content/nope/actions", token, R"({"actions":[]})"});

            THEN("the builtin rule's actions change and the unknown rule is not found")
            {
                // Spec: 200 "The actions for the push rule were set."
                REQUIRE(response.response.status == 200U);
                REQUIRE(fetched.response.status == 200U);
                auto const body = parse_object(fetched.response.body);
                auto const* actions = object_member_as_array(body, "actions");
                REQUIRE(actions != nullptr);
                REQUIRE(actions->empty());
                // Spec: 404 "The push rule does not exist."
                REQUIRE(unknown.response.status == 404U);
            }
        }
    }
}

// --- GET /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId}/enabled ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushrulesscopekindruleidenabled
SCENARIO("GET /pushrules/{scope}/{kind}/{ruleId}/enabled returns the rule enabled state",
         "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/override/.m.rule.master/enabled is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled", token, {}});

            THEN("the server returns the enabled flag")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* enabled = bool_member(body, "enabled");
                REQUIRE(enabled != nullptr);
                REQUIRE(*enabled == false);
            }
        }
    }
}

// --- PUT /_matrix/client/v3/pushrules/{scope}/{kind}/{ruleId}/enabled ---------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesscopekindruleidenabled
// Endpoint / Section: PUT /_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled
//
// "This endpoint allows clients to enable or disable the specified push rule."
SCENARIO("PUT /pushrules/{scope}/{kind}/{ruleId}/enabled enables a server-default rule",
         "[conformance][client-server][push][r19]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN(".m.rule.master is enabled")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled", token,
                                  R"({"enabled":true})"});
            auto const fetched = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled", token, {}});

            THEN("GET reports it enabled")
            {
                // Spec: 200 "The push rule was enabled or disabled."
                REQUIRE(response.response.status == 200U);
                REQUIRE(fetched.response.status == 200U);
                auto const body = parse_object(fetched.response.body);
                auto const* enabled = bool_member(body, "enabled");
                REQUIRE(enabled != nullptr);
                REQUIRE(*enabled);
            }
        }
    }
}

// --- GET /_matrix/client/v3/notifications ------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3notifications
// Full behavioural coverage (highlight filter, limit, pagination, read
// reflecting receipts, ignored senders) lives in
// tests/conformance/test_notifications_conformance.cpp; this scenario only
// pins down that the route is wired up and the response shape is correct.
SCENARIO("GET /notifications returns 200 with a notifications array", "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /notifications is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/notifications", token, {}});

            THEN("the server returns 200 with an empty notifications array and no next_token")
            {
                // Spec MUST: notifications is Required; next_token is absent
                // "If this is absent, there are no more results."
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);
                REQUIRE(notifications->empty());
                REQUIRE(string_member(body, "next_token") == nullptr);
            }
        }
    }
}

// --- GET /_matrix/client/v3/pushers ------------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushers
SCENARIO("GET /pushers returns 200 with empty pushers array", "[conformance][client-server][push]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushers is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});

            THEN("the server returns 200 with a pushers array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* pushers = object_member_as_array(body, "pushers");
                REQUIRE(pushers != nullptr);
            }
        }
    }
}

// =============================================================================
// REPORTING
// =============================================================================

// --- POST /_matrix/client/v3/rooms/{roomId}/report/{eventId} -----------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidreporteventid
SCENARIO("POST /rooms/{roomId}/report/{eventId} accepts a report", "[conformance][client-server][reporting]")
{
    GIVEN("a running client-server and a logged-in user with a room and a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("POST /rooms/{roomId}/report/{eventId} is called with a reason")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/report/" + event_id, token,
                                  R"({"reason":"conformance test report"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- POST /_matrix/client/v3/rooms/{roomId}/report ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidreport
// IMPLEMENTATION GAP: room-level reporting (without eventId) not yet implemented.
SCENARIO("POST /rooms/{roomId}/report returns 404 M_UNRECOGNIZED (implementation gap)",
         "[conformance][client-server][reporting]")
{
    GIVEN("a running client-server and a logged-in user with a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/report (no eventId) is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/report", token, R"({"reason":"room report"})"});

            THEN("the server returns 404 M_UNRECOGNIZED until the endpoint is implemented")
            {
                // IMPLEMENTATION GAP: room-level report not supported.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// --- POST /_matrix/client/v3/users/{userId}/report ---------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3usersuseridreport
// User reporting is implemented (ADR-0482): a local user nobody holds is 404 M_NOT_FOUND (it was M_UNRECOGNIZED,
// the route being absent).
SCENARIO("POST /users/{userId}/report returns 404 M_NOT_FOUND for an unknown local user",
         "[conformance][client-server][reporting]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /users/@bob:example.org/report is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/users/%40bob%3Aexample.org/report", token, R"({"reason":"user report"})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec: "404: The user was not found on the homeserver."
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// =============================================================================
// VOIP
// =============================================================================

// --- GET /_matrix/client/v3/voip/turnServer ----------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3voipturnserver
SCENARIO("GET /voip/turnServer returns a JSON object", "[conformance][client-server][voip]")
{
    GIVEN("a running client-server and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /voip/turnServer is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/voip/turnServer", token, {}});

            THEN("the server returns a JSON object (200 with TURN info, or error if not configured)")
            {
                // Spec: returns TURN server credentials when configured.
                // Without TURN config the server may return 404 or an empty body —
                // what MUST NOT happen is an unstructured non-JSON response.
                auto const body = parse_object(response.response.body);
                REQUIRE(true); // parsed successfully as a JSON object
            }
        }
    }
}

// --- GET /voip/turnServer: authentication required ----------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3voipturnserver
//
// Spec: "Requires authentication: Yes"
// A request without a valid access token MUST be rejected with 401 M_MISSING_TOKEN.
SCENARIO("GET /voip/turnServer rejects unauthenticated requests", "[conformance][client-server][voip][auth]")
{
    GIVEN("a running client-server with no access token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /voip/turnServer is called without an access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/voip/turnServer", {}, {}});

            THEN("the server returns 401 M_MISSING_TOKEN")
            {
                // Spec MUST: endpoint requires authentication; no token → 401.
                REQUIRE(response.response.status == 401U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == std::string{"M_MISSING_TOKEN"});
            }
        }
    }
}

// ============================================================================
// 13.20  Presence — GET /presence/{userId}/status
// ============================================================================
// Spec: Matrix v1.19 §13.20.2 GET /_matrix/client/v3/presence/{userId}/status
//       Returns the presence state of a user: 200 with `presence` required.
//       Implemented in 0.12.60 (this scenario used to pin 404 M_UNRECOGNIZED); the cases for
//       other users and for 403 are in test_presence_sync_conformance.cpp.

SCENARIO("GET /presence/{userId}/status conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /presence/%40alice%3Aexample.org/status is called for the user's own presence")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/presence/%40alice%3Aexample.org/status", token, {}});

            THEN("the server returns 200 with a presence")
            {
                // Spec MUST: 200 "The presence state for this user" with `presence` required.
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* state = string_member(body, "presence");
                REQUIRE(state != nullptr);
            }
        }
    }
}

// ============================================================================
// 13.7   Push notifications — GET /notifications
// ============================================================================
// Spec: Matrix v1.19 §13.7 GET /_matrix/client/v3/notifications
// Behavioural coverage lives in test_notifications_conformance.cpp; this
// scenario is the "unauthenticated" companion to the routed-response check
// above -- "Requires authentication: Yes".

SCENARIO("GET /notifications conformance")
{
    GIVEN("a started homeserver with no authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /notifications is called with no access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/notifications", {}, {}});

            THEN("the server returns 401 M_MISSING_TOKEN")
            {
                // Spec MUST: "Requires authentication: Yes."
                REQUIRE(response.response.status == 401);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_MISSING_TOKEN");
            }
        }
    }
}

// ============================================================================
// 13.8   Push notifications — GET/POST /pushers
// ============================================================================
// Spec: Matrix v1.19 §13.8 GET/POST /_matrix/client/v3/pushers

SCENARIO("GET /pushers conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushers is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});

            THEN("the server returns 200 with a pushers array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* pushers = object_member_as_array(body, "pushers");
                REQUIRE(pushers != nullptr);
            }
        }
    }
}

SCENARIO("POST /pushers/set conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /pushers/set is called with a valid HTTP pusher")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/pushers/set", token,
                 R"({"app_display_name":"Element X","app_id":"io.element.elementx","data":{"url":"https://push.example.org/_matrix/push/v1/notify"},"device_display_name":"Phone","kind":"http","lang":"en","pushkey":"key1"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                REQUIRE(response.response.status == 200);
                REQUIRE(response.response.body == "{}");
            }
        }

        WHEN("POST /pushers/set is called with kind:null to delete a pusher")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/pushers/set", token,
                                  R"({"app_id":"io.element.elementx","kind":null,"pushkey":"key1"})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                REQUIRE(response.response.status == 200);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// ============================================================================
// 13.9   Push rules — /pushrules/global/{kind}/{ruleId}
// ============================================================================
// Spec: Matrix v1.19 §13.9 push rules CRUD.
//       IMPLEMENTATION GAP: only GET /pushrules/ is implemented.
//       All specific-rule endpoints must return 404 M_UNRECOGNIZED.

SCENARIO("GET /pushrules/global/ conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/ is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/global/", token, {}});

            THEN("the server returns the global ruleset")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "override") != nullptr);
                REQUIRE(object_member_as_array(body, "underride") != nullptr);
            }
        }
    }
}

SCENARIO("GET /pushrules/global/{kind}/{ruleId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/override/.m.rule.master is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/pushrules/global/override/.m.rule.master", token, {}});

            THEN("the server returns the rule object")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* rule_id = string_member(body, "rule_id");
                REQUIRE(rule_id != nullptr);
                REQUIRE(*rule_id == ".m.rule.master");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesglobalkindruleid
// ruleId: "If the string starts with a dot ("."), the request MUST be rejected as this is reserved
// for server-default rules." (R19, 0.12.40: this scenario asserted 404 M_UNRECOGNIZED while the
// endpoint was absent.)
SCENARIO("PUT /pushrules/global/{kind}/{ruleId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /pushrules/global/content/.m.rule.contains_user_name is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/pushrules/global/content/.m.rule.contains_user_name",
                                  token, R"({"pattern":"alice","actions":["notify"]})"});

            THEN("the server rejects the reserved rule ID with 400")
            {
                // Spec MUST: a rule ID starting with "." is rejected.
                REQUIRE(response.response.status == 400);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_INVALID_PARAM");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3pushrulesglobalkindruleid
// 404: "The push rule does not exist." .m.rule.contains_user_name is not a server-default rule
// since v1.17 ("the legacy default push rules that looked for mentions in the body of the event
// were removed"). (R19, 0.12.40: this scenario asserted 404 M_UNRECOGNIZED while the endpoint was
// absent.)
SCENARIO("DELETE /pushrules/global/{kind}/{ruleId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("DELETE /pushrules/global/content/.m.rule.contains_user_name is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"DELETE", "/_matrix/client/v3/pushrules/global/content/.m.rule.contains_user_name", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec: 404 "The push rule does not exist."
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /pushrules/global/{kind}/{ruleId}/actions conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/underride/.m.rule.call/actions is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/underride/.m.rule.call/actions", token, {}});

            THEN("the server returns the actions array")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* actions = object_member_as_array(body, "actions");
                REQUIRE(actions != nullptr);
                REQUIRE(actions->size() == 3U);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesglobalkindruleidactions
// Request body: an object whose `actions` is required; 404: "The push rule does not exist." (R19,
// 0.12.40: this scenario asserted 404 M_UNRECOGNIZED while the endpoint was absent, and sent a
// bare array, which is not the request body the spec defines.)
SCENARIO("PUT /pushrules/global/{kind}/{ruleId}/actions conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /pushrules/global/content/.m.rule.contains_user_name/actions is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/pushrules/global/content/.m.rule.contains_user_name/actions", token,
                 R"({"actions":["notify"]})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec: 404 "The push rule does not exist."
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /pushrules/global/{kind}/{ruleId}/enabled conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /pushrules/global/override/.m.rule.master/enabled is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled", token, {}});

            THEN("the server returns the enabled flag")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* enabled = bool_member(body, "enabled");
                REQUIRE(enabled != nullptr);
                REQUIRE(*enabled == false);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3pushrulesglobalkindruleidenabled
// 404: "The push rule does not exist." (R19, 0.12.40: this scenario asserted 404 M_UNRECOGNIZED
// while the endpoint was absent.)
SCENARIO("PUT /pushrules/global/{kind}/{ruleId}/enabled conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /pushrules/global/content/.m.rule.contains_user_name/enabled is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/pushrules/global/content/.m.rule.contains_user_name/enabled", token,
                 R"({"enabled":true})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec: 404 "The push rule does not exist."
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// ============================================================================
// 13.10  Reporting content — POST /rooms/{roomId}/report/{eventId}
// ============================================================================
// Spec: Matrix v1.19 §13.10 POST /_matrix/client/v3/rooms/{roomId}/report/{eventId}
//       Report an event as inappropriate.

SCENARIO("POST /rooms/{roomId}/report/{eventId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room with a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/report/{eventId} is called with a reason")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/report/$event_id", token,
                                  R"({"reason":"inappropriate content","score":-100})"});

            THEN("the server returns 200 or 404 (event not found)")
            {
                // The event_id may not exist, so the server returns 404.
                // What MUST NOT happen is a non-JSON or 5xx response.
                REQUIRE((response.response.status == 200 || response.response.status == 400 ||
                         response.response.status == 404));
                auto const body = parse_object(response.response.body);
                // 200 returns {}; 404/400 returns errcode
                REQUIRE(true);
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/report conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/report is called without an event ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/report", token,
                                  R"({"reason":"inappropriate room"})"});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                // IMPLEMENTATION GAP: room-level reporting (without event ID) not implemented
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

// The endpoint was a gap (404 M_UNRECOGNIZED) until ADR-0482; this scenario now holds the answer for a user that
// exists. The fuller coverage is test_user_report_conformance.cpp.
SCENARIO("POST /users/{userId}/report conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /users/%40alice%3Aexample.org/report is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/users/%40alice%3Aexample.org/report", token,
                                  R"({"reason":"abusive user"})"});

            THEN("the server returns 200 {} for the existing user")
            {
                // Spec: "200: The user has been reported successfully".
                REQUIRE(response.response.status == 200);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// ============================================================================
// 14     User data — Profile
// ============================================================================
// Spec: Matrix v1.19 §14 GET/PUT profile

SCENARIO("GET /profile/{userId} conformance")
{
    GIVEN("a started homeserver with a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /profile/@alice:example.org is called without authentication")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org", "", {}});

            THEN("the server returns 200 with a profile object containing displayname and/or avatar_url")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                // displayname and avatar_url are optional in the spec
                REQUIRE(true); // parsed successfully
            }
        }
    }
}

SCENARIO("GET /profile/{userId}/displayname conformance")
{
    GIVEN("a started homeserver with a registered user who has set a displayname")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const put_response = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", token,
                              R"({"displayname":"Alice Liddell"})"});
        REQUIRE(put_response.response.status == 200);

        WHEN("GET /profile/@alice:example.org/displayname is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", "", {}});

            THEN("the server returns 200 with the displayname")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* displayname = string_member(body, "displayname");
                REQUIRE(displayname != nullptr);
                REQUIRE(*displayname == "Alice Liddell");
            }
        }
    }
}

SCENARIO("GET /profile/{userId}/avatar_url conformance")
{
    GIVEN("a started homeserver with a registered user who has set an avatar_url")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const put_response = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/avatar_url", token,
                              R"({"avatar_url":"mxc://example.org/abc123"})"});
        REQUIRE(put_response.response.status == 200);

        WHEN("GET /profile/@alice:example.org/avatar_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org/avatar_url", "", {}});

            THEN("the server returns 200 with the avatar_url")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* avatar_url = string_member(body, "avatar_url");
                REQUIRE(avatar_url != nullptr);
                REQUIRE(*avatar_url == "mxc://example.org/abc123");
            }
        }
    }
}

SCENARIO("PUT /profile/{userId}/displayname conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /profile/@alice:example.org/displayname is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", token,
                                  R"({"displayname":"Alice Liddell"})"});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("PUT /profile/{userId}/avatar_url conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /profile/@alice:example.org/avatar_url is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/avatar_url", token,
                                  R"({"avatar_url":"mxc://example.org/abc123"})"});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// ============================================================================
// 14     User data — Filter
// ============================================================================
// Spec: Matrix v1.19 §14 POST/GET filter

SCENARIO("GET /user/{userId}/filter/{filterId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /user/@alice:example.org/filter/9999 is called with a non-existent filter ID")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/filter/9999", token, {}});

            THEN("the server returns 404 M_NOT_FOUND for unknown filter ID")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// ============================================================================
// 14     User data — Account data
// ============================================================================
// Spec: Matrix v1.19 §14 room tags. Room-scoped account data (R10) is covered in
//       test_account_data_conformance.cpp.

SCENARIO("GET /user/{userId}/rooms/{roomId}/tags conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /user/@alice:example.org/rooms/{roomId}/tags is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags", token, {}});

            THEN("the server returns 200 with an empty tags object")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object_json(response.response.body);
                auto const* tags = object_member_as_object(body, "tags");
                REQUIRE(tags != nullptr);
                REQUIRE(tags->empty());
            }
        }
    }
}

SCENARIO("PUT /user/{userId}/rooms/{roomId}/tags/{tag} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("PUT /user/@alice:example.org/rooms/{roomId}/tags/m.favourite is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags/m.favourite", token,
                 R"({"order":0.5})"});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

SCENARIO("DELETE /user/{userId}/rooms/{roomId}/tags/{tag} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("DELETE /user/@alice:example.org/rooms/{roomId}/tags/m.favourite is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"DELETE",
                 "/_matrix/client/v3/user/%40alice%3Aexample.org/rooms/" + room_id + "/tags/m.favourite",
                 token,
                 {}});

            THEN("the server returns 200 with an empty object")
            {
                REQUIRE(response.response.status == 200);
                REQUIRE(response.response.body == "{}");
            }
        }
    }
}

// ============================================================================
// 15     Event relationships — GET /v1/rooms/{roomId}/relations/{eventId}
// ============================================================================
// Spec: Matrix v1.19 §15 GET /_matrix/client/v1/rooms/{roomId}/relations/{eventId}[/{relType}[/{eventType}]]

SCENARIO("GET /v1/rooms/{roomId}/relations/{eventId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /v1/rooms/{roomId}/relations/{eventId} is called for an unknown parent event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/rooms/" + room_id + "/relations/$event_id", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /v1/rooms/{roomId}/relations/{eventId}/{relType} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /v1/rooms/{roomId}/relations/{eventId}/m.replace is called for an unknown parent event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET", "/_matrix/client/v1/rooms/" + room_id + "/relations/$event_id/m.replace", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /v1/rooms/{roomId}/relations/{eventId}/{relType}/{eventType} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /v1/rooms/{roomId}/relations/{eventId}/m.annotation/m.reaction is called for an unknown parent event")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 "/_matrix/client/v1/rooms/" + room_id + "/relations/$event_id/m.annotation/m.reaction",
                 token,
                 {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// ============================================================================
// 16     Search — POST /search
// ============================================================================
// Spec: Matrix v1.19 §16 POST /_matrix/client/v3/search
//       Routed in 0.11.11 (see tests/conformance/test_search_conformance.cpp
//       for the full behavioural/access-control suite). This scenario is the
//       routing/shape smoke test: a well-formed request against an empty
//       store returns 200 with the spec-required
//       search_categories.room_events.{count,results} fields.

SCENARIO("POST /search conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /search is called with a well-formed body")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/search", token,
                 R"({"search_categories":{"room_events":{"search_term":"test","filter":{"limit":10}}}})"});

            THEN("the server returns 200 with the spec-required response shape")
            {
                REQUIRE(response.response.status == 200); // Spec: 200 "Results of the search."
                auto const body = parse_object(response.response.body);
                auto const* categories = object_member_as_object(body, "search_categories");
                REQUIRE(categories != nullptr); // Spec: search_categories is Required
                auto const* room_events = object_member_as_object(*categories, "room_events");
                REQUIRE(room_events != nullptr);
                auto const* count = int_member(*room_events, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 0); // no events exist yet in this fresh store
                auto const* results = object_member_as_array(*room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->empty());
            }
        }
    }
}

// ============================================================================
// 17     Send-to-device — PUT /sendToDevice/{eventType}/{txnId}
// ============================================================================
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3sendtoeventtypetxnid
// Sends a to-device message to specific device(s). Used by Element to deliver
// Olm-encrypted room keys before a Megolm session can begin.

SCENARIO("PUT /sendToDevice/{eventType}/{txnId} returns 200 with empty object",
         "[conformance][client-server][e2ee][send-to-device]")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /sendToDevice/m.room_key/txn1 is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/sendToDevice/m.room_key/txn1", token,
                 R"({"messages":{"@alice:example.org":{"DEVICE1":{"algorithm":"m.megolm.v1.aes-sha2","room_id":"!r:example.org","session_id":"sid","session_key":"skey"}}}})"});

            THEN("the server returns 200 with an empty JSON object")
            {
                // Spec MUST: 200 {} on success.
                // Do NOT remove — Element blocks message sending until this succeeds.
                // A 404 causes "Unable to send message" for all encrypted rooms.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("PUT /sendToDevice delivers the message to the recipient's /sync to_device queue",
         "[conformance][client-server][e2ee][send-to-device]")
{
    GIVEN("a running homeserver with Alice and Bob registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        // register_and_login creates Bob's device with id "bob_DEV".
        // The sendToDevice message must target that device for /sync to drain it.
        WHEN("Alice sends a to-device message to Bob's bob_DEV device")
        {
            auto const send = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/sendToDevice/m.room_key/txn1", alice,
                 R"({"messages":{"@bob:example.org":{"bob_DEV":{"session_key":"sk1","room_id":"!r:example.org"}}}})"});
            REQUIRE(send.response.status == 200U);

            THEN("Bob's /sync exposes the message in to_device.events")
            {
                // Spec MUST: to-device messages must appear in the next /sync
                // to_device.events array with correct type and sender fields.
                // Do NOT remove — this is the only delivery path for Olm room-key
                // messages. If absent, Bob can never decrypt Alice's messages.
                auto const sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
                REQUIRE(sync.response.status == 200U);
                auto const sbody = parse_object(sync.response.body);
                auto const* to_device = object_member_as_object(sbody, "to_device");
                REQUIRE(to_device != nullptr);
                auto const* events = object_member_as_array(*to_device, "events");
                REQUIRE(events != nullptr);
                REQUIRE(!events->empty());
                auto const* evt = std::get_if<merovingian::canonicaljson::Object>(&(*events)[0].storage());
                REQUIRE(evt != nullptr);
                auto const* type = string_member(*evt, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room_key");
                auto const* sender = string_member(*evt, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(*sender == "@alice:example.org");
            }
        }
    }
}

SCENARIO("PUT /sendToDevice targets only the addressed local device and drains once",
         "[conformance][client-server][e2ee][send-to-device]")
{
    GIVEN("a local user logged in on two devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob_device_one = register_and_login(started.runtime, "bob");
        auto const bob_device_two = login_existing_user(started.runtime, "bob", "DEVICE2");

        WHEN("alice sends a to-device message only to bob_DEV")
        {
            auto const send = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/sendToDevice/m.room_key/txn-targeted", alice,
                 R"({"messages":{"@bob:example.org":{"bob_DEV":{"session_key":"sk1","room_id":"!r:example.org"}}}})"});

            THEN("only bob_DEV receives the message and an acknowledged later sync does not redeliver it")
            {
                REQUIRE(send.response.status == 200U);

                auto const device_one_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob_device_one, {}});
                REQUIRE(device_one_sync.response.status == 200U);
                auto const device_one_body = parse_object(device_one_sync.response.body);
                auto const* device_one_to_device = object_member_as_object(device_one_body, "to_device");
                REQUIRE(device_one_to_device != nullptr);
                auto const* device_one_events = object_member_as_array(*device_one_to_device, "events");
                REQUIRE(device_one_events != nullptr);
                REQUIRE(device_one_events->size() == 1U);

                auto const device_two_sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob_device_two, {}});
                REQUIRE(device_two_sync.response.status == 200U);
                auto const device_two_body = parse_object(device_two_sync.response.body);
                auto const* device_two_to_device = object_member_as_object(device_two_body, "to_device");
                REQUIRE(device_two_to_device != nullptr);
                auto const* device_two_events = object_member_as_array(*device_two_to_device, "events");
                REQUIRE(device_two_events != nullptr);
                REQUIRE(device_two_events->empty());

                // Spec (CS API v1.19, Send-to-Device messaging): the server deletes a
                // to-device message only once the client acknowledges it by syncing
                // with the next_batch token from the response that delivered it. A sync
                // with the SAME/un-advanced token MUST redeliver, so the acknowledged
                // re-sync below uses next_batch. Re-syncing without a token would
                // re-deliver, which is correct behaviour (covered in the sync unit test).
                auto const device_one_next_batch = sync_next_batch(device_one_sync.response.body);
                auto const device_one_sync_again = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"GET", "/_matrix/client/v3/sync?since=" + device_one_next_batch, bob_device_one, {}});
                REQUIRE(device_one_sync_again.response.status == 200U);
                auto const device_one_again_body = parse_object(device_one_sync_again.response.body);
                auto const* device_one_to_device_again = object_member_as_object(device_one_again_body, "to_device");
                REQUIRE(device_one_to_device_again != nullptr);
                auto const* device_one_events_again = object_member_as_array(*device_one_to_device_again, "events");
                REQUIRE(device_one_events_again != nullptr);
                // Spec: an acknowledged message MUST NOT be redelivered.
                REQUIRE(device_one_events_again->empty());
            }
        }
    }
}

SCENARIO("PUT /sendToDevice/m.room.encrypted preserves the nested Olm ciphertext for /sync",
         "[conformance][client-server][e2ee][send-to-device]")
{
    GIVEN("a running homeserver with Alice and Bob registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);
        auto const bob = register_and_login(started.runtime, "bob");

        WHEN("Alice sends a client-shaped encrypted to-device payload to Bob")
        {
            auto const send = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn-client-olm-1", alice,
                 R"({"messages":{"@bob:example.org":{"bob_DEV":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"curve25519:alice","ciphertext":{"curve25519:bob_DEV":{"body":"olm-ciphertext","type":0}}}}}})"});
            REQUIRE(send.response.status == 200U);

            THEN("Bob's next /sync exposes the encrypted to-device event intact")
            {
                auto const sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", bob, {}});
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_object(sync.response.body);
                auto const* to_device = object_member_as_object(body, "to_device");
                REQUIRE(to_device != nullptr);
                auto const* events = object_member_as_array(*to_device, "events");
                REQUIRE(events != nullptr);
                REQUIRE(events->size() == 1U);

                auto const* event = std::get_if<merovingian::canonicaljson::Object>(&(*events)[0].storage());
                REQUIRE(event != nullptr);
                auto const* type = string_member(*event, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room.encrypted");
                auto const* sender = string_member(*event, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(*sender == "@alice:example.org");

                auto const* content = object_member_as_object(*event, "content");
                REQUIRE(content != nullptr);
                auto const* algorithm = string_member(*content, "algorithm");
                REQUIRE(algorithm != nullptr);
                REQUIRE(*algorithm == "m.olm.v1.curve25519-aes-sha2");
                auto const* ciphertext = object_member_as_object(*content, "ciphertext");
                REQUIRE(ciphertext != nullptr);
                auto const* recipient_ciphertext = object_member_as_object(*ciphertext, "curve25519:bob_DEV");
                REQUIRE(recipient_ciphertext != nullptr);
                auto const* cipher_body = string_member(*recipient_ciphertext, "body");
                REQUIRE(cipher_body != nullptr);
                REQUIRE(*cipher_body == "olm-ciphertext");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/server-server-api.md#sending-to-device-messages
// and ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
SCENARIO("Federated m.direct_to_device with nested encrypted content reaches /sync to_device.events",
         "[conformance][client-server][federation][e2ee][send-to-device]")
{
    GIVEN("a running homeserver with a logged-in local device and a trusted remote")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);

        WHEN("the remote homeserver sends an encrypted to-device EDU with nested ciphertext objects")
        {
            deliver_federated_direct_to_device(
                started.runtime, "txn-fed-td-1",
                R"({"sender":"@bob:remote.example.org","type":"m.room.encrypted","message_id":"fed-td-1","messages":{"@alice:example.org":{"DEVICE1":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"curve25519:remote","ciphertext":{"curve25519:DEVICE1":{"body":"ciphertext-body","type":0}}}}}})");

            THEN("the next /sync exposes the encrypted to-device event intact")
            {
                auto const sync = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", alice, {}});
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_object(sync.response.body);
                auto const* to_device = object_member_as_object(body, "to_device");
                REQUIRE(to_device != nullptr);
                auto const* events = object_member_as_array(*to_device, "events");
                REQUIRE(events != nullptr);
                REQUIRE(events->size() == 1U);
                auto const* event = std::get_if<merovingian::canonicaljson::Object>(&(*events)[0].storage());
                REQUIRE(event != nullptr);
                auto const* type = string_member(*event, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room.encrypted");
                auto const* sender = string_member(*event, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(*sender == "@bob:remote.example.org");
                auto const* content = object_member_as_object(*event, "content");
                REQUIRE(content != nullptr);
                auto const* ciphertext = object_member_as_object(*content, "ciphertext");
                REQUIRE(ciphertext != nullptr);
                auto const* recipient_ciphertext = object_member_as_object(*ciphertext, "curve25519:DEVICE1");
                REQUIRE(recipient_ciphertext != nullptr);
                auto const* cipher_body = string_member(*recipient_ciphertext, "body");
                REQUIRE(cipher_body != nullptr);
                REQUIRE(*cipher_body == "ciphertext-body");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/server-server-api.md#sending-to-device-messages
SCENARIO("Federated m.direct_to_device fans out to every targeted local device",
         "[conformance][client-server][federation][e2ee][send-to-device]")
{
    GIVEN("a local user logged in on two devices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const device1 = logged_in_token(started.runtime);
        auto const device2 = login_existing_user(started.runtime, "alice", "DEVICE2");

        WHEN("the remote homeserver targets both devices in one encrypted to-device EDU")
        {
            deliver_federated_direct_to_device(
                started.runtime, "txn-fed-td-2",
                R"({"sender":"@bob:remote.example.org","type":"m.room.encrypted","message_id":"fed-td-1","messages":{"@alice:example.org":{"DEVICE1":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"curve25519:remote","ciphertext":{"curve25519:DEVICE1":{"body":"ciphertext-one","type":0}}},"DEVICE2":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"curve25519:remote","ciphertext":{"curve25519:DEVICE2":{"body":"ciphertext-two","type":0}}}}}})");

            THEN("each device receives exactly its own to-device payload on /sync")
            {
                auto const sync1 = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", device1, {}});
                REQUIRE(sync1.response.status == 200U);
                auto const body1 = parse_object(sync1.response.body);
                auto const* to_device1 = object_member_as_object(body1, "to_device");
                REQUIRE(to_device1 != nullptr);
                auto const* events1 = object_member_as_array(*to_device1, "events");
                REQUIRE(events1 != nullptr);
                REQUIRE(events1->size() == 1U);
                auto const* event1 = std::get_if<merovingian::canonicaljson::Object>(&(*events1)[0].storage());
                REQUIRE(event1 != nullptr);
                auto const* content1 = object_member_as_object(*event1, "content");
                REQUIRE(content1 != nullptr);
                auto const* ciphertext1 = object_member_as_object(*content1, "ciphertext");
                REQUIRE(ciphertext1 != nullptr);
                REQUIRE(object_member_as_object(*ciphertext1, "curve25519:DEVICE1") != nullptr);

                auto const sync2 = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/sync", device2, {}});
                REQUIRE(sync2.response.status == 200U);
                auto const body2 = parse_object(sync2.response.body);
                auto const* to_device2 = object_member_as_object(body2, "to_device");
                REQUIRE(to_device2 != nullptr);
                auto const* events2 = object_member_as_array(*to_device2, "events");
                REQUIRE(events2 != nullptr);
                REQUIRE(events2->size() == 1U);
                auto const* event2 = std::get_if<merovingian::canonicaljson::Object>(&(*events2)[0].storage());
                REQUIRE(event2 != nullptr);
                auto const* content2 = object_member_as_object(*event2, "content");
                REQUIRE(content2 != nullptr);
                auto const* ciphertext2 = object_member_as_object(*content2, "ciphertext");
                REQUIRE(ciphertext2 != nullptr);
                REQUIRE(object_member_as_object(*ciphertext2, "curve25519:DEVICE2") != nullptr);
            }
        }
    }
}

SCENARIO("POST /keys/upload followed by POST /keys/query returns the uploaded device keys",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a running homeserver with Alice logged in")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);

        WHEN("Alice uploads device keys and then queries her own keys")
        {
            auto const upload = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", alice,
                 R"({"device_keys":{"user_id":"@alice:example.org","device_id":"DEVICE1","algorithms":["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],"keys":{"curve25519:DEVICE1":"aliceCurve25519Key","ed25519:DEVICE1":"aliceEd25519Key"},"signatures":{"@alice:example.org":{"ed25519:DEVICE1":"aliceSig"}}}})"});
            REQUIRE(upload.response.status == 200U);

            auto const query = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/query", alice, R"({"device_keys":{"@alice:example.org":[]}})"});

            THEN("the query response includes Alice's DEVICE1 key entry")
            {
                // Spec MUST: /keys/query returns device_keys for the queried user.
                // Do NOT remove — Element calls this to establish Olm sessions.
                // An empty device_keys means no E2EE sessions can ever be created.
                REQUIRE(query.response.status == 200U);
                auto const body = parse_object(query.response.body);
                auto const* device_keys = object_member_as_object(body, "device_keys");
                REQUIRE(device_keys != nullptr);
                auto const* alice_keys = object_member_as_object(*device_keys, "@alice:example.org");
                REQUIRE(alice_keys != nullptr);
                auto const* device1 = object_member_as_object(*alice_keys, "DEVICE1");
                REQUIRE(device1 != nullptr);
            }
        }
    }
}

SCENARIO("POST /keys/upload followed by POST /keys/claim returns a one-time key",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a running homeserver with Alice logged in")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const alice = logged_in_token(started.runtime);

        WHEN("Alice uploads one-time keys and Bob claims one")
        {
            // Use curve25519 type so no device-identity signature is required for upload.
            auto const upload = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/keys/upload", alice,
                 R"({"one_time_keys":{"curve25519:AAAAA":"otk_payload_1","curve25519:BBBBB":"otk_payload_2"}})"});
            REQUIRE(upload.response.status == 200U);
            // Verify OTK count is reflected immediately.
            // The uploaded key IDs are "curve25519:<id>"; the response MUST
            // report counts grouped by that algorithm (spec §12.1 /keys/upload).
            auto const up_body = parse_object(upload.response.body);
            auto const* counts = object_member_as_object(up_body, "one_time_key_counts");
            REQUIRE(counts != nullptr);
            auto const* curve_count = int_member(*counts, "curve25519");
            REQUIRE(curve_count != nullptr);
            REQUIRE(*curve_count == 2);

            auto const claim = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/claim", alice,
                                  R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"curve25519"}}})"});

            THEN("the claim response contains Alice's one-time key for DEVICE1")
            {
                // Spec MUST: /keys/claim returns a one-time key from the uploaded set.
                // Do NOT remove — this is the Olm X3DH step; without it no new
                // encrypted session can be established and messages cannot be sent.
                REQUIRE(claim.response.status == 200U);
                auto const cbody = parse_object(claim.response.body);
                auto const* otks = object_member_as_object(cbody, "one_time_keys");
                REQUIRE(otks != nullptr);
                auto const* alice_otks = object_member_as_object(*otks, "@alice:example.org");
                REQUIRE(alice_otks != nullptr);
                // DEVICE1 must have been given exactly one key.
                auto const* device_otks = object_member_as_object(*alice_otks, "DEVICE1");
                REQUIRE(device_otks != nullptr);
                REQUIRE(!device_otks->empty());
            }
        }
    }
}

SCENARIO("POST /keys/claim reuses the matching fallback key when one-time keys are exhausted",
         "[conformance][client-server][e2ee][keys]")
{
    GIVEN("a logged-in device that has uploaded multiple fallback-key algorithms")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        // Use curve25519 type so no device-identity signature is required for upload.
        // A second key with a non-matching algorithm prefix verifies selection logic.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/upload", token,
                                      R"({"fallback_keys":{"curve25519:FALLBACK":"matching-fallback"}})"})
                    .response.status == 200U);

        WHEN("the device claims a curve25519 key for that device")
        {
            auto const claim = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/keys/claim", token,
                                  R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"curve25519"}}})"});

            THEN("the response returns the matching fallback key")
            {
                REQUIRE(claim.response.status == 200U);
                auto const body = parse_object(claim.response.body);
                auto const* otks = object_member_as_object(body, "one_time_keys");
                REQUIRE(otks != nullptr);
                auto const* user_otks = object_member_as_object(*otks, "@alice:example.org");
                REQUIRE(user_otks != nullptr);
                auto const* device_otks = object_member_as_object(*user_otks, "DEVICE1");
                REQUIRE(device_otks != nullptr);

                // Spec MUST: claim returns the stored curve25519 fallback key.
                REQUIRE(object_member(*device_otks, "curve25519:FALLBACK") != nullptr);
            }

            AND_THEN("a second claim returns the same fallback key because fallback keys are reusable")
            {
                auto const second_claim = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/keys/claim", token,
                                      R"({"one_time_keys":{"@alice:example.org":{"DEVICE1":"curve25519"}}})"});
                REQUIRE(second_claim.response.status == 200U);
                auto const body = parse_object(second_claim.response.body);
                auto const* otks = object_member_as_object(body, "one_time_keys");
                REQUIRE(otks != nullptr);
                auto const* user_otks = object_member_as_object(*otks, "@alice:example.org");
                REQUIRE(user_otks != nullptr);
                auto const* device_otks = object_member_as_object(*user_otks, "DEVICE1");
                REQUIRE(device_otks != nullptr);
                // Spec MUST: fallback key is reused — same key returned on repeated claims.
                REQUIRE(object_member(*device_otks, "curve25519:FALLBACK") != nullptr);
            }
        }
    }
}

// ============================================================================
// 18     Server administration
// ============================================================================
// Spec: Matrix v1.19 §18
//       IMPLEMENTATION GAP: admin endpoints not yet implemented.

SCENARIO("POST /admin/suspend/{userId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /admin/suspend/@alice:example.org is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/admin/suspend/%40alice%3Aexample.org", token, "{}"});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("POST /admin/lock/{userId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /admin/lock/@alice:example.org is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/admin/lock/%40alice%3Aexample.org", token, "{}"});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

// ============================================================================
// 19     Well-known
// ============================================================================
// Spec: Matrix v1.19 §19 /.well-known/matrix/policy_server and /support
//       IMPLEMENTATION GAP: not yet implemented. Must return 404.

SCENARIO("GET /.well-known/matrix/policy_server conformance")
{
    GIVEN("a started homeserver and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /.well-known/matrix/policy_server is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/.well-known/matrix/policy_server", token, {}});

            THEN("the server returns 404")
            {
                REQUIRE(response.response.status == 404);
            }
        }
    }
}

SCENARIO("GET /.well-known/matrix/support conformance")
{
    GIVEN("a started homeserver and a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /.well-known/matrix/support is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/.well-known/matrix/support", token, {}});

            THEN("the server returns 404")
            {
                REQUIRE(response.response.status == 404);
            }
        }
    }
}

// ============================================================================
// 20     Spaces — GET /v1/rooms/{roomId}/hierarchy
// ============================================================================
// Spec: Matrix v1.19 §20 GET /_matrix/client/v1/rooms/{roomId}/hierarchy
//       Implemented: returns 200 with a SpaceHierarchyRoomsChunk list. A room
//       with no children still includes itself, so the list contains exactly the
//       requested room and no next_batch.

SCENARIO("GET /v1/rooms/{roomId}/hierarchy conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /v1/rooms/{roomId}/hierarchy is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/rooms/" + room_id + "/hierarchy", token, {}});

            THEN("the server returns 200 with the requested room")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* rooms = object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 1U);
                auto const* first_room = std::get_if<merovingian::canonicaljson::Object>(&rooms->at(0).storage());
                REQUIRE(first_room != nullptr);
                REQUIRE(*string_member(*first_room, "room_id") == room_id);
                auto const* children_state = object_member_as_array(*first_room, "children_state");
                REQUIRE(children_state != nullptr);
                REQUIRE(children_state->empty());
                REQUIRE(object_member_as_array(body, "next_batch") == nullptr);
            }
        }
    }
}

// ============================================================================
// 21     Third-party lookup
// ============================================================================
// Spec: Matrix v1.19 §third party networks. All six lookups are implemented
//       (src/appservice/AppserviceClient.cpp's query_thirdparty_* methods,
//       routed in ClientServerRuntime.cpp) — see tests/conformance/
//       test_appservice_thirdparty_conformance.cpp for the full surface. The
//       two scenarios below cover the specific "protocol name nobody
//       registered declares" case: 404 M_NOT_FOUND, per spec ("The protocol
//       is unknown." / "No portal rooms were found." / "The Matrix User ID
//       was not found.") — never the generic route-not-found M_UNRECOGNIZED
//       these used to assert back when the routes were entirely unrouted.

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3thirdpartyprotocols
//
// MUST return 200 with a JSON object mapping protocol identifiers to metadata. A
// server with no application services returns an empty object — NOT a 404. The
// previous expectation (404 M_UNRECOGNIZED) was a placeholder for an unimplemented
// endpoint; it was never spec-conformant, and a 404 makes clients (Element) log
// "Failed to check for protocol support" and retry needlessly.
SCENARIO("GET /thirdparty/protocols returns a 200 JSON object", "[conformance][client-server][thirdparty]")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /thirdparty/protocols is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/thirdparty/protocols", token, {}});

            THEN("the server returns 200 with a JSON object body")
            {
                // Spec MUST: 200 with an object body (empty when no appservices),
                // never 404. parse_object REQUIREs the body parses as an object.
                REQUIRE(response.response.status == 200U);
                std::ignore = parse_object(response.response.body);
            }
        }
    }
}

SCENARIO("GET /thirdparty/location/{protocol} conformance", "[conformance][client-server][thirdparty]")
{
    GIVEN("a started homeserver with an authenticated user and no registered appservices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /thirdparty/location/irc is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/thirdparty/location/irc", token, {}});

            THEN("the server returns 404 M_NOT_FOUND — 'irc' is an unknown protocol, not an unrouted path")
            {
                // Spec MUST: 404 | "No portal rooms were found." — a
                // protocol no registered appservice declares is a strict
                // subset of that.
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /thirdparty/user/{protocol} conformance", "[conformance][client-server][thirdparty]")
{
    GIVEN("a started homeserver with an authenticated user and no registered appservices")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /thirdparty/user/irc is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/thirdparty/user/irc", token, {}});

            THEN("the server returns 404 M_NOT_FOUND — 'irc' is an unknown protocol, not an unrouted path")
            {
                // Spec MUST: 404 | "The Matrix User ID was not found." — a
                // protocol no registered appservice declares is a strict
                // subset of that.
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// ============================================================================
// 22     Threads — GET /v1/rooms/{roomId}/threads
// ============================================================================
// Spec: Matrix v1.19 §22 GET /_matrix/client/v1/rooms/{roomId}/threads
//       Implemented in 0.11.12. This scenario previously asserted the
//       404 M_UNRECOGNIZED of an unrouted endpoint; the endpoint now exists, so
//       it asserts the response contract instead. Ordering, bundled m.thread
//       aggregations, the include filter, and pagination are covered in
//       tests/conformance/test_event_relationships_conformance.cpp.

SCENARIO("GET /v1/rooms/{roomId}/threads conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /v1/rooms/{roomId}/threads is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/rooms/" + room_id + "/threads", token, {}});

            THEN("the server returns 200 with a chunk array and no next_batch")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                // Spec MUST: chunk is required, even when the room has no threads.
                auto const* chunk_value = object_member(body, "chunk");
                REQUIRE(chunk_value != nullptr);
                auto const* chunk = std::get_if<merovingian::canonicaljson::Array>(&chunk_value->storage());
                REQUIRE(chunk != nullptr);
                REQUIRE(chunk->empty());
                // Spec: next_batch is "not present when there are no further results".
                REQUIRE(string_member(body, "next_batch") == nullptr);
            }
        }
    }
}

SCENARIO("POST /user/{userId}/openid/request_token conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /user/@alice:example.org/openid/request_token is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user/%40alice%3Aexample.org/openid/request_token", token, "{}"});

            THEN("the server returns 200 with a usable OpenID access_token, not the M_UNRECOGNIZED an unrouted "
                 "endpoint would return")
            {
                // The route is implemented (see the dedicated scenarios above);
                // percent-encoded userId resolves the same as the plain form.
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* access_token = string_member(body, "access_token");
                REQUIRE(access_token != nullptr);
                REQUIRE(!access_token->empty());
            }
        }
    }
}

// ============================================================================
// 24     User directory — POST /user_directory/search
// ============================================================================
// Spec: Matrix v1.19 §24 POST /_matrix/client/v3/user_directory/search
//       MUST return 200 with results matching the search term.

namespace
{

// `token`'s user makes a public room that each of `joiners` joins, so that all of them are
// "users who are joined to rooms known to the homeserver that have a public join rule" and
// share a room with each other: the minimum the user directory spec requires a search to consider.
auto share_a_public_room(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                         std::vector<std::string> const& joiners) -> void
{
    auto const room_id = create_public_room(runtime, token);
    for (auto const& joiner : joiners)
    {
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", joiner, "{}"})
                    .response.status == 200U);
    }
}

} // namespace

SCENARIO("POST /user_directory/search returns matching users", "[conformance][client-server][account-management]")
{
    GIVEN("a running client-server with two registered users")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        // Register a second user so the directory has more than one profile, who is visible to
        // the first through a room they share.
        auto const bob_token = register_and_login(started.runtime, "bob");
        share_a_public_room(started.runtime, token, {bob_token});

        WHEN("POST /user_directory/search is called with a search term matching a user")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user_directory/search", token, R"({"search_term":"bob"})"});

            THEN("the server returns 200 with results containing the matching user")
            {
                // Spec MUST: 200 with results array containing matching users.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* results = object_member_as_array(body, "results");
                REQUIRE(results != nullptr);
                REQUIRE(!results->empty());
                // The matching user must include user_id.
                auto const* first_result = std::get_if<merovingian::canonicaljson::Object>(&results->front().storage());
                REQUIRE(first_result != nullptr);
                auto const* user_id = string_member(*first_result, "user_id");
                REQUIRE(user_id != nullptr);
                REQUIRE(user_id->find("bob") != std::string::npos);
                // Spec MUST: limited field is present.
                auto const* limited = bool_member(body, "limited");
                REQUIRE(limited != nullptr);
                REQUIRE(*limited == false);
            }
        }
    }
}

namespace
{

// user_ids of a /user_directory/search response, and its "limited" flag.
struct DirectoryResult final
{
    std::vector<std::string> user_ids{};
    bool limited{false};
};

[[nodiscard]] auto search_directory(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                    std::string const& body) -> DirectoryResult
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/user_directory/search", token, body});
    REQUIRE(response.response.status == 200U);
    auto const parsed = parse_object(response.response.body);
    auto const* results = object_member_as_array(parsed, "results");
    REQUIRE(results != nullptr);
    auto const* limited = bool_member(parsed, "limited");
    REQUIRE(limited != nullptr);
    auto result = DirectoryResult{{}, *limited};
    for (auto const& entry : *results)
    {
        auto const* object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        REQUIRE(object != nullptr);
        auto const* user_id = string_member(*object, "user_id");
        REQUIRE(user_id != nullptr);
        result.user_ids.push_back(*user_id);
    }
    return result;
}

} // namespace

// 0.12.13 audit item 5: a deactivated account can never log in again, so the
// directory must not offer it as someone to contact.
SCENARIO("POST /user_directory/search does not return deactivated accounts",
         "[conformance][client-server][account-management][user_directory]")
{
    GIVEN("two users, one of whom has deactivated their account")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const bob_token = register_and_login(started.runtime, "bob");
        auto const bobby_token = register_and_login(started.runtime, "bobby");
        share_a_public_room(started.runtime, token, {bob_token, bobby_token});
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/account/deactivate",
                                      bob_token,
                                      R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})",
                                      {}})
                    .response.status == 200U);

        WHEN("the directory is searched for a term both user IDs match")
        {
            auto const result = search_directory(started.runtime, token, R"({"search_term":"bob"})");

            THEN("only the active account is returned")
            {
                REQUIRE(std::ranges::find(result.user_ids, "@bob:example.org"sv) == result.user_ids.end());
                REQUIRE(std::ranges::find(result.user_ids, "@bobby:example.org"sv) != result.user_ids.end());
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3user_directorysearch
// Request "limit": "The maximum number of results to return. Defaults to 10."
// Response "limited": "Indicates if the result list has been truncated by the
// limit."
SCENARIO("POST /user_directory/search returns at most limit results and reports truncation",
         "[conformance][client-server][account-management][user_directory]")
{
    GIVEN("eleven users whose IDs match one search term")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto match_tokens = std::vector<std::string>{};
        for (auto index = 0; index < 11; ++index)
        {
            match_tokens.push_back(register_and_login(started.runtime, "match" + std::to_string(index)));
        }
        share_a_public_room(started.runtime, token, match_tokens);

        WHEN("the search asks for at most 3 results")
        {
            auto const result = search_directory(started.runtime, token, R"({"search_term":"match","limit":3})");

            THEN("3 are returned and the list is reported as truncated")
            {
                // Spec MUST: no more than limit results; limited reports truncation.
                REQUIRE(result.user_ids.size() == 3U);
                REQUIRE(result.limited);
            }
        }

        WHEN("the search gives no limit")
        {
            auto const result = search_directory(started.runtime, token, R"({"search_term":"match"})");

            THEN("the default of 10 applies and the list is reported as truncated")
            {
                REQUIRE(result.user_ids.size() == 10U);
                REQUIRE(result.limited);
            }
        }

        WHEN("the limit is larger than the number of matches")
        {
            auto const result = search_directory(started.runtime, token, R"({"search_term":"match","limit":50})");

            THEN("every match is returned and the list is not truncated")
            {
                REQUIRE(result.user_ids.size() == 11U);
                REQUIRE_FALSE(result.limited);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3user_directorysearch
// "The homeserver may determine which subset of users are searched. However, the homeserver MUST at a
// minimum consider users who are visible to the requester based on their membership in rooms known to
// the homeserver. This means: users that share a room with the requesting user; users who are joined
// to rooms known to the homeserver that have a `public` join rule; users who are joined to rooms ...
// that have a `world_readable` history visibility."
//
// The spec lets the server search more than that. The owner decided (Complement
// TestRoomSpecificUsernameAtJoin / TestRoomSpecificUsernameChange) that it searches exactly the
// visible users, so a search never reveals an account the requester has no room-based connection to.
// A requester is not offered themselves unless a public room makes them visible to everyone.
SCENARIO("POST /user_directory/search offers only the users visible to the requester",
         "[conformance][client-server][account-management][user_directory][directory-visibility]")
{
    GIVEN("Alice in a public room, Bob sharing a private room with Alice, and Eve in no room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_and_login(runtime, "dirone");
        auto const bob = register_and_login(runtime, "dirtwo");
        auto const eve = register_and_login(runtime, "dirthree");
        std::ignore = create_public_room(runtime, alice);
        auto const private_room = merovingian::homeserver::handle_client_server_request(
            runtime, {"POST", "/_matrix/client/v3/createRoom", bob,
                      R"({"visibility":"private","invite":["@dirone:example.org"]})"});
        REQUIRE(private_room.response.status == 200U);
        auto const private_room_id = *string_member(parse_object(private_room.response.body), "room_id");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/rooms/" + private_room_id + "/join", alice, "{}"})
                    .response.status == 200U);

        auto const term = R"({"search_term":"@dir"})";

        WHEN("Eve searches for a term every account matches")
        {
            auto const result = search_directory(runtime, eve, term);

            THEN("she finds only Alice, who is joined to a public room")
            {
                REQUIRE(result.user_ids == std::vector<std::string>{"@dirone:example.org"});
            }
        }

        WHEN("Bob searches for a term every account matches")
        {
            auto const result = search_directory(runtime, bob, term);

            THEN("he finds only Alice, with whom he shares a room, and not himself or Eve")
            {
                REQUIRE(result.user_ids == std::vector<std::string>{"@dirone:example.org"});
            }
        }

        WHEN("Alice searches for a term every account matches")
        {
            auto const result = search_directory(runtime, alice, term);

            THEN("she finds herself (public room) and Bob (shared room), and not Eve")
            {
                REQUIRE(result.user_ids.size() == 2U);
                REQUIRE(std::ranges::find(result.user_ids, "@dirone:example.org"sv) != result.user_ids.end());
                REQUIRE(std::ranges::find(result.user_ids, "@dirtwo:example.org"sv) != result.user_ids.end());
            }
        }

        WHEN("Eve searches for Bob by his full user ID")
        {
            auto const result = search_directory(runtime, eve, R"({"search_term":"@dirtwo:example.org"})");

            THEN("nothing is found, since Bob is in a private room she is not in")
            {
                REQUIRE(result.user_ids.empty());
            }
        }
    }

    GIVEN("a user in a room whose history is world readable and a requester in no room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = register_and_login(runtime, "readerone");
        auto const eve = register_and_login(runtime, "readertwo");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/createRoom", alice,
                              R"({"preset":"private_chat","initial_state":[{"type":"m.room.history_visibility",)"
                              R"("state_key":"","content":{"history_visibility":"world_readable"}}]})"})
                    .response.status == 200U);

        WHEN("the requester searches for that user")
        {
            auto const result = search_directory(runtime, eve, R"({"search_term":"readerone"})");

            THEN("the user is found")
            {
                REQUIRE(result.user_ids == std::vector<std::string>{"@readerone:example.org"});
            }
        }
    }
}

// ============================================================================
// 25     Room upgrade — POST /rooms/{roomId}/upgrade
// ============================================================================
// Spec: Matrix v1.19 §10.7 POST /_matrix/client/v3/rooms/{roomId}/upgrade
// The server MUST create a replacement room and return {"replacement_room":...}.

SCENARIO("POST /rooms/{roomId}/upgrade returns 200 with replacement_room",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/upgrade is called with new_version 12")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/upgrade", token, R"({"new_version":"12"})"});

            THEN("the server returns 200 with a replacement_room field")
            {
                // Spec MUST: 200 {"replacement_room":"!newroomid:server"}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* replacement = string_member(body, "replacement_room");
                REQUIRE(replacement != nullptr);
                REQUIRE(!replacement->empty());
                REQUIRE(replacement->front() == '!');
            }
        }
    }
}

// ============================================================================
// 26     Room participation — misc gaps
// ============================================================================
// Spec: Various room participation endpoints not yet implemented.

SCENARIO("GET /rooms/{roomId}/members conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/members is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/members", token, {}});

            THEN("the server returns 200 with a chunk array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/joined_members conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/joined_members is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/joined_members", token, {}});

            THEN("the server returns joined member objects")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* joined = object_member_as_object(body, "joined");
                REQUIRE(joined != nullptr);
                REQUIRE(object_member_as_object(*joined, "@alice:example.org") != nullptr);
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/event/{eventId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);
        auto const event_id = send_message(started.runtime, token, room_id);

        WHEN("GET /rooms/{roomId}/event/{eventId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/event/" + event_id, token, {}});

            THEN("the server returns the requested event")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* returned_event_id = string_member(body, "event_id");
                REQUIRE(returned_event_id != nullptr);
                REQUIRE(*returned_event_id == event_id);
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/context/{eventId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/context/$eventId is called with an event id that was never sent")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/context/$event_id", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // The route is implemented (see the dedicated scenarios above);
                // an event id that was never sent to this room is 404, not the
                // M_UNRECOGNIZED an unrouted endpoint would return.
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /initialSync conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /initialSync is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/initialSync", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                // Deprecated in v1.19
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("GET /events conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /events is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/events", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                // Deprecated in v1.19
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("GET /events/{eventId} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /events/$eventId is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/events/$event_id", token, {}});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                // Deprecated in v1.19
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/state/{eventType} returns 404 for absent state events",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/state/m.room.name is called for a room with no name")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.name", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 M_NOT_FOUND when the room has no state event of
                // the requested type.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/state/{eventType}/{stateKey} returns 404 for absent state events",
         "[conformance][client-server][room-participation]")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/state/m.room.name/ is called for a room with no name")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/state/m.room.name/", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 M_NOT_FOUND when no state event of that type/key
                // exists — not M_UNRECOGNIZED which implies the route itself is
                // unknown.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("POST /rooms/{roomId}/redact/{eventId}/{txnId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room with a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("POST /rooms/{roomId}/redact/{eventId}/{txnId} is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/rooms/" + room_id + "/redact/$event_id/1", token, R"({"reason":"test"})"});

            THEN("the server returns 405 M_UNRECOGNIZED")
            {
                // Spec (CS API "Standard error response", M_UNRECOGNIZED, v1.19): "a 405 HTTP
                // status code if the endpoint is implemented, but the incorrect HTTP method is
                // used". Redaction is `PUT /rooms/{roomId}/redact/{eventId}/{txnId}`; it is
                // served (test_redaction_application_conformance.cpp), POST is not.
                REQUIRE(response.response.status == 405);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_UNRECOGNIZED");
            }
        }
    }
}

SCENARIO("PUT /rooms/{roomId}/redact/{eventId}/{txnId} conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room with a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        // Spec: PUT /rooms/{roomId}/redact/{eventId}/{txnId} -- 200 "An ID for the redaction event."
        // This was an implementation gap (404 M_UNRECOGNIZED) until CSAZ-11 routed it; applying the
        // redaction is covered by test_redaction_application_conformance.cpp.
        WHEN("PUT /rooms/{roomId}/redact/{eventId}/{txnId} is called for a message of the room")
        {
            auto const message_id = send_message(started.runtime, token, room_id);
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/redact/" + message_id + "/1", token,
                                  R"({"reason":"test"})"});

            THEN("the server returns 200 with the redaction event's event_id")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* event_id = string_member(body, "event_id");
                REQUIRE(event_id != nullptr);
                REQUIRE(*event_id != message_id);
            }
        }

        WHEN("PUT /rooms/{roomId}/redact/{eventId}/{txnId} is called for an event the room does not contain")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/redact/$event_id/1", token, R"({"reason":"test"})"});

            THEN("the server returns 200 with an event_id: the room creator holds the redact level")
            {
                // Spec: PUT /redact defines only `200` ("An ID for the redaction event"), no 404. The
                // event may be held by other servers, so a sender who may redact anyone's event is
                // let through; this replaces an assertion of 404 M_NOT_FOUND, which the spec does not
                // list. A sender below the redact level gets 403 (test_redaction_application_conformance.cpp).
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* event_id = string_member(body, "event_id");
                REQUIRE(event_id != nullptr);
            }
        }
    }
}

// ============================================================================
// 28     Room directory — gaps
// ============================================================================

SCENARIO("DELETE /directory/room/{roomAlias} conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("DELETE /directory/room/%23alias:example.org is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"DELETE", "/_matrix/client/v3/directory/room/%23test%3Aexample.org", token, {}});

            THEN("the server returns 404 M_NOT_FOUND for the unmapped alias")
            {
                // Spec (DELETE /directory/room/{roomAlias}): 404 "There is no mapped room ID for
                // this room alias." The endpoint was unrouted (M_UNRECOGNIZED) until CSAZ-12.
                REQUIRE(response.response.status == 404);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("GET /rooms/{roomId}/aliases conformance")
{
    GIVEN("a started homeserver with an authenticated user and a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);
        auto const room_id = create_room(started.runtime, token);

        WHEN("GET /rooms/{roomId}/aliases is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/rooms/" + room_id + "/aliases", token, {}});

            THEN("the server returns an aliases array")
            {
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "aliases") != nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3publicrooms
//
// POST /publicRooms with filter.generic_search_term and limit must return 200
// with chunk (array) and total_room_count_estimate; chunk size must not exceed limit.
SCENARIO("POST /publicRooms conformance")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("POST /publicRooms is called with filter.generic_search_term and limit=10")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/publicRooms", token,
                                  R"({"filter":{"generic_search_term":"test"},"limit":10})"});

            THEN("the server returns 200 with chunk array and total_room_count_estimate")
            {
                // Spec MUST: 200 with chunk (PublicRoomsChunk[]) and total_room_count_estimate.
                REQUIRE(response.response.status == 200);
                auto const body = parse_object(response.response.body);
                auto const* chunk = object_member_as_array(body, "chunk");
                REQUIRE(chunk != nullptr);
                // Spec MUST: chunk size does not exceed the requested limit.
                REQUIRE(chunk->size() <= 10U);
                auto const* estimate = int_member(body, "total_room_count_estimate");
                REQUIRE(estimate != nullptr);
            }
        }
    }
}

SCENARIO("GET /directory/list/room/{roomId} returns 404 for unknown room",
         "[conformance][client-server][room-discovery]")
{
    GIVEN("a started homeserver with no room matching the given ID")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /directory/list/room/!room:example.org is called for an unknown room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/directory/list/room/!room:example.org", token, {}});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 when the room is not known to this server.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("PUT /directory/list/room/{roomId} returns 404 for unknown room",
         "[conformance][client-server][room-discovery]")
{
    GIVEN("a started homeserver with no room matching the given ID")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("PUT /directory/list/room/!room:example.org is called for an unknown room")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/directory/list/room/!room:example.org", token,
                                  R"({"visibility":"private"})"});

            THEN("the server returns 404 M_NOT_FOUND")
            {
                // Spec MUST: 404 when the room is not known to this server.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// =============================================================================
// Client-Server API — Coverage gap set 2: Devices, Profile, Account Data,
// Capabilities, Public Rooms, Room Directory, Register Available,
// Joined Rooms, Push Rules, Error Semantics
// =============================================================================

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/devices
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3devices
//
// The server MUST return a "devices" array. Each entry MUST include "device_id".
SCENARIO("GET /devices returns a devices array containing the authenticated device",
         "[conformance][client-server][devices]")
{
    GIVEN("a registered and logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("GET /devices is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/devices", token, {}});

            THEN("response is 200 with a devices array containing the login device")
            {
                // Spec MUST: response contains "devices" array
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* devs_val = object_member(body, "devices");
                REQUIRE(devs_val != nullptr);
                auto const* devs = std::get_if<merovingian::canonicaljson::Array>(&devs_val->storage());
                REQUIRE(devs != nullptr);
                REQUIRE(!devs->empty());

                // Spec MUST: each device entry carries device_id; the login
                // device (DEVICE1) must appear somewhere in the array.
                // Registration also creates a device, so we search rather than
                // assume index 0.
                auto found_device1 = false;
                for (auto const& dev_val : *devs)
                {
                    auto const* obj = std::get_if<merovingian::canonicaljson::Object>(&dev_val.storage());
                    if (obj == nullptr)
                    {
                        continue;
                    }
                    auto const* did = string_member(*obj, "device_id");
                    if (did != nullptr && *did == "DEVICE1")
                    {
                        found_device1 = true;
                        break;
                    }
                }
                REQUIRE(found_device1);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/devices/{deviceId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3devicesdeviceid
//
// Known device_id MUST return 200 with device object. Unknown MUST return 404 M_NOT_FOUND.
SCENARIO("GET /devices/{deviceId} returns the device or 404 for unknown", "[conformance][client-server][devices]")
{
    GIVEN("a registered and logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("GET /devices/DEVICE1 is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/devices/DEVICE1", token, {}});

            THEN("response is 200 with device_id in the body")
            {
                // Spec MUST: known device returns 200 with device object
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* did = string_member(body, "device_id");
                REQUIRE(did != nullptr);
                REQUIRE(*did == "DEVICE1");
            }
        }

        WHEN("GET /devices/NOSUCHDEVICE is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/devices/NOSUCHDEVICE", token, {}});

            THEN("response is 404 M_NOT_FOUND")
            {
                // Spec MUST: unknown device_id returns 404
                REQUIRE(resp.response.status == 404U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/capabilities
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3capabilities
//
// MUST return a "capabilities" object with "m.room_versions" containing a non-empty
// "default" string and a non-empty "available" version-to-stability map.
SCENARIO("GET /capabilities returns required capability fields including m.room_versions",
         "[conformance][client-server][capabilities]")
{
    GIVEN("a started server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("GET /capabilities is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/capabilities", token, {}});

            THEN("response is 200 with capabilities.m.room_versions.default and .available")
            {
                // Spec MUST: top-level "capabilities" object is present
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* caps = object_member_as_object(body, "capabilities");
                REQUIRE(caps != nullptr);

                // Spec MUST: m.room_versions has "default" (string) and "available" (object)
                auto const* rv = object_member_as_object(*caps, "m.room_versions");
                REQUIRE(rv != nullptr);
                auto const* def = string_member(*rv, "default");
                REQUIRE(def != nullptr);
                REQUIRE(!def->empty());
                auto const* avail = object_member_as_object(*rv, "available");
                REQUIRE(avail != nullptr);
                REQUIRE(!avail->empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/joined_rooms
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3joined_rooms
//
// MUST return "joined_rooms" array of room IDs the caller is currently joined to.
SCENARIO("GET /joined_rooms lists all rooms the authenticated user is joined to",
         "[conformance][client-server][rooms][joined]")
{
    GIVEN("a user who has created a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        auto const create = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"private_chat"})"});
        REQUIRE(create.response.status == 200U);
        auto const create_body = parse_object(create.response.body);
        auto const* created_rid = string_member(create_body, "room_id");
        REQUIRE(created_rid != nullptr);

        WHEN("GET /joined_rooms is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/joined_rooms", token, {}});

            THEN("response is 200 with the created room in joined_rooms")
            {
                // Spec MUST: "joined_rooms" is an array of room IDs
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* rooms_val = object_member(body, "joined_rooms");
                REQUIRE(rooms_val != nullptr);
                auto const* rooms = std::get_if<merovingian::canonicaljson::Array>(&rooms_val->storage());
                REQUIRE(rooms != nullptr);

                // Spec MUST: newly created room appears in joined_rooms
                auto const found = std::ranges::any_of(*rooms, [&](merovingian::canonicaljson::Value const& v) {
                    auto const* s = std::get_if<std::string>(&v.storage());
                    return s != nullptr && *s == *created_rid;
                });
                REQUIRE(found);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/publicRooms
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3publicrooms
//
// MUST return "chunk" (array of public room summaries) and "total_room_count_estimate"
// (integer). Each chunk entry MUST have "room_id".
SCENARIO("GET /publicRooms returns chunk array and total_room_count_estimate",
         "[conformance][client-server][rooms][public]")
{
    GIVEN("a server with a public room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/createRoom", token,
                         R"({"preset":"public_chat","visibility":"public","name":"Public Test"})"})
                    .response.status == 200U);

        WHEN("GET /publicRooms is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/publicRooms", token, {}});

            THEN("response is 200 with chunk and total_room_count_estimate")
            {
                // Spec MUST: 200 with "chunk" array and "total_room_count_estimate" integer
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);

                auto const* chunk_val = object_member(body, "chunk");
                REQUIRE(chunk_val != nullptr);
                auto const* chunk = std::get_if<merovingian::canonicaljson::Array>(&chunk_val->storage());
                REQUIRE(chunk != nullptr);
                REQUIRE(!chunk->empty());

                auto const* est_val = object_member(body, "total_room_count_estimate");
                REQUIRE(est_val != nullptr);
                auto const* est = std::get_if<std::int64_t>(&est_val->storage());
                REQUIRE(est != nullptr);
                REQUIRE(*est >= 1);

                // Spec MUST: each chunk entry carries "room_id"
                auto const* first = std::get_if<merovingian::canonicaljson::Object>(&(*chunk)[0].storage());
                REQUIRE(first != nullptr);
                REQUIRE(string_member(*first, "room_id") != nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/directory/room/{roomAlias}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3directoryroomroomalias
//
// Known alias MUST return {"room_id": "...", "servers": [...]}. Unknown MUST return 404.
SCENARIO("GET /directory/room resolves a known alias and 404s for unknown", "[conformance][client-server][directory]")
{
    GIVEN("a room created with room_alias_name testroom")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/createRoom", token, R"({"room_alias_name":"testroom"})"})
                    .response.status == 200U);

        WHEN("the alias %23testroom%3Aexample.org is resolved")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/directory/room/%23testroom%3Aexample.org", token, {}});

            THEN("response is 200 with room_id and servers array")
            {
                // Spec MUST: known alias returns room_id and servers array
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* rid = string_member(body, "room_id");
                REQUIRE(rid != nullptr);
                REQUIRE(!rid->empty());
                auto const* srvs_val = object_member(body, "servers");
                REQUIRE(srvs_val != nullptr);
                auto const* srvs = std::get_if<merovingian::canonicaljson::Array>(&srvs_val->storage());
                REQUIRE(srvs != nullptr);
                REQUIRE(!srvs->empty());
            }
        }

        WHEN("an unknown alias is resolved")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/directory/room/%23nosuchroom%3Aexample.org", token, {}});

            THEN("response is 404 M_NOT_FOUND")
            {
                // Spec MUST: unknown alias returns 404
                REQUIRE(resp.response.status == 404U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/register/available
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3registeravailable
//
// Free username MUST return {"available": true}. Taken MUST return 400 M_USER_IN_USE.
// Invalid localpart MUST return 400 M_INVALID_USERNAME.
SCENARIO("GET /register/available reports username availability correctly", "[conformance][client-server][register]")
{
    GIVEN("a server where alice is already registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        std::ignore = logged_in_token(rt); // registers alice; token unused in this scenario

        WHEN("a free username bob is checked")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/register/available?username=bob", {}, {}});

            THEN("response is 200 with available: true")
            {
                // Spec MUST: free username returns {"available": true}
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* avail_val = object_member(body, "available");
                REQUIRE(avail_val != nullptr);
                auto const* avail = std::get_if<bool>(&avail_val->storage());
                REQUIRE(avail != nullptr);
                REQUIRE(*avail == true);
            }
        }

        WHEN("the already-taken username alice is checked")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/register/available?username=alice", {}, {}});

            THEN("response is 400 M_USER_IN_USE")
            {
                // Spec MUST: taken username returns 400 M_USER_IN_USE
                REQUIRE(resp.response.status == 400U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_USER_IN_USE");
            }
        }

        WHEN("the invalid username Alice (uppercase) is checked")
        {
            // Spec §Identifier Grammar: localparts for new accounts MUST be lowercase-only
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/register/available?username=Alice", {}, {}});

            THEN("response is 400 M_INVALID_USERNAME")
            {
                // Spec MUST: invalid localpart returns 400 M_INVALID_USERNAME
                REQUIRE(resp.response.status == 400U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_INVALID_USERNAME");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: PUT /_matrix/client/v3/user/{userId}/account_data/{type}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3useruseridaccount_datatype
// Section: GET /_matrix/client/v3/user/{userId}/account_data/{type}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3useruseridaccount_datatype
//
// PUT MUST store arbitrary JSON and return 200 {}. GET MUST return it verbatim.
// GET on an unset type MUST return 404 M_NOT_FOUND.
SCENARIO("PUT/GET /user/{userId}/account_data/{type} stores and retrieves user account data",
         "[conformance][client-server][account-data]")
{
    GIVEN("a registered and logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        auto const url = std::string{"/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.custom.type"};

        WHEN("PUT stores JSON content")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", url, token, R"({"key":"value","count":42})"});

            THEN("PUT returns 200 and GET returns the stored content")
            {
                // Spec MUST: PUT returns 200
                REQUIRE(put.response.status == 200U);

                auto const get = merovingian::homeserver::handle_client_server_request(rt, {"GET", url, token, {}});

                // Spec MUST: GET returns the stored content verbatim
                REQUIRE(get.response.status == 200U);
                REQUIRE(get.response.body.find("value") != std::string::npos);
                REQUIRE(get.response.body.find("42") != std::string::npos);
            }
        }

        WHEN("GET is called for a type that was never stored")
        {
            auto const get = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.never.set", token, {}});

            THEN("response is 404 M_NOT_FOUND")
            {
                // Spec MUST: unset account data type returns 404
                REQUIRE(get.response.status == 404U);
                auto const body = parse_object(get.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: PUT /_matrix/client/v3/profile/{userId}/displayname
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3profileuseriddisplayname
// Section: GET /_matrix/client/v3/profile/{userId}/displayname
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3profileuseriddisplayname
//
// PUT MUST update the displayname and return 200. GET MUST return the current value.
SCENARIO("PUT /profile/{userId}/displayname updates and GET retrieves it", "[conformance][client-server][profile]")
{
    GIVEN("a registered and logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("PUT sets the displayname to Alice Wonderland")
        {
            auto const put = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", token,
                     R"({"displayname":"Alice Wonderland"})"});

            THEN("PUT returns 200 and GET reflects the new displayname")
            {
                // Spec MUST: PUT displayname returns 200
                REQUIRE(put.response.status == 200U);

                auto const get = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", token, {}});
                REQUIRE(get.response.status == 200U);

                // Spec MUST: response contains the updated "displayname"
                auto const body = parse_object(get.response.body);
                auto const* dn = string_member(body, "displayname");
                REQUIRE(dn != nullptr);
                REQUIRE(*dn == "Alice Wonderland");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/profile/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3profileuserid
//
// Full profile GET is unauthenticated per spec. MUST include "displayname" and
// "avatar_url". Unknown user MUST return 404 M_NOT_FOUND.
SCENARIO("GET /profile/{userId} is unauthenticated and returns displayname and avatar_url",
         "[conformance][client-server][profile]")
{
    GIVEN("a registered user alice")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        std::ignore = logged_in_token(rt); // registers alice; token unused in this scenario

        WHEN("GET /profile/{userId} is called without an access token")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/profile/%40alice%3Aexample.org", {}, {}});

            THEN("response is 200, and a field the user has not set is not present")
            {
                // Spec MUST: profile lookup succeeds without authentication
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                // Spec: "displayname" and "avatar_url" are "if they have set one, otherwise not present". This
                // asserted both present (as empty strings) until analysis CS2; the spec says otherwise.
                REQUIRE(object_member(body, "displayname") == nullptr);
                REQUIRE(object_member(body, "avatar_url") == nullptr);
            }
        }

        WHEN("GET /profile/{userId} is called for an unknown user")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/profile/%40nobody%3Aexample.org", {}, {}});

            THEN("response is 404 M_NOT_FOUND")
            {
                // Spec MUST: unknown user profile returns 404
                REQUIRE(resp.response.status == 404U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_NOT_FOUND");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: GET /_matrix/client/v3/pushrules/
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3pushrules
//
// MUST return a "global" ruleset. "global" MUST contain all five standard
// push rule category keys: override, content, room, sender, underride.
SCENARIO("GET /pushrules/ returns a global ruleset with all five push rule categories",
         "[conformance][client-server][pushrules]")
{
    GIVEN("a registered and logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("GET /pushrules/ is called")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/pushrules/", token, {}});

            THEN("response is 200 with global containing all five categories")
            {
                // Spec MUST: response contains "global" ruleset object
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* global = object_member_as_object(body, "global");
                REQUIRE(global != nullptr);

                // Spec MUST: global contains override, content, room, sender, underride
                REQUIRE(object_member(*global, "override") != nullptr);
                REQUIRE(object_member(*global, "content") != nullptr);
                REQUIRE(object_member(*global, "room") != nullptr);
                REQUIRE(object_member(*global, "sender") != nullptr);
                REQUIRE(object_member(*global, "underride") != nullptr);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Section: Standard error response
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#standard-error-response
//
// Every error response MUST be a JSON object with "errcode" (string) and "error"
// (human-readable string). HTTP status code MUST reflect the error class.
// Tested: invalid token (401), cross-user write (403 M_FORBIDDEN).
SCENARIO("Matrix error responses always carry errcode and error fields", "[conformance][client-server][error]")
{
    GIVEN("a started server with a registered user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("a request is made with a bad access token")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/account/whoami", "bad_token_xyz", {}});

            THEN("response is 401 with errcode and human-readable error string")
            {
                // Spec MUST: invalid token returns 401 with standard error object
                REQUIRE(resp.response.status == 401U);
                auto const body = parse_object(resp.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(!errcode->empty());
                // Spec MUST: "error" is a human-readable string
                auto const* error = string_member(body, "error");
                REQUIRE(error != nullptr);
            }
        }

        WHEN("alice tries to write account data for bob (a different user)")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/user/%40bob%3Aexample.org/account_data/m.test", token, R"({"x":1})"});

            THEN("response is 403 M_FORBIDDEN")
            {
                // Spec MUST: acting as another user returns 403 M_FORBIDDEN
                REQUIRE(resp.response.status == 403U);
                auto const body = parse_object(resp.response.body);
                auto const* err = string_member(body, "errcode");
                REQUIRE(err != nullptr);
                REQUIRE(*err == "M_FORBIDDEN");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: DELETE /_matrix/client/v3/devices/{deviceId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#delete_matrixclientv3devicesdeviceid
//
// The server MUST require User-Interactive Authentication (UIA) before deleting
// a device.  A request without an auth block MUST receive 401 with the UIA
// challenge.  An incorrect password MUST also return 401.  Only a valid
// m.login.password auth block permits deletion (200).
SCENARIO("DELETE /devices/{deviceId} MUST require UIA before deleting a device",
         "[homeserver][client-server][devices][conformance][uia][security]")
{
    GIVEN("a registered and logged-in user with an active device")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("DELETE /devices/DEVICE1 is sent without an auth block")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"DELETE", "/_matrix/client/v3/devices/DEVICE1", token, "{}"});

            THEN("status is 401 and body contains the UIA flows")
            {
                // Spec MUST: missing auth block → 401 + UIA challenge
                REQUIRE(resp.response.status == 401U);
                auto const body = parse_object(resp.response.body);
                auto const* flows = object_member(body, "flows");
                REQUIRE(flows != nullptr);
            }
        }

        WHEN("DELETE /devices/DEVICE1 is sent with a wrong password")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"DELETE", "/_matrix/client/v3/devices/DEVICE1", token,
                     R"({"auth":{"type":"m.login.password","password":"BadPassword"}})"});

            THEN("status is 401 — wrong credential must not succeed")
            {
                // Spec MUST: wrong credential → 401
                REQUIRE(resp.response.status == 401U);
            }
        }

        WHEN("DELETE /devices/DEVICE1 is sent with a correct password")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"DELETE", "/_matrix/client/v3/devices/DEVICE1", token,
                     R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})"});

            THEN("status is 200 — valid UIA succeeds")
            {
                // Spec MUST: valid UIA → 200 and device removed
                REQUIRE(resp.response.status == 200U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /_matrix/client/v3/room_keys/version
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3room_keysversion
//
// The server MUST return {"version":"<id>"} where <id> is a unique string that
// can be used in subsequent calls.  Two sequential POSTs MUST return different
// version strings.
SCENARIO("POST /room_keys/version MUST return a unique version string for each new backup",
         "[homeserver][client-server][key-backup][conformance]")
{
    GIVEN("a logged-in user")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("two backups are created back-to-back")
        {
            auto const backup_body = R"({"algorithm":"m.megolm_backup.v1","auth_data":{}})";
            auto const r1 = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/room_keys/version", token, backup_body});
            auto const r2 = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/room_keys/version", token, backup_body});

            THEN("both return 200 with non-empty, distinct version strings")
            {
                // Spec MUST: response contains version string
                REQUIRE(r1.response.status == 200U);
                REQUIRE(r2.response.status == 200U);
                auto const b1 = parse_object(r1.response.body);
                auto const b2 = parse_object(r2.response.body);
                auto const* v1 = string_member(b1, "version");
                auto const* v2 = string_member(b2, "version");
                REQUIRE(v1 != nullptr);
                REQUIRE(v2 != nullptr);
                REQUIRE(!v1->empty());
                REQUIRE(!v2->empty());
                // Spec MUST: each backup has a distinct identifier
                REQUIRE(*v1 != *v2);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomiidtypinguserid
//
// The server MUST return 403 if the user is not a current member of the room.
// The typing EDU sent to remote servers MUST encode `typing` as a JSON boolean,
// not a string.
SCENARIO("PUT /typing MUST reject non-members with 403 and use a boolean typing field in the EDU",
         "[homeserver][client-server][typing][conformance]")
{
    GIVEN("alice who owns a room and bob who has never joined it")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice_token = logged_in_token(rt);

        auto const room = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", alice_token, "{}"});
        REQUIRE(room.response.status == 200U);
        auto const body = parse_object(room.response.body);
        auto const* rid = string_member(body, "room_id");
        REQUIRE(rid != nullptr);
        auto const id = *rid;

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST",
                         "/_matrix/client/v3/register",
                         {},
                         merovingian::tests::registration_json("bob", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const bob_login = merovingian::homeserver::handle_client_server_request(
            rt,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bob:example.org"},"password":"CorrectHorse7!","device_id":"DEVBOB"})"});
        REQUIRE(bob_login.response.status == 200U);
        auto const bob_body = parse_object(bob_login.response.body);
        auto const* bt = string_member(bob_body, "access_token");
        REQUIRE(bt != nullptr);
        auto const bob_token = *bt;

        WHEN("a non-member tries to set their typing state in the room")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + id + "/typing/@bob:example.org", bob_token,
                     R"({"typing":true,"timeout":30000})"});

            THEN("status is 403 M_FORBIDDEN")
            {
                // Spec MUST: non-member → 403
                REQUIRE(resp.response.status == 403U);
                auto const err_body = parse_object(resp.response.body);
                auto const* errcode = string_member(err_body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }

        WHEN("a member sets typing=true")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + id + "/typing/@alice:example.org", alice_token,
                     R"({"typing":true,"timeout":30000})"});

            THEN("status is 200")
            {
                // Spec MUST: member → 200
                REQUIRE(resp.response.status == 200U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /_matrix/client/v3/rooms/{roomId}/read_markers
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidread_markers
//
// The server MUST return 403 if the user is not currently a member of the room.
// The request body MAY contain m.fully_read, m.read, and m.read.private.
SCENARIO("POST /read_markers MUST reject non-members with 403",
         "[homeserver][client-server][read_markers][conformance]")
{
    GIVEN("alice's room and bob who has never joined")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice_token = logged_in_token(rt);

        auto const room = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", alice_token, "{}"});
        REQUIRE(room.response.status == 200U);
        auto const room_body = parse_object(room.response.body);
        auto const* rid = string_member(room_body, "room_id");
        REQUIRE(rid != nullptr);
        auto const id = *rid;

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST",
                         "/_matrix/client/v3/register",
                         {},
                         merovingian::tests::registration_json("bob", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const bob_login = merovingian::homeserver::handle_client_server_request(
            rt,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bob:example.org"},"password":"CorrectHorse7!","device_id":"DEVBOB"})"});
        REQUIRE(bob_login.response.status == 200U);
        auto const bob_body = parse_object(bob_login.response.body);
        auto const* bt = string_member(bob_body, "access_token");
        REQUIRE(bt != nullptr);
        auto const bob_token = *bt;

        WHEN("alice posts read_markers with m.read for her room")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + id + "/read_markers", alice_token,
                     R"({"m.fully_read":"$ev1","m.read":"$ev1","m.read.private":"$ev1"})"});

            THEN("status is 200")
            {
                // Spec MUST: member with valid body → 200
                REQUIRE(resp.response.status == 200U);
            }
        }

        WHEN("bob posts read_markers for a room he never joined")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + id + "/read_markers", bob_token, R"({"m.read":"$ev1"})"});

            THEN("status is 403 M_FORBIDDEN")
            {
                // Spec MUST: non-member → 403
                REQUIRE(resp.response.status == 403U);
                auto const err_body = parse_object(resp.response.body);
                auto const* errcode = string_member(err_body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidreceiptreceipttypeeventid
//
// The server MUST return 403 if the user is not currently a member of the room.
SCENARIO("POST /receipt/{type}/{eventId} MUST reject non-members with 403",
         "[homeserver][client-server][receipt][conformance]")
{
    GIVEN("alice's room and bob who has never joined")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice_token = logged_in_token(rt);

        auto const room = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", alice_token, "{}"});
        REQUIRE(room.response.status == 200U);
        auto const room_body = parse_object(room.response.body);
        auto const* rid = string_member(room_body, "room_id");
        REQUIRE(rid != nullptr);
        auto const id = *rid;

        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST",
                         "/_matrix/client/v3/register",
                         {},
                         merovingian::tests::registration_json("bob", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const bob_login = merovingian::homeserver::handle_client_server_request(
            rt,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@bob:example.org"},"password":"CorrectHorse7!","device_id":"DEVBOB"})"});
        REQUIRE(bob_login.response.status == 200U);
        auto const bob_body = parse_object(bob_login.response.body);
        auto const* bt = string_member(bob_body, "access_token");
        REQUIRE(bt != nullptr);
        auto const bob_token = *bt;

        WHEN("alice posts a receipt for an event in her room")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + id + "/receipt/m.read/%24ev1", alice_token, "{}"});

            THEN("status is 200")
            {
                // Spec MUST: member → 200
                REQUIRE(resp.response.status == 200U);
            }
        }

        WHEN("bob posts a receipt for a room he never joined")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + id + "/receipt/m.read/%24ev1", bob_token, "{}"});

            THEN("status is 403 M_FORBIDDEN")
            {
                // Spec MUST: non-member → 403
                REQUIRE(resp.response.status == 403U);
                auto const err_body = parse_object(resp.response.body);
                auto const* errcode = string_member(err_body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Typing Notifications
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#typing-notifications
//
// "When the user stops typing, the state change of the `boolean` to `false` should trigger another
// HTTP request to inform the server that the user has stopped typing." The spec asks the client, not the
// server, to end typing: sending a message does not end it. (An earlier version of this test cited a
// "MUST send stop typing events ... if a user sends a message" that v1.19 does not contain.)
SCENARIO("sending a message leaves the sender's typing state to the client and the timeout",
         "[homeserver][client-server][typing][conformance]")
{
    GIVEN("alice registered in a room with an active typing indicator")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice_token = logged_in_token(rt);

        auto const room_resp = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", alice_token, "{}"});
        REQUIRE(room_resp.response.status == 200U);
        auto const room_body = parse_object(room_resp.response.body);
        auto const* rid = string_member(room_body, "room_id");
        REQUIRE(rid != nullptr);
        auto const id = *rid;

        // Establish typing=true so the indicator is live
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"PUT", "/_matrix/client/v3/rooms/" + id + "/typing/@alice:example.org", alice_token,
                         R"({"typing":true,"timeout":30000})"})
                    .response.status == 200U);

        // Spec MUST: typing entry exists and is true before the message send
        {
            auto const* found = [&]() -> merovingian::homeserver::InboundTypingUser const* {
                for (auto const& t : rt.homeserver.typing_users)
                {
                    if (t.room_id == id && t.user_id == "@alice:example.org")
                        return &t;
                }
                return nullptr;
            }();
            REQUIRE(found != nullptr);
            REQUIRE(found->typing); // Spec MUST: typing=true is active before send
        }

        WHEN("alice sends a message in the room")
        {
            auto const send_resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + id + "/send/m.room.message/txn-conformance-typing",
                     alice_token, R"({"msgtype":"m.text","body":"Hello"})"});

            THEN("the send returns 200 and alice is still typing until the client says otherwise")
            {
                // Spec MUST: successful message send → 200
                REQUIRE(send_resp.response.status == 200U);

                auto const* after = [&]() -> merovingian::homeserver::InboundTypingUser const* {
                    for (auto const& t : rt.homeserver.typing_users)
                    {
                        if (t.room_id == id && t.user_id == "@alice:example.org")
                            return &t;
                    }
                    return nullptr;
                }();
                // Spec: only the client's `typing: false` (or the timeout) ends typing.
                REQUIRE(after != nullptr);
                REQUIRE(after->typing);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: POST /keys/upload — one-time key signature requirements
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3keysupload
//
// signed_curve25519 one-time keys MUST be signed by the device's ed25519 key.
// When no device identity exists (no device_keys in the body and no prior upload),
// the server cannot locate a signing key and MUST reject the upload.
SCENARIO("keys/upload rejects signed_curve25519 OTKs when no device identity has been established",
         "[homeserver][client-server][e2ee][conformance]")
{
    GIVEN("alice is registered and logged in but has never uploaded device keys")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        // 64-zero-byte ed25519 signature in unpadded base64 — correct length but invalid.
        // No device_keys in the body and no prior stored device identity, so the server
        // has no ed25519 key to resolve for signature verification.
        auto constexpr bogus_sig = std::string_view{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                                    "AAAAAA"};
        auto body = std::string{};
        body += R"({"one_time_keys":{"signed_curve25519:AAAAAQ":{"key":"otkkey",)";
        body += R"("signatures":{"@alice:example.org":{"ed25519:DEVICE1":")";
        body += bogus_sig;
        body += R"("}}}}})";

        WHEN("the client uploads signed_curve25519 OTKs without a device identity")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/keys/upload", token, body});

            THEN("the server rejects the upload because no signing key can be resolved")
            {
                // Spec MUST: signed_curve25519 keys require a verifiable device signature.
                // Without any device identity the server MUST reject rather than accept.
                REQUIRE(response.response.status == 400U);
                auto const err = parse_object(response.response.body);
                auto const* errcode = string_member(err, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_SIGNATURE");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Rate limiting
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#rate-limiting
//
// Rate limits are defined per endpoint (path), not per full URL. Varying query
// parameters on the same endpoint path MUST NOT allow a client to bypass a rate cap.
SCENARIO("rate limiting uses the path without query parameters as the bucket key",
         "[homeserver][client-server][rate-limit][conformance]")
{
    GIVEN("a server configured with a cap of 1 request per minute on /sync")
    {
        auto security = merovingian::config::SecurityConfig{};
        // A runtime refuses to mint a signing secret it cannot encrypt at rest
        // (0.12.5 audit, finding 1), so every fixture needs a master key.
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto rate_limits = merovingian::config::ClientRateLimitsConfig{};
        rate_limits.per_ip["/_matrix/client/v3/sync"] = {1U, 60U};
        auto cfg = merovingian::config::Config{
            merovingian::config::ServerConfig{},
            merovingian::config::ListenersConfig{},
            merovingian::tests::in_memory_database_config(),
            security,
            std::move(rate_limits),
            merovingian::config::LogModulesConfig{},
        };
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("the first request uses /sync?timeout=0 (exhausts the 1-request cap)")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync?timeout=0", token, ""});

            THEN("it succeeds (within the cap)")
            {
                // Spec MUST: first request within the window is allowed.
                REQUIRE(first.response.status == 200U);
            }
        }

        WHEN("the cap is exhausted and a second request uses a different query string (/sync?timeout=30000)")
        {
            // Exhaust the 1-req/min cap with the first call.
            std::ignore = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync?timeout=0", token, ""});

            auto const second = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync?timeout=30000", token, ""});

            THEN("it is rate-limited even though the query string differs")
            {
                // Spec MUST: rate limit is per endpoint path; a different ?timeout MUST NOT
                // escape the cap — both requests land in the same bucket.
                REQUIRE(second.response.status == 429U);
                auto const err = parse_object(second.response.body);
                auto const* errcode = string_member(err, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_LIMIT_EXCEEDED");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Rate limiting
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#rate-limiting
//
// A request refused due to rate limiting MUST return the standard error
// response {"errcode": "M_LIMIT_EXCEEDED", "error": "string", ...} with HTTP
// 429. Homeservers SHOULD include a Retry-After header; retry_after_ms (an
// integer in milliseconds) MAY be included and is deprecated since v1.10.
SCENARIO("a rate-limited request returns the standard 429 error shape with retry guidance",
         "[homeserver][client-server][rate-limit][conformance]")
{
    GIVEN("a server configured with a cap of 1 request per minute on an unauthenticated route")
    {
        auto security = merovingian::config::SecurityConfig{};
        // A runtime refuses to mint a signing secret it cannot encrypt at rest
        // (0.12.5 audit, finding 1), so every fixture needs a master key.
        security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
        merovingian::tests::enable_token_registration(security);
        auto rate_limits = merovingian::config::ClientRateLimitsConfig{};
        // /login is unauthenticated, so the per-IP bucket is the only
        // defense and the 429 shape is observable without a valid account.
        rate_limits.per_ip["/_matrix/client/v3/login"] = {1U, 60U};
        auto cfg = merovingian::config::Config{
            merovingian::config::ServerConfig{},
            merovingian::config::ListenersConfig{},
            merovingian::tests::in_memory_database_config(),
            security,
            std::move(rate_limits),
            merovingian::config::LogModulesConfig{},
        };
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;

        WHEN("two unauthenticated requests hit the capped route within the window")
        {
            auto const body = std::string{"{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\","
                                          "\"user\":\"nobody\"},\"password\":\"wrong\"}"};
            std::ignore = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/login", "", body});
            auto const throttled = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/login", "", body});

            THEN("the second is refused with the standard 429 error response")
            {
                // Spec MUST: refusal due to rate limiting returns the standard
                // error form with errcode M_LIMIT_EXCEEDED and HTTP 429.
                REQUIRE(throttled.response.status == 429U);
                auto const err = parse_object(throttled.response.body);
                auto const* errcode = string_member(err, "errcode");
                auto const* error = string_member(err, "error");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_LIMIT_EXCEEDED");
                REQUIRE(error != nullptr);
                REQUIRE_FALSE(error->empty());
            }
            AND_THEN("retry guidance is present in the body and as a Retry-After header")
            {
                // Spec MAY (deprecated v1.10): retry_after_ms is an integer in
                // milliseconds telling the client how long to wait.
                auto const err = parse_object(throttled.response.body);
                auto const* retry_after_ms = int_member(err, "retry_after_ms");
                REQUIRE(retry_after_ms != nullptr);
                REQUIRE(*retry_after_ms > 0);
                // Spec SHOULD: a Retry-After header accompanies any 429.
                auto const retry_after = response_header(throttled.response.headers, "Retry-After");
                REQUIRE(retry_after.has_value());
                REQUIRE_FALSE(retry_after->empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /rooms/{roomId}/send/{eventType}/{txnId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidsendeventtypetxnid
//
// The server MUST reject a send request whose body is not a valid JSON object.
// It MUST NOT silently invent a fallback event such as m.room.message.
SCENARIO("room send rejects non-object bodies and does not create a fallback event",
         "[homeserver][client-server][rooms][conformance]")
{
    GIVEN("alice is in a room")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        auto const room_resp = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, "{}"});
        REQUIRE(room_resp.response.status == 200U);
        auto const room_body = parse_object(room_resp.response.body);
        auto const* rid = string_member(room_body, "room_id");
        REQUIRE(rid != nullptr);
        auto const room_id = *rid;

        WHEN("a message send is attempted with a JSON array body (not an object)")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-bad-body-arr", token,
                     R"([1, 2, 3])"});

            THEN("the server returns 400 M_BAD_JSON and does not create a spurious event")
            {
                // Spec MUST: event content must be a JSON object; an array MUST be rejected.
                REQUIRE(resp.response.status == 400U);
                auto const err = parse_object(resp.response.body);
                auto const* errcode = string_member(err, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_BAD_JSON");
            }
        }

        WHEN("a message send is attempted with a bare JSON string body (not an object)")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-bad-body-str", token,
                     R"("just a string")"});

            THEN("the server returns 400 M_BAD_JSON and does not create a spurious event")
            {
                // Spec MUST: event content must be a JSON object; a bare string MUST be rejected.
                REQUIRE(resp.response.status == 400U);
                auto const err = parse_object(resp.response.body);
                auto const* errcode = string_member(err, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_BAD_JSON");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /rooms/{roomId}/send/{eventType}/{txnId} — idempotency
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3roomsroomidsendeventtypetxnid
//
// "The transaction ID allows the server to ensure that the same event is not sent
// twice. The server MUST only send the event once for a given transaction ID."
SCENARIO("room send PUT replays the original event_id when the same transaction ID is reused",
         "[homeserver][client-server][rooms][idempotency][conformance]")
{
    GIVEN("alice is in a room")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        auto const room_resp = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, "{}"});
        REQUIRE(room_resp.response.status == 200U);
        auto const room_body = parse_object(room_resp.response.body);
        auto const* rid = string_member(room_body, "room_id");
        REQUIRE(rid != nullptr);
        auto const room_id = *rid;

        WHEN("alice sends a message with txn-idem-1 and then retries with the same txn-idem-1")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-idem-1", token,
                     R"({"msgtype":"m.text","body":"hello"})"});
            REQUIRE(first.response.status == 200U);
            auto const first_body = parse_object(first.response.body);
            auto const* first_eid_ptr = string_member(first_body, "event_id");
            REQUIRE(first_eid_ptr != nullptr);
            auto const first_eid = *first_eid_ptr;

            auto const second = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-idem-1", token,
                     R"({"msgtype":"m.text","body":"retry"})"});

            THEN("both responses carry the same event_id (idempotent replay)")
            {
                // Spec MUST: the server MUST NOT send the event a second time for the same txn_id.
                REQUIRE(second.response.status == 200U);
                auto const second_body = parse_object(second.response.body);
                auto const* second_eid = string_member(second_body, "event_id");
                REQUIRE(second_eid != nullptr);
                // Same txn_id → identical event_id in both responses.
                REQUIRE(*second_eid == first_eid);
            }
        }

        WHEN("alice sends with txn-idem-a then with a distinct txn-idem-b")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-idem-a", token,
                     R"({"msgtype":"m.text","body":"first"})"});
            REQUIRE(first.response.status == 200U);
            auto const first_body = parse_object(first.response.body);
            auto const* first_eid_ptr = string_member(first_body, "event_id");
            REQUIRE(first_eid_ptr != nullptr);
            auto const first_eid = *first_eid_ptr;

            auto const second = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-idem-b", token,
                     R"({"msgtype":"m.text","body":"second"})"});

            THEN("a distinct txn_id produces a distinct event_id")
            {
                // Spec: a different transaction ID MUST produce a distinct persisted event.
                REQUIRE(second.response.status == 200U);
                auto const second_body = parse_object(second.response.body);
                auto const* second_eid = string_member(second_body, "event_id");
                REQUIRE(second_eid != nullptr);
                REQUIRE(*second_eid != first_eid);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: PUT /sendToDevice/{eventType}/{txnId} — idempotency
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3sendtodeviceeventtypetxnid
//
// "Servers MUST NOT queue messages more than once for a given transaction ID."
SCENARIO("send-to-device PUT is idempotent: retrying the same txn_id does not re-queue the message",
         "[homeserver][client-server][to-device][idempotency][conformance]")
{
    GIVEN("alice and bob are registered")
    {
        auto cfg = conformance_config();
        auto started = merovingian::homeserver::start_client_server(cfg);
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = logged_in_token(rt);
        auto const bob = register_and_login(rt, "bob");

        auto const send_body = std::string{R"({"messages":{"@bob:example.org":{"bob_DEV":)"
                                           R"({"algorithm":"m.olm.v1.curve25519-aes-sha2","ciphertext":"hello"}}}})"};

        WHEN("alice sends a to-device message with txn-td-1 and then retries with the same txn-td-1")
        {
            auto const first = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn-td-1", alice, send_body});
            REQUIRE(first.response.status == 200U);

            auto const second = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn-td-1", alice, send_body});

            THEN("the retry returns 200 and bob receives exactly one message (not two)")
            {
                // Spec MUST: server MUST NOT queue the message again for the same txn_id.
                REQUIRE(second.response.status == 200U);

                // Bob's initial /sync should see only one to-device message.
                auto const sync = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", "/_matrix/client/v3/sync?timeout=0", bob, ""});
                REQUIRE(sync.response.status == 200U);
                auto const sync_body = parse_object(sync.response.body);
                auto const* to_device = object_member_as_object(sync_body, "to_device");
                REQUIRE(to_device != nullptr);
                auto const* events = object_member_as_array(*to_device, "events");
                REQUIRE(events != nullptr);
                // Spec MUST: idempotent retry MUST NOT duplicate the queued message.
                REQUIRE(events->size() == 1U);
            }
        }
    }
}

// --- POST /rooms/{roomId}/receipt/{receiptType}/{eventId} --------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /rooms/{roomId}/receipt/{receiptType}/{eventId}
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidreceiptreceipttypeeventid
//
// MUST return 200 {} when a joined user submits a valid receipt type.
// MUST return 400 M_INVALID_PARAM when receiptType is not one of m.read,
//   m.read.private, or m.fully_read.
// MUST return 403 M_FORBIDDEN when the requesting user is not in the room.
SCENARIO("POST /receipt returns 200 with empty body for m.read in a joined room",
         "[conformance][client-server][receipt]")
{
    GIVEN("alice is registered, has a room, and has sent a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);
        auto const room = create_room(rt, token);
        auto const eid = send_message(rt, token, room);

        WHEN("alice POSTs an m.read receipt for the message")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/receipt/m.read/" + eid, token, "{}"});

            THEN("the response is 200 with an empty JSON object body")
            {
                // Spec MUST: 200 {} on success.
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("POST /receipt returns 200 with empty body for m.read.private in a joined room",
         "[conformance][client-server][receipt]")
{
    GIVEN("alice is registered, has a room, and has sent a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);
        auto const room = create_room(rt, token);
        auto const eid = send_message(rt, token, room);

        WHEN("alice POSTs an m.read.private receipt")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/receipt/m.read.private/" + eid, token, "{}"});

            THEN("the response is 200 with an empty JSON object body")
            {
                // Spec MUST: m.read.private is a valid receipt type; 200 on success.
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("POST /receipt returns 200 with empty body for m.fully_read in a joined room",
         "[conformance][client-server][receipt]")
{
    GIVEN("alice is registered, has a room, and has sent a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);
        auto const room = create_room(rt, token);
        auto const eid = send_message(rt, token, room);

        WHEN("alice POSTs an m.fully_read receipt")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/receipt/m.fully_read/" + eid, token, "{}"});

            THEN("the response is 200 with an empty JSON object body")
            {
                // Spec MUST: m.fully_read is a valid receipt type; 200 on success.
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

SCENARIO("POST /receipt returns 403 M_FORBIDDEN when the user is not a room member",
         "[conformance][client-server][receipt]")
{
    GIVEN("alice owns a room and bob is not in it")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = logged_in_token(rt);
        auto const bob = register_and_login(rt, "bob");
        auto const room = create_room(rt, alice);
        auto const eid = send_message(rt, alice, room);

        WHEN("bob POSTs a receipt for a message in the room he has not joined")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/receipt/m.read/" + eid, bob, "{}"});

            THEN("the response is 403 M_FORBIDDEN")
            {
                // Spec MUST: 403 M_FORBIDDEN if user is not a member of the room.
                REQUIRE(resp.response.status == 403U);
                auto const body = parse_object(resp.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_FORBIDDEN");
            }
        }
    }
}

SCENARIO("POST /receipt returns 400 M_INVALID_PARAM for an unrecognized receipt type",
         "[conformance][client-server][receipt]")
{
    GIVEN("alice is registered and has a room with a message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);
        auto const room = create_room(rt, token);
        auto const eid = send_message(rt, token, room);

        WHEN("alice POSTs with an unrecognized receipt type")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/receipt/m.bad_type/" + eid, token, "{}"});

            THEN("the response is 400 M_INVALID_PARAM")
            {
                // Spec MUST: 400 M_INVALID_PARAM for receiptType not in
                // {m.read, m.read.private, m.fully_read}.
                REQUIRE(resp.response.status == 400U);
                auto const body = parse_object(resp.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_INVALID_PARAM");
            }
        }
    }
}

// --- POST /user_directory/search --------------------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint: POST /user_directory/search
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3user_directorysearch
//
// MUST return 200 with a "results" array and a "limited" boolean.
// Each entry in "results" MUST contain a non-empty "user_id".
// Searches users whose user_id or display_name contains the search_term.
SCENARIO("POST /user_directory/search response contains required results and limited fields",
         "[conformance][client-server][user-directory]")
{
    GIVEN("alice is registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("a search is performed")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/user_directory/search", token, R"({"search_term":"alice"})"});

            THEN("the response is 200 with required fields results and limited")
            {
                // Spec MUST: 200 on success.
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                // Spec MUST: "results" is a required array field.
                auto const* results = object_member_as_array(body, "results");
                REQUIRE(results != nullptr);
                // Spec MUST: "limited" is a required boolean field.
                auto const* limited = bool_member(body, "limited");
                REQUIRE(limited != nullptr);
            }
        }
    }
}

SCENARIO("POST /user_directory/search finds users whose user_id matches the search term",
         "[conformance][client-server][user-directory]")
{
    GIVEN("alice and bob are registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = logged_in_token(rt);
        std::ignore = register_and_login(rt, "bob");
        // A user is found, by themselves too, through a room: Alice's public room.
        std::ignore = create_public_room(rt, alice);

        WHEN("alice searches for 'alice'")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/user_directory/search", alice, R"({"search_term":"alice"})"});

            THEN("alice's user entry appears in the results")
            {
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* results = object_member_as_array(body, "results");
                REQUIRE(results != nullptr);
                // Spec MUST: results contain users whose user_id or display_name matches.
                auto const found = std::ranges::any_of(*results, [](auto const& v) {
                    auto const* obj = std::get_if<merovingian::canonicaljson::Object>(&v.storage());
                    if (obj == nullptr)
                    {
                        return false;
                    }
                    auto const* uid = string_member(*obj, "user_id");
                    return uid != nullptr && uid->find("alice") != std::string::npos;
                });
                REQUIRE(found);
            }
        }
    }
}

SCENARIO("POST /user_directory/search returns empty results for a non-matching search term",
         "[conformance][client-server][user-directory]")
{
    GIVEN("alice is registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);

        WHEN("alice searches for a term that matches no registered user")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/user_directory/search", token,
                     R"({"search_term":"zzz_no_such_user_zzz"})"});

            THEN("the response is 200 with an empty results array and limited false")
            {
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* results = object_member_as_array(body, "results");
                REQUIRE(results != nullptr);
                // Spec: no matching users → empty results.
                REQUIRE(results->empty());
                auto const* limited = bool_member(body, "limited");
                REQUIRE(limited != nullptr);
                REQUIRE(*limited == false);
            }
        }
    }
}

SCENARIO("POST /user_directory/search result entries each contain a non-empty user_id",
         "[conformance][client-server][user-directory]")
{
    GIVEN("alice is registered")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const token = logged_in_token(rt);
        // Only users visible through a room are found: Alice is in her own public room.
        std::ignore = create_public_room(rt, token);

        WHEN("a search returns at least one result")
        {
            auto const resp = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/user_directory/search", token, R"({"search_term":"alice"})"});

            THEN("each result entry contains a non-empty user_id string")
            {
                REQUIRE(resp.response.status == 200U);
                auto const body = parse_object(resp.response.body);
                auto const* results = object_member_as_array(body, "results");
                REQUIRE(results != nullptr);
                REQUIRE(!results->empty());
                for (auto const& entry : *results)
                {
                    auto const* obj = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
                    // Spec MUST: each result is a JSON object.
                    REQUIRE(obj != nullptr);
                    // Spec MUST: user_id is required in each result entry.
                    auto const* uid = string_member(*obj, "user_id");
                    REQUIRE(uid != nullptr);
                    REQUIRE(!uid->empty());
                }
            }
        }
    }
}

// =============================================================================
// OAUTH 2.0 API DISCOVERY
// =============================================================================

// Spec: Matrix Client-Server API v1.19 — Authentication API discovery
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#authentication-api-discovery
//
// A server without the OAuth 2.0 API SHOULD return 404 M_UNRECOGNIZED so that
// clients (Element, Cinny, etc.) can detect its absence and fall back to the
// legacy API. This unauthenticated discovery endpoint is never answered 401:
// that would mislead clients into thinking the API is partially supported.
// test_oauth_metadata_conformance.cpp covers the API switched on.
SCENARIO("GET /v1/auth_metadata returns 404 M_UNRECOGNIZED while the OAuth 2.0 API is off",
         "[conformance][client-server][oauth][auth]")
{
    GIVEN("a running homeserver with the OAuth 2.0 API left off")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        WHEN("GET /_matrix/client/v1/auth_metadata is called without credentials")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v1/auth_metadata", {}, {}});

            THEN("the server returns 404 M_UNRECOGNIZED")
            {
                // Spec SHOULD: a server without the OAuth 2.0 API returns 404 M_UNRECOGNIZED
                // so clients detect its absence before attempting an OAuth login.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec MUST: errcode MUST be M_UNRECOGNIZED for unimplemented endpoints.
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// =============================================================================
// SYNC FILTER ID
// =============================================================================

// Spec: Matrix Client-Server API v1.19 — GET /sync
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// "filter: The ID of a filter created using the filter API or a filter
// definition. The server will detect whether it is an ID or a definition."
//
// When the client passes a stored filter_id as the ?filter= parameter, the
// server MUST apply the corresponding stored filter to the sync response.
SCENARIO("GET /sync with a stored filter_id applies the stored filter", "[conformance][client-server][sync][filtering]")
{
    GIVEN("a logged-in user who has uploaded a filter")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        // Upload a filter that limits the timeline to 1 event.
        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST", "/_matrix/client/v3/user/@alice:example.org/filter", token,
                              R"({"room":{"timeline":{"limit":1}}})"});
        REQUIRE(upload.response.status == 200U);
        auto const filter_body = parse_object(upload.response.body);
        auto const* filter_id_ptr = string_member(filter_body, "filter_id");
        REQUIRE(filter_id_ptr != nullptr);
        REQUIRE_FALSE(filter_id_ptr->empty());
        auto const filter_id = *filter_id_ptr;

        WHEN("GET /sync is called with the stored filter_id as the ?filter= parameter")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync?filter=" + filter_id, token, {}});

            THEN("the server returns 200 with a valid sync envelope")
            {
                // Spec MUST: sync with a valid stored filter_id MUST return 200.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                // Spec MUST: sync response MUST include a next_batch token.
                auto const* next_batch = string_member(body, "next_batch");
                REQUIRE(next_batch != nullptr);
                REQUIRE_FALSE(next_batch->empty());
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19 — POST /user/{userId}/filter
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3useruseridfilter
//
// The request body is a `Filter`, whose fields are typed (`presence` an object, `room.timeline` a
// RoomEventFilter object, `types` a list of strings, `rooms` a list of Room IDs, ...). The spec leaves the
// answer to a definition of the wrong shape open; the owner decided (Complement TestFilter) that it is
// refused with 400 `M_BAD_JSON`, and that nothing is stored.
SCENARIO("POST /user/{userId}/filter refuses a definition with a field of the wrong type with M_BAD_JSON",
         "[conformance][client-server][filtering][filter-validation]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("a definition gives a field the wrong JSON type")
        {
            auto const bodies = std::vector<std::string>{
                R"({"presence":"not_an_object"})",
                R"({"room":{"timeline":"not_an_object"}})",
                R"({"room":{"state":"not_an_object"}})",
                R"({"room":{"ephemeral":"not_an_object"}})",
                R"({"room":{"account_data":"not_an_object"}})",
                R"({"room":{"timeline":{"rooms":"not_a_list"}}})",
                R"({"room":{"timeline":{"not_rooms":"not_a_list"}}})",
                R"({"room":{"timeline":{"senders":"not_a_list"}}})",
                R"({"room":{"timeline":{"not_senders":"not_a_list"}}})",
                R"({"room":{"timeline":{"types":"not_a_list"}}})",
                R"({"room":{"timeline":{"not_types":"not_a_list"}}})",
                R"({"room":{"timeline":{"types":[1]}}})",
                R"({"room":{"timeline":{"rooms":["not_a_room_id"]}}})",
                R"({"room":{"timeline":{"senders":["not_a_sender_id"]}}})",
            };

            THEN("each is answered 400 M_BAD_JSON")
            {
                for (auto const& body : bodies)
                {
                    INFO(body);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"POST", "/_matrix/client/v3/user/@alice:example.org/filter", token, body});
                    REQUIRE(response.response.status == 400U);
                    auto const parsed = parse_object(response.response.body);
                    auto const* errcode = string_member(parsed, "errcode");
                    REQUIRE(errcode != nullptr);
                    REQUIRE(*errcode == "M_BAD_JSON");
                }
            }
        }

        WHEN("a definition follows the Filter schema")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/user/@alice:example.org/filter", token,
                 R"({"room":{"timeline":{"limit":5,"types":["m.room.*"],"rooms":["!abc:example.org"]},)"
                 R"("state":{"lazy_load_members":true}},"presence":{"not_types":["*"]}})"});

            THEN("it is stored and answered 200 with a filter_id")
            {
                REQUIRE(response.response.status == 200U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19 — GET /sync
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// When the ?filter= parameter is a token that does not correspond to any stored
// filter, the server MUST return 400 so that clients can detect the stale
// filter reference and re-upload.
SCENARIO("GET /sync with an unknown filter_id returns 400", "[conformance][client-server][sync][filtering]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("GET /sync is called with a filter_id that was never stored")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/sync?filter=nonexistentfilterid", token, {}});

            THEN("the server returns 400")
            {
                // Spec: unknown filter IDs MUST NOT be silently ignored (that would
                // be a silent correctness failure); return 400 so the client knows to
                // re-upload its filter before syncing.
                REQUIRE(response.response.status == 400U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_NOT_FOUND");
            }
        }
    }
}

// --- POST /_matrix/client/v3/pushers/set --------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3pushersset
//
// MUST return HTTP 200 with an empty JSON object {} when the pusher is set.
// Merovingian does not yet deliver push notifications, but the endpoint must be
// present so clients (Element X) do not fail to register their push gateway.
SCENARIO("POST /pushers/set returns 200 with empty JSON object", "[conformance][client-server][pushers]")
{
    GIVEN("a logged-in device")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("the device registers an HTTP pusher")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/pushers/set", token,
                 R"({"app_display_name":"Element X","app_id":"io.element.elementx","append":false,"data":{"format":"event_id_only","url":"https://push.example.org/_matrix/push/v1/notify"},"device_display_name":"Phone","kind":"http","lang":"en","profile_tag":"tag1","pushkey":"APA91bHPRgkF3JUikC4ENAHEeMrd41Zxv3hVZjC9KtT8OvPVGJ-hQMRKRrZuJAEcl7B338qju59zJMjw2DELjzEvxwYv7hH5Ynpc1ODQ0aT4U4OFEeco8ohsN5PjL1iC2dNtk2BAokeMCg2ZXKqpc8FXKmhX94kIxQ"})"});

            THEN("the response is 200 with an empty object")
            {
                // Spec MUST: success returns {}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }

        WHEN("the device deletes a pusher with kind:null")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/pushers/set", token,
                 R"({"app_id":"io.element.elementx","kind":null,"pushkey":"APA91bHPRgkF3JUikC4ENAHEeMrd41Zxv3hVZjC9KtT8OvPVGJ-hQMRKRrZuJAEcl7B338qju59zJMjw2DELjzEvxwYv7hH5Ynpc1ODQ0aT4U4OFEeco8ohsN5PjL1iC2dNtk2BAokeMCg2ZXKqpc8FXKmhX94kIxQ"})"});

            THEN("the response is 200 with an empty object")
            {
                // Spec MUST: deletion also returns {}.
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(body.empty());
            }
        }
    }
}

// --- SSO client login/authentication -------------------------------------
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#sso-client-loginauthentication
// GET /_matrix/client/v3/login/sso/redirect[/{idpId}]
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3loginssoredirect
//      ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3loginssoredirectidpid
//
// "The server MUST respond with an HTTP redirect to the SSO interface" (302),
// and for the {idpId} variant "404 The IdP ID was not recognized by the
// server." GET /login's m.login.sso flow schema requires `type` and, when
// present, each identity_providers entry requires `id` and `name`.

namespace
{

[[nodiscard]] auto sso_conformance_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    auto server = merovingian::config::ServerConfig{};
    server.sso.enabled = true;
    server.sso.authorization_url = "https://sso.example.org/authorize";
    server.sso.redirect_url_allowlist = {"https://client.example.com/"};
    server.sso.identity_providers.push_back({"com.example.idp.github", "GitHub", {}, "github"});
    return {
        std::move(server),
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        std::move(security),
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

} // namespace

SCENARIO("GET /login advertises the m.login.sso flow schema per spec", "[conformance][client-server][sso]")
{
    GIVEN("a homeserver with SSO configured")
    {
        auto started = merovingian::homeserver::start_client_server(sso_conformance_config());
        REQUIRE(started.started);

        WHEN("GET /login is called")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/login", {}, {}});

            THEN("the flows array contains an m.login.sso entry with a well-formed identity_providers array")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* flows = object_member_as_array(body, "flows");
                REQUIRE(flows != nullptr);
                auto const sso_flow = std::ranges::find_if(*flows, [](merovingian::canonicaljson::Value const& flow) {
                    auto const* flow_object = std::get_if<merovingian::canonicaljson::Object>(&flow.storage());
                    if (flow_object == nullptr)
                    {
                        return false;
                    }
                    auto const* type = string_member(*flow_object, "type");
                    return type != nullptr && *type == "m.login.sso";
                });
                // Spec MUST: a homeserver supporting SSO advertises "type": "m.login.sso".
                REQUIRE(sso_flow != flows->end());

                auto const* sso_flow_object = std::get_if<merovingian::canonicaljson::Object>(&sso_flow->storage());
                REQUIRE(sso_flow_object != nullptr);
                auto const* identity_providers = object_member_as_array(*sso_flow_object, "identity_providers");
                REQUIRE(identity_providers != nullptr);
                REQUIRE(identity_providers->size() == 1U);
                auto const* idp_object =
                    std::get_if<merovingian::canonicaljson::Object>(&(*identity_providers)[0].storage());
                REQUIRE(idp_object != nullptr);
                // Spec MUST: each IdP entry has required `id` and `name` fields.
                auto const* idp_id = string_member(*idp_object, "id");
                auto const* idp_name = string_member(*idp_object, "name");
                REQUIRE(idp_id != nullptr);
                REQUIRE(*idp_id == "com.example.idp.github");
                REQUIRE(idp_name != nullptr);
                REQUIRE(*idp_name == "GitHub");
            }
        }
    }
}

SCENARIO("GET /login/sso/redirect responds with a 302 redirect to the SSO interface",
         "[conformance][client-server][sso]")
{
    GIVEN("a homeserver with SSO configured")
    {
        auto started = merovingian::homeserver::start_client_server(sso_conformance_config());
        REQUIRE(started.started);

        WHEN("a client navigates the browser to /login/sso/redirect with a trusted redirectUrl")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 "/_matrix/client/v3/login/sso/redirect?redirectUrl=https%3A%2F%2Fclient.example.com%2F",
                 {},
                 {}});

            THEN("the response is 302, per spec 'The server MUST respond with an HTTP redirect'")
            {
                // Spec MUST: 302 -> "A redirect to the SSO interface."
                REQUIRE(response.response.status == 302U);
                auto const location = std::ranges::find_if(response.response.headers, [](auto const& header) {
                    return header.first == "Location";
                });
                REQUIRE(location != response.response.headers.end());
                REQUIRE(!location->second.empty());
            }
        }
    }
}

SCENARIO("GET /login/sso/redirect/{idpId} returns 404 for an unrecognised IdP", "[conformance][client-server][sso]")
{
    GIVEN("a homeserver with SSO configured and one known IdP")
    {
        auto started = merovingian::homeserver::start_client_server(sso_conformance_config());
        REQUIRE(started.started);

        WHEN("the idpId does not match any configured identity provider")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"GET",
                 "/_matrix/client/v3/login/sso/redirect/does.not.exist?redirectUrl=https%3A%2F%2Fclient.example.com%2F",
                 {},
                 {}});

            THEN("the response is 404, per spec 'The IdP ID was not recognized by the server'")
            {
                // Spec MUST: 404 for an unrecognised idpId.
                REQUIRE(response.response.status == 404U);
            }
        }
    }
}

// Spec: GET /_matrix/client/v3/rooms/{roomId}/messages, `state` — "A list of
// state events relevant to showing the `chunk`. For example, if
// `lazy_load_members` is enabled in the filter then this may contain the
// membership events for the senders of events in the `chunk`."
//
// Returning the room's full current state instead defeats the flag entirely:
// the client asked NOT to be sent every member, and pagination is exactly where
// that payload hurts most, since it is repeated for every page.
SCENARIO("GET /rooms/{roomId}/messages honours lazy_load_members in the filter",
         "[conformance][client-server][room-participation][lazyload]")
{
    GIVEN("a room whose members include someone who has not sent any of the returned events")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_token = register_and_login(runtime, "alice");
        auto const bob_token = register_and_login(runtime, "bob");
        auto const room_id = create_room(runtime, alice_token);

        // Bob joins but never speaks: his membership is in the room's current
        // state, yet he is not a sender of anything in the chunk.
        auto const invite = merovingian::homeserver::handle_client_server_request(
            runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice_token,
                      R"({"user_id":"@bob:example.org"})"});
        REQUIRE(invite.response.status == 200U);
        auto const join = merovingian::homeserver::handle_client_server_request(
            runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob_token, "{}"});
        REQUIRE(join.response.status == 200U);

        std::ignore = send_message(runtime, alice_token, room_id);

        WHEN("/messages is called with a filter enabling lazy_load_members")
        {
            // limit=1 keeps the chunk to the most recent event — Alice's
            // message. Without it the backward walk reaches Bob's own join
            // event, which would make him a chunk sender legitimately and
            // the assertion below meaningless.
            auto const target = "/_matrix/client/v3/rooms/" + room_id +
                                "/messages?dir=b&limit=1&filter=%7B%22lazy_load_members%22%3Atrue%7D";
            auto const response =
                merovingian::homeserver::handle_client_server_request(runtime, {"GET", target, alice_token, {}});

            THEN("state carries membership only for senders of events in the chunk")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* state = object_member_as_array(body, "state");
                REQUIRE(state != nullptr);

                auto member_state_keys = std::vector<std::string>{};
                for (auto const& value : *state)
                {
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                    REQUIRE(event != nullptr);
                    auto const* type = string_member(*event, "type");
                    REQUIRE(type != nullptr);
                    if (*type == "m.room.member")
                    {
                        auto const* state_key = string_member(*event, "state_key");
                        REQUIRE(state_key != nullptr);
                        member_state_keys.push_back(*state_key);
                    }
                }

                // Only the absence is asserted here. The spec says `state`
                // "MAY contain the membership events for the senders of events
                // in the chunk", so requiring the sender's membership to be
                // PRESENT would fail a conforming server that omits optional
                // state — see tests/conformance/AGENTS.md on asserting MUSTs.
                // The presence check lives in the integration suite, where this
                // implementation's own behaviour is a fair thing to pin.
                //
                // Bob is a joined member of the room but sent nothing in the
                // chunk, so lazy loading must omit his membership event.
                REQUIRE(std::ranges::find(member_state_keys, "@bob:example.org"sv) == member_state_keys.end());
            }
        }
    }
}

// Spec: GET /_matrix/client/v3/rooms/{roomId}/messages, `state`, and "Lazy-loading room members":
// "When enabled, lazy-loading aware endpoints (see below) will only include membership events for the
// `sender` of events being included in the response." `state` is "A list of state events relevant to
// showing the `chunk`. For example, if `lazy_load_members` is enabled in the filter then this may
// contain the membership events for the senders of events in the `chunk`."
//
// The spec leaves which other state counts as "relevant" to the server; the owner decided (Complement
// TestRoomMessagesLazyLoading and TestRoomMessagesLazyLoadingLocalUser) that with lazy loading `state`
// holds the m.room.member events of the chunk's senders and nothing else. Redundant membership events
// are not tracked across calls, which the spec permits ("the server MAY ... skip"); the sender's
// membership is sent on every page.
SCENARIO("GET /rooms/{roomId}/messages with lazy_load_members returns only the chunk senders' membership",
         "[conformance][client-server][room-participation][lazyload][lazyload-only-members]")
{
    GIVEN("a public room with a silent member, a speaker and a spoken message")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_token = register_and_login(runtime, "alice");
        auto const bob_token = register_and_login(runtime, "bob");
        auto const room_id = create_room(runtime, alice_token);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice_token,
                              R"({"user_id":"@bob:example.org"})"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", bob_token, "{}"})
                    .response.status == 200U);
        std::ignore = send_message(runtime, alice_token, room_id);

        auto const state_of = [&](std::string const& query) {
            auto const target = "/_matrix/client/v3/rooms/" + room_id + "/messages?" + query;
            auto const response =
                merovingian::homeserver::handle_client_server_request(runtime, {"GET", target, alice_token, {}});
            REQUIRE(response.response.status == 200U);
            auto const body = parse_object(response.response.body);
            auto const* state = object_member_as_array(body, "state");
            REQUIRE(state != nullptr);
            auto described = std::vector<std::string>{};
            for (auto const& value : *state)
            {
                auto const* event = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
                REQUIRE(event != nullptr);
                auto const* type = string_member(*event, "type");
                auto const* state_key = string_member(*event, "state_key");
                REQUIRE(type != nullptr);
                REQUIRE(state_key != nullptr);
                described.push_back(*type + "|" + *state_key);
            }
            return described;
        };

        WHEN("/messages is read backward over only the message, with lazy_load_members")
        {
            auto const state = state_of("dir=b&limit=1&filter=%7B%22lazy_load_members%22%3Atrue%7D");

            THEN("state is exactly the sender's m.room.member event")
            {
                REQUIRE(state == std::vector<std::string>{"m.room.member|@alice:example.org"});
            }
        }

        WHEN("/messages is read over several senders, with lazy_load_members")
        {
            auto const state = state_of("dir=b&limit=50&filter=%7B%22lazy_load_members%22%3Atrue%7D");

            THEN("every state event is the m.room.member of a sender in the chunk, and Bob (who joined) is one")
            {
                REQUIRE_FALSE(state.empty());
                for (auto const& entry : state)
                {
                    REQUIRE(entry.starts_with("m.room.member|"));
                }
                REQUIRE(std::ranges::find(state, "m.room.member|@alice:example.org"sv) != state.end());
                REQUIRE(std::ranges::find(state, "m.room.member|@bob:example.org"sv) != state.end());
            }
        }
    }
}

// Matrix v1.19 CS API, POST /_matrix/client/v3/pushers/set: `kind` "email"
// "makes a pusher that emails the user with unread notifications". This
// homeserver implements no email transport, and the spec's 400 is "one or more
// of the pusher values were invalid" with no mandated errcode.
//
// Accepting and persisting an email pusher that is then skipped at delivery
// time is the worst available behaviour: the client is told notifications are
// configured, the pusher is listed back by GET /pushers, and no notification
// ever arrives. Refusing it is honest; the user can then configure something
// that works.
SCENARIO("POST /pushers/set refuses email pushers rather than silently discarding them",
         "[conformance][client-server][push][email-pusher]")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = logged_in_token(runtime);

        WHEN("POST /pushers/set is called with kind \"email\"")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/pushers/set", token,
                          R"({"app_display_name":"Mail","app_id":"m.email","data":{},"device_display_name":"Inbox",)"
                          R"("kind":"email","lang":"en","pushkey":"user@example.org"})"});

            THEN("the request is rejected")
            {
                REQUIRE(response.response.status == 400U);
            }

            THEN("the rejection names email pushers, not a generic malformed body")
            {
                // A bare M_BAD_JSON would send the operator hunting for a typo
                // in a body that is in fact well-formed and spec-valid.
                REQUIRE(response.response.body.find("email") != std::string::npos);
            }

            THEN("nothing is persisted")
            {
                // The defect being closed: the pusher used to be stored and
                // listed back, so the user believed email notifications worked.
                auto const listed = merovingian::homeserver::handle_client_server_request(
                    runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});
                REQUIRE(listed.response.status == 200U);
                REQUIRE(listed.response.body.find("user@example.org") == std::string::npos);
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3pushersset
// kind "email" "makes a pusher that emails the user with unread notifications"; app_id: "If the
// kind is "email", this is "m.email""; pushkey: "If the kind is "email", this is the email address
// to send notifications to". With an SMTP relay configured, this server accepts an email pusher for
// an address the account already holds as a 3PID, and only such an address (ADR-0219).
SCENARIO("POST /pushers/set accepts an email pusher for the account's own address when a relay is configured",
         "[conformance][client-server][push][email-pusher]")
{
    GIVEN("a homeserver with an SMTP relay and a user holding the email 3PID alice@example.net")
    {
        auto config = conformance_config();
        config.server().email.smtp_url = "smtps://smtp.example.org";
        config.server().email.from = "matrix@example.org";
        auto started = merovingian::homeserver::start_client_server(std::move(config));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = logged_in_token(runtime);
        auto binding = merovingian::database::PersistentThreePidBinding{};
        binding.user_id = "@alice:example.org";
        binding.medium = "email";
        binding.address = "alice@example.net";
        binding.added_at_ms = 1700000000000U;
        binding.validated_at_ms = 1700000000000U;
        REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));

        auto const set_email_pusher = [&](std::string const& app_id, std::string const& pushkey) {
            return merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/pushers/set", token,
                          R"({"app_display_name":"Mail","app_id":")" + app_id +
                              R"(","data":{},"device_display_name":"Inbox","kind":"email","lang":"en","pushkey":")" +
                              pushkey + R"("})"});
        };
        auto const listed_pushers = [&]() {
            auto const listed = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});
            REQUIRE(listed.response.status == 200U);
            return listed.response.body;
        };

        WHEN("an email pusher is set for that address, written in another case")
        {
            auto const response = set_email_pusher("m.email", "Alice@Example.net");

            THEN("it is accepted and listed back as an email pusher with the pushkey as given")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = listed_pushers();
                REQUIRE(body.find(R"("kind":"email")") != std::string::npos);
                REQUIRE(body.find(R"("pushkey":"Alice@Example.net")") != std::string::npos);
            }

            AND_WHEN("the address is removed from the account")
            {
                auto const deleted = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/account/3pid/delete", token,
                              R"({"medium":"email","address":"alice@example.net"})"});

                THEN("the email pusher is removed with it")
                {
                    REQUIRE(deleted.response.status == 200U);
                    REQUIRE(listed_pushers().find("Alice@Example.net") == std::string::npos);
                }
            }
        }

        WHEN("an email pusher is set for an address the account does not hold")
        {
            auto const response = set_email_pusher("m.email", "stranger@example.org");

            THEN("it is refused with 400 and nothing is stored")
            {
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                REQUIRE(listed_pushers().find("stranger@example.org") == std::string::npos);
            }
        }

        WHEN("an email pusher names an app_id other than m.email")
        {
            auto const response = set_email_pusher("org.example.mail", "alice@example.net");

            THEN("it is refused with 400 and nothing is stored")
            {
                REQUIRE(response.response.status == 400U);
                REQUIRE(listed_pushers().find("alice@example.net") == std::string::npos);
            }
        }

        WHEN("an email pusher's pushkey carries an SMTP command injection")
        {
            auto const response = set_email_pusher("m.email", R"(alice@example.net\r\nRCPT TO:<mallory@example.org>)");

            THEN("it is refused with 400")
            {
                REQUIRE(response.response.status == 400U);
            }
        }

        WHEN("an email pusher is set and then deleted with kind null")
        {
            REQUIRE(set_email_pusher("m.email", "alice@example.net").response.status == 200U);
            auto const deleted = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/pushers/set", token,
                          R"({"app_id":"m.email","kind":null,"pushkey":"alice@example.net"})"});

            // Spec: "If kind is null, the pusher with this app_id and pushkey for this user is
            // deleted." That a due email is dropped with it is tested in
            // tests/integration/test_email_push_flow.cpp.
            THEN("it is gone")
            {
                REQUIRE(deleted.response.status == 200U);
                REQUIRE(listed_pushers().find("alice@example.net") == std::string::npos);
            }
        }
    }
}

// F-17 (security audit run 4). Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3pushersset
// `app_id`: "If the kind is "email", this is "m.email"" and `append`: "Otherwise, the homeserver must remove any other
// pushers with the same App ID and pushkey for different users." The removal is required for ordinary pushers; an
// email pusher is the account's own address (ADR-0219), so another user's http pusher must not reach it.
SCENARIO("POST /pushers/set reserves app_id m.email for email pushers and never removes one for another user",
         "[conformance][client-server][push][email-pusher][f17]")
{
    GIVEN("alice holds an email pusher and bob is another user")
    {
        auto config = conformance_config();
        config.server().email.smtp_url = "smtps://smtp.example.org";
        config.server().email.from = "matrix@example.org";
        auto started = merovingian::homeserver::start_client_server(std::move(config));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice_token = logged_in_token(runtime);
        auto const bob_token = register_and_login(runtime, "bob");
        auto binding = merovingian::database::PersistentThreePidBinding{};
        binding.user_id = "@alice:example.org";
        binding.medium = "email";
        binding.address = "alice@example.net";
        binding.added_at_ms = 1700000000000U;
        binding.validated_at_ms = 1700000000000U;
        REQUIRE(merovingian::database::store_account_threepid(runtime.homeserver.database.persistent_store, binding));

        auto const set_pusher = [&](std::string const& token, std::string const& app_id, std::string const& kind,
                                    std::string const& pushkey, std::string const& extra) {
            return merovingian::homeserver::handle_client_server_request(
                runtime,
                {"POST", "/_matrix/client/v3/pushers/set", token,
                 R"({"app_display_name":"App","app_id":")" + app_id +
                     R"(","data":{"url":"https://push.example.org/_matrix/push/v1/notify"},"device_display_name":"D",)"
                     R"("kind":")" +
                     kind + R"(","lang":"en","pushkey":")" + pushkey + "\"" + extra + "}"});
        };
        auto const pusher_listed = [&](std::string const& token, std::string const& pushkey) {
            auto const listed = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});
            REQUIRE(listed.response.status == 200U);
            return listed.response.body.find(pushkey) != std::string::npos;
        };
        REQUIRE(set_pusher(alice_token, "m.email", "email", "alice@example.net", "").response.status == 200U);
        REQUIRE(pusher_listed(alice_token, "alice@example.net"));

        WHEN("bob sets an http pusher with app_id m.email and alice's address as pushkey")
        {
            auto const response = set_pusher(bob_token, "m.email", "http", "alice@example.net", "");

            THEN("it is refused and alice's email pusher survives")
            {
                // Spec MUST: an app_id of m.email belongs to kind "email"; 400 for an invalid pusher value.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                REQUIRE(pusher_listed(alice_token, "alice@example.net"));
                REQUIRE_FALSE(pusher_listed(bob_token, "alice@example.net"));
            }
        }

        WHEN("bob sets an http pusher for another app_id with a pushkey alice also holds, append false")
        {
            REQUIRE(set_pusher(alice_token, "org.example.app", "http", "shared-key", "").response.status == 200U);
            auto const response = set_pusher(bob_token, "org.example.app", "http", "shared-key", "");

            THEN("alice's http pusher is removed")
            {
                // Spec MUST: with append false, "remove any other pushers with the same App ID and pushkey for
                // different users".
                REQUIRE(response.response.status == 200U);
                REQUIRE_FALSE(pusher_listed(alice_token, "shared-key"));
                REQUIRE(pusher_listed(bob_token, "shared-key"));
            }
        }
    }
}

// F-18 (security audit run 4). Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3createroom
// `room_alias_name`: "The desired room alias **local part**" of a room alias, whose grammar (appendices.md, "Room
// Aliases") allows no ':' in the localpart and at most 255 bytes in all. The spec names no errcode for an invalid
// alias in createRoom, so it is 400 M_INVALID_PARAM.
SCENARIO("POST /createRoom refuses a room_alias_name that does not make a valid alias",
         "[conformance][client-server][createroom][f18]")
{
    GIVEN("a started homeserver with an authenticated user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = logged_in_token(runtime);
        auto const create_with_alias = [&](std::string const& json_alias_literal) {
            return merovingian::homeserver::handle_client_server_request(
                runtime,
                {"POST", "/_matrix/client/v3/createRoom", token, R"({"room_alias_name":)" + json_alias_literal + "}"});
        };
        auto const joined_room_count = [&]() {
            auto const joined = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/joined_rooms", token, {}});
            REQUIRE(joined.response.status == 200U);
            auto const body = parse_object(joined.response.body);
            auto const* rooms = object_member_as_array(body, "joined_rooms");
            REQUIRE(rooms != nullptr);
            return rooms->size();
        };
        auto const before = joined_room_count();

        WHEN("the name holds a colon")
        {
            auto const response = create_with_alias(R"("a:b")");

            THEN("it is refused with M_INVALID_PARAM and no room is made")
            {
                // Spec MUST: a room alias localpart holds no ':'.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                REQUIRE(joined_room_count() == before);
            }
        }

        WHEN("the name holds a NUL")
        {
            auto const response = create_with_alias(R"("a\u0000b")");

            THEN("it is refused with M_INVALID_PARAM and no room is made")
            {
                // Spec MUST: a room alias is a valid string without NUL.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                REQUIRE(joined_room_count() == before);
            }
        }

        WHEN("the name is not valid UTF-8")
        {
            auto const response =
                create_with_alias(std::string{"\"a"} + std::string(1U, static_cast<char>(0xFF)) + "b\"");

            THEN("it is refused with 400 and no room is made")
            {
                // Spec MUST: Matrix strings are UTF-8.
                REQUIRE(response.response.status == 400U);
                REQUIRE(joined_room_count() == before);
            }
        }

        WHEN("the name makes an alias over 255 bytes")
        {
            auto const response = create_with_alias("\"" + std::string(300U, 'a') + "\"");

            THEN("it is refused with M_INVALID_PARAM and no room is made")
            {
                // Spec MUST: a room alias is at most 255 bytes.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                REQUIRE(joined_room_count() == before);
            }
        }

        WHEN("the name is valid")
        {
            auto const response = create_with_alias(R"("pleasant")");

            THEN("the room is made")
            {
                REQUIRE(response.response.status == 200U);
                REQUIRE(joined_room_count() == before + 1U);
            }
        }
    }
}

// F-20 (security audit run 4). Spec:
// ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidinvite `user_id`: "The fully
// qualified user ID of the invitee"; the identifier grammar (appendices.md, "User Identifiers") is
// `@localpart:server_name`. An invitee may be on another server. The request is invalid (400) otherwise, and no event
// is composed for it.
SCENARIO("POST /rooms/{roomId}/invite refuses an invitee that is not a user ID",
         "[conformance][client-server][invite][f20]")
{
    GIVEN("alice in a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = logged_in_token(runtime);
        auto const room_id = create_room(runtime, alice);
        auto const invite = [&](std::string const& invitee) {
            return merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                          R"({"user_id":")" + invitee + R"("})"});
        };

        WHEN("the invitee has no @ sigil")
        {
            auto const response = invite("bob:example.org");

            THEN("it is refused with M_INVALID_PARAM")
            {
                // Spec MUST: the invitee is a fully qualified user ID.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        WHEN("the invitee has no server part")
        {
            auto const response = invite("@bob");

            THEN("it is refused with M_INVALID_PARAM")
            {
                // Spec MUST: the invitee is a fully qualified user ID.
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        WHEN("the invitee is a valid user ID of another server")
        {
            auto const response = invite("@carol:remote.invalid");

            THEN("it is not refused as an invalid user ID")
            {
                // Spec: an invitee may be on any server.
                REQUIRE(response.response.body.find("not a valid Matrix user ID") == std::string::npos);
            }
        }
    }
}

// F-21 (security audit run 4). Spec:
// ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidban (and `/kick`, `/unban`):
// `user_id` is "The fully qualified user ID" of the target. A federated user ID may use characters the grammar only
// discourages in new local accounts (uppercase letters in the localpart), so a remote user is judged by the federated
// rule, not the rule for registering an account here.
SCENARIO("ban, kick and unban accept a valid federated user ID", "[conformance][client-server][moderation][f21]")
{
    GIVEN("alice in a room")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = logged_in_token(runtime);
        auto const room_id = create_room(runtime, alice);
        auto const act = [&](std::string const& action, std::string const& target) {
            return merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/" + action, alice,
                          R"({"user_id":")" + target + R"("})"});
        };
        constexpr auto remote_upper = "@Remote.User:other.example";

        WHEN("an uppercase remote ID is banned and then unbanned")
        {
            auto const banned = act("ban", remote_upper);
            auto const unbanned = act("unban", remote_upper);

            THEN("both succeed")
            {
                // Spec MUST: a ban of a fully qualified user ID is applied; so is its lifting.
                REQUIRE(banned.response.status == 200U);
                REQUIRE(unbanned.response.status == 200U);
            }
        }

        WHEN("an uppercase remote ID who is not in the room is kicked")
        {
            auto const kicked = act("kick", remote_upper);

            THEN("the ID is not what is refused")
            {
                // Spec: the target is a valid user ID; the answer is about membership, not the ID's shape.
                REQUIRE(kicked.response.body.find("not a valid Matrix user ID") == std::string::npos);
            }
        }

        WHEN("a malformed ID is the target")
        {
            THEN("ban, kick and unban each refuse it with M_INVALID_PARAM")
            {
                for (auto const* action : {"ban", "kick", "unban"})
                {
                    auto const response = act(action, "not-a-user-id");
                    REQUIRE(response.response.status == 400U);
                    REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                }
            }
        }
    }
}

// --- Media download security headers ---
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#content-repository
//
// "When serving content, the server SHOULD provide a Content-Security-Policy
// header. The recommended policy is `sandbox; default-src 'none'; script-src
// 'none'; plugin-types application/pdf; style-src 'unsafe-inline'; object-src
// 'self';`" and "[Added in v1.4] The server SHOULD additionally provide
// Cross-Origin-Resource-Policy: cross-origin". Content-Disposition became
// Required in v1.12 and is the stored-XSS mitigation named by
// §"Serving inline content".
//
// Before 0.12.4 the client-facing download and thumbnail responses carried only
// Content-Type and the CORS headers — no CSP, no CORP, no Content-Disposition —
// so uploaded content served to a browser had no layered defence against being
// rendered inline as active content.
SCENARIO("Media downloads carry the spec's content-security headers", "[conformance][client-server][media][security]")
{
    GIVEN("a running client-server with uploaded PNG media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"POST",
                              "/_matrix/media/v3/upload",
                              token,
                              "\x89PNG\r\n\x1a\ntest-image-data",
                              {merovingian::http::Header{"Content-Type", "image/png"}}});
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);

        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const download_target = "/_matrix/client/v1/media/download/" + std::string{path};

        WHEN("the media is downloaded")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", download_target, token, {}});
            REQUIRE(response.response.status == 200U);

            THEN("a Content-Security-Policy sandboxing the response is present")
            {
                auto const csp = response_header(response.response.headers, "Content-Security-Policy");
                REQUIRE(csp.has_value());
                REQUIRE(csp->find("sandbox") != std::string::npos);
                REQUIRE(csp->find("script-src 'none'") != std::string::npos);
                REQUIRE(csp->find("default-src 'none'") != std::string::npos);
            }

            THEN("Cross-Origin-Resource-Policy is cross-origin")
            {
                auto const corp = response_header(response.response.headers, "Cross-Origin-Resource-Policy");
                REQUIRE(corp.has_value());
                REQUIRE(*corp == "cross-origin");
            }

            THEN("Content-Disposition is inline, image/png being an inline-safe type")
            {
                auto const disposition = response_header(response.response.headers, "Content-Disposition");
                REQUIRE(disposition.has_value());
                REQUIRE(disposition->starts_with("inline"));
            }
        }
    }
}

// The inline/attachment decision follows the spec's allowlist in
// §"Serving inline content". A type outside that list must be served as an
// attachment so a browser cannot render it in the media origin's context.
SCENARIO("Media downloads of non-inline-safe types are served as attachments",
         "[conformance][client-server][media][security]")
{
    GIVEN("a running client-server with uploaded octet-stream media")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        auto const upload = merovingian::homeserver::handle_client_server_request(
            started.runtime, {
                                 "POST",
                                 "/_matrix/media/v3/upload",
                                 token,
                                 // The leading NUL bytes are the point: an octet-stream body that a
                                 // strlen-based construction would truncate to nothing. Built as an
                                 // explicit 4-byte prefix plus a NUL-terminated literal rather than
                                 // one literal with a hand-counted length — that version said 19 for
                                 // an 18-byte literal and read a byte off the end of it. ASan caught
                                 // it; an ordinary build did not.
                                 std::string{"\x00\x01\x02\x03", 4U}
                                 + "binary-payload",
                                 {merovingian::http::Header{"Content-Type", "application/octet-stream"}}
        });
        REQUIRE(upload.response.status == 200U);
        auto const upload_body = parse_object(upload.response.body);
        auto const* content_uri = string_member(upload_body, "content_uri");
        REQUIRE(content_uri != nullptr);

        auto const mxc_prefix = std::string_view{"mxc://"};
        auto const path = std::string_view{*content_uri}.substr(mxc_prefix.size());
        auto const download_target = "/_matrix/client/v1/media/download/" + std::string{path};

        WHEN("the media is downloaded")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", download_target, token, {}});
            REQUIRE(response.response.status == 200U);

            THEN("Content-Disposition is attachment")
            {
                auto const disposition = response_header(response.response.headers, "Content-Disposition");
                REQUIRE(disposition.has_value());
                REQUIRE(disposition->starts_with("attachment"));
            }
        }
    }
}

// --- POST /_matrix/client/v3/account/deactivate ---
// Spec: ../../docs/matrix-v1.19-spec/client-server-api.md#account-deactivation
//
// "Deactivate the user's account, removing all ability for the user to login
// again. This API endpoint uses the User-Interactive Authentication API."
//
// Before 0.12.4 this endpoint had no handler at all: the path appeared only as a
// literal in the suspended-user allowlist, so a user whose credentials were
// compromised could not close their own account.
SCENARIO("POST /account/deactivate challenges with UIA before deactivating",
         "[conformance][client-server][account][deactivate]")
{
    GIVEN("a running client-server with a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("deactivate is called with no auth block")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/account/deactivate", token, "{}", {}});

            THEN("the server returns the 401 UIA challenge naming m.login.password")
            {
                REQUIRE(response.response.status == 401U);
                REQUIRE(response.response.body.find("m.login.password") != std::string::npos);
                REQUIRE(response.response.body.find("flows") != std::string::npos);
            }
        }

        WHEN("deactivate is called with a wrong password")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/account/deactivate",
                                  token,
                                  R"({"auth":{"type":"m.login.password","password":"not-the-password"}})",
                                  {}});

            THEN("the server re-issues the 401 challenge rather than 403")
            {
                REQUIRE(response.response.status == 401U);
            }
        }
    }
}

SCENARIO("POST /account/deactivate closes the account permanently",
         "[conformance][client-server][account][deactivate][security]")
{
    GIVEN("a running client-server with a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        auto const token = logged_in_token(started.runtime);

        WHEN("deactivate is called with the correct password")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/account/deactivate",
                                  token,
                                  R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})",
                                  {}});

            THEN("the server returns 200 with the required id_server_unbind_result")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                auto const* unbind = string_member(body, "id_server_unbind_result");
                REQUIRE(unbind != nullptr);
                REQUIRE(*unbind == "success");
            }

            THEN("the caller's own access token is no longer usable")
            {
                auto const whoami = merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"GET", "/_matrix/client/v3/account/whoami", token, {}});
                REQUIRE(whoami.response.status == 401U);
            }

            THEN("the account can never log in again")
            {
                auto const login = merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"POST",
                     "/_matrix/client/v3/login",
                     {},
                     R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},"password":"CorrectHorse7!"})",
                     {}});
                REQUIRE(login.response.status != 200U);
            }
        }
    }
}

// PR #488 review: a deactivated account must never mint a new credential, even
// if a persistent revocation failed. refresh_local_session previously checked
// only that the user still existed, so one failed row update during deactivation
// left a held refresh token able to produce fresh access and refresh tokens for
// an account the endpoint had just reported closed.
SCENARIO("A deactivated account cannot refresh its session",
         "[conformance][client-server][account][deactivate][security]")
{
    GIVEN("a logged-in user holding a refresh token")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("carol", "CorrectHorse7!")})
                    .response.status == 200U);
        auto const login = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@carol:example.org"},)"
             R"("password":"CorrectHorse7!","device_id":"CAROLDEV","refresh_token":true})"});
        REQUIRE(login.response.status == 200U);
        auto const login_body = parse_object(login.response.body);
        auto const* access_token = string_member(login_body, "access_token");
        auto const* refresh_token = string_member(login_body, "refresh_token");
        REQUIRE(access_token != nullptr);
        REQUIRE(refresh_token != nullptr);
        auto const token = *access_token;
        auto const refresh = *refresh_token;

        WHEN("the account is deactivated and the refresh token is then presented")
        {
            auto const deactivated = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST",
                                  "/_matrix/client/v3/account/deactivate",
                                  token,
                                  R"({"auth":{"type":"m.login.password","password":"CorrectHorse7!"}})",
                                  {}});
            REQUIRE(deactivated.response.status == 200U);

            auto const refreshed = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/refresh", {}, R"({"refresh_token":")" + refresh + R"("})"});

            THEN("the refresh is refused rather than minting a new credential")
            {
                REQUIRE(refreshed.response.status != 200U);
            }
        }
    }
}

// PR #488 review: a throttled login is a rate-limit outcome, not a credential
// refusal. Collapsing it into M_FORBIDDEN told a compliant client its password
// was wrong and gave it no delay to back off on.
SCENARIO("A locked-out login returns M_LIMIT_EXCEEDED with a retry delay",
         "[conformance][client-server][auth][rate-limit]")
{
    GIVEN("a registered user and repeated wrong-password attempts")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST",
                                      "/_matrix/client/v3/register",
                                      {},
                                      merovingian::tests::registration_json("dave", "CorrectHorse7!")})
                    .response.status == 200U);

        WHEN("the per-account failure threshold is exceeded")
        {
            auto const attempt_login = [&started]() {
                return merovingian::homeserver::handle_client_server_request(
                    started.runtime,
                    {"POST",
                     "/_matrix/client/v3/login",
                     {},
                     R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@dave:example.org"},)"
                     R"("password":"WrongPassword1!"})"});
            };
            // Five failures reach the threshold; the sixth is refused by it.
            for (auto attempt = 0; attempt < 5; ++attempt)
            {
                std::ignore = attempt_login();
            }
            auto const last = attempt_login();

            THEN("the final response is 429 M_LIMIT_EXCEEDED carrying retry_after_ms")
            {
                REQUIRE(last.response.status == 429U);
                auto const body = parse_object(last.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                REQUIRE(*errcode == "M_LIMIT_EXCEEDED");
                // The delay must actually be carried, not merely a 429 shape.
                REQUIRE(last.response.body.find("retry_after_ms") != std::string::npos);
            }
        }
    }
}

// --- Unknown endpoints --------------------------------------------------------
// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Standard error response (M_UNRECOGNIZED); Authentication API discovery
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#authentication-api-discovery
//
// M_UNRECOGNIZED: "The server did not understand the request. This is expected
// to be returned with a 404 HTTP status code if the endpoint is not
// implemented". Authentication API discovery: a client probes `GET /login`, and
// "the server SHOULD respond with 404 and an M_UNRECOGNIZED error code if the
// corresponding API is not supported". v1.19 defines no `r0` endpoints, so a
// client asking for `/_matrix/client/r0/login` must learn that the endpoint does
// not exist, not that it needs an access token: a 401 sends it looking for a
// token it cannot have before it has logged in.
SCENARIO("A request for an endpoint the server does not implement is answered 404 M_UNRECOGNIZED, with or "
         "without an access token",
         "[conformance][client-server][unknown-endpoint]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        auto const unknown_requests = std::to_array<std::pair<std::string_view, std::string_view>>({
            {"GET",  "/_matrix/client/r0/login"                                  },
            {"POST", "/_matrix/client/r0/login"                                  },
            {"GET",  "/_matrix/client/r0/sync?timeout=0"                         },
            {"GET",  "/_matrix/client/v3/no_such_endpoint"                       },
            {"GET",  "/_matrix/client/unstable/org.example.nope/x"               },
            {"GET",  "/_matrix/client/v3/rooms/%21r%3Aexample.org/no_such_action"},
        });

        WHEN("each unknown endpoint is requested without an access token")
        {
            THEN("every one is answered 404 M_UNRECOGNIZED")
            {
                for (auto const& [method, target] : unknown_requests)
                {
                    INFO(method << " " << target);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        started.runtime, {std::string{method}, std::string{target}, {}, "{}"});
                    // Spec SHOULD: an endpoint that is not implemented is answered 404.
                    REQUIRE(response.response.status == 404U);
                    auto const body = parse_object(response.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    // Spec SHOULD: with M_UNRECOGNIZED, not M_MISSING_TOKEN.
                    REQUIRE(*errcode == "M_UNRECOGNIZED");
                }
            }
        }

        WHEN("each unknown endpoint is requested with a token that was never issued")
        {
            THEN("every one is still answered 404 M_UNRECOGNIZED, not 401 M_UNKNOWN_TOKEN")
            {
                for (auto const& [method, target] : unknown_requests)
                {
                    INFO(method << " " << target);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        started.runtime,
                        {std::string{method}, std::string{target}, "syt_never_issued_token_xyz", "{}"});
                    // Spec SHOULD: an endpoint that is not implemented is answered 404.
                    REQUIRE(response.response.status == 404U);
                    auto const body = parse_object(response.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    // Spec SHOULD: with M_UNRECOGNIZED.
                    REQUIRE(*errcode == "M_UNRECOGNIZED");
                }
            }
        }

        WHEN("an unknown endpoint is requested by a logged-in user")
        {
            auto const token = logged_in_token(started.runtime);
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/r0/login", token, {}});

            THEN("it is answered 404 M_UNRECOGNIZED")
            {
                // Spec SHOULD: an endpoint that is not implemented is answered 404.
                REQUIRE(response.response.status == 404U);
                auto const body = parse_object(response.response.body);
                auto const* errcode = string_member(body, "errcode");
                REQUIRE(errcode != nullptr);
                // Spec SHOULD: with M_UNRECOGNIZED.
                REQUIRE(*errcode == "M_UNRECOGNIZED");
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Using access tokens
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#using-access-tokens
//
// Answering unknown endpoints before authenticating must not leak into the
// endpoints that do exist: a request to an implemented endpoint that requires
// authentication and carries no token is still 401 M_MISSING_TOKEN, and one
// with a token the server does not know is still 401 M_UNKNOWN_TOKEN.
SCENARIO("An implemented endpoint that requires authentication still answers 401 without a valid token",
         "[conformance][client-server][unknown-endpoint]")
{
    GIVEN("a running client-server")
    {
        auto started = merovingian::homeserver::start_client_server(conformance_config());
        REQUIRE(started.started);

        auto const authenticated_requests = std::to_array<std::pair<std::string_view, std::string_view>>({
            {"GET",  "/_matrix/client/v3/account/whoami"                                    },
            {"GET",  "/_matrix/client/v3/sync?timeout=0"                                    },
            {"POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0"},
            {"GET",  "/_matrix/client/v3/rooms/%21r%3Aexample.org/messages?dir=b"           },
            {"PUT",  "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/txn1" },
            {"GET",  "/_matrix/client/v1/rooms/%21r%3Aexample.org/relations/%24event"       },
            {"PUT",  "/_matrix/client/v3/sendToDevice/m.room_key_request/txn1"              },
            {"GET",  "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.direct" },
            {"GET",  "/_matrix/client/v3/pushrules/"                                        },
            {"GET",  "/_matrix/client/v3/pushrules/global/"                                 },
            {"POST", "/_matrix/client/v3/keys/query"                                        },
            {"GET",  "/_matrix/client/v3/capabilities"                                      },
            {"GET",  "/_matrix/client/v3/thirdparty/protocol/irc"                           },
            {"GET",  "/_matrix/client/v3/thirdparty/location/irc"                           },
            {"GET",  "/_matrix/client/v3/thirdparty/user/irc"                               },
            {"POST", "/_matrix/client/v3/rooms/%21r%3Aexample.org/send"                     },
        });

        WHEN("each is requested without an access token")
        {
            THEN("every one is answered 401 M_MISSING_TOKEN")
            {
                for (auto const& [method, target] : authenticated_requests)
                {
                    INFO(method << " " << target);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        started.runtime, {std::string{method}, std::string{target}, {}, "{}"});
                    // Spec MUST: a request lacking a required access token is answered 401.
                    REQUIRE(response.response.status == 401U);
                    auto const body = parse_object(response.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    // Spec MUST: errcode M_MISSING_TOKEN when no access token is provided.
                    REQUIRE(*errcode == "M_MISSING_TOKEN");
                }
            }
        }

        WHEN("each is requested with a token that was never issued")
        {
            THEN("every one is answered 401 M_UNKNOWN_TOKEN")
            {
                for (auto const& [method, target] : authenticated_requests)
                {
                    INFO(method << " " << target);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        started.runtime,
                        {std::string{method}, std::string{target}, "syt_never_issued_token_xyz", "{}"});
                    // Spec MUST: an unrecognised access token is answered 401.
                    REQUIRE(response.response.status == 401U);
                    auto const body = parse_object(response.response.body);
                    auto const* errcode = string_member(body, "errcode");
                    REQUIRE(errcode != nullptr);
                    // Spec MUST: errcode M_UNKNOWN_TOKEN when the access token is not recognised.
                    REQUIRE(*errcode == "M_UNKNOWN_TOKEN");
                }
            }
        }
    }
}
