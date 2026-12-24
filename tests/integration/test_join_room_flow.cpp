// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/AllocatedBytes.hpp"
#include "../support/ConsoleLogCapture.hpp"
#include "../support/FreeParseMemory.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |         LIVE FEDERATED join_room INTEGRATION TEST                       |
// |                                                                         |
// |  Spec: Server-Server API v1.19 — Joining Rooms                          |
// |  URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#joining-rooms   |
// |                                                                         |
// |  Drives merovingian::homeserver::join_room() through a REAL make_join / |
// |  send_join round trip against a local TLS server, exercising send_join |
// |  signature verification and persistence of the whole returned state   |
// |  (ADR-0241) end to end. This closes the                                |
// |  codecov/patch coverage gap left by PR #341 (RoomService.cpp's        |
// |  post-send_join-success path had no integration coverage).             |
// |                                                                         |
// |  join_room always resolves its destination through                     |
// |  federation::discover_server(), which unconditionally rejects loopback |
// |  and private-range addresses (src/federation/Security.cpp              |
// |  ip_address_is_private_or_loopback) with no override, and production   |
// |  outbound calls never populate an in-memory CA bundle. This test uses  |
// |  HomeserverRuntime::test_forced_outbound_resolution (see HomeserverRuntime.hpp)  |
// |  to point the outbound call at the local server without weakening      |
// |  that policy for real traffic — the override is never set by any       |
// |  production construction path.                                        |
// +-------------------------------------------------------------------------+

#include "../FederationSigningTestSupport.hpp"
#include "../support/JoiningThreads.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/RequireValue.hpp"
#include "../support/TlsMockServer.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/crypto/Ed25519.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentProfile.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/CachedServerDiscovery.hpp"
#include "merovingian/federation/FederationKeyRecord.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/InviteRoomState.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/federation/ResolvedAddressSet.hpp"
#include "merovingian/federation/ServerDiscoveryNetwork.hpp"
#include "merovingian/federation/SrvRecord.hpp"
#include "merovingian/federation/WellKnownServerResult.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientOutboundProxy.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/OperationResult.hpp"
#include "merovingian/homeserver/OutboundSlotShare.hpp"
#include "merovingian/homeserver/PduRecoveryScope.hpp"
#include "merovingian/homeserver/RemoteAlias.hpp"
#include "merovingian/homeserver/RemoteAliasLookup.hpp"
#include "merovingian/homeserver/RequestLockScope.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/homeserver/TestOnlyForcedOutboundResolution.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/homeserver/TlsServerContext.hpp"
#include "merovingian/homeserver/TlsServerContextResult.hpp"
#include "merovingian/net/TcpAcceptor.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"
#include "merovingian/sync/DeviceListDelta.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <poll.h>
#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

[[nodiscard]] auto accept_loopback(merovingian::net::TcpAcceptor& acceptor, int timeout_ms) -> int
{
    auto pollfd_entry = ::pollfd{acceptor.fd(), POLLIN, 0};
    auto const ready = ::poll(&pollfd_entry, 1U, timeout_ms);
    if (ready <= 0)
    {
        return -1;
    }
    return ::accept(acceptor.fd(), nullptr, nullptr);
}

[[nodiscard]] auto json_http_response(std::string const& status_line, std::string const& body) -> std::string
{
    auto response = std::string{"HTTP/1.1 "};
    response += status_line;
    response += "\r\nContent-Length: ";
    response += std::to_string(body.size());
    response += "\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
    response += body;
    return response;
}

// Serves two sequential one-shot HTTPS requests on the same acceptor: the
// resident server side of make_join then send_join. Dispatches by request
// path substring rather than assuming call order, since that is the only
// thing distinguishing the two requests on the wire.
auto run_resident_server(merovingian::net::TcpAcceptor& acceptor,
                         merovingian::homeserver::TlsServerContext& tls_context, std::string const& make_join_response,
                         std::string const& send_join_response, std::vector<std::string>& captured_requests,
                         std::function<void(std::string const&)> const& before_send = {},
                         std::function<std::string(std::string const&)> const& send_response_for = {},
                         int connections = 2)
{
    for (auto request_index = 0; request_index < connections; ++request_index)
    {
        auto const client_fd = accept_loopback(acceptor, 5000);
        if (client_fd < 0)
        {
            return;
        }
        // Owns the accepted descriptor: TlsConnection only borrows it, so without
        // this every served connection stayed open for the rest of the run.
        auto const owned_client_fd = merovingian::core::SocketHandle{client_fd};
        auto tls_result = merovingian::homeserver::accept_tls_connection(tls_context, client_fd, 5000);
        if (!tls_result.connection.has_value())
        {
            continue;
        }
        auto& connection = *tls_result.connection;
        auto buffer = std::array<char, 8192>{};
        auto request_bytes = std::string{};
        auto expected_bytes = std::size_t{0U};
        while (request_bytes.find("\r\n\r\n") == std::string::npos || request_bytes.size() < expected_bytes)
        {
            auto const bytes_read = connection.read(buffer.data(), buffer.size());
            if (bytes_read <= 0)
            {
                break;
            }
            request_bytes.append(buffer.data(), static_cast<std::size_t>(bytes_read));
            auto const header_end = request_bytes.find("\r\n\r\n");
            if (header_end != std::string::npos && expected_bytes == 0U)
            {
                auto const length_marker = request_bytes.find("Content-Length:");
                if (length_marker != std::string::npos)
                {
                    auto const value_start = length_marker + std::string{"Content-Length:"}.size();
                    auto const value_end = request_bytes.find("\r\n", value_start);
                    auto content_length = std::size_t{0U};
                    auto length_begin = value_start;
                    while (length_begin < value_end &&
                           (request_bytes[length_begin] == ' ' || request_bytes[length_begin] == '\t'))
                    {
                        ++length_begin;
                    }
                    auto const length_text = request_bytes.substr(length_begin, value_end - length_begin);
                    auto const parsed_length =
                        std::from_chars(length_text.data(), length_text.data() + length_text.size(), content_length);
                    expected_bytes =
                        parsed_length.ec == std::errc{} ? header_end + 4U + content_length : header_end + 4U;
                }
                else
                {
                    expected_bytes = header_end + 4U;
                }
            }
            if (static_cast<std::size_t>(bytes_read) < buffer.size())
            {
                if (request_bytes.find("\r\n\r\n") != std::string::npos && request_bytes.size() >= expected_bytes)
                {
                    break;
                }
            }
        }
        captured_requests.push_back(request_bytes);
        auto const is_send = request_bytes.find("/send_join/") != std::string::npos ||
                             request_bytes.find("/send_leave/") != std::string::npos ||
                             request_bytes.find("/send_knock/") != std::string::npos;
        if (is_send && before_send)
        {
            before_send(request_bytes);
        }
        // `send_response_for`, when given, answers the send request from the event the joining server sent: a
        // resident that co-signs a restricted join must answer with the very event it received.
        std::ignore = connection.write(!is_send            ? make_join_response
                                       : send_response_for ? send_response_for(request_bytes)
                                                           : send_join_response);
    }
}

[[nodiscard]] auto request_body(std::string const& request) -> std::string
{
    auto const separator = request.find("\r\n\r\n");
    return separator == std::string::npos ? std::string{} : request.substr(separator + 4U);
}

[[nodiscard]] auto event_from_send_request(std::string const& request) -> merovingian::canonicaljson::Value
{
    auto const parsed = merovingian::canonicaljson::parse_lossless(request_body(request));
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    return parsed.value;
}

[[nodiscard]] auto object_member_count(merovingian::canonicaljson::Value const& value, std::string_view key)
    -> std::size_t
{
    auto const* object = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
    REQUIRE(object != nullptr);
    return static_cast<std::size_t>(std::ranges::count_if(*object, [&](auto const& member) {
        return member.key == key;
    }));
}

auto require_membership_event_integrity(merovingian::homeserver::HomeserverRuntime& runtime,
                                        merovingian::canonicaljson::Value const& event,
                                        merovingian::rooms::RoomVersionPolicy const& policy) -> void
{
    REQUIRE(object_member_count(event, "hashes") == 1U);
    auto const* object = std::get_if<merovingian::canonicaljson::Object>(&event.storage());
    REQUIRE(object != nullptr);
    auto const* hashes = merovingian::tests::object_member(*object, "hashes");
    REQUIRE(hashes != nullptr);
    REQUIRE(object_member_count(*hashes, "sha256") == 1U);
    auto const content_hash = merovingian::events::make_content_hash(event);
    REQUIRE(content_hash.error.empty());
    auto const* hashes_object = std::get_if<merovingian::canonicaljson::Object>(&hashes->storage());
    REQUIRE(hashes_object != nullptr);
    auto const* sha256 = merovingian::tests::object_member(*hashes_object, "sha256");
    REQUIRE(sha256 != nullptr);
    REQUIRE(std::get<std::string>(sha256->storage()) == content_hash.sha256);

    REQUIRE(object_member_count(event, "signatures") == 1U);
    auto const key_it =
        std::ranges::find_if(runtime.database.persistent_store.server_signing_keys, [&](auto const& key) {
            return key.server_name == runtime.config.server().server_name;
        });
    REQUIRE(key_it != runtime.database.persistent_store.server_signing_keys.end());
    auto const payload = merovingian::events::make_event_signing_payload(event, policy);
    REQUIRE(payload.error == merovingian::canonicaljson::CanonicalJsonError::none);
    auto const* signatures = merovingian::tests::object_member(*object, "signatures");
    REQUIRE(signatures != nullptr);
    auto const* signatures_object = std::get_if<merovingian::canonicaljson::Object>(&signatures->storage());
    REQUIRE(signatures_object != nullptr);
    auto const* server_signatures = merovingian::tests::object_member(*signatures_object, key_it->server_name);
    REQUIRE(server_signatures != nullptr);
    auto const* server_signature_object =
        std::get_if<merovingian::canonicaljson::Object>(&server_signatures->storage());
    REQUIRE(server_signature_object != nullptr);
    auto const* signature = merovingian::tests::object_member(*server_signature_object, key_it->key_id);
    REQUIRE(signature != nullptr);
    auto const signature_bytes =
        merovingian::events::matrix_bytes_from_base64(std::get<std::string>(signature->storage()));
    auto const verified = merovingian::crypto::ed25519_verify(
        merovingian::crypto::Ed25519PublicKey{merovingian::events::matrix_bytes_from_base64(key_it->public_key)},
        payload.output, merovingian::crypto::Ed25519Signature{signature_bytes});
    REQUIRE(verified.valid);
}

// --- Federation fixture construction --------------------------------------

auto constexpr local_server = "example.org"; // default ServerConfig::server_name
auto constexpr resident_server = "resident.example.org";
auto constexpr resident_key_id = "ed25519:auto";
auto constexpr resident_key_seed = "join-room-flow-resident-seed";

[[nodiscard]] auto registration_enabled_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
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

// The resident server's key, valid until 2100-01-01: from room v5 a key must
// still be valid at each event's origin_server_ts (ADR-0075).
[[nodiscard]] auto resident_remote_runtime() -> merovingian::federation::FederationRemoteRuntime
{
    auto remote = merovingian::federation::FederationRemoteRuntime{};
    remote.server_name = resident_server;
    remote.signing_key = {resident_server, resident_key_id, 4'102'444'800'000U,
                          merovingian::federation::test::keypair_from_seed(resident_key_seed).public_key};
    remote.discovery.server_name = resident_server;
    remote.trust.reputation_score = 100U;
    return remote;
}

// Signs `raw_event_json` with the raw 64-byte Ed25519 `secret_key` and attaches
// the signature under {claimed_server, claimed_key_id}, returning the fully
// signed event as a parsed canonicaljson::Value ready to drop into a state or
// auth_chain array. sign_test_event below does the same with the keypair
// derived from a seed.
// `event` with its real hashes.sha256, replacing any it holds.
[[nodiscard]] auto with_content_hash(merovingian::canonicaljson::Value const& event)
    -> merovingian::canonicaljson::Value
{
    auto const hash = merovingian::events::make_content_hash(event);
    REQUIRE(hash.error.empty());
    auto object = std::get<merovingian::canonicaljson::Object>(event.storage());
    std::erase_if(object, [](merovingian::canonicaljson::ObjectMember const& member) {
        return member.key == "hashes";
    });
    auto hashes = merovingian::canonicaljson::Object{};
    hashes.push_back(merovingian::canonicaljson::make_member("sha256", merovingian::canonicaljson::Value{hash.sha256}));
    object.push_back(
        merovingian::canonicaljson::make_member("hashes", merovingian::canonicaljson::Value{std::move(hashes)}));
    return merovingian::canonicaljson::Value{std::move(object)};
}

[[nodiscard]] auto sign_test_event_with_secret(std::string const& raw_event_json,
                                               merovingian::rooms::RoomVersionPolicy const& policy,
                                               std::string const& claimed_server, std::string const& claimed_key_id,
                                               std::span<std::uint8_t const> secret_key)
    -> merovingian::canonicaljson::Value
{
    REQUIRE(secret_key.size() == crypto_sign_SECRETKEYBYTES);
    auto const parsed = merovingian::canonicaljson::parse_lossless(raw_event_json);
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    // An honest server's event carries its real content hash (F-45): the joining server redacts any other.
    auto const hashed = with_content_hash(parsed.value);
    auto const payload = merovingian::events::make_event_signing_payload(hashed, policy);
    REQUIRE(payload.error == merovingian::canonicaljson::CanonicalJsonError::none);
    auto sig = std::array<unsigned char, crypto_sign_BYTES>{};
    crypto_sign_detached(sig.data(), nullptr, reinterpret_cast<unsigned char const*>(payload.output.data()),
                         payload.output.size(), secret_key.data());
    auto const sig_b64 =
        merovingian::events::matrix_base64_from_bytes({reinterpret_cast<char const*>(sig.data()), crypto_sign_BYTES});
    auto const attached =
        merovingian::events::attach_event_signature(hashed, {claimed_server, claimed_key_id}, sig_b64);
    REQUIRE(attached.error == merovingian::canonicaljson::CanonicalJsonError::none);
    auto const reparsed = merovingian::canonicaljson::parse_lossless(attached.output);
    REQUIRE(reparsed.error == merovingian::canonicaljson::ParseError::none);
    return reparsed.value;
}

[[nodiscard]] auto sign_test_event(std::string const& raw_event_json,
                                   merovingian::rooms::RoomVersionPolicy const& policy,
                                   std::string const& claimed_server, std::string const& claimed_key_id,
                                   std::string const& sign_seed) -> merovingian::canonicaljson::Value
{
    auto const kp = merovingian::federation::test::keypair_from_seed(sign_seed);
    return sign_test_event_with_secret(raw_event_json, policy, claimed_server, claimed_key_id,
                                       merovingian::federation::test::secret_key_span(kp));
}

// Signs `raw_event_json` with this runtime's own current server signing key,
// under the key ID the server publishes — an event this server genuinely
// authored, as a resident server would echo it back in a send_join response.
[[nodiscard]] auto sign_with_local_server_key(merovingian::homeserver::HomeserverRuntime& runtime,
                                              std::string const& raw_event_json,
                                              merovingian::rooms::RoomVersionPolicy const& policy)
    -> merovingian::canonicaljson::Value
{
    auto const own_key = merovingian::homeserver::ensure_runtime_server_signing_key(runtime);
    REQUIRE(own_key.has_value());
    return sign_test_event_with_secret(raw_event_json, policy, local_server, own_key->key_id,
                                       runtime.database.signing_secret_key.bytes());
}

[[nodiscard]] auto reference_event_id(merovingian::canonicaljson::Value const& event,
                                      merovingian::rooms::RoomVersionPolicy const& policy) -> std::string
{
    auto const eid = merovingian::events::make_reference_hash_event_id(event, policy);
    REQUIRE(eid.error.empty());
    REQUIRE_FALSE(eid.event_id.empty());
    return eid.event_id;
}

// The start of an honest resident's public room: every event names the events that authorise it, so a joining
// server's receipt checks pass (F-45, ADR-0369).
struct ResidentRoomChain final
{
    merovingian::canonicaljson::Value create{};
    merovingian::canonicaljson::Value creator_join{};
    merovingian::canonicaljson::Value power_levels{};
    merovingian::canonicaljson::Value join_rules{};
    std::string create_id{};
    std::string creator_join_id{};
    std::string power_levels_id{};
    std::string join_rules_id{};

    [[nodiscard]] auto events() const -> merovingian::canonicaljson::Array
    {
        return {create, creator_join, power_levels, join_rules};
    }
    // What a member event for a user holding no membership names.
    [[nodiscard]] auto member_auth() const -> std::string
    {
        return "\"" + create_id + "\",\"" + power_levels_id + "\",\"" + join_rules_id + "\"";
    }
};

// `second_admin`, when given, has the creator's power level.
[[nodiscard]] auto resident_room_chain(std::string const& room_id, std::string const& creator,
                                       merovingian::rooms::RoomVersionPolicy const& policy,
                                       std::string const& second_admin = {}) -> ResidentRoomChain
{
    auto const event = [&](std::string const& type, std::string const& state_key, std::string const& content, int depth,
                           std::string const& prev, std::string const& auth) {
        return sign_test_event(std::string{R"({"type":")"} + type + R"(","state_key":")" + state_key +
                                   R"(","sender":")" + creator + R"(","room_id":")" + room_id + R"(","depth":)" +
                                   std::to_string(depth) + R"(,"origin_server_ts":900,"prev_events":[)" + prev +
                                   R"(],"auth_events":[)" + auth + R"(],"content":)" + content + "}",
                               policy, resident_server, resident_key_id, resident_key_seed);
    };
    auto const quoted = [](std::string const& id) {
        return "\"" + id + "\"";
    };
    auto chain = ResidentRoomChain{};
    chain.create = event("m.room.create", "", R"({"room_version":"10","creator":")" + creator + "\"}", 1, "", "");
    chain.create_id = reference_event_id(chain.create, policy);
    chain.creator_join = event("m.room.member", creator, R"({"membership":"join"})", 2, quoted(chain.create_id),
                               quoted(chain.create_id));
    chain.creator_join_id = reference_event_id(chain.creator_join, policy);
    auto const creator_auth = quoted(chain.create_id) + "," + quoted(chain.creator_join_id);
    chain.power_levels = event("m.room.power_levels", "", R"({"users":{")" + creator + R"(":100)" +
                                   (second_admin.empty() ? std::string{} : ",\"" + second_admin + "\":100") + "}}",
                               3, quoted(chain.creator_join_id), creator_auth);
    chain.power_levels_id = reference_event_id(chain.power_levels, policy);
    chain.join_rules = event("m.room.join_rules", "", R"({"join_rule":"public"})", 4, quoted(chain.power_levels_id),
                             creator_auth + "," + quoted(chain.power_levels_id));
    chain.join_rules_id = reference_event_id(chain.join_rules, policy);
    return chain;
}

// `raw_event_json`, built with an empty auth_events, naming `auth` instead.
[[nodiscard]] auto naming_auth_events(std::string raw_event_json, std::string const& auth) -> std::string
{
    auto const empty = std::string{R"("auth_events":[])"};
    auto const position = raw_event_json.find(empty);
    REQUIRE(position != std::string::npos);
    raw_event_json.replace(position, empty.size(), R"("auth_events":[)" + auth + "]");
    return raw_event_json;
}

[[nodiscard]] auto canonicaljson_array_to_string(merovingian::canonicaljson::Array const& array) -> std::string
{
    auto out = std::string{"["};
    for (auto index = std::size_t{0U}; index < array.size(); ++index)
    {
        if (index != 0U)
        {
            out += ",";
        }
        auto const serialized = merovingian::canonicaljson::serialize_canonical(array[index]);
        REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
        out += serialized.output;
    }
    out += "]";
    return out;
}

} // namespace

// ADR-0241: a federated join verifies and persists every event of the send_join `state` array,
// other members' m.room.member events included, before it returns. The join event's after-state
// group is built from all of it, so an event from any member who was joined before us is judged
// against state that holds that member. With the earlier fast join, other members were filled in
// afterwards, never into the join's state group, and every event they sent next failed the auth
// rules as "sender is not joined to the room" (Complement F1).
SCENARIO("join_room completes a live federated join with every member of the returned state in the join's state",
         "[membership-template-hashes][homeserver][federation][join][join-full-state][integration]")
{
    GIVEN("a real HomeserverRuntime, a logged-in local user, and a real TLS resident server")
    {
        REQUIRE(sodium_init() >= 0);
        auto const template_has_hashes = GENERATE(false, true);
        auto const profile_mode = GENERATE(as<std::string>{}, "absent", "empty", "display-only", "avatar-only");
        // Declared before `started`/`runtime` so it outlives them: join_room
        // writes through runtime.test_room_changed_log when it notifies the
        // federation worker.
        auto changed_rooms = std::vector<std::string>{};
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.test_room_changed_log = &changed_rooms;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;
        if (profile_mode != "absent")
        {
            auto profile = merovingian::database::PersistentProfile{alice, {}, {}};
            if (profile_mode == "display-only")
            {
                profile.displayname = "Alice Local";
            }
            else if (profile_mode == "avatar-only")
            {
                profile.avatar_url = "mxc://example.org/alice-local";
            }
            REQUIRE(merovingian::database::store_profile(runtime.database.persistent_store, std::move(profile)));
        }

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        // Route the "resident.example.org" destination at our local TLS server,
        // trusting its self-signed cert, without touching discover_server() or
        // the system CA trust store for any other destination.
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};

        // wire_federation_callbacks sets runtime.federation.pdu_sink AND
        // runtime.federation.remote_key_resolver (to the real DNS/key-fetch
        // resolver) the first time it runs — and join_room calls it internally
        // if pdu_sink is still unset. Call it here first so that internal call
        // becomes a no-op (pdu_sink guard), then overwrite remote_key_resolver
        // below with the test double. Otherwise join_room's own call would
        // clobber the override set here.
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!liveroom:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        // --- make_join response: a minimal, unsigned v10 join template. ---
        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":6,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)" +
                                   (template_has_hashes ? R"("hashes":{"sha256":"stale"},)" : "") +
                                   R"("content":{"membership":"join","displayname":"Resident Supplied",)"
                                   R"("avatar_url":"mxc://resident.example.org/forged"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        // --- send_join response: create, power_levels and our own membership,
        // plus five OTHER members' m.room.member events, all signed by the
        // resident server. ---

        auto state_array = room_chain.events();
        // Our own join event, echoed back: sender domain == our_server, so
        // filter_verified_send_join_events verifies it against this server's
        // own signing keys, with no resolver round trip. It must carry a
        // genuine signature from our key — an own-domain event is never
        // trusted without one (FED-1, ADR-0083).
        state_array.push_back(sign_with_local_server_key(runtime, make_join_event, policy));

        static constexpr auto k_other_member_count = std::size_t{5U};
        for (auto member_index = std::size_t{0U}; member_index < k_other_member_count; ++member_index)
        {
            auto const member_id = "@member" + std::to_string(member_index) + ":" + resident_server;
            auto const member_event =
                naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + member_id +
                                       R"(","room_id":")" + room_id + R"(","sender":")" + member_id +
                                       R"(","depth":3,"origin_server_ts":902,)"
                                       R"("prev_events":[],"auth_events":[],)"
                                       R"("content":{"membership":"join"}})",
                                   room_chain.member_auth());
            state_array.push_back(
                sign_test_event(member_event, policy, resident_server, resident_key_id, resident_key_seed));
        }

        auto auth_chain_array = room_chain.events();

        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";

        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        WHEN("join_room is called with the resident server as the sole via candidate")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};

            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});

            server_thread.join();

            THEN("the join succeeds with the room's state persisted")
            {
                CAPTURE(template_has_hashes, profile_mode, result.reason);
                REQUIRE(result.ok);
                REQUIRE(result.status == 200U);
                REQUIRE(result.value == room_id);
                REQUIRE(captured_requests.size() == 2U);
                auto const join_event = event_from_send_request(captured_requests[1]);
                require_membership_event_integrity(runtime, join_event, policy);
                auto const* join_object = std::get_if<merovingian::canonicaljson::Object>(&join_event.storage());
                REQUIRE(join_object != nullptr);
                auto const* join_content_value = merovingian::tests::object_member(*join_object, "content");
                REQUIRE(join_content_value != nullptr);
                auto const* join_content =
                    std::get_if<merovingian::canonicaljson::Object>(&join_content_value->storage());
                REQUIRE(join_content != nullptr);
                // The resident template supplies join membership. It must remain in the locally signed event.
                auto const* membership = merovingian::tests::string_member(*join_content, "membership");
                REQUIRE(membership != nullptr);
                REQUIRE(*membership == "join");
                // Local profile fields replace resident values independently. Missing or empty local fields
                // must not inherit a value supplied by the resident server.
                auto const* displayname = merovingian::tests::string_member(*join_content, "displayname");
                if (profile_mode == "display-only")
                {
                    REQUIRE(displayname != nullptr);
                    REQUIRE(*displayname == "Alice Local");
                }
                else
                {
                    REQUIRE(displayname == nullptr);
                }
                auto const* avatar_url = merovingian::tests::string_member(*join_content, "avatar_url");
                if (profile_mode == "avatar-only")
                {
                    REQUIRE(avatar_url != nullptr);
                    REQUIRE(*avatar_url == "mxc://example.org/alice-local");
                }
                else
                {
                    REQUIRE(avatar_url == nullptr);
                }

                auto const lock = std::lock_guard{runtime.mutex};

                auto const& state = runtime.database.persistent_store.state;
                REQUIRE(std::ranges::any_of(state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.create";
                }));
                REQUIRE(std::ranges::any_of(state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.power_levels";
                }));

                auto const& memberships = runtime.database.persistent_store.memberships;
                REQUIRE(std::ranges::any_of(memberships, [&](auto const& m) {
                    return m.room_id == room_id && m.user_id == alice && m.membership == "join";
                }));
            }

            THEN("every other member is joined, and in the join event's state, as soon as join_room returns")
            {
                CAPTURE(template_has_hashes, profile_mode, result.reason);
                REQUIRE(result.ok);
                auto lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                auto const& store = runtime.database.persistent_store;

                auto const join_state_row =
                    std::ranges::find_if(store.state, [&](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == alice;
                    });
                REQUIRE(join_state_row != store.state.end());
                auto const join_event_id = join_state_row->event_id;
                auto const group = merovingian::database::find_event_state_group(store, join_event_id);
                REQUIRE(group.has_value());
                auto const full = merovingian::database::read_state_group_full_state(store, *group);
                REQUIRE(full.has_value());

                for (auto member_index = std::size_t{0U}; member_index < k_other_member_count; ++member_index)
                {
                    auto const member_id = "@member" + std::to_string(member_index) + ":" + resident_server;
                    CAPTURE(member_id);
                    REQUIRE(std::ranges::any_of(store.memberships, [&](auto const& m) {
                        return m.room_id == room_id && m.user_id == member_id && m.membership == "join";
                    }));
                    REQUIRE(std::ranges::any_of(*full, [&](auto const& e) {
                        return e.event_type == "m.room.member" && e.state_key == member_id;
                    }));
                }

                auto const room_it = std::ranges::find_if(runtime.database.rooms, [&](auto const& r) {
                    return r.room_id == room_id;
                });
                REQUIRE(room_it != runtime.database.rooms.end());
                // alice, the creator and the five members the resident returned.
                REQUIRE(room_it->members.size() == k_other_member_count + 2U);

                // The federation worker is told about this room, and no other.
                REQUIRE_FALSE(changed_rooms.empty());
                REQUIRE(std::ranges::all_of(changed_rooms, [&](auto const& logged_room_id) {
                    return logged_room_id == room_id;
                }));

                AND_THEN("a message from one of those members, after the join, is accepted")
                {
                    auto const sender = "@member0:" + std::string{resident_server};
                    auto const state_event_id = [&](std::string_view type, std::string_view state_key) {
                        auto const entry = std::ranges::find_if(*full, [&](auto const& e) {
                            return e.event_type == type && e.state_key == state_key;
                        });
                        REQUIRE(entry != full->end());
                        return entry->event_id;
                    };
                    auto auth_event_ids = std::vector<std::string>{state_event_id("m.room.create", ""),
                                                                   state_event_id("m.room.power_levels", ""),
                                                                   state_event_id("m.room.member", sender)};

                    auto content = merovingian::canonicaljson::Object{};
                    content.push_back(merovingian::canonicaljson::make_member(
                        "body", merovingian::canonicaljson::Value{std::string{"hello from a resident member"}}));
                    content.push_back(merovingian::canonicaljson::make_member(
                        "msgtype", merovingian::canonicaljson::Value{std::string{"m.text"}}));
                    auto obj = merovingian::canonicaljson::Object{};
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "type", merovingian::canonicaljson::Value{std::string{"m.room.message"}}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("room_id", merovingian::canonicaljson::Value{room_id}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("sender", merovingian::canonicaljson::Value{sender}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("content", merovingian::canonicaljson::Value{content}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "origin_server_ts", merovingian::canonicaljson::Value{std::int64_t{2000}}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "depth", merovingian::canonicaljson::Value{std::int64_t{7}}));
                    auto prev_arr = merovingian::canonicaljson::Array{};
                    prev_arr.push_back(merovingian::canonicaljson::Value{join_event_id});
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "prev_events", merovingian::canonicaljson::Value{std::move(prev_arr)}));
                    auto auth_arr = merovingian::canonicaljson::Array{};
                    for (auto const& id : auth_event_ids)
                    {
                        auth_arr.push_back(merovingian::canonicaljson::Value{id});
                    }
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "auth_events", merovingian::canonicaljson::Value{std::move(auth_arr)}));
                    auto const hash = merovingian::events::make_content_hash(merovingian::canonicaljson::Value{obj});
                    REQUIRE(hash.error.empty());
                    auto hashes = merovingian::canonicaljson::Object{};
                    hashes.push_back(merovingian::canonicaljson::make_member(
                        "sha256", merovingian::canonicaljson::Value{hash.sha256}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "hashes", merovingian::canonicaljson::Value{std::move(hashes)}));
                    auto const unsigned_json = merovingian::canonicaljson::serialize_canonical(
                        merovingian::canonicaljson::Value{std::move(obj)});
                    REQUIRE(unsigned_json.error == merovingian::canonicaljson::CanonicalJsonError::none);
                    auto const signed_json = merovingian::canonicaljson::serialize_canonical(sign_test_event(
                        unsigned_json.output, policy, resident_server, resident_key_id, resident_key_seed));
                    REQUIRE(signed_json.error == merovingian::canonicaljson::CanonicalJsonError::none);

                    auto envelope = merovingian::federation::InboundPduEnvelope{};
                    envelope.event_id = "$member_after_join:" + std::string{resident_server};
                    envelope.room_id = room_id;
                    envelope.room_version = "10";
                    envelope.sender = sender;
                    envelope.event_type = "m.room.message";
                    envelope.origin_server_ts = 2000;
                    envelope.depth = 7U;
                    envelope.prev_event_ids = {join_event_id};
                    envelope.auth_event_ids = std::move(auth_event_ids);
                    envelope.json = signed_json.output;

                    // Ingestion takes the room stripe before runtime.mutex (ADR-0848), so it runs with the
                    // lock this THEN took released; nothing read under it is used while it is released.
                    auto const ingest_result = [&] {
                        auto const released = merovingian::homeserver::RuntimeLockRelease{lock};
                        return merovingian::homeserver::ingest_pdu_event(runtime, envelope);
                    }();
                    CAPTURE(ingest_result.reason);
                    REQUIRE(ingest_result.status == merovingian::federation::PduIngestionStatus::accepted);
                }
            }

            // Spec: Client-Server API v1.19, "Tracking the device list for a user" and the /sync
            // `DeviceLists` table: `changed` lists the users "who now share an encrypted room with the
            // client". The joiner's server learns the whole roster at once, so every member is listed;
            // the joiner's own ID is listed too, which the spec permits ("a server may add Alice to
            // `changed` when Alice and Bob share a new room") and which tells their other devices to
            // refresh the account's device list (Complement TestDeviceListsUpdateOverFederation).
            THEN("the joiner's client is told to refresh every member's devices, its own included")
            {
                CAPTURE(template_has_hashes, profile_mode, result.reason);
                REQUIRE(result.ok);
                auto const lock = std::lock_guard{runtime.mutex};
                auto const delta =
                    merovingian::sync::collect_device_list_delta(runtime.database.persistent_store, alice, 0U);
                REQUIRE(std::ranges::find(delta.changed, alice) != delta.changed.end());
                for (auto member_index = std::size_t{0U}; member_index < k_other_member_count; ++member_index)
                {
                    auto const member_id = "@member" + std::to_string(member_index) + ":" + resident_server;
                    CAPTURE(member_id);
                    REQUIRE(std::ranges::find(delta.changed, member_id) != delta.changed.end());
                }
                REQUIRE(delta.left.empty());
            }
        }
    }
}

// Spec: Client-Server API v1.19, POST /_matrix/client/v3/join/{roomIdOrAlias}, 403: "You do
// not have permission to join the room ... The room is invite-only and the user was not
// invited". When the resident server refuses the join (make_join or send_join answered 403),
// that is the answer the client gets; it was a 502 (Complement TestKnocking, "Attempting to
// join a room with join rule 'knock' without an invite should fail").
// C03 (ADR-0714): the commits of a federated join's answer are one transaction each, and the auth chain's, which is
// the bulk of a big room's answer, is written with runtime.mutex released. `test_before_backend_commit` runs on the
// committing thread just before each write, and a second thread tries the mutex then.
SCENARIO("A federated join writes its auth chain in one transaction with runtime.mutex released",
         "[homeserver][federation][join][c03][concurrency][integration]")
{
    GIVEN("a resident whose answer holds 300 members in its state and 250 more events only in its auth chain")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!bigroom:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":6,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        auto const member_event = [&](std::string const& member_id) {
            return sign_test_event(
                naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + member_id +
                                       R"(","room_id":")" + room_id + R"(","sender":")" + member_id +
                                       R"(","depth":3,"origin_server_ts":902,"prev_events":[],"auth_events":[],)"
                                       R"("content":{"membership":"join"}})",
                                   room_chain.member_auth()),
                policy, resident_server, resident_key_id, resident_key_seed);
        };
        constexpr auto state_members = std::size_t{300U};
        constexpr auto auth_only_members = std::size_t{250U};
        auto state_array = room_chain.events();
        state_array.push_back(sign_with_local_server_key(runtime, make_join_event, policy));
        for (auto index = std::size_t{0U}; index < state_members; ++index)
        {
            state_array.push_back(member_event("@member" + std::to_string(index) + ":" + resident_server));
        }
        auto auth_chain_array = room_chain.events();
        for (auto index = std::size_t{0U}; index < auth_only_members; ++index)
        {
            auth_chain_array.push_back(member_event("@authonly" + std::to_string(index) + ":" + resident_server));
        }
        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";

        // (statements in the transaction, whether another thread could take runtime.mutex while it was written)
        auto commits = std::vector<std::pair<std::size_t, bool>>{};
        runtime.database.persistent_store.test_before_backend_commit = [&runtime, &commits](std::size_t statements) {
            auto lock_was_free = false;
            auto probe = std::thread{[&runtime, &lock_was_free] {
                if (runtime.mutex.try_lock())
                {
                    runtime.mutex.unlock();
                    lock_was_free = true;
                }
            }};
            probe.join();
            commits.emplace_back(statements, lock_was_free);
        };

        WHEN("join_room is called")
        {
            auto captured_requests = std::vector<std::string>{};
            auto const make_join_response = json_http_response("200 OK", make_join_body);
            auto const send_join_response = json_http_response("200 OK", send_join_body);
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const before = [&] {
                auto const lock = std::lock_guard{runtime.mutex};
                return runtime.database.persistent_store.committed_transactions;
            }();
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            runtime.database.persistent_store.test_before_backend_commit = nullptr;

            THEN("the join succeeds, each large answer part is one transaction, and the auth chain's took no lock")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                // The two largest transactions are the state array and the auth chain, in that order of size; the
                // chain is the one written with the lock released. No part of the answer is committed row by row: the
                // single-statement commits (a watermark each) stay a handful, not one per event or member.
                auto by_size = commits;
                std::ranges::sort(by_size, std::ranges::greater{}, &std::pair<std::size_t, bool>::first);
                REQUIRE(by_size.size() >= 3U);
                REQUIRE(by_size[0].first >= state_members);     // Fixture: the state array.
                REQUIRE(by_size[1].first >= auth_only_members); // Fixture: the auth chain.
                REQUIRE(by_size[1].second); // The auth-chain commit ran with runtime.mutex released.
                auto const single_statement_commits =
                    std::ranges::count(commits, 1U, &std::pair<std::size_t, bool>::first);
                CAPTURE(single_statement_commits);
                REQUIRE(single_statement_commits < 20);
                auto const lock = std::lock_guard{runtime.mutex};
                REQUIRE(runtime.database.persistent_store.committed_transactions - before >= 3U);
                auto auth_only_stored = std::size_t{0U};
                for (auto const& row : runtime.database.persistent_store.events)
                {
                    if (row.room_id == room_id && row.sender_user_id.starts_with("@authonly") &&
                        row.status == "outlier")
                    {
                        ++auth_only_stored;
                    }
                }
                REQUIRE(auth_only_stored == auth_only_members);
                REQUIRE(runtime.database.persistent_store.memberships.size() >= state_members + 1U);
                REQUIRE(runtime.database.pending_stream_orderings.empty());
            }
        }
    }
}

SCENARIO("join_room answers 403 when the resident server refuses the join",
         "[homeserver][federation][join][join-refused][integration]")
{
    GIVEN("a real HomeserverRuntime, a logged-in local user, and a resident server that refuses the join")
    {
        REQUIRE(sodium_init() >= 0);
        auto const refused_step = GENERATE(as<std::string>{}, "make_join", "send_join");
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);

        auto const room_id = std::string{"!knockroom:"} + resident_server;
        auto const make_join_event = std::string{R"({"type":"m.room.member","state_key":")"} + alice +
                                     R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                                     R"(","depth":3,"origin_server_ts":1000,)"
                                     R"("prev_events":[],"auth_events":[],)"
                                     R"("content":{"membership":"join"}})";
        auto const refusal =
            json_http_response("403 Forbidden", R"({"errcode":"M_FORBIDDEN","error":"You are not invited"})");
        auto const make_join_response =
            refused_step == "make_join"
                ? refusal
                : json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");

        WHEN("join_room is called with that server as the only via")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, refusal, captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();

            THEN("the join fails with 403, and the user is not joined")
            {
                CAPTURE(refused_step, result.reason);
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 403U);
                auto const lock = std::lock_guard{runtime.mutex};
                REQUIRE_FALSE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                    return m.room_id == room_id && m.user_id == alice && m.membership == "join";
                }));
            }
        }
    }
}

// Release-gate audit, resource-exhaustion.client-membership-exchange (ADR-0622). A federated join or knock holds a
// request thread for as long as its resident takes, so it holds a client-outbound slot (ADR-0079) the whole time.
SCENARIO("A federated join or knock takes a client-outbound slot and gives it back",
         "[homeserver][federation][join][membership-exchange-slot][integration][security]")
{
    GIVEN("a client API runtime, a logged-in local user, and a resident that refuses")
    {
        REQUIRE(sodium_init() >= 0);
        auto const route = GENERATE(as<std::string>{}, "join", "knock");
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto& runtime = rt.homeserver;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        REQUIRE(acceptor.bound_port() > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);

        auto const target = "/_matrix/client/v3/" + route + "/%21slotroom%3A" + std::string{resident_server} +
                            "?via=" + std::string{resident_server};
        auto const refusal =
            json_http_response("403 Forbidden", R"({"errcode":"M_FORBIDDEN","error":"You are not invited"})");

        WHEN("every client-outbound slot is held by another client")
        {
            runtime.client_outbound_proxy_policy.global_cap = 1U;
            auto const held = merovingian::homeserver::admit_client_outbound_proxy(runtime, "another-client");
            REQUIRE(held.has_value());
            auto const response =
                merovingian::homeserver::handle_client_server_request(rt, {"POST", target, login.value, "{}"});

            THEN("it is answered as the outbound limit answers, and no resident is called")
            {
                CAPTURE(route, response.response.body);
                REQUIRE(response.response.status == 429U);
                REQUIRE(response.response.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(runtime.client_outbound_budget->active() == 1U);
                auto pending = pollfd{acceptor.fd(), POLLIN, 0};
                REQUIRE(::poll(&pending, 1, 0) == 0);
            }
        }

        WHEN("the account already has as many exchanges as one client may have, each from another address")
        {
            // Each exchange has its own address and the global budget has room, so only the account's limit is reached.
            auto held = std::vector<merovingian::homeserver::OutboundSlotShare>{};
            for (auto index = 0U; index < runtime.client_outbound_proxy_policy.per_client_cap; ++index)
            {
                auto slots = merovingian::homeserver::admit_membership_exchange(
                    runtime, "198.51.100." + std::to_string(index), reg.value);
                held.push_back(merovingian::tests::require_value(std::move(slots)));
            }
            auto const active = runtime.client_outbound_budget->active();
            auto const response =
                merovingian::homeserver::handle_client_server_request(rt, {"POST", target, login.value, "{}"});

            THEN("it is answered as the outbound limit answers, and holds nothing")
            {
                CAPTURE(route, response.response.body);
                REQUIRE(response.response.status == 429U);
                REQUIRE(response.response.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(runtime.client_outbound_budget->active() == active);
                auto pending = pollfd{acceptor.fd(), POLLIN, 0};
                REQUIRE(::poll(&pending, 1, 0) == 0);
            }
        }

        WHEN("a slot is free and the resident refuses")
        {
            auto active_during_exchange = std::uint32_t{0U};
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                // The connection has arrived, so the exchange is under way: what is held now is held across it.
                auto pending = pollfd{acceptor.fd(), POLLIN, 0};
                if (::poll(&pending, 1, 30000) == 1)
                {
                    active_during_exchange = runtime.client_outbound_budget->active();
                }
                merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls_context.context,
                                                                           {
                                                                               {"/make_", refusal},
                },
                                                                           &captured_requests);
            }};
            auto const response =
                merovingian::homeserver::handle_client_server_request(rt, {"POST", target, login.value, "{}"});
            server_thread.join();

            THEN("the slot was held during the exchange and is free after the workers finish")
            {
                CAPTURE(route, response.response.body);
                REQUIRE(response.response.status == 403U);
                REQUIRE(active_during_exchange == 1U);

                // The join can return the refusal before the make_join worker exits (ADR-0725).
                auto workers = std::vector<std::future<void>>{};
                {
                    auto const lock = std::lock_guard{runtime.orphan_futures_mutex_};
                    workers.swap(runtime.orphan_futures_);
                }
                for (auto& worker : workers)
                {
                    worker.get();
                }
                REQUIRE(runtime.client_outbound_budget->active() == 0U);
            }
        }
    }
}

// Spec: Client-Server API v1.19, POST /_matrix/client/v3/knock/{roomIdOrAlias}; Server-Server
// API v1.19, "Knocking upon a room" (make_knock, send_knock, knock_room_state); /sync
// rooms.knock knock_state. A knock on a room this server is not in goes to the server the
// client names (ADR-0242, ADR-0243): `server_name` as well as `via`, the body's `reason` on the
// event, and the resident's signed knock_room_state kept for the user's /sync, without any
// entry whose signature does not check out ("SHOULD be removed"). Complement TestKnocking.
// Release-gate audit, knock_room_state: what is kept from a resident's answer is bounded as an invite's room state is
// (ADR-0620). Spec (Server-Server API, PUT /send_knock): "Entries which are improperly signed or formatted SHOULD be
// removed", so a bad list costs the list, not the knock the resident accepted.
SCENARIO("What a knock keeps of a resident's knock_room_state is bounded in count and bytes",
         "[homeserver][federation][knock][knock-bounds][security][gate-m-sync]")
{
    GIVEN("a logged-in local user and a resident server hosting a knock room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto& runtime = rt.homeserver;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!knockable:elsewhere.example.org"};
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const signed_state = [&](std::string const& type, std::string const& state_key, std::string const& content,
                                      int depth) {
            return sign_test_event(
                std::string{R"({"type":")"} + type + R"(","state_key":")" + state_key + R"(","sender":")" + creator +
                    R"(","room_id":")" + room_id + R"(","depth":)" + std::to_string(depth) +
                    R"(,"origin_server_ts":900,"prev_events":[],"auth_events":[],"content":)" + content + "}",
                policy, resident_server, resident_key_id, resident_key_seed);
        };
        auto const make_knock_response = json_http_response(
            "200 OK", std::string{R"({"room_version":"10","event":{"type":"m.room.member","state_key":")"} + alice +
                          R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                          R"(","depth":5,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                          R"("content":{"membership":"knock"}}})");
        auto const knock_answering = [&](std::string const& send_knock_response) {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_knock_response, send_knock_response,
                                    captured_requests);
            }};
            auto const knocked = merovingian::homeserver::handle_client_server_request(
                rt,
                {"POST",
                 "/_matrix/client/v3/knock/%21knockable%3Aelsewhere.example.org?server_name=" +
                     std::string{resident_server},
                 login.value, "{}"},
                /*can_wait=*/false);
            server_thread.join();
            return knocked.response;
        };
        auto const record = [&]() {
            return merovingian::database::find_invite(runtime.database.persistent_store, room_id, alice);
        };
        auto const answer_with = [](merovingian::canonicaljson::Array const& list) {
            return json_http_response("200 OK", std::string{R"({"knock_room_state":)"} +
                                                    canonicaljson_array_to_string(list) + "}");
        };

        WHEN("the resident answers with the summary a real room has, and a type /sync would never show")
        {
            auto list = merovingian::canonicaljson::Array{};
            list.push_back(signed_state("m.room.create", "", R"({"room_version":"10","creator":"@c:d"})", 1));
            list.push_back(signed_state("m.room.join_rules", "", R"({"join_rule":"knock"})", 2));
            list.push_back(signed_state("m.room.name", "", R"({"name":"Knock Here"})", 3));
            list.push_back(signed_state("m.room.power_levels", "", R"({"users_default":0})", 4));
            list.push_back(signed_state("m.room.member", "@someone:else.example", R"({"membership":"join"})", 5));
            auto const response = knock_answering(answer_with(list));

            THEN("the knock stands and exactly the entries /sync shows are kept")
            {
                CAPTURE(response.body);
                REQUIRE(response.status == 200U);
                auto const kept = record();
                REQUIRE(kept.has_value());
                REQUIRE(kept->invite_state_events_json.size() == 3U);
            }
        }

        WHEN("the resident answers with exactly as many summary entries as an invite may carry")
        {
            auto list = merovingian::canonicaljson::Array{};
            for (auto entry = std::size_t{0U}; entry < merovingian::federation::max_invite_room_state_entries; ++entry)
            {
                list.push_back(signed_state("m.room.name", "", R"({"name":"n"})", static_cast<int>(entry) + 1));
            }
            auto const response = knock_answering(answer_with(list));

            THEN("the knock stands and the repeats of one state are merged into its last entry (C31)")
            {
                CAPTURE(response.body);
                REQUIRE(response.status == 200U);
                auto const kept = record();
                REQUIRE(kept.has_value());
                REQUIRE(kept->invite_state_events_json.size() == 1U);
                REQUIRE(kept->invite_state_events_json.front().find(R"("depth":16)") != std::string::npos);
            }
        }

        WHEN("the resident repeats every summary type many times")
        {
            auto list = merovingian::canonicaljson::Array{};
            list.push_back(signed_state("m.room.create", "", R"({"room_version":"10","creator":"@c:d"})", 1));
            for (auto round = 0; round < 3; ++round)
            {
                list.push_back(signed_state("m.room.topic", "", R"({"topic":"t"})", 2 + round));
                list.push_back(signed_state("m.room.name", "", R"({"name":"n"})", 5 + round));
            }
            auto const response = knock_answering(answer_with(list));

            THEN("one entry per state is kept, so a record never holds more than the summary types and the member")
            {
                CAPTURE(response.body);
                REQUIRE(response.status == 200U);
                auto const kept = record();
                REQUIRE(kept.has_value());
                REQUIRE(kept->invite_state_events_json.size() == 3U);
            }
        }

        WHEN("the resident answers with one summary entry more than an invite may carry")
        {
            auto list = merovingian::canonicaljson::Array{};
            for (auto entry = std::size_t{0U}; entry <= merovingian::federation::max_invite_room_state_entries; ++entry)
            {
                list.push_back(signed_state("m.room.name", "", R"({"name":"n"})", static_cast<int>(entry) + 1));
            }
            auto const response = knock_answering(answer_with(list));

            THEN("the knock stands and the whole list is dropped")
            {
                CAPTURE(response.body);
                REQUIRE(response.status == 200U);
                auto const kept = record();
                REQUIRE(kept.has_value());
                REQUIRE(kept->invite_state_events_json.empty());
            }
        }

        WHEN("the resident's answer is larger than an invite's body may be")
        {
            auto const padding = std::string(1048576U + 1024U, 'x');
            auto const response =
                knock_answering(json_http_response("200 OK", R"({"knock_room_state":[],"pad":")" + padding + R"("})"));

            THEN("the answer is not read whole and no knock is recorded")
            {
                CAPTURE(response.status);
                REQUIRE(response.status == 502U);
                REQUIRE_FALSE(record().has_value());
            }
        }

        WHEN("the first key of the summary takes all the time the knock has")
        {
            runtime.federation.config.join_race_deadline_seconds = 3U;
            runtime.federation.config.join_state_key_parallelism = 1U;
            auto fetches = std::atomic<std::size_t>{0U};
            runtime.federation.remote_key_resolver =
                [&](std::string_view, std::string_view)
                -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                ++fetches;
                std::this_thread::sleep_for(std::chrono::milliseconds{3'100});
                return std::nullopt;
            };
            auto list = merovingian::canonicaljson::Array{};
            list.push_back(signed_state("m.room.create", "", R"({"room_version":"10","creator":"@c:d"})", 1));
            list.push_back(sign_test_event(
                std::string{R"({"type":"m.room.name","state_key":"","sender":"@a:second.example.org","room_id":")"} +
                    room_id +
                    R"(","depth":2,"origin_server_ts":900,"prev_events":[],"auth_events":[],"content":{"name":"n"}})",
                policy, "second.example.org", resident_key_id, resident_key_seed));
            auto const response = knock_answering(answer_with(list));

            THEN("no other key is asked for, and the knock the resident accepted stands (ADR-0927)")
            {
                CAPTURE(response.body);
                REQUIRE(response.status == 200U);
                REQUIRE(fetches == 1U);
                REQUIRE(record().has_value());
            }
        }

        WHEN("the user already holds as many knocks as allowed")
        {
            runtime.database.persistent_store.max_remote_knocks_per_user = 1U;
            auto held = merovingian::database::PersistentInvite{
                "!held:elsewhere.example.org", alice, alice, "$held", "{}", {}, 1U, resident_server};
            REQUIRE(merovingian::database::store_membership_projection(runtime.database.persistent_store,
                                                                       "!held:elsewhere.example.org",
                                                                       {alice, "knock", 1U, std::move(held)}));
            auto const knocked = merovingian::homeserver::handle_client_server_request(
                rt,
                {"POST",
                 "/_matrix/client/v3/knock/%21knockable%3Aelsewhere.example.org?server_name=" +
                     std::string{resident_server},
                 login.value, "{}"},
                /*can_wait=*/false);

            THEN("it is refused before any exchange, with nothing recorded")
            {
                CAPTURE(knocked.response.body);
                REQUIRE(knocked.response.status == 403U);
                REQUIRE(knocked.response.body.find("M_FORBIDDEN") != std::string::npos);
                REQUIRE_FALSE(record().has_value());
            }
        }
    }
}

SCENARIO("A knock on a room on another server goes through make_knock and send_knock",
         "[homeserver][federation][knock][knock-remote][integration]")
{
    GIVEN("a client API runtime, a logged-in local user, and a resident server hosting a knock room")
    {
        REQUIRE(sodium_init() >= 0);
        auto const refuse = GENERATE(false, true);
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto& runtime = rt.homeserver;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        // The room ID names a server other than the resident the client routes through, so
        // the knock, and its retraction, must go where the client sent it (ADR-0242).
        auto const room_id = std::string{"!knockable:elsewhere.example.org"};
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const state_event = [&](std::string const& type, std::string const& content, int depth) {
            return std::string{R"({"type":")"} + type + R"(","state_key":"","sender":")" + creator +
                   R"(","room_id":")" + room_id + R"(","depth":)" + std::to_string(depth) +
                   R"(,"origin_server_ts":900,"prev_events":[],"auth_events":[],"content":)" + content + "}";
        };
        auto knock_state = merovingian::canonicaljson::Array{};
        knock_state.push_back(sign_test_event(
            state_event("m.room.create", std::string{R"({"room_version":"10","creator":")"} + creator + R"("})", 1),
            policy, resident_server, resident_key_id, resident_key_seed));
        knock_state.push_back(sign_test_event(state_event("m.room.join_rules", R"({"join_rule":"knock"})", 2), policy,
                                              resident_server, resident_key_id, resident_key_seed));
        knock_state.push_back(sign_test_event(state_event("m.room.name", R"({"name":"Knock Here"})", 3), policy,
                                              resident_server, resident_key_id, resident_key_seed));
        // Forged: no signature at all.
        auto const forged = merovingian::canonicaljson::parse_lossless(
            state_event("m.room.topic", R"({"topic":"forged by a middlebox"})", 4));
        REQUIRE(forged.error == merovingian::canonicaljson::ParseError::none);
        knock_state.push_back(forged.value);

        auto const make_knock_event = std::string{R"({"type":"m.room.member","state_key":")"} + alice +
                                      R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                                      R"(","depth":5,"origin_server_ts":1000,)"
                                      R"("prev_events":[],"auth_events":[],)"
                                      R"("content":{"membership":"knock"}})";
        auto const refusal =
            json_http_response("403 Forbidden", R"({"errcode":"M_FORBIDDEN","error":"You cannot knock here"})");
        auto const make_knock_response =
            refuse ? refusal
                   : json_http_response("200 OK",
                                        std::string{R"({"room_version":"10","event":)"} + make_knock_event + "}");
        auto const send_knock_response = json_http_response(
            "200 OK", std::string{R"({"knock_room_state":)"} + canonicaljson_array_to_string(knock_state) + "}");

        // A /leave for the same room while the knock's exchange is in flight would find no
        // membership, answer 200, and be overwritten when the accepted knock commits: it is
        // refused instead, and the knock stands.
        if (!refuse)
        {
            WHEN("the user leaves while the resident is answering the knock")
            {
                auto captured_requests = std::vector<std::string>{};
                auto leave_status = 0;
                auto server_thread = std::thread{[&]() {
                    run_resident_server(acceptor, *tls_context.context, make_knock_response, send_knock_response,
                                        captured_requests, [&](std::string const& request) {
                                            if (request.find("/send_knock/") == std::string::npos)
                                            {
                                                return;
                                            }
                                            leave_status = merovingian::homeserver::handle_client_server_request(
                                                               rt,
                                                               {"POST",
                                                                "/_matrix/client/v3/rooms/"
                                                                "%21knockable%3Aelsewhere.example.org/leave",
                                                                login.value, "{}"},
                                                               /*can_wait=*/false)
                                                               .response.status;
                                        });
                }};
                auto const knocked = merovingian::homeserver::handle_client_server_request(
                    rt,
                    {"POST",
                     "/_matrix/client/v3/knock/%21knockable%3Aelsewhere.example.org?server_name=" +
                         std::string{resident_server},
                     login.value, "{}"},
                    /*can_wait=*/false);
                server_thread.join();

                THEN("the leave is refused with 429 and the knock stands")
                {
                    CAPTURE(knocked.response.body);
                    REQUIRE(knocked.response.status == 200);
                    REQUIRE(leave_status == 429);
                    auto const lock = std::lock_guard{runtime.mutex};
                    REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                        return m.room_id == room_id && m.user_id == alice && m.membership == "knock";
                    }));
                }
            }
        }

        WHEN("the user knocks through POST /knock naming the resident with server_name, with a reason")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_knock_response, send_knock_response,
                                    captured_requests);
            }};
            auto const knocked = merovingian::homeserver::handle_client_server_request(
                rt,
                {"POST",
                 "/_matrix/client/v3/knock/%21knockable%3Aelsewhere.example.org?server_name=" +
                     std::string{resident_server},
                 login.value, R"({"reason":"let me in"})"},
                /*can_wait=*/false);
            server_thread.join();

            if (refuse)
            {
                THEN("a resident's refusal is a 403, and the user has no knock")
                {
                    CAPTURE(knocked.response.body);
                    REQUIRE(knocked.response.status == 403);
                    auto const lock = std::lock_guard{runtime.mutex};
                    REQUIRE_FALSE(
                        std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                            return m.room_id == room_id && m.user_id == alice;
                        }));
                }
            }
            else
            {
                THEN("the knock is signed by this server, carries the reason, and the user has knocked")
                {
                    CAPTURE(knocked.response.body);
                    REQUIRE(knocked.response.status == 200);
                    REQUIRE(captured_requests.size() == 2U);
                    REQUIRE(captured_requests[0].find("/_matrix/federation/v1/make_knock/") != std::string::npos);
                    REQUIRE(captured_requests[0].find("ver=10") != std::string::npos);
                    REQUIRE(captured_requests[1].find("/_matrix/federation/v1/send_knock/") != std::string::npos);
                    auto const knock_event = event_from_send_request(captured_requests[1]);
                    require_membership_event_integrity(runtime, knock_event, policy);
                    auto const& knock_object = std::get<merovingian::canonicaljson::Object>(knock_event.storage());
                    auto const* content = merovingian::tests::object_member_as_object(knock_object, "content");
                    REQUIRE(content != nullptr);
                    REQUIRE(*merovingian::tests::string_member(*content, "membership") == "knock");
                    REQUIRE(*merovingian::tests::string_member(*content, "reason") == "let me in");
                    REQUIRE(*merovingian::tests::string_member(knock_object, "origin") == "example.org");

                    auto const lock = std::lock_guard{runtime.mutex};
                    REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                        return m.room_id == room_id && m.user_id == alice && m.membership == "knock";
                    }));
                }

                THEN("the user's /sync shows the room under knock with the resident's signed stripped state")
                {
                    auto const synced = merovingian::homeserver::handle_client_server_request(
                        rt, {"GET", "/_matrix/client/v3/sync", login.value, {}}, /*can_wait=*/false);
                    REQUIRE(synced.response.status == 200);
                    auto const body = merovingian::tests::parse_object(synced.response.body);
                    auto const* rooms = merovingian::tests::object_member_as_object(body, "rooms");
                    REQUIRE(rooms != nullptr);
                    auto const* knock = merovingian::tests::object_member_as_object(*rooms, "knock");
                    REQUIRE(knock != nullptr);
                    auto const* room = merovingian::tests::object_member_as_object(*knock, room_id);
                    REQUIRE(room != nullptr);
                    auto const* state = merovingian::tests::object_member_as_object(*room, "knock_state");
                    REQUIRE(state != nullptr);
                    auto const* events_value = merovingian::tests::object_member(*state, "events");
                    REQUIRE(events_value != nullptr);
                    auto const& events = std::get<merovingian::canonicaljson::Array>(events_value->storage());
                    auto const has = [&](std::string_view type, std::string_view key, std::string_view value) {
                        return std::ranges::any_of(events, [&](merovingian::canonicaljson::Value const& entry) {
                            auto const& event = std::get<merovingian::canonicaljson::Object>(entry.storage());
                            auto const* event_type = merovingian::tests::string_member(event, "type");
                            auto const* event_content = merovingian::tests::object_member_as_object(event, "content");
                            auto const* field = event_content == nullptr
                                                    ? nullptr
                                                    : merovingian::tests::string_member(*event_content, key);
                            return event_type != nullptr && *event_type == type && field != nullptr && *field == value;
                        });
                    };
                    REQUIRE(has("m.room.member", "membership", "knock"));
                    REQUIRE(has("m.room.name", "name", "Knock Here"));
                    REQUIRE(has("m.room.join_rules", "join_rule", "knock"));
                    // Spec: improperly signed entries "SHOULD be removed by the server".
                    REQUIRE_FALSE(has("m.room.topic", "topic", "forged by a middlebox"));
                }

                // Spec: Client-Server API v1.19, "Leaving rooms": leaving "can retract a knock";
                // Server-Server API v1.19, "Knocking upon a room": servers retract knocks over
                // federation by leaving the room, as for rejecting invites (make_leave, send_leave).
                WHEN("the user then retracts the knock with POST /leave")
                {
                    auto const make_leave_event = std::string{R"({"type":"m.room.member","state_key":")"} + alice +
                                                  R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                                                  R"(","depth":6,"origin_server_ts":1100,)"
                                                  R"("prev_events":[],"auth_events":[],)"
                                                  R"("content":{"membership":"leave"}})";
                    auto const make_leave_response = json_http_response(
                        "200 OK", std::string{R"({"room_version":"10","event":)"} + make_leave_event + "}");
                    auto const send_leave_response = json_http_response("200 OK", "{}");
                    auto leave_requests = std::vector<std::string>{};
                    auto leave_thread = std::thread{[&]() {
                        run_resident_server(acceptor, *tls_context.context, make_leave_response, send_leave_response,
                                            leave_requests);
                    }};
                    auto const left = merovingian::homeserver::handle_client_server_request(
                        rt,
                        {"POST", "/_matrix/client/v3/rooms/%21knockable%3Aelsewhere.example.org/leave", login.value,
                         "{}"},
                        /*can_wait=*/false);
                    leave_thread.join();

                    THEN("the leave goes to the resident, and the user no longer has a knock")
                    {
                        CAPTURE(left.response.body);
                        REQUIRE(knocked.response.status == 200);
                        REQUIRE(left.response.status == 200);
                        REQUIRE(leave_requests.size() == 2U);
                        REQUIRE(leave_requests[0].find("/_matrix/federation/v1/make_leave/") != std::string::npos);
                        REQUIRE(leave_requests[1].find("/_matrix/federation/v2/send_leave/") != std::string::npos);
                        auto const lock = std::lock_guard{runtime.mutex};
                        REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                            return m.room_id == room_id && m.user_id == alice && m.membership == "leave";
                        }));
                        REQUIRE_FALSE(
                            std::ranges::any_of(runtime.database.persistent_store.invites, [&](auto const& i) {
                                return i.room_id == room_id && i.user_id == alice;
                            }));
                    }
                }
            }
        }
    }
}

// Spec: Client-Server API v1.19, GET /sync: a joined room's `state` is "all state up to the start
// of the timeline". When the timeline starts at a federated join, that is the state before the
// join, where the user is invited. The join's own state group holds the state after it, and its
// prev_events (the invite, kept only as an outlier) have none, so the state before is rebuilt
// from the after-state with the join's key taken back to the value the join replaced: the
// member event its auth_events name for the user (Server-Server API v1.19, "Auth events
// selection": "The current m.room.member event for the target's state_key, if any"). Review of
// #541.
SCENARIO("An initial sync whose timeline starts at a federated join shows the invite it replaced",
         "[homeserver][federation][join][sync][integration][join-sync-state]")
{
    GIVEN("a local user invited to a remote room, joining it through the resident")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto& runtime = rt.homeserver;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        // The resident's invite-only room, built as a chain: create, the creator's join, power
        // levels, join rules, then alice's invite. Each event names the one before as its
        // prev_event and the events that authorise it as auth_events, signed by the resident.
        auto const room_id = std::string{"!invited:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const event = [&](std::string const& type, std::string const& state_key, std::string const& sender,
                               std::string const& content, int depth, std::string const& prev,
                               std::string const& auth) {
            return sign_test_event(std::string{R"({"type":")"} + type + R"(","state_key":")" + state_key +
                                       R"(","sender":")" + sender + R"(","room_id":")" + room_id + R"(","depth":)" +
                                       std::to_string(depth) + R"(,"origin_server_ts":900,"prev_events":[)" + prev +
                                       R"(],"auth_events":[)" + auth + R"(],"content":)" + content + "}",
                                   policy, resident_server, resident_key_id, resident_key_seed);
        };
        auto const quoted = [](std::string const& id) {
            return "\"" + id + "\"";
        };
        auto const create =
            event("m.room.create", "", creator, R"({"room_version":"10","creator":")" + creator + "\"}", 1, "", "");
        auto const create_id = reference_event_id(create, policy);
        auto const creator_join = event("m.room.member", creator, creator, R"({"membership":"join"})", 2,
                                        quoted(create_id), quoted(create_id));
        auto const creator_join_id = reference_event_id(creator_join, policy);
        auto const power_levels = event("m.room.power_levels", "", creator, R"({"users":{")" + creator + R"(":100}})",
                                        3, quoted(creator_join_id), quoted(create_id) + "," + quoted(creator_join_id));
        auto const power_levels_id = reference_event_id(power_levels, policy);
        auto const join_rules =
            event("m.room.join_rules", "", creator, R"({"join_rule":"invite"})", 4, quoted(power_levels_id),
                  quoted(create_id) + "," + quoted(creator_join_id) + "," + quoted(power_levels_id));
        auto const join_rules_id = reference_event_id(join_rules, policy);
        auto const invite =
            event("m.room.member", alice, creator, R"({"membership":"invite"})", 5, quoted(join_rules_id),
                  quoted(create_id) + "," + quoted(creator_join_id) + "," + quoted(power_levels_id) + "," +
                      quoted(join_rules_id));
        auto const invite_id = reference_event_id(invite, policy);

        // send_join returns that whole chain as the state before the join, and as its auth chain.
        auto state_array = merovingian::canonicaljson::Array{create, creator_join, power_levels, join_rules, invite};
        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(state_array) + "}";
        // The template follows the invite, and its auth_events name the invite as alice's
        // current membership, as a resident's must.
        auto const make_join_event =
            std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" + room_id +
            R"(","sender":")" + alice + R"(","depth":6,"origin_server_ts":1000,"prev_events":[)" + quoted(invite_id) +
            R"(],"auth_events":[)" + quoted(create_id) + "," + quoted(power_levels_id) + "," + quoted(join_rules_id) +
            "," + quoted(invite_id) + R"(],"content":{"membership":"join"}})";
        auto const make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        WHEN("the user joins and then makes an initial sync whose timeline is the join alone")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const joined =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            REQUIRE(joined.ok);
            // {"room":{"timeline":{"limit":1}}}
            auto const synced = merovingian::homeserver::handle_client_server_request(
                rt,
                {"GET",
                 "/_matrix/client/v3/sync?filter=%7B%22room%22%3A%7B%22timeline%22%3A%7B%22limit%22%3A1%7D%7D%7D",
                 login.value,
                 {}},
                /*can_wait=*/false);
            REQUIRE(synced.response.status == 200);
            auto const body = merovingian::tests::parse_object(synced.response.body);
            auto const* rooms = merovingian::tests::object_member_as_object(body, "rooms");
            auto const* join = rooms == nullptr ? nullptr : merovingian::tests::object_member_as_object(*rooms, "join");
            auto const* room = join == nullptr ? nullptr : merovingian::tests::object_member_as_object(*join, room_id);
            REQUIRE(room != nullptr);
            // alice's memberships in the room's `timeline` or `state` section, in order.
            auto const membership_in = [&](std::string_view section) {
                auto memberships = std::vector<std::string>{};
                auto const* part = merovingian::tests::object_member_as_object(*room, section);
                auto const* events =
                    part == nullptr ? nullptr : merovingian::tests::object_member_as_array(*part, "events");
                REQUIRE(events != nullptr);
                for (auto const& entry : *events)
                {
                    auto const& object = std::get<merovingian::canonicaljson::Object>(entry.storage());
                    auto const* type = merovingian::tests::string_member(object, "type");
                    auto const* key = merovingian::tests::string_member(object, "state_key");
                    auto const* content = merovingian::tests::object_member_as_object(object, "content");
                    auto const* value =
                        content == nullptr ? nullptr : merovingian::tests::string_member(*content, "membership");
                    if (type != nullptr && *type == "m.room.member" && key != nullptr && *key == alice &&
                        value != nullptr)
                    {
                        memberships.push_back(*value);
                    }
                }
                return memberships;
            };

            THEN("the timeline is the join, and the state before it holds the user's invite")
            {
                CAPTURE(synced.response.body);
                REQUIRE(membership_in("timeline") == std::vector<std::string>{"join"});
                REQUIRE(membership_in("state") == std::vector<std::string>{"invite"});
            }
        }
    }
}

// ADR-0064 phase B1: the join event must come out of a federated join with
// its own after-state group (the returned state plus the join itself) and
// be the room's sole forward extremity, or every inbound PDU that follows
// fails closed with missing_prev_state — a federation regression, since the
// pre-ADR-0064 code accepted such PDUs (via current-state-only auth) with
// no state-group concept at all. Unlike the scenario above, this fixture's
// send_join state array deliberately does NOT include alice's own join
// event (per spec, "state" is the room's state *before* the join event),
// so the join-event-storage code path this test exercises actually runs.
SCENARIO("A federated join seeds the join event's after-state group and forward extremity, "
         "so a subsequent inbound PDU is accepted",
         "[pdu_ingestion][state_groups][homeserver][federation][join][integration]")
{
    GIVEN("a real HomeserverRuntime, a logged-in local user, and a real TLS resident server")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};

        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!seedroom:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":3,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        // The state array is the room's state BEFORE the join — create and
        // power_levels only, no join event and no other members, matching
        // spec (server-server-api.md#joining-rooms).
        auto state_array = room_chain.events();

        auto auth_chain_array = room_chain.events();

        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";

        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        WHEN("join_room is called with the resident server as the sole via candidate")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};

            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});

            server_thread.join();

            THEN("the join succeeds and the join event's after-state equals the returned state plus the join")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(result.status == 200U);

                auto lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                auto const& store = runtime.database.persistent_store;

                // Find the stored join event: the one m.room.member row for
                // alice in this room.
                auto const join_state_row =
                    std::ranges::find_if(store.state, [&](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == alice;
                    });
                REQUIRE(join_state_row != store.state.end());
                auto const join_event_id = join_state_row->event_id;

                auto const group = merovingian::database::find_event_state_group(store, join_event_id);
                REQUIRE(group.has_value());
                auto const full = merovingian::database::read_state_group_full_state(store, *group);
                REQUIRE(full.has_value());
                REQUIRE(full->size() == 5U); // create, creator's join, power_levels, join_rules, alice's join
                REQUIRE(std::ranges::any_of(*full, [](auto const& e) {
                    return e.event_type == "m.room.create";
                }));
                REQUIRE(std::ranges::any_of(*full, [](auto const& e) {
                    return e.event_type == "m.room.power_levels";
                }));
                auto const member_entry = std::ranges::find_if(*full, [&](auto const& e) {
                    return e.event_type == "m.room.member" && e.state_key == alice;
                });
                REQUIRE(member_entry != full->end());
                REQUIRE(member_entry->event_id == join_event_id);

                AND_THEN("the join event is the room's sole forward extremity")
                {
                    auto const extremities = merovingian::database::find_forward_extremities(store, room_id);
                    REQUIRE(extremities.size() == 1U);
                    REQUIRE(extremities.front() == join_event_id);
                }

                AND_THEN("a subsequent inbound PDU referencing the join event is accepted, not missing_prev_state")
                {
                    auto content = merovingian::canonicaljson::Object{};
                    content.push_back(merovingian::canonicaljson::make_member(
                        "body", merovingian::canonicaljson::Value{std::string{"hello after join"}}));
                    content.push_back(merovingian::canonicaljson::make_member(
                        "msgtype", merovingian::canonicaljson::Value{std::string{"m.text"}}));
                    auto obj = merovingian::canonicaljson::Object{};
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "type", merovingian::canonicaljson::Value{std::string{"m.room.message"}}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("room_id", merovingian::canonicaljson::Value{room_id}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("sender", merovingian::canonicaljson::Value{alice}));
                    obj.push_back(
                        merovingian::canonicaljson::make_member("content", merovingian::canonicaljson::Value{content}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "origin_server_ts", merovingian::canonicaljson::Value{std::int64_t{2000}}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "depth", merovingian::canonicaljson::Value{std::int64_t{4}}));
                    auto prev_arr = merovingian::canonicaljson::Array{};
                    prev_arr.push_back(merovingian::canonicaljson::Value{join_event_id});
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "prev_events", merovingian::canonicaljson::Value{std::move(prev_arr)}));
                    // ADR-0064 phase B2: ingest_pdu_event now authorises
                    // against the PDU's own named auth_events (spec step
                    // 4), so this fixture needs the room's real
                    // create/power_levels events and alice's own (just
                    // established) join — read from `full`, the join
                    // event's own after-state, computed above.
                    auto const create_entry = std::ranges::find_if(*full, [](auto const& e) {
                        return e.event_type == "m.room.create";
                    });
                    auto const pl_entry = std::ranges::find_if(*full, [](auto const& e) {
                        return e.event_type == "m.room.power_levels";
                    });
                    REQUIRE(create_entry != full->end());
                    REQUIRE(pl_entry != full->end());
                    // This fixture pins room_version "10" below (not v12),
                    // so create is a required, permitted auth_events entry
                    // — unlike the v12 case elsewhere, where it must be
                    // omitted.
                    auto auth_event_ids =
                        std::vector<std::string>{create_entry->event_id, pl_entry->event_id, join_event_id};
                    auto auth_arr = merovingian::canonicaljson::Array{};
                    for (auto const& id : auth_event_ids)
                    {
                        auth_arr.push_back(merovingian::canonicaljson::Value{id});
                    }
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "auth_events", merovingian::canonicaljson::Value{std::move(auth_arr)}));
                    auto const hash = merovingian::events::make_content_hash(merovingian::canonicaljson::Value{obj});
                    REQUIRE(hash.error.empty());
                    auto hashes = merovingian::canonicaljson::Object{};
                    hashes.push_back(merovingian::canonicaljson::make_member(
                        "sha256", merovingian::canonicaljson::Value{hash.sha256}));
                    obj.push_back(merovingian::canonicaljson::make_member(
                        "hashes", merovingian::canonicaljson::Value{std::move(hashes)}));
                    auto const serialized = merovingian::canonicaljson::serialize_canonical(
                        merovingian::canonicaljson::Value{std::move(obj)});
                    REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);

                    auto envelope = merovingian::federation::InboundPduEnvelope{};
                    envelope.event_id = "$after_join:" + std::string{resident_server};
                    envelope.room_id = room_id;
                    envelope.room_version = "10";
                    envelope.sender = alice;
                    envelope.event_type = "m.room.message";
                    envelope.origin_server_ts = 2000;
                    envelope.depth = 4U;
                    envelope.prev_event_ids = {join_event_id};
                    envelope.auth_event_ids = std::move(auth_event_ids);
                    envelope.json = serialized.output;

                    // Ingestion takes the room stripe before runtime.mutex (ADR-0848), so it runs with the
                    // lock this THEN took released.
                    auto const ingest_result = [&] {
                        auto const released = merovingian::homeserver::RuntimeLockRelease{lock};
                        return merovingian::homeserver::ingest_pdu_event(runtime, envelope);
                    }();
                    REQUIRE(ingest_result.status == merovingian::federation::PduIngestionStatus::accepted);
                }
            }
        }

        // Spec: Server-Server API v1.19, "Joining Rooms": a server that is not in the room joins
        // through a resident with make_join and send_join. Once this server's last user has left,
        // it is no longer in the room even though it still knows the room, so a rejoin must go
        // through the resident, which decides it. It was composed here instead, so a join the
        // resident would refuse (Complement TestRestrictedRoomsRemoteJoin, "Join should fail with
        // mangled join rules") succeeded, and nothing told the resident.
        WHEN("alice joins through the resident, leaves through it, and joins again")
        {
            auto first_requests = std::vector<std::string>{};
            auto first_server = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    first_requests);
            }};
            auto const joined =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            first_server.join();
            REQUIRE(joined.ok);

            auto const make_leave_event = std::string{R"({"type":"m.room.member","state_key":")"} + alice +
                                          R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                                          R"(","depth":4,"origin_server_ts":1100,)"
                                          R"("prev_events":[],"auth_events":[],)"
                                          R"("content":{"membership":"leave"}})";
            auto leave_requests = std::vector<std::string>{};
            auto leave_server = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context,
                                    json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} +
                                                                     make_leave_event + "}"),
                                    json_http_response("200 OK", "{}"), leave_requests);
            }};
            auto const left = merovingian::homeserver::leave_room(runtime, login.value, room_id);
            leave_server.join();
            REQUIRE(left.ok);

            auto rejoin_requests = std::vector<std::string>{};
            auto rejoin_server = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    rejoin_requests);
            }};
            auto const rejoined =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            rejoin_server.join();

            THEN("the rejoin goes through the resident's make_join and send_join")
            {
                CAPTURE(rejoined.reason);
                REQUIRE(rejoined.ok);
                REQUIRE(rejoin_requests.size() == 2U);
                REQUIRE(rejoin_requests[0].find("/_matrix/federation/v1/make_join/") != std::string::npos);
                REQUIRE(rejoin_requests[1].find("/_matrix/federation/v2/send_join/") != std::string::npos);
            }
        }

        WHEN("join_room rejoins a room whose last event from an earlier stay is still a forward extremity")
        {
            // An earlier stay ended with this server's own leave as the room's
            // tip here. The resident's DAG has moved on past it, so the join's
            // prev_events (which the make_join template chose) descend from it.
            auto const left_behind = std::string{"$earlier_leave:"} + resident_server;
            {
                auto const lock = std::lock_guard{runtime.mutex};
                REQUIRE(merovingian::database::update_forward_extremities(runtime.database.persistent_store, room_id,
                                                                          left_behind, {}, true));
            }
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};

            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});

            server_thread.join();

            THEN("the join event replaces it as the room's sole forward extremity")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                auto const lock = std::lock_guard{runtime.mutex};
                auto const& store = runtime.database.persistent_store;
                auto const join_state_row =
                    std::ranges::find_if(store.state, [&](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == alice;
                    });
                REQUIRE(join_state_row != store.state.end());
                REQUIRE(merovingian::database::find_forward_extremities(store, room_id) ==
                        std::vector<std::string>{join_state_row->event_id});
            }
        }

        // The state the join's after-state is recorded from cannot be stored:
        // the join answers a server error instead of leaving a joined room
        // with no state to build the next event on.
        auto const join_with_failing_statement = [&](std::string const& statement_name) {
            {
                auto const lock = std::lock_guard{runtime.mutex};
                runtime.database.persistent_store.force_failure_statement_names.insert(statement_name);
            }
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            return result;
        };

        // ADR-0228: the join event, alice's membership, the join's state group,
        // its mapping, the forward extremities and current state commit in
        // one transaction, so a refused write leaves alice not joined.
        auto const nothing_of_the_join_is_left = [&]() {
            auto const lock = std::lock_guard{runtime.mutex};
            auto const& store = runtime.database.persistent_store;
            REQUIRE_FALSE(std::ranges::any_of(store.memberships, [&](auto const& m) {
                return m.room_id == room_id && m.user_id == alice && m.membership == "join";
            }));
            REQUIRE_FALSE(std::ranges::any_of(store.state, [&](auto const& s) {
                return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == alice;
            }));
            REQUIRE(merovingian::database::find_forward_extremities(store, room_id).empty());
            REQUIRE_FALSE(std::ranges::any_of(store.state_groups, [&](auto const& group) {
                return group.room_id == room_id;
            }));
        };

        WHEN("join_room cannot store the join event's after-state group")
        {
            auto const result = join_with_failing_statement("insert_state_group");

            THEN("the join answers a server error and alice is not joined")
            {
                CAPTURE(result.reason);
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 500U);
                nothing_of_the_join_is_left();
            }
        }

        WHEN("join_room cannot map the join event to its after-state group")
        {
            auto const result = join_with_failing_statement("upsert_event_state_group");

            THEN("the join answers a server error and alice is not joined")
            {
                CAPTURE(result.reason);
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 500U);
                nothing_of_the_join_is_left();
            }
        }
    }
}

SCENARIO("Outbound joins defer concurrent PDUs until committed and discard them on failure",
         "[security][federation][fed-11][fed-11-lifecycle][join][integration]")
{
    GIVEN("a local user joining a real TLS resident with concurrent PDU delivery")
    {
        auto const failure = std::string{GENERATE("none", "response", "throw", "drain")};
        auto const flood = std::string{GENERATE("single", "count", "bytes")};
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);

        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};

        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [failure](std::string_view server_name,
                      std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            if (failure == "throw")
            {
                throw std::runtime_error{"join verification failed"};
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!seedroom:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":3,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        // The state array is the room's state BEFORE the join — create and
        // power_levels only, no join event and no other members, matching
        // spec (server-server-api.md#joining-rooms).
        auto state_array = room_chain.events();

        auto auth_chain_array = room_chain.events();

        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";

        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response =
            json_http_response(failure == "response" ? "500 Internal Server Error" : "200 OK", send_join_body);

        WHEN("the resident delivers a PDU before completing send_join")
        {
            auto captured_requests = std::vector<std::string>{};
            auto pending = merovingian::federation::InboundPduEnvelope{};
            auto deferred = merovingian::federation::PduIngestionResult{};
            auto events_unchanged = false;
            auto ordering_unchanged = false;
            auto sync_unchanged = false;
            auto queue_size = std::size_t{0U};
            auto queue_bytes = std::size_t{0U};
            auto duplicate_unchanged = false;
            auto refused_excess = false;
            auto other_room_refused = false;
            auto overlap_refused = false;
            auto saturated_room_refused = false;
            auto server_thread = merovingian::tests::JoiningThreads{};
            server_thread.emplace_back([&]() {
                run_resident_server(
                    acceptor, *tls_context.context, make_join_response, send_join_response, captured_requests,
                    [&](std::string const& request) {
                        auto const join = event_from_send_request(request);
                        auto const join_id = reference_event_id(join, policy);
                        auto const create_id = reference_event_id(state_array[0], policy);
                        auto const power_id = room_chain.power_levels_id;
                        auto const message =
                            std::string{R"({"type":"m.room.message","room_id":")"} + room_id + R"(","sender":")" +
                            alice +
                            R"(","content":{"body":"during join","msgtype":"m.text"},"depth":4,"origin_server_ts":2000,"prev_events":[")" +
                            join_id + R"("],"auth_events":[")" + create_id + R"(",")" + power_id + R"(",")" + join_id +
                            R"("]})";
                        auto lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                        // Ingestion takes the room stripe before runtime.mutex (ADR-0848), so each receipt runs
                        // with this hold released; the main thread is waiting on this answer meanwhile.
                        auto const sink = [&](merovingian::federation::InboundPduEnvelope const& pdu) {
                            auto const released = merovingian::homeserver::RuntimeLockRelease{lock};
                            return runtime.federation.pdu_sink(pdu);
                        };
                        auto const with_hash = merovingian::canonicaljson::parse_lossless(message);
                        auto const hash = merovingian::events::make_content_hash(with_hash.value);
                        auto message_object = std::get<merovingian::canonicaljson::Object>(with_hash.value.storage());
                        auto hashes = merovingian::canonicaljson::Object{};
                        hashes.push_back(merovingian::canonicaljson::make_member(
                            "sha256", merovingian::canonicaljson::Value{hash.sha256}));
                        message_object.push_back(merovingian::canonicaljson::make_member(
                            "hashes", merovingian::canonicaljson::Value{std::move(hashes)}));
                        auto const hash_json = merovingian::canonicaljson::serialize_canonical(
                                                   merovingian::canonicaljson::Value{std::move(message_object)})
                                                   .output;
                        auto const signed_json = merovingian::canonicaljson::serialize_canonical(
                                                     sign_with_local_server_key(runtime, hash_json, policy))
                                                     .output;
                        pending = *merovingian::federation::parse_inbound_pdu_envelope(signed_json, "10");
                        // Direct validated-envelope receipt: origin is deliberately omitted
                        // so the RED baseline cannot fetch the not-yet-committed join.
                        // The post-commit drain still runs the full common auth pipeline.
                        auto const events = runtime.database.persistent_store.events.size();
                        auto const ordering = runtime.database.next_stream_ordering;
                        auto const sync = runtime.database.persistent_store.next_sync_stream_id;
                        deferred = sink(pending);
                        if (deferred.status == merovingian::federation::PduIngestionStatus::deferred &&
                            runtime.pending_federated_joins.contains(room_id))
                        {
                            auto const initial_bytes = runtime.pending_federated_joins.at(room_id).json_bytes;
                            std::ignore = sink(pending);
                            duplicate_unchanged =
                                runtime.pending_federated_joins.at(room_id).pdus.size() == 1U &&
                                runtime.pending_federated_joins.at(room_id).json_bytes == initial_bytes;
                            auto other = pending;
                            other.room_id = "!other:resident.example.org";
                            other.event_id = "$unrelated";
                            auto const other_result = sink(other);
                            other_room_refused =
                                other_result.status == merovingian::federation::PduIngestionStatus::rejected_invalid;
                            auto const overlap = merovingian::homeserver::join_room(runtime, login.value, room_id,
                                                                                    {std::string{resident_server}});
                            overlap_refused = !overlap.ok && overlap.status == 429U &&
                                              runtime.pending_federated_joins.at(room_id).pdus.size() == 1U;
                            // Saturate the global reservation bound while a REAL lease is
                            // alive, then prove a new room fails before issuing make_join.
                            for (auto index = 0U; index < 31U; ++index)
                            {
                                runtime.pending_federated_joins.try_emplace("!reserved" + std::to_string(index));
                            }
                            auto const saturated = merovingian::homeserver::join_room(
                                runtime, login.value, "!overflow:resident.example.org", {std::string{resident_server}});
                            saturated_room_refused = !saturated.ok && saturated.status == 429U &&
                                                     runtime.pending_federated_joins.size() == 32U;
                            for (auto index = 0U; index < 31U; ++index)
                            {
                                runtime.pending_federated_joins.erase("!reserved" + std::to_string(index));
                            }
                            if (flood != "single")
                            {
                                // Signed, format-valid v10 events, not manually invented
                                // envelopes. Count and byte limits must be independent.
                                for (auto index = 0U; index < 40U; ++index)
                                {
                                    auto const filler =
                                        flood == "bytes" ? std::string(60U * 1024U, 'X') : std::string{"filler"};
                                    auto const raw =
                                        std::string{R"({"type":"m.room.message","room_id":")"} + room_id +
                                        R"(","sender":"@creator:resident.example.org","content":{"body":")" + filler +
                                        std::to_string(index) +
                                        R"(","msgtype":"m.text"},"depth":1,"origin_server_ts":1000,"prev_events":[],"auth_events":[]})";
                                    auto const json = merovingian::federation::test::make_signed_event_json(
                                        raw, resident_server, resident_key_id, resident_key_seed, "10");
                                    auto envelope = *merovingian::federation::parse_inbound_pdu_envelope(json, "10");
                                    envelope.origin = resident_server;
                                    auto const result = sink(envelope);
                                    if (result.status == merovingian::federation::PduIngestionStatus::main_overloaded)
                                    {
                                        refused_excess = true;
                                    }
                                }
                            }
                            queue_size = runtime.pending_federated_joins.at(room_id).pdus.size();
                            queue_bytes = runtime.pending_federated_joins.at(room_id).json_bytes;
                        }
                        events_unchanged = runtime.database.persistent_store.events.size() == events;
                        ordering_unchanged = runtime.database.next_stream_ordering == ordering;
                        sync_unchanged = runtime.database.persistent_store.next_sync_stream_id == sync;
                        if (failure == "drain")
                        {
                            runtime.federation.pdu_sink =
                                [](auto const&) -> merovingian::federation::PduIngestionResult {
                                throw std::runtime_error{"drain ingestion exception"};
                            };
                        }
                    });
            });
            auto result = merovingian::homeserver::OperationResult{};
            auto threw = false;
            auto outer_lock_restored = false;
            try
            {
                auto outer_guard = merovingian::homeserver::RuntimeLock{runtime.mutex};
                auto const request_scope = merovingian::homeserver::RequestLockScope{outer_guard};
                result =
                    merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
                outer_lock_restored = runtime.mutex.held_by_current_thread();
            }
            catch (std::runtime_error const&)
            {
                threw = true;
            }
            server_thread.join();
            THEN("receipt is deferred without storage or stream allocation")
            {
                CHECK(deferred.status == merovingian::federation::PduIngestionStatus::deferred);
                CHECK(events_unchanged);
                CHECK(ordering_unchanged);
                CHECK(sync_unchanged);
                CHECK(duplicate_unchanged);
                CHECK(other_room_refused);
                CHECK(overlap_refused);
                CHECK(saturated_room_refused);
                CHECK(runtime.pending_federated_joins.empty());
                CHECK(queue_bytes <= 512U * 1024U);
                CHECK(queue_size <= 32U);
                if (flood == "count")
                {
                    CHECK(queue_size == 32U);
                    CHECK(refused_excess);
                }
                if (flood == "bytes")
                {
                    CHECK(queue_size < 32U);
                    CHECK(refused_excess);
                }
                auto const stored =
                    std::ranges::find_if(runtime.database.persistent_store.events, [&](auto const& event) {
                        return event.event_id == pending.event_id;
                    });
                if (failure == "none" || failure == "drain")
                {
                    INFO(result.reason);
                    REQUIRE(result.ok);
                    REQUIRE_FALSE(threw);
                    CHECK(outer_lock_restored);
                    if (failure == "none")
                    {
                        REQUIRE(stored != runtime.database.persistent_store.events.end());
                        CHECK(stored->status == "accepted");
                    }
                    else
                    {
                        CHECK(stored == runtime.database.persistent_store.events.end());
                        CHECK(std::ranges::any_of(
                            runtime.database.persistent_store.memberships, [&](auto const& membership) {
                                return membership.room_id == room_id && membership.user_id == alice &&
                                       membership.membership == "join";
                            }));
                    }
                }
                else
                {
                    CHECK_FALSE(result.ok);
                    CHECK(threw == (failure == "throw"));
                    CHECK(stored == runtime.database.persistent_store.events.end());
                    CHECK(runtime.database.persistent_store.events.empty());
                    auto const before = runtime.database.next_stream_ordering;
                    std::ignore = runtime.federation.pdu_sink(pending);
                    CHECK(runtime.database.persistent_store.events.empty());
                    CHECK(runtime.database.next_stream_ordering == before);
                    // Repeated failures cannot turn ephemeral queues into rejected rows.
                    for (auto attempt = 0U; attempt < 2U; ++attempt)
                    {
                        auto const ordering = runtime.database.next_stream_ordering;
                        auto const sync = runtime.database.persistent_store.next_sync_stream_id;
                        auto repeated_requests = std::vector<std::string>{};
                        auto repeated = merovingian::tests::JoiningThreads{};
                        repeated.emplace_back([&]() {
                            run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                                repeated_requests, [&](auto const&) {
                                                    std::ignore = runtime.federation.pdu_sink(pending);
                                                });
                        });
                        try
                        {
                            auto const again = merovingian::homeserver::join_room(runtime, login.value, room_id,
                                                                                  {std::string{resident_server}});
                            CHECK_FALSE(again.ok);
                        }
                        catch (std::runtime_error const&)
                        {
                            CHECK(failure == "throw");
                        }
                        repeated.join();
                        CHECK(runtime.pending_federated_joins.empty());
                        CHECK(runtime.database.persistent_store.events.empty());
                        CHECK(runtime.database.next_stream_ordering == ordering);
                        CHECK(runtime.database.persistent_store.next_sync_stream_id == sync);
                    }
                }
            }
        }
    }
}

// FED-1 (security audit 2026-09-29): a send_join response is the resident
// server's description of the room being joined, and nothing else. Spec:
// Server-Server API v1.19, "Joining Rooms" (`state` is the room state before
// the join event, `auth_chain` its auth chain) and "Checks performed on
// receipt of a PDU", step 2: "Passes signature checks, otherwise it is
// dropped" — with no exception for events naming our own domain. Before the
// fix, a local user could join a room on a server they control and have its
// send_join response rewrite the current state of any room hosted here.
SCENARIO("A send_join response cannot inject state into a local room",
         "[fed1][security][homeserver][federation][join][integration]")
{
    GIVEN("local room L with power levels P, and a resident server whose send_join names L in forged events")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(alice_login.ok);
        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "DEVICE2");
        REQUIRE(bob_login.ok);
        auto const bob = bob_reg.value;

        // L: created by alice, bob invited and joined, alice holds power 100.
        auto const created = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(created.ok);
        auto const local_room = created.value;
        REQUIRE(merovingian::homeserver::invite_user(runtime, alice_login.value, local_room, bob).ok);
        REQUIRE(merovingian::homeserver::join_room(runtime, bob_login.value, local_room).ok);

        using StateRow = std::tuple<std::string, std::string, std::string>;
        auto const local_state = [&] {
            auto rows = std::vector<StateRow>{};
            for (auto const& s : runtime.database.persistent_store.state)
            {
                if (s.room_id == local_room)
                {
                    rows.emplace_back(s.event_type, s.state_key, s.event_id);
                }
            }
            std::ranges::sort(rows);
            return rows;
        };
        auto const local_memberships = [&] {
            auto rows = std::vector<std::pair<std::string, std::string>>{};
            for (auto const& m : runtime.database.persistent_store.memberships)
            {
                if (m.room_id == local_room)
                {
                    rows.emplace_back(m.user_id, m.membership);
                }
            }
            std::ranges::sort(rows);
            return rows;
        };
        auto const local_event_ids = [&] {
            auto ids = std::vector<std::string>{};
            for (auto const& e : runtime.database.persistent_store.events)
            {
                if (e.room_id == local_room)
                {
                    ids.push_back(e.event_id);
                }
            }
            std::ranges::sort(ids);
            return ids;
        };
        auto const state_before = local_state();
        auto const memberships_before = local_memberships();
        auto const events_before = local_event_ids();
        REQUIRE(std::ranges::any_of(state_before, [](StateRow const& row) {
            return std::get<0>(row) == "m.room.power_levels";
        }));

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const joined_room = std::string{"!fed1:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const evil = std::string{"@evil:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        auto const room_chain = resident_room_chain(joined_room, creator, policy);
        auto const make_join_event = naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + bob +
                                                            R"(","room_id":")" + joined_room + R"(","sender":")" + bob +
                                                            R"(","depth":3,"origin_server_ts":1000,)"
                                                            R"("prev_events":[],"auth_events":[],)"
                                                            R"("content":{"membership":"join"}})",
                                                        room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        // (a) an unsigned m.room.power_levels for L naming an own-domain sender.
        auto const forged_unsigned_pl = std::string{R"({"type":"m.room.power_levels","state_key":"","sender":")"} +
                                        bob + R"(","room_id":")" + local_room +
                                        R"(","depth":10,"origin_server_ts":950,"prev_events":[],"auth_events":[],)"
                                        R"("content":{"users":{")" +
                                        bob + R"(":100}}})";
        // (b) an m.room.power_levels for L genuinely signed by the resident server.
        auto const forged_signed_pl = std::string{R"({"type":"m.room.power_levels","state_key":"","sender":")"} + evil +
                                      R"(","room_id":")" + local_room +
                                      R"(","depth":11,"origin_server_ts":951,"prev_events":[],"auth_events":[],)"
                                      R"("content":{"users":{")" +
                                      bob + R"(":100,")" + evil + R"(":100}}})";
        // (c) another user's m.room.member for L, deferred to the background fill.
        auto const forged_member = std::string{R"({"type":"m.room.member","state_key":")"} + evil + R"(","room_id":")" +
                                   local_room + R"(","sender":")" + evil +
                                   R"(","depth":12,"origin_server_ts":952,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})";

        auto const forged_unsigned_pl_value = merovingian::canonicaljson::parse_lossless(forged_unsigned_pl).value;
        auto const forged_signed_pl_value =
            sign_test_event(forged_signed_pl, policy, resident_server, resident_key_id, resident_key_seed);
        auto const forged_member_value =
            sign_test_event(forged_member, policy, resident_server, resident_key_id, resident_key_seed);
        auto const forged_ids = std::vector<std::string>{
            reference_event_id(forged_unsigned_pl_value, policy),
            reference_event_id(forged_signed_pl_value, policy),
            reference_event_id(forged_member_value, policy),
        };

        auto state_array = room_chain.events();
        state_array.push_back(forged_unsigned_pl_value);
        state_array.push_back(forged_signed_pl_value);
        state_array.push_back(forged_member_value);

        auto auth_chain_array = room_chain.events();
        auth_chain_array.push_back(forged_unsigned_pl_value);
        auth_chain_array.push_back(forged_signed_pl_value);

        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";
        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        WHEN("bob joins the resident server's room through it")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const result = merovingian::homeserver::join_room(runtime, bob_login.value, joined_room,
                                                                   {std::string{resident_server}});
            server_thread.join();
            auto const lock = std::lock_guard{runtime.mutex};

            THEN("the join itself still succeeds, with the joined room's genuine state")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(std::ranges::any_of(runtime.database.persistent_store.state, [&](auto const& s) {
                    return s.room_id == joined_room && s.event_type == "m.room.power_levels";
                }));
            }

            THEN("L's current state and memberships are unchanged")
            {
                REQUIRE(local_state() == state_before);
                REQUIRE(local_memberships() == memberships_before);
            }

            THEN("none of the forged events is stored")
            {
                REQUIRE(local_event_ids() == events_before);
                for (auto const& forged_id : forged_ids)
                {
                    CAPTURE(forged_id);
                    REQUIRE_FALSE(std::ranges::any_of(runtime.database.persistent_store.events, [&](auto const& e) {
                        return e.event_id == forged_id;
                    }));
                }
            }
        }
    }
}

// FED-1, the legitimate side: an own-domain event genuinely signed with this
// server's key (a re-join, where the resident server echoes back events we
// authored) is still accepted. And an event that reaches us only through the
// auth chain is an outlier: stored for auth lookups, never current state.
SCENARIO("A send_join response's own-domain events are accepted when signed with our key, and auth-chain-only "
         "events never become current state",
         "[fed1][security][homeserver][federation][join][integration]")
{
    GIVEN("a resident server whose state holds a local user's membership signed with our key, and whose auth chain "
          "holds an event that is not in the state")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        // A real runtime with a registered user, because the join code consults the local signing key and the user
        // session.
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;
        auto const carol = std::string{"@carol:"} + local_server;

        // The resident is a TLS mock on loopback; the forced outbound resolution routes the resident server name to it
        // without touching DNS.
        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!fed1legit:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const former = std::string{"@former:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":5,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";
        // Carol is an own-domain member event, signed with this server key below to model a re-join echoed back by the
        // resident.
        auto const carol_member =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + carol + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + carol +
                                   R"(","depth":3,"origin_server_ts":902,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const former_member =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + former + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + former +
                                   R"(","depth":2,"origin_server_ts":901,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());

        auto const carol_value = sign_with_local_server_key(runtime, carol_member, policy);
        auto const carol_event_id = reference_event_id(carol_value, policy);
        auto const former_value =
            sign_test_event(former_member, policy, resident_server, resident_key_id, resident_key_seed);
        auto const former_event_id = reference_event_id(former_value, policy);

        auto state_array = room_chain.events();
        state_array.push_back(carol_value);

        auto auth_chain_array = room_chain.events();
        auth_chain_array.push_back(former_value);

        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";
        // Canned make_join and send_join answers: the mock resident serves exactly these two responses.
        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        // The mock resident runs on its own thread while join_room talks to it; the runtime lock is taken only to
        // inspect the store.
        WHEN("alice joins the room through the resident server")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            auto const lock = std::lock_guard{runtime.mutex};
            auto const& store = runtime.database.persistent_store;

            THEN("the own-domain membership signed with our key is accepted into the room's state")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == carol &&
                           s.event_id == carol_event_id;
                }));
                REQUIRE(std::ranges::any_of(store.memberships, [&](auto const& m) {
                    return m.room_id == room_id && m.user_id == carol && m.membership == "join";
                }));
            }

            THEN("the auth-chain-only event is stored as an outlier but is not current state")
            {
                REQUIRE(result.ok);
                auto const stored = std::ranges::find_if(store.events, [&](auto const& e) {
                    return e.event_id == former_event_id;
                });
                REQUIRE(stored != store.events.end());
                REQUIRE(stored->status == "outlier");
                REQUIRE_FALSE(std::ranges::any_of(store.state, [&](auto const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.member" && s.state_key == former;
                }));
                REQUIRE_FALSE(std::ranges::any_of(store.memberships, [&](auto const& m) {
                    return m.room_id == room_id && m.user_id == former;
                }));
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, "Joining Rooms" (make_leave templates are
// filled in the same way): the joining server "is expected to add or replace the
// origin, origin_server_ts, and event_id on the templated event". The leave we
// sign carries our origin and our clock, whatever the template held, and a
// template without them is accepted.
// Spec: Matrix Server-Server API v1.19, "Checks performed on receipt of a PDU"
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#checks-performed-on-receipt-of-a-pdu
//
// "3. Passes hash checks, otherwise it is redacted before being processed further. 4. Passes authorisation rules
// based on the event's auth events, otherwise it is rejected." A resident's send_join answer is a receipt like any
// other (F-45, ADR-0369).
SCENARIO("A joining server applies the receipt checks to a resident's send_join answer",
         "[f45][security][homeserver][federation][join][integration]")
{
    GIVEN("a resident server answering a join with a room it controls")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        // The resident is a loopback TLS mock; forced resolution sends the resident server name there instead of DNS.
        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        // Only the resident server key resolves: any other origin or key id yields no key, so its signatures cannot
        // verify.
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!f45:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const bob = std::string{"@bob:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":5,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");

        // Bob join is genuinely signed by the resident and later tampered with or refused per scenario.
        auto const bob_join = sign_test_event(
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + bob + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + bob +
                                   R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth()),
            policy, resident_server, resident_key_id, resident_key_seed);

        // One helper runs the join against a mock that serves the given state, so each WHEN only varies the answer.
        auto const join_with_answer = [&](merovingian::canonicaljson::Array const& state) {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response,
                                    json_http_response("200 OK", std::string{R"({"state":)"} +
                                                                     canonicaljson_array_to_string(state) +
                                                                     R"(,"auth_chain":[]})"),
                                    captured_requests);
            }};
            auto result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            return result;
        };

        WHEN("the resident changes an event's content after it was signed")
        {
            // m.room.server_acl keeps no content when redacted, so the signature and the event ID still hold.
            auto const genuine_acl = sign_test_event(
                naming_auth_events(std::string{R"({"type":"m.room.server_acl","state_key":"","room_id":")"} + room_id +
                                       R"(","sender":")" + creator +
                                       R"(","depth":5,"origin_server_ts":951,"prev_events":[],"auth_events":[],)"
                                       R"("content":{"allow":["*"],"deny":[]}})",
                                   "\"" + room_chain.create_id + "\",\"" + room_chain.creator_join_id + "\",\"" +
                                       room_chain.power_levels_id + "\""),
                policy, resident_server, resident_key_id, resident_key_seed);
            auto const acl_id = reference_event_id(genuine_acl, policy);
            auto tampered_json = merovingian::canonicaljson::serialize_canonical(genuine_acl).output;
            auto const genuine_content = std::string{R"("allow":["*"],"deny":[])"};
            auto const content_position = tampered_json.find(genuine_content);
            REQUIRE(content_position != std::string::npos);
            tampered_json.replace(content_position, genuine_content.size(),
                                  R"("allow":["evil.example.org"],"deny":[])");
            auto const tampered = merovingian::canonicaljson::parse_lossless(tampered_json);
            REQUIRE(tampered.error == merovingian::canonicaljson::ParseError::none);
            REQUIRE(reference_event_id(tampered.value, policy) == acl_id);

            auto state = room_chain.events();
            state.push_back(tampered.value);
            auto const result = join_with_answer(state);
            auto const lock = std::lock_guard{runtime.mutex};
            auto const stored = runtime.database.persistent_store.events.find_in_room(room_id, acl_id);

            THEN("the join succeeds and the event is stored redacted, without the resident's content")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(stored != runtime.database.persistent_store.events.end());
                REQUIRE(stored->json.find("evil.example.org") == std::string::npos);
            }
        }

        // A correctly signed event can still fail the auth rules: signature checks alone are not enough.
        WHEN("the answer lists an event the auth rules refuse")
        {
            // Bob holds power level 0; a state event needs 50.
            auto const forged = sign_test_event(
                naming_auth_events(std::string{R"({"type":"m.room.power_levels","state_key":"","room_id":")"} +
                                       room_id + R"(","sender":")" + bob +
                                       R"(","depth":6,"origin_server_ts":952,"prev_events":[],"auth_events":[],)"
                                       R"("content":{"users":{")" +
                                       bob + R"(":100}}})",
                                   "\"" + room_chain.create_id + "\",\"" + room_chain.power_levels_id + "\",\"" +
                                       reference_event_id(bob_join, policy) + "\""),
                policy, resident_server, resident_key_id, resident_key_seed);
            auto const forged_id = reference_event_id(forged, policy);
            auto state = room_chain.events();
            state.push_back(bob_join);
            state.push_back(forged);
            auto const result = join_with_answer(state);
            auto const lock = std::lock_guard{runtime.mutex};
            auto const& store = runtime.database.persistent_store;

            THEN("the join succeeds, the refused event is not stored and the genuine power levels stay")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(store.events.find_in_room(room_id, forged_id) == store.events.end());
                REQUIRE(merovingian::database::find_current_state_event_id(store, room_id, "m.room.power_levels", "") ==
                        room_chain.power_levels_id);
            }
        }

        WHEN("the answer's join rules do not let the joining user in")
        {
            auto const invite_only = sign_test_event(
                naming_auth_events(std::string{R"({"type":"m.room.join_rules","state_key":"","room_id":")"} + room_id +
                                       R"(","sender":")" + creator +
                                       R"(","depth":4,"origin_server_ts":900,"prev_events":[],"auth_events":[],)"
                                       R"("content":{"join_rule":"invite"}})",
                                   "\"" + room_chain.create_id + "\",\"" + room_chain.creator_join_id + "\",\"" +
                                       room_chain.power_levels_id + "\""),
                policy, resident_server, resident_key_id, resident_key_seed);
            auto const invite_only_id = reference_event_id(invite_only, policy);
            auto const refused_template = naming_auth_events(
                std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" + room_id +
                    R"(","sender":")" + alice +
                    R"(","depth":5,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                    R"("content":{"membership":"join"}})",
                "\"" + room_chain.create_id + "\",\"" + room_chain.power_levels_id + "\",\"" + invite_only_id + "\"");
            auto const answer = merovingian::canonicaljson::Array{room_chain.create, room_chain.creator_join,
                                                                  room_chain.power_levels, invite_only};
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(
                    acceptor, *tls_context.context,
                    json_http_response("200 OK",
                                       std::string{R"({"room_version":"10","event":)"} + refused_template + "}"),
                    json_http_response("200 OK", std::string{R"({"state":)"} + canonicaljson_array_to_string(answer) +
                                                     R"(,"auth_chain":[]})"),
                    captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            auto const lock = std::lock_guard{runtime.mutex};
            auto const& store = runtime.database.persistent_store;

            THEN("the join is refused and nothing of the room is stored")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(store.events.find_in_room(room_id, room_chain.create_id) == store.events.end());
                REQUIRE_FALSE(std::ranges::any_of(store.memberships, [&](auto const& row) {
                    return row.room_id == room_id && row.user_id == alice && row.membership == "join";
                }));
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, PUT /_matrix/federation/v2/send_join, 200 response, `event`: "The membership
// event sent to other servers by the resident server including a signature from the resident server. Required if the
// room is restricted and the joining user is authorised by one of the conditions."
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv2send_joinroomideventid
// rooms/v10.md, authorisation rule 4.3.5.2 (restricted): the event must be "signed by the server of the user ID in
// join_authorised_via_users_server". A first join into a restricted room this server holds nothing of stores this
// server's own join with only the resident's verified co-signature merged in, and refuses a join no checked
// signature authorises (ADR-0745).
SCENARIO("A first join into a restricted room stores the resident's verified co-signature",
         "[adr0745][security][homeserver][federation][join][restricted][integration]")
{
    GIVEN("a resident server whose restricted room names its creator as the authorising user")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        // This server holds nothing of the room, so the join is a first join that no stored state can vouch for. Only
        // the resident's key resolves, so a co-signature made with any other key cannot verify.
        auto const room_id = std::string{"!restricted745:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto chain = resident_room_chain(room_id, creator, policy);
        auto const quoted = [](std::string const& id) {
            return "\"" + id + "\"";
        };
        // The public join rules of the shared chain, replaced by restricted ones naming a room on the resident.
        chain.join_rules = sign_test_event(
            naming_auth_events(
                std::string{R"({"type":"m.room.join_rules","state_key":"","sender":")"} + creator + R"(","room_id":")" +
                    room_id + R"(","depth":4,"origin_server_ts":900,"prev_events":[)" + quoted(chain.power_levels_id) +
                    R"(],"auth_events":[],"content":{"join_rule":"restricted","allow":[)"
                    R"({"type":"m.room_membership","room_id":"!allowed:resident.example.org"}]}})",
                quoted(chain.create_id) + "," + quoted(chain.creator_join_id) + "," + quoted(chain.power_levels_id)),
            policy, resident_server, resident_key_id, resident_key_seed);
        chain.join_rules_id = reference_event_id(chain.join_rules, policy);
        // make_join's template names the creator as the authorising user, so only the resident can sign for it.
        auto const make_join_event = naming_auth_events(
            std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" + room_id +
                R"(","sender":")" + alice + R"(","depth":5,"origin_server_ts":1000,"prev_events":[)" +
                quoted(chain.join_rules_id) + R"(],"auth_events":[],"content":{"join_authorised_via_users_server":")" +
                creator + R"(","membership":"join"}})",
            chain.member_auth() + "," + quoted(chain.creator_join_id));
        auto const make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");

        // Answers send_join with the room's state and, as `event`, `event_for` applied to the join it received.
        auto const answer_with = [&](std::function<std::string(merovingian::canonicaljson::Value const&)> event_for) {
            return [&chain, event_for = std::move(event_for)](std::string const& request) {
                auto const received = event_from_send_request(request);
                auto const event = event_for(received);
                return json_http_response("200 OK", std::string{R"({"state":)"} +
                                                        canonicaljson_array_to_string(chain.events()) +
                                                        R"(,"auth_chain":[])" +
                                                        (event.empty() ? std::string{} : R"(,"event":)" + event) + "}");
            };
        };
        auto const serialized = [](merovingian::canonicaljson::Value const& value) {
            auto const out = merovingian::canonicaljson::serialize_canonical(value);
            REQUIRE(out.error == merovingian::canonicaljson::CanonicalJsonError::none);
            return out.output;
        };
        // The join this server sent, signed again under the resident's server name with the key `seed` derives.
        auto const co_signed_with = [&](std::string const& seed) {
            return [&policy, &serialized, seed](merovingian::canonicaljson::Value const& received) {
                return serialized(
                    sign_test_event(serialized(received), policy, resident_server, resident_key_id, seed));
            };
        };
        // Runs one join against the resident, which answers make_join with the template and send_join as told.
        auto const join_answered = [&](std::function<std::string(std::string const&)> const& send_response_for) {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, std::string{},
                                    captured_requests, {}, send_response_for);
            }};
            auto result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();
            return result;
        };
        auto const alice_joined = [&] {
            auto const lock = std::lock_guard{runtime.mutex};
            return std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& row) {
                return row.room_id == room_id && row.user_id == alice && row.membership == "join";
            });
        };

        WHEN("the resident answers with the join it received, co-signed with its key")
        {
            auto const result = join_answered(answer_with(co_signed_with(resident_key_seed)));

            THEN("the join succeeds and the stored join carries both this server's and the resident's signature")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(alice_joined());
                auto const lock = std::lock_guard{runtime.mutex};
                auto const& store = runtime.database.persistent_store;
                auto const join_id =
                    merovingian::database::find_current_state_event_id(store, room_id, "m.room.member", alice);
                REQUIRE(join_id.has_value());
                auto const stored = store.events.find_in_room(room_id, *join_id);
                REQUIRE(stored != store.events.end());
                auto const parsed = merovingian::canonicaljson::parse_lossless(stored->json);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const& event = std::get<merovingian::canonicaljson::Object>(parsed.value.storage());
                auto const signatures = std::ranges::find_if(event, [](auto const& member) {
                    return member.key == "signatures";
                });
                REQUIRE(signatures != event.end());
                auto const& by_server = std::get<merovingian::canonicaljson::Object>(signatures->value->storage());
                REQUIRE(object_member_count(*signatures->value, local_server) == 1U);
                REQUIRE(object_member_count(*signatures->value, resident_server) == 1U);
                REQUIRE(by_server.size() == 2U);
            }
        }

        WHEN("the resident answers without the event, with the join as it was sent, or co-signed with another key")
        {
            auto const answer = GENERATE(as<std::string>{}, "omitted", "unsigned", "impostor");
            auto const result = join_answered(answer_with([&](merovingian::canonicaljson::Value const& received) {
                if (answer == "omitted")
                {
                    return std::string{};
                }
                if (answer == "unsigned")
                {
                    return serialized(received);
                }
                return co_signed_with("restricted-join-745-impostor-seed")(received);
            }));

            THEN("the join is refused and the user is not joined")
            {
                CAPTURE(answer, result.reason);
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
                REQUIRE_FALSE(alice_joined());
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, "Checks performed on receipt of a PDU", and rooms/v10.md, authorisation rule
// 2.4: "If there is no m.room.create event among the entries, reject." A room version comes from the room's create
// event (client-server-api.md, m.room.create), so a PDU that arrived before the create was stored is judged again
// under the version the create declares (F-44, ADR-0370).
SCENARIO("A PDU parked during a federated join is judged under the room version the create event declares",
         "[f44][security][homeserver][federation][join][integration]")
{
    GIVEN("a version 10 room whose resident delivers PDUs before it answers send_join")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!f44:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const bob = std::string{"@bob:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const guessed_policy = *merovingian::rooms::find_room_version_policy("12");
        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice +
                                   R"(","depth":6,"origin_server_ts":1000,)"
                                   R"("prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const bob_join = sign_test_event(
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + bob + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + bob +
                                   R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               room_chain.member_auth()),
            policy, resident_server, resident_key_id, resident_key_seed);
        auto const bob_join_id = reference_event_id(bob_join, policy);
        auto state = room_chain.events();
        state.push_back(bob_join);
        auto const make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");
        auto const send_join_response = json_http_response(
            "200 OK", std::string{R"({"state":)"} + canonicaljson_array_to_string(state) + R"(,"auth_chain":[]})");

        auto const quoted = [](std::string const& id) {
            return "\"" + id + "\"";
        };
        // This server holds no create event yet, so every receipt path guesses version 12.
        auto const received = [&](std::string const& raw, merovingian::rooms::RoomVersionPolicy const& signing_policy) {
            auto const signed_event =
                sign_test_event(raw, signing_policy, resident_server, resident_key_id, resident_key_seed);
            auto const json = merovingian::canonicaljson::serialize_canonical(signed_event).output;
            auto envelope = merovingian::federation::parse_inbound_pdu_envelope(json, "12");
            REQUIRE(envelope.has_value());
            envelope->origin = resident_server;
            return *envelope;
        };

        WHEN("the PDUs arrive while the join is in progress")
        {
            auto ban_event_id = std::string{};
            auto honest_event_id = std::string{};
            auto forged_event_ids = std::vector<std::string>{};
            auto statuses = std::vector<merovingian::federation::PduIngestionStatus>{};
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = merovingian::tests::JoiningThreads{};
            server_thread.emplace_back([&]() {
                run_resident_server(
                    acceptor, *tls_context.context, make_join_response, send_join_response, captured_requests,
                    [&](std::string const& request) {
                        auto const join_id = reference_event_id(event_from_send_request(request), policy);
                        // Valid under version 12, where a creator outranks everyone and the create event is not named.
                        // Version 10 rejects it: its auth_events hold no m.room.create.
                        auto const ban =
                            received(std::string{R"({"type":"m.room.member","state_key":")"} + bob +
                                         R"(","room_id":")" + room_id + R"(","sender":")" + creator +
                                         R"(","depth":7,"origin_server_ts":1100,"prev_events":[)" + quoted(join_id) +
                                         R"(],"auth_events":[)" + quoted(room_chain.power_levels_id) + "," +
                                         quoted(room_chain.creator_join_id) + "," + quoted(bob_join_id) +
                                         R"(],"content":{"membership":"ban"}})",
                                     guessed_policy);
                        ban_event_id =
                            reference_event_id(merovingian::canonicaljson::parse_lossless(ban.json).value, policy);
                        statuses.push_back(runtime.federation.pdu_sink(ban).status);
                        // Signed over the version 12 redaction, which drops a top-level `origin`. Version 10 keeps it,
                        // so the signature does not cover what version 10 checks.
                        auto const forged = received(
                            std::string{R"({"type":"m.room.message","room_id":")"} + room_id + R"(","sender":")" +
                                creator +
                                R"(","origin":"resident.example.org","depth":7,"origin_server_ts":1101,"prev_events":[)" +
                                quoted(join_id) + R"(],"auth_events":[)" + quoted(room_chain.create_id) + "," +
                                quoted(room_chain.power_levels_id) + "," + quoted(room_chain.creator_join_id) +
                                R"(],"content":{"body":"x","msgtype":"m.text"}})",
                            guessed_policy);
                        forged_event_ids.push_back(forged.event_id);
                        forged_event_ids.push_back(
                            reference_event_id(merovingian::canonicaljson::parse_lossless(forged.json).value, policy));
                        statuses.push_back(runtime.federation.pdu_sink(forged).status);
                        // Nothing wrong with this one, under the room's real version.
                        auto const honest = received(
                            std::string{R"({"type":"m.room.message","room_id":")"} + room_id + R"(","sender":")" +
                                creator + R"(","depth":7,"origin_server_ts":1102,"prev_events":[)" + quoted(join_id) +
                                R"(],"auth_events":[)" + quoted(room_chain.create_id) + "," +
                                quoted(room_chain.power_levels_id) + "," + quoted(room_chain.creator_join_id) +
                                R"(],"content":{"body":"hello","msgtype":"m.text"}})",
                            policy);
                        honest_event_id = honest.event_id;
                        statuses.push_back(runtime.federation.pdu_sink(honest).status);
                    });
            });
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();

            auto lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
            auto const& store = runtime.database.persistent_store;
            auto const status_of = [&](std::string const& event_id) -> std::string {
                auto const stored = store.events.find_in_room(room_id, event_id);
                return stored != store.events.end() ? stored->status : std::string{"absent"};
            };

            THEN("every one was parked until the join committed")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(statuses.size() == 3U);
                REQUIRE(std::ranges::all_of(statuses, [](auto const status) {
                    return status == merovingian::federation::PduIngestionStatus::deferred;
                }));
            }

            THEN("the ban that only version 12 allows does not take effect")
            {
                CAPTURE(status_of(ban_event_id));
                REQUIRE(status_of(ban_event_id) != "accepted");
                REQUIRE(merovingian::database::find_current_state_event_id(store, room_id, "m.room.member", bob) ==
                        bob_join_id);
            }

            THEN("the event whose signature holds only under version 12 is not stored under either ID")
            {
                for (auto const& event_id : forged_event_ids)
                {
                    CAPTURE(event_id);
                    REQUIRE(status_of(event_id) == "absent");
                }
            }

            THEN("the honest event is accepted under the room's real version")
            {
                REQUIRE(status_of(honest_event_id) == "accepted");
            }

            AND_WHEN("a PDU still carrying the guessed version arrives once the create is stored")
            {
                auto const late =
                    received(std::string{R"({"type":"m.room.message","room_id":")"} + room_id + R"(","sender":")" +
                                 creator + R"(","depth":8,"origin_server_ts":1103,"prev_events":[)" +
                                 quoted(honest_event_id) + R"(],"auth_events":[)" + quoted(room_chain.create_id) + "," +
                                 quoted(room_chain.power_levels_id) + "," + quoted(room_chain.creator_join_id) +
                                 R"(],"content":{"body":"late","msgtype":"m.text"}})",
                             policy);
                auto const answer = [&] {
                    // Ingestion takes the room stripe before runtime.mutex (ADR-0848).
                    auto const released = merovingian::homeserver::RuntimeLockRelease{lock};
                    return runtime.federation.pdu_sink(late);
                }();

                THEN("it is refused: the version it was verified under is not the room's")
                {
                    REQUIRE(answer.status == merovingian::federation::PduIngestionStatus::rejected_invalid);
                    REQUIRE(status_of(late.event_id) == "absent");
                }
            }
        }
    }
}

SCENARIO("leave_room signs remote membership templates with and without existing hashes",
         "[membership-template-hashes][homeserver][federation][integration][make-join]")
{
    GIVEN("a logged-in local user with a persisted remote membership and a TLS resident server")
    {
        REQUIRE(sodium_init() >= 0);
        auto const template_has_hashes = GENERATE(false, true);
        auto const template_is_stamped = GENERATE(true, false);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto constexpr our_clock_ms = std::int64_t{1'800'000'000'000};
        runtime.test_frozen_event_clock_ms = our_clock_ms;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;
        auto const room_id = std::string{"!leavehashes:"} + resident_server;
        {
            auto const lock = std::lock_guard{runtime.mutex};
            runtime.database.persistent_store.memberships.push_back({room_id, alice, "join", 1U});
        }

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};

        auto const leave_event = std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                 room_id + R"(","sender":")" + alice + R"(","depth":7,)" +
                                 (template_is_stamped ? std::string{R"("origin":")"} + resident_server +
                                                            R"(","origin_server_ts":1001,"event_id":"$resident",)"
                                                      : std::string{}) +
                                 R"("prev_events":[],"auth_events":[],)" +
                                 (template_has_hashes ? R"("hashes":{"sha256":"stale"},)" : "") +
                                 R"("content":{"membership":"leave"}})";
        auto const make_leave_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + leave_event + "}");
        auto const send_response = json_http_response("200 OK", "{}");
        auto captured_requests = std::vector<std::string>{};

        WHEN("leave_room performs make_leave and send_leave against the resident server")
        {
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_leave_response, send_response,
                                    captured_requests);
            }};
            auto const result = merovingian::homeserver::leave_room(runtime, login.value, room_id);
            server_thread.join();

            THEN("the leave succeeds and the outbound event has one correct hash and a valid local signature")
            {
                CAPTURE(template_has_hashes, template_is_stamped, result.reason);
                REQUIRE(result.ok);
                REQUIRE(result.value == room_id);
                REQUIRE(captured_requests.size() == 2U);
                auto const leave = event_from_send_request(captured_requests[1]);
                auto const policy = *merovingian::rooms::find_room_version_policy("10");
                require_membership_event_integrity(runtime, leave, policy);
                auto const* leave_object = std::get_if<merovingian::canonicaljson::Object>(&leave.storage());
                REQUIRE(leave_object != nullptr);
                // Ours, not the resident's: origin, origin_server_ts and no event_id.
                auto const* origin = merovingian::tests::string_member(*leave_object, "origin");
                REQUIRE(origin != nullptr);
                REQUIRE(*origin == local_server);
                auto const* timestamp = merovingian::tests::int_member(*leave_object, "origin_server_ts");
                REQUIRE(timestamp != nullptr);
                REQUIRE(*timestamp == our_clock_ms);
                REQUIRE(merovingian::tests::object_member(*leave_object, "event_id") == nullptr);
                REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& member) {
                    return member.room_id == room_id && member.user_id == alice && member.membership == "leave";
                }));
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, "Joining Rooms"
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#joining-rooms
//
// "The joining server is expected to add or replace the origin,
// origin_server_ts, and event_id on the templated event received by the
// resident server." Regression for Complement run 2 (0.12.58): a template
// without origin_server_ts was refused (`502 make_join event origin_server_ts
// is required`), and a template with one had the resident's timestamp signed
// as ours. From room version 5 other servers judge our key at that timestamp
// (ADR-0075), so the resident must not choose it.
SCENARIO("join_room signs the join with its own origin and timestamp, whatever the make_join template holds",
         "[homeserver][federation][join][integration][make-join]")
{
    GIVEN("a logged-in local user, a frozen event clock and a TLS resident server")
    {
        REQUIRE(sodium_init() >= 0);
        // Both template shapes: one already carrying the resident's origin, timestamp and
        // event_id, and one carrying none of them.
        auto const template_is_stamped = GENERATE(true, false);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        // A frozen clock, so the signed timestamp can be compared exactly.
        auto constexpr our_clock_ms = std::int64_t{1'800'000'000'000};
        runtime.test_frozen_event_clock_ms = our_clock_ms;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};

        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        // The resident's room: the TLS mock answers make_join with the template below, and
        // send_join with the create and power-levels state, signed by the resident's key.
        auto const room_id = std::string{"!stamproom:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");

        auto const room_chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + alice + R"(","depth":3,)" +
                                   (template_is_stamped ? std::string{R"("origin":")"} + resident_server +
                                                              R"(","origin_server_ts":1,"event_id":"$resident",)"
                                                        : std::string{}) +
                                   R"("prev_events":[],"auth_events":[],"content":{"membership":"join"}})",
                               room_chain.member_auth());
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";

        // The state before the join, and its auth chain: the same two events.
        auto state_array = room_chain.events();
        auto auth_chain_array = room_chain.events();
        auto const send_join_body = std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) +
                                    R"(,"auth_chain":)" + canonicaljson_array_to_string(auth_chain_array) + "}";

        auto const make_join_response = json_http_response("200 OK", make_join_body);
        auto const send_join_response = json_http_response("200 OK", send_join_body);

        WHEN("join_room joins through the resident server")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
            server_thread.join();

            THEN("the join succeeds, and the event we signed carries our origin and clock and no event_id")
            {
                CAPTURE(template_is_stamped, result.reason);
                REQUIRE(result.ok);
                REQUIRE(captured_requests.size() == 2U);
                // The second request is send_join; its body is the event this server signed.
                auto const join_event = event_from_send_request(captured_requests[1]);
                require_membership_event_integrity(runtime, join_event, policy);
                auto const* join_object = std::get_if<merovingian::canonicaljson::Object>(&join_event.storage());
                REQUIRE(join_object != nullptr);
                auto const* origin = merovingian::tests::string_member(*join_object, "origin");
                REQUIRE(origin != nullptr);
                REQUIRE(*origin == local_server);
                auto const* timestamp = merovingian::tests::int_member(*join_object, "origin_server_ts");
                REQUIRE(timestamp != nullptr);
                REQUIRE(*timestamp == our_clock_ms);
                REQUIRE(merovingian::tests::object_member(*join_object, "event_id") == nullptr);
            }
        }
    }
}

// Security audit run-1 (rooms.room-version-resolution-divergent-fallbacks-create-without-room_version):
// a room's version is the one its m.room.create declares, and a create event with no room_version
// is room version 1 (client-server-api.md, m.room.create), which this server does not support (ADR-0076). The federated
// join took the version from the make_join response alone, so a resident server could seat a local
// user in a room whose create event says something else, which every component then resolved
// with a different default. The join is now refused, before anything is stored, unless the create
// event in the send_join state declares the make_join version.
SCENARIO("A federated join is refused when the room's create event does not declare the make_join version",
         "[security][homeserver][federation][join][integration][room-version]")
{
    GIVEN("a resident server whose make_join says room version 10")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "DEVICE2");
        REQUIRE(bob_login.ok);
        auto const bob = bob_reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", port, {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const joined_room = std::string{"!versions:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const make_join_event = std::string{R"({"type":"m.room.member","state_key":")"} + bob +
                                     R"(","room_id":")" + joined_room + R"(","sender":")" + bob +
                                     R"(","depth":3,"origin_server_ts":1000,)"
                                     R"("prev_events":[],"auth_events":[],)"
                                     R"("content":{"membership":"join"}})";
        // The resident server answers make_join with version 10. Only the create event inside its send_join
        // answer changes between the two WHEN blocks.
        auto const make_join_body = std::string{R"({"room_version":"10","event":)"} + make_join_event + "}";
        auto const power_levels_event = std::string{R"({"type":"m.room.power_levels","state_key":"","sender":")"} +
                                        creator + R"(","room_id":")" + joined_room +
                                        R"(","depth":2,"origin_server_ts":901,"prev_events":[],"auth_events":[],)"
                                        R"("content":{"users":{")" +
                                        creator + R"(":100}}})";

        // Builds a send_join answer whose state and auth chain hold a create event with the given content,
        // signed by the resident server, plus its power levels.
        auto const send_join_with_create_content = [&](std::string const& create_content) {
            auto const create_event = std::string{R"({"type":"m.room.create","state_key":"","sender":")"} + creator +
                                      R"(","room_id":")" + joined_room +
                                      R"(","depth":1,"origin_server_ts":900,"prev_events":[],"auth_events":[],)"
                                      R"("content":)" +
                                      create_content + "}";
            auto state_array = merovingian::canonicaljson::Array{};
            state_array.push_back(
                sign_test_event(create_event, policy, resident_server, resident_key_id, resident_key_seed));
            state_array.push_back(
                sign_test_event(power_levels_event, policy, resident_server, resident_key_id, resident_key_seed));
            auto auth_chain_array = merovingian::canonicaljson::Array{};
            auth_chain_array.push_back(
                sign_test_event(create_event, policy, resident_server, resident_key_id, resident_key_seed));
            auth_chain_array.push_back(
                sign_test_event(power_levels_event, policy, resident_server, resident_key_id, resident_key_seed));
            return std::string{R"({"state":)"} + canonicaljson_array_to_string(state_array) + R"(,"auth_chain":)" +
                   canonicaljson_array_to_string(auth_chain_array) + "}";
        };
        // Serves make_join then send_join from the mock resident server and joins bob through it.
        auto const join_through_resident = [&](std::string const& send_join_body) {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, json_http_response("200 OK", make_join_body),
                                    json_http_response("200 OK", send_join_body), captured_requests);
            }};
            auto result = merovingian::homeserver::join_room(runtime, bob_login.value, joined_room,
                                                             {std::string{resident_server}});
            server_thread.join();
            return result;
        };
        // Nothing of a refused room may be stored: no current state and no event.
        auto const room_is_stored = [&] {
            auto const lock = std::lock_guard{runtime.mutex};
            return std::ranges::any_of(runtime.database.persistent_store.state,
                                       [&](auto const& row) {
                                           return row.room_id == joined_room;
                                       }) ||
                   std::ranges::any_of(runtime.database.persistent_store.events, [&](auto const& row) {
                       return row.room_id == joined_room;
                   });
        };

        // No room_version means room version 1 (client-server-api.md, m.room.create), not 10.
        WHEN("the create event in its send_join state has no room_version (room version 1)")
        {
            auto const result =
                join_through_resident(send_join_with_create_content(R"({"creator":")" + creator + R"("})"));

            THEN("the join is refused and nothing of the room is stored")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE_FALSE(room_is_stored());
            }
        }

        // A resident server must not choose the rule set by naming one version in make_join and another
        // in the create event.
        WHEN("the create event declares room version 11 while make_join said 10")
        {
            auto const result = join_through_resident(
                send_join_with_create_content(R"({"room_version":"11","creator":")" + creator + R"("})"));

            THEN("the join is refused and nothing of the room is stored")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE_FALSE(room_is_stored());
            }
        }
    }
}

namespace
{

auto constexpr directory_server = "directory.example.org";

// The names discovery was asked for, from any thread.
class AskedNames final
{
public:
    auto add(std::string_view name) -> void
    {
        auto const lock = std::lock_guard{mutex_};
        names_.emplace(name);
    }

    [[nodiscard]] auto names() const -> std::set<std::string>
    {
        auto const lock = std::lock_guard{mutex_};
        return names_;
    }

private:
    mutable std::mutex mutex_{};
    std::set<std::string> names_{};
};

// Finds no server, and records which it was asked for. Each candidate of a join is asked for by its well-known file
// first, so those names are the candidates tried.
class RecordingDiscoveryNetwork final : public merovingian::federation::ServerDiscoveryNetwork
{
public:
    explicit RecordingDiscoveryNetwork(AskedNames& asked)
        : asked_{asked}
    {
    }

    [[nodiscard]] auto fetch_well_known(std::string_view server_name,
                                        std::uint32_t) -> merovingian::federation::WellKnownServerResult override
    {
        asked_.get().add(server_name);
        return {};
    }

    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        return {};
    }

    [[nodiscard]] auto lookup_addresses(std::string_view,
                                        std::uint16_t) -> merovingian::federation::ResolvedAddressSet override
    {
        return {false, {}, "not found"};
    }

private:
    std::reference_wrapper<AskedNames> asked_;
};

// `count` names of the length a real homeserver's has, each after a comma.
[[nodiscard]] auto real_length_names(std::size_t count) -> std::string
{
    auto names = std::string{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        auto const digits = std::to_string(index);
        names += R"(,"matrix-)" + std::string(6U - digits.size(), '0') + digits + R"(.community.example.net")";
    }
    return names;
}

// `count` names of 18 bytes, each after a comma: as many as a 1 MiB answer can hold of the shorter real ones.
[[nodiscard]] auto short_real_names(std::size_t count) -> std::string
{
    auto names = std::string{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        auto const digits = std::to_string(index);
        names += R"(,"m)" + std::string(5U - digits.size(), '0') + digits + R"(.example.net")";
    }
    return names;
}

[[nodiscard]] auto directory_answer(std::string const& room_id, std::string const& servers) -> std::string
{
    return R"({"room_id":")" + room_id + R"(","servers":[)" + servers + "]}";
}

} // namespace

// Spec: server-server-api.md, GET /_matrix/federation/v1/query/directory: "servers: ... an array of server names that
// are likely to hold the given room". The answer of another server is input: a join keeps no more valid names than it
// may try, before it does anything else with them, and reads no answer over 1 MiB (ADR-0915).
SCENARIO("A join by a remote alias uses only as much of the directory's server list as a join may try",
         "[homeserver][federation][join][join-by-alias][security][integration]")
{
    GIVEN("a logged-in user, a directory server and a resident server")
    {
        REQUIRE(sodium_init() >= 0);
        auto asked = AskedNames{};
        // The network the runtime started with. Its delivery thread keeps a reference to it, so it must outlive the
        // runtime.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& client_runtime = started.runtime;
        auto& runtime = client_runtime.homeserver;
        replaced_network =
            std::exchange(runtime.discovery_network, std::make_unique<RecordingDiscoveryNetwork>(asked));
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto directory = merovingian::net::TcpAcceptor{};
        REQUIRE(directory.bind("127.0.0.1", 0U).ok);
        auto resident = merovingian::net::TcpAcceptor{};
        REQUIRE(resident.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[directory_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", directory.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", resident.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };
        auto const room_id = std::string{"!aliased:"} + resident_server;
        auto const join_by_alias = [&](std::string const& answer) {
            auto const response = json_http_response("200 OK", answer);
            auto server = std::thread{[&] {
                merovingian::tests::tls_mock::run_one_shot_tls_server(directory, *tls_context.context, response);
            }};
            auto result =
                merovingian::homeserver::handle_client_server_request(
                    client_runtime,
                    {"POST", std::string{"/_matrix/client/v3/join/%23room%3A"} + directory_server, login.value, "{}"})
                    .response;
            server.join();
            return result;
        };

        WHEN("the answer lists thirty entries that are no server name, this server, the resident and thousands of "
             "others")
        {
            auto const creator = std::string{"@creator:"} + resident_server;
            auto const policy = *merovingian::rooms::find_room_version_policy("10");
            auto const chain = resident_room_chain(room_id, creator, policy);
            auto const make_join_event =
                naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + alice +
                                       R"(","room_id":")" + room_id + R"(","sender":")" + alice +
                                       R"(","depth":6,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                                       R"("content":{"membership":"join"}})",
                                   chain.member_auth());
            auto state = chain.events();
            state.push_back(sign_with_local_server_key(runtime, make_join_event, policy));
            auto const make_join_response =
                json_http_response("200 OK", R"({"room_version":"10","event":)" + make_join_event + "}");
            auto const send_join_response = json_http_response(
                "200 OK", R"({"state":)" + canonicaljson_array_to_string(state) + R"(,"auth_chain":)" +
                              canonicaljson_array_to_string(chain.events()) + "}");

            auto servers = std::string{"17"};
            // Entries that are no server name come first: they must not use up the places a join may try (ADR-0915).
            for (auto index = 0; index < 30; ++index)
            {
                servers += R"(,"no server name )" + std::to_string(index) + "\"";
            }
            servers += std::string{",\""} + local_server + "\"";
            servers += std::string{",\""} + resident_server + "\",\"" + resident_server + "\"";
            servers += GENERATE(real_length_names(5'000U), short_real_names(45'000U));
            auto const answer = directory_answer(room_id, servers);
            REQUIRE(answer.size() > 64U * 1024U);
            REQUIRE(answer.size() < merovingian::homeserver::max_remote_alias_answer_bytes);

            auto requests = std::vector<std::string>{};
            auto resident_thread = std::thread{[&] {
                run_resident_server(resident, *tls_context.context, make_join_response, send_join_response, requests);
            }};
            auto const joined = join_by_alias(answer);
            resident_thread.join();

            THEN("the user joins through the resident, and no more servers are tried than a join may try")
            {
                CAPTURE(joined.body);
                CHECK(joined.status == 200U);
                CHECK(joined.body.find(room_id) != std::string::npos);
                CHECK(requests.size() == 2U);
                auto const tried = asked.names();
                CHECK(tried.size() < runtime.federation.config.join_max_candidates);
                CHECK(std::ranges::none_of(tried, [](std::string const& name) {
                    return name.find(' ') != std::string::npos;
                }));
            }
        }

        WHEN("the answer is short but holds more values than any real one")
        {
            auto servers = std::string{R"("first.example.net")"};
            // Each zero is one value, so the list passes 65,536 values while the answer is still far below 1 MiB.
            for (auto index = 0U; index < 65'536U; ++index)
            {
                servers += ",0";
            }
            auto const answer = directory_answer(room_id, servers);
            REQUIRE(answer.size() < merovingian::homeserver::max_remote_alias_answer_bytes);
            auto const joined = join_by_alias(answer);

            THEN("the join is a bad gateway and none of the servers it lists is asked for")
            {
                CHECK(joined.status == 502U);
                CHECK(asked.names().empty());
            }
        }

        WHEN("the answer is longer than 1 MiB")
        {
            auto const answer = directory_answer(room_id, R"("first.example.net")" + real_length_names(40'000U));
            REQUIRE(answer.size() > merovingian::homeserver::max_remote_alias_answer_bytes);
            auto const joined = join_by_alias(answer);

            THEN("the join is a bad gateway and none of the servers it lists is asked for")
            {
                CHECK(joined.status == 502U);
                CHECK(asked.names().empty());
            }
        }

        WHEN("the answer's room ID has no sigil, another ID's sigil, or 256 bytes")
        {
            THEN("each is a bad gateway and none of the servers it lists is asked for")
            {
                for (auto const& bad : {std::string{}, std::string{"!"}, std::string{"aliased:resident.example.org"},
                                        std::string{"#aliased:resident.example.org"}, "!" + std::string(255U, 'r')})
                {
                    CAPTURE(bad);
                    auto const joined = join_by_alias(directory_answer(bad, R"("first.example.net")"));
                    CHECK(joined.status == 502U);
                    CHECK(joined.body.find("malformed room alias data") != std::string::npos);
                    CHECK(asked.names().empty());
                }
            }
        }

        WHEN("the answer's room ID has 255 bytes, or is a version 12 ID, which has no domain")
        {
            THEN("each is taken as it is")
            {
                for (auto const& good :
                     {"!" + std::string(254U, 'r'), std::string{"!31hneApxJ_1o-63DmFrpeqnkFfWppnzWso1JvH3ogLM"}})
                {
                    CAPTURE(good);
                    auto const response =
                        json_http_response("200 OK", directory_answer(good, R"("first.example.net")"));
                    auto server = std::thread{[&] {
                        merovingian::tests::tls_mock::run_one_shot_tls_server(directory, *tls_context.context,
                                                                              response);
                    }};
                    // The test takes the mutex itself, because the lookup expects a caller that holds it.
                    auto guard = merovingian::homeserver::RuntimeLock{runtime.mutex};
                    auto const alias = merovingian::homeserver::look_up_remote_alias(
                        runtime, guard, directory_server, std::string{"#room:"} + directory_server, 10U);
                    guard.unlock();
                    server.join();
                    CHECK(alias.failure.empty());
                    CHECK(alias.room_id == good);
                }
            }
        }

        WHEN("the lookup is made by a thread that holds the runtime mutex twice")
        {
            auto const response = json_http_response(
                "200 OK", directory_answer(room_id, R"("a.example.net","a.example.net","b.example.net")"));
            auto server = std::thread{[&] {
                merovingian::tests::tls_mock::run_one_shot_tls_server(directory, *tls_context.context, response);
            }};
            auto outer = merovingian::homeserver::RuntimeLock{runtime.mutex};
            auto inner = merovingian::homeserver::RuntimeLock{runtime.mutex};
            auto const alias = merovingian::homeserver::look_up_remote_alias(
                runtime, inner, directory_server, std::string{"#room:"} + directory_server, 10U);
            auto const held_after = runtime.mutex.held_by_current_thread();
            inner.unlock();
            outer.unlock();
            server.join();

            // look_up_remote_alias refuses to read an answer while its thread holds the mutex.
            THEN("the answer is read with the mutex released, which is held again afterwards")
            {
                CHECK(alias.failure.empty());
                CHECK(alias.room_id == room_id);
                CHECK(alias.servers == std::vector<std::string>{"a.example.net", "b.example.net"});
                CHECK(held_after);
                CHECK_FALSE(runtime.mutex.held_by_current_thread());
            }
        }
    }
}

// The server that creates a room chooses its ID, and "%" is allowed in it. The dispatcher hands the two events that close
// an upgraded room to the local router as a new target, which that router decodes again (ADR-0913).
SCENARIO("A room whose ID holds a percent sign is upgraded, and no other room is written to",
         "[homeserver][federation][join][room-upgrade][security][integration]")
{
    GIVEN("a user with the power to upgrade a room of another server whose ID is !up%67rade")
    {
        REQUIRE(sodium_init() >= 0);
        auto asked = AskedNames{};
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto started = merovingian::homeserver::start_client_server(registration_enabled_config());
        REQUIRE(started.started);
        auto& client_runtime = started.runtime;
        auto& runtime = client_runtime.homeserver;
        replaced_network =
            std::exchange(runtime.discovery_network, std::make_unique<RecordingDiscoveryNetwork>(asked));
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const alice = reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto resident = merovingian::net::TcpAcceptor{};
        REQUIRE(resident.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", resident.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };
        auto const room_id = std::string{"!up%67rade:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const chain = resident_room_chain(room_id, std::string{"@creator:"} + resident_server, policy, alice);
        auto const make_join_event = naming_auth_events(
            std::string{R"({"type":"m.room.member","state_key":")"} + alice + R"(","room_id":")" + room_id +
                R"(","sender":")" + alice +
                R"(","depth":6,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                R"("content":{"membership":"join"}})",
            chain.member_auth());
        auto state = chain.events();
        state.push_back(sign_with_local_server_key(runtime, make_join_event, policy));
        auto const make_join_response =
            json_http_response("200 OK", R"({"room_version":"10","event":)" + make_join_event + "}");
        auto const send_join_response =
            json_http_response("200 OK", R"({"state":)" + canonicaljson_array_to_string(state) + R"(,"auth_chain":)" +
                                             canonicaljson_array_to_string(chain.events()) + "}");
        auto requests = std::vector<std::string>{};
        auto resident_thread = std::thread{[&] {
            run_resident_server(resident, *tls_context.context, make_join_response, send_join_response, requests);
        }};
        auto const joined =
            merovingian::homeserver::join_room(runtime, login.value, room_id, {std::string{resident_server}});
        resident_thread.join();
        CAPTURE(joined.reason);
        REQUIRE(joined.ok);

        WHEN("the user upgrades it")
        {
            auto const upgraded = merovingian::homeserver::handle_client_server_request(
                client_runtime, {"POST",
                                 "/_matrix/client/v3/rooms/" +
                                     merovingian::core::percent_encode_path_component(room_id) + "/upgrade",
                                 login.value, R"({"new_version":"11"})"});

            THEN("the tombstone and the raised power levels are in that room")
            {
                CAPTURE(upgraded.response.body);
                CHECK(upgraded.response.status == 200U);
                auto const& store = runtime.database.persistent_store;
                auto const current = [&](std::string_view type) {
                    auto const row = std::ranges::find_if(store.state, [&](auto const& entry) {
                        return entry.room_id == room_id && entry.event_type == type && entry.state_key.empty();
                    });
                    auto const event = row == store.state.end() ? store.events.end() : store.events.find(row->event_id);
                    return event == store.events.end() ? std::string{} : std::string{event->json};
                };
                CHECK(current("m.room.tombstone").find("replacement_room") != std::string::npos);
                CHECK(current("m.room.power_levels").find(R"("events_default":50)") != std::string::npos);
            }
        }
    }
}

// A valid event of 64 KiB can hold about 32,000 values, and any member can put such events in a room's state. The room
// must stay joinable: a parse has no limit that events reach before they reach the size limits (ADR-0908).
SCENARIO("A room whose state holds many dense events can be joined over federation",
         "[homeserver][federation][join][integration][values]")
{
    GIVEN("a resident server whose send_join answer has 300 KiB, 1.2 MB or 20 MB of state")
    {
        REQUIRE(sodium_init() >= 0);
        auto const [dense_events, text_events] = GENERATE(table<std::size_t, std::size_t>({
            {5U,   0U },
            {19U,  0U },
            {250U, 65U},
        }));
        CAPTURE(dense_events, text_events);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "DEVICE2");
        REQUIRE(bob_login.ok);
        auto const bob = bob_reg.value;

        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls_context = merovingian::homeserver::make_tls_server_context(certificate.certificate_file,
                                                                            certificate.private_key_file);
        REQUIRE(tls_context.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution[resident_server] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };

        auto const room_id = std::string{"!dense:"} + resident_server;
        auto const creator = std::string{"@creator:"} + resident_server;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const chain = resident_room_chain(room_id, creator, policy);
        auto const make_join_event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + bob + R"(","room_id":")" +
                                   room_id + R"(","sender":")" + bob +
                                   R"(","depth":3,"prev_events":[],"auth_events":[],"content":{"membership":"join"}})",
                               chain.member_auth());
        // A dense event is some 64 KiB of `[0,0,...]`, about 32,000 values: as many as one valid event holds.
        auto zeros = std::string{"0"};
        for (auto index = 1U; index < 32000U; ++index)
        {
            zeros += ",0";
        }
        auto const dense_content = R"({"x":[)" + zeros + "]}";
        // A text event is as large and holds few values. It brings the third case to about 20 MB.
        auto const text_content = R"({"x":")" + std::string(64000U, 'a') + "\"}";
        auto state = chain.events();
        for (auto index = std::size_t{0U}; index < dense_events + text_events; ++index)
        {
            state.push_back(
                sign_test_event(std::string{R"({"type":"org.example.state","state_key":")"} + std::to_string(index) +
                                    R"(","sender":")" + creator + R"(","room_id":")" + room_id +
                                    R"(","depth":5,"origin_server_ts":901,"prev_events":[")" + chain.join_rules_id +
                                    R"("],"auth_events":[")" + chain.create_id + R"(",")" + chain.creator_join_id +
                                    R"(",")" + chain.power_levels_id + R"("],"content":)" +
                                    (index < dense_events ? dense_content : text_content) + "}",
                                policy, resident_server, resident_key_id, resident_key_seed));
        }
        auto const make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + make_join_event + "}");
        auto const send_join_response =
            json_http_response("200 OK", std::string{R"({"state":)"} + canonicaljson_array_to_string(state) +
                                             R"(,"auth_chain":)" + canonicaljson_array_to_string(chain.events()) + "}");

        WHEN("a local user joins the room")
        {
            auto captured_requests = std::vector<std::string>{};
            auto server_thread = std::thread{[&]() {
                run_resident_server(acceptor, *tls_context.context, make_join_response, send_join_response,
                                    captured_requests);
            }};
            auto const result =
                merovingian::homeserver::join_room(runtime, bob_login.value, room_id, {std::string{resident_server}});
            server_thread.join();

            THEN("the join succeeds with the whole state")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                // A join may succeed and leave events out, so the stored state is counted.
                auto const lock = std::lock_guard{runtime.mutex};
                auto const stored =
                    std::ranges::count_if(runtime.database.persistent_store.state, [&](auto const& row) {
                        return row.room_id == room_id && row.event_type == "org.example.state";
                    });
                REQUIRE(static_cast<std::size_t>(stored) == dense_events + text_events);
            }
        }
    }
}

namespace
{

// A runtime with one logged-in local user, and the certificate every resident below serves with.
class BoundedJoinFixture final
{
public:
    BoundedJoinFixture()
    {
        REQUIRE(sodium_init() >= 0);
        REQUIRE(m_started.started);
        auto const reg = merovingian::homeserver::register_local_user(m_started.runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        m_alice = reg.value;
        auto const login =
            merovingian::homeserver::login_local_user(m_started.runtime, m_alice, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        m_token = login.value;
        merovingian::homeserver::wire_federation_callbacks(m_started.runtime);
        m_started.runtime.federation.remote_key_resolver =
            [](std::string_view server_name,
               std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != resident_server || key_id != resident_key_id)
            {
                return std::nullopt;
            }
            return resident_remote_runtime();
        };
    }

    [[nodiscard]] auto started() -> merovingian::homeserver::RuntimeStartResult&
    {
        return m_started;
    }

    [[nodiscard]] auto alice() const -> std::string const&
    {
        return m_alice;
    }

    [[nodiscard]] auto token() const -> std::string const&
    {
        return m_token;
    }

    [[nodiscard]] auto certificate() const -> merovingian::tests::tls_mock::TlsTestCertificate const&
    {
        return m_certificate;
    }

private:
    merovingian::homeserver::RuntimeStartResult m_started{
        merovingian::homeserver::start_runtime(registration_enabled_config())};
    std::string m_alice{};
    std::string m_token{};
    merovingian::tests::tls_mock::TlsTestCertificate m_certificate{
        merovingian::tests::tls_mock::write_test_tls_certificate()};
};

// One resident listening on its own port, reached as `host`, for a room it answers make_join and send_join for.
class BoundedJoinResident final
{
public:
    BoundedJoinResident(BoundedJoinFixture& fixture, std::string const& host, std::string const& localpart,
                        merovingian::canonicaljson::Array const& more_state = {})
        : m_room_id{"!" + localpart + ":" + resident_server}
        , m_chain{resident_room_chain(m_room_id, std::string{"@creator:"} + resident_server,
                                      *merovingian::rooms::find_room_version_policy("10"))}
        , m_tls_context{merovingian::tests::require_value(
              merovingian::homeserver::make_tls_server_context(fixture.certificate().certificate_file,
                                                               fixture.certificate().private_key_file)
                  .context)}
    {
        REQUIRE(m_acceptor.bind("127.0.0.1", 0U).ok);
        fixture.started().runtime.test_forced_outbound_resolution[host] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", m_acceptor.bound_port(), {"127.0.0.1"}, fixture.certificate().certificate_pem};
        auto const event =
            naming_auth_events(std::string{R"({"type":"m.room.member","state_key":")"} + fixture.alice() +
                                   R"(","room_id":")" + m_room_id + R"(","sender":")" + fixture.alice() +
                                   R"(","depth":6,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               m_chain.member_auth());
        m_make_join_response =
            json_http_response("200 OK", std::string{R"({"room_version":"10","event":)"} + event + "}");
        auto state = m_chain.events();
        state.insert(state.end(), more_state.begin(), more_state.end());
        m_send_join_response = json_http_response(
            "200 OK", std::string{R"({"state":)"} + canonicaljson_array_to_string(state) + R"(,"auth_chain":[]})");
    }

    auto serve(std::function<void(std::string const&)> const& before_send = {}) -> void
    {
        run_resident_server(m_acceptor, m_tls_context, m_make_join_response, m_send_join_response, m_requests,
                            before_send);
    }

    [[nodiscard]] auto room_id() const -> std::string const&
    {
        return m_room_id;
    }

    [[nodiscard]] auto chain() const -> ResidentRoomChain const&
    {
        return m_chain;
    }

    [[nodiscard]] auto chain() -> ResidentRoomChain&
    {
        return m_chain;
    }

    [[nodiscard]] auto tls_context() -> merovingian::homeserver::TlsServerContext&
    {
        return m_tls_context;
    }

    [[nodiscard]] auto acceptor() -> merovingian::net::TcpAcceptor&
    {
        return m_acceptor;
    }

    [[nodiscard]] auto make_join_response() -> std::string&
    {
        return m_make_join_response;
    }

    [[nodiscard]] auto send_join_response() -> std::string&
    {
        return m_send_join_response;
    }

    [[nodiscard]] auto requests() -> std::vector<std::string>&
    {
        return m_requests;
    }

private:
    std::string m_room_id;
    ResidentRoomChain m_chain;
    merovingian::homeserver::TlsServerContext m_tls_context;
    merovingian::net::TcpAcceptor m_acceptor{};
    std::string m_make_join_response{};
    std::string m_send_join_response{};
    std::vector<std::string> m_requests{};
};

// Whether every client-outbound slot came back while the caller, a part of a join, was still running. The last
// make_join worker may take a moment to end, so this looks for a while before it says that the slot is held.
[[nodiscard]] auto slot_came_back(merovingian::homeserver::HomeserverRuntime const& runtime) -> bool
{
    for (auto look = 0; look < 100; ++look)
    {
        if (runtime.client_outbound_budget->active() == 0U)
        {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return false;
}

// Waits for every make_join worker a join has left behind.
auto finish_background_workers(merovingian::homeserver::HomeserverRuntime& runtime) -> void
{
    auto workers = std::vector<std::future<void>>{};
    {
        auto const lock = std::lock_guard{runtime.orphan_futures_mutex_};
        workers.swap(runtime.orphan_futures_);
    }
    for (auto& worker : workers)
    {
        worker.get();
    }
}

} // namespace

// M-12 (ADR-0927). The slot of a federated join used to go back after make_join, so neither the per-client nor the
// global limit counted a join whose resident was slow to answer send_join: 8 of 8 joins of one client held a request
// thread at once with a limit of 3.
SCENARIO("Joins that wait for send_join count against their client's and their account's outbound limit",
         "[homeserver][federation][join][membership-exchange-slot][m12][adr-0927][integration][security]")
{
    GIVEN("eight rooms whose residents answer make_join and hold back send_join")
    {
        // An account that comes from another address each time is limited as one that does not.
        auto const same_address = GENERATE(true, false);
        auto const address = [same_address](std::size_t index) {
            return "203.0.113." + std::to_string(same_address ? 7U : index + 7U);
        };
        auto constexpr joins = std::size_t{8U};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto const cap = std::size_t{runtime.client_outbound_proxy_policy.per_client_cap};
        REQUIRE(cap < joins);
        auto const bob = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(bob.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob.value, "CorrectHorse7!", "DEVICE2");
        REQUIRE(bob_login.ok);
        auto const host = [](std::size_t index) {
            return "r" + std::to_string(index) + ".example.org";
        };
        auto residents = std::vector<std::unique_ptr<BoundedJoinResident>>{};
        for (auto index = std::size_t{0U}; index < joins; ++index)
        {
            residents.push_back(
                std::make_unique<BoundedJoinResident>(fixture, host(index), "bounded" + std::to_string(index)));
        }
        auto closed = merovingian::net::TcpAcceptor{};
        REQUIRE(closed.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution["unreachable.example.org"] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", closed.bound_port(), {"127.0.0.1"}, fixture.certificate().certificate_pem};
        closed.close();

        WHEN("one account joins them one after another without waiting for the answers")
        {
            auto mutex = std::mutex{};
            auto changed = std::condition_variable{};
            auto released = false;
            auto waiting_in_send_join = std::size_t{0U};
            auto returned = std::size_t{0U};
            auto results = std::vector<merovingian::homeserver::OperationResult>(joins);
            auto held_while_stalled = std::uint32_t{0U};
            auto of_another_account = merovingian::homeserver::OperationResult{};
            {
                auto threads = merovingian::tests::JoiningThreads{};
                for (auto index = std::size_t{0U}; index < joins; ++index)
                {
                    threads.emplace_back([&, index] {
                        residents[index]->serve([&](std::string const&) {
                            auto lock = std::unique_lock{mutex};
                            ++waiting_in_send_join;
                            changed.notify_all();
                            changed.wait(lock, [&] {
                                return released;
                            });
                        });
                    });
                    threads.emplace_back([&, index] {
                        auto result =
                            merovingian::homeserver::join_room(runtime, fixture.token(), residents[index]->room_id(),
                                                               {host(index)}, nullptr, address(index));
                        auto const lock = std::lock_guard{mutex};
                        results[index] = std::move(result);
                        ++returned;
                        changed.notify_all();
                    });
                    // Each join waits in send_join or has returned before the next starts: the first `cap` get through.
                    auto lock = std::unique_lock{mutex};
                    changed.wait(lock, [&] {
                        return waiting_in_send_join + returned == index + 1U;
                    });
                }
                held_while_stalled = runtime.client_outbound_budget->active();
                // A server that cannot be reached: 502 with a slot, 429 without one.
                of_another_account =
                    merovingian::homeserver::join_room(runtime, bob_login.value, "!other:unreachable.example.org",
                                                       {"unreachable.example.org"}, nullptr, "198.51.100.9");
                auto const lock = std::lock_guard{mutex};
                released = true;
                changed.notify_all();
            }
            finish_background_workers(runtime);

            THEN("only as many as the limit allows reach send_join, the others are answered 429, and all slots return")
            {
                CAPTURE(same_address);
                CHECK(waiting_in_send_join == cap);
                CHECK(held_while_stalled == cap);
                for (auto index = std::size_t{0U}; index < joins; ++index)
                {
                    CAPTURE(index, results[index].reason);
                    CHECK(results[index].ok == (index < cap));
                    CHECK(results[index].status == (index < cap ? 200U : 429U));
                }
                CHECK(of_another_account.status == 502U);
                CHECK(runtime.client_outbound_budget->active() == 0U);
                CHECK(runtime.membership_exchange_budget->active() == 0U);
            }
        }
    }
}

SCENARIO("A federated join holds its outbound slot until it returns, whatever it is doing",
         "[homeserver][federation][join][membership-exchange-slot][m12][adr-0927][integration][security]")
{
    GIVEN("a resident whose answer needs its key fetched")
    {
        auto const outcome = GENERATE(as<std::string>{}, "joins", "the key fetch throws");
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident = BoundedJoinResident{fixture, resident_server, "held"};
        auto key_fetches = std::atomic<std::size_t>{0U};
        auto released_early = std::atomic<bool>{false};
        runtime.federation.remote_key_resolver =
            [&](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++key_fetches;
            if (slot_came_back(runtime))
            {
                released_early = true;
            }
            if (outcome != "joins")
            {
                throw std::runtime_error{"key fetch failed"};
            }
            return resident_remote_runtime();
        };

        WHEN("a client joins")
        {
            auto ok = false;
            auto threw = false;
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve();
                });
                try
                {
                    ok = merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(),
                                                            {resident_server})
                             .ok;
                }
                catch (std::runtime_error const&)
                {
                    threw = true;
                }
            }
            finish_background_workers(runtime);

            THEN("the slot is held while the keys are fetched and is free afterwards")
            {
                CAPTURE(outcome);
                CHECK(key_fetches > 0U);
                CHECK_FALSE(released_early);
                CHECK(ok == (outcome == "joins"));
                CHECK(threw == (outcome != "joins"));
                CHECK(runtime.client_outbound_budget->active() == 0U);
            }
        }
    }
}

// The keys of a send_join answer are fetched from the servers its events name, a few at a time. The time given to that
// was only looked at while a fetch waited for a slot, which one join's never do, so an answer naming many slow servers
// held the join for as long as the list was (ADR-0927).
SCENARIO("A join stops fetching signing keys when the time for the whole exchange is over",
         "[homeserver][federation][join][m12][adr-0927][integration][security]")
{
    GIVEN("a room with members on thirty servers that are slow to fail, and a join with a short time limit")
    {
        auto constexpr slow_servers = std::size_t{30U};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.join_race_deadline_seconds = 2U;
        runtime.federation.config.join_timeout_seconds = 2U;
        runtime.federation.config.join_state_key_parallelism = 1U;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto members = merovingian::canonicaljson::Array{};
        for (auto index = std::size_t{0U}; index < slow_servers; ++index)
        {
            auto const server = "slow" + std::to_string(index) + ".example.org";
            auto const member = "@member:" + server;
            members.push_back(
                sign_test_event(std::string{R"({"type":"m.room.member","state_key":")"} + member +
                                    R"(","room_id":"!slowkeys:resident.example.org","sender":")" + member +
                                    R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[],)"
                                    R"("content":{"membership":"join"}})",
                                policy, server, resident_key_id, resident_key_seed));
        }
        auto resident = BoundedJoinResident{fixture, resident_server, "slowkeys", members};
        auto slow_fetches = std::atomic<std::size_t>{0U};
        runtime.federation.remote_key_resolver =
            [&](std::string_view server_name,
                std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name == resident_server)
            {
                return resident_remote_runtime();
            }
            ++slow_fetches;
            // Thirty of these are twice the six seconds the exchange may take.
            std::this_thread::sleep_for(std::chrono::milliseconds{400});
            return std::nullopt;
        };

        WHEN("a client joins")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve();
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("the join succeeds with what was verified, and no key was asked for after the time was up")
            {
                CAPTURE(result.reason);
                CHECK(result.ok);
                CHECK(slow_fetches > 0U);
                CHECK(slow_fetches < slow_servers);
            }
        }
    }
}

// ADR-0927. The keys used to be asked for in the order of the answer, so the servers of thirty members listed before
// the room's create event could use up the time, and the room could not be joined however often it was tried.
SCENARIO("The keys a join depends on are asked for before any other key of the answer",
         "[homeserver][federation][join][m12][adr-0927][integration][security]")
{
    GIVEN("an answer that lists members on thirty slow servers first, and what the join depends on after them")
    {
        auto constexpr slow_servers = std::size_t{30U};
        auto const resident_key_known = GENERATE(true, false);
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.join_race_deadline_seconds = 2U;
        runtime.federation.config.join_timeout_seconds = 2U;
        runtime.federation.config.join_state_key_parallelism = 1U;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto state = merovingian::canonicaljson::Array{};
        for (auto index = std::size_t{0U}; index < slow_servers; ++index)
        {
            auto const server = "slow" + std::to_string(index) + ".example.org";
            auto const member = "@member:" + server;
            state.push_back(
                sign_test_event(std::string{R"({"type":"m.room.member","state_key":")"} + member +
                                    R"(","room_id":"!order:resident.example.org","sender":")" + member +
                                    R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[],)"
                                    R"("content":{"membership":"join"}})",
                                policy, server, resident_key_id, resident_key_seed));
        }
        auto resident = BoundedJoinResident{fixture, resident_server, "order"};
        auto const chain = resident.chain().events();
        state.insert(state.end(), chain.begin(), chain.end());
        resident.send_join_response() =
            json_http_response("200 OK", std::string{R"({"state":)"} + canonicaljson_array_to_string(state) +
                                             R"(,"auth_chain":)" + canonicaljson_array_to_string(chain) + "}");
        // One key at a time, so nothing writes this twice at once.
        auto asked = std::vector<std::string>{};
        runtime.federation.remote_key_resolver =
            [&](std::string_view server_name,
                std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            asked.emplace_back(server_name);
            if (server_name == resident_server)
            {
                return resident_key_known ? std::optional{resident_remote_runtime()} : std::nullopt;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds{300});
            return std::nullopt;
        };

        WHEN("a client joins")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve();
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("the resident's key is asked for first, and the join succeeds exactly if there is one")
            {
                CAPTURE(resident_key_known, result.reason);
                REQUIRE_FALSE(asked.empty());
                CHECK(asked.front() == resident_server);
                CHECK(std::ranges::count(asked, std::string{resident_server}) == 1);
                CHECK(result.ok == resident_key_known);
                CHECK(result.status == (resident_key_known ? 200U : 502U));
            }
        }
    }
}

// ADR-0927. The settings of a room are often set by an admin of another server than its creator. Asked for with the
// members, their keys were not reached: the join succeeded and the room was stored as not encrypted and without its
// ACL.
SCENARIO("A room's settings are kept when the servers of its members are slow",
         "[homeserver][federation][join][m12][adr-0927][integration][security]")
{
    GIVEN("thirty slow members, then settings by an admin whose own join a third server had to authorise")
    {
        auto constexpr slow_servers = std::size_t{30U};
        auto const settings_server = std::string{"second.example.org"};
        auto const authorising_server = std::string{"third.example.org"};
        auto const call_server = std::string{"call.example.org"};
        auto const admin = "@admin:" + settings_server;
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.join_race_deadline_seconds = 2U;
        runtime.federation.config.join_timeout_seconds = 2U;
        runtime.federation.config.join_state_key_parallelism = 1U;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto resident = BoundedJoinResident{fixture, resident_server, "settings"};
        resident.chain() =
            resident_room_chain(resident.room_id(), std::string{"@creator:"} + resident_server, policy, admin);
        auto const event = [&](std::string const& server, std::string const& type, std::string const& state_key,
                               std::string const& sender, std::string const& auth, std::string const& content) {
            return sign_test_event(R"({"type":")" + type + R"(","state_key":")" + state_key + R"(","room_id":")" +
                                       resident.room_id() + R"(","sender":")" + sender +
                                       R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[)" + auth +
                                       R"(],"content":)" + content + "}",
                                   policy, server, resident_key_id, resident_key_seed);
        };
        auto const member = [&](std::string const& user, std::string const& server) {
            return event(server, "m.room.member", user, user, resident.chain().member_auth(),
                         R"({"membership":"join"})");
        };
        auto state = merovingian::canonicaljson::Array{};
        for (auto index = std::size_t{0U}; index < slow_servers; ++index)
        {
            auto const server = "slow" + std::to_string(index) + ".example.org";
            state.push_back(member("@member:" + server, server));
        }
        state.push_back(event(call_server, "org.matrix.msc3401.call.member", "@member:" + call_server,
                              "@member:" + call_server, resident.chain().member_auth(), "{}"));
        // The first event to name the settings' key is a member's, which on its own could wait.
        state.push_back(member("@member:" + settings_server, settings_server));
        auto const room_chain = resident.chain().events();
        state.insert(state.end(), room_chain.begin(), room_chain.end());
        auto const admin_join =
            event(settings_server, "m.room.member", admin, admin, resident.chain().member_auth(),
                  R"({"membership":"join","join_authorised_via_users_server":"@m:)" + authorising_server + "\"}");
        auto const co_signed = sign_test_event(merovingian::canonicaljson::serialize_canonical(admin_join).output,
                                               policy, authorising_server, resident_key_id, resident_key_seed);
        auto const admin_auth = "\"" + resident.chain().create_id + "\",\"" + resident.chain().power_levels_id +
                                "\",\"" + reference_event_id(co_signed, policy) + "\"";
        state.push_back(co_signed);
        state.push_back(event(settings_server, "m.room.encryption", "", admin, admin_auth,
                              R"({"algorithm":"m.megolm.v1.aes-sha2"})"));
        state.push_back(event(settings_server, "m.room.server_acl", "", admin, admin_auth,
                              R"({"allow":["*"],"deny":["evil.example.org"]})"));
        // An event of a reference-hash room version carries no event_id, so this one is dropped unread.
        auto const malformed = sign_test_event(
            R"({"type":"m.room.member","state_key":"@m:malformed.example.org","sender":"@m:malformed.example.org",)"
            R"("event_id":"$x","room_id":")" +
                resident.room_id() +
                R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[],"content":{}})",
            policy, "malformed.example.org", resident_key_id, resident_key_seed);
        // Named by a setting, so its key would be among the first if it were not dropped.
        state.push_back(event(settings_server, "m.room.topic", "", admin,
                              admin_auth + ",\"" + reference_event_id(malformed, policy) + "\"", R"({"topic":"x"})"));
        resident.send_join_response() =
            json_http_response("200 OK", R"({"state":)" + canonicaljson_array_to_string(state) + R"(,"auth_chain":)" +
                                             canonicaljson_array_to_string({malformed}) + "}");
        auto const join_event =
            naming_auth_events(R"({"type":"m.room.member","state_key":")" + fixture.alice() + R"(","room_id":")" +
                                   resident.room_id() + R"(","sender":")" + fixture.alice() +
                                   R"(","depth":6,"origin_server_ts":1000,"prev_events":[],"auth_events":[],)"
                                   R"("content":{"membership":"join"}})",
                               resident.chain().member_auth());
        resident.make_join_response() =
            json_http_response("200 OK", R"({"room_version":"10","event":)" + join_event + "}");
        // One key at a time, so nothing writes this twice at once.
        auto asked = std::vector<std::string>{};
        runtime.federation.remote_key_resolver =
            [&](std::string_view server_name,
                std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            asked.emplace_back(server_name);
            if (server_name.starts_with("slow"))
            {
                std::this_thread::sleep_for(std::chrono::milliseconds{300});
            }
            auto remote = resident_remote_runtime();
            remote.server_name = std::string{server_name};
            remote.signing_key.server_name = remote.server_name;
            remote.discovery.server_name = remote.server_name;
            return remote;
        };

        WHEN("a client joins")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve();
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("the keys of the join and of the settings that protect the room come before other state and members")
            {
                CAPTURE(result.reason);
                CHECK(result.ok);
                REQUIRE(asked.size() > 4U);
                CHECK(asked.size() < 4U + slow_servers);
                CHECK(std::vector(asked.begin(), asked.begin() + 5) ==
                      std::vector<std::string>{settings_server, std::string{resident_server}, authorising_server,
                                               call_server, "slow0.example.org"});
                CHECK(std::ranges::count(asked, std::string{"malformed.example.org"}) == 0);
            }

            THEN("the room is stored with its encryption and its ACL")
            {
                auto const& store = runtime.database.persistent_store;
                CHECK(merovingian::database::find_current_state_event_id(store, resident.room_id(), "m.room.encryption",
                                                                         "")
                          .has_value());
                CHECK(merovingian::database::find_current_state_event_id(store, resident.room_id(), "m.room.server_acl",
                                                                         "")
                          .has_value());
            }
        }
    }
}

// ADR-0942. The join was answered 200 and the room stored without the setting: apps took it for an unencrypted one and
// sent plain text, and a server that the ACL denies was accepted.
SCENARIO("A join is refused while a setting that protects the room cannot be verified",
         "[homeserver][federation][join][adr-0942][integration][security]")
{
    GIVEN("a room with a setting by an admin of another server")
    {
        auto const [type, content] = GENERATE(table<std::string, std::string>({
            {"m.room.encryption",         R"({"algorithm":"m.megolm.v1.aes-sha2"})"       },
            {"m.room.server_acl",         R"({"allow":["*"],"deny":["evil.example.org"]})"},
            {"m.room.history_visibility", R"({"history_visibility":"joined"})"            },
            {"m.room.topic",              R"({"topic":"x"})"                              },
        }));
        // The topic protects nothing. It is the control: its loss must not stop the join (ADR-0942).
        auto const protects = type != "m.room.topic";
        auto const settings_server = std::string{"second.example.org"};
        auto const admin = "@admin:" + settings_server;
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto resident = BoundedJoinResident{fixture, resident_server, "protected"};
        resident.chain() =
            resident_room_chain(resident.room_id(), std::string{"@creator:"} + resident_server, policy, admin);
        auto const event = [&](std::string const& event_type, std::string const& state_key, std::string const& auth,
                               std::string const& event_content) {
            return sign_test_event(R"({"type":")" + event_type + R"(","state_key":")" + state_key + R"(","room_id":")" +
                                       resident.room_id() + R"(","sender":")" + admin +
                                       R"(","depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[)" + auth +
                                       R"(],"content":)" + event_content + "}",
                                   policy, settings_server, resident_key_id, resident_key_seed);
        };
        auto const admin_join =
            event("m.room.member", admin, resident.chain().member_auth(), R"({"membership":"join"})");
        // Without the admin's join among its auth_events the setting is signed but not allowed.
        auto const setting = [&](bool allowed) {
            return event(type, "",
                         "\"" + resident.chain().create_id + "\",\"" + resident.chain().power_levels_id + "\"" +
                             (allowed ? ",\"" + reference_event_id(admin_join, policy) + "\"" : std::string{}),
                         content);
        };
        auto const answer_with = [&](merovingian::canonicaljson::Value const& set) {
            auto state = resident.chain().events();
            state.push_back(admin_join);
            state.push_back(set);
            resident.send_join_response() = json_http_response(
                "200 OK", R"({"state":)" + canonicaljson_array_to_string(state) + R"(,"auth_chain":[]})");
        };
        resident.make_join_response() = json_http_response(
            "200 OK",
            R"({"room_version":"10","event":)" +
                naming_auth_events(R"({"type":"m.room.member","state_key":")" + fixture.alice() + R"(","room_id":")" +
                                       resident.room_id() + R"(","sender":")" + fixture.alice() +
                                       R"(","depth":6,"origin_server_ts":1000,"prev_events":[],)"
                                       R"("auth_events":[],"content":{"membership":"join"}})",
                                   resident.chain().member_auth()) +
                "}");
        auto settings_key_known = false;
        // Every other server's key is the resident's test key. Only the second server can be made to give none.
        runtime.federation.remote_key_resolver =
            [&](std::string_view server_name,
                std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name == settings_server && !settings_key_known)
            {
                return std::nullopt;
            }
            auto remote = resident_remote_runtime();
            remote.server_name = std::string{server_name};
            remote.signing_key.server_name = remote.server_name;
            remote.discovery.server_name = remote.server_name;
            return remote;
        };
        auto const join = [&] {
            auto server = merovingian::tests::JoiningThreads{};
            server.emplace_back([&] {
                resident.serve();
            });
            return merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
        };
        auto const& store = runtime.database.persistent_store;
        auto const stored = [&](std::string_view event_type, std::string_view state_key) {
            return merovingian::database::find_current_state_event_id(store, resident.room_id(), event_type, state_key)
                .has_value();
        };

        WHEN("the admin's server gives no key")
        {
            answer_with(setting(true));
            auto const result = join();

            THEN("the join is refused exactly if the setting protects the room, and then nothing is stored")
            {
                CAPTURE(type, result.reason);
                CHECK(result.ok != protects);
                CHECK(result.status == (protects ? 502U : 200U));
                CHECK((result.reason.find(type) != std::string::npos) == protects);
                CHECK(stored("m.room.create", "") != protects);
                CHECK_FALSE(stored(type, ""));
            }

            AND_WHEN("the client tries again when it does")
            {
                settings_key_known = true;
                // The failed fetch is remembered for a while, so forget it for the second join to ask again.
                runtime.federation.key_resolution_failures.clear();
                auto const second = protects ? join() : result;

                THEN("the join succeeds, and a setting that protects the room is there")
                {
                    CAPTURE(type, second.reason);
                    CHECK(second.ok);
                    CHECK(stored(type, "") == protects);
                    CHECK(stored("m.room.member", fixture.alice()));
                }
            }
        }

        WHEN("the setting is signed, but the room's rules do not allow it")
        {
            settings_key_known = true;
            answer_with(setting(false));
            auto const result = join();

            THEN("the join is refused exactly if the setting protects the room")
            {
                CAPTURE(type, result.reason);
                CHECK(result.ok != protects);
                CHECK_FALSE(stored(type, ""));
            }
        }
    }
}

namespace
{

// Server discovery that fails in a way no caller expects.
class ThrowingDiscoveryNetwork final : public merovingian::federation::ServerDiscoveryNetwork
{
public:
    [[nodiscard]] auto fetch_well_known(std::string_view, std::uint32_t)
        -> merovingian::federation::WellKnownServerResult override
    {
        throw std::runtime_error{"discovery"};
    }
    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        throw std::runtime_error{"discovery"};
    }
    [[nodiscard]] auto lookup_addresses(std::string_view, std::uint16_t)
        -> merovingian::federation::ResolvedAddressSet override
    {
        throw std::runtime_error{"discovery"};
    }
};

} // namespace

// ADR-0927. Limited by account as well, a user whose three joins wait for slow residents could neither leave a room nor
// reject an invite until one of them ended, up to seven minutes later.
SCENARIO("A user leaves rooms and rejects invites while stalled joins hold every slot of the user",
         "[homeserver][federation][join][leave][membership-exchange-slot][m12][adr-0927][integration][security]")
{
    GIVEN("a user with as many stalled joins as allowed, a joined room and an invite, both of other servers")
    {
        // Outlives the runtime, which may refer to it.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto const joins = std::size_t{runtime.client_outbound_proxy_policy.per_client_cap};
        auto const joining_address = std::string{"203.0.113.7"};
        auto const leaving_address = GENERATE(as<std::string>{}, "203.0.113.7", "198.51.100.9");
        auto residents = std::vector<std::unique_ptr<BoundedJoinResident>>{};
        for (auto index = std::size_t{0U}; index < joins; ++index)
        {
            residents.push_back(std::make_unique<BoundedJoinResident>(
                fixture, "r" + std::to_string(index) + ".example.org", "leaving" + std::to_string(index)));
        }
        auto const forced_to = [&](merovingian::net::TcpAcceptor const& acceptor) {
            return merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, fixture.certificate().certificate_pem};
        };
        // Accepts the connection and never answers.
        auto silent = merovingian::net::TcpAcceptor{};
        REQUIRE(silent.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution["silent.example.org"] = forced_to(silent);
        // Refuses the connection, so an exchange that was admitted ends with 502 and one that was not with 429.
        auto closed = merovingian::net::TcpAcceptor{};
        REQUIRE(closed.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution["closed.example.org"] = forced_to(closed);
        closed.close();
        replaced_network = std::exchange(runtime.discovery_network, std::make_unique<ThrowingDiscoveryNetwork>());
        runtime.cached_discovery.reset();
        auto stream = std::uint64_t{5U};
        auto const member_of = [&](std::string const& room, std::string const& membership) {
            REQUIRE(merovingian::database::store_membership(runtime.database.persistent_store,
                                                            {room, fixture.alice(), membership, stream++}) ==
                    merovingian::database::MembershipStoreResult::stored);
        };
        member_of("!joined:closed.example.org", "join");
        member_of("!invited:closed.example.org", "invite");
        member_of("!joined:silent.example.org", "join");
        member_of("!joined:throwing.example.org", "join");

        WHEN("the user leaves the one and rejects the other")
        {
            auto mutex = std::mutex{};
            auto changed = std::condition_variable{};
            auto released = false;
            auto stalled = std::size_t{0U};
            auto const leave = [&](std::string const& room) {
                return merovingian::homeserver::leave_room(runtime, fixture.token(), room, leaving_address);
            };
            auto left = merovingian::homeserver::OperationResult{};
            auto rejected = merovingian::homeserver::OperationResult{};
            auto held_after_each = std::vector<std::uint32_t>{};
            auto threw = false;
            auto of_stalled_leave = std::uint32_t{0U};
            auto during_stalled_leave = merovingian::homeserver::OperationResult{};
            auto after_stalled_leave = merovingian::homeserver::OperationResult{};
            {
                auto threads = merovingian::tests::JoiningThreads{};
                for (auto index = std::size_t{0U}; index < joins; ++index)
                {
                    threads.emplace_back([&, index] {
                        residents[index]->serve([&](std::string const&) {
                            auto lock = std::unique_lock{mutex};
                            ++stalled;
                            changed.notify_all();
                            changed.wait(lock, [&] {
                                return released;
                            });
                        });
                    });
                    threads.emplace_back([&, index] {
                        std::ignore = merovingian::homeserver::join_room(
                            runtime, fixture.token(), residents[index]->room_id(),
                            {"r" + std::to_string(index) + ".example.org"}, nullptr, joining_address);
                    });
                    auto lock = std::unique_lock{mutex};
                    changed.wait(lock, [&] {
                        return stalled == index + 1U;
                    });
                }
                auto const reserved = [&] {
                    return runtime.leave_reserve_budget->active();
                };
                left = leave("!joined:closed.example.org");
                held_after_each.push_back(reserved());
                rejected = leave("!invited:closed.example.org");
                held_after_each.push_back(reserved());
                try
                {
                    std::ignore = leave("!joined:throwing.example.org");
                }
                catch (std::runtime_error const&)
                {
                    threw = true;
                }
                held_after_each.push_back(reserved());
                {
                    auto stalled_leave = merovingian::tests::JoiningThreads{};
                    stalled_leave.emplace_back([&] {
                        std::ignore = leave("!joined:silent.example.org");
                    });
                    auto called = pollfd{silent.fd(), POLLIN, 0};
                    std::ignore = ::poll(&called, 1, 30'000);
                    of_stalled_leave = runtime.leave_reserve_budget->active(fixture.alice());
                    during_stalled_leave = leave("!joined:closed.example.org");
                    silent.close();
                }
                held_after_each.push_back(reserved());
                after_stalled_leave = leave("!joined:closed.example.org");
                held_after_each.push_back(reserved());
                auto const lock = std::lock_guard{mutex};
                released = true;
                changed.notify_all();
            }
            finish_background_workers(runtime);

            THEN("both are tried, one at a time, and the reserve is free after each, however it ended")
            {
                CAPTURE(leaving_address, left.reason, rejected.reason, during_stalled_leave.reason);
                CHECK(left.status == 502U);
                CHECK(rejected.status == 502U);
                CHECK(threw);
                CHECK(of_stalled_leave == 1U);
                CHECK(during_stalled_leave.status == 429U);
                CHECK(after_stalled_leave.status == 502U);
                CHECK(held_after_each == std::vector<std::uint32_t>(5U, 0U));
                CHECK(runtime.client_outbound_budget->active() == 0U);
                CHECK(runtime.membership_exchange_budget->active() == 0U);
            }
        }
    }
}

// C33, ADR-0927: a make_join worker can outlive the join that started it, and holds a thread and a socket meanwhile.
SCENARIO("A make_join call that outlives its join keeps the join's slots",
         "[homeserver][federation][join][membership-exchange-slot][m12][adr-0927][integration][security]")
{
    GIVEN("two candidates, one of which accepts the connection and never answers")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident = BoundedJoinResident{fixture, resident_server, "loser"};
        auto silent = merovingian::net::TcpAcceptor{};
        REQUIRE(silent.bind("127.0.0.1", 0U).ok);
        runtime.test_forced_outbound_resolution["silent.example.org"] =
            merovingian::homeserver::TestOnlyForcedOutboundResolution{
                "localhost", silent.bound_port(), {"127.0.0.1"}, fixture.certificate().certificate_pem};

        WHEN("a client joins through the other one")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    // The race must not be decided before the silent candidate has been called.
                    auto called = pollfd{silent.fd(), POLLIN, 0};
                    std::ignore = ::poll(&called, 1, 30'000);
                    resident.serve();
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(),
                                                       {resident_server, "silent.example.org"}, nullptr, "203.0.113.7");
            }
            auto const of_address = runtime.client_outbound_budget->active("203.0.113.7");
            auto const of_account = runtime.membership_exchange_budget->active(fixture.alice());
            silent.close();
            finish_background_workers(runtime);

            THEN("both slots are held after the join has returned, and free when that call has ended")
            {
                CAPTURE(result.reason);
                CHECK(result.ok);
                CHECK(of_address == 1U);
                CHECK(of_account == 1U);
                CHECK(runtime.client_outbound_budget->active() == 0U);
                CHECK(runtime.membership_exchange_budget->active() == 0U);
            }
        }
    }
}

SCENARIO("send_join ends with the deadline of the whole join, not with a time-out of its own",
         "[homeserver][federation][join][m12][adr-0927][integration][security]")
{
    GIVEN("a join of fifteen seconds, five for a step, whose race may use the time of the steps after it")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.join_race_deadline_seconds = 0U;
        runtime.federation.config.join_timeout_seconds = 5U;
        runtime.federation.config.join_parallelism = 1U;
        // Accepts connections and never answers, so each candidate that leads here costs one step.
        auto silent = merovingian::net::TcpAcceptor{};
        REQUIRE(silent.bind("127.0.0.1", 0U).ok);
        for (auto const* const name : {"silent0.example.org", "silent1.example.org"})
        {
            runtime.test_forced_outbound_resolution[name] = {
                "localhost", silent.bound_port(), {"127.0.0.1"}, fixture.certificate().certificate_pem};
        }
        auto resident = BoundedJoinResident{fixture, resident_server, "stall"};
        auto mutex = std::mutex{};
        auto changed = std::condition_variable{};
        auto returned = false;

        WHEN("less than one step is left for send_join, and its answer comes after that but within a step")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    // make_join comes after ten seconds. Answered late, it leaves send_join three and a half.
                    auto called = pollfd{resident.acceptor().fd(), POLLIN, 0};
                    std::ignore = ::poll(&called, 1, 30'000);
                    std::this_thread::sleep_for(std::chrono::milliseconds{1500});
                    resident.serve([&](std::string const&) {
                        auto lock = std::unique_lock{mutex};
                        changed.wait_for(lock, std::chrono::milliseconds{4500}, [&] {
                            return returned;
                        });
                    });
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(),
                                                       {"silent0.example.org", "silent1.example.org", resident_server});
                auto const lock = std::lock_guard{mutex};
                returned = true;
                changed.notify_all();
            }

            THEN("the join fails in send_join, before the answer comes")
            {
                CAPTURE(result.reason);
                CHECK_FALSE(result.ok);
                CHECK(result.status == 502U);
                CHECK(result.reason.find("send_join") != std::string::npos);
            }
        }
    }
}

// M-12, second half: the answer's text and its parsed tree used to live until the whole answer had been verified, next
// to the copy that is verified, for as long as the key fetches took.
SCENARIO("A join holds a large send_join answer once while it verifies it",
         "[homeserver][federation][join][m12][memory][integration][security]")
{
    GIVEN("a room whose state takes several megabytes")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto const policy = *merovingian::rooms::find_room_version_policy("10");
        auto const chain = resident_room_chain("!large:resident.example.org", "@creator:resident.example.org", policy);
        auto large = merovingian::canonicaljson::Array{};
        for (auto index = 0; index < 100; ++index)
        {
            large.push_back(sign_test_event(
                std::string{R"({"type":"org.example.large","state_key":")"} + std::to_string(index) +
                    R"(","room_id":"!large:resident.example.org","sender":"@creator:resident.example.org",)"
                    R"("depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[")" +
                    chain.create_id + R"(",")" + chain.power_levels_id + R"(",")" + chain.creator_join_id +
                    R"("],"content":{"body":")" + std::string(60'000U, 'x') + R"("}})",
                policy, resident_server, resident_key_id, resident_key_seed));
        }
        auto resident = BoundedJoinResident{fixture, resident_server, "large", large};
        large.clear();
        auto const answer_bytes = static_cast<std::int64_t>(resident.send_join_response().size());
        auto before_answer = std::atomic<std::int64_t>{0};
        auto while_verifying = std::atomic<std::int64_t>{0};
        runtime.federation.remote_key_resolver =
            [&](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            while_verifying = merovingian::tests::allocated_bytes();
            return resident_remote_runtime();
        };

        WHEN("a client joins it")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve([&](std::string const&) {
                        before_answer = merovingian::tests::allocated_bytes();
                    });
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("while its keys are fetched the answer is in memory once, not as text, tree and copy")
            {
                CAPTURE(result.reason, answer_bytes, before_answer.load(), while_verifying.load());
                CHECK(result.ok);
                CHECK(while_verifying - before_answer < answer_bytes * 3 / 2);
            }
        }
    }
}

namespace
{

// State events of the resident's room `room_id` with so many values that a send_join answer with them needs a permit
// of the parse memory (ADR-0910).
[[nodiscard]] auto dense_state(std::string const& room_id) -> merovingian::canonicaljson::Array
{
    auto const policy = *merovingian::rooms::find_room_version_policy("10");
    auto const chain = resident_room_chain(room_id, "@creator:resident.example.org", policy);
    auto zeros = std::string{"0"};
    for (auto index = 1U; index < 30'000U; ++index)
    {
        zeros += ",0";
    }
    auto dense = merovingian::canonicaljson::Array{};
    for (auto index = 0; index < 10; ++index)
    {
        dense.push_back(sign_test_event(
            std::string{R"({"type":"org.example.dense","state_key":")"} + std::to_string(index) + R"(","room_id":")" +
                room_id + R"(","sender":"@creator:resident.example.org",)" +
                R"("depth":5,"origin_server_ts":950,"prev_events":[],"auth_events":[")" + chain.create_id + R"(",")" +
                chain.power_levels_id + R"(",")" + chain.creator_join_id + R"("],"content":{"x":[)" + zeros + "]}}",
            policy, resident_server, resident_key_id, resident_key_seed));
    }
    return dense;
}

// A message of the resident's room as the resident delivers it. It follows the join that `send_join_request` carries.
[[nodiscard]] auto message_after_join(BoundedJoinResident const& resident, std::string const& send_join_request,
                                      std::string const& body) -> merovingian::federation::InboundPduEnvelope
{
    auto const policy = *merovingian::rooms::find_room_version_policy("10");
    auto const join_id = reference_event_id(event_from_send_request(send_join_request), policy);
    auto const event = sign_test_event(
        std::string{R"({"type":"m.room.message","room_id":")"} + resident.room_id() +
            R"(","sender":"@creator:resident.example.org","depth":7,"origin_server_ts":1100,"prev_events":[")" +
            join_id + R"("],"auth_events":[")" + resident.chain().create_id + R"(",")" +
            resident.chain().power_levels_id + R"(",")" + resident.chain().creator_join_id +
            R"("],"content":{"msgtype":"m.text","body":")" + body + R"("}})",
        policy, resident_server, resident_key_id, resident_key_seed);
    auto envelope = merovingian::tests::require_value(merovingian::federation::parse_inbound_pdu_envelope(
        merovingian::canonicaljson::serialize_canonical(event).output, "10"));
    envelope.origin = resident_server;
    return envelope;
}

// Whether `event_id` waits in the retained PDUs to be asked of the resident.
[[nodiscard]] auto retained_for_resident(merovingian::homeserver::HomeserverRuntime const& runtime,
                                         std::string const& event_id) -> bool
{
    return std::ranges::any_of(runtime.database.persistent_store.deferred_pdus, [&](auto const& row) {
        return row.event_id == event_id && row.origin == resident_server;
    });
}

} // namespace

SCENARIO("A join whose send_join answer finds no memory can be tried again, and one that finds it holds it",
         "[homeserver][federation][join][m09][adr-0910][memory-gate][integration][security]")
{
    using merovingian::core::ParseMemoryGate;
    GIVEN("a room whose state holds many values, and other documents that hold the parse memory")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident =
            BoundedJoinResident{fixture, resident_server, "dense", dense_state("!dense:resident.example.org")};
        auto held_while_verifying = std::atomic<std::uint64_t>{0U};
        runtime.federation.remote_key_resolver =
            [&](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            held_while_verifying = ParseMemoryGate::process_wide().held_bytes();
            return resident_remote_runtime();
        };
        auto const join = [&] {
            auto server = merovingian::tests::JoiningThreads{};
            server.emplace_back([&] {
                resident.serve();
            });
            return merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
        };
        auto others = std::optional<merovingian::core::ParseMemoryPermit>{};
        REQUIRE(merovingian::tests::take_free_parse_memory(others));

        WHEN("a client joins it, and joins again when the memory is free")
        {
            auto const refused = join();
            auto const rooms_after_refusal = runtime.database.rooms.size();
            others.reset();
            auto const retried = join();

            THEN("the first is told to try again and stores nothing, and the second holds its share while it verifies")
            {
                CAPTURE(refused.reason, retried.reason);
                CHECK_FALSE(refused.ok);
                CHECK(refused.status == 429U);
                CHECK(refused.errcode == "M_LIMIT_EXCEEDED");
                CHECK(refused.retry_after_ms > 0U);
                CHECK(rooms_after_refusal == 0U);
                CHECK(retried.ok);
                CHECK(held_while_verifying > merovingian::core::unmetered_parse_cost);
                CHECK(ParseMemoryGate::process_wide().held_bytes() == 0U);
            }
        }
    }
}

// ADR-0910. The parked PDUs are applied for up to `backfill.timeout`, and any server in the room can use that time up.
// The arrays of the answer are gone by then, so other large joins and transactions must not be refused for them.
SCENARIO("A join gives its share of the parse memory back before it applies the PDUs parked meanwhile",
         "[homeserver][federation][join][m09][adr-0910][adr-0929][memory-gate][integration][security]")
{
    using merovingian::core::ParseMemoryGate;
    GIVEN("a room whose send_join answer needs a permit, and a PDU that arrives before that answer")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident =
            BoundedJoinResident{fixture, resident_server, "dense", dense_state("!dense:resident.example.org")};
        auto held_while_verifying = std::atomic<std::uint64_t>{0U};
        runtime.federation.remote_key_resolver =
            [&](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            // Asked again for the parked PDU, when the share is gone: the most counts.
            held_while_verifying = std::max(held_while_verifying.load(), ParseMemoryGate::process_wide().held_bytes());
            return resident_remote_runtime();
        };
        auto held_while_applying = std::optional<std::uint64_t>{};
        auto const park = [&](std::string const& request) {
            REQUIRE(runtime.federation.pdu_sink(message_after_join(resident, request, "parked")).status ==
                    merovingian::federation::PduIngestionStatus::deferred);
            // The joining thread is waiting for this answer, so nothing reads the sink meanwhile.
            runtime.federation.pdu_sink =
                [&](merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
                held_while_applying = ParseMemoryGate::process_wide().held_bytes();
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
        };

        WHEN("the join commits and applies that PDU")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve(park);
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("the join held its share while it verified the answer, and holds none any more")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                CHECK(held_while_verifying > merovingian::core::unmetered_parse_cost);
                CHECK(merovingian::tests::require_value(held_while_applying) == 0U);
            }
        }
    }
}

// ADR-0929. A PDU parked during a join may lack history, and the recovery of one may take `backfill.timeout`; the PDUs
// come from the room's own servers, so up to 32 recoveries in a row were theirs to cause.
SCENARIO("PDUs parked during a join share one time limit and the rest is retained for the retry job",
         "[homeserver][federation][join][m12][adr-0929][integration][security]")
{
    GIVEN("three PDUs parked while a join waits for send_join, the first of which takes all the time there is")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.backfill_timeout_seconds = 1U;
        // The key that checked a PDU when it arrived is in the key cache, so no time is needed to check it again.
        runtime.federation.cached_pdu_key_lookup =
            [](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationKeyRecord> {
            return resident_remote_runtime().signing_key;
        };
        auto resident = BoundedJoinResident{fixture, resident_server, "parked"};
        auto wakes = std::atomic<std::size_t>{0U};
        runtime.deferred_pdu_retry_wake = [&] {
            ++wakes;
        };
        auto parked = std::vector<std::string>{};
        auto applied = std::vector<std::string>{};
        auto released_early = false;
        auto recovery_time_left = std::optional<std::chrono::steady_clock::duration>{};
        auto const park = [&](std::string const& request) {
            for (auto index = 0; index < 3; ++index)
            {
                auto const pdu = message_after_join(resident, request, std::to_string(index));
                REQUIRE(runtime.federation.pdu_sink(pdu).status ==
                        merovingian::federation::PduIngestionStatus::deferred);
                parked.push_back(pdu.event_id);
            }
            // The joining thread is waiting for this answer, so nothing reads the sink meanwhile.
            runtime.federation.pdu_sink = [&](merovingian::federation::InboundPduEnvelope const& pdu)
                -> merovingian::federation::PduIngestionResult {
                applied.push_back(pdu.event_id);
                if (auto const deadline = merovingian::homeserver::PduRecoveryScope::current_deadline();
                    deadline.has_value())
                {
                    recovery_time_left = *deadline - std::chrono::steady_clock::now();
                }
                released_early = released_early || slot_came_back(runtime);
                std::this_thread::sleep_for(std::chrono::milliseconds{1'100});
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
        };

        WHEN("the join commits")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve(park);
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("only the first is applied before the join answers, and the others wait for the retry job")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(parked.size() == 3U);
                CHECK(applied == std::vector{parked.front()});
                CHECK_FALSE(retained_for_resident(runtime, parked[0]));
                CHECK(retained_for_resident(runtime, parked[1]));
                CHECK(retained_for_resident(runtime, parked[2]));
                CHECK(wakes == 2U);
            }

            AND_THEN("a recovery that the first one needs would have to end when that time does")
            {
                CHECK(merovingian::tests::require_value(recovery_time_left) <= std::chrono::seconds{1});
            }

            AND_THEN("the join still held its outbound slot while it applied them")
            {
                CHECK_FALSE(released_early);
            }
        }
    }
}

// ADR-0929. The sender of a parked PDU had its `200` when the PDU was parked, so nobody sends it again.
SCENARIO("A PDU parked during a join is retained when this server could not apply it for a reason of its own",
         "[homeserver][federation][join][adr-0929][integration][security]")
{
    using merovingian::federation::PduIngestionStatus;
    GIVEN("a join that waits for send_join while the room's other events arrive")
    {
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident = BoundedJoinResident{fixture, resident_server, "refused"};
        auto wakes = std::atomic<std::size_t>{0U};
        runtime.deferred_pdu_retry_wake = [&] {
            ++wakes;
        };
        auto const join_while = [&](std::function<void(std::string const&)> const& parking) {
            auto server = merovingian::tests::JoiningThreads{};
            server.emplace_back([&] {
                resident.serve(parking);
            });
            return merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
        };
        auto parked = std::vector<std::string>{};
        // This runs before the resident sends its send_join answer, so the join is still open and the PDU waits.
        auto const park = [&](std::string const& request, std::string const& body) {
            auto const pdu = message_after_join(resident, request, body);
            REQUIRE(runtime.federation.pdu_sink(pdu).status == PduIngestionStatus::deferred);
            parked.push_back(pdu.event_id);
        };

        WHEN("the join commits and each of them gets another answer from the ingestion")
        {
            auto const answers =
                std::vector{PduIngestionStatus::main_overloaded,   PduIngestionStatus::internal_error,
                            PduIngestionStatus::accepted,          PduIngestionStatus::soft_failed,
                            PduIngestionStatus::rejected_auth,     PduIngestionStatus::rejected_state_conflict,
                            PduIngestionStatus::rejected_invalid,  PduIngestionStatus::rejected_acl,
                            PduIngestionStatus::already_stored,    PduIngestionStatus::deferred,
                            PduIngestionStatus::missing_prev_state};
            auto applied = std::vector<std::string>{};
            auto const result = join_while([&](std::string const& request) {
                for (auto index = std::size_t{0U}; index < answers.size(); ++index)
                {
                    park(request, std::to_string(index));
                }
                // The sink is replaced once all are parked, so each gets the next answer of the list, in order. The
                // joining thread takes this lock before it reads the sink.
                auto const lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                runtime.federation.pdu_sink = [&](merovingian::federation::InboundPduEnvelope const& pdu)
                    -> merovingian::federation::PduIngestionResult {
                    applied.push_back(pdu.event_id);
                    return {answers.at(applied.size() - 1U), {}};
                };
            });

            THEN("those refused for a shortage or a fault of this server are retained, and the retry job is woken")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(applied == parked);
                CHECK(retained_for_resident(runtime, parked[0]));
                CHECK(retained_for_resident(runtime, parked[1]));
                CHECK(runtime.database.persistent_store.deferred_pdus.size() == 2U);
                CHECK(wakes == 2U);
            }
        }

        WHEN("one is refused for a shortage while no other PDU of the room can be retained")
        {
            auto const log = merovingian::tests::ConsoleLogCapture{};
            auto const result = join_while([&](std::string const& request) {
                park(request, "lost");
                auto const lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                // Fill the room's retained set with PDUs of other servers, so that the parked one finds no place.
                for (auto count = std::size_t{0U}; count < merovingian::database::max_deferred_pdus_per_room; ++count)
                {
                    auto const number = std::to_string(count);
                    runtime.database.persistent_store.deferred_pdus.push_back(
                        {"$held" + number, resident.room_id(), "held" + number + ".example", "{}", 0, 0U});
                }
                runtime.federation.pdu_sink = [](merovingian::federation::InboundPduEnvelope const&)
                    -> merovingian::federation::PduIngestionResult {
                    return {PduIngestionStatus::main_overloaded, {}};
                };
            });
            finish_background_workers(runtime);

            THEN("the join succeeds and the log names the PDU that is dropped")
            {
                CAPTURE(result.reason, log.text());
                REQUIRE(result.ok);
                REQUIRE(parked.size() == 1U);
                CHECK_FALSE(retained_for_resident(runtime, parked.front()));
                CHECK(log.has_line("WARNING", "Dropped a PDU parked during a join"));
                CHECK(log.has_line("WARNING", "event_id=" + parked.front()));
            }
        }

        WHEN("one is stored before the ingestion reports a fault")
        {
            auto stored_as = std::optional<PduIngestionStatus>{};
            auto const real_sink = runtime.federation.pdu_sink;
            auto const result = join_while([&](std::string const& request) {
                park(request, "stored");
                // The real ingestion stores the event. Only the answer it gives is turned into a fault. The joining
                // thread takes this lock before it reads the sink.
                auto const lock = merovingian::homeserver::RuntimeLock{runtime.mutex};
                runtime.federation.pdu_sink = [&](merovingian::federation::InboundPduEnvelope const& pdu)
                    -> merovingian::federation::PduIngestionResult {
                    stored_as = real_sink(pdu).status;
                    return {PduIngestionStatus::internal_error, {}};
                };
            });

            THEN("it is not retained as well")
            {
                CAPTURE(result.reason);
                REQUIRE(result.ok);
                REQUIRE(stored_as == PduIngestionStatus::accepted);
                CHECK(runtime.database.persistent_store.deferred_pdus.empty());
                CHECK(wakes == 0U);
            }
        }
    }
}

namespace
{

enum class SlowPart : std::uint8_t
{
    none,
    // Port 443 drops packets, so the .well-known request lasts as long as it may.
    well_known,
    // The name server takes longer for the SRV record than a call of two seconds lasts.
    srv_record,
};

// A server without a delegation.
class SlowlyDiscoveredServer final : public merovingian::federation::ServerDiscoveryNetwork
{
public:
    SlowlyDiscoveredServer(SlowPart slow, std::size_t& well_known_requests, std::size_t& address_lookups)
        : m_slow{slow}
        , m_well_known_requests{well_known_requests}
        , m_address_lookups{address_lookups}
    {
    }
    [[nodiscard]] auto fetch_well_known(std::string_view, std::uint32_t timeout_seconds)
        -> merovingian::federation::WellKnownServerResult override
    {
        ++m_well_known_requests;
        if (m_slow == SlowPart::well_known)
        {
            std::this_thread::sleep_for(std::chrono::seconds{timeout_seconds});
        }
        return {false, false, {}, "no answer"};
    }
    [[nodiscard]] auto lookup_srv(std::string_view) -> std::vector<merovingian::federation::SrvRecord> override
    {
        if (m_slow == SlowPart::srv_record)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds{2'100});
        }
        return {};
    }
    [[nodiscard]] auto lookup_addresses(std::string_view, std::uint16_t)
        -> merovingian::federation::ResolvedAddressSet override
    {
        ++m_address_lookups;
        return {true, {"203.0.113.20"}, {}};
    }

private:
    SlowPart m_slow;
    std::size_t& m_well_known_requests;
    std::size_t& m_address_lookups;
};

} // namespace

// ADR-0928. A server whose .well-known file was not answered for looks like one without a delegation. That serves the
// calls that would wait no longer for it. Kept for every call, it would send them to the wrong place if the server
// delegates and is slow; not kept at all, each call to a server that drops packets on port 443 would wait again.
SCENARIO("What an outbound call discovered without an answer for .well-known serves calls that would wait no longer",
         "[homeserver][federation][join][discovery-cache][adr-0928][integration]")
{
    GIVEN("a server whose discovery takes no time, or whose .well-known request or SRV record takes the call's")
    {
        auto const slow = GENERATE(SlowPart::none, SlowPart::well_known, SlowPart::srv_record);
        auto well_known_requests = std::size_t{0U};
        auto address_lookups = std::size_t{0U};
        // Outlives the runtime, which may refer to it.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.cached_discovery.reset();
        replaced_network =
            std::exchange(runtime.discovery_network,
                          std::make_unique<SlowlyDiscoveredServer>(slow, well_known_requests, address_lookups));
        runtime.cached_discovery = std::make_unique<merovingian::federation::CachedServerDiscovery>(
            *runtime.discovery_network, 60000U, [] {
                return std::uint64_t{1U};
            });

        // Makes a call that may take `seconds`, half of which are for .well-known.
        auto const call = [&](std::uint32_t seconds) {
            auto const transaction = merovingian::federation::make_outbound_transaction(
                "remote.example.org", "GET", "/_matrix/federation/v1/version", runtime.config.server().server_name, "");
            auto const keypair = merovingian::federation::test::keypair_from_seed(resident_key_seed);
            return merovingian::homeserver::perform_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::unverified, {}, transaction, "ed25519:auto",
                merovingian::federation::test::secret_key_buffer(keypair), "test.outbound", seconds, 1024U,
                std::nullopt);
        };

        WHEN("a call of two seconds is made to it")
        {
            auto const result = call(2U);
            CAPTURE(static_cast<int>(slow), result.body);
            CHECK_FALSE(result.ok);

            THEN("what was found is kept, and no step starts after the call's time")
            {
                CHECK(runtime.cached_discovery->size() == (slow == SlowPart::srv_record ? 0U : 1U));
                CHECK(address_lookups == (slow == SlowPart::srv_record ? 0U : 1U));
            }

            AND_WHEN("another as long follows, and then one with twice the time")
            {
                std::ignore = call(2U);
                auto const after_the_same = well_known_requests;
                std::ignore = call(4U);

                THEN("only the one that would wait longer for .well-known asks for it again")
                {
                    CHECK(after_the_same == (slow == SlowPart::srv_record ? 2U : 1U));
                    CHECK(well_known_requests - after_the_same == (slow == SlowPart::none ? 0U : 1U));
                }
            }
        }
    }
}

namespace
{

// Makes `runtime` discover every server through a SlowlyDiscoveredServer whose .well-known request is never answered.
// Returns the network the runtime had, which must outlive it.
[[nodiscard]] auto discover_without_well_known(merovingian::homeserver::HomeserverRuntime& runtime,
                                               std::size_t& well_known_requests, std::size_t& address_lookups)
    -> std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>
{
    runtime.cached_discovery.reset();
    auto replaced = std::exchange(
        runtime.discovery_network,
        std::make_unique<SlowlyDiscoveredServer>(SlowPart::well_known, well_known_requests, address_lookups));
    runtime.cached_discovery =
        std::make_unique<merovingian::federation::CachedServerDiscovery>(*runtime.discovery_network, 60000U, [] {
            return std::uint64_t{1U};
        });
    return replaced;
}

} // namespace

// ADR-0928. A candidate that is asked late has little time for .well-known, so send_join, which has 90 s for it, used
// to wait again, and the lookup of the server's key after it.
SCENARIO("A join through a candidate that was asked late waits once for .well-known",
         "[homeserver][federation][join][discovery-cache][adr-0928][integration]")
{
    GIVEN("a resident that drops packets on port 443, and four seconds for the make_join race")
    {
        auto well_known_requests = std::size_t{0U};
        auto address_lookups = std::size_t{0U};
        // Outlives the runtime, which may refer to it.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        runtime.federation.config.join_race_deadline_seconds = 4U;
        auto resident = BoundedJoinResident{fixture, resident_server, "late"};
        runtime.test_forced_outbound_resolution[resident_server].after_discovery = true;
        replaced_network = discover_without_well_known(runtime, well_known_requests, address_lookups);

        WHEN("a client joins through it")
        {
            auto result = merovingian::homeserver::OperationResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    resident.serve();
                });
                result =
                    merovingian::homeserver::join_room(runtime, fixture.token(), resident.room_id(), {resident_server});
            }

            THEN("neither send_join nor a lookup with thirty seconds asks for .well-known again")
            {
                CAPTURE(result.reason);
                CHECK(result.ok);
                CHECK(resident.requests().size() == 2U);
                CHECK(well_known_requests == 1U);
                CHECK(runtime.cached_discovery->discover(resident_server, 30U).discovery_allowed);
                CHECK(well_known_requests == 1U);
            }
        }
    }
}

// ADR-0928. An answer proves where the cache found the server only if the call went there on the word of the cache.
SCENARIO("A call that was discovered without the cache confirms nothing in it",
         "[homeserver][federation][discovery-cache][adr-0928][integration]")
{
    GIVEN("a cached server found after one second of waiting, and a runtime that discovers past that cache")
    {
        auto well_known_requests = std::size_t{0U};
        auto address_lookups = std::size_t{0U};
        // Both outlive the runtime, which may refer to them.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto network_of_cache = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident = BoundedJoinResident{fixture, resident_server, "answers"};
        runtime.test_forced_outbound_resolution[resident_server].after_discovery = true;
        replaced_network = discover_without_well_known(runtime, well_known_requests, address_lookups);
        REQUIRE(runtime.cached_discovery
                    ->discover_until(resident_server, 1U, std::chrono::steady_clock::now() + std::chrono::seconds{30})
                    .discovery_allowed);
        auto other_requests = std::size_t{0U};
        network_of_cache =
            std::exchange(runtime.discovery_network,
                          std::make_unique<SlowlyDiscoveredServer>(SlowPart::none, other_requests, address_lookups));

        WHEN("a call to that server is answered")
        {
            auto result = merovingian::homeserver::OutboundCallResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                server.emplace_back([&] {
                    run_resident_server(resident.acceptor(), resident.tls_context(), resident.make_join_response(), {},
                                        resident.requests(), {}, {}, 1);
                });
                auto const transaction = merovingian::federation::make_outbound_transaction(
                    resident_server, "GET", "/_matrix/federation/v1/version", runtime.config.server().server_name, "");
                auto const keypair = merovingian::federation::test::keypair_from_seed(resident_key_seed);
                result = merovingian::homeserver::perform_outbound_call(
                    runtime, merovingian::homeserver::OutboundAnswerTrust::unverified, {}, transaction, "ed25519:auto",
                    merovingian::federation::test::secret_key_buffer(keypair), "test.outbound", 10U,
                    std::uint64_t{1024U} * 1024U, std::nullopt);
            }

            THEN("the cache asks for .well-known again for one who would wait longer")
            {
                CAPTURE(result.body);
                CHECK(result.ok);
                CHECK(other_requests == 1U);
                REQUIRE(well_known_requests == 1U);
                CHECK(runtime.cached_discovery->discover(resident_server, 2U).discovery_allowed);
                CHECK(well_known_requests == 2U);
            }
        }
    }
}

// ADR-0928. Only an answer that main has from the server itself proves that the server is there.
SCENARIO("Only a successful answer over main's own verified connection confirms where a server is",
         "[homeserver][federation][discovery-cache][adr-0928][integration][security]")
{
    GIVEN("a server that was found after one second of waiting for .well-known")
    {
        struct Answer final
        {
            std::string_view status;
            bool certificate_trusted;
            merovingian::homeserver::OutboundAnswerTrust trust;
            bool worker;
            bool confirms;
            std::string_view body{"{}"};
        };
        using enum merovingian::homeserver::OutboundAnswerTrust;
        auto const answer = GENERATE(
            Answer{"200 OK", true, unverified, true, true}, Answer{"200 OK", true, signature_verified, false, true},
            Answer{"200 OK", true, signature_verified, true, false},
            Answer{"404 Not Found", true, unverified, true, false}, Answer{"302 Found", true, unverified, true, false},
            Answer{"200 OK", false, unverified, true, false},
            // A web server that has a page for every path, and one that has nothing to say.
            Answer{"200 OK", true, unverified, true, false, "<!DOCTYPE html><html></html>"},
            Answer{"200 OK", true, unverified, true, false, ""});
        auto well_known_requests = std::size_t{0U};
        auto address_lookups = std::size_t{0U};
        auto asked_worker = std::size_t{0U};
        // Outlives the runtime, which may refer to it.
        auto replaced_network = std::unique_ptr<merovingian::federation::ServerDiscoveryNetwork>{};
        auto fixture = BoundedJoinFixture{};
        auto& runtime = fixture.started().runtime;
        auto resident = BoundedJoinResident{fixture, resident_server, "answers"};
        resident.make_join_response() = json_http_response(std::string{answer.status}, std::string{answer.body});
        auto const other_authority = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto& place = runtime.test_forced_outbound_resolution[resident_server];
        place.after_discovery = true;
        if (!answer.certificate_trusted)
        {
            place.trusted_ca_pem = other_authority.certificate_pem;
        }
        replaced_network = discover_without_well_known(runtime, well_known_requests, address_lookups);
        if (answer.worker)
        {
            runtime.test_worker_outbound_route = [&asked_worker](merovingian::http::OutboundRequest const&) {
                ++asked_worker;
                auto reply = merovingian::http::OutboundResult{};
                reply.ok = true;
                reply.response.status = 200U;
                reply.response.body = "{}";
                return reply;
            };
        }

        WHEN("a call is made to it")
        {
            auto result = merovingian::homeserver::OutboundCallResult{};
            {
                auto server = merovingian::tests::JoiningThreads{};
                if (!answer.worker || answer.trust == unverified)
                {
                    server.emplace_back([&] {
                        run_resident_server(resident.acceptor(), resident.tls_context(), resident.make_join_response(),
                                            {}, resident.requests(), {}, {}, 1);
                    });
                }
                auto const transaction = merovingian::federation::make_outbound_transaction(
                    resident_server, "GET", "/_matrix/federation/v1/version", runtime.config.server().server_name, "");
                auto const keypair = merovingian::federation::test::keypair_from_seed(resident_key_seed);
                result = merovingian::homeserver::perform_outbound_call(
                    runtime, answer.trust, {}, transaction, "ed25519:auto",
                    merovingian::federation::test::secret_key_buffer(keypair), "test.outbound", 3U, 1024U,
                    std::nullopt);
            }
            REQUIRE(well_known_requests == 1U);

            THEN("one who would wait longer for .well-known waits, unless that call is proof")
            {
                CAPTURE(answer.status, answer.body, answer.certificate_trusted, answer.worker, asked_worker,
                        result.body);
                CHECK(result.ok == (answer.status == "200 OK" && answer.certificate_trusted));
                CHECK(asked_worker == (answer.worker && answer.trust == signature_verified ? 1U : 0U));
                CHECK(runtime.cached_discovery->discover(resident_server, 2U).discovery_allowed);
                CHECK(well_known_requests == (answer.confirms ? 1U : 2U));
            }
        }
    }
}
