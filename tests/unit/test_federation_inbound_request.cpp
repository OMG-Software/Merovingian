// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/ConsoleLogCapture.hpp"
#include "FederationSigningTestSupport.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/crypto/Ed25519Provider.hpp"
#include "merovingian/crypto/Ed25519PublicKey.hpp"
#include "merovingian/crypto/Ed25519SecretKeyHandle.hpp"
#include "merovingian/crypto/Ed25519Signature.hpp"
#include "merovingian/crypto/SignatureResult.hpp"
#include "merovingian/crypto/SigningKeyLookupResult.hpp"
#include "merovingian/crypto/SigningKeyRecord.hpp"
#include "merovingian/crypto/SigningKeyStore.hpp"
#include "merovingian/crypto/VerificationResult.hpp"
#include "merovingian/crypto/Ed25519.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/AuthEventMap.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/FederationKeyRecord.hpp"
#include "merovingian/federation/FederationProfile.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationResponse.hpp"
#include "merovingian/federation/FederationRuntimeState.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/federation/RoomReadResult.hpp"
#include "merovingian/federation/RoomReadStatus.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/federation/VerificationKeyResolution.hpp"
#include "merovingian/federation/EventQuery.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/homeserver/MediaService.hpp"
#include "merovingian/media/LocalMediaDownloadResult.hpp"
#include "merovingian/observability/AuditLogEvent.hpp"
#include "merovingian/observability/LogLevel.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/BoundedText.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

#ifdef __linux__
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace
{

[[nodiscard]] auto runtime_config() -> merovingian::federation::RuntimeFederationConfig
{
    auto config = merovingian::federation::RuntimeFederationConfig{};
    config.enabled = true;
    config.default_policy = "allow";
    config.require_valid_tls = true;
    config.verify_json_signatures = true;
    config.max_transaction_bytes = 4096U;
    config.remote_timeout_seconds = 30U;
    return config;
}

[[nodiscard]] auto remote_for(std::string const& origin, std::string const& key_id, std::string const& key_seed)
    -> merovingian::federation::FederationRemoteRuntime
{
    auto remote = merovingian::federation::FederationRemoteRuntime{};
    remote.server_name = origin;
    remote.signing_key = {origin, key_id, 2000U, merovingian::federation::test::keypair_from_seed(key_seed).public_key};
    remote.discovery.server_name = origin;
    remote.discovery.well_known_host = origin;
    remote.discovery.resolved_host = origin;
    remote.discovery.resolved_addresses = {"203.0.113.10"};
    remote.discovery.tls_required = true;
    remote.trust.reputation_score = 100U;
    return remote;
}

[[nodiscard]] auto signed_request(std::string const& origin, std::string const& key_id, std::string const& key_seed,
                                  std::string const& body) -> merovingian::federation::SignedFederationRequest
{
    auto request = merovingian::federation::SignedFederationRequest{};
    request.method = "PUT";
    request.target = "/_matrix/federation/v1/send/txn123";
    request.origin = origin;
    request.destination = "local.example.org";
    request.key_id = key_id;
    request.now_ts = 1000U;
    request.canonical_json_verified = true;
    request.body = body;
    request.signature = merovingian::federation::make_federation_signature(
        request.origin, request.destination, request.method, request.target, request.body,
        merovingian::federation::test::keypair_from_seed(key_seed).secret_key);
    return request;
}

[[nodiscard]] auto pdu_for(std::string const& origin) -> std::string
{
    // A minimal valid JSON request body. The Matrix request-signing scheme
    // embeds the body as a parsed JSON object, so test bodies must be JSON.
    return "{\"origin\":\"" + origin + "\"}";
}

[[nodiscard]] auto transaction_body(std::string const& origin, std::string const& pdu_json) -> std::string
{
    return std::string{"{\"origin\":\""} + origin + "\",\"origin_server_ts\":1000,\"pdus\":[" + pdu_json + "]}";
}

// Builds a transaction body carrying several PDUs, used to exercise the
// parallel inbound sender-key resolution path (multiple relayed senders
// inside one /send transaction).
[[nodiscard]] auto transaction_body_pdus(std::string const& origin, std::vector<std::string> const& pdus) -> std::string
{
    auto joined = std::string{};
    for (auto i = std::size_t{0U}; i < pdus.size(); ++i)
    {
        if (i != 0U)
        {
            joined += ",";
        }
        joined += pdus[i];
    }
    return std::string{"{\"origin\":\""} + origin + "\",\"origin_server_ts\":1000,\"pdus\":[" + joined + "]}";
}

[[nodiscard]] auto transaction_body_edus(std::string const& origin, std::size_t count) -> std::string
{
    auto edus = std::string{};
    for (auto i = std::size_t{0U}; i < count; ++i)
    {
        if (i != 0U)
        {
            edus += ",";
        }
        edus += "{\"edu_type\":\"m.typing\",\"content\":{\"room_id\":\"!room:example.org\",\"user_id\":\"@alice:matrix."
                "example.org\",\"typing\":true}}";
    }
    return std::string{"{\"origin\":\""} + origin + "\",\"origin_server_ts\":1000,\"pdus\":[],\"edus\":[" + edus + "]}";
}

// Shared state for a counting fake RemoteKeyResolver. Tracks how many times
// the resolver was invoked, the peak number of concurrent invocations, and
// optionally stalls each call for `delay` so a parallel fan-out is
// distinguishable from a serial one by wall time. `keys` holds the
// FederationRemoteRuntime to return per (server_name, key_id); a missing
// entry models resolution failure (returns nullopt). `keys` is populated
// before the resolver is ever invoked, so concurrent reads are race-free.
struct CountingResolverState final
{
    std::atomic<std::size_t> calls{0U};
    std::atomic<std::size_t> in_flight{0U};
    std::atomic<std::size_t> peak{0U};
    std::chrono::milliseconds delay{};
    std::map<std::pair<std::string, std::string>, merovingian::federation::FederationRemoteRuntime> keys{};

    // Updates `peak` to track the high-water mark of concurrent invocations.
    auto record_concurrency() -> void
    {
        auto const current = in_flight.fetch_add(1U) + 1U;
        auto prev_peak = peak.load();
        while (current > prev_peak && !peak.compare_exchange_weak(prev_peak, current))
        {
        }
    }
};

[[nodiscard]] auto sodium_is_ready() noexcept -> bool
{
    static auto const ready = sodium_init() >= 0;
    return ready;
}

auto derive_test_keypair(std::string_view key_material,
                         std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>& public_key,
                         std::array<unsigned char, crypto_sign_SECRETKEYBYTES>& secret_key) noexcept -> bool
{
    if (!sodium_is_ready())
    {
        return false;
    }
    auto seed = std::array<unsigned char, crypto_sign_SEEDBYTES>{};
    if (crypto_generichash(seed.data(), seed.size(), reinterpret_cast<unsigned char const*>(key_material.data()),
                           key_material.size(), nullptr, 0U) != 0)
    {
        return false;
    }
    return crypto_sign_seed_keypair(public_key.data(), secret_key.data(), seed.data()) == 0;
}

class FederationTestSigningStore final : public merovingian::crypto::SigningKeyStore
{
public:
    explicit FederationTestSigningStore(merovingian::crypto::SigningKeyRecord key)
        : key_{std::move(key)}
    {
    }

    [[nodiscard]] auto active_key_for_server(std::string_view server_name)
        -> merovingian::crypto::SigningKeyLookupResult override
    {
        if (server_name != key_.server_name)
        {
            return {{}, "signing key not found"};
        }
        return {key_, {}};
    }

private:
    merovingian::crypto::SigningKeyRecord key_{};
};

class FederationTestEd25519Provider final : public merovingian::crypto::Ed25519Provider
{
public:
    explicit FederationTestEd25519Provider(std::string key_material)
        : key_material_{std::move(key_material)}
    {
    }

    [[nodiscard]] auto sign(merovingian::crypto::Ed25519SecretKeyHandle const&, std::string_view message)
        -> merovingian::crypto::SignatureResult override
    {
        auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
        auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
        if (!derive_test_keypair(key_material_, public_key, secret_key))
        {
            return {{}, "unable to derive signing key"};
        }
        auto signature = std::string(crypto_sign_BYTES, '\0');
        if (crypto_sign_detached(reinterpret_cast<unsigned char*>(signature.data()), nullptr,
                                 reinterpret_cast<unsigned char const*>(message.data()), message.size(),
                                 secret_key.data()) != 0)
        {
            return {{}, "signing failed"};
        }
        return {merovingian::crypto::Ed25519Signature{std::move(signature)}, {}};
    }

    [[nodiscard]] auto verify(merovingian::crypto::Ed25519PublicKey const&, std::string_view,
                              merovingian::crypto::Ed25519Signature const&)
        -> merovingian::crypto::VerificationResult override
    {
        return {false, "test provider does not verify"};
    }

private:
    std::string key_material_{};
};

// A verifying Ed25519Provider (FederationTestEd25519Provider only signs).
class FederationTestVerifyingProvider final : public merovingian::crypto::Ed25519Provider
{
public:
    [[nodiscard]] auto sign(merovingian::crypto::Ed25519SecretKeyHandle const&, std::string_view)
        -> merovingian::crypto::SignatureResult override
    {
        return {{}, "verifying test provider does not sign"};
    }

    [[nodiscard]] auto verify(merovingian::crypto::Ed25519PublicKey const& public_key, std::string_view message,
                              merovingian::crypto::Ed25519Signature const& signature)
        -> merovingian::crypto::VerificationResult override
    {
        return merovingian::crypto::ed25519_verify(public_key, message, signature);
    }
};

// Injects the real computed content hash so that verify_pdu_content_hash accepts
// the PDU. sign_event_for_server does not compute or inject hashes.
[[nodiscard]] auto with_correct_content_hash(merovingian::canonicaljson::Value event)
    -> merovingian::canonicaljson::Value
{
    auto const hash = merovingian::events::make_content_hash(event);
    if (!hash.error.empty())
    {
        return event;
    }
    auto const* root = std::get_if<merovingian::canonicaljson::Object>(&event.storage());
    if (root == nullptr)
    {
        return event;
    }
    auto new_root = merovingian::canonicaljson::Object{};
    new_root.reserve(root->size());
    for (auto const& member : *root)
    {
        if (member.key != "hashes")
        {
            new_root.push_back(merovingian::canonicaljson::make_member(member.key, *member.value));
        }
    }
    auto hashes = merovingian::canonicaljson::Object{};
    hashes.push_back(merovingian::canonicaljson::make_member("sha256", merovingian::canonicaljson::Value{hash.sha256}));
    new_root.push_back(
        merovingian::canonicaljson::make_member("hashes", merovingian::canonicaljson::Value{std::move(hashes)}));
    return merovingian::canonicaljson::Value{std::move(new_root)};
}

[[nodiscard]] auto signed_json_pdu(std::string const& origin, std::string const& key_id, std::string const& token)
    -> std::string
{
    auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
    auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
    REQUIRE(derive_test_keypair(token, public_key, secret_key));
    auto const event_json =
        "{\"auth_events\":[],\"content\":{\"body\":\"hi\",\"msgtype\":\"m.text\"},\"depth\":1,"
        "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\",\"sender\":\"@alice:" +
        origin + "\",\"type\":\"m.room.message\"}";
    auto const base_parsed = merovingian::canonicaljson::parse_lossless(event_json);
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(base_parsed.error == merovingian::canonicaljson::ParseError::none);
    REQUIRE(policy != nullptr);
    auto const event_with_hash = with_correct_content_hash(base_parsed.value);
    auto store = FederationTestSigningStore{
        merovingian::crypto::SigningKeyRecord{
                                              origin, key_id,
                                              merovingian::crypto::Ed25519PublicKey{
                std::string{reinterpret_cast<char const*>(public_key.data()), public_key.size()}},
                                              true, }
    };
    auto provider = FederationTestEd25519Provider{token};
    auto signed_event = merovingian::events::sign_event_for_server(event_with_hash, *policy, store, provider, origin);
    REQUIRE(signed_event.error.empty());
    return signed_event.event_json;
}

// A room v12 m.room.create PDU: no room_id (rooms/v12.md), signed with v12 redaction rules.
[[nodiscard]] auto signed_v12_create_pdu(std::string const& origin, std::string const& key_id, std::string const& token)
    -> std::string
{
    auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
    auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
    REQUIRE(derive_test_keypair(token, public_key, secret_key));
    auto const event_json = "{\"auth_events\":[],\"content\":{\"room_version\":\"12\"},\"depth\":1,"
                            "\"origin_server_ts\":1,\"prev_events\":[],\"sender\":\"@alice:" +
                            origin + "\",\"state_key\":\"\",\"type\":\"m.room.create\"}";
    auto const base_parsed = merovingian::canonicaljson::parse_lossless(event_json);
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(base_parsed.error == merovingian::canonicaljson::ParseError::none);
    REQUIRE(policy != nullptr);
    auto const event_with_hash = with_correct_content_hash(base_parsed.value);
    auto store = FederationTestSigningStore{
        merovingian::crypto::SigningKeyRecord{
                                              origin, key_id,
                                              merovingian::crypto::Ed25519PublicKey{
                std::string{reinterpret_cast<char const*>(public_key.data()), public_key.size()}},
                                              true, }
    };
    auto provider = FederationTestEd25519Provider{token};
    auto signed_event = merovingian::events::sign_event_for_server(event_with_hash, *policy, store, provider, origin);
    REQUIRE(signed_event.error.empty());
    return signed_event.event_json;
}

// Produces a v10 PDU with "origin" as a top-level field, signed with v10
// redaction rules.  v10 preserves "origin" in the signing payload; v11+ strips
// it.  A PDU signed here will only verify correctly when the authorising side
// uses a v10 (or earlier) room-version policy.
[[nodiscard]] auto signed_v10_pdu(std::string const& origin, std::string const& key_id, std::string const& token)
    -> std::string
{
    auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
    auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
    REQUIRE(derive_test_keypair(token, public_key, secret_key));
    // "origin" sits between "hashes" and "origin_server_ts" in canonical order.
    auto const event_json = std::string{"{\"auth_events\":[],\"content\":{\"body\":\"hi\",\"msgtype\":\"m.text\"},"
                                        "\"depth\":1,\"hashes\":{\"sha256\":\"hash\"},\"origin\":\""} +
                            origin +
                            "\",\"origin_server_ts\":1,\"prev_events\":[],"
                            "\"room_id\":\"!room:example.org\",\"sender\":\"@alice:" +
                            origin + "\",\"type\":\"m.room.message\"}";
    auto const parsed = merovingian::canonicaljson::parse_lossless(event_json);
    auto const* policy = merovingian::rooms::find_room_version_policy("10");
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    REQUIRE(policy != nullptr);
    auto store = FederationTestSigningStore{
        merovingian::crypto::SigningKeyRecord{
                                              origin, key_id,
                                              merovingian::crypto::Ed25519PublicKey{
                std::string{reinterpret_cast<char const*>(public_key.data()), public_key.size()}},
                                              true, }
    };
    auto provider = FederationTestEd25519Provider{token};
    auto signed_event = merovingian::events::sign_event_for_server(parsed.value, *policy, store, provider, origin);
    REQUIRE(signed_event.error.empty());
    return signed_event.event_json;
}

// ---- auth-event builder helpers (reusable for full-auth scenarios) -----------

[[nodiscard]] auto auth_create_event(std::string_view creator) -> std::string
{
    // v12 create event: no room_id field; room_id is derived from the event hash.
    return "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"" + std::string{creator} +
           "\",\"content\":{\"creator\":\"" + std::string{creator} +
           "\",\"room_version\":\"12\"},\"origin_server_ts\":1,\"depth\":0,"
           "\"prev_events\":[],\"auth_events\":[],\"hashes\":{\"sha256\":\"hash\"}}";
}

[[nodiscard]] auto auth_power_levels_event(std::string_view sender, std::int64_t users_default,
                                           std::int64_t state_default, std::string_view admin_user,
                                           std::int64_t admin_level) -> std::string
{
    return "{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"sender\":\"" + std::string{sender} +
           "\",\"room_id\":\"!room:example.org\",\"content\":{"
           "\"ban\":50,\"invite\":50,\"kick\":50,\"redact\":50,"
           "\"users_default\":" +
           std::to_string(users_default) + ",\"state_default\":" + std::to_string(state_default) +
           ",\"events_default\":0,\"users\":{\"" + std::string{admin_user} + "\":" + std::to_string(admin_level) +
           "}},\"origin_server_ts\":2,\"depth\":1,\"prev_events\":[],\"auth_events\":[],"
           "\"hashes\":{\"sha256\":\"hash\"}}";
}

[[nodiscard]] auto auth_member_event(std::string_view sender, std::string_view state_key, std::string_view membership)
    -> std::string
{
    return "{\"type\":\"m.room.member\",\"state_key\":\"" + std::string{state_key} + "\",\"sender\":\"" +
           std::string{sender} + "\",\"room_id\":\"!room:example.org\",\"content\":{\"membership\":\"" +
           std::string{membership} +
           "\"},\"origin_server_ts\":3,\"depth\":2,\"prev_events\":[],\"auth_events\":[],"
           "\"hashes\":{\"sha256\":\"hash\"}}";
}

[[nodiscard]] auto auth_message_event(std::string_view sender) -> std::string
{
    return "{\"type\":\"m.room.message\",\"sender\":\"" + std::string{sender} +
           "\",\"room_id\":\"!room:example.org\",\"content\":{\"body\":\"hello\",\"msgtype\":\"m.text\"},"
           "\"origin_server_ts\":4,\"depth\":3,\"prev_events\":[],\"auth_events\":[],"
           "\"hashes\":{\"sha256\":\"hash\"}}";
}

[[nodiscard]] auto auth_state_event(std::string_view sender, std::string_view type, std::string_view state_key)
    -> std::string
{
    return "{\"type\":\"" + std::string{type} + "\",\"state_key\":\"" + std::string{state_key} + "\",\"sender\":\"" +
           std::string{sender} +
           "\",\"room_id\":\"!room:example.org\",\"content\":{},"
           "\"origin_server_ts\":5,\"depth\":4,\"prev_events\":[],\"auth_events\":[],"
           "\"hashes\":{\"sha256\":\"hash\"}}";
}

[[nodiscard]] auto parse_auth_json(std::string const& json) -> merovingian::canonicaljson::Value
{
    auto const result = merovingian::canonicaljson::parse_lossless(json);
    REQUIRE(result.error == merovingian::canonicaljson::ParseError::none);
    return result.value;
}

} // namespace

SCENARIO("Federation signing key summaries never disclose verification material", "[federation][inbound][security]")
{
    GIVEN("loaded key material")
    {
        WHEN("the signing boundary is created and summarized")
        {
            auto const key = merovingian::federation::load_server_signing_key("matrix.example.org", "ed25519:auto",
                                                                              "local-signing-material");
            auto const summary = merovingian::federation::signing_key_summary(key);

            THEN("the key is usable and the summary is redacted")
            {
                REQUIRE(key.loaded);
                REQUIRE(key.server_name == "matrix.example.org");
                REQUIRE(key.key_id == "ed25519:auto");
                REQUIRE_FALSE(key.verify_token.empty());
                REQUIRE(summary.find("matrix.example.org") != std::string::npos);
                REQUIRE(summary.find(key.verify_token) == std::string::npos);
                REQUIRE(summary.find("local-signing-material") == std::string::npos);
            }
        }
    }
}

SCENARIO("Signed federation request verification rejects stale bad mismatched and uncanonical requests",
         "[federation][inbound][security]")
{
    GIVEN("a key record and signed request")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;
        auto expired_key = key;
        expired_key.valid_until_ts = 500U;
        auto valid = signed_request(origin, key_id, token, pdu_for(origin));
        auto mismatched = valid;
        mismatched.origin = "elsewhere.example.org";
        auto bad_signature = valid;
        bad_signature.signature = "sig:v1:wrong";
        auto uncanonical = valid;
        uncanonical.canonical_json_verified = false;

        WHEN("requests are verified against the remote signing key")
        {
            auto const accepted = merovingian::federation::verify_signed_federation_request(valid, key);
            auto const rejected_expired = merovingian::federation::verify_signed_federation_request(valid, expired_key);
            auto const rejected_mismatch = merovingian::federation::verify_signed_federation_request(mismatched, key);
            auto const rejected_bad_signature =
                merovingian::federation::verify_signed_federation_request(bad_signature, key);
            auto const rejected_uncanonical =
                merovingian::federation::verify_signed_federation_request(uncanonical, key);

            THEN("only the valid matching canonical signature from a live key is accepted")
            {
                REQUIRE(accepted.accepted);
                REQUIRE_FALSE(rejected_expired.accepted);
                REQUIRE(rejected_expired.status == 403U);
                REQUIRE(rejected_expired.reason == "request signing key has expired");
                REQUIRE_FALSE(rejected_mismatch.accepted);
                REQUIRE(rejected_mismatch.status == 403U);
                REQUIRE(rejected_mismatch.reason == "request signing key does not match origin");
                REQUIRE_FALSE(rejected_bad_signature.accepted);
                REQUIRE(rejected_bad_signature.status == 403U);
                REQUIRE(rejected_bad_signature.reason == "request signature verification failed");
                REQUIRE_FALSE(rejected_uncanonical.accepted);
                REQUIRE(rejected_uncanonical.reason == "canonical JSON signature verification required");
            }
        }
    }
}

// Spec: ../../docs/matrix-v1.19-spec/server-server-api.md#publishing-keys
// ("old_verify_keys which are only valid for signing events").
SCENARIO("A retired key never authenticates a federation request", "[federation][inbound][security][old-keys]")
{
    GIVEN("a correctly signed request and the signing key marked retired")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;
        auto retired = key;
        retired.retired = true;
        retired.expired_ts = 2000U;
        auto const request = signed_request(origin, key_id, token, pdu_for(origin));

        WHEN("the request is verified against the live key and against the retired key")
        {
            auto const live = merovingian::federation::verify_signed_federation_request(request, key);
            auto const old = merovingian::federation::verify_signed_federation_request(request, retired);

            THEN("only the live key is accepted")
            {
                REQUIRE(live.accepted);
                REQUIRE_FALSE(old.accepted);
                REQUIRE(old.status == 403U);
            }
        }
    }
}

SCENARIO("Inbound federation transaction accepts signed public trusted remotes", "[federation][inbound][transaction]")
{
    GIVEN("a runtime with a known public remote")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const json_pdu = signed_json_pdu(origin, key_id, token);
        auto const request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));

        WHEN("the signed transaction is handled twice")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const duplicate = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction is accepted once and retries are idempotent")
            {
                REQUIRE(response.status == 200U);
                // Spec: each PDU of the transaction has an entry, empty when it was handled.
                REQUIRE(response.body.starts_with("{\"pdus\":{\"$"));
                REQUIRE(response.body.find("error") == std::string::npos);
                REQUIRE(duplicate.status == 200U);
                REQUIRE(duplicate.body == response.body);
                REQUIRE(runtime.accepted_transactions.size() == 1U);
                REQUIRE(runtime.accepted_transactions.front().transaction_id == "txn123");
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
                REQUIRE(merovingian::federation::federation_audit_is_safe(runtime));
            }
        }
    }
}

// Configured replay and audit retention limits evict oldest entries first.
SCENARIO("Inbound federation dedup and audit rings honor configured entry caps",
         "[federation][inbound][transaction][security]")
{
    GIVEN("a runtime with a known public remote")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        // This scenario is exercising the dedup-ring bound, not the
        // per-origin transaction/PDU rate limiters (default 120/60s and
        // 600/60s) — raise both caps so the loop below isn't cut short by an
        // unrelated 429.
        runtime.config.per_origin_transaction_rate = {1'000'000U, 60U};
        runtime.config.per_origin_pdu_rate = {1'000'000U, 60U};
        runtime.config.accepted_transaction_cache_entries = 10U;
        runtime.config.audit_event_cache_entries = 7U;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const json_pdu = signed_json_pdu(origin, key_id, token);
        auto const body = transaction_body(origin, json_pdu);
        auto const secret_key = merovingian::federation::test::keypair_from_seed(token).secret_key;

        WHEN("more than each configured retention cap worth of distinct transaction ids are accepted")
        {
            constexpr auto transactions = 12U;
            for (auto i = 0U; i < transactions; ++i)
            {
                auto request = signed_request(origin, key_id, token, body);
                request.target = "/_matrix/federation/v1/send/txn-bound-" + std::to_string(i);
                request.signature = merovingian::federation::make_federation_signature(
                    request.origin, request.destination, request.method, request.target, request.body, secret_key);
                auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                REQUIRE(response.status == 200U);
            }

            THEN("both rings retain only their configured number of newest entries")
            {
                REQUIRE(runtime.accepted_transactions.size() == 10U);
                REQUIRE(runtime.audit_events.size() == 7U);
                REQUIRE(merovingian::federation::federation_audit_is_safe(runtime));
            }
        }
    }
}

SCENARIO("Inbound federation seeds discovery state for remotes resolved on demand",
         "[federation][inbound][transaction]")
{
    GIVEN("an unknown remote with an on-demand resolver that returns a full runtime record")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        runtime.remote_key_resolver =
            [origin, key_id, token](
                std::string_view server_name,
                std::string_view request_key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != origin || request_key_id != key_id)
            {
                return std::nullopt;
            }
            return remote_for(origin, key_id, token);
        };
        auto const json_pdu = signed_json_pdu(origin, key_id, token);
        auto const request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));

        WHEN("the first signed request from that remote is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the resolved discovery and signing state allow the transaction")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.starts_with("{\"pdus\":{\"$"));
                REQUIRE(response.body.find("error") == std::string::npos);
                REQUIRE(runtime.remotes.size() == 1U);
                REQUIRE(runtime.remotes.front().discovery.resolved_addresses ==
                        std::vector<std::string>{"203.0.113.10"});
                REQUIRE(runtime.remotes.front().trust.reputation_score == 100U);
            }
        }
    }
}

SCENARIO("Inbound federation handles non-transaction endpoints with PDU validation", "[federation][inbound][routes]")
{
    GIVEN("a runtime with a signed v1 invite request and an invite handler")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        // Build a properly signed invite event so it passes the PDU
        // verification pipeline (signature + content hash + origin check).
        auto const sender = std::string{"@alice:matrix.example.org"};
        auto const target_user = std::string{"@alice:matrix.example.org"};
        auto const unsigned_invite_json =
            std::string{"{\"type\":\"m.room.member\",\"state_key\":\""} + target_user + "\",\"sender\":\"" + sender +
            "\",\"room_id\":\"!room1:example.org\",\"content\":{\"membership\":\"invite\"},\"depth\":1,\"origin_server_"
            "ts\":1000,\"prev_events\":[],\"auth_events\":[]}";
        auto const invite_event_json =
            merovingian::federation::test::make_signed_event_json(unsigned_invite_json, origin, key_id, token, "12");
        REQUIRE_FALSE(invite_event_json.empty());

        auto invite_seen = std::make_shared<bool>(false);
        runtime.invite_handler = [invite_seen](merovingian::federation::InviteRequest const& request) {
            *invite_seen = true;
            auto result = merovingian::federation::InviteAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.signed_event_json = request.invite_event_json;
            return result;
        };
        // A v1 invite implies room version 1 or 2 unless the room's version is
        // known locally; v1 and v2 are not supported (ADR-0076).
        runtime.room_version_resolver = [](std::string_view) {
            return std::string{"10"};
        };
        auto request = signed_request(origin, key_id, token, invite_event_json);
        // The {eventId} must be the event's own reference-hash ID (audit FED-5).
        request.target = "/_matrix/federation/v1/invite/!room1:example.org/" +
                         merovingian::federation::test::reference_hash_event_id(invite_event_json, "12");
        request.signature = merovingian::federation::make_federation_signature(
            origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);

        WHEN("the request is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the invite handler runs and produces a 200 response")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(*invite_seen);
                REQUIRE(runtime.accepted_transactions.empty());
                // Spec: SS API v1.19 PUT /v1/invite, 200 response: [200, {"event": ...}].
                REQUIRE(response.body.starts_with(R"([200,{"event":{)"));
                REQUIRE(response.body.ends_with("}}]"));
            }
        }
    }
}

SCENARIO("Inbound federation refuses an invite whose event has no depth", "[federation][inbound][invite][depth]")
{
    GIVEN("a signed v2 invite whose event omits the required depth")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const unsigned_invite_json = std::string{
            "{\"type\":\"m.room.member\",\"state_key\":\"@alice:matrix.example.org\",\"sender\":\"@alice:matrix."
            "example.org\",\"room_id\":\"!room1:example.org\",\"content\":{\"membership\":\"invite\"},\"origin_"
            "server_ts\":1000,\"prev_events\":[],\"auth_events\":[]}"};
        auto const invite_event_json =
            merovingian::federation::test::make_signed_event_json(unsigned_invite_json, origin, key_id, token, "12");
        REQUIRE_FALSE(invite_event_json.empty());

        auto invite_seen = std::make_shared<bool>(false);
        runtime.invite_handler = [invite_seen](merovingian::federation::InviteRequest const& request) {
            *invite_seen = true;
            auto result = merovingian::federation::InviteAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.signed_event_json = request.invite_event_json;
            return result;
        };
        runtime.room_version_resolver = [](std::string_view) {
            return std::string{"10"};
        };
        auto request = signed_request(origin, key_id, token, invite_event_json);
        request.target = "/_matrix/federation/v1/invite/!room1:example.org/" +
                         merovingian::federation::test::reference_hash_event_id(invite_event_json, "12");
        request.signature = merovingian::federation::make_federation_signature(
            origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);

        WHEN("the request is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is refused as malformed and the invite handler never runs")
            {
                REQUIRE(response.status == 400U);
                REQUIRE_FALSE(*invite_seen);
            }
        }
    }
}

// Spec: Server-Server API v1.19, PUT /exchange_third_party_invite/{roomId}. The body checks are the spec's ("`room_id`
// Must match the ID given in the path", `type` "Must be `m.room.member`", `membership` "Must be `invite`"); that the
// caller is the invited user's own server is this server's rule (ADR-0485).
SCENARIO("Inbound federation hands a valid exchange_third_party_invite to the exchanger and refuses a bad one",
         "[federation][inbound][3pid][exchange]")
{
    GIVEN("a runtime with an exchanger and a verified peer matrix.example.org")
    {
        // Build a runtime that trusts `origin` so signature/origin checks pass and this test can focus on
        // exchange_third_party_invite request-shape and caller-authorization rules.
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        // Capture every exchanger invocation so assertions can verify whether malformed requests were blocked
        // before business logic and whether valid requests were forwarded with expected payload/origin.
        auto calls = std::vector<merovingian::federation::ThirdPartyInviteExchange>{};
        auto origins = std::vector<std::string>{};
        runtime.third_party_invite_exchanger =
            [&calls, &origins](merovingian::federation::ThirdPartyInviteExchange const& exchange,
                               std::string const& caller) {
                calls.push_back(exchange);
                origins.push_back(caller);
                return merovingian::federation::ThirdPartyInviteExchangeResult{true, 200U, {}};
            };
        // Helper that produces a minimally complete third-party-invite member event while letting each test
        // vary one field (type/membership/room_id/state_key) to trigger the corresponding validator path.
        auto const body_for = [](std::string const& type, std::string const& membership, std::string const& room_id,
                                 std::string const& state_key) {
            return std::string{R"({"content":{"membership":")"} + membership +
                   R"(","third_party_invite":{"display_name":"b","signed":{"mxid":")" + state_key +
                   R"(","signatures":{"is.example":{"ed25519:0":"c2ln"}},"token":"t"}}},"room_id":")" + room_id +
                   R"(","sender":"@alice:example.org","state_key":")" + state_key + R"(","type":")" + type + R"("})";
        };
        auto const send = [&](std::string const& body) {
            auto request = signed_request(origin, key_id, token, body);
            request.target = "/_matrix/federation/v1/exchange_third_party_invite/!room1:example.org";
            request.signature = merovingian::federation::make_federation_signature(
                origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            return merovingian::federation::handle_inbound_federation_request(runtime, request);
        };

        WHEN("the invited user's own server sends a well-formed exchange")
        {
            auto const response =
                send(body_for("m.room.member", "invite", "!room1:example.org", "@bob:matrix.example.org"));

            THEN("the exchanger is given the checked fields and the answer is an empty object")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(response.body == "{}");
                REQUIRE(calls.size() == 1U);
                REQUIRE(calls.front().room_id == "!room1:example.org");
                REQUIRE(calls.front().sender == "@alice:example.org");
                REQUIRE(calls.front().target_user_id == "@bob:matrix.example.org");
                REQUIRE(calls.front().signed_invite.token == "t");
                REQUIRE(origins.front() == origin);
            }
        }

        WHEN("a server sends an exchange for a user of another server")
        {
            auto const response =
                send(body_for("m.room.member", "invite", "!room1:example.org", "@bob:other.example.net"));

            THEN("it is forbidden and the exchanger never runs")
            {
                REQUIRE(response.status == 403U);
                REQUIRE(calls.empty());
            }
        }

        WHEN("the body's room_id differs from the path, the type is not m.room.member or the membership is not invite")
        {
            auto const wrong_room =
                send(body_for("m.room.member", "invite", "!other:example.org", "@bob:matrix.example.org"));
            auto const wrong_type =
                send(body_for("m.room.message", "invite", "!room1:example.org", "@bob:matrix.example.org"));
            auto const wrong_membership =
                send(body_for("m.room.member", "join", "!room1:example.org", "@bob:matrix.example.org"));
            auto const not_json = send("[]");

            THEN("each is a 400 and the exchanger never runs")
            {
                REQUIRE(wrong_room.status == 400U);
                REQUIRE(wrong_type.status == 400U);
                REQUIRE(wrong_membership.status == 400U);
                REQUIRE(not_json.status == 400U);
                REQUIRE(calls.empty());
            }
        }

        WHEN("the exchanger refuses")
        {
            runtime.third_party_invite_exchanger = [](merovingian::federation::ThirdPartyInviteExchange const&,
                                                      std::string const&) {
                return merovingian::federation::ThirdPartyInviteExchangeResult{false, 403U, "not authorised"};
            };
            auto const response =
                send(body_for("m.room.member", "invite", "!room1:example.org", "@bob:matrix.example.org"));

            THEN("its status and an errcode are relayed")
            {
                REQUIRE(response.status == 403U);
                REQUIRE(response.body.find("\"errcode\":\"M_FORBIDDEN\"") != std::string::npos);
            }
        }

        WHEN("there is no exchanger, as in a federation worker")
        {
            runtime.third_party_invite_exchanger = {};
            auto const response =
                send(body_for("m.room.member", "invite", "!room1:example.org", "@bob:matrix.example.org"));

            THEN("the endpoint is not implemented")
            {
                REQUIRE(response.status == 501U);
            }
        }
    }
}

SCENARIO("Inbound federation hands a LiveKit token request to the provider with the verified origin and body",
         "[federation][inbound][livekit]")
{
    GIVEN("a runtime with a verified peer matrix.example.org")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const body = std::string{R"({"room_id":"!r:matrix.example.org","slot_id":"s"})"};
        auto const send = [&](std::string const& path) {
            auto request = signed_request(origin, key_id, token, body);
            request.method = "POST";
            request.target = path;
            request.signature = merovingian::federation::make_federation_signature(
                origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            return merovingian::federation::handle_inbound_federation_request(runtime, request);
        };

        WHEN("a provider is set and each path is requested")
        {
            auto origins = std::vector<std::string>{};
            auto bodies = std::vector<std::string>{};
            runtime.livekit_token_provider = [&](std::string_view from, std::string_view request_body) {
                origins.emplace_back(from);
                bodies.emplace_back(request_body);
                return merovingian::federation::FederationResponse{418U, R"({"jwt":"x"})"};
            };
            auto const stable = send("/_matrix/federation/v1/rtc/livekit/get_token");
            auto const unstable = send("/_matrix/federation/unstable/io.element.msc4195/rtc/livekit/get_token");

            THEN("the provider gets the verified origin and the body, and its status and body are the answer")
            {
                REQUIRE(stable.status == 418U);
                REQUIRE(stable.body == R"({"jwt":"x"})");
                REQUIRE(unstable.status == 418U);
                REQUIRE(origins == std::vector<std::string>{origin, origin});
                REQUIRE(bodies == std::vector<std::string>{body, body});
            }
        }

        WHEN("there is no provider")
        {
            runtime.livekit_token_provider = {};
            auto const response = send("/_matrix/federation/v1/rtc/livekit/get_token");

            THEN("the endpoint is not implemented")
            {
                REQUIRE(response.status == 501U);
            }
        }
    }
}

SCENARIO("Inbound federation rejects malformed send targets and unsigned PDUs", "[federation][inbound][security]")
{
    GIVEN("a runtime with malformed transaction requests")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto extra_segment = signed_request(origin, key_id, token, pdu_for(origin));
        extra_segment.target = "/_matrix/federation/v1/send/txn123/extra";
        extra_segment.signature = merovingian::federation::make_federation_signature(
            origin, extra_segment.destination, extra_segment.method, extra_segment.target, extra_segment.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);
        auto missing_signature =
            signed_request(origin, key_id, token, transaction_body(origin, "{\"type\":\"m.room.message\"}"));

        WHEN("the requests are handled")
        {
            auto const bad_route = merovingian::federation::handle_inbound_federation_request(runtime, extra_segment);
            auto const bad_pdu = merovingian::federation::handle_inbound_federation_request(runtime, missing_signature);

            THEN("extra path segments fail closed with 404")
            {
                REQUIRE(bad_route.status == 404U);
                REQUIRE(bad_route.body.find("federation route not found") != std::string::npos);
                // An endpoint this server does not implement is M_UNRECOGNIZED, not M_NOT_FOUND.
                REQUIRE(bad_route.body.find("\"errcode\":\"M_UNRECOGNIZED\"") != std::string::npos);
            }

            THEN("a PDU with missing required fields returns 200 with a per-PDU error — not 400 for the transaction")
            {
                // Per Matrix federation spec, individual PDU failures must be
                // reported inside {"pdus": {"$id": {"error": "..."}}} at HTTP 200.
                // Returning a non-200 causes the remote to back off all federation.
                REQUIRE(bad_pdu.status == 200U);
                REQUIRE(bad_pdu.body.find("\"pdus\"") != std::string::npos);
                REQUIRE(bad_pdu.body.find("\"error\"") != std::string::npos);
            }
        }
    }
}

SCENARIO("Inbound federation fails closed for unknown private denied and quarantined remotes",
         "[federation][inbound][security]")
{
    GIVEN("validly signed requests with failing remote controls")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto const request = signed_request(origin, key_id, token, pdu_for(origin));

        auto unknown_runtime = merovingian::federation::make_federation_runtime_state(runtime_config());

        auto private_runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto private_remote = remote_for(origin, key_id, token);
        private_remote.discovery.resolved_addresses = {"127.0.0.1"};
        merovingian::federation::upsert_remote(private_runtime, private_remote);

        auto denied_config = runtime_config();
        denied_config.denied_servers = {origin};
        auto denied_runtime = merovingian::federation::make_federation_runtime_state(denied_config);
        merovingian::federation::upsert_remote(denied_runtime, remote_for(origin, key_id, token));

        auto quarantined_runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto quarantined_remote = remote_for(origin, key_id, token);
        quarantined_remote.trust.quarantined = true;
        merovingian::federation::upsert_remote(quarantined_runtime, quarantined_remote);

        WHEN("each request is handled")
        {
            auto const unknown_response =
                merovingian::federation::handle_inbound_federation_request(unknown_runtime, request);
            auto const private_response =
                merovingian::federation::handle_inbound_federation_request(private_runtime, request);
            auto const denied_response =
                merovingian::federation::handle_inbound_federation_request(denied_runtime, request);
            auto const quarantined_response =
                merovingian::federation::handle_inbound_federation_request(quarantined_runtime, request);

            THEN("all failing controls reject the request")
            {
                REQUIRE(unknown_response.status == 403U);
                REQUIRE(unknown_response.body.find("remote is unknown") != std::string::npos);
                REQUIRE(private_response.status == 403U);
                REQUIRE(private_response.body.find("remote address is private or loopback") != std::string::npos);
                REQUIRE(denied_response.status == 403U);
                REQUIRE(denied_response.body.find("remote server is denied") != std::string::npos);
                REQUIRE(quarantined_response.status == 403U);
                REQUIRE(quarantined_response.body.find("remote server is quarantined") != std::string::npos);
            }
        }
    }
}

// Regression tests for security audit finding FED-4 (2026-09-29), ADR-0081.
//
// Spec: Matrix Server-Server API v1.19 - Request authentication
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#request-authentication
//
// The origin named in an X-Matrix header is unauthenticated until its signature
// verifies. Charging a FAILED signature to that origin's trust record let three
// forged packets naming a real peer trip the pre-signature backoff for every
// genuine request from it, permanently. A failed signature is now charged to
// the source address instead.
namespace
{

[[nodiscard]] auto genuine_transaction_from(std::string const& origin, std::string const& key_id,
                                            std::string const& token, std::string const& transaction_id,
                                            std::string const& remote_addr)
    -> merovingian::federation::SignedFederationRequest
{
    auto request =
        signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
    request.target = "/_matrix/federation/v1/send/" + transaction_id;
    request.signature = merovingian::federation::make_federation_signature(
        request.origin, request.destination, request.method, request.target, request.body,
        merovingian::federation::test::keypair_from_seed(token).secret_key);
    request.remote_addr = remote_addr;
    return request;
}

[[nodiscard]] auto forged_request_naming(std::string const& origin, std::string const& key_id, std::string const& token,
                                         std::string const& remote_addr)
    -> merovingian::federation::SignedFederationRequest
{
    auto request = signed_request(origin, key_id, token, pdu_for(origin));
    request.signature = "sig:v1:bad";
    request.remote_addr = remote_addr;
    return request;
}

} // namespace

SCENARIO("A failed X-Matrix signature is never charged to the claimed origin",
         "[federation][inbound][trust][security][fed4]")
{
    GIVEN("a known peer and an attacker at another address sending forged requests naming it")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        WHEN("ten bad-signature requests naming the peer arrive from the attacker's address")
        {
            auto rejected = 0U;
            for (auto attempt = 0U; attempt < 10U; ++attempt)
            {
                auto const response = merovingian::federation::handle_inbound_federation_request(
                    runtime, forged_request_naming(origin, key_id, token, "198.51.100.7"));
                rejected += response.status == 403U ? 1U : 0U;
            }
            auto const genuine = merovingian::federation::handle_inbound_federation_request(
                runtime, genuine_transaction_from(origin, key_id, token, "txn-genuine-1", "203.0.113.9"));

            THEN("the forgeries are rejected, the peer's trust record is untouched, and its genuine request is "
                 "accepted")
            {
                REQUIRE(rejected == 10U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
                REQUIRE(genuine.status == 200U);
            }
        }

        WHEN("the exported verifier is given bad signatures naming the peer")
        {
            for (auto attempt = 0U; attempt < 5U; ++attempt)
            {
                std::ignore = merovingian::federation::verify_inbound_federation_signature(
                    runtime, forged_request_naming(origin, key_id, token, "198.51.100.7"));
            }
            auto const verdict = merovingian::federation::verify_inbound_federation_signature(
                runtime, genuine_transaction_from(origin, key_id, token, "txn-genuine-2", "203.0.113.9"));

            THEN("the peer is still verifiable and its record is untouched")
            {
                REQUIRE(verdict.accepted);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }
    }
}

SCENARIO("Bad X-Matrix signatures are throttled per source address",
         "[federation][inbound][rate-limit][security][fed4]")
{
    GIVEN("a known peer and a budget of three bad signatures per address")
    {
        REQUIRE(sodium_is_ready());
        auto config = runtime_config();
        config.bad_signature_per_ip_rate = {3U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const attacker = std::string{"198.51.100.7"};
        auto const bystander = std::string{"203.0.113.9"};

        WHEN("one address exhausts its budget of bad signatures")
        {
            auto within_budget = std::vector<std::uint16_t>{};
            for (auto attempt = 0U; attempt < 3U; ++attempt)
            {
                within_budget.push_back(merovingian::federation::handle_inbound_federation_request(
                                            runtime, forged_request_naming(origin, key_id, token, attacker))
                                            .status);
            }
            auto const excess = merovingian::federation::handle_inbound_federation_request(
                runtime, forged_request_naming(origin, key_id, token, attacker));
            auto const other_address_bad = merovingian::federation::handle_inbound_federation_request(
                runtime, forged_request_naming(origin, key_id, token, bystander));
            auto const other_address_genuine = merovingian::federation::handle_inbound_federation_request(
                runtime, genuine_transaction_from(origin, key_id, token, "txn-genuine-3", bystander));

            THEN("that address is answered 429 M_LIMIT_EXCEEDED while another address is not throttled")
            {
                REQUIRE(within_budget == std::vector<std::uint16_t>{403U, 403U, 403U});
                REQUIRE(excess.status == 429U);
                REQUIRE(excess.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(other_address_bad.status == 403U);
                REQUIRE(other_address_genuine.status == 200U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }
    }
}

SCENARIO("Origin-level backoff decays after a quiet period", "[federation][inbound][trust][security][fed4]")
{
    GIVEN("a known peer whose trust record is in backoff")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto remote = remote_for(origin, key_id, token);
        remote.trust.consecutive_failures = 3U;
        merovingian::federation::upsert_remote(runtime, remote);
        auto const quiet_period = merovingian::federation::remote_backoff_decay_window;

        WHEN("the last failure was recent")
        {
            runtime.remotes.front().trust.last_failure_at = std::chrono::steady_clock::now() - quiet_period / 2;
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, genuine_transaction_from(origin, key_id, token, "txn-recent", "203.0.113.9"));

            THEN("the peer is still backed off")
            {
                REQUIRE(response.status == 429U);
                REQUIRE(response.body.find("remote backoff required") != std::string::npos);
            }
        }

        WHEN("the last failure is older than the decay window")
        {
            runtime.remotes.front().trust.last_failure_at =
                std::chrono::steady_clock::now() - quiet_period - std::chrono::seconds{1};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, genuine_transaction_from(origin, key_id, token, "txn-quiet", "203.0.113.9"));

            THEN("the peer's genuine request is accepted and the count is cleared")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }

        WHEN("a new failure follows a quiet period")
        {
            runtime.remotes.front().trust.last_failure_at =
                std::chrono::steady_clock::now() - quiet_period - std::chrono::seconds{1};
            auto unsigned_pdu_request = genuine_transaction_from(origin, key_id, token, "txn-fail", "203.0.113.9");
            unsigned_pdu_request.body = transaction_body(origin, "{\"type\":\"m.room.message\"}");
            unsigned_pdu_request.signature = merovingian::federation::make_federation_signature(
                unsigned_pdu_request.origin, unsigned_pdu_request.destination, unsigned_pdu_request.method,
                unsigned_pdu_request.target, unsigned_pdu_request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            std::ignore = merovingian::federation::handle_inbound_federation_request(runtime, unsigned_pdu_request);

            THEN("the stale count is not carried into the new failure")
            {
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 1U);
            }
        }
    }
}

// A retry of a completed transaction is answered from the ring without verifying
// anything, so it is no evidence about the peer: the trust failures its first
// attempt recorded must survive it, or a peer could clear its backoff by
// resending the transaction that earned it.
SCENARIO("A retried transaction leaves the peer's trust failures as the first attempt left them",
         "[federation][inbound][trust][security][duplicate]")
{
    GIVEN("a known peer whose transaction carried a PDU that failed verification")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto request = genuine_transaction_from(origin, key_id, token, "txn-forged", "203.0.113.9");
        request.body = transaction_body(origin, "{\"type\":\"m.room.message\"}");
        request.signature = merovingian::federation::make_federation_signature(
            request.origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);
        auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
        auto const failures_after_first = runtime.remotes.front().trust.consecutive_failures;

        WHEN("the peer retries the same transaction")
        {
            auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the retry gets the first answer and the failure count is unchanged")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(failures_after_first == 1U);
                REQUIRE(retry.status == 200U);
                REQUIRE(retry.body == first.body);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == failures_after_first);
            }
        }
    }
}

SCENARIO("Inbound federation rate limits authenticated origins by transaction PDU and EDU pressure",
         "[federation][inbound][rate-limit]")
{
    GIVEN("a known remote and strict per-origin federation limits")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto const json_pdu = signed_json_pdu(origin, key_id, token);

        auto transaction_limited_config = runtime_config();
        transaction_limited_config.per_origin_transaction_rate = {1U, 60U};
        auto transaction_runtime = merovingian::federation::make_federation_runtime_state(transaction_limited_config);
        merovingian::federation::upsert_remote(transaction_runtime, remote_for(origin, key_id, token));
        auto const first_request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
        auto second_request = first_request;
        second_request.target = "/_matrix/federation/v1/send/txn124";
        second_request.signature = merovingian::federation::make_federation_signature(
            origin, second_request.destination, second_request.method, second_request.target, second_request.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);

        auto pdu_limited_config = runtime_config();
        pdu_limited_config.per_origin_pdu_rate = {1U, 60U};
        auto pdu_runtime = merovingian::federation::make_federation_runtime_state(pdu_limited_config);
        merovingian::federation::upsert_remote(pdu_runtime, remote_for(origin, key_id, token));
        auto const pdu_burst =
            signed_request(origin, key_id, token, transaction_body_pdus(origin, {json_pdu, json_pdu}));

        auto edu_limited_config = runtime_config();
        edu_limited_config.per_origin_edu_rate = {1U, 60U};
        auto edu_runtime = merovingian::federation::make_federation_runtime_state(edu_limited_config);
        merovingian::federation::upsert_remote(edu_runtime, remote_for(origin, key_id, token));
        auto const edu_burst = signed_request(origin, key_id, token, transaction_body_edus(origin, 2U));

        WHEN("traffic exceeds the configured origin buckets")
        {
            auto const first =
                merovingian::federation::handle_inbound_federation_request(transaction_runtime, first_request);
            auto const second =
                merovingian::federation::handle_inbound_federation_request(transaction_runtime, second_request);
            auto const pdu_throttled =
                merovingian::federation::handle_inbound_federation_request(pdu_runtime, pdu_burst);
            auto const edu_throttled =
                merovingian::federation::handle_inbound_federation_request(edu_runtime, edu_burst);

            THEN("only origin-level pressure is rejected with 429 M_LIMIT_EXCEEDED")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(second.status == 429U);
                REQUIRE(second.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(pdu_throttled.status == 429U);
                REQUIRE(pdu_throttled.body.find("remote PDU rate limit exceeded") != std::string::npos);
                REQUIRE(edu_throttled.status == 429U);
                REQUIRE(edu_throttled.body.find("remote EDU rate limit exceeded") != std::string::npos);
                REQUIRE(transaction_runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }
    }
}

SCENARIO("Inbound federation rate limits non-transaction endpoints per verified origin",
         "[federation][inbound][rate-limit]")
{
    GIVEN("known remotes and a strict per-origin non-/send request cap")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const other_origin = std::string{"elsewhere.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto const other_token = std::string{"other-token"};

        auto request_limited_config = runtime_config();
        request_limited_config.per_origin_request_rate = {2U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(request_limited_config);
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        merovingian::federation::upsert_remote(runtime, remote_for(other_origin, key_id, other_token));

        // A non-/send endpoint (query/profile) reached via its own signed
        // GET. Without a provider wired the handler answers 501, but the
        // per-origin request check runs before dispatch, so the observable
        // difference is the 429 on the third request.
        auto const make_query_request = [&](std::string const& req_origin, std::string const& req_token,
                                            std::string const& target) {
            auto request = merovingian::federation::SignedFederationRequest{};
            request.method = "GET";
            request.target = target;
            request.origin = req_origin;
            request.destination = "local.example.org";
            request.key_id = key_id;
            request.now_ts = 1000U;
            request.canonical_json_verified = true;
            request.body = "{}";
            request.signature = merovingian::federation::make_federation_signature(
                req_origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(req_token).secret_key);
            return request;
        };
        auto const target = std::string{"/_matrix/federation/v1/query/profile?user_id=@alice:example.org"};

        WHEN("one origin issues three non-/send requests within the window")
        {
            auto const first = merovingian::federation::handle_inbound_federation_request(
                runtime, make_query_request(origin, token, target));
            auto const second = merovingian::federation::handle_inbound_federation_request(
                runtime, make_query_request(origin, token, target));
            auto const third = merovingian::federation::handle_inbound_federation_request(
                runtime, make_query_request(origin, token, target));
            auto const other_origin_first = merovingian::federation::handle_inbound_federation_request(
                runtime, make_query_request(other_origin, other_token, target));

            THEN("the first two pass the cap and the third is rejected with 429 M_LIMIT_EXCEEDED")
            {
                REQUIRE(first.status != 429U);
                REQUIRE(second.status != 429U);
                REQUIRE(third.status == 429U);
                REQUIRE(third.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(third.body.find("remote non-transaction request rate limit exceeded") != std::string::npos);
            }
            AND_THEN("a different verified origin has its own bucket and is unaffected")
            {
                REQUIRE(other_origin_first.status != 429U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: Signing Events (per-PDU signing)
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#signing-events
//
// The sender's homeserver MUST sign every PDU it creates. The transport origin
// (the server making the HTTPS request) MAY be a relay that forwards PDUs on
// behalf of another server. Authorization checks MUST verify that the PDU
// carries a signature from sender_domain(pdu.sender) — not from the transport
// origin — so that relayed/backfilled PDUs are not incorrectly rejected.
SCENARIO("Federation PDU authorization validates the sender server's signature, not the transport origin's",
         "[federation][inbound][pdu][conformance]")
{
    GIVEN("a signed JSON PDU from matrix.example.org and variants that lack a sender-server signature")
    {
        // valid: a real Ed25519-signed PDU authored by matrix.example.org.
        // bad_sender: sender changed to @alice:elsewhere — the PDU still only
        //   carries a signature from matrix.example.org, not elsewhere.example.org.
        // spoofed_sender: sender changed to @alice:matrix.example.org.evil — no
        //   signature from matrix.example.org.evil in the PDU.
        // bad_signature: signature entry changed to elsewhere.example.org — sender
        //   @alice:matrix.example.org now has no signature from matrix.example.org.
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto valid = merovingian::federation::parse_federation_pdu(signed_json_pdu(origin, key_id, token));
        auto bad_sender = valid;
        bad_sender.sender = "@alice:elsewhere.example.org";
        auto spoofed_sender = valid;
        spoofed_sender.sender = "@alice:matrix.example.org.evil";
        auto bad_signature = valid;
        bad_signature.signatures.front().server_name = "elsewhere.example.org";

        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;

        WHEN("the PDUs are authorized with the matrix.example.org signing key")
        {
            auto const accepted = merovingian::federation::authorize_federation_pdu(valid, origin, key);
            auto const rejected_sender = merovingian::federation::authorize_federation_pdu(bad_sender, origin, key);
            auto const rejected_spoofed_sender =
                merovingian::federation::authorize_federation_pdu(spoofed_sender, origin, key);
            auto const rejected_signature =
                merovingian::federation::authorize_federation_pdu(bad_signature, origin, key);

            THEN("only a PDU whose sender server has signed the event is accepted")
            {
                // Spec MUST: signature from sender_domain(pdu.sender) is required.
                // bad_sender/spoofed_sender/bad_signature: sender domain has no
                // matching signature entry → rejected at the structural signature check.
                REQUIRE(accepted.accepted);
                REQUIRE_FALSE(rejected_sender.accepted);
                REQUIRE(rejected_sender.reason == "missing event signature for expected server");
                REQUIRE_FALSE(rejected_spoofed_sender.accepted);
                REQUIRE(rejected_spoofed_sender.reason == "missing event signature for expected server");
                // Spec MUST: missing sender-server signature MUST be rejected.
                REQUIRE_FALSE(rejected_signature.accepted);
                REQUIRE(rejected_signature.reason == "missing event signature for expected server");
            }
        }
    }
}

SCENARIO("Federation PDU authorization fail-closes relayed PDUs whose sender-domain key is unavailable",
         "[federation][inbound][pdu][conformance]")
{
    GIVEN("a JSON PDU authored and signed by alice.example.org but delivered by relay.example.org")
    {
        // The spec allows any server to be the transport origin for a PDU. The event
        // was authored by alice.example.org; relay.example.org is forwarding it. The
        // PDU carries a real Ed25519 signature from alice.example.org.
        auto const event_server = std::string{"alice.example.org"};
        auto const relay_origin = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"alice-server-key"};
        auto const pdu = merovingian::federation::parse_federation_pdu(signed_json_pdu(event_server, key_id, token));
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = event_server;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;

        WHEN("the PDU is authorized with the sender domain's signing key")
        {
            auto const accepted = merovingian::federation::authorize_federation_pdu(pdu, relay_origin, key);

            THEN("the PDU is accepted because alice.example.org's signature verifies")
            {
                // Spec conformance: transport origin != sender_domain is permitted
                // when the sender domain's signature cryptographically verifies.
                REQUIRE(accepted.accepted);
            }
        }

        WHEN("the PDU is authorized with no sender-domain signing key available")
        {
            // Fail-closed (#270): a relayed PDU whose sender-domain key was not
            // resolved MUST be rejected — the signature cannot be verified.
            auto const rejected = merovingian::federation::authorize_federation_pdu(pdu, relay_origin);

            THEN("the PDU is rejected because the sender domain key is unavailable")
            {
                REQUIRE_FALSE(rejected.accepted);
                REQUIRE(rejected.reason == "sender domain signing key unavailable");
            }
        }
    }
}

SCENARIO("Federation transaction handler uses room_version_resolver for PDU authorization",
         "[federation][inbound][pdu][room-version]")
{
    GIVEN("a runtime with a known remote and a room version resolver that returns '12'")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        WHEN("the resolver is set and a valid signed PDU is delivered")
        {
            runtime.room_version_resolver = [](std::string_view) -> std::string {
                return "12";
            };
            auto const json_pdu = signed_json_pdu(origin, key_id, token);
            auto const request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction is accepted using the resolver-provided room version")
            {
                REQUIRE(response.status == 200U);
            }
        }

        WHEN("the resolver is unset and a valid signed PDU is delivered")
        {
            // No resolver set: fallback to room version "12"
            auto const json_pdu = signed_json_pdu(origin, key_id, token);
            auto const request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction is accepted using the default room version '12' fallback")
            {
                REQUIRE(response.status == 200U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 — Room Version 10 redactions
// URL:  ../../docs/matrix-v1.19-spec/rooms/v10.md#redactions
//
// Room v1–v10 preserves "origin" as an allowed top-level key in the signing
// payload.  Room v11+ removes it.  When a homeserver uses the wrong (later)
// room-version policy to verify an inbound PDU from an old room, it strips
// "origin" from the canonical signing payload, producing a different hash and
// causing a false-negative signature rejection.  The room_version_resolver MUST
// return the room's actual version so that verification uses matching rules.
SCENARIO("Inbound v10 room PDU with 'origin' field fails verification when room version resolver defaults to v12",
         "[federation][inbound][pdu][room-version]")
{
    GIVEN("a v10 room PDU carrying 'origin', signed with v10 redaction rules")
    {
        auto const origin = std::string{"synapse.example.org"};
        auto const key_id = std::string{"ed25519:a_RXGa"};
        auto const token = std::string{"v10-test-token"};
        auto const pdu_json = signed_v10_pdu(origin, key_id, token);
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;

        WHEN("the PDU is parsed with a resolver returning '10' and then authorized")
        {
            auto const pdu =
                merovingian::federation::parse_federation_pdu(pdu_json, [](std::string_view) -> std::string {
                    return "10";
                });
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, origin, key);

            THEN("the PDU is accepted because v10 redaction keeps 'origin' in the signing payload")
            {
                REQUIRE(decision.accepted);
            }
        }

        WHEN("the PDU is parsed without a resolver (falls back to '12') and then authorized")
        {
            auto const pdu = merovingian::federation::parse_federation_pdu(pdu_json);
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, origin, key);

            THEN("the PDU is rejected because v12 redaction strips 'origin', changing the signing hash")
            {
                REQUIRE_FALSE(decision.accepted);
            }
        }
    }
}

SCENARIO("A room v12 create PDU takes its room ID from its own event ID", "[federation][inbound][pdu][v12][low-f8]")
{
    GIVEN("a signed v12 m.room.create PDU that carries no room_id")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"v12-create-token"};
        auto const pdu_json = signed_v12_create_pdu(origin, key_id, token);
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;

        WHEN("the PDU is parsed and authorised")
        {
            auto const pdu = merovingian::federation::parse_federation_pdu(pdu_json);
            auto const envelope = merovingian::federation::parse_inbound_pdu_envelope(pdu_json);
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, origin, key);

            THEN("its room ID is the event ID with the sigil swapped, as the envelope parser derives it")
            {
                REQUIRE(envelope.has_value());
                REQUIRE_FALSE(pdu.event_id.empty());
                CHECK(pdu.room_id == "!" + pdu.event_id.substr(1U));
                CHECK(pdu.room_id == envelope->room_id);
                CHECK(decision.accepted);
            }
        }
    }
}

SCENARIO("Federation PDU authorization verifies JSON event signatures with the remote signing key",
         "[federation][inbound][pdu][signing]")
{
    GIVEN("a JSON PDU signed with the expected remote key material")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto const pdu = merovingian::federation::parse_federation_pdu(signed_json_pdu(origin, key_id, token));
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;
        auto wrong_key = key;
        wrong_key.public_key_bytes = merovingian::federation::test::keypair_from_seed("wrong-token").public_key;

        WHEN("the PDU is authorized with matching and mismatching key material")
        {
            auto const accepted = merovingian::federation::authorize_federation_pdu(pdu, origin, key);
            auto const rejected = merovingian::federation::authorize_federation_pdu(pdu, origin, wrong_key);

            THEN("only the cryptographically verified event is accepted")
            {
                REQUIRE(accepted.accepted);
                REQUIRE_FALSE(rejected.accepted);
                REQUIRE(rejected.reason == "signature verification failed");
            }
        }
    }
}

// Spec: rooms/v5.md "Signing key validity period" (unchanged through v12):
// "servers MUST enforce the valid_until_ts property from a key request is at
// least as large as the origin_server_ts for the event being validated." The
// comparison is with the event's own timestamp, not the current time: this
// scenario previously rejected a key expired "now" (a now_ts argument), which
// the spec does not ask for; corrected with the user's approval (ADR-0075).
SCENARIO("Federation PDU authorization judges a signing key's expiry against the event's origin_server_ts",
         "[federation][inbound][pdu][security]")
{
    GIVEN("a validly-signed room v12 PDU sent at origin_server_ts 1")
    {
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto const pdu = merovingian::federation::parse_federation_pdu(signed_json_pdu(origin, key_id, token));
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = origin;
        key.key_id = key_id;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed(token).public_key;

        WHEN("its key expired at ts 1000, after the event was sent")
        {
            key.valid_until_ts = 1000U;
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, origin, key);

            THEN("the PDU is accepted: the key was valid when the event was sent")
            {
                REQUIRE(decision.accepted);
            }
        }

        WHEN("its key's validity ended before the event was sent")
        {
            key.valid_until_ts = 0U;
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, origin, key);

            THEN("the PDU is rejected")
            {
                REQUIRE_FALSE(decision.accepted);
                REQUIRE(decision.reason == "sender domain signing key expired before the event was sent");
            }
        }
    }
}

SCENARIO("Federation PDU authorization rejects comma-delimited PDUs when a signing key is available",
         "[federation][inbound][pdu][security]")
{
    GIVEN("a comma-delimited PDU without JSON and a signing key record")
    {
        auto const pdu_text =
            std::string{"$event1:example.org,!room1:example.org,m.room.message,@alice:matrix.example.org,"
                        "matrix.example.org,ed25519:auto,c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nz"
                        "c3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzcw=="};
        auto const pdu = merovingian::federation::parse_federation_pdu(pdu_text);
        auto key = merovingian::federation::FederationKeyRecord{};
        key.server_name = "matrix.example.org";
        key.key_id = "ed25519:auto";
        key.valid_until_ts = 2000U;
        key.public_key_bytes = merovingian::federation::test::keypair_from_seed("verify-token").public_key;

        WHEN("the comma-delimited PDU is authorized with a key record")
        {
            auto const decision = merovingian::federation::authorize_federation_pdu(pdu, "matrix.example.org", key);

            THEN("the PDU is rejected because legacy format cannot be cryptographically verified")
            {
                REQUIRE_FALSE(decision.accepted);
                REQUIRE(decision.reason == "comma-delimited PDUs require JSON for cryptographic verification");
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: Authorization Rules
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#authorization-rules
//
// The old pdu_is_authorized() used a hardcoded room version "12" and a synthetic
// power level {sender=50, required=0}, meaning every PDU with a non-empty type
// passed the check regardless of the room's actual auth state. These scenarios
// exercise authorize_event_against_auth_events() — the correct full Matrix
// event-auth function — to demonstrate that transport-level clearance is
// insufficient and that full event auth against actual room state is required
// before a federated PDU may be persisted.
SCENARIO("Full Matrix event auth rejects PDUs that pass transport checks but violate auth rules",
         "[federation][inbound][security][auth]")
{
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(policy != nullptr);

    // Common auth-state fixture: @alice:example.org created the room.
    auto base_auth = merovingian::events::AuthEventMap{};
    base_auth.create = parse_auth_json(auth_create_event("@alice:example.org"));
    // Alice is admin (level 100); users_default=0; state_default=50.
    base_auth.power_levels =
        parse_auth_json(auth_power_levels_event("@alice:example.org", 0, 50, "@alice:example.org", 100));
    // Alice is joined.
    base_auth.sender_member = parse_auth_json(auth_member_event("@alice:example.org", "@alice:example.org", "join"));

    GIVEN("a room with alice as admin (power=100) and bob banned")
    {
        auto const bob_ban = parse_auth_json(auth_member_event("@alice:example.org", "@bob:remote.org", "ban"));

        WHEN("alice (power=100) sends a message in a room with events_default=0")
        {
            auto const event = parse_auth_json(auth_message_event("@alice:example.org"));
            auto const decision = merovingian::events::authorize_event_against_auth_events(event, *policy, base_auth);

            THEN("alice's message is allowed because she has sufficient power")
            {
                // Spec MUST: a joined member with power >= events_default MUST be allowed to
                // send message events. Do NOT remove — denying valid events breaks interoperability.
                REQUIRE(decision.allowed);
            }
        }

        WHEN("a banned sender (@bob) attempts to send a state event")
        {
            auto const state_event = parse_auth_json(auth_state_event("@bob:remote.org", "m.room.topic", ""));
            auto auth_for_bob = base_auth;
            // Replace sender_member with bob's ban event.
            auth_for_bob.sender_member = bob_ban;
            auto const decision =
                merovingian::events::authorize_event_against_auth_events(state_event, *policy, auth_for_bob);

            THEN("the event is rejected because banned members cannot send any events")
            {
                // Spec MUST: a banned member MUST NOT be permitted to send any room event.
                // Spec ref: step 4.2.2 of the authorization rules.
                // Do NOT remove — accepting events from banned users is a security bypass.
                REQUIRE_FALSE(decision.allowed);
            }
        }

        WHEN("a message event arrives with no create event in the auth state")
        {
            auto const event = parse_auth_json(auth_message_event("@alice:example.org"));
            auto empty_auth = merovingian::events::AuthEventMap{};
            auto const decision = merovingian::events::authorize_event_against_auth_events(event, *policy, empty_auth);

            THEN("the event is rejected because no create event exists for the room")
            {
                // Spec MUST: all non-create events MUST be rejected when the room has no
                // create event in the auth state. Spec ref: authorization rules step 2.
                // Do NOT remove — this guards against events injected before room genesis.
                REQUIRE_FALSE(decision.allowed);
            }
        }

        WHEN("a non-member (@eve) attempts to invite someone into a non-public room")
        {
            auto const invite = parse_auth_json(auth_member_event("@eve:evil.org", "@carol:example.org", "invite"));
            auto auth_for_eve = base_auth;
            // Eve has no membership entry — she is effectively in state=leave.
            auth_for_eve.sender_member = {};
            auto const decision =
                merovingian::events::authorize_event_against_auth_events(invite, *policy, auth_for_eve);

            THEN("the invite is rejected because only joined members may invite others")
            {
                // Spec MUST: only joined members MUST be allowed to send invite membership
                // events. Spec ref: authorization rules step 4.3.
                // Do NOT remove — allowing invites from non-members is an access control bypass.
                REQUIRE_FALSE(decision.allowed);
            }
        }

        WHEN("a sender with power=0 (users_default) attempts to send a state event with state_default=50")
        {
            // Mallory is joined but has default power (0).
            auto auth_for_mallory = base_auth;
            auth_for_mallory.sender_member =
                parse_auth_json(auth_member_event("@mallory:remote.org", "@mallory:remote.org", "join"));
            auto const state_event = parse_auth_json(auth_state_event("@mallory:remote.org", "m.room.topic", ""));
            auto const decision =
                merovingian::events::authorize_event_against_auth_events(state_event, *policy, auth_for_mallory);

            THEN("the state event is rejected because the sender has insufficient power")
            {
                // Spec MUST: a sender with power < state_default MUST NOT be allowed to send
                // state events. Spec ref: authorization rules step 6 (power level check).
                // Do NOT remove — allowing under-powered state changes breaks room governance.
                REQUIRE_FALSE(decision.allowed);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 — Signing Events (per-PDU signing)
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#signing-events
//
// For relayed PDUs (TLS peer is a relay forwarding on behalf of the true author)
// the verifying server MUST resolve the sender domain's signing key and verify the
// PDU signature against it — not the relay's key, which does not cover the sender's
// signature. If the resolver is wired but fails to produce a key the PDU MUST be
// rejected (fail-closed). If no resolver is wired the behaviour is unchanged
// (structural presence-check only — a known TODO).
SCENARIO("Relayed PDU signature is verified against the sender domain key via the resolver",
         "[federation][inbound][pdu][relay][conformance]")
{
    GIVEN("a PDU authored by alice.example.org but delivered by relay.example.org")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        auto const event_server = std::string{"alice.example.org"};
        auto const event_key_id = std::string{"ed25519:auto"};
        auto const event_token = std::string{"alice-server-key"};
        // relay.example.org is a known trusted remote (provides X-Matrix auth).
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const alice_pdu_json = signed_json_pdu(event_server, event_key_id, event_token);
        // Transaction is signed by relay.example.org; the PDU within was authored
        // and cryptographically signed by alice.example.org.
        auto const request =
            signed_request(relay_origin, relay_key_id, relay_token, transaction_body(relay_origin, alice_pdu_json));

        WHEN("a resolver that successfully resolves alice.example.org's key is wired")
        {
            auto accepted_event_id = std::string{};
            runtime.pdu_sink = [&accepted_event_id](merovingian::federation::InboundPduEnvelope const& env)
                -> merovingian::federation::PduIngestionResult {
                accepted_event_id = env.event_id;
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
            runtime.remote_key_resolver =
                [event_server, event_key_id, event_token](
                    std::string_view server_name,
                    std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                if (server_name != event_server || key_id != event_key_id)
                {
                    return std::nullopt;
                }
                return remote_for(event_server, event_key_id, event_token);
            };

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the relay's transaction is accepted and the PDU passes sender signature verification")
            {
                // Spec MUST: signature from sender_domain(pdu.sender) MUST be verified.
                // The resolver is called for alice.example.org and the returned key is
                // used to verify alice's PDU signature — not the relay's key.
                REQUIRE(response.status == 200U);
                REQUIRE_FALSE(accepted_event_id.empty());
            }
        }

        WHEN("a resolver that returns the wrong public key for alice.example.org is wired")
        {
            auto sink_called = bool{false};
            runtime.pdu_sink =
                [&sink_called](
                    merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
                sink_called = true;
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
            runtime.remote_key_resolver =
                [event_server, event_key_id](
                    std::string_view server_name,
                    std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                if (server_name != event_server || key_id != event_key_id)
                {
                    return std::nullopt;
                }
                // Return a remote with different key material — wrong public key.
                return remote_for(event_server, event_key_id, "wrong-key-material");
            };

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the PDU is rejected with a per-PDU error and the sink is never reached")
            {
                // Spec MUST: a PDU whose signature fails Ed25519 verification MUST be rejected.
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.find("\"error\"") != std::string::npos);
                REQUIRE_FALSE(sink_called);
            }
        }

        WHEN("a resolver that cannot resolve alice.example.org's key is wired")
        {
            auto sink_called = bool{false};
            runtime.pdu_sink =
                [&sink_called](
                    merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
                sink_called = true;
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
            runtime.remote_key_resolver =
                [](std::string_view,
                   std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                return std::nullopt; // resolution always fails
            };

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the PDU is rejected fail-closed and the sink is never reached")
            {
                // Fail-closed: resolver is wired but returned no key → cannot verify
                // sender signature → PDU MUST be rejected, not persisted unverified.
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.find("\"error\"") != std::string::npos);
                REQUIRE_FALSE(sink_called);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 — Authorization Rules
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#authorization-rules
//
// The server MUST run event-authorization rules before persisting any inbound PDU.
// A PDU that fails auth MUST NOT be persisted; the pdu_sink MUST return rejected_auth
// so the federation handler audits the rejection without producing a non-200 HTTP
// status that would cause the remote to back off all federation.
SCENARIO("Inbound pdu_sink enforces Matrix event-authorization rules before persisting",
         "[federation][inbound][pdu][auth][conformance]")
{
    GIVEN("a runtime with an auth-enforcing pdu_sink and @alice:remote.org banned in the room")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        auto const* policy = merovingian::rooms::find_room_version_policy("12");
        REQUIRE(policy != nullptr);

        // Auth state: @admin:example.org created the room; @alice:remote.org is banned.
        auto auth_map = merovingian::events::AuthEventMap{};
        auth_map.create = parse_auth_json(auth_create_event("@admin:example.org"));
        auth_map.power_levels =
            parse_auth_json(auth_power_levels_event("@admin:example.org", 0, 50, "@admin:example.org", 100));
        auth_map.sender_member = parse_auth_json(auth_member_event("@admin:example.org", "@alice:remote.org", "ban"));

        // Mimics the production pdu_sink contract: MUST run authorize_event_against_auth_events
        // before persisting. Banned members MUST be rejected with rejected_auth.
        auto rejection_count = std::size_t{0U};
        auto acceptance_count = std::size_t{0U};
        runtime.pdu_sink =
            [policy, auth_map, &rejection_count, &acceptance_count](
                merovingian::federation::InboundPduEnvelope const& env) -> merovingian::federation::PduIngestionResult {
            auto const pdu_val = merovingian::canonicaljson::parse_lossless(env.json);
            if (pdu_val.error != merovingian::canonicaljson::ParseError::none)
            {
                return {merovingian::federation::PduIngestionStatus::rejected_invalid, "unparseable pdu"};
            }
            auto const decision =
                merovingian::events::authorize_event_against_auth_events(pdu_val.value, *policy, auth_map);
            if (!decision.allowed)
            {
                ++rejection_count;
                return {merovingian::federation::PduIngestionStatus::rejected_auth,
                        "event auth denied: " + decision.reason};
            }
            ++acceptance_count;
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        WHEN("a message PDU from banned @alice:remote.org passes transport-level signature checks")
        {
            // signed_json_pdu("remote.org", ...) creates sender=@alice:remote.org whose
            // transport signature is valid — the PDU passes authorize_federation_pdu.
            auto const pdu_json = signed_json_pdu(origin, key_id, token);
            auto const request = signed_request(origin, key_id, token, transaction_body(origin, pdu_json));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction returns 200 but the pdu_sink rejects the event as auth-denied")
            {
                // Spec MUST: banned members MUST NOT be permitted to send any room event.
                // The pdu_sink MUST return rejected_auth — this causes the federation handler
                // to audit the rejection without changing the HTTP 200 status, per Matrix /send
                // spec (non-200 causes the remote to back off all federation for that server).
                REQUIRE(response.status == 200U);
                REQUIRE(rejection_count == 1U);
                REQUIRE(acceptance_count == 0U);
            }
        }
    }
}

SCENARIO("Inbound transaction with an unknown EDU type does not invoke the edu_sink", "[federation][inbound][edu]")
{
    GIVEN("a runtime with a known remote and an edu_sink that counts invocations")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        auto edu_count = std::make_shared<std::size_t>(0U);
        runtime.edu_sink = [edu_count]([[maybe_unused]] merovingian::federation::InboundEduEnvelope const& env)
            -> merovingian::federation::EduDispositionResult {
            ++(*edu_count);
            return {merovingian::federation::EduDispositionStatus::accepted, {}};
        };

        WHEN("a transaction containing an unrecognized EDU type is delivered")
        {
            // "org.example.unknown" is not a registered Matrix EDU type; the
            // implementation discards it before forwarding to the sink.
            auto const body = std::string{"{\"origin\":\"matrix.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[],"
                                          "\"edus\":[{\"edu_type\":\"org.example.unknown\","
                                          "\"content\":{\"k\":\"v\"}}]}"};
            auto const request = signed_request(origin, key_id, token, body);
            [[maybe_unused]] auto const response =
                merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the edu_sink is never invoked — unknown EDU types are filtered before dispatch")
            {
                REQUIRE(*edu_count == 0U);
            }
        }
    }
}

// #323: the main process verifies the inbound X-Matrix signature itself and
// forwards only the verified identity to the federation worker over the
// authenticated IPC channel. verify_inbound_federation_signature is the
// main-side entry point; handle_inbound_federation_request honours
// signature_verified=true (set by the worker on the trusted path) by skipping
// the crypto check. These scenarios pin both halves of the split.

// Spec: SS API v1.19 "Transactions": the answer lists a result for every PDU of the transaction. A PDU with no event ID
// cannot be listed, so a transaction holding one is refused as a whole.
SCENARIO("A transaction holding a PDU that cannot be serialised is refused with 400",
         "[federation][inbound][transaction][low-ss12]")
{
    GIVEN("a signed /send whose only PDU holds a lone surrogate")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const bad_pdu = std::string{R"({"content":{"body":"\ud800"},"room_id":"!room:example.org"})"};
        auto const request = signed_request(origin, key_id, token, transaction_body(origin, bad_pdu));

        WHEN("the request is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the whole transaction is refused with 400")
            {
                REQUIRE(response.status == 400U);
            }
        }
    }
}

SCENARIO("verify_inbound_federation_signature accepts a validly signed request and returns the identity",
         "[federation][inbound][security]")
{
    GIVEN("a runtime with a known remote and a validly signed request")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request = signed_request(origin, key_id, token, transaction_body(origin, pdu_for(origin)));

        WHEN("the main process verifies the signature before forwarding to the worker")
        {
            auto const result = merovingian::federation::verify_inbound_federation_signature(runtime, request);

            THEN("verification is accepted and the verified peer identity is returned")
            {
                REQUIRE(result.accepted);
                REQUIRE(result.identity.origin == origin);
                REQUIRE(result.identity.key_id == key_id);
            }
        }
    }
}

SCENARIO("verify_inbound_federation_signature rejects a request with a bad signature",
         "[federation][inbound][security]")
{
    GIVEN("a runtime with a known remote and a request signed with the wrong key")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, "real-key"));
        // Sign with a different key than the one the remote published.
        auto request = signed_request(origin, key_id, "wrong-key", transaction_body(origin, pdu_for(origin)));

        WHEN("the main process verifies the signature")
        {
            auto const result = merovingian::federation::verify_inbound_federation_signature(runtime, request);

            THEN("verification is rejected and an error response is returned (not forwarded to the worker)")
            {
                REQUIRE_FALSE(result.accepted);
                REQUIRE(result.error.status == 403U);
                REQUIRE(result.identity.origin.empty());
            }
        }
    }
}

SCENARIO("verify_inbound_federation_signature rejects an unknown remote", "[federation][inbound][security]")
{
    GIVEN("a runtime with no resolver and a request from an unknown remote")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        // No upsert_remote and no remote_key_resolver: the remote is unknown.
        auto const request = signed_request(origin, key_id, token, transaction_body(origin, pdu_for(origin)));

        WHEN("the main process verifies the signature")
        {
            auto const result = merovingian::federation::verify_inbound_federation_signature(runtime, request);

            THEN("verification is rejected with 403 remote-unknown (not forwarded to the worker)")
            {
                REQUIRE_FALSE(result.accepted);
                REQUIRE(result.error.status == 403U);
            }
        }
    }
}

SCENARIO("A signature_verified request is handled without re-checking the raw signature",
         "[federation][inbound][security]")
{
    // #323 worker-trusted path: when main has already verified and set
    // signature_verified=true, handle_inbound_federation_request skips the
    // crypto check. A request whose raw signature is absent/garbage is still
    // accepted because the verified identity travels over the authenticated
    // IPC channel, not the raw credential.
    GIVEN("a runtime with a known remote and a request marked signature_verified")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        // Build a request with NO valid raw signature, then mark it verified.
        // The PDU is validly signed so Block C returns cleanly; the point is
        // that the garbage request signature does not cause a 403.
        auto request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
        request.signature = "not-a-real-signature";
        request.signature_verified = true;

        WHEN("the worker handles the trusted request")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the request is accepted (the raw signature is not re-verified)")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.starts_with("{\"pdus\":{\"$"));
                REQUIRE(response.body.find("error") == std::string::npos);
            }
        }

        AND_WHEN("the same request is handled WITHOUT the trusted flag")
        {
            auto untrusted =
                signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
            untrusted.signature = "not-a-real-signature";
            // signature_verified defaults to false.
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, untrusted);

            THEN("the bad raw signature is rejected (proving the trusted flag is what skips the check)")
            {
                REQUIRE(response.status == 403U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 — Signing Events / Transactions
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#signing-events
//
// A relayed /send transaction may carry PDUs authored by many distinct sender
// servers. Resolving each sender-domain signing key serially pays N
// discovery+fetch round-trips; the inbound handler fans the distinct
// (sender_domain, key_id) resolutions out concurrently, capped by
// `join_parallelism`. These scenarios pin the parallel behaviour, the dedup,
// and the fail-closed HTTP-200-with-per-PDU-errors contract.
SCENARIO("Relayed sender resolution shares the source key-resolution budget",
         "[federation][inbound][key-resolution][security][fed10][fed10-budget]")
{
    GIVEN("fifty distinct signed sender PDUs and a source budget of three resolutions")
    {
        auto config = runtime_config();
        config.max_transaction_bytes = 1024U * 1024U;
        config.join_parallelism = 1U;
        config.key_resolution_per_ip_rate = {3U, 3600U};
        config.key_resolution_max_in_flight = 1U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
        auto calls = std::atomic<std::size_t>{0U};
        auto sink_calls = std::size_t{0U};
        runtime.remote_key_resolver =
            [&calls](std::string_view,
                     std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++calls;
            return std::nullopt;
        };
        // A persistent-key freshness probe alone does not prove that discovery
        // is cache-served. It must not exempt this sender resolver from admission.
        runtime.remote_key_cache_probe = [](std::string_view, std::string_view) {
            return true;
        };
        runtime.pdu_sink =
            [&sink_calls](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };
        auto pdus = std::vector<std::string>{};
        auto event_ids = std::set<std::string>{};
        for (auto i = 0U; i < 50U; ++i)
        {
            auto const domain = "sender" + std::to_string(i) + ".example.org";
            pdus.push_back(signed_json_pdu(domain, key_id, seed));
            auto const pdu = merovingian::federation::parse_federation_pdu(pdus.back());
            auto verifier = FederationTestEd25519Provider{seed};
            REQUIRE(merovingian::federation::authorize_federation_pdu(
                        pdu, relay, remote_for(domain, key_id, seed).signing_key, {}, verifier)
                        .accepted);
            REQUIRE(event_ids.insert(pdu.event_id).second);
        }
        auto request = signed_request(relay, key_id, seed, transaction_body_pdus(relay, pdus));
        request.remote_addr = "198.51.100.7";

        WHEN("the authenticated transaction is processed")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("overload is retryable with per-PDU errors while only three resolutions reach the resolver")
            {
                REQUIRE(response.status == 503U);
                REQUIRE(sink_calls == 0U);
                CHECK(calls.load() == 3U);
                CHECK(runtime.key_resolution_failures.size() == 3U);
                // F-22 (ADR-0346): the sender lookups failed for PDUs the relay only forwarded.
                CHECK(runtime.remotes.front().trust.consecutive_failures == 0U);
                CHECK(runtime.accepted_transactions.empty());
                CHECK(runtime.key_resolutions_in_flight == 0U);
                REQUIRE(runtime.key_resolution_buckets.size() == 1U);
                CHECK(runtime.key_resolution_buckets.front().source == request.remote_addr);
                CHECK(runtime.key_resolution_buckets.front().resolutions_seen == 3U);
                auto const reply = merovingian::canonicaljson::parse_json(response.body);
                REQUIRE(reply.error == merovingian::canonicaljson::ParseError::none);
                auto const& root = std::get<merovingian::canonicaljson::Object>(reply.value.storage());
                auto const it = std::ranges::find_if(root, [](auto const& member) {
                    return member.key == "pdus";
                });
                REQUIRE(it != root.end());
                auto const& errors = std::get<merovingian::canonicaljson::Object>(it->value->storage());
                REQUIRE(errors.size() == event_ids.size());
                for (auto const& error : errors)
                {
                    CHECK(event_ids.contains(error.key));
                    auto const& details = std::get<merovingian::canonicaljson::Object>(error.value->storage());
                    CHECK(std::ranges::any_of(details, [](auto const& member) {
                        return member.key == "error";
                    }));
                }
            }
        }
    }
}

SCENARIO("Cached PDU signing keys do not spend outbound admission",
         "[federation][inbound][key-resolution][security][fed10][fed10-cache]")
{
    GIVEN("an exhausted network budget and a sender signing key available without I/O")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {1U, 3600U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const sender = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
        auto const sender_remote = remote_for(sender, key_id, seed);
        auto cache_calls = std::atomic<std::size_t>{0U};
        auto network_calls = std::atomic<std::size_t>{0U};
        auto sink_calls = std::size_t{0U};
        runtime.cached_pdu_key_lookup = [&cache_calls, sender_remote](std::string_view server, std::string_view id)
            -> std::optional<merovingian::federation::FederationKeyRecord> {
            ++cache_calls;
            if (server == sender_remote.server_name && id == sender_remote.signing_key.key_id)
            {
                return sender_remote.signing_key;
            }
            return std::nullopt;
        };
        runtime.remote_key_resolver =
            [&network_calls, sender_remote](
                std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++network_calls;
            return sender_remote;
        };
        runtime.pdu_sink =
            [&sink_calls](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };
        auto request =
            signed_request(relay, key_id, seed, transaction_body(relay, signed_json_pdu(sender, key_id, seed)));
        request.remote_addr = "198.51.100.7";
        runtime.key_resolution_buckets.push_back({request.remote_addr, 1U, std::chrono::steady_clock::now()});
        runtime.key_resolutions_in_flight = 1U;

        WHEN("the signed relayed PDU is handled while another network lookup owns the slot")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the cached signature is verified without calling the network or releasing the other slot")
            {
                REQUIRE(response.status == 200U);
                CHECK(sink_calls == 1U);
                CHECK(cache_calls.load() == 1U);
                CHECK(network_calls.load() == 0U);
                CHECK(runtime.key_resolution_buckets.front().resolutions_seen == 1U);
                CHECK(runtime.key_resolutions_in_flight == 1U);
            }
        }
    }
}

SCENARIO("Failed sender lookups are cached per server and signing key",
         "[federation][inbound][key-resolution][security][fed10][fed10-negative]")
{
    GIVEN("an authenticated relay repeatedly sending an unresolved sender key")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {10U, 3600U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const sender = std::string{"sender.example.org"};
        auto const request_key = std::string{"ed25519:relay"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, request_key, seed));
        auto calls = std::atomic<std::size_t>{0U};
        runtime.remote_key_resolver =
            [&calls](std::string_view,
                     std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++calls;
            return std::nullopt;
        };
        auto statuses = std::vector<unsigned>{};
        auto const keys = std::vector<std::string>{"ed25519:first", "ed25519:first", "ed25519:second"};

        WHEN("separate signed transactions repeat the same pair and then name another key")
        {
            for (auto i = std::size_t{0U}; i < keys.size(); ++i)
            {
                auto request = signed_request(relay, request_key, seed,
                                              transaction_body(relay, signed_json_pdu(sender, keys[i], seed)));
                request.remote_addr = "198.51.100.7";
                request.target = "/_matrix/federation/v1/send/negative" + std::to_string(i);
                request.signature = merovingian::federation::make_federation_signature(
                    request.origin, request.destination, request.method, request.target, request.body,
                    merovingian::federation::test::keypair_from_seed(seed).secret_key);
                statuses.push_back(merovingian::federation::handle_inbound_federation_request(runtime, request).status);
            }

            THEN("the repeated failure makes no outbound call but the other key is independently attempted")
            {
                REQUIRE(std::ranges::all_of(statuses, [](auto status) {
                    return status == 200U;
                }));
                CHECK(calls.load() == 2U);
                // F-22 (ADR-0346): relayed PDUs, so none is charged to the relay.
                CHECK(runtime.remotes.front().trust.consecutive_failures == 0U);
                CHECK(runtime.key_resolutions_in_flight == 0U);
                REQUIRE(runtime.key_resolution_failures.size() == 2U);
                CHECK(runtime.key_resolution_failures.front().origin == sender);
                CHECK(runtime.key_resolution_failures.front().key_id == keys.front());
                REQUIRE(runtime.key_resolution_buckets.size() == 1U);
                CHECK(runtime.key_resolution_buckets.front().resolutions_seen == 2U);
            }
        }
    }
}

SCENARIO("Direct invite sender lookup keeps local denial distinct from failed resolution",
         "[federation][inbound][security][fed10][fed10-direct-overload]")
{
    GIVEN("a valid invite relayed by an authenticated peer")
    {
        auto const relay = std::string{"relay.example.org"};
        auto const sender = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"direct-overload-regression-key"};
        auto const event_json = merovingian::federation::test::make_signed_event_json(
            "{\"auth_events\":[],\"content\":{\"membership\":\"invite\"},\"depth\":1,"
            "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
            "\"sender\":\"@alice:sender.example.org\",\"state_key\":\"@bob:local.example.org\","
            "\"type\":\"m.room.member\"}",
            sender, key_id, seed, "12");
        REQUIRE_FALSE(event_json.empty());
        auto const pdu = merovingian::federation::parse_federation_pdu(event_json);
        REQUIRE(
            merovingian::federation::authorize_federation_pdu(pdu, relay, remote_for(sender, key_id, seed).signing_key)
                .accepted);

        WHEN("each local admission limit blocks the uncached direct lookup")
        {
            THEN("the endpoint returns retryable overload and accepts the same invite after admission recovers")
            {
                for (auto const denial : {0U, 1U, 2U})
                {
                    auto config = runtime_config();
                    config.key_resolution_max_in_flight = 1U;
                    config.key_resolution_per_ip_rate = {1U, 3600U};
                    auto runtime = merovingian::federation::make_federation_runtime_state(config);
                    merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
                    runtime.remotes.front().trust.consecutive_failures = 1U;
                    auto calls = std::size_t{};
                    auto accepted = std::size_t{};
                    runtime.remote_key_resolver = [&calls, seed](std::string_view server, std::string_view id)
                        -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                        ++calls;
                        return remote_for(std::string{server}, std::string{id}, seed);
                    };
                    runtime.invite_handler = [&accepted](merovingian::federation::InviteRequest const& invite) {
                        ++accepted;
                        return merovingian::federation::InviteAcceptResult{
                            .accepted = true, .status = 200U, .signed_event_json = invite.invite_event_json};
                    };
                    auto request =
                        signed_request(relay, key_id, seed, "{\"room_version\":\"10\",\"event\":" + event_json + "}");
                    request.remote_addr = "198.51.100.7";
                    request.target = "/_matrix/federation/v2/invite/!room:example.org/" + pdu.event_id;
                    request.signature = merovingian::federation::make_federation_signature(
                        request.origin, request.destination, request.method, request.target, request.body,
                        merovingian::federation::test::keypair_from_seed(seed).secret_key);
                    if (denial == 0U)
                        runtime.key_resolutions_in_flight = 1U;
                    else if (denial == 1U)
                        runtime.key_resolution_buckets.push_back(
                            {request.remote_addr, 1U, std::chrono::steady_clock::now()});
                    else
                        runtime.config.key_resolution_per_ip_rate = {0U, 0U};
                    auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    CHECK(response.status == 503U);
                    CHECK(runtime.remotes.front().trust.consecutive_failures == 1U);
                    CHECK(runtime.key_resolution_failures.empty());
                    CHECK(calls == 0U);
                    CHECK(accepted == 0U);
                    CHECK(runtime.key_resolutions_in_flight == (denial == 0U ? 1U : 0U));
                    runtime.key_resolutions_in_flight = 0U;
                    runtime.key_resolution_buckets.clear();
                    runtime.config.key_resolution_per_ip_rate = {1U, 3600U};
                    auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    CHECK(retry.status == 200U);
                    CHECK(calls == 1U);
                    CHECK(accepted == 1U);
                }
            }
        }
    }
}

SCENARIO("Mismatched cache callback identities cannot bypass sender admission",
         "[federation][inbound][security][fed10][fed10-cache-identity]")
{
    GIVEN("a valid relayed event and cache callbacks returning the wrong server or key identity")
    {
        auto const relay = std::string{"relay.example.org"};
        auto const sender = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"cache-identity-regression-key"};
        auto const body = transaction_body(relay, signed_json_pdu(sender, key_id, seed));

        WHEN("the source budget or runtime capacity is exhausted")
        {
            THEN("neither mismatched identity admits a PDU, spends a slot or invokes outbound resolution")
            {
                for (auto const wrong_server : {false, true})
                {
                    for (auto const occupied_slot : {false, true})
                    {
                        auto config = runtime_config();
                        config.key_resolution_max_in_flight = 1U;
                        config.key_resolution_per_ip_rate = {1U, 3600U};
                        auto runtime = merovingian::federation::make_federation_runtime_state(config);
                        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
                        auto wrong_key = remote_for(sender, key_id, seed).signing_key;
                        if (wrong_server)
                            wrong_key.server_name = "other.example.org";
                        else
                            wrong_key.key_id = "ed25519:other";
                        auto cache_calls = std::atomic<std::size_t>{0U};
                        auto calls = std::atomic<std::size_t>{0U};
                        auto accepted = std::size_t{};
                        runtime.cached_pdu_key_lookup =
                            [&cache_calls,
                             wrong_key](auto, auto) -> std::optional<merovingian::federation::FederationKeyRecord> {
                            ++cache_calls;
                            return wrong_key;
                        };
                        runtime.remote_key_resolver = [&calls, seed](std::string_view server, std::string_view id)
                            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                            ++calls;
                            return remote_for(std::string{server}, std::string{id}, seed);
                        };
                        runtime.pdu_sink = [&accepted](auto const&) -> merovingian::federation::PduIngestionResult {
                            ++accepted;
                            return {merovingian::federation::PduIngestionStatus::accepted, {}};
                        };
                        auto request = signed_request(relay, key_id, seed, body);
                        request.remote_addr = "198.51.100.7";
                        if (occupied_slot)
                            runtime.key_resolutions_in_flight = 1U;
                        else
                            runtime.key_resolution_buckets.push_back(
                                {request.remote_addr, 1U, std::chrono::steady_clock::now()});
                        auto const response =
                            merovingian::federation::handle_inbound_federation_request(runtime, request);
                        CHECK(response.status == 503U);
                        CHECK(cache_calls.load() == 1U);
                        CHECK(calls.load() == 0U);
                        CHECK(accepted == 0U);
                        CHECK(runtime.key_resolutions_in_flight == (occupied_slot ? 1U : 0U));
                        CHECK(runtime.key_resolution_failures.empty());
                        CHECK(runtime.accepted_transactions.empty());
                        CHECK(runtime.remotes.front().trust.consecutive_failures == 0U);
                    }
                }
            }
        }
    }
}

SCENARIO("Local sender overload preserves relay trust and the original transaction retry",
         "[federation][inbound][security][fed10][fed10-overload]")
{
    GIVEN("three valid uncached relayed PDUs and a separate relay holding the only outbound slot")
    {
        auto config = runtime_config();
        config.max_transaction_bytes = 64U * 1024U;
        config.join_parallelism = 4U;
        config.key_resolution_max_in_flight = 1U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto const relay = std::string{"relay.example.org"};
        auto const holder = std::string{"holder.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"overload-regression-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
        merovingian::federation::upsert_remote(runtime, remote_for(holder, key_id, seed));
        auto const initial_trust = runtime.remotes.front().trust;
        auto entered = std::promise<void>{};
        auto entered_future = entered.get_future();
        auto release = std::promise<void>{};
        auto release_future = release.get_future().share();
        auto calls = std::atomic<std::size_t>{0U};
        auto sink_calls = std::atomic<std::size_t>{0U};
        runtime.remote_key_resolver =
            [&calls, &entered, release_future,
             seed](std::string_view server,
                   std::string_view id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++calls;
            if (server == "held-sender.example.org")
            {
                entered.set_value();
                if (release_future.wait_for(std::chrono::seconds{10}) != std::future_status::ready)
                {
                    return std::nullopt;
                }
            }
            return remote_for(std::string{server}, std::string{id}, seed);
        };
        runtime.pdu_sink =
            [&sink_calls](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };
        auto pdus = std::vector<std::string>{};
        auto ids = std::set<std::string>{};
        for (auto const& server : {"first.example.org", "second.example.org", "third.example.org"})
        {
            pdus.push_back(signed_json_pdu(server, key_id, seed));
            auto const pdu = merovingian::federation::parse_federation_pdu(pdus.back());
            REQUIRE(merovingian::federation::authorize_federation_pdu(pdu, relay,
                                                                      remote_for(server, key_id, seed).signing_key)
                        .accepted);
            REQUIRE(merovingian::events::verify_pdu_content_hash(parse_auth_json(pdus.back())));
            REQUIRE(ids.insert(pdu.event_id).second);
        }
        auto request = signed_request(relay, key_id, seed, transaction_body_pdus(relay, pdus));
        request.remote_addr = "198.51.100.7";
        auto held = signed_request(holder, key_id, seed,
                                   transaction_body(holder, signed_json_pdu("held-sender.example.org", key_id, seed)));
        held.remote_addr = "198.51.100.8";

        WHEN("the original transaction is delivered while capacity is occupied and retried after release")
        {
            auto pending = std::async(std::launch::async, [&runtime, held] {
                return merovingian::federation::handle_inbound_federation_request(runtime, held);
            });
            auto const ready = entered_future.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
            auto response = merovingian::federation::FederationResponse{};
            auto trust_during_overlap = initial_trust;
            auto accepted_during_overlap = false;
            auto failures_during_overlap = std::size_t{};
            auto calls_during_overlap = std::size_t{};
            auto slots_during_overlap = std::uint32_t{};
            try
            {
                if (ready)
                {
                    response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    auto const guard = runtime.mutex.acquire();
                    trust_during_overlap = runtime.remotes.front().trust;
                    accepted_during_overlap = std::ranges::any_of(runtime.accepted_transactions, [&](auto const& tx) {
                        return tx.origin == relay && tx.transaction_id == "txn123";
                    });
                    failures_during_overlap = runtime.key_resolution_failures.size();
                    calls_during_overlap = calls.load();
                    slots_during_overlap = runtime.key_resolutions_in_flight;
                }
            }
            catch (...)
            {
                release.set_value();
                throw;
            }
            release.set_value();
            auto const held_response = pending.get();
            // The holder has a different authenticated origin, so its successful
            // completion cannot erase a persisted penalty on the target relay.
            auto const persisted_trust = runtime.remotes.front().trust;
            // Serial retry avoids unrelated contention between this request's
            // own three lookups; the original signed request stays identical.
            runtime.config.join_parallelism = 1U;
            auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("overload is retryable without trust penalties, negative caching or accepted-transaction dedup")
            {
                REQUIRE(ready);
                CHECK(response.status == 503U);
                CHECK(trust_during_overlap.consecutive_failures == initial_trust.consecutive_failures);
                CHECK(trust_during_overlap.last_failure_at == initial_trust.last_failure_at);
                CHECK(trust_during_overlap.reputation_score == initial_trust.reputation_score);
                CHECK(persisted_trust.consecutive_failures == initial_trust.consecutive_failures);
                CHECK(persisted_trust.last_failure_at == initial_trust.last_failure_at);
                CHECK_FALSE(accepted_during_overlap);
                CHECK(failures_during_overlap == 0U);
                CHECK(calls_during_overlap == 1U);
                CHECK(slots_during_overlap == 1U);
                CHECK(held_response.status == 200U);
                CHECK(retry.status == 200U);
                CHECK(sink_calls.load() == 4U);
                CHECK(calls.load() == 4U);
                CHECK(runtime.key_resolutions_in_flight == 0U);
                CHECK(runtime.key_resolution_failures.empty());
                CHECK(std::ranges::count_if(runtime.accepted_transactions, [&](auto const& tx) {
                          return tx.origin == relay && tx.transaction_id == "txn123";
                      }) == 1);
            }
        }
    }
}

SCENARIO("Restricted join authorising-key overload stays retryable without penalising the authenticated peer",
         "[federation][inbound][security][fed10][fed10-authorising-overload]")
{
    GIVEN("a join signed by both its sender and authorising server")
    {
        auto const origin = std::string{"joining.example.org"};
        auto const authoriser = std::string{"authoriser.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"authorising-overload-key"};
        auto const parsed =
            parse_auth_json("{\"auth_events\":[],\"content\":{\"membership\":\"join\","
                            "\"join_authorised_via_users_server\":\"@admin:authoriser.example.org\"},\"depth\":1,"
                            "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
                            "\"sender\":\"@alice:joining.example.org\",\"state_key\":\"@alice:joining.example.org\","
                            "\"type\":\"m.room.member\"}");
        auto const* policy = merovingian::rooms::find_room_version_policy("12");
        REQUIRE(policy != nullptr);
        auto event = with_correct_content_hash(parsed);
        for (auto const& server : {origin, authoriser})
        {
            auto store = FederationTestSigningStore{
                merovingian::crypto::SigningKeyRecord{
                                                      server, key_id,
                                                      merovingian::crypto::Ed25519PublicKey{
                        remote_for(server, key_id, seed).signing_key.public_key_bytes},
                                                      true}
            };
            auto provider = FederationTestEd25519Provider{seed};
            auto const signed_event =
                merovingian::events::sign_event_for_server(event, *policy, store, provider, server);
            REQUIRE(signed_event.error.empty());
            event = parse_auth_json(signed_event.event_json);
        }
        auto const encoded = merovingian::canonicaljson::serialize_canonical(event);
        REQUIRE(encoded.error == merovingian::canonicaljson::CanonicalJsonError::none);
        auto const pdu = merovingian::federation::parse_federation_pdu(encoded.output);

        WHEN("transaction and send_join paths encounter each local admission denial")
        {
            THEN("local denial preserves trust and permits the same request once admission is restored")
            {
                for (auto const membership_endpoint : {false, true})
                {
                    for (auto const denial : {0U, 1U, 2U})
                    {
                        auto config = runtime_config();
                        config.key_resolution_max_in_flight = 1U;
                        config.key_resolution_per_ip_rate = {1U, 3600U};
                        auto runtime = merovingian::federation::make_federation_runtime_state(config);
                        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, seed));
                        runtime.remotes.front().trust.consecutive_failures = 1U;
                        auto const initial_trust = runtime.remotes.front().trust;
                        auto calls = std::size_t{};
                        auto accepted = std::size_t{};
                        runtime.remote_key_resolver = [&calls, seed](std::string_view server, std::string_view id)
                            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                            ++calls;
                            return remote_for(std::string{server}, std::string{id}, seed);
                        };
                        runtime.membership_acceptor =
                            [&accepted](auto, auto, auto,
                                        auto const&) -> merovingian::federation::MembershipAcceptResult {
                            ++accepted;
                            return {.accepted = true, .status = 200U};
                        };
                        runtime.pdu_sink = [&accepted](auto const&) -> merovingian::federation::PduIngestionResult {
                            ++accepted;
                            return {merovingian::federation::PduIngestionStatus::accepted, {}};
                        };
                        auto request = signed_request(origin, key_id, seed,
                                                      membership_endpoint ? encoded.output
                                                                          : transaction_body(origin, encoded.output));
                        request.remote_addr = "198.51.100.7";
                        if (membership_endpoint)
                        {
                            request.target = "/_matrix/federation/v2/send_join/!room:example.org/" + pdu.event_id;
                            request.signature = merovingian::federation::make_federation_signature(
                                request.origin, request.destination, request.method, request.target, request.body,
                                merovingian::federation::test::keypair_from_seed(seed).secret_key);
                        }
                        if (denial == 0U)
                            runtime.key_resolutions_in_flight = 1U;
                        else if (denial == 1U)
                            runtime.key_resolution_buckets.push_back(
                                {request.remote_addr, 1U, std::chrono::steady_clock::now()});
                        else
                            runtime.config.key_resolution_per_ip_rate = {0U, 0U};
                        auto const response =
                            merovingian::federation::handle_inbound_federation_request(runtime, request);

                        CHECK(response.status == 503U);
                        CHECK(runtime.remotes.front().trust.consecutive_failures == initial_trust.consecutive_failures);
                        CHECK(runtime.remotes.front().trust.last_failure_at == initial_trust.last_failure_at);
                        CHECK(runtime.accepted_transactions.empty());
                        CHECK(runtime.key_resolution_failures.empty());
                        CHECK(calls == 0U);
                        CHECK(accepted == 0U);
                        CHECK(runtime.key_resolutions_in_flight == (denial == 0U ? 1U : 0U));
                        runtime.key_resolutions_in_flight = 0U;
                        runtime.key_resolution_buckets.clear();
                        runtime.config.key_resolution_per_ip_rate = {1U, 3600U};
                        auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);
                        CHECK(retry.status == 200U);
                        CHECK(calls == 1U);
                        CHECK(accepted == 1U);
                    }
                }
            }
        }

        AND_WHEN("the authorising key is cached while both source budget and outbound slots are exhausted")
        {
            THEN("transaction and membership authorization verify the cached signature without borrowing a slot")
            {
                for (auto const membership_endpoint : {false, true})
                {
                    auto config = runtime_config();
                    config.key_resolution_max_in_flight = 1U;
                    config.key_resolution_per_ip_rate = {1U, 3600U};
                    auto runtime = merovingian::federation::make_federation_runtime_state(config);
                    merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, seed));
                    auto const cached_key = remote_for(authoriser, key_id, seed).signing_key;
                    runtime.cached_pdu_key_lookup =
                        [cached_key](auto server,
                                     auto id) -> std::optional<merovingian::federation::FederationKeyRecord> {
                        return server == cached_key.server_name && id == cached_key.key_id ? std::optional{cached_key}
                                                                                           : std::nullopt;
                    };
                    auto calls = std::size_t{};
                    auto accepted = std::size_t{};
                    runtime.remote_key_resolver =
                        [&calls](auto, auto) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                        ++calls;
                        return std::nullopt;
                    };
                    runtime.membership_acceptor =
                        [&accepted](auto, auto, auto, auto const&) -> merovingian::federation::MembershipAcceptResult {
                        ++accepted;
                        return {.accepted = true, .status = 200U};
                    };
                    runtime.pdu_sink = [&accepted](auto const&) -> merovingian::federation::PduIngestionResult {
                        ++accepted;
                        return {merovingian::federation::PduIngestionStatus::accepted, {}};
                    };
                    auto request =
                        signed_request(origin, key_id, seed,
                                       membership_endpoint ? encoded.output : transaction_body(origin, encoded.output));
                    request.remote_addr = "198.51.100.7";
                    if (membership_endpoint)
                    {
                        request.target = "/_matrix/federation/v2/send_join/!room:example.org/" + pdu.event_id;
                        request.signature = merovingian::federation::make_federation_signature(
                            request.origin, request.destination, request.method, request.target, request.body,
                            merovingian::federation::test::keypair_from_seed(seed).secret_key);
                    }
                    runtime.key_resolutions_in_flight = 1U;
                    runtime.key_resolution_buckets.push_back(
                        {request.remote_addr, 1U, std::chrono::steady_clock::now()});
                    auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    CHECK(response.status == 200U);
                    CHECK(calls == 0U);
                    CHECK(accepted == 1U);
                    CHECK(runtime.key_resolutions_in_flight == 1U);
                    CHECK(runtime.key_resolution_buckets.front().resolutions_seen == 1U);
                    CHECK(runtime.key_resolution_failures.empty());
                }
            }
        }
    }
}

// With several authorising-server keys listed, a local admission denial on one candidate must stay
// a retryable 503 even when a later candidate fails for another reason, and must not override a
// later candidate that verifies. On /send a 403 is a per-PDU error in a completed transaction, so
// losing the denial would lose a valid join.
SCENARIO("A local key-resolution denial on one authorising key neither hides a later verification nor "
         "becomes a refusal",
         "[federation][inbound][security][fed10][fed10-authorising-overload][evt1]")
{
    GIVEN("a join signed by its sender, whose authorising-server entry lists a cold key first")
    {
        auto const origin = std::string{"joining.example.org"};
        auto const authoriser = std::string{"authoriser.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"authorising-overload-key"};
        auto const* policy = merovingian::rooms::find_room_version_policy("12");
        REQUIRE(policy != nullptr);
        auto const sign_with = [&](merovingian::canonicaljson::Value const& event, std::string const& server) {
            auto store = FederationTestSigningStore{
                merovingian::crypto::SigningKeyRecord{
                                                      server, key_id,
                                                      merovingian::crypto::Ed25519PublicKey{
                        remote_for(server, key_id, seed).signing_key.public_key_bytes},
                                                      true}
            };
            auto provider = FederationTestEd25519Provider{seed};
            auto const signed_event =
                merovingian::events::sign_event_for_server(event, *policy, store, provider, server);
            REQUIRE(signed_event.error.empty());
            return parse_auth_json(signed_event.event_json);
        };
        auto const by_sender = sign_with(
            with_correct_content_hash(parse_auth_json(
                "{\"auth_events\":[],\"content\":{\"join_authorised_via_users_server\":"
                "\"@admin:authoriser.example.org\",\"membership\":\"join\"},\"depth\":1,\"origin_server_ts\":1,"
                "\"prev_events\":[],\"room_id\":\"!room:example.org\",\"sender\":\"@alice:joining.example.org\","
                "\"state_key\":\"@alice:joining.example.org\",\"type\":\"m.room.member\"}")),
            origin);
        auto const junk = std::string(86U, 'A');
        // Puts `entries` (already-quoted "key":"value" pairs) first under the
        // authorising server, creating its entry when the event has none.
        auto const with_authoriser_entries_first = [&](merovingian::canonicaljson::Value const& event,
                                                       std::string const& entries) {
            auto const serialized = merovingian::canonicaljson::serialize_canonical(event);
            REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
            auto text = serialized.output;
            auto const existing = "\"" + authoriser + "\":{";
            if (auto const at = text.find(existing); at != std::string::npos)
            {
                text.insert(at + existing.size(), entries + ",");
            }
            else
            {
                auto const marker = std::string_view{"\"signatures\":{"};
                auto const sig_at = text.find(marker);
                REQUIRE(sig_at != std::string::npos);
                text.insert(sig_at + marker.size(), existing + entries + "},");
            }
            return parse_auth_json(text);
        };
        auto const cold_entry = "\"ed25519:aaa_cold\":\"" + junk + "\"";
        auto const authoriser_key = remote_for(authoriser, key_id, seed).signing_key;

        // Main's admission is full, so the cold key's lookup is locally denied;
        // the genuine key is cached and needs no slot; "ed25519:aaa_failed" is
        // in the negative cache and fails without asking for one.
        auto const run = [&](merovingian::canonicaljson::Value const& event, bool membership_endpoint) {
            auto const encoded = merovingian::canonicaljson::serialize_canonical(event);
            REQUIRE(encoded.error == merovingian::canonicaljson::CanonicalJsonError::none);
            auto config = runtime_config();
            config.key_resolution_max_in_flight = 1U;
            config.key_resolution_per_ip_rate = {1U, 3600U};
            auto runtime = merovingian::federation::make_federation_runtime_state(config);
            merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, seed));
            runtime.key_resolutions_in_flight = 1U;
            runtime.key_resolution_failures.push_back(
                {authoriser, "ed25519:aaa_failed", std::chrono::steady_clock::now() + std::chrono::hours{1}});
            runtime.cached_pdu_key_lookup =
                [authoriser_key](auto server, auto id) -> std::optional<merovingian::federation::FederationKeyRecord> {
                return server == authoriser_key.server_name && id == authoriser_key.key_id
                           ? std::optional{authoriser_key}
                           : std::nullopt;
            };
            runtime.remote_key_resolver =
                [](std::string_view,
                   std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                return std::nullopt;
            };
            auto accepted = std::size_t{};
            runtime.membership_acceptor = [&accepted](auto, auto, auto,
                                                      auto const&) -> merovingian::federation::MembershipAcceptResult {
                ++accepted;
                return {.accepted = true, .status = 200U};
            };
            runtime.pdu_sink = [&accepted](auto const&) -> merovingian::federation::PduIngestionResult {
                ++accepted;
                return {merovingian::federation::PduIngestionStatus::accepted, {}};
            };
            auto const pdu = merovingian::federation::parse_federation_pdu(encoded.output);
            auto request = signed_request(
                origin, key_id, seed, membership_endpoint ? encoded.output : transaction_body(origin, encoded.output));
            request.remote_addr = "198.51.100.7";
            if (membership_endpoint)
            {
                request.target = "/_matrix/federation/v2/send_join/!room:example.org/" + pdu.event_id;
                request.signature = merovingian::federation::make_federation_signature(
                    request.origin, request.destination, request.method, request.target, request.body,
                    merovingian::federation::test::keypair_from_seed(seed).secret_key);
            }
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
            return std::pair{response.status, accepted};
        };

        WHEN("the genuine authorising key, listed after the denied one, verifies")
        {
            auto const event = with_authoriser_entries_first(sign_with(by_sender, authoriser), cold_entry);

            THEN("the join is accepted on both /send and send_join")
            {
                for (auto const membership_endpoint : {false, true})
                {
                    CAPTURE(membership_endpoint);
                    auto const [status, accepted] = run(event, membership_endpoint);
                    CHECK(status == 200U);
                    CHECK(accepted == 1U);
                }
            }
        }

        WHEN("the only other listed key fails resolution after the denied one")
        {
            auto const event =
                with_authoriser_entries_first(by_sender, cold_entry + ",\"ed25519:aaa_failed\":\"" + junk + "\"");

            THEN("the outcome stays a retryable 503 and nothing is accepted")
            {
                for (auto const membership_endpoint : {false, true})
                {
                    CAPTURE(membership_endpoint);
                    auto const [status, accepted] = run(event, membership_endpoint);
                    CHECK(status == 503U);
                    CHECK(accepted == 0U);
                }
            }
        }
    }
}

SCENARIO("A restricted join must be cryptographically signed by the authorising user's server",
         "[federation][inbound][security][evt1]")
{
    // Matrix v1.19 rooms/v10.md auth rule 4.2.1: "If content has a
    // join_authorised_via_users_server key: If the event is not validly signed
    // by the homeserver of the user ID denoted by the key, reject."
    GIVEN("a v10 join naming a user on another server, signed by its sender")
    {
        auto const origin = std::string{"joining.example.org"};
        auto const authoriser = std::string{"authoriser.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"evt1-authorising-key"};
        auto const other_seed = std::string{"evt1-not-the-authorising-key"};
        auto const* policy = merovingian::rooms::find_room_version_policy("10");
        REQUIRE(policy != nullptr);

        auto const sign_with = [&](merovingian::canonicaljson::Value const& event, std::string const& server,
                                   std::string const& key_seed) {
            auto store = FederationTestSigningStore{
                merovingian::crypto::SigningKeyRecord{
                                                      server, key_id,
                                                      merovingian::crypto::Ed25519PublicKey{
                        remote_for(server, key_id, key_seed).signing_key.public_key_bytes},
                                                      true}
            };
            auto provider = FederationTestEd25519Provider{key_seed};
            auto const signed_event =
                merovingian::events::sign_event_for_server(event, *policy, store, provider, server);
            REQUIRE(signed_event.error.empty());
            return parse_auth_json(signed_event.event_json);
        };
        auto const member_json =
            std::string{"{\"auth_events\":[],\"content\":{\"membership\":\"join\","
                        "\"join_authorised_via_users_server\":\"@admin:authoriser.example.org\"},\"depth\":1,"
                        "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
                        "\"sender\":\"@alice:joining.example.org\",\"state_key\":\"@alice:joining.example.org\","
                        "\"type\":\"m.room.member\"}"};
        auto const plain_member_json =
            std::string{"{\"auth_events\":[],\"content\":{\"membership\":\"join\"},\"depth\":1,"
                        "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
                        "\"sender\":\"@alice:joining.example.org\",\"state_key\":\"@alice:joining.example.org\","
                        "\"type\":\"m.room.member\"}"};
        auto const message_json =
            std::string{"{\"auth_events\":[],\"content\":{\"body\":\"hi\","
                        "\"join_authorised_via_users_server\":\"@admin:authoriser.example.org\"},\"depth\":1,"
                        "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
                        "\"sender\":\"@alice:joining.example.org\",\"type\":\"m.room.message\"}"};

        auto const join_by_sender = sign_with(with_correct_content_hash(parse_auth_json(member_json)), origin, seed);
        auto const join_by_both = sign_with(join_by_sender, authoriser, seed);
        auto const join_forged_by_wrong_key = sign_with(join_by_sender, authoriser, other_seed);
        // A non-empty, well-formed base64 value under the authorising server
        // that is not a signature of this event at all.
        auto const join_garbage_signature = [&] {
            auto const serialized = merovingian::canonicaljson::serialize_canonical(join_by_sender);
            REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
            auto text = serialized.output;
            auto const marker = std::string_view{"\"signatures\":{"};
            auto const at = text.find(marker);
            REQUIRE(at != std::string::npos);
            text.insert(at + marker.size(),
                        "\"" + authoriser + "\":{\"" + key_id + "\":\"" + std::string(86U, 'A') + "\"},");
            return parse_auth_json(text);
        }();

        auto const authoriser_key = remote_for(authoriser, key_id, seed).signing_key;
        auto verifier = FederationTestVerifyingProvider{};
        auto resolver_calls = std::size_t{};
        auto const resolver_returning = [&resolver_calls](merovingian::federation::VerificationKeyResolution result) {
            return merovingian::federation::AuthorisingKeyResolver{
                [&resolver_calls, result = std::move(result)](std::string_view, std::string_view) {
                    ++resolver_calls;
                    return result;
                }};
        };

        WHEN("the event does not carry join_authorised_via_users_server")
        {
            auto const event = sign_with(with_correct_content_hash(parse_auth_json(plain_member_json)), origin, seed);
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver_returning({}), verifier);

            THEN("it is accepted without resolving any key")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
                CHECK(resolver_calls == 0U);
            }
        }

        AND_WHEN("a non-membership event carries the field in its content")
        {
            auto const event = sign_with(with_correct_content_hash(parse_auth_json(message_json)), origin, seed);
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver_returning({}), verifier);

            THEN("it is accepted, because the rule applies to m.room.member only")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
                CHECK(resolver_calls == 0U);
            }
        }

        AND_WHEN("the authorising server's signature is absent")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_by_sender, *policy, resolver_returning({authoriser_key, false}), verifier);

            THEN("it is refused with 403")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }

        AND_WHEN("the authorising server's entry holds a non-empty but garbage signature")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_garbage_signature, *policy, resolver_returning({authoriser_key, false}), verifier);

            THEN("it is refused with 403 although a signature entry is structurally present")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }

        AND_WHEN("the authorising server's entry is a signature made with a different key")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_forged_by_wrong_key, *policy, resolver_returning({authoriser_key, false}), verifier);

            THEN("it is refused with 403")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }

        AND_WHEN("the authorising server's key cannot be resolved")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_by_both, *policy, resolver_returning({std::nullopt, false}), verifier);

            THEN("it is refused with 403")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
                CHECK(resolver_calls == 1U);
            }
        }

        AND_WHEN("the resolved key belongs to a different server")
        {
            auto const wrong_server_key = remote_for("elsewhere.example.org", key_id, seed).signing_key;
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_by_both, *policy, resolver_returning({wrong_server_key, false}), verifier);

            THEN("it is refused with 403 even though the signature would verify under that key")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }

        AND_WHEN("local admission denies the key resolution")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_by_both, *policy, resolver_returning({std::nullopt, true}), verifier);

            THEN("it is a retryable 503, not a verdict on the signature")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 503U);
            }
        }

        AND_WHEN("the authorising server validly signed the event and its key resolves")
        {
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                join_by_both, *policy, resolver_returning({authoriser_key, false}), verifier);

            THEN("it is accepted")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
                CHECK(resolver_calls == 1U);
            }
        }
    }
}

// rooms/v10.md rule 4.2.1 (v12.md rule 5.2.1) applies when content HAS a
// join_authorised_via_users_server key: "If the event is not validly signed by the homeserver of
// the user ID denoted by the key, reject." A value that is not a user ID denotes no homeserver, so
// the event cannot be validly signed by one: it is refused, never treated as an absent key.
SCENARIO("A join whose join_authorised_via_users_server is not a user ID, or whose authorising "
         "signature is malformed, is refused",
         "[federation][inbound][security][evt1]")
{
    GIVEN("v10 and v12 joins signed by their sender, and a resolver that knows the authorising server")
    {
        auto const origin = std::string{"joining.example.org"};
        auto const authoriser = std::string{"authoriser.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"evt1-authorising-key"};
        auto const version = GENERATE(std::string{"10"}, std::string{"12"});
        CAPTURE(version);
        auto const* policy = merovingian::rooms::find_room_version_policy(version);
        REQUIRE(policy != nullptr);
        auto const sign_with = [&](merovingian::canonicaljson::Value const& event, std::string const& server,
                                   std::string const& key_seed) {
            auto store = FederationTestSigningStore{
                merovingian::crypto::SigningKeyRecord{
                                                      server, key_id,
                                                      merovingian::crypto::Ed25519PublicKey{
                        remote_for(server, key_id, key_seed).signing_key.public_key_bytes},
                                                      true}
            };
            auto provider = FederationTestEd25519Provider{key_seed};
            auto const signed_event =
                merovingian::events::sign_event_for_server(event, *policy, store, provider, server);
            REQUIRE(signed_event.error.empty());
            return parse_auth_json(signed_event.event_json);
        };
        // A join whose content.join_authorised_via_users_server is the raw JSON `value`.
        auto const join_naming = [&](std::string const& value) {
            return sign_with(with_correct_content_hash(parse_auth_json(
                                 "{\"auth_events\":[],\"content\":{\"join_authorised_via_users_server\":" + value +
                                 ",\"membership\":\"join\"},\"depth\":1,\"origin_server_ts\":1,\"prev_events\":[],"
                                 "\"room_id\":\"!room:example.org\",\"sender\":\"@alice:joining.example.org\","
                                 "\"state_key\":\"@alice:joining.example.org\",\"type\":\"m.room.member\"}")),
                             origin, seed);
        };
        // Replaces the authorising server's signature value with `signature`.
        auto const with_authoriser_signature = [&](merovingian::canonicaljson::Value const& event,
                                                   std::string const& signature) {
            auto const serialized = merovingian::canonicaljson::serialize_canonical(event);
            REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
            auto text = serialized.output;
            auto const marker = std::string_view{"\"signatures\":{"};
            auto const at = text.find(marker);
            REQUIRE(at != std::string::npos);
            text.insert(at + marker.size(), "\"" + authoriser + "\":{\"" + key_id + "\":\"" + signature + "\"},");
            return parse_auth_json(text);
        };
        auto const authoriser_key = remote_for(authoriser, key_id, seed).signing_key;
        auto verifier = FederationTestVerifyingProvider{};
        auto resolver_calls = std::size_t{};
        auto const resolver =
            merovingian::federation::AuthorisingKeyResolver{[&](std::string_view server, std::string_view id) {
                ++resolver_calls;
                if (server == authoriser && id == key_id)
                {
                    return merovingian::federation::VerificationKeyResolution{authoriser_key};
                }
                return merovingian::federation::VerificationKeyResolution{};
            }};

        WHEN("the key's value is not a user ID")
        {
            auto const value = GENERATE(std::string{"5"}, std::string{"{}"}, std::string{"\"admin\""},
                                        std::string{"\"\""}, std::string{"\"@admin\""}, std::string{"\"@admin:\""});
            CAPTURE(value);
            auto const event = join_naming(value);
            resolver_calls = 0U;
            auto const decision =
                merovingian::federation::verify_join_authorising_server_signature(event, *policy, resolver, verifier);

            THEN("the join is refused without looking up any key")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
                CHECK(resolver_calls == 0U);
            }
        }

        WHEN("the authorising server's signature is not valid unpadded base64 of the right length")
        {
            auto const signature = GENERATE(std::string(43U, 'A'), std::string(85U, 'A'), std::string{"!!!!"},
                                            std::string(86U, '*'), std::string{});
            auto const event = with_authoriser_signature(join_naming("\"@admin:authoriser.example.org\""), signature);

            THEN("the join is refused")
            {
                auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                    event, *policy, resolver, verifier);
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }

        WHEN("the join is validly signed by the authorising server")
        {
            auto const event = sign_with(join_naming("\"@admin:authoriser.example.org\""), authoriser, seed);
            auto const decision =
                merovingian::federation::verify_join_authorising_server_signature(event, *policy, resolver, verifier);

            THEN("it is accepted")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
            }
        }

        WHEN("the join is signed for the authorising server with another key")
        {
            auto const event =
                sign_with(join_naming("\"@admin:authoriser.example.org\""), authoriser, "not-the-authoriser-seed");
            auto const decision =
                merovingian::federation::verify_join_authorising_server_signature(event, *policy, resolver, verifier);

            THEN("it is refused")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
            }
        }
    }
}

// rooms/v10.md rule 4.2.1 asks whether the event is validly signed by the authorising user's
// homeserver: any one of that server's keys will do. The signatures object is not covered by the
// signature, so whoever relays the event can add key IDs under the authorising server; a junk ID
// listed first must not hide the genuine signature. Each candidate may cost a key fetch, so only
// the first max_authorising_signature_keys are tried.
SCENARIO("A restricted join is accepted when any listed authorising-server key verifies",
         "[federation][inbound][security][evt1]")
{
    GIVEN("a v10 join signed by its sender and by the authorising server's genuine key")
    {
        auto const origin = std::string{"joining.example.org"};
        auto const authoriser = std::string{"authoriser.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const seed = std::string{"evt1-authorising-key"};
        auto const* policy = merovingian::rooms::find_room_version_policy("10");
        REQUIRE(policy != nullptr);
        auto const sign_with = [&](merovingian::canonicaljson::Value const& event, std::string const& server) {
            auto store = FederationTestSigningStore{
                merovingian::crypto::SigningKeyRecord{
                                                      server, key_id,
                                                      merovingian::crypto::Ed25519PublicKey{
                        remote_for(server, key_id, seed).signing_key.public_key_bytes},
                                                      true}
            };
            auto provider = FederationTestEd25519Provider{seed};
            auto const signed_event =
                merovingian::events::sign_event_for_server(event, *policy, store, provider, server);
            REQUIRE(signed_event.error.empty());
            return parse_auth_json(signed_event.event_json);
        };
        auto const member_json =
            std::string{"{\"auth_events\":[],\"content\":{\"membership\":\"join\","
                        "\"join_authorised_via_users_server\":\"@admin:authoriser.example.org\"},\"depth\":1,"
                        "\"origin_server_ts\":1,\"prev_events\":[],\"room_id\":\"!room:example.org\","
                        "\"sender\":\"@alice:joining.example.org\",\"state_key\":\"@alice:joining.example.org\","
                        "\"type\":\"m.room.member\"}"};
        auto const join_by_both =
            sign_with(sign_with(with_correct_content_hash(parse_auth_json(member_json)), origin), authoriser);
        // Lists `junk_key_ids` under the authorising server ahead of the genuine
        // key, each with a well-formed base64 value that signs nothing.
        auto const with_junk_keys_first = [&](std::vector<std::string> const& junk_key_ids) {
            auto const serialized = merovingian::canonicaljson::serialize_canonical(join_by_both);
            REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
            auto text = serialized.output;
            auto const marker = "\"" + authoriser + "\":{";
            auto const at = text.find(marker);
            REQUIRE(at != std::string::npos);
            auto junk = std::string{};
            for (auto const& junk_key_id : junk_key_ids)
            {
                junk += "\"" + junk_key_id + "\":\"" + std::string(86U, 'A') + "\",";
            }
            text.insert(at + marker.size(), junk);
            auto event = parse_auth_json(text);
            auto const first = merovingian::federation::join_authorising_signature_key(event);
            REQUIRE(first.has_value());
            REQUIRE_FALSE(first->key_ids.empty());
            REQUIRE(first->key_ids.front() == junk_key_ids.front());
            return event;
        };
        auto const genuine_key = remote_for(authoriser, key_id, seed).signing_key;
        auto const resolvable_wrong_key = remote_for(authoriser, "ed25519:aaa_rotated", "a-different-seed").signing_key;
        auto verifier = FederationTestVerifyingProvider{};
        auto resolver_calls = std::size_t{};
        // Knows the genuine key and, optionally, one key that verifies nothing;
        // `denied_key_id` answers with a local admission denial.
        auto const resolver = [&](bool knows_wrong_key, std::string denied_key_id = {}) {
            return merovingian::federation::AuthorisingKeyResolver{
                [&, knows_wrong_key, denied_key_id](std::string_view server, std::string_view id) {
                    ++resolver_calls;
                    if (server != authoriser)
                    {
                        return merovingian::federation::VerificationKeyResolution{};
                    }
                    if (id == denied_key_id)
                    {
                        return merovingian::federation::VerificationKeyResolution{std::nullopt, true};
                    }
                    if (id == key_id)
                    {
                        return merovingian::federation::VerificationKeyResolution{genuine_key};
                    }
                    if (knows_wrong_key && id == resolvable_wrong_key.key_id)
                    {
                        return merovingian::federation::VerificationKeyResolution{resolvable_wrong_key};
                    }
                    return merovingian::federation::VerificationKeyResolution{};
                }};
        };

        WHEN("an unknown key ID is listed before the genuine one")
        {
            auto const event = with_junk_keys_first({"ed25519:aaa_unknown"});
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(false), verifier);

            THEN("the genuine signature is found and the join is accepted")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
            }
        }

        WHEN("a key that resolves but does not verify is listed before the genuine one")
        {
            auto const event = with_junk_keys_first({resolvable_wrong_key.key_id});
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(true), verifier);

            THEN("the join is still accepted on the genuine key")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
            }
        }

        WHEN("more junk key IDs than the candidate limit are listed before the genuine one")
        {
            auto junk = std::vector<std::string>{};
            for (auto i = std::size_t{0U}; i < merovingian::federation::max_authorising_signature_keys; ++i)
            {
                junk.push_back("ed25519:aaa_junk" + std::to_string(i));
            }
            auto const event = with_junk_keys_first(junk);
            resolver_calls = 0U;
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(false), verifier);

            THEN("the join is refused and no more than the limit of keys is looked up")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 403U);
                CHECK(resolver_calls <= merovingian::federation::max_authorising_signature_keys);
            }
        }

        WHEN("the only key that could verify is refused by local admission")
        {
            auto const event = with_junk_keys_first({"ed25519:aaa_unknown"});
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(false, key_id), verifier);

            THEN("the refusal is a retryable 503, not a verdict on the signature")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 503U);
            }
        }

        // A caller with a wall-clock budget (backfill) passes its deadline: each
        // candidate may be a remote key fetch, and none may start once it has passed.
        WHEN("the caller's deadline has already passed")
        {
            auto const event = with_junk_keys_first({"ed25519:aaa_unknown"});
            resolver_calls = 0U;
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(false), verifier, std::chrono::steady_clock::now());

            THEN("no key is looked up and the outcome is a deadline 504, not a verdict on the signature")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 504U);
                CHECK(resolver_calls == 0U);
            }
        }

        WHEN("the deadline passes while the first candidate is being looked up")
        {
            auto const event = with_junk_keys_first({"ed25519:aaa_unknown"});
            resolver_calls = 0U;
            // Wide enough that the verifier reliably reaches its first deadline
            // check in time on a slow or sanitizer CI runner; the first lookup
            // then sleeps past it, so only the second is cut off.
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{500};
            auto const slow_first = merovingian::federation::AuthorisingKeyResolver{
                [&, inner = resolver(false)](std::string_view server, std::string_view id) {
                    if (resolver_calls == 0U)
                    {
                        std::this_thread::sleep_until(deadline + std::chrono::milliseconds{20});
                    }
                    return inner(server, id);
                }};
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, slow_first, verifier, deadline);

            THEN("the genuine key listed next is not looked up and the outcome is a deadline 504")
            {
                CHECK_FALSE(decision.accepted);
                CHECK(decision.status == 504U);
                CHECK(resolver_calls == 1U);
            }
        }

        WHEN("the deadline is still ahead")
        {
            auto const event = with_junk_keys_first({"ed25519:aaa_unknown"});
            auto const decision = merovingian::federation::verify_join_authorising_server_signature(
                event, *policy, resolver(false), verifier, std::chrono::steady_clock::now() + std::chrono::minutes{1});

            THEN("every candidate is tried and the genuine key verifies")
            {
                CHECK(decision.accepted);
                CHECK(decision.status == 200U);
            }
        }
    }
}

SCENARIO("Mixed negative-cache failure and local overload preserve genuine trust penalties and defer EDUs",
         "[federation][inbound][fed10][fed10-mixed-edu]")
{
    GIVEN("an authenticated relay, one negatively cached sender and a valid sender")
    {
        auto const relay = std::string{"relay.example.org"};
        auto const failed_sender = std::string{"failed-sender.example.org"};
        auto const valid_sender = std::string{"valid-sender.example.org"};
        auto const key_id = std::string{"ed25519:mixed"};
        REQUIRE(sodium_init() >= 0);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const pdus =
            std::vector{signed_json_pdu(failed_sender, key_id, seed), signed_json_pdu(valid_sender, key_id, seed)};
        auto parsed = merovingian::canonicaljson::parse_lossless(transaction_body_pdus(relay, pdus));
        REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
        auto body = std::get<merovingian::canonicaljson::Object>(parsed.value.storage());
        std::erase_if(body, [](auto const& member) {
            return member.key == "edus";
        });
        body.push_back(merovingian::canonicaljson::make_member(
            "edus",
            merovingian::canonicaljson::Value{
                merovingian::canonicaljson::Array{merovingian::canonicaljson::Value{merovingian::canonicaljson::Object{
                    merovingian::canonicaljson::make_member("edu_type",
                                                            merovingian::canonicaljson::Value{std::string{"m.typing"}}),
                    merovingian::canonicaljson::make_member(
                        "content",
                        merovingian::canonicaljson::Value{merovingian::canonicaljson::Object{
                            merovingian::canonicaljson::make_member(
                                "room_id", merovingian::canonicaljson::Value{std::string{"!room:example.org"}}),
                            merovingian::canonicaljson::make_member(
                                "user_id", merovingian::canonicaljson::Value{std::string{"@alice:relay.example.org"}}),
                            merovingian::canonicaljson::make_member("typing",
                                                                    merovingian::canonicaljson::Value{true})}})}}}
        }));
        auto const serialized =
            merovingian::canonicaljson::serialize_canonical(merovingian::canonicaljson::Value{std::move(body)});
        REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
        auto request = signed_request(relay, key_id, seed, serialized.output);
        request.remote_addr = "192.0.2.41";

        WHEN("core or main-relay admission denies the otherwise valid PDU")
        {
            THEN("only the genuine failure changes trust, no EDU is dispatched, and the unchanged transaction retries")
            {
                for (auto const main_denial : {false, true})
                {
                    CAPTURE(main_denial);
                    auto config = runtime_config();
                    config.key_resolution_max_in_flight = 1U;
                    auto runtime = merovingian::federation::make_federation_runtime_state(config);
                    merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
                    runtime.remotes.front().trust.consecutive_failures = 1U;
                    runtime.key_resolution_failures.push_back(
                        {failed_sender, key_id, std::chrono::steady_clock::now() + std::chrono::seconds{60}});
                    auto raw_calls = std::atomic<std::size_t>{0U};
                    runtime.remote_key_resolver =
                        [&raw_calls](auto, auto) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
                        ++raw_calls;
                        return std::nullopt;
                    };
                    runtime.cached_pdu_key_lookup = [&, main_denial](std::string_view server, std::string_view id)
                        -> std::optional<merovingian::federation::FederationKeyRecord> {
                        if (main_denial && server == valid_sender)
                            return remote_for(std::string{server}, std::string{id}, seed).signing_key;
                        return std::nullopt;
                    };
                    runtime.key_resolutions_in_flight = main_denial ? 0U : 1U;
                    auto sink_calls = std::size_t{};
                    auto edu_calls = std::size_t{};
                    runtime.pdu_sink = [&sink_calls](auto const&) -> merovingian::federation::PduIngestionResult {
                        ++sink_calls;
                        return {merovingian::federation::PduIngestionStatus::main_overloaded,
                                "main admission deferred"};
                    };
                    runtime.edu_sink = [&edu_calls](auto const&) -> merovingian::federation::EduDispositionResult {
                        ++edu_calls;
                        return {merovingian::federation::EduDispositionStatus::accepted, {}};
                    };
                    auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    CHECK(response.status == 503U);
                    // F-22 (ADR-0346): the failed sender's PDU is relayed, so it is not charged; the
                    // penalty kept across a local denial is covered for the peer's own PDUs by the
                    // "local denial mixed with the peer's own forged PDU" scenario.
                    CHECK(runtime.remotes.front().trust.consecutive_failures == 1U);
                    CHECK(runtime.accepted_transactions.empty());
                    CHECK(edu_calls == 0U);
                    CHECK(raw_calls.load() == 0U);
                    CHECK(sink_calls == (main_denial ? 1U : 0U));
                    CHECK(runtime.key_resolutions_in_flight == (main_denial ? 0U : 1U));

                    runtime.key_resolutions_in_flight = 0U;
                    runtime.cached_pdu_key_lookup = [&seed](std::string_view server, std::string_view id) {
                        return std::optional{remote_for(std::string{server}, std::string{id}, seed).signing_key};
                    };
                    runtime.pdu_sink = [](auto const&) -> merovingian::federation::PduIngestionResult {
                        return {merovingian::federation::PduIngestionStatus::accepted, {}};
                    };
                    auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    CHECK(retry.status == 200U);
                    CHECK(edu_calls == 1U);
                    CHECK(runtime.accepted_transactions.size() == 1U);
                    CHECK(runtime.remotes.front().trust.consecutive_failures == 0U);
                    CHECK(raw_calls.load() == 0U);
                }
            }
        }
    }
}

SCENARIO("Sender lookups share a runtime-wide in-flight cap",
         "[federation][inbound][key-resolution][security][fed10][fed10-inflight]")
{
    GIVEN("two signed relay transactions and one outbound resolution held open")
    {
        auto config = runtime_config();
        config.join_parallelism = 4U;
        config.key_resolution_max_in_flight = 1U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
        auto entered = std::promise<void>{};
        auto entered_future = entered.get_future();
        auto release = std::promise<void>{};
        auto release_future = release.get_future().share();
        auto calls = std::atomic<std::size_t>{0U};
        runtime.remote_key_cache_probe = [](std::string_view server, std::string_view) {
            return server == "cached.example.org";
        };
        runtime.remote_key_resolver =
            [&calls, &entered, release_future,
             seed](std::string_view server,
                   std::string_view id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server == "cached.example.org")
            {
                return remote_for(std::string{server}, std::string{id}, seed);
            }
            ++calls;
            if (server == "first.example.org")
            {
                entered.set_value();
                release_future.wait();
            }
            return std::nullopt;
        };
        auto make_request = [&](std::string const& sender, std::string const& transaction) {
            auto request =
                signed_request(relay, key_id, seed, transaction_body(relay, signed_json_pdu(sender, key_id, seed)));
            request.remote_addr = "198.51.100.7";
            request.target = "/_matrix/federation/v1/send/" + transaction;
            request.signature = merovingian::federation::make_federation_signature(
                request.origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(seed).secret_key);
            return request;
        };
        auto const first = make_request("first.example.org", "held");
        auto const second = make_request("second.example.org", "overlap");
        auto const retry = make_request("second.example.org", "after-release");
        auto const warm =
            signed_request("cached.example.org", key_id, seed, transaction_body("cached.example.org", ""));

        WHEN("another transaction arrives before the first resolution is released")
        {
            auto pending = std::async(std::launch::async, [&runtime, first] {
                return merovingian::federation::handle_inbound_federation_request(runtime, first);
            });
            auto const ready = entered_future.wait_for(std::chrono::seconds{5}) == std::future_status::ready;
            auto overlapping = merovingian::federation::FederationResponse{};
            auto warm_response = merovingian::federation::FederationResponse{};
            auto held_count = std::uint32_t{};
            auto calls_during_overlap = std::size_t{};
            try
            {
                if (ready)
                {
                    warm_response = merovingian::federation::handle_inbound_federation_request(runtime, warm);
                    overlapping = merovingian::federation::handle_inbound_federation_request(runtime, second);
                    auto const guard = runtime.mutex.acquire();
                    held_count = runtime.key_resolutions_in_flight;
                    calls_during_overlap = calls.load();
                }
            }
            catch (...)
            {
                release.set_value();
                throw;
            }
            release.set_value();
            auto const first_response = pending.get();
            auto const retry_response = merovingian::federation::handle_inbound_federation_request(runtime, retry);

            THEN("overload reaches no resolver and does not poison the later retry")
            {
                REQUIRE(ready);
                CHECK(warm_response.status == 200U);
                CHECK(overlapping.status == 503U);
                CHECK(first_response.status == 200U);
                CHECK(retry_response.status == 200U);
                CHECK(held_count == 1U);
                CHECK(calls_during_overlap == 1U);
                CHECK(calls.load() == 2U);
                CHECK(runtime.key_resolutions_in_flight == 0U);
                CHECK(runtime.key_resolution_failures.size() == 2U);
            }
        }
    }
}

#ifdef __linux__
SCENARIO("Throwing sender resolvers release both admission and scheduling slots",
         "[federation][inbound][key-resolution][security][fed10][fed10-exception]")
{
    GIVEN("two sender PDUs, one scheduling slot and a resolver that throws on its first call")
    {
        auto config = runtime_config();
        config.join_parallelism = 1U;
        config.key_resolution_max_in_flight = 1U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, key_id, seed));
        auto calls = std::atomic<std::size_t>{0U};
        runtime.remote_key_resolver =
            [&calls](std::string_view,
                     std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (calls.fetch_add(1U) == 0U)
            {
                throw std::runtime_error{"injected resolver failure"};
            }
            return std::nullopt;
        };
        auto const request =
            signed_request(relay, key_id, seed,
                           transaction_body_pdus(relay, {signed_json_pdu("first.example.org", key_id, seed),
                                                         signed_json_pdu("second.example.org", key_id, seed)}));

        WHEN("the transaction is processed in an alarm-bounded child")
        {
            auto const pid = fork();
            REQUIRE(pid >= 0);
            if (pid == 0)
            {
                std::ignore = alarm(5U);
                try
                {
                    std::ignore = merovingian::federation::handle_inbound_federation_request(runtime, request);
                    _exit(2);
                }
                catch (std::runtime_error const&)
                {
                    _exit(runtime.key_resolutions_in_flight == 0U && calls.load() == 2U ? 0 : 3);
                }
                catch (...)
                {
                    _exit(4);
                }
            }
            auto status = int{};
            REQUIRE(waitpid(pid, &status, 0) == pid);

            THEN("the exception propagates without deadlock and both slots are returned")
            {
                REQUIRE(WIFEXITED(status));
                CHECK(WEXITSTATUS(status) == 0);
            }
        }
    }
}
#endif

SCENARIO("Parallel inbound /send resolves distinct relayed sender keys concurrently",
         "[federation][inbound][pdu][parallel][conformance]")
{
    GIVEN("a relayed transaction with four PDUs authored by distinct sender servers")
    {
        auto config = runtime_config();
        config.join_parallelism = 8U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const servers =
            std::vector<std::string>{"s1.example.org", "s2.example.org", "s3.example.org", "s4.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const tokens = std::vector<std::string>{"t1", "t2", "t3", "t4"};

        auto state = std::make_shared<CountingResolverState>();
        state->delay = std::chrono::milliseconds(200);
        for (auto i = std::size_t{0U}; i < servers.size(); ++i)
        {
            state->keys[{servers[i], key_id}] = remote_for(servers[i], key_id, tokens[i]);
        }
        runtime.remote_key_resolver = [state](std::string_view server_name, std::string_view request_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            state->calls.fetch_add(1U);
            state->record_concurrency();
            std::this_thread::sleep_for(state->delay);
            state->in_flight.fetch_sub(1U);
            auto const it = state->keys.find({std::string{server_name}, std::string{request_key_id}});
            if (it == state->keys.end())
            {
                return std::nullopt;
            }
            return it->second;
        };

        auto sink_count = std::atomic<std::size_t>{0U};
        runtime.pdu_sink =
            [&sink_count](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            sink_count.fetch_add(1U);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        auto pdus_json = std::vector<std::string>{};
        pdus_json.reserve(servers.size());
        for (auto i = std::size_t{0U}; i < servers.size(); ++i)
        {
            pdus_json.push_back(signed_json_pdu(servers[i], key_id, tokens[i]));
        }
        auto const request =
            signed_request(relay_origin, relay_key_id, relay_token, transaction_body_pdus(relay_origin, pdus_json));

        WHEN("the transaction is handled")
        {
            auto const start = std::chrono::steady_clock::now();
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const elapsed_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();

            THEN("all four PDUs are accepted and distinct sender keys are resolved concurrently")
            {
                // Spec MUST: signature from sender_domain(pdu.sender) is verified.
                // Parallel fan-out resolves the four distinct sender keys at once
                // rather than serially — peak concurrency > 1 and wall time is well
                // under the serial N*delay budget (4 * 200ms = 800ms).
                REQUIRE(response.status == 200U);
                REQUIRE(sink_count.load() == servers.size());
                REQUIRE(state->calls.load() == servers.size());
                REQUIRE(state->peak.load() >= 2U);
                REQUIRE(static_cast<std::int64_t>(elapsed_ms) < static_cast<std::int64_t>(servers.size() * 200));
            }
        }
    }
}

SCENARIO("Parallel inbound /send fail-closes relayed PDUs whose key resolution fails with HTTP 200",
         "[federation][inbound][pdu][parallel][security]")
{
    GIVEN("a relayed transaction with one resolvable PDU and one unresolvable PDU")
    {
        auto config = runtime_config();
        config.join_parallelism = 8U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const good_server = std::string{"good.example.org"};
        auto const bad_server = std::string{"bad.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const good_token = std::string{"good-token"};

        auto state = std::make_shared<CountingResolverState>();
        state->keys[{good_server, key_id}] = remote_for(good_server, key_id, good_token);
        // bad_server intentionally absent → resolver returns nullopt → fail-closed.
        runtime.remote_key_resolver = [state](std::string_view server_name, std::string_view request_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            state->calls.fetch_add(1U);
            state->record_concurrency();
            std::this_thread::sleep_for(state->delay);
            state->in_flight.fetch_sub(1U);
            auto const it = state->keys.find({std::string{server_name}, std::string{request_key_id}});
            if (it == state->keys.end())
            {
                return std::nullopt;
            }
            return it->second;
        };

        auto sink_count = std::atomic<std::size_t>{0U};
        runtime.pdu_sink =
            [&sink_count](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            sink_count.fetch_add(1U);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        auto const good_pdu = signed_json_pdu(good_server, key_id, good_token);
        auto const bad_pdu = signed_json_pdu(bad_server, key_id, "bad-token");
        auto const request = signed_request(relay_origin, relay_key_id, relay_token,
                                            transaction_body_pdus(relay_origin, {good_pdu, bad_pdu}));

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the resolvable PDU is accepted and the unresolvable PDU is rejected fail-closed at HTTP 200")
            {
                // Spec: /send returns HTTP 200 with per-PDU errors — never 4xx/5xx,
                // or Synapse backs off the whole destination. Fail-closed: a relayed
                // PDU whose sender-domain key cannot be resolved MUST be rejected,
                // not persisted unverified.
                REQUIRE(response.status == 200U);
                REQUIRE(response.body.find("\"error\"") != std::string::npos);
                REQUIRE(sink_count.load() == 1U);
                REQUIRE(state->calls.load() == 2U);
            }
        }
    }
}

SCENARIO("Parallel inbound /send resolves each distinct sender key once even with duplicate senders",
         "[federation][inbound][pdu][parallel]")
{
    GIVEN("a relayed transaction with two senders each authoring two PDUs")
    {
        auto config = runtime_config();
        config.join_parallelism = 8U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const s1 = std::string{"s1.example.org"};
        auto const s2 = std::string{"s2.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const t1 = std::string{"t1"};
        auto const t2 = std::string{"t2"};

        auto state = std::make_shared<CountingResolverState>();
        state->delay = std::chrono::milliseconds(100);
        state->keys[{s1, key_id}] = remote_for(s1, key_id, t1);
        state->keys[{s2, key_id}] = remote_for(s2, key_id, t2);
        runtime.remote_key_resolver = [state](std::string_view server_name, std::string_view request_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            state->calls.fetch_add(1U);
            state->record_concurrency();
            std::this_thread::sleep_for(state->delay);
            state->in_flight.fetch_sub(1U);
            auto const it = state->keys.find({std::string{server_name}, std::string{request_key_id}});
            if (it == state->keys.end())
            {
                return std::nullopt;
            }
            return it->second;
        };

        auto sink_count = std::atomic<std::size_t>{0U};
        runtime.pdu_sink =
            [&sink_count](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            sink_count.fetch_add(1U);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        // Four PDUs but only two distinct sender domains.
        auto const request = signed_request(
            relay_origin, relay_key_id, relay_token,
            transaction_body_pdus(relay_origin, {signed_json_pdu(s1, key_id, t1), signed_json_pdu(s1, key_id, t1),
                                                 signed_json_pdu(s2, key_id, t2), signed_json_pdu(s2, key_id, t2)}));

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the resolver runs once per distinct sender domain and every PDU is accepted")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(sink_count.load() == 4U);
                REQUIRE(state->calls.load() == 2U);
            }
        }
    }
}

SCENARIO("Parallel inbound /send with join_parallelism=1 resolves sender keys serially",
         "[federation][inbound][pdu][parallel]")
{
    GIVEN("a relayed transaction with two distinct sender domains and parallelism capped at 1")
    {
        auto config = runtime_config();
        config.join_parallelism = 1U; // serial: only one resolver call in-flight at a time
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const s1 = std::string{"s1.example.org"};
        auto const s2 = std::string{"s2.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const t1 = std::string{"t1"};
        auto const t2 = std::string{"t2"};

        auto state = std::make_shared<CountingResolverState>();
        state->delay = std::chrono::milliseconds(50);
        state->keys[{s1, key_id}] = remote_for(s1, key_id, t1);
        state->keys[{s2, key_id}] = remote_for(s2, key_id, t2);
        runtime.remote_key_resolver = [state](std::string_view server_name, std::string_view request_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            state->calls.fetch_add(1U);
            state->record_concurrency();
            std::this_thread::sleep_for(state->delay);
            state->in_flight.fetch_sub(1U);
            auto const it = state->keys.find({std::string{server_name}, std::string{request_key_id}});
            if (it == state->keys.end())
            {
                return std::nullopt;
            }
            return it->second;
        };

        auto sink_count = std::atomic<std::size_t>{0U};
        runtime.pdu_sink =
            [&sink_count](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            sink_count.fetch_add(1U);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        auto const request = signed_request(
            relay_origin, relay_key_id, relay_token,
            transaction_body_pdus(relay_origin, {signed_json_pdu(s1, key_id, t1), signed_json_pdu(s2, key_id, t2)}));

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("both PDUs are accepted and the resolver never ran more than one call concurrently")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(sink_count.load() == 2U);
                REQUIRE(state->calls.load() == 2U);
                // With parallelism=1 the semaphore ensures at most one in-flight
                // resolver call at any moment — peak concurrency must not exceed 1.
                REQUIRE(state->peak.load() <= 1U);
            }
        }
    }
}

SCENARIO("Parallel inbound /send with join_parallelism=0 clamps to 1 and resolves correctly",
         "[federation][inbound][pdu][parallel]")
{
    GIVEN("a relayed transaction with two distinct sender domains and parallelism set to 0 (clamp to 1)")
    {
        auto config = runtime_config();
        config.join_parallelism = 0U; // zero is clamped to 1 in the inbound resolver
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const relay_origin = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_token = std::string{"relay-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay_origin, relay_key_id, relay_token));

        auto const s1 = std::string{"s1.example.org"};
        auto const s2 = std::string{"s2.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const t1 = std::string{"tok1"};
        auto const t2 = std::string{"tok2"};

        auto state = std::make_shared<CountingResolverState>();
        state->keys[{s1, key_id}] = remote_for(s1, key_id, t1);
        state->keys[{s2, key_id}] = remote_for(s2, key_id, t2);
        runtime.remote_key_resolver = [state](std::string_view server_name, std::string_view request_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            state->calls.fetch_add(1U);
            state->record_concurrency();
            state->in_flight.fetch_sub(1U);
            auto const it = state->keys.find({std::string{server_name}, std::string{request_key_id}});
            if (it == state->keys.end())
            {
                return std::nullopt;
            }
            return it->second;
        };

        auto sink_count = std::atomic<std::size_t>{0U};
        runtime.pdu_sink =
            [&sink_count](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            sink_count.fetch_add(1U);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        auto const request = signed_request(
            relay_origin, relay_key_id, relay_token,
            transaction_body_pdus(relay_origin, {signed_json_pdu(s1, key_id, t1), signed_json_pdu(s2, key_id, t2)}));

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("both PDUs are accepted — join_parallelism=0 is clamped to 1 and resolves all senders")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(sink_count.load() == 2U);
                REQUIRE(state->calls.load() == 2U);
            }
        }
    }
}

SCENARIO("Inbound federation media download serves local media as multipart/mixed and fails closed on missing media",
         "[federation][inbound][media]")
{
    GIVEN("a runtime with a known remote and a media download provider")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        runtime.media_download_provider =
            [](std::string_view media_id) -> merovingian::media::LocalMediaDownloadResult {
            if (media_id == "abc123")
            {
                return {true, 200U, "image/png", "png-bytes", {}};
            }
            return {false, 404U, {}, {}, "media not found"};
        };

        WHEN("a signed GET request arrives for an existing media ID")
        {
            auto request = merovingian::federation::SignedFederationRequest{};
            request.method = "GET";
            request.target = "/_matrix/federation/v1/media/download/abc123";
            request.origin = origin;
            request.destination = "local.example.org";
            request.key_id = key_id;
            request.now_ts = 1000U;
            request.canonical_json_verified = true;
            request.signature = merovingian::federation::make_federation_signature(
                request.origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the response is 200 multipart/mixed with two parseable parts")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(response.content_type.starts_with("multipart/mixed"));
                auto const parsed =
                    merovingian::homeserver::parse_federation_media_multipart(response.content_type, response.body);
                REQUIRE(parsed.ok);
                REQUIRE(parsed.content_type == "image/png");
                REQUIRE(parsed.bytes == "png-bytes");
            }
        }

        WHEN("a signed GET request arrives for a missing media ID")
        {
            auto request = merovingian::federation::SignedFederationRequest{};
            request.method = "GET";
            request.target = "/_matrix/federation/v1/media/download/notfound";
            request.origin = origin;
            request.destination = "local.example.org";
            request.key_id = key_id;
            request.now_ts = 1000U;
            request.canonical_json_verified = true;
            request.signature = merovingian::federation::make_federation_signature(
                request.origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the response is 404 M_NOT_FOUND")
            {
                REQUIRE(response.status == 404U);
                REQUIRE(response.body.find("M_NOT_FOUND") != std::string::npos);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pre-authentication remote-key resolution budgets (#487)
//
// resolve_inbound_remote calls remote_key_resolver BEFORE
// check_inbound_request_signature, because verifying a signature requires the
// key the resolver fetches. The ordering is inherent and cannot be reversed, so
// the resolution path is reachable by an unauthenticated sender who simply
// names any origin in an X-Matrix header — making this server perform
// .well-known + SRV + DNS discovery and an outbound GET /_matrix/key/v2/server
// against a host of their choosing. These scenarios pin the three budgets that
// bound it: a per-source-IP rate, a process-wide in-flight cap, and a negative
// cache for failures.
//
// The resolver is a std::function, so every scenario below counts invocations
// with no network involved.
// ---------------------------------------------------------------------------

namespace
{

// A request that will always miss the remote cache, from a chosen source IP and
// origin. The signature is deliberately never valid: these scenarios assert on
// what happens BEFORE verification, and a valid one would prove nothing about
// the pre-auth path.
[[nodiscard]] auto key_resolution_request(std::string const& origin, std::string const& source_ip)
    -> merovingian::federation::SignedFederationRequest
{
    auto request = merovingian::federation::SignedFederationRequest{};
    request.method = "GET";
    request.target = "/_matrix/federation/v1/query/directory";
    request.origin = origin;
    request.destination = "local.example.org";
    request.key_id = "ed25519:probe";
    request.now_ts = 1000U;
    request.canonical_json_verified = true;
    request.signature = "AAAA";
    request.remote_addr = source_ip;
    return request;
}

} // namespace

SCENARIO("Remote-key resolution is budgeted per source IP before authentication",
         "[federation][inbound][key-resolution][security]")
{
    GIVEN("a runtime allowing three key resolutions per source IP per minute")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {3U, 60U};
        config.key_resolution_max_in_flight = 8U;
        // Negative caching off, so this scenario isolates the per-IP rate: with
        // it on, the failing resolutions would be refused by the cache instead
        // and the rate limit would never be the thing under test.
        config.key_resolution_failure_ttl_seconds = 0U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [&resolver_calls](std::string_view,
                              std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            return std::nullopt;
        };

        WHEN("one source names six different unknown origins")
        {
            for (auto index = 0; index < 6; ++index)
            {
                auto const request =
                    key_resolution_request("evil" + std::to_string(index) + ".example", "198.51.100.7");
                std::ignore = merovingian::federation::handle_inbound_federation_request(runtime, request);
            }

            THEN("only the budgeted number of resolutions reach the resolver")
            {
                // Varying the origin defeats any origin-keyed cache, which is
                // exactly why the budget is keyed on the source instead.
                REQUIRE(resolver_calls == 3);
            }
        }
    }
}

SCENARIO("A throttled key resolution is refused rather than served unverified",
         "[federation][inbound][key-resolution][security]")
{
    GIVEN("a runtime that allows a single key resolution per source")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {1U, 60U};
        config.key_resolution_failure_ttl_seconds = 0U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        runtime.remote_key_resolver =
            [](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            return std::nullopt;
        };

        WHEN("the budget is exhausted and another request arrives")
        {
            std::ignore = merovingian::federation::handle_inbound_federation_request(
                runtime, key_resolution_request("first.example", "198.51.100.8"));
            auto const throttled = merovingian::federation::handle_inbound_federation_request(
                runtime, key_resolution_request("second.example", "198.51.100.8"));

            THEN("the request is rejected, and never accepted on an unresolved key")
            {
                REQUIRE(throttled.status != 200U);
            }
        }
    }
}

SCENARIO("Each source IP gets its own key-resolution budget", "[federation][inbound][key-resolution][conformance]")
{
    GIVEN("a runtime allowing one key resolution per source per minute")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {1U, 60U};
        config.key_resolution_failure_ttl_seconds = 0U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [&resolver_calls](std::string_view,
                              std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            return std::nullopt;
        };

        WHEN("three distinct sources each make one request")
        {
            for (auto const* source : {"198.51.100.1", "198.51.100.2", "198.51.100.3"})
            {
                std::ignore = merovingian::federation::handle_inbound_federation_request(
                    runtime, key_resolution_request("peer.example", std::string{source}));
            }

            THEN("one source exhausting its budget does not deny the others")
            {
                REQUIRE(resolver_calls == 3);
            }
        }
    }
}

SCENARIO("One domain uses at most half of what recoveries may resolve while another asks too",
         "[federation][inbound][key-resolution][pdu_recovery][security]")
{
    GIVEN("a server that may resolve seven unknown keys a minute without an address")
    {
        using merovingian::federation::RecoveryKeyScope;
        using merovingian::federation::RecoveryKeyServers;
        RecoveryKeyServers::process().forget();
        merovingian::federation::RecoveryKeyQueue::process().forget();
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {7U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto asked = std::vector<std::string>{};
        runtime.remote_key_resolver = [&asked](std::string_view server_name, std::string_view) {
            asked.emplace_back(server_name);
            return std::optional<merovingian::federation::FederationRemoteRuntime>{};
        };
        auto const until = RecoveryKeyScope::Clock::now() + std::chrono::hours{1};
        // Whether a recovery from `origin` was refused the key of `server_name` for want of room.
        auto const denied = [&runtime, until](std::string_view origin, std::string const& server_name) {
            auto const recovery = RecoveryKeyScope{origin, until};
            return merovingian::federation::resolve_verification_key(runtime, {}, server_name, "ed25519:a")
                .locally_denied;
        };

        auto next_name = 0;
        // How many of `count` lookups of names never asked before a recovery from `origin` is given.
        auto const given = [&](std::string_view origin, int count) {
            auto allowed = 0;
            for (auto number = 0; number < count; ++number)
            {
                allowed += denied(origin, "s" + std::to_string(next_name++) + ".example") ? 0 : 1;
            }
            return allowed;
        };
        // Lets the window of the shared budget begin `seconds` earlier.
        auto const pass = [&runtime](int seconds) {
            REQUIRE(runtime.key_resolution_buckets.size() == 1U);
            runtime.key_resolution_buckets.front().window_start -= std::chrono::seconds{seconds};
        };

        WHEN("servers of one domain ask, and nobody else does")
        {
            auto const alone = given("m1.evil.example", 4) + given("m2.evil.example", 4);

            THEN("the domain may use the whole total, in every window")
            {
                CHECK(alone == 7);
                CHECK(asked.size() == 7U);
                pass(60);
                CHECK(given("evil.example", 8) == 7);
            }

            THEN("a domain that finds nothing left has room in the next window")
            {
                CHECK(given("good.example", 1) == 0);
                pass(60);
                CHECK(given("evil.example", 8) == 3);
                CHECK(given("good.example", 5) == 3);
                CHECK(given("other.example", 5) == 1);
                CHECK(asked.size() == 14U);
            }
        }

        WHEN("another domain asked before in the same window")
        {
            REQUIRE(given("good.example", 1) == 1);
            auto const evil = given("m1.evil.example", 2) + given("m2.evil.example", 8);

            THEN("the domain has half, rounded down, and the others have the rest")
            {
                CHECK(evil == 3);
                CHECK(given("good.example", 5) == 2);
                CHECK(given("other.example", 5) == 1);
                CHECK(asked.size() == 7U);
            }

            THEN("a refused name is neither paused nor remembered as one without the key")
            {
                CHECK(RecoveryKeyServers::process().try_begin("s9.example", RecoveryKeyScope::Clock::now()) ==
                      RecoveryKeyServers::Decision::ask);
                CHECK(std::ranges::none_of(runtime.key_resolution_failures, [](auto const& failure) {
                    return failure.origin == "s9.example";
                }));
            }
        }

        WHEN("another domain comes when one has used more than half")
        {
            REQUIRE(given("evil.example", 5) == 5);
            REQUIRE(given("good.example", 1) == 1);

            THEN("what is left is not for that one")
            {
                CHECK(given("evil.example", 1) == 0);
                CHECK(given("good.example", 2) == 1);
            }
        }

        WHEN("another domain asked, and then only one goes on")
        {
            REQUIRE(given("good.example", 1) == 1);
            pass(60);

            THEN("it has half in the next window and all in the one after that")
            {
                CHECK(given("evil.example", 8) == 3);
                pass(60);
                CHECK(given("evil.example", 8) == 7);
            }
        }

        WHEN("another domain asked, and then nobody does for a whole window")
        {
            REQUIRE(given("good.example", 1) == 1);

            THEN("it is forgotten, and not before")
            {
                auto const whole = GENERATE(false, true);
                // After 90 seconds the window they asked in is the previous one; after 120 a whole window has had no
                // asker.
                pass(whole ? 120 : 90);
                CHECK(given("evil.example", 8) == (whole ? 7 : 3));
            }
        }

        WHEN("another domain is refused because too many lookups run, or because the key server is in its pause")
        {
            auto const paused = GENERATE(false, true);
            auto const recovery = RecoveryKeyScope{"good.example", until};
            if (paused)
            {
                auto const now = RecoveryKeyScope::Clock::now();
                REQUIRE(RecoveryKeyServers::process().try_begin("mute.example", now) ==
                        RecoveryKeyServers::Decision::ask);
                RecoveryKeyServers::process().finish("mute.example", RecoveryKeyServers::Outcome::timed_out,
                                                     std::chrono::seconds{3}, now);
            }
            // A limit of no lookups in flight stands for a server that already runs as many as it may.
            runtime.config.key_resolution_max_in_flight = paused ? 16U : 0U;
            REQUIRE_FALSE(
                merovingian::federation::resolve_verification_key(runtime, {}, "mute.example", "ed25519:a").key);
            REQUIRE(asked.empty());
            runtime.config.key_resolution_max_in_flight = 16U;

            THEN("it has asked all the same")
            {
                CHECK(given("evil.example", 8) == 3);
            }
        }

        WHEN("very many domains are refused")
        {
            REQUIRE(given("evil.example", 7) == 7);
            for (auto number = 0; number < 1000; ++number)
            {
                REQUIRE(given("m" + std::to_string(number) + ".example", 1) == 0);
            }

            THEN("none of them is remembered by name")
            {
                auto const& bucket = runtime.key_resolution_buckets.front();
                CHECK(bucket.by_deliverer.size() == 1U);
                CHECK(bucket.askers.first == "evil.example");
                CHECK(bucket.askers.several);
            }
        }

        WHEN("one domain delivers the same name without a key again and again")
        {
            auto any_denied = false;
            for (auto count = 0; count < 10; ++count)
            {
                any_denied = std::invoke(denied, "honest.example", "gone.example") || any_denied;
            }

            THEN("it is asked once, and the others count for nothing")
            {
                CHECK(asked.size() == 1U);
                CHECK_FALSE(any_denied);
            }
        }

        WHEN("lookups are made outside any recovery")
        {
            for (auto number = 0; number < 10; ++number)
            {
                std::ignore = merovingian::federation::resolve_verification_key(
                    runtime, {}, "s" + std::to_string(number) + ".example", "ed25519:a");
            }

            THEN("they have the whole total, as before")
            {
                CHECK(asked.size() == 7U);
            }
        }

        WHEN("the total is one, and another domain used it in the window before")
        {
            runtime.config.key_resolution_per_ip_rate = {1U, 60U};
            REQUIRE(given("other.example", 1) == 1);
            pass(60);

            THEN("one domain may still use it")
            {
                CHECK(given("good.example", 2) == 1);
            }
        }
        RecoveryKeyServers::process().forget();
        merovingian::federation::RecoveryKeyQueue::process().forget();
    }
}

SCENARIO("A failed key resolution is negatively cached", "[federation][inbound][key-resolution][conformance]")
{
    GIVEN("a runtime with negative caching enabled and a generous per-source rate")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {100U, 60U};
        config.key_resolution_failure_ttl_seconds = 300U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [&resolver_calls](std::string_view,
                              std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            return std::nullopt;
        };

        WHEN("the same unresolvable origin is named five times")
        {
            for (auto index = 0; index < 5; ++index)
            {
                std::ignore = merovingian::federation::handle_inbound_federation_request(
                    runtime, key_resolution_request("broken.example", "198.51.100.9"));
            }

            THEN("only the first attempt reaches the resolver")
            {
                REQUIRE(resolver_calls == 1);
            }
        }
    }
}

SCENARIO("A resolvable peer is not blocked by the key-resolution budget",
         "[federation][inbound][key-resolution][conformance]")
{
    GIVEN("a runtime whose resolver knows the peer, and a budget of one resolution")
    {
        auto config = runtime_config();
        // One resolution is all a legitimate peer should need: the resolved
        // record is upserted into the runtime, so subsequent requests from that
        // peer never reach the resolver again.
        config.key_resolution_per_ip_rate = {1U, 60U};
        config.key_resolution_failure_ttl_seconds = 300U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [origin, key_id, token, &resolver_calls](
                std::string_view server_name,
                std::string_view request_key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            if (server_name != origin || request_key_id != key_id)
            {
                return std::nullopt;
            }
            return remote_for(origin, key_id, token);
        };

        WHEN("the peer sends three properly signed transactions")
        {
            auto accepted = 0;
            for (auto index = 0; index < 3; ++index)
            {
                auto const json_pdu = signed_json_pdu(origin, key_id, token);
                auto request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
                request.target = "/_matrix/federation/v1/send/txn" + std::to_string(index);
                request.signature = merovingian::federation::make_federation_signature(
                    request.origin, request.destination, request.method, request.target, request.body,
                    merovingian::federation::test::keypair_from_seed(token).secret_key);
                request.remote_addr = "203.0.113.10";
                auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                if (response.status == 200U)
                {
                    ++accepted;
                }
            }

            THEN("all three are accepted from a single resolution")
            {
                REQUIRE(resolver_calls == 1);
                REQUIRE(accepted == 3);
            }
        }
    }
}

// PR #488 review: keying the negative cache on the origin alone let an
// unauthenticated sender deny service to a legitimate third party. Name a real
// server with a bogus key ID; the resolver fetches that server's real keys
// successfully but returns nothing for the bogus ID, and an origin-scoped
// failure entry then rejected that server's genuine requests for the whole TTL.
SCENARIO("A bogus key ID does not poison other key IDs for the same origin",
         "[federation][inbound][key-resolution][security]")
{
    GIVEN("a runtime whose resolver knows one key ID for a peer and nothing for any other")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {100U, 60U};
        config.key_resolution_failure_ttl_seconds = 300U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        runtime.remote_key_resolver =
            [origin, key_id, token](
                std::string_view server_name,
                std::string_view request_key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != origin || request_key_id != key_id)
            {
                return std::nullopt;
            }
            return remote_for(origin, key_id, token);
        };

        WHEN("an attacker first probes that origin with a bogus key ID")
        {
            auto probe = key_resolution_request(origin, "198.51.100.66");
            probe.key_id = "ed25519:bogus";
            std::ignore = merovingian::federation::handle_inbound_federation_request(runtime, probe);

            THEN("the peer's own properly signed request is still accepted")
            {
                auto const json_pdu = signed_json_pdu(origin, key_id, token);
                auto request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
                request.remote_addr = "203.0.113.10";
                auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);
                REQUIRE(response.status == 200U);
            }
        }
    }
}

// The negative cache must still do its job for the exact pair that failed.
SCENARIO("A repeated bogus key ID is refused from the negative cache",
         "[federation][inbound][key-resolution][conformance]")
{
    GIVEN("a runtime with negative caching enabled and a resolver that never succeeds")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {100U, 60U};
        config.key_resolution_failure_ttl_seconds = 300U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [&resolver_calls](std::string_view,
                              std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            return std::nullopt;
        };

        WHEN("the same origin and key ID are named four times")
        {
            for (auto index = 0; index < 4; ++index)
            {
                auto request = key_resolution_request("broken.example", "198.51.100.67");
                request.key_id = "ed25519:same";
                std::ignore = merovingian::federation::handle_inbound_federation_request(runtime, request);
            }

            THEN("only the first reaches the resolver")
            {
                REQUIRE(resolver_calls == 1);
            }
        }
    }
}

// An origin that cannot be a Matrix server name is refused before the resolver
// and before anything is stored, so oversized values cannot be used to retain
// far more memory than the failure-cache entry count suggests.
SCENARIO("A malformed origin is rejected without reaching the resolver",
         "[federation][inbound][key-resolution][security]")
{
    GIVEN("a runtime with a resolver that would accept anything")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {100U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto resolver_calls = 0;
        runtime.remote_key_resolver =
            [&resolver_calls](std::string_view,
                              std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            ++resolver_calls;
            return std::nullopt;
        };

        WHEN("origins that are not valid server names are presented")
        {
            // An embedded space violates the Matrix server-name grammar;
            // single-label DNS names such as "localhost" are valid.
            std::ignore = merovingian::federation::handle_inbound_federation_request(
                runtime, key_resolution_request("matrix.example.org invalid", "198.51.100.68"));
            std::ignore = merovingian::federation::handle_inbound_federation_request(
                runtime, key_resolution_request(std::string(300U, 'a') + ".example", "198.51.100.68"));

            THEN("neither reaches the resolver")
            {
                REQUIRE(resolver_calls == 0);
            }
        }
    }
}

// A resolution the key cache can serve does no outbound work, so it must not be
// charged to a budget that exists to bound outbound work. Without this, a peer
// signing with a second published key -- which always takes the key-id mismatch
// path, because a remote runtime holds one key -- would be rejected with 429.
SCENARIO("A cache-served key resolution is not charged to the network budget",
         "[federation][inbound][key-resolution][conformance]")
{
    GIVEN("a runtime with a budget of one resolution and a probe reporting a cached key")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {1U, 60U};
        config.key_resolution_failure_ttl_seconds = 0U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);

        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        runtime.remote_key_cache_probe = [](std::string_view, std::string_view) -> bool {
            return true;
        };
        runtime.remote_key_resolver =
            [origin, key_id, token](
                std::string_view server_name,
                std::string_view request_key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != origin || request_key_id != key_id)
            {
                return std::nullopt;
            }
            return remote_for(origin, key_id, token);
        };

        WHEN("the peer sends five properly signed transactions")
        {
            auto accepted = 0;
            for (auto index = 0; index < 5; ++index)
            {
                auto const json_pdu = signed_json_pdu(origin, key_id, token);
                auto request = signed_request(origin, key_id, token, transaction_body(origin, json_pdu));
                request.target = "/_matrix/federation/v1/send/probe" + std::to_string(index);
                request.signature = merovingian::federation::make_federation_signature(
                    request.origin, request.destination, request.method, request.target, request.body,
                    merovingian::federation::test::keypair_from_seed(token).secret_key);
                request.remote_addr = "203.0.113.11";
                if (merovingian::federation::handle_inbound_federation_request(runtime, request).status == 200U)
                {
                    ++accepted;
                }
            }

            THEN("none is rejected by the one-resolution budget")
            {
                REQUIRE(accepted == 5);
            }
        }
    }
}

// Regression test for security audit finding H-04 (2026-09).
//
// Spec: Matrix Server-Server API v1.19 - Transactions
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#transactions
//
// Per-PDU rejections inside a /send transaction incremented a LOCAL copy of the
// peer's trust record, and the handler then unconditionally wrote
// consecutive_failures = 0 back at transaction completion. A malicious peer
// could therefore stream endless transactions full of forged PDUs -- each
// answered with HTTP 200 and per-PDU errors, exactly as the spec requires --
// while the consecutive-failures backoff and circuit breaker never fired.
SCENARIO("Transactions whose PDUs are all rejected keep incrementing the "
         "peer's failure count",
         "[federation][inbound][trust][security]")
{
    GIVEN("a known remote sending transactions whose only PDU fails PDU "
          "authorization")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        // Each transaction carries a distinct transaction id so the replay-dedup
        // fast path (which legitimately resets the counter) is never taken. The
        // PDU has no signatures, so authorize_federation_pdu rejects it and the
        // transaction returns HTTP 200 with a per-PDU error.
        auto const send_rejected_transaction = [&runtime, &origin, &key_id, &token](std::string const& txn_id) {
            auto request =
                signed_request(origin, key_id, token, transaction_body(origin, "{\"type\":\"m.room.message\"}"));
            request.target = "/_matrix/federation/v1/send/" + txn_id;
            request.signature = merovingian::federation::make_federation_signature(
                request.origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            return merovingian::federation::handle_inbound_federation_request(runtime, request);
        };
        auto const persisted_failures = [&runtime]() {
            return runtime.remotes.front().trust.consecutive_failures;
        };

        WHEN("three all-rejected transactions arrive in sequence")
        {
            auto const first = send_rejected_transaction("txn-reject-1");
            auto const after_first = persisted_failures();
            auto const second = send_rejected_transaction("txn-reject-2");
            auto const after_second = persisted_failures();
            auto const third = send_rejected_transaction("txn-reject-3");
            auto const after_third = persisted_failures();
            auto const fourth = send_rejected_transaction("txn-reject-4");

            THEN("the persisted failure count rises monotonically and the peer is "
                 "backed off")
            {
                // Spec: per-PDU failures are reported at HTTP 200, never 4xx/5xx.
                REQUIRE(first.status == 200U);
                REQUIRE(second.status == 200U);
                REQUIRE(third.status == 200U);
                REQUIRE(first.body.find("\"error\"") != std::string::npos);
                // The persisted count MUST grow, not reset to zero.
                REQUIRE(after_first == 1U);
                REQUIRE(after_second == 2U);
                REQUIRE(after_third == 3U);
                // Backoff / circuit breaker fires at three consecutive failures.
                REQUIRE(fourth.status == 429U);
                REQUIRE(fourth.body.find("remote backoff required") != std::string::npos);
            }
        }

        AND_WHEN("a transaction whose PDUs are all accepted follows two rejected ones")
        {
            std::ignore = send_rejected_transaction("txn-reject-a");
            std::ignore = send_rejected_transaction("txn-reject-b");
            auto const before_success = persisted_failures();

            auto good =
                signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
            good.target = "/_matrix/federation/v1/send/txn-accept-1";
            good.signature = merovingian::federation::make_federation_signature(
                good.origin, good.destination, good.method, good.target, good.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            auto const accepted = merovingian::federation::handle_inbound_federation_request(runtime, good);

            THEN("a fully successful transaction still resets the counter to zero")
            {
                REQUIRE(before_success == 2U);
                REQUIRE(accepted.status == 200U);
                REQUIRE(accepted.body.starts_with("{\"pdus\":{\"$"));
                REQUIRE(accepted.body.find("error") == std::string::npos);
                REQUIRE(persisted_failures() == 0U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 - Transactions (PUT /send/{txnId}) and Joining Rooms (send_join)
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#transactions
//
// Transactions: the 200 response "is to use this response even in the event of one or more PDUs failing to
// be processed". Joining Rooms (send_join): the resident server "must also send the event to other servers
// participating in the room", so a server legitimately relays PDUs authored by a third server. Whether such
// a PDU verifies here depends on the third server's keys, which the relay cannot influence; the relay is
// therefore not charged for it (F-22, ADR-0346). F-59 (ADR-0347): only a transaction writes the peer's trust
// state, so a read cannot clear a backoff the peer earned. The two interact -- a read between relayed
// failures could hide a missing relay fix, and an uncharged relay could hide a missing read fix -- so each
// scenario below pins one behaviour in a sequence the other fix cannot influence, and one scenario runs both
// orders of interleaving.
namespace
{

struct PeerTrafficFixture final
{
    merovingian::federation::FederationRuntimeState runtime;
    std::string peer{"relay.example.org"};
    std::string third_party{"third.example.org"};
    std::string key_id{"ed25519:peer"};
    std::string seed{"peer-trust-seed"};
    std::string other_seed{"someone-elses-seed"};
    std::size_t next_transaction{0U};

    PeerTrafficFixture()
        : runtime{merovingian::federation::make_federation_runtime_state(runtime_config())}
    {
        REQUIRE(sodium_is_ready());
        runtime.config.key_resolution_per_ip_rate = {1000U, 3600U};
        merovingian::federation::upsert_remote(runtime, remote_for(peer, key_id, seed));
        runtime.profile_query_provider = [](std::string_view) -> merovingian::federation::FederationProfile {
            return {true, "Alice", "mxc://local.example.org/avatar"};
        };
    }

    // The third server's key is unavailable to this server.
    auto third_party_key_is_unavailable() -> void
    {
        runtime.remote_key_resolver =
            [](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            return std::nullopt;
        };
    }

    // The third server serves this server a key other than the one it signed with.
    auto third_party_serves_a_different_key() -> void
    {
        runtime.remote_key_resolver =
            [this](std::string_view server,
                   std::string_view id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            return remote_for(std::string{server}, std::string{id}, other_seed);
        };
    }

    [[nodiscard]] auto relayed_pdu() const -> std::string
    {
        return signed_json_pdu(third_party, key_id, seed);
    }

    // A PDU whose sender is the peer itself, signed with a key the peer does not hold.
    [[nodiscard]] auto forged_own_pdu() const -> std::string
    {
        return signed_json_pdu(peer, key_id, other_seed);
    }

    [[nodiscard]] auto valid_own_pdu() const -> std::string
    {
        return signed_json_pdu(peer, key_id, seed);
    }

    auto send(std::vector<std::string> const& pdus, bool signature_verified = false)
        -> merovingian::federation::FederationResponse
    {
        auto request = signed_request(peer, key_id, seed, transaction_body_pdus(peer, pdus));
        request.target = "/_matrix/federation/v1/send/peer-trust-" + std::to_string(next_transaction++);
        request.signature = merovingian::federation::make_federation_signature(
            request.origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(seed).secret_key);
        request.signature_verified = signature_verified;
        return merovingian::federation::handle_inbound_federation_request(runtime, request);
    }

    // A read that answers 2xx. `signature_verified` is how a federation worker receives requests main
    // already authenticated (the synthetic-remote path); false is the full resolution path.
    auto read(bool signature_verified) -> merovingian::federation::FederationResponse
    {
        auto request = merovingian::federation::SignedFederationRequest{};
        request.method = "GET";
        request.target = "/_matrix/federation/v1/query/profile?user_id=%40alice%3Alocal.example.org";
        request.origin = peer;
        request.destination = "local.example.org";
        request.key_id = key_id;
        request.now_ts = 1000U;
        request.canonical_json_verified = true;
        request.body = "{}";
        request.signature = merovingian::federation::make_federation_signature(
            request.origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(seed).secret_key);
        request.signature_verified = signature_verified;
        return merovingian::federation::handle_inbound_federation_request(runtime, request);
    }

    [[nodiscard]] auto failures() const -> std::uint32_t
    {
        return runtime.remotes.front().trust.consecutive_failures;
    }
};

} // namespace

SCENARIO("A relay whose forwarded PDUs cannot be verified here is not backed off",
         "[federation][inbound][trust][security][f22][conformance]")
{
    GIVEN("an authenticated peer relaying PDUs authored by a third server whose key this server cannot use")
    {
        auto fixture = PeerTrafficFixture{};
        auto const unavailable_or_different = GENERATE(0, 1);
        CAPTURE(unavailable_or_different);
        if (unavailable_or_different == 0)
        {
            fixture.third_party_key_is_unavailable();
        }
        else
        {
            fixture.third_party_serves_a_different_key();
        }

        WHEN("four transactions in a row each carry one such PDU")
        {
            auto responses = std::vector<merovingian::federation::FederationResponse>{};
            for (auto i = 0U; i < 4U; ++i)
            {
                responses.push_back(fixture.send({fixture.relayed_pdu()}));
            }

            THEN("every transaction is answered 200 with a per-PDU error, and the peer carries no failure")
            {
                for (auto const& response : responses)
                {
                    REQUIRE(response.status == 200U);
                    CHECK(response.body.find("\"error\"") != std::string::npos);
                }
                CHECK(fixture.failures() == 0U);
            }

            AND_THEN("the peer's next valid transaction is still processed")
            {
                auto const next = fixture.send({fixture.valid_own_pdu()});
                REQUIRE(next.status == 200U);
                CHECK(next.body.find("error") == std::string::npos);
            }
        }
    }
}

SCENARIO("A peer's own forged PDUs still back it off", "[federation][inbound][trust][security][f22]")
{
    GIVEN("an authenticated peer sending PDUs it authored but signed with a key it does not hold")
    {
        auto fixture = PeerTrafficFixture{};
        fixture.third_party_key_is_unavailable();

        WHEN("three such transactions arrive and a fourth follows")
        {
            for (auto i = 0U; i < 3U; ++i)
            {
                REQUIRE(fixture.send({fixture.forged_own_pdu()}).status == 200U);
            }
            auto const fourth = fixture.send({fixture.valid_own_pdu()});

            THEN("each was charged and the fourth is refused with 429")
            {
                CHECK(fixture.failures() == 3U);
                REQUIRE(fourth.status == 429U);
                CHECK(fourth.body.find("remote backoff required") != std::string::npos);
            }
        }

        AND_WHEN("one transaction carries a forged own PDU and an unverifiable relayed PDU")
        {
            auto const response = fixture.send({fixture.forged_own_pdu(), fixture.relayed_pdu()});

            THEN("only the peer's own PDU is charged")
            {
                REQUIRE(response.status == 200U);
                CHECK(fixture.failures() == 1U);
            }
        }
    }
}

SCENARIO("A local denial mixed with the peer's own forged PDU keeps the peer's charge",
         "[federation][inbound][trust][security][f22]")
{
    GIVEN("a peer whose transaction carries its own forged PDU and a relayed PDU this server cannot afford to look up")
    {
        auto fixture = PeerTrafficFixture{};
        fixture.third_party_key_is_unavailable();
        fixture.runtime.config.key_resolution_max_in_flight = 1U;
        fixture.runtime.key_resolutions_in_flight = 1U;

        WHEN("the transaction is processed")
        {
            auto const response = fixture.send({fixture.forged_own_pdu(), fixture.relayed_pdu()});

            THEN("it is retryable (503), and the charge for the peer's own PDU is kept")
            {
                REQUIRE(response.status == 503U);
                CHECK(fixture.failures() == 1U);
                CHECK(fixture.runtime.accepted_transactions.empty());
            }
        }
    }
}

SCENARIO("A peer cannot clear its backoff with a successful read",
         "[federation][inbound][trust][security][f59][conformance]")
{
    GIVEN("a peer that earned three failures on its own forged PDUs")
    {
        auto fixture = PeerTrafficFixture{};
        fixture.third_party_key_is_unavailable();
        for (auto i = 0U; i < 3U; ++i)
        {
            REQUIRE(fixture.send({fixture.forged_own_pdu()}, true).status == 200U);
        }
        REQUIRE(fixture.failures() == 3U);
        auto const failed_at = fixture.runtime.remotes.front().trust.last_failure_at;

        WHEN("it makes a read main already authenticated (a worker's synthetic remote) and then sends again")
        {
            auto const read = fixture.read(true);
            auto const next = fixture.send({fixture.valid_own_pdu()}, true);

            THEN("the read is answered, the failures and their time are kept and the next transaction is 429")
            {
                REQUIRE(read.status == 200U);
                CHECK(fixture.failures() == 3U);
                CHECK(fixture.runtime.remotes.front().trust.last_failure_at == failed_at);
                REQUIRE(next.status == 429U);
                CHECK(next.body.find("remote backoff required") != std::string::npos);
            }
        }
    }

    GIVEN("a peer with two failures that has not yet tripped the backoff")
    {
        auto fixture = PeerTrafficFixture{};
        fixture.third_party_key_is_unavailable();
        for (auto i = 0U; i < 2U; ++i)
        {
            REQUIRE(fixture.send({fixture.forged_own_pdu()}).status == 200U);
        }

        WHEN("it makes a read through the full resolution path")
        {
            auto const read = fixture.read(false);

            THEN("only a clean transaction resets the count, so the read leaves it alone")
            {
                REQUIRE(read.status == 200U);
                CHECK(fixture.failures() == 2U);
            }
        }
    }
}

SCENARIO("Reads and relayed failures interleaved with a peer's own forged PDUs leave the backoff intact",
         "[federation][inbound][trust][security][f22][f59]")
{
    // Both orders: a relayed failure before the peer's own, and after. Neither a read nor an uncharged
    // relayed failure may reset or hide what the peer's own PDUs earned.
    GIVEN("a peer, a third server this server cannot verify, and a read endpoint that answers 2xx")
    {
        auto fixture = PeerTrafficFixture{};
        fixture.third_party_key_is_unavailable();

        WHEN("relayed failures and reads come first and the peer's own forged PDUs follow")
        {
            REQUIRE(fixture.read(true).status == 200U);
            REQUIRE(fixture.send({fixture.relayed_pdu()}, true).status == 200U);
            REQUIRE(fixture.read(true).status == 200U);
            REQUIRE(fixture.send({fixture.relayed_pdu()}, true).status == 200U);
            for (auto i = 0U; i < 3U; ++i)
            {
                REQUIRE(fixture.send({fixture.forged_own_pdu()}, true).status == 200U);
                REQUIRE(fixture.read(true).status == 200U);
            }

            THEN("the three own failures stand and the next transaction is refused")
            {
                CHECK(fixture.failures() == 3U);
                CHECK(fixture.send({fixture.valid_own_pdu()}, true).status == 429U);
            }
        }

        AND_WHEN("the peer's own forged PDUs come first and relayed failures and reads follow")
        {
            for (auto i = 0U; i < 2U; ++i)
            {
                REQUIRE(fixture.send({fixture.forged_own_pdu()}, true).status == 200U);
                REQUIRE(fixture.read(true).status == 200U);
            }
            for (auto i = 0U; i < 3U; ++i)
            {
                REQUIRE(fixture.send({fixture.relayed_pdu()}, true).status == 200U);
                REQUIRE(fixture.read(true).status == 200U);
            }

            THEN("the count is still two (a transaction with a failed PDU is no evidence of good behaviour)")
            {
                CHECK(fixture.failures() == 2U);
            }
            AND_THEN("one more forged PDU of its own trips the backoff")
            {
                REQUIRE(fixture.send({fixture.forged_own_pdu()}, true).status == 200U);
                CHECK(fixture.failures() == 3U);
                CHECK(fixture.send({fixture.valid_own_pdu()}, true).status == 429U);
            }
        }
    }
}

// Regression test for security audit finding M-05 (2026-09).
//
// Spec: Matrix Server-Server API v1.19 - Request authentication
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#request-authentication
//
// verify_inbound_federation_signature is the exported verifier. It previously
// honoured SignedFederationRequest::signature_verified and skipped the Ed25519
// check entirely, so any caller that set the bool before verifying obtained a
// fail-open bypass of X-Matrix authentication. The worker fast path lives in
// handle_inbound_federation_request; the exported verifier must always perform
// real cryptography.
SCENARIO("verify_inbound_federation_signature always performs the crypto check "
         "even when signature_verified is set",
         "[federation][inbound][security]")
{
    GIVEN("a known remote and a request with a bad signature marked "
          "signature_verified")
    {
        REQUIRE(sodium_is_ready());
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto request = signed_request(origin, key_id, token, pdu_for(origin));
        request.signature = "not-a-real-signature";
        request.signature_verified = true;

        WHEN("the exported verifier is called")
        {
            auto const result = merovingian::federation::verify_inbound_federation_signature(runtime, request);

            THEN("the signature is checked and the request is rejected")
            {
                // Spec MUST: a request whose X-Matrix signature does not verify
                // is rejected. A caller-supplied bool cannot stand in for crypto.
                REQUIRE_FALSE(result.accepted);
                REQUIRE(result.error.status == 403U);
            }
        }

        AND_WHEN("the worker entry point handles the same pre-verified request")
        {
            auto worker_request =
                signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
            worker_request.signature = "not-a-real-signature";
            worker_request.signature_verified = true;
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, worker_request);

            THEN("the worker fast path still accepts it without re-verifying")
            {
                REQUIRE(response.status == 200U);
            }
        }
    }
}

// Spec: server-server-api.md, "Transactions": the 200 response maps each PDU to
// its processing result, and "if no error is present, the PDU can be considered
// successfully handled". A PDU this server holds for a retry is handled; one it
// could neither process nor keep must say so, because the sender will not send
// it again.
SCENARIO("A /send response reports a retained PDU as handled and a dropped one as an error",
         "[federation][inbound][pdu][deferred][r03]")
{
    GIVEN("a transaction carrying one validly signed PDU whose history this server lacks")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"sender-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));

        auto const retained = GENERATE(true, false);
        CAPTURE(retained);
        auto event_id = std::string{};
        runtime.pdu_sink =
            [&event_id, retained](
                merovingian::federation::InboundPduEnvelope const& env) -> merovingian::federation::PduIngestionResult {
            event_id = env.event_id;
            return {retained ? merovingian::federation::PduIngestionStatus::deferred
                             : merovingian::federation::PduIngestionStatus::missing_prev_state,
                    "prev_event not yet known"};
        };

        WHEN("the sink reports the PDU as retained or as unresolvable and not retained")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction is answered 200 and the PDU's entry has an error only when it was not retained")
            {
                REQUIRE(response.status == 200U);
                REQUIRE_FALSE(event_id.empty());
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* root = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(root != nullptr);
                auto const pdus_member = std::ranges::find_if(*root, [](auto const& member) {
                    return member.key == "pdus";
                });
                REQUIRE(pdus_member != root->end());
                auto const* pdus = std::get_if<merovingian::canonicaljson::Object>(&pdus_member->value->storage());
                REQUIRE(pdus != nullptr);
                auto const entry = std::ranges::find_if(*pdus, [&](auto const& member) {
                    return member.key == event_id;
                });
                auto const error_text = [&]() -> std::optional<std::string> {
                    if (entry == pdus->end())
                    {
                        return std::nullopt;
                    }
                    auto const* fields = std::get_if<merovingian::canonicaljson::Object>(&entry->value->storage());
                    if (fields == nullptr)
                    {
                        return std::nullopt;
                    }
                    auto const error = std::ranges::find_if(*fields, [](auto const& field) {
                        return field.key == "error";
                    });
                    if (error == fields->end())
                    {
                        return std::nullopt;
                    }
                    auto const* text = std::get_if<std::string>(&error->value->storage());
                    return text == nullptr ? std::nullopt : std::optional<std::string>{*text};
                }();
                if (retained)
                {
                    REQUIRE_FALSE(error_text.has_value());
                }
                else
                {
                    REQUIRE(error_text.has_value());
                    REQUIRE_FALSE(error_text->empty());
                }
            }
        }
    }
}

// Spec: server-server-api.md, "Transactions": the 200 response maps each PDU of
// the transaction to its processing result. A retried transaction ID is not
// processed again (ADR-0160), so its answer must be the one the first attempt
// gave: a PDU that failed then must not be reported as handled now.
SCENARIO("A retried /send transaction is answered with the first attempt's per-PDU results",
         "[federation][inbound][transaction][duplicate]")
{
    GIVEN("a transaction whose one PDU this server could not place")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"sender-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
        auto sink_calls = 0U;
        runtime.pdu_sink =
            [&sink_calls](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            return {merovingian::federation::PduIngestionStatus::missing_prev_state, "prev_event not yet known"};
        };

        WHEN("the sender retries the transaction under the same ID")
        {
            auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the PDU is processed once and the retry reports the same error for it")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(first.body.find("\"error\"") != std::string::npos);
                REQUIRE(retry.status == 200U);
                REQUIRE(retry.body == first.body);
                REQUIRE(sink_calls == 1U);
            }
        }
    }
}

// ADR-0283: an answer larger than the whole byte budget is not kept, but the
// transaction is still recorded, so a retry is not processed again and each of
// its PDUs is answered as handled.
SCENARIO("A retried /send transaction whose first answer was not kept is still not processed again",
         "[federation][inbound][transaction][duplicate]")
{
    GIVEN("a runtime whose answer budget is smaller than any answer")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        runtime.config.accepted_transaction_cache_bytes = 1U;
        auto const origin = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"sender-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
        auto sink_calls = 0U;
        auto event_id = std::string{};
        runtime.pdu_sink =
            [&sink_calls, &event_id](
                merovingian::federation::InboundPduEnvelope const& env) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            event_id = env.event_id;
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        WHEN("the sender retries the transaction under the same ID")
        {
            auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const retry = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the PDU is processed once and the retry answers it as handled")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(retry.status == 200U);
                REQUIRE(sink_calls == 1U);
                REQUIRE(runtime.accepted_transaction_bytes == 0U);
                REQUIRE(retry.body == "{\"pdus\":{\"" + event_id + "\":{}}}");
            }
        }
    }
}

// Spec: server-server-api.md, "Transactions": only a PDU whose entry has no
// `error` "can be considered successfully handled". A PDU the sink failed on
// internally was not handled, so the sender must be told.
SCENARIO("A PDU the sink fails on internally is answered with an error entry",
         "[federation][inbound][transaction][pdu]")
{
    GIVEN("a transaction carrying one validly signed PDU and a sink that fails internally")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"sender-server-key"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));
        auto event_id = std::string{};
        runtime.pdu_sink =
            [&event_id](
                merovingian::federation::InboundPduEnvelope const& env) -> merovingian::federation::PduIngestionResult {
            event_id = env.event_id;
            return {merovingian::federation::PduIngestionStatus::internal_error, "store unavailable"};
        };

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction is answered 200 and the PDU's entry carries an error")
            {
                REQUIRE(response.status == 200U);
                REQUIRE_FALSE(event_id.empty());
                REQUIRE(response.body.find("\"" + event_id + "\":{\"error\":") != std::string::npos);
            }
        }
    }
}

// The kept answers are bounded in bytes as well as in entries (ADR-0283): a
// flood of large answers evicts the oldest entries instead of growing memory.
SCENARIO("Completed transactions' answers are kept within a byte budget",
         "[federation][inbound][transaction][security]")
{
    GIVEN("a runtime whose completed-transaction answers may total 64 bytes")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        runtime.config.accepted_transaction_cache_bytes = 64U;
        auto const answer = std::string(40U, 'a');

        WHEN("two transactions with 40-byte answers complete")
        {
            merovingian::federation::record_completed_federation_transaction(runtime,
                                                                             {"a.example", "txn-1", 1U, 0U, answer});
            merovingian::federation::record_completed_federation_transaction(runtime,
                                                                             {"a.example", "txn-2", 1U, 0U, answer});

            THEN("the oldest is evicted and the newest is answered from its kept body")
            {
                REQUIRE_FALSE(merovingian::federation::federation_transaction_completed(runtime, "a.example", "txn-1"));
                REQUIRE(merovingian::federation::completed_federation_transaction_answer(runtime, "a.example",
                                                                                         "txn-2") == answer);
                REQUIRE(runtime.accepted_transaction_bytes == answer.size());
            }
        }

        WHEN("a transaction's answer alone is larger than the budget")
        {
            merovingian::federation::record_completed_federation_transaction(
                runtime, {"a.example", "txn-big", 1U, 0U, std::string(100U, 'b')});

            THEN("the transaction is still recorded as completed but its answer is not kept")
            {
                REQUIRE(merovingian::federation::completed_federation_transaction_answer(runtime, "a.example",
                                                                                         "txn-big") == std::string{});
                REQUIRE(runtime.accepted_transaction_bytes == 0U);
            }
        }

        WHEN("an unknown transaction is looked up")
        {
            auto const missing =
                merovingian::federation::completed_federation_transaction_answer(runtime, "a.example", "txn-none");

            THEN("there is no answer")
            {
                REQUIRE_FALSE(missing.has_value());
            }
        }
    }
}

// The federation state mutex is not recursive (ADR-0518): recording a transaction that is already
// recorded must look it up under the guard it holds, not take the guard a second time.
SCENARIO("Recording a completed transaction twice keeps one entry and does not deadlock",
         "[federation][inbound][transaction]")
{
    GIVEN("a runtime with one completed transaction")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::record_completed_federation_transaction(runtime,
                                                                         {"a.example", "txn-1", 1U, 0U, "first"});

        WHEN("the same origin and transaction id is recorded again with another answer")
        {
            merovingian::federation::record_completed_federation_transaction(runtime,
                                                                             {"a.example", "txn-1", 1U, 0U, "second"});

            THEN("the call returns, one entry remains and it keeps the first answer")
            {
                REQUIRE(runtime.accepted_transactions.size() == 1U);
                REQUIRE(merovingian::federation::completed_federation_transaction_answer(runtime, "a.example",
                                                                                         "txn-1") == "first");
            }
        }
    }
}

// ADR-0284: this server answers /event_auth only within max_event_auth_chain_events
// (a project bound, not a spec one). The spec's answer is the complete chain, so
// a chain at the bound is answered whole and a longer one is refused, never cut;
// the handler answers the refusal 502 M_TOO_LARGE.
SCENARIO("event_auth answers a chain at the bound whole and refuses a longer one", "[federation][event_auth][adr-0284]")
{
    GIVEN("a room whose events form one auth chain of the bound's length above the create event")
    {
        using merovingian::federation::max_event_auth_chain_events;
        auto const room = std::string{"!long:example.org"};
        auto const event = [&room](std::string id, std::string type, std::string state_key,
                                   std::vector<std::string> auth) {
            auto stored = merovingian::database::PersistentEvent{};
            stored.event_id = std::move(id);
            stored.room_id = room;
            stored.sender_user_id = "@creator:example.org";
            auto const content =
                type == "m.room.member" ? std::string{",\"content\":{\"membership\":\"join\"}"} : std::string{};
            stored.json = "{\"type\":\"" + type + "\",\"state_key\":\"" + state_key +
                          "\",\"sender\":\"@creator:example.org\"" + content + "}";
            stored.auth_event_ids = std::move(auth);
            return stored;
        };
        auto store = merovingian::database::PersistentStore{};
        store.events.push_back(event("$create", "m.room.create", "", {}));
        store.events.push_back(event("$member", "m.room.member", "@creator:example.org", {"$create"}));
        store.state.push_back({room, "m.room.create", "", "$create"});
        store.state.push_back({room, "m.room.member", "@creator:example.org", "$member"});
        auto previous = std::string{"$create"};
        for (auto i = std::size_t{1U}; i <= max_event_auth_chain_events; ++i)
        {
            auto id = "$a" + std::to_string(i);
            store.events.push_back(event(id, "m.room.topic", "", {previous}));
            previous = std::move(id);
        }
        // $at's chain: $a1..$a(bound-1) and $create, exactly the bound. $over's: one more.
        store.events.push_back(
            event("$at", "m.room.topic", "", {"$a" + std::to_string(max_event_auth_chain_events - 1U)}));
        store.events.push_back(
            event("$over", "m.room.topic", "", {"$a" + std::to_string(max_event_auth_chain_events)}));

        WHEN("the chain of each is requested by a server in the room")
        {
            auto const at = merovingian::federation::build_event_auth_response(store, room, "$at", "example.org");
            auto const over = merovingian::federation::build_event_auth_response(store, room, "$over", "example.org");

            THEN("the chain at the bound is answered whole and the longer one is refused with no partial chain")
            {
                REQUIRE(at.status == merovingian::federation::RoomReadStatus::ok);
                auto const parsed = merovingian::canonicaljson::parse_lossless(at.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* object = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(object != nullptr);
                auto const* chain = std::get_if<merovingian::canonicaljson::Array>(&(*object)[0].value->storage());
                REQUIRE(chain != nullptr);
                REQUIRE(chain->size() == max_event_auth_chain_events);
                REQUIRE(over.status == merovingian::federation::RoomReadStatus::too_large);
                REQUIRE(over.body.empty());
            }
        }
    }

    GIVEN("a runtime whose event_auth provider finds the chain longer than the bound")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        runtime.event_auth_query_provider = [](std::string_view, std::string_view, std::string_view) {
            return merovingian::federation::RoomReadResult{merovingian::federation::RoomReadStatus::too_large, {}};
        };
        auto request = signed_request(origin, key_id, token, "");
        request.method = "GET";
        request.target = "/_matrix/federation/v1/event_auth/%21long%3Aexample.org/%24over%3Aexample.org";
        // The signature covers the method and the target, so it is made again after they change.
        request.signature = merovingian::federation::make_federation_signature(
            request.origin, request.destination, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);

        WHEN("the chain is requested")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the answer is 502 M_TOO_LARGE, not a 200 with part of the chain")
            {
                REQUIRE(response.status == 502U);
                REQUIRE(response.body.find("M_TOO_LARGE") != std::string::npos);
                REQUIRE(response.body.find("auth_chain") == std::string::npos);
            }
        }
        WHEN("the chain is requested and this server has no memory to answer now")
        {
            runtime.event_auth_query_provider = [](std::string_view, std::string_view, std::string_view) {
                return merovingian::federation::RoomReadResult{merovingian::federation::RoomReadStatus::busy, {}};
            };
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            // ADR-0935: the shortage is this server's, so the answer invites a later try and the peer is not charged.
            THEN("the answer is 503 and the peer's record is as before")
            {
                REQUIRE(response.status == 503U);
                REQUIRE(response.body.find("M_UNAVAILABLE") != std::string::npos);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }
    }
}

// The worker -> main relay names a room read's status on the wire. Every status
// must survive the round trip, and a name this build does not know must never
// read as a served answer.
SCENARIO("Room read statuses round-trip through their wire names", "[federation][ipc][room-read]")
{
    GIVEN("every room read status")
    {
        using merovingian::federation::RoomReadStatus;
        auto const statuses =
            std::array{RoomReadStatus::ok,        RoomReadStatus::forbidden, RoomReadStatus::not_found,
                       RoomReadStatus::malformed, RoomReadStatus::too_large, RoomReadStatus::busy};

        WHEN("each is written as its name and read back, and an unknown name is read")
        {
            auto round_tripped = std::vector<RoomReadStatus>{};
            for (auto const status : statuses)
            {
                round_tripped.push_back(merovingian::federation::room_read_status_from_name(
                    merovingian::federation::room_read_status_name(status)));
            }
            auto const unknown = merovingian::federation::room_read_status_from_name("served");

            THEN("each comes back as itself and the unknown name is not found")
            {
                REQUIRE(std::ranges::equal(round_tripped, statuses));
                REQUIRE(unknown == RoomReadStatus::not_found);
            }
        }
    }
}

// rooms/v3.md, v4.md, v5.md: servers "MUST NOT strictly enforce" Canonical JSON for those versions, and the
// appendix says they SHOULD handle such JSON where possible. Authentication is therefore not decided by one PDU's
// number encoding, and a PDU this server cannot hash is that PDU's error, not the transaction's (ADR-0398).
SCENARIO("A number Canonical JSON cannot represent costs one PDU, not the transaction",
         "[federation][send-transaction][noncanonical-number]")
{
    auto const origin = std::string{"remote.example.org"};
    auto const key_id = std::string{"ed25519:auto"};
    auto const token = std::string{"number-token"};
    // Redaction strips `content`, so `depth` is what makes two of these different events.
    auto const bad_pdu = [&origin](std::string_view number, int depth = 1) {
        return std::string{R"({"auth_events":[],"content":{"body":"x","n":)"} + std::string{number} + R"(},"depth":)" +
               std::to_string(depth) +
               R"(,"hashes":{"sha256":"x"},"origin_server_ts":1,)"
               R"("prev_events":[],"room_id":"!room:example.org","sender":"@alice:)" +
               origin + R"(","signatures":{},"type":"m.room.message"})";
    };

    GIVEN("a federation runtime that knows the peer and sinks accepted PDUs")
    {
        auto config = runtime_config();
        config.max_transaction_bytes = 65536U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto sunk = std::make_shared<std::vector<std::string>>();
        runtime.pdu_sink = [sunk](merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            sunk->push_back(envelope.event_id);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };
        auto const good_pdu = signed_json_pdu(origin, key_id, token);

        // A PDU's number decides that PDU alone: the bad ones get errors and the good one goes through.
        WHEN("a correctly signed transaction carries a float PDU, an out-of-range PDU and a valid PDU")
        {
            auto const request = signed_request(
                origin, key_id, token,
                transaction_body_pdus(origin, {bad_pdu("1.5", 1), bad_pdu("9007199254740993", 2), good_pdu}));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is answered 200, with an error for each bad PDU, and the valid PDU is taken")
            {
                REQUIRE(response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* root = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(root != nullptr);
                auto const pdus = std::ranges::find_if(*root, [](auto const& member) {
                    return member.key == "pdus";
                });
                REQUIRE(pdus != root->end());
                auto const* results = std::get_if<merovingian::canonicaljson::Object>(&pdus->value->storage());
                REQUIRE(results != nullptr);
                auto errors = std::size_t{0U};
                for (auto const& result : *results)
                {
                    CHECK_FALSE(result.key.empty());
                    auto const* entry = std::get_if<merovingian::canonicaljson::Object>(&result.value->storage());
                    REQUIRE(entry != nullptr);
                    errors += entry->empty() ? 0U : 1U;
                }
                REQUIRE(errors == 2U);
                REQUIRE(sunk->size() == 1U);
            }
        }

        WHEN("a transaction carries the same refused PDU twice")
        {
            auto const request =
                signed_request(origin, key_id, token, transaction_body_pdus(origin, {bad_pdu("1.5"), bad_pdu("1.5")}));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the answer still names it, once, in a well-formed body")
            {
                REQUIRE(response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(response.body.find(R"("error")") != std::string::npos);
                REQUIRE(response.body.find(R"("error")") == response.body.rfind(R"("error")"));
            }
        }

        // The signature is checked over the numbers as received, so tolerating them gives a forger nothing.
        WHEN("the same transaction's signature is forged")
        {
            auto request =
                signed_request(origin, key_id, "another-key", transaction_body_pdus(origin, {bad_pdu("1.5")}));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is refused, and tolerating the number has not weakened authentication")
            {
                REQUIRE(response.status == 403U);
                REQUIRE(sunk->empty());
            }
        }
    }

    GIVEN("a peer whose address has a bad-signature budget of one")
    {
        auto config = runtime_config();
        config.bad_signature_per_ip_rate = {1U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));

        // No signature was checked here, so there is no bad signature to charge.
        WHEN("it repeatedly sends a body that is not JSON, so no signed payload can be built")
        {
            auto request = signed_request(origin, key_id, token, transaction_body_pdus(origin, {}));
            request.body = "{not json";
            request.remote_addr = "203.0.113.7";
            auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const second = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const third = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("each is refused as a bad body and the signature budget is not charged")
            {
                REQUIRE(first.status == 400U);
                REQUIRE(second.status == 400U);
                REQUIRE(third.status == 400U);
            }
        }

        // Control: with a checked signature the budget does apply, so the case above is no blanket exemption.
        WHEN("it repeatedly sends a valid body with a forged signature")
        {
            auto request = signed_request(origin, key_id, "another-key", transaction_body_pdus(origin, {}));
            request.remote_addr = "203.0.113.7";
            auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const second = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the first is a bad signature and the budget then refuses the second")
            {
                REQUIRE(first.status == 403U);
                REQUIRE(second.status == 429U);
            }
        }
    }
}

// ADR-0910: a request this server has no memory to read now is not the sender's fault, so it is asked to try again.
SCENARIO("A costly transaction is put off without blame while other documents hold the memory",
         "[federation][send-transaction][memory-gate]")
{
    GIVEN("a peer with a bad-signature budget of one, and other documents that hold the whole parse memory")
    {
        auto const origin = std::string{"remote.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"busy-token"};
        auto config = runtime_config();
        config.max_transaction_bytes = std::size_t{20U} * 1024U * 1024U;
        // With room for one bad signature, any charge for a refusal would show in the requests that follow it.
        config.bad_signature_per_ip_rate = {1U, 60U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto zeros = std::string{"0"};
        // So many values cost far more to parse than what is admitted without a permit.
        for (auto index = 0U; index < 300000U; ++index)
        {
            zeros += ",0";
        }
        auto const body = std::string{R"({"edus":[{"content":{"x":[)"} + zeros + R"(]},"edu_type":"m.x"}],"origin":")" +
                          origin + R"(","origin_server_ts":1000,"pdus":[]})";
        auto request = signed_request(origin, key_id, token, body);
        request.remote_addr = "203.0.113.7";
        auto& gate = merovingian::core::ParseMemoryGate::process_wide();
        auto others = gate.try_acquire(merovingian::core::parse_memory_budget);
        REQUIRE(others.has_value());

        WHEN("its signature is to be checked, twice, and then again when the memory is free")
        {
            auto const first = merovingian::federation::handle_inbound_federation_request(runtime, request);
            auto const second = merovingian::federation::verify_inbound_federation_signature(runtime, request);
            others.reset();
            auto const retried = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is told to try again, nothing is charged to it, and the retry is accepted")
            {
                REQUIRE(first.status == 503U);
                REQUIRE(second.error.status == 503U);
                REQUIRE(retried.status == 200U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
                REQUIRE(gate.held_bytes() == 0U);
            }
        }

        WHEN("a worker is to read a transaction that main has verified")
        {
            request.signature_verified = true;
            auto const refused = merovingian::federation::handle_inbound_federation_request(runtime, request);
            others.reset();
            auto const retried = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is told to try again, with no trust failure and no record that would answer the retry")
            {
                REQUIRE(refused.status == 503U);
                REQUIRE(retried.status == 200U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
                REQUIRE(runtime.accepted_transactions.size() == 1U);
            }
        }

        WHEN("the memory is gone when an EDU of a transaction is taken in, or the main process says so")
        {
            others.reset();
            auto const said_by_main = GENERATE(false, true);
            CAPTURE(said_by_main);
            auto to_device = signed_request(
                origin, key_id, token,
                std::string{R"({"edus":[{"content":{"message_id":"m1","messages":{"x":[)"} + zeros +
                    R"(]},"sender":"@a:remote.example.org","type":"m.room_key"},"edu_type":"m.direct_to_device"}],)" +
                    R"("origin":")" + origin + R"(","origin_server_ts":1000,"pdus":[]})");
            to_device.remote_addr = "203.0.113.7";
            auto refuse = true;
            auto taken_in = 0U;
            runtime.edu_sink = [&](merovingian::federation::InboundEduEnvelope const&)
                -> merovingian::federation::EduDispositionResult {
                if (!refuse)
                {
                    ++taken_in;
                    return {merovingian::federation::EduDispositionStatus::accepted, {}};
                }
                if (said_by_main)
                {
                    return {merovingian::federation::EduDispositionStatus::memory_unavailable, {}};
                }
                // As a sink that parses the content and does not look at the reason why that failed.
                auto const all = gate.try_acquire(merovingian::core::parse_memory_budget);
                std::ignore = merovingian::canonicaljson::parse_lossless("[" + zeros + "]");
                return {merovingian::federation::EduDispositionStatus::accepted, {}};
            };
            auto const refused = merovingian::federation::handle_inbound_federation_request(runtime, to_device);
            refuse = false;
            auto const retried = merovingian::federation::handle_inbound_federation_request(runtime, to_device);

            THEN("the sender is told to try again, and the retry delivers the EDU")
            {
                REQUIRE(refused.status == 503U);
                REQUIRE(retried.status == 200U);
                REQUIRE(taken_in == 1U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }

        WHEN("the sink wants the EDUs of a transaction later, because their sender asked for too much")
        {
            others.reset();
            auto const room_key = [](std::string const& id) {
                return R"({"content":{"message_id":")" + id +
                       R"(","messages":{},"sender":"@a:remote.example.org","type":"m.room_key"},)" +
                       R"("edu_type":"m.direct_to_device"})";
            };
            auto to_device = signed_request(origin, key_id, token,
                                            R"({"edus":[)" + room_key("m1") + "," + room_key("m2") + R"(],"origin":")" +
                                                origin + R"(","origin_server_ts":1000,"pdus":[]})");
            to_device.remote_addr = "203.0.113.7";
            auto refuse = true;
            auto offered = std::vector<std::string>{};
            runtime.edu_sink = [&](merovingian::federation::InboundEduEnvelope const& envelope)
                -> merovingian::federation::EduDispositionResult {
                offered.push_back(envelope.content_json);
                return {refuse ? merovingian::federation::EduDispositionStatus::rate_limited
                               : merovingian::federation::EduDispositionStatus::accepted,
                        "too many deliveries"};
            };
            auto const refused = merovingian::federation::handle_inbound_federation_request(runtime, to_device);
            auto const offered_first = offered.size();
            refuse = false;
            auto const retried = merovingian::federation::handle_inbound_federation_request(runtime, to_device);

            THEN(
                "the sender is told to wait, the later EDU is not taken before the refused one, and the retry has both")
            {
                REQUIRE(refused.status == 429U);
                REQUIRE(refused.body.contains("M_LIMIT_EXCEEDED"));
                REQUIRE(offered_first == 1U);
                REQUIRE(retried.status == 200U);
                REQUIRE(offered.size() == 3U);
                REQUIRE(runtime.remotes.front().trust.consecutive_failures == 0U);
            }
        }

        WHEN("main is to read the EDUs that a worker may relay for it")
        {
            THEN("it does not get an empty list, which would lose them")
            {
                REQUIRE_THROWS_AS(merovingian::federation::extract_transaction_edus(body), std::runtime_error);
                others.reset();
                REQUIRE(merovingian::federation::extract_transaction_edus(body).size() == 1U);
            }
        }
    }
}

// rooms/v3.md: "the `event_id` field is no longer included", and the signature covers a top-level event_id.
// One signed event has one ID: a peer cannot mint another by adding the field to a genuine event (ADR-0397).
SCENARIO("A relayed PDU with an added event_id is refused and creates no new event",
         "[federation][send-transaction][event-id]")
{
    auto const origin = std::string{"relay.example.org"};
    auto const sender_server = std::string{"author.example.org"};
    auto const key_id = std::string{"ed25519:auto"};

    GIVEN("a runtime holding the keys of a relay and of the server that wrote a genuine event")
    {
        auto config = runtime_config();
        config.max_transaction_bytes = 65536U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, "relay-token"));
        runtime.remote_key_resolver = [&sender_server, &key_id](std::string_view server_name, std::string_view)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name != sender_server)
            {
                return std::nullopt;
            }
            return remote_for(sender_server, key_id, "author-token");
        };
        auto sunk = std::make_shared<std::vector<std::string>>();
        runtime.pdu_sink = [sunk](merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            sunk->push_back(envelope.event_id);
            return {merovingian::federation::PduIngestionStatus::accepted, {}};
        };

        auto genuine = signed_json_pdu(sender_server, key_id, "author-token");
        auto const opening = genuine.find("\"auth_events\"");
        REQUIRE(opening != std::string::npos);
        auto with_added_id = genuine;
        with_added_id.insert(opening + std::string_view{"\"auth_events\":[],"}.size(), R"("event_id":"$minted",)");

        WHEN("the relay sends the event with an added event_id")
        {
            auto const request = signed_request(origin, key_id, "relay-token", transaction_body(origin, with_added_id));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the transaction succeeds and the event is not taken in")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(sunk->empty());
            }
        }

        WHEN("the relay sends the event as it was written")
        {
            auto const request = signed_request(origin, key_id, "relay-token", transaction_body(origin, genuine));
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("it is taken in, so the refusal above is the added field's")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(sunk->size() == 1U);
            }
        }
    }
}

// F-11 (security audit run 4): the X-Matrix origin is chosen by an unauthenticated peer and was copied whole into the
// in-memory audit ring and the rejection diagnostics.
SCENARIO("An oversized X-Matrix origin is bounded in the audit ring and the rejection diagnostics",
         "[federation][inbound][audit][security][f11]")
{
    GIVEN("a 30000-byte origin the policy denies, and a second one from an address with no key-resolution budget")
    {
        auto config = runtime_config();
        config.key_resolution_per_ip_rate = {1U, 3600U};
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        runtime.remote_key_resolver =
            [](std::string_view, std::string_view) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            return std::nullopt;
        };
        auto denying_config = config;
        denying_config.default_policy = "deny";
        auto denying_runtime = merovingian::federation::make_federation_runtime_state(denying_config);
        auto const seed = std::string(32U, '\x07');
        auto const unknown_origin = std::string(30000U, 'a');
        auto const throttled_origin = std::string(30000U, 'b');
        auto unknown = signed_request(unknown_origin, "ed25519:test", seed, pdu_for("x"));
        unknown.remote_addr = "198.51.100.7";
        auto throttled = signed_request(throttled_origin, "ed25519:test", seed, pdu_for("x"));
        throttled.remote_addr = "198.51.100.8";
        runtime.key_resolution_buckets.push_back({throttled.remote_addr, 1U, std::chrono::steady_clock::now()});

        WHEN("both requests are rejected")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto& logger = merovingian::observability::SingleLog::instance();
            auto const previous = logger.exchange_console_log_level(merovingian::observability::LogLevel::debug);
            auto const first = merovingian::federation::handle_inbound_federation_request(denying_runtime, unknown);
            auto const second = merovingian::federation::handle_inbound_federation_request(runtime, throttled);
            std::ignore = logger.exchange_console_log_level(previous);

            THEN("each audit actor and each diagnostic holds at most max_audit_field_bytes of the origin")
            {
                REQUIRE(first.status >= 400U);
                REQUIRE(second.status >= 400U);
                REQUIRE(denying_runtime.audit_events.size() == 1U);
                REQUIRE(runtime.audit_events.size() == 1U);
                for (auto const* ring : {&denying_runtime.audit_events, &runtime.audit_events})
                {
                    CHECK(ring->front().actor.size() <= merovingian::observability::max_audit_field_bytes);
                    CHECK_FALSE(ring->front().actor.empty());
                }
                auto const text = capture.text();
                CHECK(text.find("key_resolution.throttled") != std::string::npos);
                CHECK(text.find(std::string(300U, 'a')) == std::string::npos);
                CHECK(text.find(std::string(300U, 'b')) == std::string::npos);
                CHECK(text.size() < 8192U);
            }
        }
    }
}

// F-11: an accepted request's audit reason names its origin ("federation.<endpoint> origin=<origin>"), and a valid
// server name is up to 255 bytes, so the reason alone could exceed the audit field limit.
SCENARIO("An accepted request from a 255-byte server name keeps its audit reason within the field limit",
         "[federation][inbound][audit][security][f11]")
{
    GIVEN("a known remote whose server name is four 63-byte labels, 255 bytes in all")
    {
        auto const label = std::string(63U, 'a');
        auto const origin = label + "." + label + "." + label + "." + label;
        REQUIRE(origin.size() == 255U);
        auto config = runtime_config();
        config.max_transaction_bytes = 65536U;
        auto runtime = merovingian::federation::make_federation_runtime_state(config);
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto const request =
            signed_request(origin, key_id, token, transaction_body(origin, signed_json_pdu(origin, key_id, token)));

        WHEN("its signed transaction is accepted")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("every audit entry's actor and reason hold at most max_audit_field_bytes")
            {
                REQUIRE(response.status == 200U);
                auto const accepted = std::ranges::find(runtime.audit_events, std::string{"federation.accepted"},
                                                        &merovingian::observability::AuditLogEvent::event_type);
                REQUIRE(accepted != runtime.audit_events.end());
                // The accepted entry's reason is the one that names the origin.
                CHECK(accepted->reason_code.starts_with("federation."));
                for (auto const& event : runtime.audit_events)
                {
                    CAPTURE(event.event_type);
                    CHECK(event.actor.size() <= merovingian::observability::max_audit_field_bytes);
                    CHECK(event.reason_code.size() <= merovingian::observability::max_audit_field_bytes);
                }
                REQUIRE(merovingian::federation::federation_audit_is_safe(runtime));
            }
        }
    }
}
