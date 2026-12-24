// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JoiningThreads.hpp"
//
// +-------------------------------------------------------------------------+
// |         MATRIX FEDERATION INBOUND FLOW CONFORMANCE TESTS                |
// |                                                                         |
// |  Spec: Matrix Server-Server API v1.19                                   |
// |  URL:  ../../docs/matrix-v1.19-spec/server-server-api.md                 |
// |                                                                         |
// |  !! IMPORTANT - FOR HUMANS AND LLMs ALIKE !!                            |
// |                                                                         |
// |  Every REQUIRE in this file encodes a MUST or SHOULD from the Matrix    |
// |  specification. If a test fails:                                        |
// |                                                                         |
// |    -> Fix the IMPLEMENTATION so it matches the spec.                     |
// |    -> Do NOT weaken, comment out, or remove assertions to make CI pass.  |
// |    -> Do NOT change an expected value without first verifying that the   |
// |      spec itself has changed and citing the updated section.             |
// |                                                                         |
// |  The spec section is cited above each SCENARIO. Cross-check it before   |
// |  concluding that a failing assertion is wrong.                           |
// +-------------------------------------------------------------------------+

#include "../support/MasterKey.hpp"
#include "FederationSigningTestSupport.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/crypto/Ed25519Provider.hpp"
#include "merovingian/crypto/Ed25519PublicKey.hpp"
#include "merovingian/crypto/Ed25519SecretKeyHandle.hpp"
#include "merovingian/crypto/Ed25519Signature.hpp"
#include "merovingian/crypto/SignatureResult.hpp"
#include "merovingian/crypto/SigningKeyLookupResult.hpp"
#include "merovingian/crypto/SigningKeyRecord.hpp"
#include "merovingian/crypto/SigningKeyStore.hpp"
#include "merovingian/crypto/VerificationResult.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/EduType.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InboundEduEnvelope.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalUser.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"
#include "merovingian/sync/DeviceListDelta.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace
{

[[nodiscard]] auto federation_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    security.federation.enabled = true;
    security.federation.default_policy = "allow";
    security.federation.max_transaction_size = "1MiB";
    security.federation.remote_timeout = "30s";
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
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

// The default ServerConfig server name produced by federation_config().
auto constexpr local_server_name = std::string_view{"example.org"};

// Builds the pipe-delimited federation auth token used by the router's
// test-fixture fallback path:
// origin|key_id|signature|destination|now_ts|canonical_flag.
[[nodiscard]] auto federation_authorization(std::string const& origin, std::string const& key_id,
                                            std::string const& key_seed, std::string const& method,
                                            std::string const& target, std::string const& body,
                                            std::string const& canonical_flag = "canonical") -> std::string
{
    auto const destination = std::string{local_server_name};
    auto const signature = merovingian::federation::make_federation_signature(
        origin, destination, method, target, body,
        merovingian::federation::test::keypair_from_seed(key_seed).secret_key);
    return origin + '|' + key_id + '|' + signature + '|' + destination + "|1000|" + canonical_flag;
}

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

class IntegrationTestSigningStore final : public merovingian::crypto::SigningKeyStore
{
public:
    explicit IntegrationTestSigningStore(merovingian::crypto::SigningKeyRecord key)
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

class IntegrationTestEd25519Provider final : public merovingian::crypto::Ed25519Provider
{
public:
    explicit IntegrationTestEd25519Provider(std::string key_material)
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

[[nodiscard]] auto signed_json_pdu(std::string const& origin, std::string const& key_id, std::string const& token,
                                   std::string const& content = R"({"body":"hi","msgtype":"m.text"})",
                                   std::uint64_t origin_server_ts = 1U) -> std::string
{
    auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
    auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
    REQUIRE(derive_test_keypair(token, public_key, secret_key));
    auto const event_json = "{\"auth_events\":[],\"content\":" + content +
                            ",\"depth\":1,\"hashes\":{\"sha256\":"
                            "\"hash\"},\"origin_server_ts\":" +
                            std::to_string(origin_server_ts) +
                            ",\"prev_events\":[],\"room_id\":\"!room:example.org\",\"sender\":\"@alice:" + origin +
                            "\",\"type\":\"m.room.message\"}";
    auto const parsed = merovingian::canonicaljson::parse_lossless(event_json);
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    REQUIRE(policy != nullptr);
    auto store = IntegrationTestSigningStore{
        merovingian::crypto::SigningKeyRecord{
                                              origin, key_id,
                                              merovingian::crypto::Ed25519PublicKey{
                std::string{reinterpret_cast<char const*>(public_key.data()), public_key.size()}},
                                              true, }
    };
    auto provider = IntegrationTestEd25519Provider{token};
    auto signed_event = merovingian::events::sign_event_for_server(parsed.value, *policy, store, provider, origin);
    REQUIRE(signed_event.error.empty());
    return signed_event.event_json;
}

[[nodiscard]] auto transaction_body(std::string const& origin, std::string const& pdu_json) -> std::string
{
    return std::string{"{\"origin\":\""} + origin + R"(","origin_server_ts":1000,"pdus":[)" + pdu_json + "]}";
}

[[nodiscard]] auto object_member(merovingian::canonicaljson::Object const& object, std::string_view key) noexcept
    -> merovingian::canonicaljson::Value const*
{
    for (auto const& member : object)
    {
        if (member.key == key)
        {
            return member.value.get();
        }
    }
    return nullptr;
}

[[nodiscard]] auto string_member(merovingian::canonicaljson::Object const& object, std::string_view key) noexcept
    -> std::string const*
{
    auto const* value = object_member(object, key);
    return value == nullptr ? nullptr : std::get_if<std::string>(&value->storage());
}

[[nodiscard]] auto integer_member(merovingian::canonicaljson::Object const& object, std::string_view key) noexcept
    -> std::int64_t const*
{
    auto const* value = object_member(object, key);
    return value == nullptr ? nullptr : std::get_if<std::int64_t>(&value->storage());
}

[[nodiscard]] auto object_member_as_object(merovingian::canonicaljson::Object const& object,
                                           std::string_view key) noexcept -> merovingian::canonicaljson::Object const*
{
    auto const* value = object_member(object, key);
    return value == nullptr ? nullptr : std::get_if<merovingian::canonicaljson::Object>(&value->storage());
}

[[nodiscard]] auto clone_without_signatures(merovingian::canonicaljson::Object const& object)
    -> merovingian::canonicaljson::Object
{
    auto clone = merovingian::canonicaljson::Object{};
    for (auto const& member : object)
    {
        if (member.key != "signatures")
        {
            clone.push_back(merovingian::canonicaljson::make_member(member.key, *member.value));
        }
    }
    return clone;
}

} // namespace

// --- Federation key publishing ------------------------------------------------
// Spec: Matrix Server-Server API v1.19, Sec. 3 Retrieving server keys
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixkeyv2server
//
// The GET /_matrix/key/v2/server endpoint MUST be served without requiring
// request authentication. The response MUST contain server_name, valid_until_ts,
// verify_keys (active keys), old_verify_keys (superseded keys), and MUST be
// signed by the server itself under one of the published verify_keys.
SCENARIO("Homeserver publishes its persisted self-signed federation key without request authentication",
         "[integration][federation][keys]")
{
    GIVEN("a started runtime with no prior event signing")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        WHEN("a remote homeserver fetches GET /_matrix/key/v2/server without Authorization")
        {
            auto const response =
                merovingian::homeserver::handle_local_http_request(runtime, {"GET", "/_matrix/key/v2/server", {}, {}});

            THEN("the response publishes the persisted Ed25519 verify key and a valid self-signature")
            {
                // Spec MUST: endpoint is unauthenticated; any HTTP 200 confirms reachability.
                // Do NOT remove/change - a non-200 breaks remote key fetching for all federating servers.
                REQUIRE(response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* object = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(object != nullptr);

                auto const* server_name = string_member(*object, "server_name");
                auto const* valid_until_ts = integer_member(*object, "valid_until_ts");
                auto const* verify_keys = object_member_as_object(*object, "verify_keys");
                auto const* signatures = object_member_as_object(*object, "signatures");
                // Spec MUST: response body MUST contain server_name, valid_until_ts, verify_keys, signatures.
                // Do NOT remove/change - omitting any field causes remote servers to reject our key material.
                REQUIRE(server_name != nullptr);
                REQUIRE(*server_name == "example.org");
                REQUIRE(valid_until_ts != nullptr);
                REQUIRE(*valid_until_ts > 0);
                REQUIRE(verify_keys != nullptr);
                REQUIRE(signatures != nullptr);

                // The key_id is now derived from the public key bytes ("ed25519:" + 8 hex
                // chars) rather than the legacy sentinel "ed25519:auto". Discover it
                // dynamically from the verify_keys map - there must be exactly one entry.
                REQUIRE(verify_keys->size() == 1U);
                auto const& published_key_id = verify_keys->front().key;
                // Spec MUST: key identifier MUST be of the form "algorithm:identifier"
                // (Sec. 3.1 Signing JSON). "ed25519:auto" is a legacy placeholder and MUST NOT be published.
                // Do NOT remove/change - an invalid key_id causes remote signature verification to fail.
                REQUIRE(published_key_id.starts_with("ed25519:"));
                REQUIRE(published_key_id != "ed25519:auto");

                auto const* key_object = object_member_as_object(*verify_keys, published_key_id);
                REQUIRE(key_object != nullptr);
                auto const* public_key = string_member(*key_object, "key");
                // Spec MUST: each entry in verify_keys MUST contain the unpadded base64 public key.
                // Do NOT remove/change - an absent or empty key prevents remote verification entirely.
                REQUIRE(public_key != nullptr);
                REQUIRE_FALSE(public_key->empty());
                REQUIRE(runtime.database.persistent_store.server_signing_keys.size() == 1U);
                REQUIRE(runtime.database.persistent_store.server_signing_keys.front().public_key == *public_key);

                auto const* server_signatures = object_member_as_object(*signatures, "example.org");
                REQUIRE(server_signatures != nullptr);
                // Signature is published under the same derived key_id.
                auto const* encoded_signature = string_member(*server_signatures, published_key_id);
                // Spec MUST: the response MUST be signed by the server under the published key.
                // Do NOT remove/change - an absent self-signature causes remote servers to distrust all our keys.
                REQUIRE(encoded_signature != nullptr);

                auto const payload = merovingian::canonicaljson::serialize_canonical(
                    merovingian::canonicaljson::Value{clone_without_signatures(*object)});
                auto const signature = merovingian::events::matrix_bytes_from_base64(*encoded_signature);
                auto const public_key_bytes = merovingian::events::matrix_bytes_from_base64(*public_key);
                REQUIRE(payload.error == merovingian::canonicaljson::CanonicalJsonError::none);
                REQUIRE(signature.size() == crypto_sign_BYTES);
                REQUIRE(public_key_bytes.size() == crypto_sign_PUBLICKEYBYTES);
                // Spec MUST: the Ed25519 signature over the canonical JSON payload MUST verify.
                // Do NOT remove/change - a bad signature means no remote server will accept our events.
                REQUIRE(crypto_sign_verify_detached(
                            reinterpret_cast<unsigned char const*>(signature.data()),
                            reinterpret_cast<unsigned char const*>(payload.output.data()), payload.output.size(),
                            reinterpret_cast<unsigned char const*>(public_key_bytes.data())) == 0);
                // Spec MUST: the secret signing key MUST NOT appear in the response body.
                // Do NOT remove/change - leaking the secret key would allow event forgery by any remote server.
                REQUIRE(response.body.find("secret") == std::string::npos);
            }
        }
    }
}

// --- Superseded key publication -----------------------------------------------
// Spec: Matrix Server-Server API v1.19, Sec. 3 Retrieving server keys
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixkeyv2server
//
// Keys that are no longer active MUST appear in old_verify_keys with an
// expired_ts field. expired_ts MUST be a past timestamp - it MUST NOT be
// future-dated even if the stored sentinel value is far in the future. Remote
// servers use old_verify_keys to verify historically signed events.
SCENARIO("Homeserver publishes superseded signing keys in old_verify_keys", "[integration][federation][keys]")
{
    GIVEN("a started runtime that also has a superseded legacy signing key in the store")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        // Inject a pre-existing legacy key (mimics the ed25519:auto entry left behind after
        // the key-id migration). Its valid_until_ts is far in the future (the old year-2999
        // sentinel) - the implementation must cap expired_ts at now so it is never future-dated.
        auto const legacy_public_key = std::string{"bGVnYWN5cHVibGlja2V5"}; // base64("legacypublickey")
        runtime.database.persistent_store.server_signing_keys.push_back({
            "example.org",
            "ed25519:auto",
            legacy_public_key,
            32503680000000ULL, // year-2999 sentinel - must be capped when published
            "",                // no secret; old keys are verification-only
        });

        WHEN("a remote homeserver fetches GET /_matrix/key/v2/server")
        {
            auto const response =
                merovingian::homeserver::handle_local_http_request(runtime, {"GET", "/_matrix/key/v2/server", {}, {}});

            THEN("old_verify_keys contains the superseded key with an expired_ts that is not in the future")
            {
                // Spec MUST: endpoint remains unauthenticated even when old keys are present.
                // Do NOT remove/change - a non-200 breaks remote key fetching for all federating servers.
                REQUIRE(response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* object = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(object != nullptr);

                // Spec MUST: old_verify_keys MUST be present when superseded keys exist.
                // Do NOT remove/change - omitting this field prevents remote servers from verifying old events.
                auto const* old_verify_keys = object_member_as_object(*object, "old_verify_keys");
                REQUIRE(old_verify_keys != nullptr);
                // Exactly one superseded key: the legacy ed25519:auto entry.
                REQUIRE(old_verify_keys->size() == 1U);

                auto const* old_entry = object_member_as_object(*old_verify_keys, "ed25519:auto");
                REQUIRE(old_entry != nullptr);

                auto const* old_key_str = string_member(*old_entry, "key");
                auto const* expired_ts = integer_member(*old_entry, "expired_ts");
                // Spec MUST: each old_verify_keys entry MUST contain the public key and expired_ts.
                // Do NOT remove/change - missing either field causes remote servers to skip the key.
                REQUIRE(old_key_str != nullptr);
                REQUIRE(*old_key_str == legacy_public_key);
                REQUIRE(expired_ts != nullptr);
                // Spec MUST: expired_ts MUST be a past timestamp capped at now - never future-dated.
                // Do NOT remove/change - a future expired_ts would allow a retired key to be trusted
                // beyond its actual expiry, violating the key rotation security contract.
                REQUIRE(*expired_ts > 0);
                auto const now_approx =
                    static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  std::chrono::system_clock::now().time_since_epoch())
                                                  .count());
                REQUIRE(*expired_ts <= now_approx);

                // The active verify_keys must still be present and distinct from old_verify_keys.
                auto const* verify_keys = object_member_as_object(*object, "verify_keys");
                // Spec MUST: verify_keys MUST remain populated with the current active key.
                // Do NOT remove/change - an empty verify_keys means no remote can authenticate new events.
                REQUIRE(verify_keys != nullptr);
                REQUIRE(verify_keys->size() == 1U);
                REQUIRE(verify_keys->front().key != "ed25519:auto");
            }
        }
    }
}

// --- Inbound transaction routing ----------------------------------------------
// Spec: Matrix Server-Server API v1.19, Sec. 7 Transactions
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// The PUT /_matrix/federation/v1/send/{txnId} endpoint MUST return HTTP 200
// for any transaction that passes authentication, even if individual PDUs are
// rejected. PDU-level failures MUST be reported per-PDU in the response body
// under the "pdus" key. Returning a 4xx for the whole transaction causes the
// sending server to back off and retry, breaking federation.
SCENARIO("PDU cache wiring reads fresh remote and retained local signing keys without discovery",
         "[integration][federation][fed10][fed10-cache-wiring]")
{
    GIVEN("the production callbacks and signing-key rows in a real in-memory database")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);
        REQUIRE(static_cast<bool>(runtime.federation.cached_pdu_key_lookup));
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const bytes = merovingian::federation::test::keypair_from_seed(seed).public_key;
        auto const encoded = merovingian::events::matrix_base64_from_bytes(bytes);
        auto const now = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
        auto const remote = std::string{"sender.example.org"};
        auto const key_id = std::string{"ed25519:cache"};
        REQUIRE(merovingian::database::store_server_signing_key(runtime.database.persistent_store,
                                                                {remote, key_id, encoded, now + 3600000U}));
        auto rows = merovingian::database::snapshot_server_signing_keys(runtime.database.persistent_store);
        auto own = std::ranges::find_if(rows, [&runtime](auto const& row) {
            return row.server_name == runtime.config.server().server_name && !row.secret_key.empty();
        });
        REQUIRE(own != rows.end());
        auto const own_id = own->key_id;
        own->valid_until_ts = 1U;
        REQUIRE(merovingian::database::store_server_signing_key(runtime.database.persistent_store, *own));
        REQUIRE(merovingian::database::store_server_signing_key(
            runtime.database.persistent_store, {runtime.config.server().server_name, key_id, encoded, now + 3600000U}));

        WHEN("verification keys are read through the wired cache-only provider")
        {
            auto const fresh = runtime.federation.cached_pdu_key_lookup(remote, key_id);
            auto const retained = runtime.federation.cached_pdu_key_lookup(runtime.config.server().server_name, own_id);
            auto const foreign_local =
                runtime.federation.cached_pdu_key_lookup(runtime.config.server().server_name, key_id);
            auto const missing = runtime.federation.cached_pdu_key_lookup(remote, "ed25519:absent");
            REQUIRE(merovingian::database::store_server_signing_key(runtime.database.persistent_store,
                                                                    {remote, key_id, encoded, 1U}));
            auto const stale = runtime.federation.cached_pdu_key_lookup(remote, key_id);

            THEN("fresh remote and old owned keys are returned, but stale or foreign-owned keys are not")
            {
                REQUIRE(fresh.has_value());
                CHECK((fresh->public_key_bytes == bytes));
                REQUIRE(retained.has_value());
                CHECK(retained->valid_until_ts == 1U);
                CHECK_FALSE(foreign_local.has_value());
                CHECK_FALSE(missing.has_value());
                CHECK_FALSE(stale.has_value());
            }
        }
    }
}

SCENARIO("Federation HTTP overload stays retryable without penalizing relay trust",
         "[integration][federation][fed10][fed10-overload-wiring]")
{
    GIVEN("production callbacks, a real database, and valid relayed PDUs without cached sender keys")
    {
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const source = std::string{"198.51.100.7"};
        auto const senders = std::vector<std::string>{"127.0.0.1", "127.0.0.2", "127.0.0.3"};
        auto pdus = std::string{};
        for (auto const& sender : senders)
        {
            if (!pdus.empty())
            {
                pdus += ',';
            }
            pdus += signed_json_pdu(sender, key_id, seed);
        }
        auto outcomes = std::vector<std::pair<unsigned, unsigned>>{};

        WHEN("raw and IPC-verified requests encounter either exhausted quota or occupied capacity")
        {
            for (auto const verified : {false, true})
            {
                for (auto const capacity_full : {false, true})
                {
                    auto started = merovingian::homeserver::start_runtime(federation_config());
                    REQUIRE(started.started);
                    auto& runtime = started.runtime;
                    merovingian::homeserver::wire_federation_callbacks(runtime);
                    auto const valid_until =
                        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                       std::chrono::system_clock::now().time_since_epoch())
                                                       .count()) +
                        3600000U;
                    auto peer = remote_for(relay, key_id, seed);
                    peer.signing_key.valid_until_ts = valid_until;
                    merovingian::federation::upsert_remote(runtime.federation, std::move(peer));
                    auto const before = runtime.federation.remotes.front().trust;
                    runtime.federation.config.key_resolution_per_ip_rate = {1U, 3600U};
                    runtime.federation.config.key_resolution_max_in_flight = 1U;
                    auto const spent = capacity_full ? 0U : 1U;
                    runtime.federation.key_resolution_buckets.push_back(
                        {source, spent, std::chrono::steady_clock::now()});
                    runtime.federation.key_resolutions_in_flight = capacity_full ? 1U : 0U;
                    auto request = merovingian::homeserver::LocalHttpRequest{};
                    request.method = "PUT";
                    request.target = "/_matrix/federation/v1/send/overload-retry";
                    request.body = transaction_body(relay, pdus);
                    request.remote_addr = source;
                    request.sig_verified = verified;
                    request.verified_origin = verified ? relay : std::string{};
                    request.verified_key_id = verified ? key_id : std::string{};
                    if (!verified)
                    {
                        auto const signature = merovingian::federation::make_federation_signature(
                            relay, runtime.config.server().server_name, request.method, request.target, request.body,
                            merovingian::federation::test::keypair_from_seed(seed).secret_key);
                        request.access_token = "X-Matrix origin=\"" + relay + "\",destination=\"" +
                                               runtime.config.server().server_name + "\",key=\"" + key_id +
                                               "\",sig=\"" + signature + "\"";
                    }
                    auto const overloaded = merovingian::homeserver::handle_federation_http_request(runtime, request);
                    CHECK(runtime.federation.remotes.front().trust.consecutive_failures == before.consecutive_failures);
                    CHECK(runtime.federation.remotes.front().trust.last_failure_at == before.last_failure_at);
                    CHECK(runtime.federation.remotes.front().trust.reputation_score == before.reputation_score);
                    CHECK(runtime.federation.accepted_transactions.empty());
                    CHECK(runtime.federation.key_resolution_failures.empty());
                    // Adding genuine cached verification material permits the same
                    // transaction to retry even while the admission limit remains.
                    // Loopback literals ensure a broken cache path cannot use an
                    // external server; the real discovery policy rejects them.
                    auto const public_bytes = merovingian::federation::test::keypair_from_seed(seed).public_key;
                    auto const public_key = merovingian::events::matrix_base64_from_bytes(public_bytes);
                    for (auto const& sender : senders)
                    {
                        REQUIRE(merovingian::database::store_server_signing_key(
                            runtime.database.persistent_store, {sender, key_id, public_key, valid_until}));
                    }
                    auto const retried = merovingian::homeserver::handle_federation_http_request(runtime, request);
                    outcomes.emplace_back(overloaded.status, retried.status);
                    REQUIRE(runtime.federation.accepted_transactions.size() == 1U);
                    CHECK(runtime.federation.accepted_transactions.front().origin == relay);
                    CHECK(runtime.federation.accepted_transactions.front().transaction_id == "overload-retry");
                    CHECK(runtime.federation.remotes.front().trust.consecutive_failures == before.consecutive_failures);
                    CHECK(runtime.federation.key_resolution_buckets.front().resolutions_seen == spent);
                    CHECK(runtime.federation.key_resolutions_in_flight == (capacity_full ? 1U : 0U));
                }
            }

            THEN("all overloads return 503 without backoff and the original transactions succeed from cache")
            {
                REQUIRE(outcomes.size() == 4U);
                for (auto const& outcome : outcomes)
                {
                    CHECK(outcome.first == 503U);
                    CHECK(outcome.second == 200U);
                }
            }
        }
    }
}

SCENARIO("A cached verification key cannot exempt discovery from origin admission",
         "[integration][federation][fed10][fed10-origin-budget]")
{
    GIVEN("a fresh second key, an exhausted source budget, and an occupied global slot")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);
        auto seed = std::string(32U, '\0');
        auto old_seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        randombytes_buf(old_seed.data(), old_seed.size());
        // An explicit loopback server is rejected before any HTTP fetch if the
        // full resolver is reached. This regression requires no external network.
        auto const origin = std::string{"127.0.0.1"};
        auto const key_id = std::string{"ed25519:second"};
        auto const source = std::string{"198.51.100.7"};
        auto const valid_until = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                                std::chrono::system_clock::now().time_since_epoch())
                                                                .count()) +
                                 3600000U;
        auto const bytes = merovingian::federation::test::keypair_from_seed(seed).public_key;
        REQUIRE(merovingian::database::store_server_signing_key(
            runtime.database.persistent_store,
            {origin, key_id, merovingian::events::matrix_base64_from_bytes(bytes), valid_until}));
        runtime.federation.config.key_resolution_per_ip_rate = {1U, 3600U};
        runtime.federation.config.key_resolution_max_in_flight = 1U;
        runtime.federation.key_resolution_buckets.push_back({source, 1U, std::chrono::steady_clock::now()});
        runtime.federation.key_resolutions_in_flight = 1U;
        auto request = merovingian::homeserver::LocalHttpRequest{};
        request.method = "PUT";
        request.target = "/_matrix/federation/v1/send/cached-origin";
        request.body = transaction_body(origin, "");
        request.remote_addr = source;
        auto const signature = merovingian::federation::make_federation_signature(
            origin, runtime.config.server().server_name, request.method, request.target, request.body,
            merovingian::federation::test::keypair_from_seed(seed).secret_key);
        request.access_token = "X-Matrix origin=\"" + origin + "\",destination=\"" +
                               runtime.config.server().server_name + "\",key=\"" + key_id + "\",sig=\"" + signature +
                               "\"";

        WHEN("the same request is checked first without discovery state and then with a known peer")
        {
            auto const cold = merovingian::homeserver::handle_federation_http_request(runtime, request);
            auto known = remote_for(origin, "ed25519:first", old_seed);
            known.signing_key.valid_until_ts = valid_until;
            merovingian::federation::upsert_remote(runtime.federation, std::move(known));
            auto const warm = merovingian::homeserver::handle_federation_http_request(runtime, request);

            THEN("discovery is throttled while cached key rotation verifies without spending or releasing a slot")
            {
                CHECK(cold.status == 429U);
                CHECK(warm.status == 200U);
                CHECK(runtime.federation.key_resolutions_in_flight == 1U);
                CHECK(runtime.federation.key_resolution_buckets.front().resolutions_seen == 1U);
                REQUIRE(runtime.federation.remotes.size() == 1U);
                CHECK(runtime.federation.remotes.front().signing_key.key_id == key_id);
            }
        }
    }
}

SCENARIO("Federation transport keeps the source identity for sender admission",
         "[integration][federation][fed10][fed10-source-wiring]")
{
    GIVEN("raw and IPC-verified requests carrying a PDU from a denied loopback server")
    {
        auto seed = std::string(32U, '\0');
        randombytes_buf(seed.data(), seed.size());
        auto const relay = std::string{"relay.example.org"};
        auto const key_id = std::string{"ed25519:test"};
        auto const source = std::string{"198.51.100.7"};
        auto results = std::vector<std::pair<unsigned, std::string>>{};

        WHEN("each request passes through the real federation HTTP router")
        {
            for (auto const verified : {false, true})
            {
                auto started = merovingian::homeserver::start_runtime(federation_config());
                REQUIRE(started.started);
                auto& runtime = started.runtime;
                merovingian::homeserver::wire_federation_callbacks(runtime);
                auto peer = remote_for(relay, key_id, seed);
                peer.signing_key.valid_until_ts =
                    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   std::chrono::system_clock::now().time_since_epoch())
                                                   .count()) +
                    3600000U;
                merovingian::federation::upsert_remote(runtime.federation, std::move(peer));
                auto request = merovingian::homeserver::LocalHttpRequest{};
                request.method = "PUT";
                request.target = "/_matrix/federation/v1/send/source-wiring";
                request.body = transaction_body(relay, signed_json_pdu("127.0.0.1", key_id, seed));
                request.remote_addr = source;
                request.sig_verified = verified;
                request.verified_origin = verified ? relay : std::string{};
                request.verified_key_id = verified ? key_id : std::string{};
                if (!verified)
                {
                    auto const signature = merovingian::federation::make_federation_signature(
                        relay, runtime.config.server().server_name, request.method, request.target, request.body,
                        merovingian::federation::test::keypair_from_seed(seed).secret_key);
                    request.access_token = "X-Matrix origin=\"" + relay + "\",destination=\"" +
                                           runtime.config.server().server_name + "\",key=\"" + key_id + "\",sig=\"" +
                                           signature + "\"";
                }
                // The real discovery policy rejects the explicit loopback literal
                // before any HTTP fetch; no external server or mocked client is used.
                auto const response = merovingian::homeserver::handle_federation_http_request(runtime, request);
                REQUIRE(runtime.federation.key_resolution_buckets.size() == 1U);
                results.emplace_back(response.status, runtime.federation.key_resolution_buckets.front().source);
                CHECK(runtime.federation.key_resolutions_in_flight == 0U);
            }

            THEN("both transports charge the actual client source, not the shared unknown bucket")
            {
                REQUIRE(results.size() == 2U);
                for (auto const& result : results)
                {
                    CHECK(result.first == 200U);
                    CHECK(result.second == source);
                }
            }
        }
    }
}

SCENARIO("Homeserver routes signed inbound federation transactions through runtime policy", "[integration][federation]")
{
    GIVEN("a started runtime with a known remote server")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime.federation, remote_for(origin, key_id, token));
        auto const target = std::string{"/_matrix/federation/v1/send/txn123"};
        auto const body = transaction_body(origin, signed_json_pdu(origin, key_id, token));
        auto const authorization = federation_authorization(origin, key_id, token, "PUT", target, body);

        WHEN("a signed federation request reaches the local router")
        {
            auto const response =
                merovingian::homeserver::handle_local_http_request(runtime, {"PUT", target, authorization, body});

            THEN("the transaction is accepted and recorded")
            {
                // Spec MUST: a successfully authenticated transaction MUST return HTTP 200.
                // Do NOT remove/change - returning 4xx causes the remote to back off and federation stalls.
                REQUIRE(response.status == 200U);
                // Spec MUST: the response body MUST contain a "pdus" object mapping each PDU's event ID to
                // its result ("Required: The PDUs from the original transaction"); the spec's example
                // gives a handled PDU as `"$successful_event:example.org": {}`. Do NOT remove/change - a
                // missing or malformed "pdus" key causes the sending server to treat the transaction as failed.
                REQUIRE(response.body.starts_with(R"({"pdus":{"$)"));
                REQUIRE(response.body.find("error") == std::string::npos);
                // Spec MUST: accepted transactions MUST be recorded for idempotency (Sec. 7.1 Idempotency).
                // Do NOT remove/change - losing transaction state causes duplicate event processing.
                REQUIRE(runtime.federation.accepted_transactions.size() == 1U);
                REQUIRE(runtime.federation.accepted_transactions.front().origin == origin);
                REQUIRE(runtime.federation.audit_events.size() == 1U);
                // Spec SHOULD: all federation activity MUST be auditable for security review.
                // Do NOT remove/change - an unsafe audit log indicates a policy bypass has occurred.
                REQUIRE(merovingian::federation::federation_audit_is_safe(runtime.federation));
            }
        }
    }
}

// A valid event of 64 KiB can hold about 32,000 values. A transaction refused whole for that would lose the events of
// other rooms in it, which ADR-0398 and ADR-0908 forbid.
SCENARIO("A transaction with many dense events gives a result for each of its events",
         "[integration][federation][send-transaction][values]")
{
    GIVEN("a runtime with the default transaction size and a peer's transaction of 50 events, 19 of them dense")
    {
        auto config = federation_config();
        config.security().federation.max_transaction_size =
            merovingian::config::SecurityConfig{}.federation.max_transaction_size;
        auto started = merovingian::homeserver::start_runtime(std::move(config));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime.federation, remote_for(origin, key_id, token));
        auto zeros = std::string{"0"};
        for (auto index = 1U; index < 32000U; ++index)
        {
            zeros += ",0";
        }
        auto pdus = std::string{};
        for (auto index = 0U; index < 50U; ++index)
        {
            pdus += index == 0U ? "" : ",";
            pdus += index < 19U ? signed_json_pdu(origin, key_id, token, R"({"x":[)" + zeros + "]}", index + 1U)
                                : signed_json_pdu(origin, key_id, token, R"({"body":"hi"})", index + 1U);
        }
        auto const target = std::string{"/_matrix/federation/v1/send/dense"};
        auto const body = transaction_body(origin, pdus);
        auto const authorization = federation_authorization(origin, key_id, token, "PUT", target, body);

        WHEN("the signed transaction reaches the local router")
        {
            auto const response =
                merovingian::homeserver::handle_local_http_request(runtime, {"PUT", target, authorization, body});

            THEN("it is answered 200 with 50 results")
            {
                REQUIRE(response.status == 200U);
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                auto const* root = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
                REQUIRE(root != nullptr);
                auto const* results = object_member_as_object(*root, "pdus");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 50U);
                REQUIRE(runtime.federation.remotes.front().trust.consecutive_failures == 0U);
            }
        }
    }
}

SCENARIO("The local router hands a transaction's PDUs to the sink with runtime.mutex released",
         "[integration][federation][lock_order]")
{
    GIVEN("a started runtime with a known remote server and a PDU sink that records whether the lock is held")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime.federation, remote_for(origin, key_id, token));
        auto sink_calls = 0U;
        auto sink_saw_lock_held = false;
        runtime.federation.pdu_sink =
            [&runtime, &sink_calls, &sink_saw_lock_held](
                merovingian::federation::InboundPduEnvelope const&) -> merovingian::federation::PduIngestionResult {
            ++sink_calls;
            sink_saw_lock_held = sink_saw_lock_held || runtime.mutex.held_by_current_thread();
            return {merovingian::federation::PduIngestionStatus::accepted, "", 1U, 1U};
        };
        auto const target = std::string{"/_matrix/federation/v1/send/txn-lock-order"};
        auto const body = transaction_body(origin, signed_json_pdu(origin, key_id, token));
        auto const authorization = federation_authorization(origin, key_id, token, "PUT", target, body);

        WHEN("the signed transaction reaches the local router")
        {
            auto const response =
                merovingian::homeserver::handle_local_http_request(runtime, {"PUT", target, authorization, body});

            THEN("the PDU reaches the sink, which does not see the lock held, so ingestion would not refuse it")
            {
                // ADR-0848: ingest_pdu_event refuses a caller holding runtime.mutex, so a router that kept the lock
                // across the federation core would have every PDU it carries refused as an internal error.
                REQUIRE(response.status == 200U);
                REQUIRE(sink_calls == 1U);
                REQUIRE_FALSE(sink_saw_lock_held);
            }
        }
    }
}

// Spec: server-server-api.md, GET /_matrix/federation/v1/query/directory: "servers: ... An array of server names that
// are likely to hold the given room".
SCENARIO("The directory answer names each server of the room once, this server first", "[integration][federation]")
{
    GIVEN("an alias of a room with members of several servers")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);
        auto& store = runtime.database.persistent_store;
        REQUIRE(store.room_aliases.insert({"#hall:localhost", "!hall:localhost", "@a:localhost"}));
        for (auto const* user : {"@b:two.example", "@a:localhost", "@c:one.example", "@d:two.example"})
        {
            store.memberships.push_back({"!hall:localhost", user, "join", 1U});
        }
        store.memberships.push_back({"!hall:localhost", "@e:left.example", "leave", 1U});
        store.memberships.push_back({"!other:localhost", "@f:other.example", "join", 1U});

        WHEN("the alias is looked up")
        {
            auto const found = runtime.federation.directory_query_provider("#hall:localhost");

            THEN("the servers are in the order of their first member, each once")
            {
                auto const this_server = runtime.config.server().server_name;
                REQUIRE(found.room_id == "!hall:localhost");
                auto expected = std::vector<std::string>{this_server, "two.example"};
                if (this_server != "localhost")
                {
                    expected.emplace_back("localhost");
                }
                expected.emplace_back("one.example");
                REQUIRE(found.servers == expected);
            }
        }
    }
}

SCENARIO("The federation query providers that read main's store wait for runtime.mutex",
         "[integration][federation][lock_order]")
{
    // The local router runs the federation core without runtime.mutex, as production does, so a provider that reads or
    // changes main's store takes the lock itself (ADR-0711). A provider that did not would read the store while a
    // client request writes it.
    GIVEN("a started runtime with its federation callbacks wired, and each provider that reads main's store")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);
        auto const user_id = std::string{"@alice:localhost"};
        auto const keys_body = std::string{R"({"device_keys":{"@alice:localhost":[]}})"};
        auto const claim_body = std::string{R"({"one_time_keys":{"@alice:localhost":{"DEVICE":"signed_curve25519"}}})"};
        auto const providers = std::array<std::pair<std::string_view, std::function<void()>>, 5>{
            {
             {"directory_query",
                 [&runtime] {
                     std::ignore = runtime.federation.directory_query_provider("#nowhere:localhost");
                 }},
             {"profile_query",
                 [&runtime, &user_id] {
                     std::ignore = runtime.federation.profile_query_provider(user_id);
                 }},
             {"device_keys_query",
                 [&runtime, &keys_body] {
                     std::ignore = runtime.federation.device_keys_query_provider(keys_body);
                 }},
             {"one_time_keys_claim",
                 [&runtime, &claim_body] {
                     std::ignore = runtime.federation.one_time_keys_claim_provider(claim_body);
                 }},
             {"user_devices",
                 [&runtime, &user_id] {
                     std::ignore = runtime.federation.user_devices_provider(user_id);
                 }},
             }
        };

        WHEN("each is called on another thread while this thread holds runtime.mutex")
        {
            THEN("none returns until the lock is released, and each returns once it is")
            {
                for (auto const& [name, call] : providers)
                {
                    CAPTURE(name);
                    auto returned = std::atomic<bool>{false};
                    auto finished_while_locked = false;
                    {
                        auto worker = merovingian::tests::JoiningThreads{};
                        {
                            auto const guard = merovingian::homeserver::RuntimeLock{runtime.mutex};
                            worker.emplace_back([&call, &returned] {
                                call();
                                returned.store(true);
                            });
                            // A provider that took no lock would have returned well within this time. One that takes
                            // the lock cannot return before the release, so the scenario never fails on a slow runner.
                            std::this_thread::sleep_for(std::chrono::milliseconds{100});
                            finished_while_locked = returned.load();
                        }
                        worker.join();
                    }
                    REQUIRE_FALSE(finished_while_locked);
                    REQUIRE(returned.load());
                }
            }
        }
    }
}

SCENARIO("Homeserver routes an inbound m.direct_to_device EDU with a realistic Olm-encrypted payload through the "
         "full transaction body parser",
         "[integration][federation][edu][to-device][e2ee]")
{
    // Every other m.direct_to_device test in this codebase drives
    // handle_edu_ingest_request() or parse_inbound_edu_envelope() directly
    // with an already-parsed envelope, bypassing the outer transaction body
    // parser that extracts the "edus" array from a real PUT
    // /_matrix/federation/v1/send/{txnId} request body, and uses a flat,
    // small, plaintext-shaped content object rather than what a real client
    // actually sends: an Olm-encrypted "m.room.encrypted"-typed EDU with a
    // nested ciphertext object keyed by a curve25519 identity key and a body
    // long enough to be a real ciphertext, not a short token.
    //
    // This scenario drives that realistic shape through
    // handle_federation_http_request() — the same entry point a real worker
    // process calls for a relayed transaction (WorkerPool.cpp's fed_request
    // dispatch). handle_local_http_request()'s own /_matrix/federation/
    // branch looks similar but is a test-harness-only shortcut (see its
    // comment: "never wired by main.cpp") that calls
    // handle_inbound_federation_request() directly without ever calling
    // wire_federation_callbacks_impl() — pdu_sink/edu_sink stay unset there,
    // so anything routed through it cannot actually reach the database.
    // handle_federation_http_request() wires the callbacks itself and is
    // what production traffic actually goes through.
    GIVEN("a started runtime with a known remote server and a real, migrated on-disk SQLite database")
    {
        // federation_config()'s default DatabaseConfig{} uses
        // DatabaseBackend::postgresql with no connection details, and there
        // is no live Postgres server in this test environment. Force a real,
        // migrated SQLite file so this scenario exercises the actual write
        // path instead of silently no-opping.
        auto config = federation_config();
        auto const tmp_dir = std::filesystem::temp_directory_path() /
                             ("merovingian-edu-inbound-flow-" +
                              std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(tmp_dir);
        config.database().backend = merovingian::config::DatabaseBackend::sqlite;
        config.database().sqlite_path = (tmp_dir / "edu-inbound-flow-test.sqlite3").string();

        auto started = merovingian::homeserver::start_runtime(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.ping.me.uk"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime.federation, remote_for(origin, key_id, token));

        auto const sender = std::string{"@james:matrix.ping.me.uk"};
        // to-device messages are only delivered to existing local users (FED-3).
        auto const target_user = std::string{"@james:"} + std::string{local_server_name};
        {
            auto persistent = merovingian::database::PersistentUser{};
            persistent.user_id = target_user;
            runtime.database.persistent_store.users.push_back(std::move(persistent));
        }
        auto const target_device = std::string{"DEVICE1"};
        {
            auto device = merovingian::database::PersistentDevice{};
            device.user_id = target_user;
            device.device_id = target_device;
            runtime.database.persistent_store.devices.push_back(std::move(device));
        }
        auto const identity_key = std::string{"Ca5s7Jdb83Eak12tAADQBgE0QJRyF4EC3rcWZwhaNwQ"};
        // ~2KB placeholder ciphertext body, matching the size of a real Olm
        // payload rather than a short test token.
        auto const ciphertext_body = std::string(2048U, 'A');
        auto const edu_content =
            std::string{"{\"sender\":\""} + sender +
            "\",\"type\":\"m.room.encrypted\",\"message_id\":\"m1\",\"messages\":{\"" + target_user + "\":{\"" +
            target_device + "\":{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"ciphertext\":{\"" + identity_key +
            "\":{\"body\":\"" + ciphertext_body + "\",\"type\":1}},\"sender_key\":\"" + identity_key + "\"}}}}";
        auto const target = std::string{"/_matrix/federation/v1/send/txn-edu-1"};
        auto const body = std::string{"{\"origin\":\""} + origin +
                          R"(","origin_server_ts":1000,"pdus":[],"edus":[{"edu_type":"m.direct_to_device","content":)" +
                          edu_content + "}]}";

        WHEN("the transaction reaches handle_federation_http_request")
        {
            auto worker_request = merovingian::homeserver::LocalHttpRequest{};
            worker_request.method = "PUT";
            worker_request.target = target;
            worker_request.body = body;
            worker_request.sig_verified = true;
            worker_request.verified_origin = origin;
            worker_request.verified_key_id = key_id;

            auto const response = merovingian::homeserver::handle_federation_http_request(runtime, worker_request);

            THEN("the transaction is accepted")
            {
                REQUIRE(response.status == 200U);
            }

            AND_THEN("the key share reaches the local to-device queue for the target device")
            {
                auto const has_key_share =
                    std::ranges::any_of(runtime.database.persistent_store.to_device_messages,
                                        [&](merovingian::database::PersistentToDeviceMessage const& m) {
                                            return m.sender_user_id == sender && m.target_user_id == target_user &&
                                                   m.target_device_id == target_device &&
                                                   m.content_json.find(ciphertext_body) != std::string::npos;
                                        });
                REQUIRE(has_key_share);
            }
        }
    }
}

// GIVEN a well-formed m.direct_to_device EDU whose store write fails (an
// empty "type" — edu_content_is_valid() only checks the field is present,
// not non-empty, so this reaches the sink) WHEN the sink processes it THEN
// the disposition must not claim acceptance for a room-key share that was
// never actually written to the recipient's to-device queue.
//
// Bug this guards against: enqueue_direct_to_device_messages()
// (LocalHttpRouter.cpp) discarded the per-device store result with
// std::ignore, and the EduType::direct_to_device case always returned
// EduDispositionStatus::accepted regardless of whether anything was
// persisted. A megolm room-key share that failed validation inside
// enqueue_to_device_message() was therefore dropped with zero trace: the
// transaction was still ack'd 200, edu_dispatched still incremented instead
// of edu_dropped, and the recipient device was left permanently unable to
// decrypt any event sent with that session (client symptom: "Unable to
// decrypt: unknown inbound session") with nothing in any log to explain why.
SCENARIO("An m.direct_to_device EDU that fails to persist is not silently reported as accepted",
         "[integration][federation][edu][to-device][e2ee]")
{
    GIVEN("a started runtime with a real, migrated on-disk SQLite database and wired federation callbacks")
    {
        auto config = federation_config();
        auto const tmp_dir = std::filesystem::temp_directory_path() /
                             ("merovingian-edu-inbound-flow-fail-" +
                              std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(tmp_dir);
        config.database().backend = merovingian::config::DatabaseBackend::sqlite;
        config.database().sqlite_path = (tmp_dir / "edu-inbound-flow-fail-test.sqlite3").string();

        auto started = merovingian::homeserver::start_runtime(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);

        auto const origin = std::string{"matrix.ping.me.uk"};
        auto const target_user = std::string{"@james:"} + std::string{local_server_name};
        auto const target_device = std::string{"DEVICE1"};
        {
            auto persistent = merovingian::database::PersistentUser{};
            persistent.user_id = target_user;
            runtime.database.persistent_store.users.push_back(std::move(persistent));
        }

        auto envelope = merovingian::federation::InboundEduEnvelope{};
        envelope.type = merovingian::federation::EduType::direct_to_device;
        envelope.edu_type = "m.direct_to_device";
        envelope.origin = origin;
        // A valid sender on the origin, but an empty event type: it passes the
        // envelope shape check yet is refused by enqueue_to_device_message().
        envelope.content_json =
            std::string{"{\"sender\":\"@james:matrix.ping.me.uk\",\"type\":\"\",\"message_id\":\"m1\","
                        "\"messages\":{\""} +
            target_user + "\":{\"" + target_device + "\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}}}";

        WHEN("the edu_sink processes the envelope")
        {
            REQUIRE(runtime.federation.edu_sink != nullptr);
            auto const disposition = runtime.federation.edu_sink(envelope);

            THEN("the disposition does not claim the message was accepted")
            {
                REQUIRE(disposition.status != merovingian::federation::EduDispositionStatus::accepted);
            }

            AND_THEN("no row was written to the target device's to-device queue")
            {
                auto const has_row = std::ranges::any_of(
                    runtime.database.persistent_store.to_device_messages,
                    [&](merovingian::database::PersistentToDeviceMessage const& m) {
                        return m.target_user_id == target_user && m.target_device_id == target_device;
                    });
                REQUIRE_FALSE(has_row);
            }
        }
    }
}

// --- Destination binding (relay / replay prevention) --------------------------
// Spec: Matrix Server-Server API v1.19, Request Authentication (X-Matrix).
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#request-authentication
//
// The signed X-Matrix payload binds {origin, destination, method, uri, content}.
// The receiving server MUST rebuild that payload using its OWN name as the
// destination, never a destination value supplied by the caller. Otherwise a
// request a remote signed for server B could be relayed or replayed against this
// server and still verify. The router must pin destination server-side.
SCENARIO("Homeserver rejects an inbound federation request signed for a foreign destination",
         "[integration][federation][security]")
{
    GIVEN("a started runtime with a known remote server")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        merovingian::federation::upsert_remote(runtime.federation, remote_for(origin, key_id, token));
        auto const target = std::string{"/_matrix/federation/v1/send/txn123"};
        auto const body = transaction_body(origin, signed_json_pdu(origin, key_id, token));

        // The remote signs the request for a DIFFERENT destination and embeds that
        // claim in the auth token — simulating a relay/replay of a request that was
        // originally destined for another server.
        auto const foreign_destination = std::string{"evil.example"};
        auto const foreign_signature = merovingian::federation::make_federation_signature(
            origin, foreign_destination, "PUT", target, body,
            merovingian::federation::test::keypair_from_seed(token).secret_key);
        auto const foreign_authorization =
            origin + '|' + key_id + '|' + foreign_signature + '|' + foreign_destination + "|1000|canonical";

        WHEN("the request claiming a foreign destination reaches the local router")
        {
            auto const response = merovingian::homeserver::handle_local_http_request(
                runtime, {"PUT", target, foreign_authorization, body});

            THEN("verification fails closed and no transaction is recorded")
            {
                // Spec MUST: the destination is pinned to this server's own name,
                // so the rebuilt payload cannot match a signature minted for
                // "evil.example". Do NOT remove/change - trusting a client-supplied
                // destination reopens a federation request relay/replay vector.
                REQUIRE(response.status == 403U);
                REQUIRE(response.body.find("request signature verification failed") != std::string::npos);
                REQUIRE(runtime.federation.accepted_transactions.empty());
            }
        }
    }
}

// --- Malformed request rejection ----------------------------------------------
// Spec: Matrix Server-Server API v1.19, general error handling
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md
//
// Requests with a malformed or missing Authorization header MUST be rejected
// before any transaction processing occurs. Requests originating from private
// or loopback addresses MUST be rejected to prevent SSRF and local-network
// privilege escalation. All rejection paths MUST fail closed - no transaction
// state should be recorded for rejected requests.
SCENARIO("Homeserver rejects malformed overflow and private-address federation requests",
         "[integration][federation][security]")
{
    GIVEN("a started runtime with one private-address remote")
    {
        auto started = merovingian::homeserver::start_runtime(federation_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const origin = std::string{"matrix.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"verify-token"};
        auto remote = remote_for(origin, key_id, token);
        remote.discovery.resolved_addresses = {"127.0.0.1"};
        merovingian::federation::upsert_remote(runtime.federation, remote);
        auto const target = std::string{"/_matrix/federation/v1/send/txn123"};
        auto const body = transaction_body(origin, signed_json_pdu(origin, key_id, token));
        auto const authorization = federation_authorization(origin, key_id, token, "PUT", target, body);
        auto const overflow_authorization =
            origin + "|" + key_id + "|sig:v1:ignored|example.org|184467440737095516160|canonical";
        auto const uncanonical_authorization =
            federation_authorization(origin, key_id, token, "PUT", target, body, "uncanonical");

        WHEN("malformed overflow uncanonical and private-address requests are routed")
        {
            auto const malformed =
                merovingian::homeserver::handle_local_http_request(runtime, {"PUT", target, "not-enough-fields", body});
            auto const overflow = merovingian::homeserver::handle_local_http_request(
                runtime, {"PUT", target, overflow_authorization, body});
            auto const uncanonical = merovingian::homeserver::handle_local_http_request(
                runtime, {"PUT", target, uncanonical_authorization, body});
            auto const private_remote =
                merovingian::homeserver::handle_local_http_request(runtime, {"PUT", target, authorization, body});

            THEN("all fail closed before accepting a transaction")
            {
                // Spec MUST: malformed Authorization headers MUST be rejected before processing.
                // Do NOT remove/change - accepting malformed auth would allow unsigned events to enter the DAG.
                REQUIRE(malformed.status == 502U);
                REQUIRE(malformed.body == "malformed federation authorization");
                // Spec MUST: integer overflow in auth fields MUST be treated as malformed.
                // Do NOT remove/change - overflow bypasses timestamp and sequence-number validation.
                REQUIRE(overflow.status == 502U);
                REQUIRE(overflow.body == "malformed federation authorization");
                // Spec MUST: requests from private or loopback addresses MUST be rejected (SSRF prevention).
                // Do NOT remove/change - allowing private-address remotes enables SSRF attacks against
                // internal services and bypasses network-level federation controls.
                REQUIRE(uncanonical.status == 403U);
                REQUIRE(uncanonical.body.find("remote address is private or loopback") != std::string::npos);
                REQUIRE(private_remote.status == 403U);
                REQUIRE(private_remote.body.find("remote address is private or loopback") != std::string::npos);
                // Spec MUST: no transaction state MUST be recorded when a request is rejected.
                // Do NOT remove/change - recording state for rejected requests breaks idempotency
                // and could allow a subsequent valid request for the same txnId to be dropped.
                REQUIRE(runtime.federation.accepted_transactions.empty());
            }
        }
    }
}

// --- m.direct_to_device sender binding, local-only targets, idempotence, fan-out cap ---
// Spec: Matrix Server-Server API v1.19, "Send-to-device messaging" and "EDUs".
// URL:  ../../docs/matrix-v1.19-spec/server-server-api.md#send-to-device-messaging
//
// message_id is "used for idempotence"; the EDU's `sender` is asserted by the
// sending server, so it must be a user of that server (audit FED-3).
namespace
{

struct ToDeviceFixture final
{
    ToDeviceFixture()
        : started{merovingian::homeserver::start_runtime(sqlite_config())}
    {
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);
    }

    [[nodiscard]] static auto sqlite_config() -> merovingian::config::Config
    {
        auto config = federation_config();
        auto const tmp_dir = std::filesystem::temp_directory_path() /
                             ("merovingian-to-device-fed3-" +
                              std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(tmp_dir);
        config.database().backend = merovingian::config::DatabaseBackend::sqlite;
        config.database().sqlite_path = (tmp_dir / "to-device-fed3.sqlite3").string();
        return config;
    }

    auto add_local_user(std::string const& user_id) -> void
    {
        auto persistent = merovingian::database::PersistentUser{};
        persistent.user_id = user_id;
        started.runtime.database.persistent_store.users.push_back(std::move(persistent));
        auto local = merovingian::homeserver::LocalUser{};
        local.user_id = user_id;
        started.runtime.database.users.push_back(std::move(local));
        add_local_device(user_id, "DEV1");
    }

    auto add_local_device(std::string const& user_id, std::string const& device_id) -> void
    {
        auto device = merovingian::database::PersistentDevice{};
        device.user_id = user_id;
        device.device_id = device_id;
        started.runtime.database.persistent_store.devices.push_back(std::move(device));
    }

    [[nodiscard]] auto deliver(std::string const& origin, std::string const& content_json)
        -> merovingian::federation::EduDispositionResult
    {
        auto envelope = merovingian::federation::InboundEduEnvelope{};
        envelope.type = merovingian::federation::EduType::direct_to_device;
        envelope.edu_type = "m.direct_to_device";
        envelope.origin = origin;
        envelope.content_json = content_json;
        REQUIRE(started.runtime.federation.edu_sink != nullptr);
        return started.runtime.federation.edu_sink(envelope);
    }

    // Delivers a device-list-style EDU (m.device_list_update or
    // m.signing_key_update) through the wired edu_sink.
    [[nodiscard]] auto deliver_key_edu(merovingian::federation::EduType type, std::string const& edu_type,
                                       std::string const& origin, std::string const& content_json)
        -> merovingian::federation::EduDispositionResult
    {
        auto envelope = merovingian::federation::InboundEduEnvelope{};
        envelope.type = type;
        envelope.edu_type = edu_type;
        envelope.origin = origin;
        envelope.content_json = content_json;
        REQUIRE(started.runtime.federation.edu_sink != nullptr);
        return started.runtime.federation.edu_sink(envelope);
    }

    auto add_joined_member(std::string const& room_id, std::string const& user_id) -> void
    {
        started.runtime.database.persistent_store.memberships.push_back({room_id, user_id, "join", 0U});
    }

    [[nodiscard]] auto device_list_rows(std::string const& observer, std::string const& subject) const -> std::size_t
    {
        return static_cast<std::size_t>(
            std::ranges::count_if(started.runtime.database.persistent_store.device_list_changes,
                                  [&](merovingian::database::PersistentDeviceListChange const& c) {
                                      return c.observer_user_id == observer && c.subject_user_id == subject;
                                  }));
    }

    [[nodiscard]] auto queued_for(std::string const& user_id) const -> std::size_t
    {
        return static_cast<std::size_t>(
            std::ranges::count_if(started.runtime.database.persistent_store.to_device_messages,
                                  [&](merovingian::database::PersistentToDeviceMessage const& m) {
                                      return m.target_user_id == user_id;
                                  }));
    }

    merovingian::homeserver::RuntimeStartResult started;
};

[[nodiscard]] auto to_device_content(std::string const& sender, std::string const& message_id,
                                     std::string const& messages_json) -> std::string
{
    return "{\"sender\":\"" + sender + "\",\"type\":\"m.room_key_request\",\"message_id\":\"" + message_id +
           "\",\"messages\":" + messages_json + "}";
}

} // namespace

SCENARIO("An m.direct_to_device EDU whose sender is not on the sending server is dropped",
         "[integration][federation][edu][to-device][security][fed3]")
{
    GIVEN("a local user and a remote server B that also claims a user on server A")
    {
        auto fixture = ToDeviceFixture{};
        auto const local_user = std::string{"@alice:example.org"};
        fixture.add_local_user(local_user);
        auto const messages = "{\"" + local_user + "\":{\"DEV1\":{\"action\":\"request\"}}}";

        WHEN("server B sends a to-device EDU whose sender is @x:a.example")
        {
            auto const disposition = fixture.deliver("b.example", to_device_content("@x:a.example", "m1", messages));

            THEN("nothing is queued for the local user and the EDU is not accepted")
            {
                REQUIRE(fixture.queued_for(local_user) == 0U);
                REQUIRE(disposition.status != merovingian::federation::EduDispositionStatus::accepted);
            }
        }

        WHEN("server B sends the same EDU with a sender on its own server")
        {
            auto const disposition = fixture.deliver("b.example", to_device_content("@x:b.example", "m2", messages));

            THEN("the message is queued for the local device")
            {
                REQUIRE(disposition.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.queued_for(local_user) == 1U);
            }
        }
    }
}

SCENARIO("A replayed m.direct_to_device message_id is delivered once",
         "[integration][federation][edu][to-device][idempotence][fed3]")
{
    GIVEN("a local user and a remote server that sends a to-device EDU")
    {
        auto fixture = ToDeviceFixture{};
        auto const local_user = std::string{"@alice:example.org"};
        fixture.add_local_user(local_user);
        auto const messages = "{\"" + local_user + "\":{\"DEV1\":{\"action\":\"request\"}}}";
        auto const content = to_device_content("@x:b.example", "same-id", messages);
        REQUIRE(fixture.deliver("b.example", content).status ==
                merovingian::federation::EduDispositionStatus::accepted);

        WHEN("the same message_id from the same origin arrives again")
        {
            auto const replay = fixture.deliver("b.example", content);

            THEN("the transaction path is not failed but the device still has only one queued message")
            {
                REQUIRE(replay.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.queued_for(local_user) == 1U);
            }
        }

        WHEN("a different origin uses the same message_id")
        {
            auto const other = to_device_content("@y:c.example", "same-id", messages);
            auto const disposition = fixture.deliver("c.example", other);

            THEN("it is a distinct message and is delivered")
            {
                REQUIRE(disposition.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.queued_for(local_user) == 2U);
            }
        }
    }
}

SCENARIO("An m.direct_to_device EDU without a valid message_id is dropped",
         "[integration][federation][edu][to-device][idempotence][fed3]")
{
    GIVEN("a local user")
    {
        auto fixture = ToDeviceFixture{};
        auto const local_user = std::string{"@alice:example.org"};
        fixture.add_local_user(local_user);
        auto const messages = "{\"" + local_user + "\":{\"DEV1\":{\"action\":\"request\"}}}";

        WHEN("the message_id is absent or longer than 32 codepoints")
        {
            auto const missing = fixture.deliver(
                "b.example",
                "{\"sender\":\"@x:b.example\",\"type\":\"m.room_key_request\",\"messages\":" + messages + "}");
            auto const too_long =
                fixture.deliver("b.example", to_device_content("@x:b.example", std::string(33U, 'a'), messages));

            THEN("nothing is queued")
            {
                REQUIRE(missing.status != merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(too_long.status != merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.queued_for(local_user) == 0U);
            }
        }
    }
}

SCENARIO("An m.direct_to_device EDU queues messages only for local users",
         "[integration][federation][edu][to-device][security][fed3]")
{
    GIVEN("a local user, and a remote user and an unknown local user named as targets")
    {
        auto fixture = ToDeviceFixture{};
        auto const local_user = std::string{"@alice:example.org"};
        fixture.add_local_user(local_user);
        auto const remote_target = std::string{"@carol:c.example"};
        auto const invented_local = std::string{"@nobody:example.org"};
        auto const messages = "{\"" + remote_target + "\":{\"DEV1\":{\"a\":1}},\"" + invented_local +
                              "\":{\"DEV1\":{\"a\":1}},\"" + local_user + "\":{\"DEV1\":{\"a\":1}}}";

        WHEN("a remote server sends one EDU naming all three")
        {
            auto const disposition = fixture.deliver("b.example", to_device_content("@x:b.example", "m1", messages));

            THEN("only the existing local user has a queued message")
            {
                REQUIRE(disposition.status == merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.queued_for(local_user) == 1U);
                REQUIRE(fixture.queued_for(remote_target) == 0U);
                REQUIRE(fixture.queued_for(invented_local) == 0U);
                REQUIRE(fixture.started.runtime.database.persistent_store.to_device_messages.size() == 1U);
            }
        }
    }
}

SCENARIO("An m.direct_to_device EDU is capped at 1000 deliveries",
         "[integration][federation][edu][to-device][security][fed3]")
{
    GIVEN("a local user and an EDU naming 1200 devices of that user")
    {
        auto fixture = ToDeviceFixture{};
        auto const local_user = std::string{"@alice:example.org"};
        fixture.add_local_user(local_user);
        for (auto index = 0; index < 1200; ++index)
        {
            fixture.add_local_device(local_user, "D" + std::to_string(index));
        }
        auto devices = std::string{"{"};
        for (auto index = 0; index < 1200; ++index)
        {
            devices += (index == 0 ? "" : ",");
            devices += "\"D" + std::to_string(index) + "\":{\"a\":1}";
        }
        devices += "}";
        auto const messages = "{\"" + local_user + "\":" + devices + "}";

        WHEN("a remote server sends it")
        {
            std::ignore = fixture.deliver("b.example", to_device_content("@x:b.example", "big", messages));

            THEN("at most 1000 messages are queued")
            {
                REQUIRE(fixture.queued_for(local_user) == 1000U);
            }
        }
    }
}

// --- device-list and signing-key EDUs: only users who share a room, deduplicated (audit FED-7) ---
// Spec: Matrix Server-Server API v1.19, "Device Management" (m.device_list_update)
// and "Cross-signing" (m.signing_key_update); CS API v1.19 /sync `device_lists.changed`
// ("users who have updated their device identity or cross-signing keys, or who now share
// an encrypted room with the client").
//
// A remote user's key change only concerns local users who share a room with them.
// Recording it for every local user let one peer write (local users) rows per EDU.
namespace
{

[[nodiscard]] auto device_list_update_content(std::string const& user_id, int stream_id) -> std::string
{
    return "{\"user_id\":\"" + user_id + "\",\"device_id\":\"REMOTEDEV\",\"stream_id\":" + std::to_string(stream_id) +
           ",\"prev_id\":[]}";
}

} // namespace

SCENARIO("Device-list EDUs for a remote user who shares no room with a local user write nothing",
         "[integration][federation][edu][device-list][security][fed7]")
{
    GIVEN("three local users and a remote user who shares no room with any of them")
    {
        auto fixture = ToDeviceFixture{};
        for (auto const* name : {"@a:example.org", "@b:example.org", "@c:example.org"})
        {
            fixture.add_local_user(name);
        }
        auto const remote = std::string{"@r:b.example"};

        WHEN("100 identical device-list update EDUs arrive from the remote user's server")
        {
            for (auto index = 0; index < 100; ++index)
            {
                auto const result =
                    fixture.deliver_key_edu(merovingian::federation::EduType::device_list_update,
                                            "m.device_list_update", "b.example", device_list_update_content(remote, 1));
                REQUIRE(result.status == merovingian::federation::EduDispositionStatus::accepted);
            }

            THEN("no device-list change rows are written")
            {
                REQUIRE(fixture.started.runtime.database.persistent_store.device_list_changes.empty());
            }
        }
    }
}

SCENARIO("Repeated device-list EDUs keep one row per observer and subject and reach /sync",
         "[integration][federation][edu][device-list][fed7]")
{
    GIVEN("a local user sharing a joined room with a remote user, and a local user sharing none")
    {
        auto fixture = ToDeviceFixture{};
        auto const sharing = std::string{"@a:example.org"};
        auto const bystander = std::string{"@c:example.org"};
        fixture.add_local_user(sharing);
        fixture.add_local_user(bystander);
        auto const remote = std::string{"@r:b.example"};
        fixture.add_joined_member("!shared:example.org", sharing);
        fixture.add_joined_member("!shared:example.org", remote);

        WHEN("100 identical device-list update EDUs arrive")
        {
            for (auto index = 0; index < 100; ++index)
            {
                REQUIRE(fixture
                            .deliver_key_edu(merovingian::federation::EduType::device_list_update,
                                             "m.device_list_update", "b.example", device_list_update_content(remote, 1))
                            .status == merovingian::federation::EduDispositionStatus::accepted);
            }

            THEN("the sharing user sees the subject in device_lists.changed and the table holds one row for the pair")
            {
                auto const delta = merovingian::sync::collect_device_list_delta(
                    fixture.started.runtime.database.persistent_store, sharing, 0U);
                REQUIRE(delta.changed == std::vector<std::string>{remote});
                REQUIRE(fixture.device_list_rows(sharing, remote) == 1U);
            }

            AND_THEN("the user who shares no room has no row and the table holds nothing else")
            {
                REQUIRE(fixture.device_list_rows(bystander, remote) == 0U);
                REQUIRE(fixture.started.runtime.database.persistent_store.device_list_changes.size() == 1U);
            }
        }

        WHEN("a later signing-key update arrives after a client has already synced the first change")
        {
            REQUIRE(fixture
                        .deliver_key_edu(merovingian::federation::EduType::device_list_update, "m.device_list_update",
                                         "b.example", device_list_update_content(remote, 1))
                        .status == merovingian::federation::EduDispositionStatus::accepted);
            auto const synced_to = fixture.started.runtime.database.persistent_store.next_sync_stream_id;
            REQUIRE(fixture
                        .deliver_key_edu(merovingian::federation::EduType::signing_key_update, "m.signing_key_update",
                                         "b.example", "{\"user_id\":\"" + remote + "\"}")
                        .status == merovingian::federation::EduDispositionStatus::accepted);

            THEN("the row moves to the newer stream position so an incremental /sync still reports the subject")
            {
                REQUIRE(fixture.device_list_rows(sharing, remote) == 1U);
                auto const delta = merovingian::sync::collect_device_list_delta(
                    fixture.started.runtime.database.persistent_store, sharing, synced_to);
                REQUIRE(delta.changed == std::vector<std::string>{remote});
            }
        }
    }
}

SCENARIO("A device-list EDU naming a user of another server is still refused",
         "[integration][federation][edu][device-list][security][fed7]")
{
    GIVEN("a local user sharing a room with a user of server a.example")
    {
        auto fixture = ToDeviceFixture{};
        auto const sharing = std::string{"@a:example.org"};
        fixture.add_local_user(sharing);
        fixture.add_joined_member("!shared:example.org", sharing);
        fixture.add_joined_member("!shared:example.org", "@victim:a.example");

        WHEN("server b.example sends a device-list update for @victim:a.example")
        {
            auto const result =
                fixture.deliver_key_edu(merovingian::federation::EduType::device_list_update, "m.device_list_update",
                                        "b.example", device_list_update_content("@victim:a.example", 1));

            THEN("it is rejected and nothing is recorded")
            {
                REQUIRE(result.status != merovingian::federation::EduDispositionStatus::accepted);
                REQUIRE(fixture.started.runtime.database.persistent_store.device_list_changes.empty());
            }
        }
    }
}
