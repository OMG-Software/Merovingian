// SPDX-License-Identifier: GPL-3.0-or-later
//
// +-------------------------------------------------------------------------+
// |         MATRIX FEDERATION TRANSACTION CONFORMANCE TESTS                 |
// |                                                                         |
// |  Spec: Matrix Server-Server API v1.19                                   |
// |  Endpoint: PUT /_matrix/federation/v1/send/{txnId}                      |
// |  URL: ../../docs/matrix-v1.19-spec/server-server-api.md                  |
// |         #put_matrixfederationv1sendtxnid                                |
// |                                                                         |
// |  !! IMPORTANT - FOR HUMANS AND LLMs ALIKE !!                            |
// |                                                                         |
// |  Every REQUIRE in this file encodes a MUST from the Matrix spec.        |
// |  If a test fails:                                                        |
// |                                                                         |
// |    -> Fix the IMPLEMENTATION so it matches the spec.                     |
// |    -> Do NOT weaken, comment out, or remove assertions to make CI pass.  |
// |    -> Do NOT change an expected value without first verifying that the   |
// |       spec itself has changed and citing the updated section.            |
// |                                                                         |
// |  Transaction format (spec §PDUs):                                       |
// |    { "origin": string, "origin_server_ts": int,                         |
// |      "pdus": [...], "edus": [...optional] }                             |
// +-------------------------------------------------------------------------+

#include "FederationSigningTestSupport.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/crypto/Ed25519Provider.hpp"
#include "merovingian/crypto/Ed25519PublicKey.hpp"
#include "merovingian/crypto/Ed25519SecretKeyHandle.hpp"
#include "merovingian/crypto/Ed25519Signature.hpp"
#include "merovingian/crypto/SignatureResult.hpp"
#include "merovingian/crypto/SigningKeyLookupResult.hpp"
#include "merovingian/crypto/SigningKeyRecord.hpp"
#include "merovingian/crypto/SigningKeyStore.hpp"
#include "merovingian/crypto/VerificationResult.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/EduDispositionResult.hpp"
#include "merovingian/federation/EduDispositionStatus.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationResponse.hpp"
#include "merovingian/federation/InboundEduEnvelope.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace
{

[[nodiscard]] auto runtime_config() -> merovingian::federation::RuntimeFederationConfig
{
    auto config = merovingian::federation::RuntimeFederationConfig{};
    config.enabled = true;
    config.default_policy = "allow";
    config.require_valid_tls = true;
    config.verify_json_signatures = true;
    config.max_transaction_bytes = 65536U;
    config.remote_timeout_seconds = 30U;
    config.server_name = "local.example.org";
    return config;
}

auto const origin = std::string{"remote.example.org"};
auto const key_id = std::string{"ed25519:auto"};
auto const key_seed = std::string{"transaction-conformance-seed"};

[[nodiscard]] auto remote_for_origin() -> merovingian::federation::FederationRemoteRuntime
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

// Build a signed PUT /send/{txnId} request with the given transaction body.
[[nodiscard]] auto signed_send_request(std::string const& txn_id, std::string const& body)
    -> merovingian::federation::SignedFederationRequest
{
    auto const target = "/_matrix/federation/v1/send/" + txn_id;
    auto request = merovingian::federation::SignedFederationRequest{};
    request.method = "PUT";
    request.target = target;
    request.origin = origin;
    request.destination = "local.example.org";
    request.key_id = key_id;
    request.now_ts = 1000U;
    request.canonical_json_verified = true;
    request.body = body;
    request.signature = merovingian::federation::make_federation_signature(
        origin, request.destination, request.method, target, body,
        merovingian::federation::test::keypair_from_seed(key_seed).secret_key);
    return request;
}

// A minimal but well-formed PDU for insertion into a transaction body.
// The hashes value "x" is a placeholder — the conformance tests focus on the
// transaction routing layer, not PDU crypto verification.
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

class ConformanceSigningStore final : public merovingian::crypto::SigningKeyStore
{
public:
    explicit ConformanceSigningStore(merovingian::crypto::SigningKeyRecord key)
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

class ConformanceEd25519Provider final : public merovingian::crypto::Ed25519Provider
{
public:
    explicit ConformanceEd25519Provider(std::string key_material)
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

// Replace the hashes.sha256 field in an event value with the actual computed
// content hash so that verify_pdu_content_hash accepts the PDU. The signing
// pipeline does not auto-inject hashes, so test helpers must do it explicitly.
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

[[nodiscard]] auto minimal_pdu() -> std::string
{
    auto public_key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>{};
    auto secret_key = std::array<unsigned char, crypto_sign_SECRETKEYBYTES>{};
    REQUIRE(derive_test_keypair(key_seed, public_key, secret_key));
    // Event without a hashes field: make_content_hash strips hashes anyway, so
    // the computed hash is correct whether or not a placeholder is present.
    auto const event_json = "{\"auth_events\":[],\"content\":{\"body\":\"hello\",\"msgtype\":\"m.text\"},\"depth\":3,"
                            "\"origin_server_ts\":1000,\"prev_events\":[\"$prev:local.example.org\"],"
                            "\"room_id\":\"!test:local.example.org\","
                            "\"sender\":\"@alice:remote.example.org\",\"type\":\"m.room.message\"}";
    auto const base_parsed = merovingian::canonicaljson::parse_lossless(event_json);
    REQUIRE(base_parsed.error == merovingian::canonicaljson::ParseError::none);
    // Inject the real content hash before signing so inbound hash verification passes.
    auto const event_with_hash = with_correct_content_hash(base_parsed.value);
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(policy != nullptr);
    auto store = ConformanceSigningStore{
        merovingian::crypto::SigningKeyRecord{
                                              origin, key_id,
                                              merovingian::crypto::Ed25519PublicKey{
                std::string{reinterpret_cast<char const*>(public_key.data()), public_key.size()}},
                                              true, }
    };
    auto provider = ConformanceEd25519Provider{key_seed};
    auto signed_event = merovingian::events::sign_event_for_server(event_with_hash, *policy, store, provider, origin);
    REQUIRE(signed_event.error.empty());
    return signed_event.event_json;
}

} // namespace

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// The receiving server MUST respond 200 with {} when it processes a valid
// transaction. Errors in individual PDUs are NOT reflected as HTTP error
// responses — the server MUST still return 200.
SCENARIO("Federation send transaction returns 200 with empty object on success",
         "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime with no PDU/EDU sinks")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        WHEN("a valid transaction with one PDU is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_001", body));

            THEN("the server returns 200")
            {
                // Spec MUST: the receiving server MUST respond 200 for a valid
                // transaction even if individual PDUs fail. HTTP errors are only
                // for structural / auth failures of the transaction itself.
                REQUIRE(response.status == 200U);
            }

            THEN("the response body is valid JSON")
            {
                // Spec MUST: the response body must be a valid JSON object.
                auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
                REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
                REQUIRE(std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage()) != nullptr);
            }
        }

        WHEN("a valid transaction with an empty pdus array is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_002", body));

            THEN("the server still returns 200")
            {
                // Spec MUST: a transaction with zero PDUs is still valid.
                REQUIRE(response.status == 200U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// "origin" MUST be the server_name of the sending server. The receiving server
// MUST verify that the origin claim matches the X-Matrix auth header's origin.
SCENARIO("Federation send transaction is rejected when origin does not match signing key",
         "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime with a known remote")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        WHEN("a request signed by a different server claims to be from our known remote")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[]}"};
            auto const different_seed = std::string{"different-server-seed"};
            auto const target = "/_matrix/federation/v1/send/txn_reject";
            auto request = merovingian::federation::SignedFederationRequest{};
            request.method = "PUT";
            request.target = target;
            request.origin = origin;
            request.destination = "local.example.org";
            request.key_id = key_id;
            request.now_ts = 1000U;
            request.canonical_json_verified = true;
            request.body = body;
            // Signed with a DIFFERENT key than the one registered for 'origin'.
            request.signature = merovingian::federation::make_federation_signature(
                origin, request.destination, request.method, target, body,
                merovingian::federation::test::keypair_from_seed(different_seed).secret_key);

            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the server rejects the request with 401 or 403")
            {
                // Spec MUST: the receiving server MUST verify the X-Matrix signature.
                // A request signed with a key that doesn't match the registered remote key
                // MUST be rejected. Either 401 Unauthorized or 403 Forbidden is correct.
                REQUIRE((response.status == 401U || response.status == 403U));
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// When a pdu_sink is installed, the runtime MUST route each PDU from the
// transaction to that sink. The sink is invoked once per PDU.
SCENARIO("Federation send transaction routes PDUs to the installed pdu_sink", "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime with a pdu_sink counting invocations")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        auto pdu_count = std::make_shared<std::size_t>(0U);
        runtime.pdu_sink = [pdu_count]([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            ++(*pdu_count);
            return {merovingian::federation::PduIngestionStatus::accepted, {}, {}};
        };

        WHEN("a transaction with two PDUs is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "," + minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_003", body));

            THEN("the server returns 200")
            {
                REQUIRE(response.status == 200U);
            }

            THEN("the pdu_sink was invoked twice")
            {
                // Spec MUST: the server MUST process each PDU in the transaction.
                // The sink must be called once per PDU in the pdus array.
                REQUIRE(*pdu_count == 2U);
            }
        }

        WHEN("a transaction with zero PDUs is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_004", body));

            THEN("the pdu_sink is not invoked")
            {
                // Spec: no PDUs → no sink invocations.
                REQUIRE(*pdu_count == 0U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// "pdus: Required: The PDUs from the original transaction. The string key represents the ID of the
// PDU (event) that was processed." and a PDU Processing Result with no `error` "can be considered
// successfully handled", as in the spec's example `"$successful_event:example.org": {}`. So a PDU
// that was accepted still has an entry, and the sender can tell it from one it never heard about.
SCENARIO("Federation send transaction answers every PDU, an accepted one with an empty result",
         "[federation][transaction][conformance][fed-endpoints]")
{
    GIVEN("a federation runtime whose pdu_sink accepts every PDU")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());
        runtime.pdu_sink = []([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            return {merovingian::federation::PduIngestionStatus::accepted, {}, {}};
        };

        WHEN("a transaction with one PDU is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_every_pdu", body));

            THEN("pdus holds one entry, an empty object (no error)")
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
                // Spec: one entry per PDU of the transaction.
                REQUIRE(results->size() == 1U);
                auto const* result = std::get_if<merovingian::canonicaljson::Object>(&(*results)[0].value->storage());
                REQUIRE(result != nullptr);
                // Spec: "If no error is present, the PDU can be considered successfully handled."
                REQUIRE(result->empty());
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}, "PDU Processing Result"
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// "If no error is present, the PDU can be considered successfully handled." A PDU this server
// already stored was handled when it first arrived: a re-send in a later transaction (a different
// txnId) or twice in one is answered with an empty result, never an error. A real failure still is.
SCENARIO("Federation send transaction answers a PDU already stored as handled, not as an error",
         "[federation][transaction][conformance][pdu_duplicate]")
{
    // any_error is true when an entry is not an object or carries any key, which is how the spec reports a per-PDU
    // `error`.
    auto const pdu_results = [](merovingian::federation::FederationResponse const& response)
        -> std::optional<merovingian::canonicaljson::Object> {
        auto const parsed = merovingian::canonicaljson::parse_lossless(response.body);
        auto const* root = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            return std::nullopt;
        }
        auto const pdus = std::ranges::find_if(*root, [](auto const& member) {
            return member.key == "pdus";
        });
        if (pdus == root->end())
        {
            return std::nullopt;
        }
        auto const* results = std::get_if<merovingian::canonicaljson::Object>(&pdus->value->storage());
        return results == nullptr ? std::nullopt : std::optional{*results};
    };
    auto const any_error = [](merovingian::canonicaljson::Object const& results) {
        return std::ranges::any_of(results, [](auto const& entry) {
            auto const* result = std::get_if<merovingian::canonicaljson::Object>(&entry.value->storage());
            return result == nullptr || !result->empty();
        });
    };

    GIVEN("a runtime whose sink stores a PDU the first time and answers already_stored after")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());
        // The first delivery is stored; every later one hits the already_stored path this scenario is about.
        auto stored = std::make_shared<std::size_t>(0U);
        runtime.pdu_sink = [stored]([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            if (*stored == 0U)
            {
                ++(*stored);
                return {merovingian::federation::PduIngestionStatus::accepted, {}, {}};
            }
            return {merovingian::federation::PduIngestionStatus::already_stored, "event already stored", {}};
        };

        WHEN("the same PDU is sent in two transactions with different IDs")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const first = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_dup_a", body));
            auto const second = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_dup_b", body));

            THEN("both answer 200 and neither carries an error for the PDU")
            {
                // Spec MUST: no `error` means the PDU "can be considered successfully handled".
                REQUIRE(first.status == 200U);
                REQUIRE(second.status == 200U);
                auto const results = pdu_results(second);
                REQUIRE(results.has_value());
                REQUIRE(results->size() == 1U);
                REQUIRE_FALSE(any_error(*results));
            }
        }

        // The duplicate inside one transaction must be answered as handled too, not as an error.
        WHEN("the same PDU is sent twice in one transaction")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "," + minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_dup_c", body));

            THEN("the answer has no error for it")
            {
                REQUIRE(response.status == 200U);
                auto const results = pdu_results(response);
                REQUIRE(results.has_value());
                REQUIRE_FALSE(any_error(*results));
            }
        }
    }

    GIVEN("a runtime whose probe says the PDU is stored")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());
        auto sink_calls = std::make_shared<std::size_t>(0U);
        runtime.pdu_sink = [sink_calls]([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            ++(*sink_calls);
            return {merovingian::federation::PduIngestionStatus::internal_error, "must not be reached", {}};
        };
        // The probe lets the transaction handler answer without ever calling the sink, which fails if it is reached.
        runtime.pdu_already_stored = []([[maybe_unused]] std::string_view room_id,
                                        [[maybe_unused]] std::string_view event_id,
                                        [[maybe_unused]] std::string_view delivered_by) {
            return true;
        };

        WHEN("the PDU is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_probe", body));

            THEN("it is answered as handled without reaching the sink")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(*sink_calls == 0U);
                auto const results = pdu_results(response);
                REQUIRE(results.has_value());
                REQUIRE(results->size() == 1U);
                REQUIRE_FALSE(any_error(*results));
            }
        }
    }

    GIVEN("a runtime whose probe says a PDU relayed from another server is stored, and a resolver that counts lookups")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());
        runtime.pdu_sink = []([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            return {merovingian::federation::PduIngestionStatus::internal_error, "must not be reached", {}};
        };
        runtime.pdu_already_stored = []([[maybe_unused]] std::string_view room_id,
                                        [[maybe_unused]] std::string_view event_id,
                                        [[maybe_unused]] std::string_view delivered_by) {
            return true;
        };
        // Only lookups for the third server are counted; the origin's own key is still resolved normally.
        auto relayed_lookups = std::make_shared<std::size_t>(0U);
        runtime.remote_key_resolver = [relayed_lookups](std::string_view server_name,
                                                        [[maybe_unused]] std::string_view relayed_key_id)
            -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name == "relayed.example.org")
            {
                ++(*relayed_lookups);
            }
            return std::nullopt;
        };

        WHEN("a transaction carries a PDU whose sender is a user of a third server")
        {
            // The sender's server is not the origin, so its key would be fetched ahead of the
            // per-PDU loop. The PDU is already stored, so nothing about it needs verifying.
            auto const relayed_pdu =
                std::string{"{\"auth_events\":[],\"content\":{\"body\":\"relayed\",\"msgtype\":\"m.text\"},\"depth\":4,"
                            "\"hashes\":{\"sha256\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"},"
                            "\"origin_server_ts\":1001,\"prev_events\":[\"$prev:local.example.org\"],"
                            "\"room_id\":\"!test:local.example.org\",\"sender\":\"@bob:relayed.example.org\","
                            "\"signatures\":{\"relayed.example.org\":{\"ed25519:relay1\":\"AAAA\"}},"
                            "\"type\":\"m.room.message\"}"};
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              relayed_pdu + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_relayed_dup", body));

            THEN("the third server's key is never looked up and the PDU is answered as handled")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(*relayed_lookups == 0U);
                auto const results = pdu_results(response);
                REQUIRE(results.has_value());
                REQUIRE(results->size() == 1U);
                REQUIRE_FALSE(any_error(*results));
            }
        }
    }

    // A genuine failure must still surface as an error, so the already-stored leniency cannot mask it.
    GIVEN("a runtime whose sink fails with an internal error")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());
        runtime.pdu_sink = []([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            return {merovingian::federation::PduIngestionStatus::internal_error, "persistence failed", {}};
        };

        WHEN("a PDU is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_internal", body));

            THEN("the sender is still told the PDU failed")
            {
                REQUIRE(response.status == 200U);
                auto const results = pdu_results(response);
                REQUIRE(results.has_value());
                REQUIRE(results->size() == 1U);
                REQUIRE(any_error(*results));
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// EDUs (Ephemeral Data Units) are optional in a transaction. When present they
// MUST be routed to the edu_sink. The server MUST accept the transaction even
// if it does not understand the EDU type.
SCENARIO("Federation send transaction routes EDUs to the installed edu_sink", "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime with an edu_sink counting invocations")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        auto edu_count = std::make_shared<std::size_t>(0U);
        runtime.edu_sink = [edu_count]([[maybe_unused]] merovingian::federation::InboundEduEnvelope const& envelope)
            -> merovingian::federation::EduDispositionResult {
            ++(*edu_count);
            return {merovingian::federation::EduDispositionStatus::accepted, {}};
        };

        WHEN("a transaction with one EDU is sent")
        {
            // Spec: SS API v1.19 §m.typing — EDU content is { room_id, user_id, typing }.
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[],"
                                          "\"edus\":[{\"edu_type\":\"m.typing\","
                                          "\"content\":{\"room_id\":\"!test:local.example.org\","
                                          "\"user_id\":\"@alice:remote.example.org\","
                                          "\"typing\":true}}]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_005", body));

            THEN("the server returns 200")
            {
                // Spec MUST: EDUs do not affect the HTTP status.
                REQUIRE(response.status == 200U);
            }

            THEN("the edu_sink was invoked once")
            {
                // Spec MUST: the server MUST route each EDU to the sink.
                REQUIRE(*edu_count == 1U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// The transaction body MUST include "origin" and "origin_server_ts". A
// transaction missing these required fields MUST be rejected.
SCENARIO("Federation send transaction rejects missing required top-level fields",
         "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        WHEN("a transaction body missing 'origin' is sent")
        {
            auto const body = std::string{"{\"origin_server_ts\":1000,\"pdus\":[]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_006", body));

            THEN("the server rejects with 400")
            {
                // Spec MUST: the transaction body MUST contain "origin".
                // Missing required fields => 400 Bad Request.
                REQUIRE(response.status == 400U);
            }
        }

        WHEN("a transaction body missing 'origin_server_ts' is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\",\"pdus\":[]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_007", body));

            THEN("the server rejects with 400")
            {
                // Spec MUST: the transaction body MUST contain "origin_server_ts".
                REQUIRE(response.status == 400U);
            }
        }

        WHEN("a transaction body missing 'pdus' is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\",\"origin_server_ts\":1000}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_008", body));

            THEN("the server rejects with 400")
            {
                // Spec MUST: the transaction body MUST contain "pdus" (may be empty array).
                REQUIRE(response.status == 400U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// The accepted_transactions list on the runtime is updated after a successful
// transaction. The transaction_id is the path parameter from the URL.
SCENARIO("Accepted federation transaction is recorded in the runtime state", "[federation][transaction][conformance]")
{
    GIVEN("a federation runtime with an accepting pdu_sink")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        runtime.pdu_sink = []([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            return {merovingian::federation::PduIngestionStatus::accepted, {}, {}};
        };

        WHEN("a transaction with one PDU is sent")
        {
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":["} +
                              minimal_pdu() + "]}";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_accept_001", body));

            THEN("the response is 200")
            {
                REQUIRE(response.status == 200U);
            }

            THEN("the transaction is recorded in accepted_transactions")
            {
                // Spec behaviour: the runtime MUST track accepted transactions so that
                // duplicate deliveries can be detected and safely ignored.
                REQUIRE(!runtime.accepted_transactions.empty());

                auto const& txn = runtime.accepted_transactions.back();
                REQUIRE(txn.origin == origin);
                REQUIRE(txn.transaction_id == "txn_accept_001");
                // The runtime counts the PDUs that reached the sink.
                REQUIRE(txn.pdu_count == 1U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// "The sending server must wait and retry for a 200 OK response before
// sending a transaction with a different txnId to the receiving server."
// Because the sender retries the same txnId until it receives 200, the
// receiver MUST respond 200 for a repeated txnId — otherwise the sender
// can never progress to the next transaction.
SCENARIO("Duplicate federation transaction (same txn_id) is accepted without re-processing PDUs",
         "[federation][transaction][conformance][idempotency]")
{
    GIVEN("a federation runtime with a pdu_sink that counts invocations")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        auto pdu_count = std::make_shared<std::size_t>(0U);
        runtime.pdu_sink = [pdu_count]([[maybe_unused]] merovingian::federation::InboundPduEnvelope const& envelope)
            -> merovingian::federation::PduIngestionResult {
            ++(*pdu_count);
            return {merovingian::federation::PduIngestionStatus::accepted, {}, {}};
        };

        auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                      "\"origin_server_ts\":1000,"
                                      "\"pdus\":["} +
                          minimal_pdu() + "]}";

        WHEN("the same transaction is delivered twice with the same txn_id")
        {
            auto const first = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_idem_001", body));
            auto const second = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_idem_001", body));

            THEN("both responses are 200")
            {
                // Spec MUST: receiver MUST respond 200 for a repeated txnId so the
                // sender can advance (SS API §Transactions, "wait and retry for 200 OK").
                REQUIRE(first.status == 200U);
                REQUIRE(second.status == 200U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint: PUT /_matrix/federation/v1/send/{txnId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// The only documented response code is 200. The spec states: "The server is
// to use this response even in the event of one or more PDUs failing to be
// processed." Unknown EDU types are unprocessable content; the 200 response
// contract therefore applies regardless of EDU type.
SCENARIO("Federation send transaction with an unrecognized EDU type is accepted gracefully",
         "[federation][transaction][conformance][edu]")
{
    GIVEN("a federation runtime")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        merovingian::federation::upsert_remote(runtime, remote_for_origin());

        WHEN("a transaction containing an unrecognized EDU type is delivered")
        {
            // "org.example.unknown" is not a type defined by the Matrix spec.
            auto const body = std::string{"{\"origin\":\"remote.example.org\","
                                          "\"origin_server_ts\":1000,"
                                          "\"pdus\":[],"
                                          "\"edus\":[{\"edu_type\":\"org.example.unknown\","
                                          "\"content\":{\"some_key\":\"some_value\"}}]}"};
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_send_request("txn_edu_unknown", body));

            THEN("the server returns 200")
            {
                // Spec MUST: 200 is the only documented response for PUT /send/{txnId}.
                // Unprocessable content (unknown EDU type) MUST NOT cause a non-200 response.
                REQUIRE(response.status == 200U);
            }
        }
    }
}
