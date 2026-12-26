// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Conformance audit 2026-10-17, wave 2: how the direct membership endpoints
// (send_join, send_leave, send_knock, invite; v1 and v2) apply the receipt
// checks to the event they carry.

#include "../FederationSigningTestSupport.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/InviteAcceptResult.hpp"
#include "merovingian/federation/InviteRequest.hpp"
#include "merovingian/federation/MembershipAcceptResult.hpp"
#include "merovingian/federation/MembershipEventTemplate.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/federation/VerificationKeyResolution.hpp"
#include "merovingian/federation/InboundRequest.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

[[nodiscard]] auto runtime_config() -> merovingian::federation::RuntimeFederationConfig
{
    auto config = merovingian::federation::RuntimeFederationConfig{};
    config.enabled = true;
    config.default_policy = "allow";
    config.require_valid_tls = true;
    config.verify_json_signatures = true;
    config.max_transaction_bytes = 16384U;
    config.remote_timeout_seconds = 30U;
    config.server_name = "local.example.org";
    return config;
}

[[nodiscard]] auto remote_for(std::string const& origin, std::string const& key_id, std::string const& key_seed)
    -> merovingian::federation::FederationRemoteRuntime
{
    auto remote = merovingian::federation::FederationRemoteRuntime{};
    remote.server_name = origin;
    remote.signing_key = {origin, key_id, 4'102'444'800'000U,
                          merovingian::federation::test::keypair_from_seed(key_seed).public_key};
    remote.discovery.server_name = origin;
    remote.discovery.well_known_host = origin;
    remote.discovery.resolved_host = origin;
    remote.discovery.resolved_addresses = {"203.0.113.10"};
    remote.discovery.tls_required = true;
    remote.trust.reputation_score = 100U;
    return remote;
}

[[nodiscard]] auto signed_put_request(std::string const& origin, std::string const& key_id, std::string const& key_seed,
                                      std::string const& target, std::string const& body)
    -> merovingian::federation::SignedFederationRequest
{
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
        request.origin, request.destination, request.method, request.target, request.body,
        merovingian::federation::test::keypair_from_seed(key_seed).secret_key);
    return request;
}

// A membership event signed by `origin`, then given an extra content key the
// redaction algorithm strips. The signature covers only the redacted form, so it
// still verifies, but the content hash no longer matches: exactly the case the
// spec answers with redaction, not rejection.
struct HashMismatchedEvent final
{
    std::string json{};
    std::string event_id{};
};

[[nodiscard]] auto hash_mismatched_member_event(std::string const& origin, std::string const& key_id,
                                                std::string const& token, std::string const& room_id,
                                                std::string const& sender, std::string const& state_key,
                                                std::string const& membership) -> HashMismatchedEvent
{
    auto const unsigned_json = std::string{R"({"auth_events":[],"content":{"membership":")"} + membership +
                               R"("},"depth":2,"origin_server_ts":1000001,"prev_events":[],"room_id":")" + room_id +
                               R"(","sender":")" + sender + R"(","state_key":")" + state_key +
                               R"(","type":"m.room.member"})";
    auto json = merovingian::federation::test::make_signed_event_json(unsigned_json, origin, key_id, token, "12");
    // Fixture: the event was signed.
    REQUIRE_FALSE(json.empty());
    auto const original_id = merovingian::federation::test::reference_hash_event_id(json, "12");
    auto const marker = std::string{R"("content":{"membership":)"};
    auto const at = json.find(marker);
    // Fixture: the content object is where the extra key goes.
    REQUIRE(at != std::string::npos);
    json.insert(at + std::string_view{R"("content":{)"}.size(), R"("displayname":"Mallory",)");
    auto const parsed = merovingian::canonicaljson::parse_lossless(json);
    // Fixture: the tampered event is still valid JSON.
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    // Fixture: the content hash no longer matches.
    REQUIRE_FALSE(merovingian::events::verify_pdu_content_hash(parsed.value));
    // The reference hash is taken over the redacted event, so the ID is unchanged.
    REQUIRE(merovingian::federation::test::reference_hash_event_id(json, "12") == original_id);
    return {json, original_id};
}

// Flips one character of the signature `server`/`key_id` carries, so it no
// longer verifies.
[[nodiscard]] auto with_broken_signature(std::string json, std::string const& key_id) -> std::string
{
    auto const marker = "\"" + key_id + "\":\"";
    auto const at = json.find(marker);
    // Fixture: the event carries the signature to break.
    REQUIRE(at != std::string::npos);
    auto const value_at = at + marker.size();
    json[value_at] = json[value_at] == 'A' ? 'B' : 'A';
    return json;
}

struct MembershipRoute final
{
    std::string prefix{};
    std::string membership{};
};

// Lists `key_ids` under `server`'s signatures ahead of whatever it already
// carries, each with a well-formed base64 value that signs nothing.
[[nodiscard]] auto with_junk_signatures_first(std::string json, std::string const& server,
                                              std::vector<std::string> const& key_ids) -> std::string
{
    auto const marker = "\"" + server + "\":{";
    auto const at = json.find(marker);
    // Fixture: the event carries a signatures entry for the server.
    REQUIRE(at != std::string::npos);
    auto junk = std::string{};
    for (auto const& key_id : key_ids)
    {
        junk += "\"" + key_id + "\":\"" + std::string(86U, 'A') + "\",";
    }
    json.insert(at + marker.size(), junk);
    // Fixture: the event with extra key IDs is still valid JSON.
    REQUIRE(merovingian::canonicaljson::parse_lossless(json).error == merovingian::canonicaljson::ParseError::none);
    return json;
}

[[nodiscard]] auto message_event_by(std::string const& server, std::string const& key_id, std::string const& seed)
    -> std::string
{
    auto const unsigned_json = std::string{R"({"auth_events":[],"content":{"body":"hi","msgtype":"m.text"},"depth":3,)"
                                           R"("origin_server_ts":1000002,"prev_events":[],"room_id":"!room:)"} +
                               server + R"(","sender":"@alice:)" + server + R"(","type":"m.room.message"})";
    auto json = merovingian::federation::test::make_signed_event_json(unsigned_json, server, key_id, seed, "12");
    // Fixture: the event was signed.
    REQUIRE_FALSE(json.empty());
    return json;
}

} // namespace

// Spec: Matrix Server-Server API v1.19
// Section: Checks performed on receipt of a PDU; PUT /send_join, /send_leave, /send_knock
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#checks-performed-on-receipt-of-a-pdu
//
// "3. Passes hash checks, otherwise it is redacted before being processed further."
// The endpoints themselves list only a signature failure among the reasons to
// refuse the event: "servers SHOULD return `M_INVALID_PARAM` if: The join event
// fails a signature check". A hash mismatch therefore reaches the acceptor, which
// redacts it (test_membership_acceptor_receipt_checks_flow.cpp); a bad signature is
// still refused (audit R06).
SCENARIO("Direct membership endpoints pass a hash-mismatched event on for redaction and refuse a bad signature",
         "[federation][conformance][membership][r06]")
{
    GIVEN("a runtime whose membership acceptor records what reaches it")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"r06-membership-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto calls = std::make_shared<std::size_t>(0U);
        runtime.membership_acceptor = [calls](merovingian::federation::FederationEndpoint, std::string_view,
                                              std::string_view, merovingian::federation::InboundPduEnvelope const&) {
            ++*calls;
            auto result = merovingian::federation::MembershipAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.room_version = "12";
            return result;
        };
        auto const route = GENERATE(MembershipRoute{"/_matrix/federation/v2/send_join/", "join"},
                                    MembershipRoute{"/_matrix/federation/v1/send_join/", "join"},
                                    MembershipRoute{"/_matrix/federation/v2/send_leave/", "leave"},
                                    MembershipRoute{"/_matrix/federation/v1/send_leave/", "leave"},
                                    MembershipRoute{"/_matrix/federation/v1/send_knock/", "knock"});
        CAPTURE(route.prefix);
        auto const room_id = std::string{"!room:local.example.org"};
        auto const sender = std::string{"@alice:remote.example.org"};
        auto const event =
            hash_mismatched_member_event(origin, key_id, token, room_id, sender, sender, route.membership);
        auto const target = route.prefix + room_id + "/" + event.event_id;

        WHEN("an event whose content hash does not match is submitted")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_put_request(origin, key_id, token, target, event.json));

            THEN("it is not refused for its hash but handed on to be redacted and processed")
            {
                // Spec MUST: a hash failure redacts, it does not reject.
                REQUIRE(response.status == 200U);
                // Spec MUST: the event is processed further, so the acceptor sees it.
                REQUIRE(*calls == 1U);
            }
        }

        WHEN("an event whose signature does not verify is submitted")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_put_request(origin, key_id, token, target, with_broken_signature(event.json, key_id)));

            THEN("it is refused with M_INVALID_PARAM and never reaches the acceptor")
            {
                // Spec SHOULD: M_INVALID_PARAM when the event fails a signature check.
                REQUIRE(response.status == 400U);
                // Spec SHOULD: the errcode is M_INVALID_PARAM.
                REQUIRE(response.body.find("M_INVALID_PARAM") != std::string::npos);
                // Spec MUST: an event that fails its signature check is dropped, never accepted.
                REQUIRE(*calls == 0U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: PUT /_matrix/federation/v1/invite and v2/invite; Checks performed on receipt of a PDU
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv2inviteroomideventid
//
// "servers SHOULD return `M_INVALID_PARAM` if: The invite event fails a signature
// check" — the hash is not on that list, and step 3 of the receipt checks redacts
// on a hash mismatch. The invite handler redacts before it signs (audit R06).
SCENARIO("The invite endpoints pass a hash-mismatched invite on for redaction and refuse a bad signature",
         "[federation][conformance][membership][r06]")
{
    GIVEN("a runtime whose invite handler records what reaches it")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"r06-invite-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto seen = std::make_shared<std::vector<merovingian::federation::InviteRequest>>();
        runtime.room_version_resolver = [](std::string_view) {
            return std::string{"10"};
        };
        runtime.invite_handler = [seen](merovingian::federation::InviteRequest const& request) {
            seen->push_back(request);
            auto result = merovingian::federation::InviteAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.signed_event_json = request.invite_event_json;
            return result;
        };
        auto const room_id = std::string{"!room:remote.example.org"};
        auto const event = hash_mismatched_member_event(origin, key_id, token, room_id, "@alice:remote.example.org",
                                                        "@bob:local.example.org", "invite");
        auto const v2 = GENERATE(true, false);
        CAPTURE(v2);
        auto const body_for = [&](std::string const& event_json) {
            return v2 ? std::string{R"({"room_version":"10","event":)"} + event_json + R"(,"invite_room_state":[]})"
                      : event_json;
        };
        auto const target = std::string{v2 ? "/_matrix/federation/v2/invite/" : "/_matrix/federation/v1/invite/"} +
                            room_id + "/" + event.event_id;

        WHEN("an invite whose content hash does not match is submitted")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_put_request(origin, key_id, token, target, body_for(event.json)));

            THEN("it reaches the invite handler, which is told the room version the event was checked under")
            {
                // Spec MUST: a hash failure redacts, it does not reject.
                REQUIRE(response.status == 200U);
                // Spec MUST: the invite is processed further, so the handler sees it.
                REQUIRE(seen->size() == 1U);
                // Spec MUST: it is redacted under the room version it was checked against (v2 `room_version`).
                REQUIRE(seen->front().room_version == "10");
            }
        }

        WHEN("an invite whose signature does not verify is submitted")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime,
                signed_put_request(origin, key_id, token, target, body_for(with_broken_signature(event.json, key_id))));

            THEN("it is refused with M_INVALID_PARAM and never reaches the handler")
            {
                // Spec SHOULD: M_INVALID_PARAM when the invite fails a signature check.
                REQUIRE(response.status == 400U);
                // Spec SHOULD: the errcode is M_INVALID_PARAM.
                REQUIRE(response.body.find("M_INVALID_PARAM") != std::string::npos);
                // Spec MUST: an invite that fails its signature check is dropped, never processed.
                REQUIRE(seen->empty());
            }
        }

        // Spec, room versions 3 and later, "Event IDs": "The event ID is the reference hash of the event". The handler
        // finds a repeated invite by its ID and signs it again (ADR-0964), so an ID must stand for one event.
        WHEN("an invite is submitted under an event ID that is not the hash of its event")
        {
            auto const other = std::string{v2 ? "/_matrix/federation/v2/invite/" : "/_matrix/federation/v1/invite/"} +
                               room_id + "/$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime, signed_put_request(origin, key_id, token, other, body_for(event.json)));

            THEN("it is refused and never reaches the handler")
            {
                // Spec MUST: the event ID is the reference hash, so another ID does not name this event.
                REQUIRE(response.status == 400U);
                REQUIRE(seen->empty());
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19 and Appendices v1.19
// Section: Validating hashes and signatures on received events; Checking for a Signature
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#validating-hashes-and-signatures-on-received-events
// URL: ../../docs/matrix-v1.19-spec/appendices.md#checking-for-a-signature
//
// "If a signature is from an unknown or expired key, it is skipped." "If all
// signatures from known unexpired keys from the originating server(s) are found
// to be valid, the expected content hash is calculated." "Removes any signing
// key identifiers from the entry with algorithms it doesn't understand." The
// check therefore covers every key ID listed for the sender's server, not only
// the first: unknown and expired keys are skipped, a known key's bad signature
// refuses the event, and one valid signature is required. The signatures object
// is covered by no signature, so a relay can list extra IDs; more than
// max_signature_keys_per_server is refused before any lookup (audit R05,
// ADR-0183).
SCENARIO("The sender's signature is checked against every key ID listed for its server, within a bound",
         "[federation][conformance][signatures][r05]")
{
    GIVEN("an event signed by its sender's genuine key, with other key IDs listed ahead of it")
    {
        auto const server = std::string{"alice.example.org"};
        auto const genuine_id = std::string{"ed25519:zz_genuine"};
        auto const genuine_key = remote_for(server, genuine_id, "alice-genuine").signing_key;
        auto const wrong_key = remote_for(server, "ed25519:ab_wrong", "alice-other").signing_key;
        // Expired long before the event's origin_server_ts (1000002).
        auto expired_key = remote_for(server, "ed25519:ac_expired", "alice-expired").signing_key;
        expired_key.valid_until_ts = 1000U;
        auto const genuine = message_event_by(server, genuine_id, "alice-genuine");
        auto calls = std::size_t{0U};
        auto denied_id = std::string{};
        auto const resolver =
            merovingian::federation::SignatureKeyResolver{[&](std::string_view server_name, std::string_view key_id) {
                ++calls;
                if (server_name != server)
                {
                    return merovingian::federation::VerificationKeyResolution{};
                }
                if (key_id == denied_id)
                {
                    return merovingian::federation::VerificationKeyResolution{std::nullopt, true};
                }
                if (key_id == genuine_id)
                {
                    return merovingian::federation::VerificationKeyResolution{genuine_key};
                }
                if (key_id == wrong_key.key_id)
                {
                    return merovingian::federation::VerificationKeyResolution{wrong_key};
                }
                if (key_id == expired_key.key_id)
                {
                    return merovingian::federation::VerificationKeyResolution{expired_key};
                }
                return merovingian::federation::VerificationKeyResolution{};
            }};
        auto const pdu_of = [](std::string const& json) {
            auto pdu = merovingian::federation::parse_federation_pdu(json);
            // Fixture: the event parses as a PDU.
            REQUIRE_FALSE(pdu.event_id.empty());
            return pdu;
        };

        WHEN("an unknown key and an expired key are listed first")
        {
            auto const pdu =
                pdu_of(with_junk_signatures_first(genuine, server, {"ed25519:aa_unknown", expired_key.key_id}));
            auto const decision = merovingian::federation::authorize_federation_pdu_sender(pdu, std::nullopt, resolver);

            THEN("both are skipped, the genuine signature listed after them is found, and the event is accepted")
            {
                // Spec: "If a signature is from an unknown or expired key, it is skipped."
                REQUIRE(decision.accepted);
                // Project policy (ADR-0183): each listed candidate is looked up once.
                REQUIRE(calls == 3U);
            }
        }

        WHEN("a known, unexpired key whose signature does not verify is listed beside the genuine one")
        {
            auto const pdu = pdu_of(with_junk_signatures_first(genuine, server, {wrong_key.key_id}));
            auto const decision = merovingian::federation::authorize_federation_pdu_sender(pdu, std::nullopt, resolver);

            THEN("the event fails the signature check, whatever the genuine signature says")
            {
                // Spec MUST: ALL signatures from known unexpired keys must be valid.
                REQUIRE_FALSE(decision.accepted);
                // Spec MUST: the event fails the signature check and is dropped.
                REQUIRE(decision.status == 403U);
            }
        }

        WHEN("only unknown and expired keys are listed")
        {
            auto const only_junk = with_junk_signatures_first(
                message_event_by(server, "ed25519:ad_unpublished", "alice-unpublished"), server, {expired_key.key_id});
            auto const decision =
                merovingian::federation::authorize_federation_pdu_sender(pdu_of(only_junk), std::nullopt, resolver);

            THEN("there is no signature to verify and the event is refused")
            {
                // Spec MUST: Appendices "Checking for a Signature", step 3: no verification key, the check fails.
                REQUIRE_FALSE(decision.accepted);
                // Spec MUST: the event fails the signature check and is dropped.
                REQUIRE(decision.status == 403U);
            }
        }

        WHEN("more key IDs than the bound are listed")
        {
            auto junk = std::vector<std::string>{};
            for (auto i = std::size_t{0U}; i < merovingian::federation::max_signature_keys_per_server; ++i)
            {
                junk.push_back("ed25519:a" + std::to_string(i));
            }
            auto const pdu = pdu_of(with_junk_signatures_first(genuine, server, junk));
            auto const decision = merovingian::federation::authorize_federation_pdu_sender(pdu, std::nullopt, resolver);

            THEN("the event is refused, fail-closed, before any lookup")
            {
                // Project policy (ADR-0183): more than four key IDs for the sender's server is refused.
                REQUIRE_FALSE(decision.accepted);
                // Project policy (ADR-0183): the refusal is a 403, like any failed signature check.
                REQUIRE(decision.status == 403U);
                // Project policy (ADR-0183): the refusal comes before any key lookup.
                REQUIRE(calls == 0U);
            }
        }

        WHEN("the key IDs listed ahead of the genuine one are of an algorithm this server does not understand")
        {
            auto junk = std::vector<std::string>{};
            for (auto i = std::size_t{0U}; i < merovingian::federation::max_signature_keys_per_server; ++i)
            {
                junk.push_back("curve25519:a" + std::to_string(i));
            }
            auto const pdu = pdu_of(with_junk_signatures_first(genuine, server, junk));
            auto const decision = merovingian::federation::authorize_federation_pdu_sender(pdu, std::nullopt, resolver);

            THEN("they are removed before the bound applies and the genuine key is the only lookup")
            {
                // Spec: identifiers with algorithms the server doesn't understand are removed.
                REQUIRE(decision.accepted);
                // Project policy (ADR-0183): the removed identifiers cost no lookup.
                REQUIRE(calls == 1U);
            }
        }

        WHEN("the genuine key is already in hand, as a direct request's X-Matrix key")
        {
            auto const alone =
                merovingian::federation::authorize_federation_pdu_sender(pdu_of(genuine), genuine_key, resolver);
            auto const alone_calls = calls;
            auto const pdu = pdu_of(with_junk_signatures_first(genuine, server, {"ed25519:aa_unknown"}));
            auto const beside = merovingian::federation::authorize_federation_pdu_sender(pdu, genuine_key, resolver);

            THEN("it is used without a lookup; only the other listed key is looked up")
            {
                // Spec MUST: the X-Matrix key verifies the event's signature.
                REQUIRE(alone.accepted);
                // Project policy (ADR-0183): the key in hand needs no lookup.
                REQUIRE(alone_calls == 0U);
                // Spec MUST: an unknown key beside it is skipped and the event accepted.
                REQUIRE(beside.accepted);
                // Project policy (ADR-0183): only the other listed key is looked up.
                REQUIRE(calls == 1U);
            }
        }

        WHEN("local admission refuses the lookup of a listed key, even though the genuine one verifies")
        {
            denied_id = "ed25519:aa_unknown";
            auto const pdu = pdu_of(with_junk_signatures_first(genuine, server, {denied_id}));
            auto const decision = merovingian::federation::authorize_federation_pdu_sender(pdu, std::nullopt, resolver);

            THEN("the outcome is a retryable 503, not a verdict on the signatures")
            {
                // Project policy (ADR-0183): an unchecked key leaves no verdict.
                REQUIRE_FALSE(decision.accepted);
                // Project policy (ADR-0183): local overload is a retryable 503.
                REQUIRE(decision.status == 503U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: Validating hashes and signatures on received events; PUT /send/{txnId}; PUT /send_join
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#validating-hashes-and-signatures-on-received-events
//
// The same rule at the request boundary (audit R05): a relayed PDU whose
// sender's server lists an unknown key ID first, and a send_join signed with a
// key of its origin other than the one the request was signed with.
SCENARIO("Inbound federation finds a sender's signature under any listed key ID",
         "[federation][conformance][signatures][r05]")
{
    GIVEN("a relay forwarding a PDU whose author's server lists an unknown key ID before its genuine one")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const relay = std::string{"relay.example.org"};
        auto const relay_key_id = std::string{"ed25519:relay"};
        auto const relay_seed = std::string{"r05-relay"};
        merovingian::federation::upsert_remote(runtime, remote_for(relay, relay_key_id, relay_seed));
        auto const author = std::string{"alice.example.org"};
        auto const genuine_id = std::string{"ed25519:zz_genuine"};
        auto lookups = std::make_shared<std::vector<std::string>>();
        runtime.remote_key_resolver =
            [=](std::string_view server_name,
                std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            lookups->emplace_back(key_id);
            if (server_name == author && key_id == genuine_id)
            {
                return remote_for(author, genuine_id, "r05-author");
            }
            return std::nullopt;
        };
        auto accepted = std::make_shared<std::size_t>(0U);
        runtime.pdu_sink = [accepted](merovingian::federation::InboundPduEnvelope const&) {
            ++*accepted;
            return merovingian::federation::PduIngestionResult{merovingian::federation::PduIngestionStatus::accepted,
                                                               {}};
        };
        auto const pdu = with_junk_signatures_first(message_event_by(author, genuine_id, "r05-author"), author,
                                                    {"ed25519:aa_unknown"});
        auto request = signed_put_request(relay, relay_key_id, relay_seed, "/_matrix/federation/v1/send/r05txn",
                                          std::string{R"({"origin":")"} + relay +
                                              R"(","origin_server_ts":1000,"pdus":[)" + pdu + "]}");

        WHEN("the transaction is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the PDU is verified with the genuine key and accepted")
            {
                // Spec MUST: the transaction is answered 200.
                REQUIRE(response.status == 200U);
                // Spec MUST: the PDU, validly signed by its sender's server, is accepted.
                REQUIRE(*accepted == 1U);
                // Spec MUST: no per-PDU error is reported for an accepted PDU.
                REQUIRE(response.body.find("\"error\"") == std::string::npos);
                // Spec MUST: the signature is checked with the genuine key it lists.
                REQUIRE(std::ranges::find(*lookups, genuine_id) != lookups->end());
            }
        }
    }

    GIVEN("a send_join signed by its origin with a key other than the one the request is signed with")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.example.org"};
        auto const request_key_id = std::string{"ed25519:auto"};
        auto const request_seed = std::string{"r05-request"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, request_key_id, request_seed));
        auto const event_key_id = std::string{"ed25519:rotated"};
        runtime.remote_key_resolver =
            [=](std::string_view server_name,
                std::string_view key_id) -> std::optional<merovingian::federation::FederationRemoteRuntime> {
            if (server_name == origin && key_id == event_key_id)
            {
                return remote_for(origin, event_key_id, "r05-rotated");
            }
            return std::nullopt;
        };
        auto calls = std::make_shared<std::size_t>(0U);
        runtime.membership_acceptor = [calls](merovingian::federation::FederationEndpoint, std::string_view,
                                              std::string_view, merovingian::federation::InboundPduEnvelope const&) {
            ++*calls;
            auto result = merovingian::federation::MembershipAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.room_version = "12";
            return result;
        };
        auto const unsigned_join =
            std::string{R"({"auth_events":[],"content":{"membership":"join"},"depth":2,"origin_server_ts":1000001,)"
                        R"("prev_events":[],"room_id":"!room:local.example.org","sender":"@alice:remote.example.org",)"
                        R"("state_key":"@alice:remote.example.org","type":"m.room.member"})"};
        auto const join =
            merovingian::federation::test::make_signed_event_json(unsigned_join, origin, event_key_id, "r05-rotated");
        // Fixture: the join was signed.
        REQUIRE_FALSE(join.empty());
        auto const event_id = merovingian::federation::test::reference_hash_event_id(join, "12");

        WHEN("the send_join is handled")
        {
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime,
                signed_put_request(origin, request_key_id, request_seed,
                                   "/_matrix/federation/v2/send_join/!room:local.example.org/" + event_id, join));

            THEN("the signature is verified with the listed key and the join reaches the acceptor")
            {
                // Spec MUST: a validly signed join is accepted.
                REQUIRE(response.status == 200U);
                // Spec MUST: the join reaches the acceptor.
                REQUIRE(*calls == 1U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: PUT /v2/send_join (`join_authorised_via_users_server`); GET /make_join (400, 403)
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv2send_joinroomideventid
//
// "The resident server which owns the provided user ID must have a valid signature on
// the event. If the resident server is receiving the /send_join request, the signature
// must be added before sending or persisting the event to other servers." So a join
// naming one of THIS server's users cannot already carry this server's signature: the
// request layer leaves that one check to the acceptor, which checks the allow conditions
// and adds the signature (audit R04, ADR-0185). Every other authorising server's
// signature is still required up front, and on every other endpoint.
SCENARIO("A restricted join naming this server's user is handed to the acceptor to co-sign",
         "[federation][conformance][membership][restricted_join][r04]")
{
    GIVEN("a runtime whose membership acceptor records what reaches it")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"r04-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        auto calls = std::make_shared<std::size_t>(0U);
        runtime.membership_acceptor = [calls](merovingian::federation::FederationEndpoint, std::string_view,
                                              std::string_view, merovingian::federation::InboundPduEnvelope const&) {
            ++*calls;
            auto result = merovingian::federation::MembershipAcceptResult{};
            result.accepted = true;
            result.status = 200U;
            result.room_version = "12";
            return result;
        };
        auto const membership_naming = [&](std::string const& membership, std::string const& authoriser) {
            auto const unsigned_json =
                std::string{R"({"auth_events":[],"content":{"join_authorised_via_users_server":")"} + authoriser +
                R"(","membership":")" + membership +
                R"("},"depth":2,"origin_server_ts":1000001,"prev_events":[],"room_id":"!room:local.example.org",)"
                R"("sender":"@alice:remote.example.org","state_key":"@alice:remote.example.org",)"
                R"("type":"m.room.member"})";
            auto json = merovingian::federation::test::make_signed_event_json(unsigned_json, origin, key_id, token);
            // Fixture: the join was signed.
            REQUIRE_FALSE(json.empty());
            return std::pair{json, merovingian::federation::test::reference_hash_event_id(json, "12")};
        };

        WHEN("a send_join names a user of this server and carries no signature from it")
        {
            auto const [json, event_id] = membership_naming("join", "@admin:local.example.org");
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime,
                signed_put_request(origin, key_id, token,
                                   "/_matrix/federation/v2/send_join/!room:local.example.org/" + event_id, json));

            THEN("it reaches the acceptor, which decides and signs")
            {
                // Spec MUST: the resident adds its signature, so the join is not refused for lacking it.
                REQUIRE(response.status == 200U);
                // Spec MUST: the acceptor, which signs, receives the join.
                REQUIRE(*calls == 1U);
            }
        }

        WHEN("a send_join names a user of another server that has not signed it")
        {
            auto const [json, event_id] = membership_naming("join", "@admin:third.example.org");
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime,
                signed_put_request(origin, key_id, token,
                                   "/_matrix/federation/v2/send_join/!room:local.example.org/" + event_id, json));

            THEN("it is refused before the acceptor")
            {
                // Spec MUST: rooms/v10.md 4.2.1, not validly signed by the authorising user's server.
                REQUIRE(response.status != 200U);
                // Spec MUST: the refused join never reaches the acceptor.
                REQUIRE(*calls == 0U);
            }
        }

        WHEN("a send_knock names a user of this server")
        {
            auto const [json, event_id] = membership_naming("knock", "@admin:local.example.org");
            auto const response = merovingian::federation::handle_inbound_federation_request(
                runtime,
                signed_put_request(origin, key_id, token,
                                   "/_matrix/federation/v1/send_knock/!room:local.example.org/" + event_id, json));

            THEN("it is refused: this server co-signs only joins")
            {
                // Spec MUST: a knock carrying the field must still be signed by that user's server.
                REQUIRE(response.status != 200U);
                // Spec MUST: the refused knock never reaches the acceptor.
                REQUIRE(*calls == 0U);
            }
        }
    }

    GIVEN("a runtime whose template provider refuses a restricted join")
    {
        auto runtime = merovingian::federation::make_federation_runtime_state(runtime_config());
        auto const origin = std::string{"remote.example.org"};
        auto const key_id = std::string{"ed25519:auto"};
        auto const token = std::string{"r04-make-join-token"};
        merovingian::federation::upsert_remote(runtime, remote_for(origin, key_id, token));
        runtime.membership_template_provider = [](merovingian::federation::FederationEndpoint, std::string_view,
                                                  std::string_view, std::vector<std::string> const&) {
            auto refused = merovingian::federation::MembershipEventTemplate{};
            refused.room_version = "10";
            refused.error_status = 403U;
            refused.reason = R"({"errcode":"M_FORBIDDEN","error":"the user meets none of the room's conditions"})";
            return std::optional<merovingian::federation::MembershipEventTemplate>{refused};
        };

        WHEN("make_join is requested")
        {
            auto request = signed_put_request(origin, key_id, token,
                                              "/_matrix/federation/v1/make_join/!room:local.example.org/"
                                              "@alice:remote.example.org",
                                              "");
            request.method = "GET";
            request.signature = merovingian::federation::make_federation_signature(
                request.origin, request.destination, request.method, request.target, request.body,
                merovingian::federation::test::keypair_from_seed(token).secret_key);
            auto const response = merovingian::federation::handle_inbound_federation_request(runtime, request);

            THEN("the refusal keeps its status and errcode")
            {
                // Spec MUST: "If the joining server fails all conditions then a 403 M_FORBIDDEN error is used".
                REQUIRE(response.status == 403U);
                // Spec MUST: the errcode is M_FORBIDDEN.
                REQUIRE(response.body.find("M_FORBIDDEN") != std::string::npos);
            }
        }
    }
}
