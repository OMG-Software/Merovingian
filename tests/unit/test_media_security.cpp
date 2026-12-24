// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/Config.hpp"
#include "merovingian/media/AdminQuarantineAction.hpp"
#include "merovingian/media/AdminQuarantineRequest.hpp"
#include "merovingian/media/DecoderSafetyPolicy.hpp"
#include "merovingian/media/DecoderSafetyRequest.hpp"
#include "merovingian/media/MediaAcceptancePolicy.hpp"
#include "merovingian/media/MediaDisposition.hpp"
#include "merovingian/media/MediaUploadPolicy.hpp"
#include "merovingian/media/MediaUploadRequest.hpp"
#include "merovingian/media/RemoteMediaFetchRequest.hpp"
#include "merovingian/media/RuntimeMediaConfig.hpp"
#include "merovingian/media/SandboxedMediaWorkerPlan.hpp"
#include "merovingian/media/Security.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace
{

[[nodiscard]] auto default_upload_policy() -> merovingian::media::MediaUploadPolicy
{
    return {
        1024U, {"image/png", "image/jpeg", "text/plain"},
         true, true, true,
    };
}

} // namespace

SCENARIO("Media upload policy enforces size, MIME, sniffing, scanner, quarantine, and hash requirements",
         "[media][security][upload]")
{
    GIVEN("a media upload policy and representative upload requests")
    {
        auto const policy = default_upload_policy();
        auto valid = merovingian::media::MediaUploadRequest{};
        valid.byte_size = 512U;
        valid.declared_mime_type = "image/png";
        valid.sniffed_mime_type = "image/png";
        valid.content_hash = "sha256:abc";
        valid.scanner_clean = true;

        auto oversized = valid;
        oversized.byte_size = 2048U;
        auto mismatched_mime = valid;
        mismatched_mime.sniffed_mime_type = "text/plain";
        auto unknown_mime = valid;
        unknown_mime.declared_mime_type = "application/x-unknown";
        unknown_mime.sniffed_mime_type = "application/x-unknown";
        auto scanner_failure = valid;
        scanner_failure.scanner_clean = false;
        auto missing_hash = valid;
        missing_hash.content_hash.clear();

        WHEN("uploads are evaluated")
        {
            auto const accepted = merovingian::media::evaluate_media_upload(policy, valid);
            auto const rejected_size = merovingian::media::evaluate_media_upload(policy, oversized);
            auto const quarantined_mime_mismatch = merovingian::media::evaluate_media_upload(policy, mismatched_mime);
            auto const quarantined_unknown_mime = merovingian::media::evaluate_media_upload(policy, unknown_mime);
            auto const quarantined_scanner = merovingian::media::evaluate_media_upload(policy, scanner_failure);
            auto const quarantined_missing_hash = merovingian::media::evaluate_media_upload(policy, missing_hash);

            THEN("only safe uploads are accepted and ambiguous uploads are quarantined")
            {
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(rejected_size.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_size.reason == "media upload exceeds size limit");
                REQUIRE(quarantined_mime_mismatch.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(quarantined_mime_mismatch.reason == "declared MIME type does not match content");
                REQUIRE(quarantined_unknown_mime.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(quarantined_scanner.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(quarantined_missing_hash.disposition == merovingian::media::MediaDisposition::quarantine);
            }
        }
    }
}

SCENARIO("Remote media fetch policy isolates remotes and blocks private addresses", "[media][security][remote]")
{
    GIVEN("remote media fetch requests")
    {
        auto valid = merovingian::media::RemoteMediaFetchRequest{};
        valid.origin_server = "media.example.org";
        valid.media_id = "abc123";
        valid.resolved_host = "media.example.org";
        valid.resolved_addresses = {"203.0.113.15"};
        valid.isolate_remote_media = true;
        valid.private_address_fetches_blocked = true;

        auto private_address = valid;
        private_address.resolved_addresses = {"127.0.0.1"};
        auto not_isolated = valid;
        not_isolated.isolate_remote_media = false;
        auto unsafe_id = valid;
        unsafe_id.media_id = "../secret";

        WHEN("remote media fetch policy is evaluated")
        {
            auto const accepted = merovingian::media::remote_media_fetch_policy(valid);
            auto const rejected_private = merovingian::media::remote_media_fetch_policy(private_address);
            auto const rejected_isolation = merovingian::media::remote_media_fetch_policy(not_isolated);
            auto const rejected_id = merovingian::media::remote_media_fetch_policy(unsafe_id);

            THEN("only isolated public remote fetches are accepted")
            {
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(rejected_private.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_private.reason == "remote media address is private or loopback");
                REQUIRE(rejected_isolation.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_isolation.reason == "remote media isolation is required");
                REQUIRE(rejected_id.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_id.reason == "invalid remote media id");
            }
        }
    }
}

SCENARIO("An administrator can quarantine a stored item with a long media ID", "[media][security][boundary]")
{
    GIVEN("an administrator's request for a media ID of 256 bytes")
    {
        auto request = merovingian::media::AdminQuarantineRequest{};
        request.admin_user_id = "@admin:example.org";
        request.media_id = std::string(256U, 'a');
        request.action = merovingian::media::AdminQuarantineAction::quarantine;
        request.reason = "abuse";
        auto forbidden = request;
        forbidden.media_id = "../secret";

        WHEN("the quarantine policy is evaluated")
        {
            auto const accepted = merovingian::media::admin_quarantine_policy(request);
            auto const rejected = merovingian::media::admin_quarantine_policy(forbidden);

            THEN("the length is no refusal, and a forbidden character still is one (ADR-0940)")
            {
                REQUIRE(accepted.disposition != merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected.reason == "invalid media id");
            }
        }
    }
}

SCENARIO("A media ID of another server is at most 255 bytes", "[media][security][boundary]")
{
    GIVEN("a remote fetch and an administrator's action with a media ID of 255 and of 256 bytes")
    {
        auto fetch = merovingian::media::RemoteMediaFetchRequest{};
        fetch.origin_server = "remote.example.org";
        fetch.media_id = std::string(255U, 'a');
        fetch.resolved_host = "remote.example.org";
        fetch.resolved_addresses = {"93.184.216.34"};
        fetch.isolate_remote_media = true;
        fetch.private_address_fetches_blocked = true;
        auto too_long = fetch;
        too_long.media_id = std::string(256U, 'a');

        WHEN("the fetch policy is evaluated")
        {
            auto const accepted = merovingian::media::remote_media_fetch_policy(fetch);
            auto const rejected = merovingian::media::remote_media_fetch_policy(too_long);

            THEN("255 bytes pass, and 256 are refused like an ID with a forbidden character (ADR-0940)")
            {
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(rejected.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected.reason == "invalid remote media id");
            }
        }
    }
}

SCENARIO("Remote media fetch policy blocks 172.16/12 and IPv6 private ranges and allows public 172.1",
         "[media][security][remote][ssrf]")
{
    GIVEN("remote media fetch requests resolved to private and public addresses")
    {
        auto base = merovingian::media::RemoteMediaFetchRequest{};
        base.origin_server = "media.example.org";
        base.media_id = "abc123";
        base.resolved_host = "media.example.org";
        base.isolate_remote_media = true;
        base.private_address_fetches_blocked = true;

        auto rfc1918_172 = base;
        rfc1918_172.resolved_addresses = {"172.16.0.1"};
        auto rfc1918_172_high = base;
        rfc1918_172_high.resolved_addresses = {"172.31.255.255"};
        auto public_172 = base;
        public_172.resolved_addresses = {"172.1.0.1"};
        auto link_local_v6 = base;
        link_local_v6.resolved_addresses = {"fe80::1"};
        auto ula_v6 = base;
        ula_v6.resolved_addresses = {"fc00::1"};
        auto v4_mapped_private = base;
        v4_mapped_private.resolved_addresses = {"::ffff:127.0.0.1"};

        WHEN("the consolidated private/loopback filter is applied")
        {
            auto const blocked_172 = merovingian::media::remote_media_fetch_policy(rfc1918_172);
            auto const blocked_172_high = merovingian::media::remote_media_fetch_policy(rfc1918_172_high);
            auto const allowed_public_172 = merovingian::media::remote_media_fetch_policy(public_172);
            auto const blocked_link_local = merovingian::media::remote_media_fetch_policy(link_local_v6);
            auto const blocked_ula = merovingian::media::remote_media_fetch_policy(ula_v6);
            auto const blocked_mapped = merovingian::media::remote_media_fetch_policy(v4_mapped_private);

            THEN("172.16/12, IPv6 link-local, ULA, and IPv4-mapped private are rejected and public 172.1 is allowed")
            {
                REQUIRE(blocked_172.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(blocked_172.reason == "remote media address is private or loopback");
                REQUIRE(blocked_172_high.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(allowed_public_172.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(blocked_link_local.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(blocked_ula.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(blocked_mapped.disposition == merovingian::media::MediaDisposition::reject);
            }
        }
    }
}

SCENARIO("Sandboxed media worker plans require hardened isolation controls", "[media][security][worker]")
{
    GIVEN("hardened and weakened worker plans")
    {
        auto hardened = merovingian::media::SandboxedMediaWorkerPlan{};
        auto networked = hardened;
        networked.network_disabled = false;
        auto no_limit = hardened;
        no_limit.memory_limit_bytes = 0U;

        WHEN("worker plans are evaluated")
        {
            auto const hardened_ok = merovingian::media::sandboxed_worker_plan_is_hardened(hardened);
            auto const networked_ok = merovingian::media::sandboxed_worker_plan_is_hardened(networked);
            auto const no_limit_ok = merovingian::media::sandboxed_worker_plan_is_hardened(no_limit);

            THEN("only fully isolated workers are hardened")
            {
                REQUIRE(hardened_ok);
                REQUIRE_FALSE(networked_ok);
                REQUIRE_FALSE(no_limit_ok);
            }
        }
    }
}

SCENARIO("Decoder safety policy rejects unsafe decoders and excessive expansion", "[media][security][decoder]")
{
    GIVEN("decoder safety policy and requests")
    {
        auto const policy = merovingian::media::DecoderSafetyPolicy{1024U, 65536U, 1000000U, 10U, 50U, true};
        auto safe = merovingian::media::DecoderSafetyRequest{512U, 4096U, 40000U, 1U, true};
        auto unsafe_decoder = safe;
        unsafe_decoder.decoder_marked_safe = false;
        auto too_large_output = safe;
        too_large_output.estimated_output_bytes = 131072U;
        auto excessive_ratio = safe;
        excessive_ratio.estimated_output_bytes = std::uint64_t{512U} * 51U;
        auto too_many_frames = safe;
        too_many_frames.animation_frames = 11U;

        WHEN("decoder safety is evaluated")
        {
            auto const accepted = merovingian::media::evaluate_decoder_safety(policy, safe);
            auto const rejected_decoder = merovingian::media::evaluate_decoder_safety(policy, unsafe_decoder);
            auto const rejected_output = merovingian::media::evaluate_decoder_safety(policy, too_large_output);
            auto const rejected_ratio = merovingian::media::evaluate_decoder_safety(policy, excessive_ratio);
            auto const rejected_frames = merovingian::media::evaluate_decoder_safety(policy, too_many_frames);

            THEN("unsafe or suspicious decoder work is rejected")
            {
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(rejected_decoder.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_decoder.reason == "decoder is not allowed");
                REQUIRE(rejected_output.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_output.reason == "decoded output exceeds limit");
                REQUIRE(rejected_ratio.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_ratio.reason == "decoded output expansion ratio exceeds limit");
                REQUIRE(rejected_frames.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(rejected_frames.reason == "animation frame count exceeds limit");
            }
        }
    }
}

SCENARIO("Media deduplication keys and admin quarantine actions are validated", "[media][security][quarantine]")
{
    GIVEN("deduplication keys and admin quarantine requests")
    {
        auto const key = merovingian::media::make_media_deduplication_key("sha256", "abcdef", 128U);
        auto const invalid_key = merovingian::media::make_media_deduplication_key("sha256", "", 128U);
        auto quarantine = merovingian::media::AdminQuarantineRequest{};
        quarantine.action = merovingian::media::AdminQuarantineAction::quarantine;
        quarantine.admin_user_id = "@admin:example.org";
        quarantine.media_id = "media123";
        quarantine.reason = "policy violation";
        auto missing_reason = quarantine;
        missing_reason.reason.clear();
        auto release = quarantine;
        release.action = merovingian::media::AdminQuarantineAction::release;
        release.reason.clear();

        WHEN("deduplication and admin quarantine policies are evaluated")
        {
            auto const valid_key = merovingian::media::media_deduplication_key_is_valid(key);
            auto const invalid_key_ok = merovingian::media::media_deduplication_key_is_valid(invalid_key);
            auto const quarantine_decision = merovingian::media::admin_quarantine_policy(quarantine);
            auto const missing_reason_decision = merovingian::media::admin_quarantine_policy(missing_reason);
            auto const release_decision = merovingian::media::admin_quarantine_policy(release);

            THEN("valid keys/actions pass and unsafe admin actions fail closed")
            {
                REQUIRE(valid_key);
                REQUIRE_FALSE(invalid_key_ok);
                REQUIRE(quarantine_decision.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(missing_reason_decision.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(missing_reason_decision.reason == "quarantine reason is required");
                REQUIRE(release_decision.disposition == merovingian::media::MediaDisposition::accept);
            }
        }
    }
}

SCENARIO("Media security boundary notes document remote isolation, decoder limits, and quarantine", "[media][security]")
{
    GIVEN("media security boundary notes")
    {
        WHEN("notes are returned")
        {
            auto const notes = merovingian::media::media_security_boundary_notes();

            THEN("all hardening boundaries are documented")
            {
                REQUIRE(notes.size() == 4U);
                REQUIRE(notes[0].find("Remote media") != std::string::npos);
                REQUIRE(notes[1].find("sandboxed worker") != std::string::npos);
                REQUIRE(notes[2].find("Expansion") != std::string::npos);
                REQUIRE(notes[3].find("Quarantine") != std::string::npos);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// media_disposition_name
// ---------------------------------------------------------------------------

SCENARIO("media_disposition_name returns a distinct non-empty string for every disposition value",
         "[media][security][disposition-name]")
{
    GIVEN("all three MediaDisposition enum values")
    {
        WHEN("disposition names are retrieved")
        {
            auto const accept_name =
                merovingian::media::media_disposition_name(merovingian::media::MediaDisposition::accept);
            auto const quarantine_name =
                merovingian::media::media_disposition_name(merovingian::media::MediaDisposition::quarantine);
            auto const reject_name =
                merovingian::media::media_disposition_name(merovingian::media::MediaDisposition::reject);

            THEN("each disposition has a unique, non-empty label")
            {
                REQUIRE(std::string{accept_name} == "accept");
                REQUIRE(std::string{quarantine_name} == "quarantine");
                REQUIRE(std::string{reject_name} == "reject");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// media_mime_type_is_allowed
// ---------------------------------------------------------------------------

SCENARIO("media_mime_type_is_allowed correctly gates MIME types against the allow-list", "[media][security][mime]")
{
    GIVEN("a policy with an explicit MIME allow-list")
    {
        auto const policy = default_upload_policy();

        WHEN("an allowed MIME type is checked")
        {
            THEN("it is accepted")
            {
                REQUIRE(merovingian::media::media_mime_type_is_allowed(policy, "image/png"));
                REQUIRE(merovingian::media::media_mime_type_is_allowed(policy, "text/plain"));
            }
        }

        WHEN("an unlisted MIME type is checked")
        {
            THEN("it is rejected")
            {
                REQUIRE_FALSE(merovingian::media::media_mime_type_is_allowed(policy, "application/pdf"));
                REQUIRE_FALSE(merovingian::media::media_mime_type_is_allowed(policy, ""));
            }
        }
    }

    GIVEN("the default server allow-list including application/octet-stream")
    {
        auto const policy = merovingian::media::MediaUploadPolicy{
            1024U,
            {"image/png", "image/jpeg", "image/gif", "text/plain", "application/pdf", "application/octet-stream"},
            true,
            true,
            true,
        };

        WHEN("an encrypted attachment MIME type is checked")
        {
            THEN("application/octet-stream is accepted")
            {
                REQUIRE(merovingian::media::media_mime_type_is_allowed(policy, "application/octet-stream"));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// evaluate_media_upload — uncovered branch paths
// ---------------------------------------------------------------------------

SCENARIO("evaluate_media_upload rejects when the policy has no size limit configured",
         "[media][security][upload][error]")
{
    GIVEN("a policy with max_upload_bytes set to zero")
    {
        auto policy = default_upload_policy();
        policy.max_upload_bytes = 0U;
        auto const request = [] {
            auto r = merovingian::media::MediaUploadRequest{};
            r.byte_size = 512U;
            r.declared_mime_type = "image/png";
            r.sniffed_mime_type = "image/png";
            r.content_hash = "sha256:abc";
            r.scanner_clean = true;
            return r;
        }();

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is rejected — a zero size limit is a misconfiguration")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "upload size limit is not configured");
            }
        }
    }
}

SCENARIO("evaluate_media_upload rejects a zero-byte upload", "[media][security][upload][error]")
{
    GIVEN("a policy and a request with byte_size == 0")
    {
        auto const policy = default_upload_policy();
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 0U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is rejected — empty media is not accepted")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "empty media upload");
            }
        }
    }
}

SCENARIO("evaluate_media_upload quarantines when content sniffing is required but absent",
         "[media][security][upload][sniff]")
{
    GIVEN("a policy that requires content sniffing and a request with an empty sniffed MIME type")
    {
        auto policy = default_upload_policy();
        policy.require_content_sniffing = true;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = {}; // no sniff result
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is quarantined — missing sniff result is treated as unsafe")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(result.reason == "content sniffing result required");
            }
        }
    }
}

SCENARIO("evaluate_media_upload rejects (not quarantines) unknown MIME when quarantine_unknown_mime is false",
         "[media][security][upload][mime]")
{
    GIVEN("a policy with quarantine_unknown_mime disabled and a request with an unlisted MIME type")
    {
        auto policy = default_upload_policy();
        policy.quarantine_unknown_mime = false;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "application/x-custom";
        request.sniffed_mime_type = "application/x-custom";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is hard-rejected — unknown MIME types are forbidden")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "media MIME type is not allowed");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// evaluate_media_upload — MediaAcceptancePolicy (allow / allow-after-scan /
// quarantine / deny), added to close the security-audit finding that
// fetch_remote_media_live() fabricated scanner_clean=true for every
// federated fetch, bypassing the scanner gate entirely for attacker-
// controlled content.
// ---------------------------------------------------------------------------

SCENARIO("evaluate_media_upload's deny policy rejects unconditionally regardless of content",
         "[media][security][upload][policy]")
{
    GIVEN("a deny policy and an otherwise perfectly valid, scanner-clean request")
    {
        auto policy = default_upload_policy();
        policy.acceptance_policy = merovingian::media::MediaAcceptancePolicy::deny;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is rejected before any other check runs")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "media acceptance policy is deny");
            }
        }
    }
}

SCENARIO("evaluate_media_upload's allow policy accepts even when the scanner did not clear the content",
         "[media][security][upload][policy]")
{
    GIVEN("an allow policy and a request the scanner marked unclean")
    {
        auto policy = default_upload_policy();
        policy.acceptance_policy = merovingian::media::MediaAcceptancePolicy::allow;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = false;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the scanner verdict is ignored and the upload is accepted")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::accept);
            }
        }
    }
}

SCENARIO("evaluate_media_upload's quarantine policy holds even fully clean content for manual review",
         "[media][security][upload][policy]")
{
    GIVEN("a quarantine policy and an otherwise perfectly valid, scanner-clean request")
    {
        auto policy = default_upload_policy();
        policy.acceptance_policy = merovingian::media::MediaAcceptancePolicy::quarantine;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is quarantined rather than accepted")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(result.reason == "media acceptance policy requires manual review");
            }
        }
    }
}

SCENARIO("evaluate_media_upload's default allow-after-scan policy preserves the historical scanner-gated behaviour",
         "[media][security][upload][policy]")
{
    GIVEN("the default policy (allow-after-scan) and both a clean and an unclean request")
    {
        auto const policy = default_upload_policy();
        REQUIRE(policy.acceptance_policy == merovingian::media::MediaAcceptancePolicy::allow_after_scan);
        auto clean = merovingian::media::MediaUploadRequest{};
        clean.byte_size = 512U;
        clean.declared_mime_type = "image/png";
        clean.sniffed_mime_type = "image/png";
        clean.content_hash = "sha256:abc";
        clean.scanner_clean = true;
        auto unclean = clean;
        unclean.scanner_clean = false;

        WHEN("both uploads are evaluated")
        {
            auto const accepted = merovingian::media::evaluate_media_upload(policy, clean);
            auto const quarantined = merovingian::media::evaluate_media_upload(policy, unclean);

            THEN("clean content is accepted and unclean content is quarantined, exactly as before this policy existed")
            {
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(quarantined.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(quarantined.reason == "media scanner did not clear upload");
            }
        }
    }
}

SCENARIO("media_acceptance_policy_name and parse_media_acceptance_policy round-trip every value",
         "[media][security][policy][parse]")
{
    GIVEN("every MediaAcceptancePolicy value")
    {
        WHEN("each is converted to its config string and parsed back")
        {
            THEN("the round trip is lossless for all four values")
            {
                using merovingian::media::media_acceptance_policy_name;
                using merovingian::media::MediaAcceptancePolicy;
                using merovingian::media::parse_media_acceptance_policy;

                REQUIRE(media_acceptance_policy_name(MediaAcceptancePolicy::allow) == "allow");
                REQUIRE(media_acceptance_policy_name(MediaAcceptancePolicy::allow_after_scan) == "allow-after-scan");
                REQUIRE(media_acceptance_policy_name(MediaAcceptancePolicy::quarantine) == "quarantine");
                REQUIRE(media_acceptance_policy_name(MediaAcceptancePolicy::deny) == "deny");

                REQUIRE(parse_media_acceptance_policy("allow") == MediaAcceptancePolicy::allow);
                REQUIRE(parse_media_acceptance_policy("allow-after-scan") == MediaAcceptancePolicy::allow_after_scan);
                REQUIRE(parse_media_acceptance_policy("quarantine") == MediaAcceptancePolicy::quarantine);
                REQUIRE(parse_media_acceptance_policy("deny") == MediaAcceptancePolicy::deny);
            }
        }

        WHEN("an unrecognised value is parsed")
        {
            THEN("it falls back to the safest option (quarantine)")
            {
                REQUIRE(merovingian::media::parse_media_acceptance_policy("bogus") ==
                        merovingian::media::MediaAcceptancePolicy::quarantine);
            }
        }
    }
}

SCENARIO("evaluate_media_upload rejects (not quarantines) scanner failures when quarantine_scanner_failures is false",
         "[media][security][upload][scanner]")
{
    GIVEN("a policy with quarantine_scanner_failures disabled and a request that failed the scanner")
    {
        auto policy = default_upload_policy();
        policy.quarantine_scanner_failures = false;
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 512U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = false;

        WHEN("the upload is evaluated")
        {
            auto const result = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is hard-rejected — scanner failures are not accepted")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "media scanner did not clear upload");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// remote_media_fetch_policy — uncovered branch paths
// ---------------------------------------------------------------------------

// The origin is a Matrix server name. Appendices, "Server Name"
// (docs/matrix-v1.19-spec/appendices.md#server-name):
//   server_name = hostname [ ":" port ]; dns-name = 1*255dns-char;
//   dns-char = DIGIT / ALPHA / "-" / "."
// A dns-name need not contain a dot. Until 0.12.57 this check also demanded
// one and refused "nodot", which the grammar allows; Complement names its
// homeservers hs1 and hs2.
SCENARIO("remote_media_fetch_policy rejects an origin that is not a Matrix server name",
         "[media][security][remote][error][server-name]")
{
    GIVEN("fetch requests whose origin_server breaks the server-name grammar")
    {
        auto request = merovingian::media::RemoteMediaFetchRequest{};
        request.media_id = "abc123";
        request.resolved_host = "media.example.org";
        request.resolved_addresses = {"203.0.113.1"};
        request.isolate_remote_media = true;
        request.private_address_fetches_blocked = true;

        WHEN("the policy is evaluated for each")
        {
            THEN("each fetch is rejected as an invalid origin")
            {
                for (auto const* origin : {"", "bad server", "hs2:", "hs2:0", "hs2:99999", "hs2:80:80", "under_score",
                                           "[::1", "media.example.org/evil"})
                {
                    INFO(origin);
                    request.origin_server = origin;
                    auto const result = merovingian::media::remote_media_fetch_policy(request);
                    REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                    REQUIRE(result.reason == "invalid remote media origin");
                }
            }
        }
    }
}

SCENARIO("remote_media_fetch_policy accepts every form of Matrix server name", "[media][security][remote][server-name]")
{
    GIVEN("fetch requests from origins with and without dots, ports and IP literals")
    {
        auto request = merovingian::media::RemoteMediaFetchRequest{};
        request.media_id = "abc123";
        request.resolved_host = "media.example.org";
        request.resolved_addresses = {"203.0.113.1"};
        request.isolate_remote_media = true;
        request.private_address_fetches_blocked = true;

        WHEN("the policy is evaluated for each")
        {
            THEN("each origin passes the server-name check and the fetch is accepted")
            {
                for (auto const* origin :
                     {"nodot", "hs2", "hs2:8448", "localhost", "media.example.org", "media.example.org:8448",
                      "203.0.113.1", "203.0.113.1:8448", "[2001:db8::1]", "[2001:db8::1]:8448"})
                {
                    INFO(origin);
                    request.origin_server = origin;
                    auto const result = merovingian::media::remote_media_fetch_policy(request);
                    REQUIRE(result.disposition == merovingian::media::MediaDisposition::accept);
                }
            }
        }
    }
}

SCENARIO("remote_media_fetch_policy rejects when resolved_host is empty", "[media][security][remote][error]")
{
    GIVEN("a fetch request with an empty resolved_host")
    {
        auto request = merovingian::media::RemoteMediaFetchRequest{};
        request.origin_server = "media.example.org";
        request.media_id = "abc123";
        request.resolved_host = {}; // unresolved
        request.resolved_addresses = {};
        request.isolate_remote_media = true;
        request.private_address_fetches_blocked = true;

        WHEN("the policy is evaluated")
        {
            auto const result = merovingian::media::remote_media_fetch_policy(request);

            THEN("the fetch is rejected — unresolved host is not permitted")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "remote media host is unresolved");
            }
        }
    }
}

SCENARIO("remote_media_fetch_policy allows private addresses when SSRF blocking is disabled",
         "[media][security][remote]")
{
    GIVEN("a fetch request to a private address with private_address_fetches_blocked=false")
    {
        auto request = merovingian::media::RemoteMediaFetchRequest{};
        request.origin_server = "internal.example.org";
        request.media_id = "abc123";
        request.resolved_host = "internal.example.org";
        request.resolved_addresses = {"10.0.0.1"};
        request.isolate_remote_media = true;
        request.private_address_fetches_blocked = false; // SSRF guard disabled

        WHEN("the policy is evaluated")
        {
            auto const result = merovingian::media::remote_media_fetch_policy(request);

            THEN("the fetch is accepted — SSRF blocking is explicitly disabled")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::accept);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// admin_quarantine_policy — uncovered branch paths
// ---------------------------------------------------------------------------

SCENARIO("admin_quarantine_policy rejects an invalid admin user ID", "[media][security][quarantine][error]")
{
    GIVEN("a quarantine request with a user ID that has no '@' or ':'")
    {
        auto request = merovingian::media::AdminQuarantineRequest{};
        request.action = merovingian::media::AdminQuarantineAction::quarantine;
        request.admin_user_id = "not-a-matrix-id"; // fails matrix_id_is_valid
        request.media_id = "media123";
        request.reason = "policy violation";

        WHEN("the admin quarantine policy is evaluated")
        {
            auto const result = merovingian::media::admin_quarantine_policy(request);

            THEN("the action is rejected — invalid admin user ID")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "invalid admin user id");
            }
        }
    }
}

SCENARIO("admin_quarantine_policy rejects an invalid media ID", "[media][security][quarantine][error]")
{
    GIVEN("a quarantine request with a media_id containing a path traversal sequence")
    {
        auto request = merovingian::media::AdminQuarantineRequest{};
        request.action = merovingian::media::AdminQuarantineAction::quarantine;
        request.admin_user_id = "@admin:example.org";
        request.media_id = "../secret"; // fails media_id_is_valid
        request.reason = "policy violation";

        WHEN("the admin quarantine policy is evaluated")
        {
            auto const result = merovingian::media::admin_quarantine_policy(request);

            THEN("the action is rejected — invalid media ID")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "invalid media id");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// evaluate_decoder_safety — uncovered branch paths
// ---------------------------------------------------------------------------

SCENARIO("evaluate_decoder_safety rejects input that exceeds the configured byte limit",
         "[media][security][decoder][error]")
{
    GIVEN("a decoder policy with a 1 KiB input limit and a request that exceeds it")
    {
        auto const policy = merovingian::media::DecoderSafetyPolicy{1024U, 65536U, 1000000U, 10U, 50U, true};
        auto request = merovingian::media::DecoderSafetyRequest{2048U, 4096U, 40000U, 1U, true};

        WHEN("decoder safety is evaluated")
        {
            auto const result = merovingian::media::evaluate_decoder_safety(policy, request);

            THEN("the decoder is rejected — input exceeds the size limit")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "decoder input exceeds limit");
            }
        }
    }
}

SCENARIO("evaluate_decoder_safety rejects when decoded pixel count exceeds the limit",
         "[media][security][decoder][error]")
{
    GIVEN("a decoder policy with a 1 million pixel limit and a request with 2 million pixels")
    {
        auto const policy = merovingian::media::DecoderSafetyPolicy{1024U, 65536U, 1000000U, 10U, 50U, true};
        auto request = merovingian::media::DecoderSafetyRequest{512U, 4096U, 2000000U, 1U, true};

        WHEN("decoder safety is evaluated")
        {
            auto const result = merovingian::media::evaluate_decoder_safety(policy, request);

            THEN("the decoder is rejected — decoded image dimensions exceed the limit")
            {
                REQUIRE(result.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(result.reason == "decoded image dimensions exceed limit");
            }
        }
    }
}

SCENARIO("sniff_mime_type identifies content by magic bytes, not by label", "[media][security][sniff]")
{
    GIVEN("byte sequences representing each recognized signature and one disguised payload")
    {
        auto const png_bytes = std::string{"\x89PNG\r\n\x1a\n", 8U} + "rest-of-file";
        auto const jpeg_bytes = std::string{"\xFF\xD8\xFF\xE0", 4U} + "rest-of-file";
        auto const gif87_bytes = std::string{"GIF87a"} + "rest-of-file";
        auto const gif89_bytes = std::string{"GIF89a"} + "rest-of-file";
        auto const pdf_bytes = std::string{"%PDF-1.4\n..."};
        auto const text_bytes = std::string{"hello, world!\nsecond line\r\n"};
        auto const binary_bytes = std::string{"\x00\x01\x02\xFE\xFF", 5U};
        auto const empty_bytes = std::string{};
        // An attacker declaring Content-Type: image/png while uploading an HTML
        // payload — the scenario the media quarantine mismatch check exists to
        // catch (see media/AGENTS.md and evaluate_media_upload's mismatch check).
        auto const disguised_html_bytes = std::string{"<html><body><script>evil()</script></body></html>"};

        WHEN("each payload is sniffed")
        {
            THEN("magic-byte signatures are identified correctly")
            {
                REQUIRE(merovingian::media::sniff_mime_type(png_bytes) == "image/png");
                REQUIRE(merovingian::media::sniff_mime_type(jpeg_bytes) == "image/jpeg");
                REQUIRE(merovingian::media::sniff_mime_type(gif87_bytes) == "image/gif");
                REQUIRE(merovingian::media::sniff_mime_type(gif89_bytes) == "image/gif");
                REQUIRE(merovingian::media::sniff_mime_type(pdf_bytes) == "application/pdf");
            }

            THEN("printable content is identified as text/plain")
            {
                REQUIRE(merovingian::media::sniff_mime_type(text_bytes) == "text/plain");
            }

            THEN("non-printable content with no recognized signature falls back to application/octet-stream")
            {
                REQUIRE(merovingian::media::sniff_mime_type(binary_bytes) == "application/octet-stream");
            }

            THEN("empty content is not classified as text/plain and falls back to application/octet-stream")
            {
                REQUIRE(merovingian::media::sniff_mime_type(empty_bytes) == "application/octet-stream");
            }

            THEN("content declared as an image but actually HTML sniffs as its real type, not the declared one")
            {
                // This is the core security property: sniffing must reflect the
                // bytes, not the caller's claim, so evaluate_media_upload's
                // declared-vs-sniffed mismatch check can catch disguised uploads.
                // It must also not be classified as text/plain (#445): that MIME
                // type is in the default allow-list, so a caller who declared
                // Content-Type: text/plain for this same payload would otherwise
                // sail through with no mismatch at all — see the dedicated #445
                // regression scenario below.
                auto const sniffed = merovingian::media::sniff_mime_type(disguised_html_bytes);
                REQUIRE(sniffed != "image/png");
                REQUIRE(sniffed != "text/plain");
                REQUIRE(sniffed == "application/octet-stream");
            }
        }
    }
}

// Regression test for #445: sniff_mime_type's text/plain heuristic classified
// any all-printable-ASCII blob as text/plain, including a body that is
// itself an HTML/JS polyglot. Since text/plain is in the default MIME
// allow-list, a caller declaring Content-Type: text/plain for such a payload
// previously sailed through evaluate_media_upload with no declared-vs-sniffed
// mismatch at all (unlike the image/png-disguise case above, which the
// mismatch check already caught). Tightened so content that opens with '<'
// (after leading whitespace) is never classified as text/plain.
SCENARIO("sniff_mime_type does not classify an ASCII HTML/JS polyglot as text/plain",
         "[media][security][sniff][security]")
{
    GIVEN("an all-printable-ASCII payload that is also a valid HTML/JS polyglot, declared as text/plain")
    {
        auto const polyglot_bytes = std::string{"<script>alert(document.cookie)</script>"};
        auto const leading_whitespace_polyglot_bytes = std::string{"\n  <html><body>evil</body></html>"};

        WHEN("the payload is sniffed")
        {
            THEN("it is not classified as text/plain, so a declared text/plain upload mismatches and is quarantined")
            {
                REQUIRE(merovingian::media::sniff_mime_type(polyglot_bytes) != "text/plain");
                REQUIRE(merovingian::media::sniff_mime_type(leading_whitespace_polyglot_bytes) != "text/plain");
            }
        }

        WHEN("evaluate_media_upload sees a text/plain declaration over this content")
        {
            auto const policy = default_upload_policy();
            auto request = merovingian::media::MediaUploadRequest{};
            request.byte_size = polyglot_bytes.size();
            request.declared_mime_type = "text/plain";
            request.sniffed_mime_type = merovingian::media::sniff_mime_type(polyglot_bytes);
            request.content_hash = "sha256:abc";
            request.scanner_clean = true;
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the declared-vs-sniffed mismatch quarantines it instead of accepting it as plain text")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::quarantine);
            }
        }
    }
}

SCENARIO("evaluate_media_upload quarantines content whose sniffed type does not match the declared type",
         "[media][security][upload][sniff]")
{
    GIVEN("a policy and an upload whose declared MIME type does not match its sniffed content")
    {
        auto const policy = default_upload_policy();
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 64U;
        request.declared_mime_type = "image/png";
        request.sniffed_mime_type = merovingian::media::sniff_mime_type("<html>not a png</html>");
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is quarantined rather than accepted at face value")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(decision.reason == "declared MIME type does not match content");
            }
        }
    }
}

// R17 (conformance audit 2026-10-17). Spec: Client-Server API v1.19, GET
// /_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}: the
// Content-Disposition "MUST be one of inline or attachment, and MUST contain the
// file name requested in the path". The name reaches a response header, so it is
// encoded (RFC 6266) and a name no header could carry safely is left out.
SCENARIO("media_content_disposition names a file without letting the name break the header", "[media][security][r17]")
{
    GIVEN("an inline-safe and an unsafe content type")
    {
        WHEN("no file name is given")
        {
            THEN("the disposition carries no filename parameter")
            {
                REQUIRE(merovingian::media::media_content_disposition("image/png", "") == "inline");
                REQUIRE(merovingian::media::media_content_disposition("text/html", "") == "attachment");
            }
        }

        WHEN("a printable ASCII file name is given")
        {
            THEN("it is a quoted string, with quote and backslash escaped")
            {
                REQUIRE(merovingian::media::media_content_disposition("image/png", "holiday.png") ==
                        R"(inline; filename="holiday.png")");
                REQUIRE(merovingian::media::media_content_disposition("text/html", R"(a"b.html)") ==
                        R"(attachment; filename="a\"b.html")");
            }
        }

        WHEN("a non-ASCII UTF-8 file name is given")
        {
            THEN("it is given in the RFC 5987 extended form, percent-encoded")
            {
                REQUIRE(merovingian::media::media_content_disposition("image/png", "caf\xC3\xA9 1.png") ==
                        "inline; filename*=utf-8''caf%C3%A9%201.png");
            }
        }

        WHEN("the file name contains a control character, a path separator or invalid UTF-8, or is too long")
        {
            THEN("the name is left out rather than written into the header")
            {
                REQUIRE(merovingian::media::media_content_disposition("image/png", "a\r\nSet-Cookie: x") == "inline");
                REQUIRE(merovingian::media::media_content_disposition("image/png", "dir/a.png") == "inline");
                REQUIRE(merovingian::media::media_content_disposition("image/png", R"(dir\a.png)") == "inline");
                REQUIRE(merovingian::media::media_content_disposition("image/png", "bell\a.png") == "inline");
                REQUIRE(merovingian::media::media_content_disposition("image/png", "bad\xC3.png") == "inline");
                REQUIRE(merovingian::media::media_content_disposition(
                            "image/png", std::string(merovingian::media::max_media_filename_bytes + 1U, 'a')) ==
                        "inline");
            }
        }
    }
}

SCENARIO("media_filename_is_valid accepts only names a Content-Disposition header can carry", "[media][security][r17]")
{
    GIVEN("candidate file names")
    {
        WHEN("each is checked")
        {
            THEN("ordinary names, including UTF-8, are valid and unsafe or empty ones are not")
            {
                REQUIRE(merovingian::media::media_filename_is_valid("report.pdf"));
                REQUIRE(merovingian::media::media_filename_is_valid("caf\xC3\xA9.png"));
                REQUIRE(merovingian::media::media_filename_is_valid(
                    std::string(merovingian::media::max_media_filename_bytes, 'a')));
                REQUIRE_FALSE(merovingian::media::media_filename_is_valid(""));
                REQUIRE_FALSE(merovingian::media::media_filename_is_valid("a\x7F"));
                REQUIRE_FALSE(merovingian::media::media_filename_is_valid(std::string{"a\0b", 3U}));
                REQUIRE_FALSE(merovingian::media::media_filename_is_valid("\xC0\xAF"));
            }
        }
    }
}

// Spec: a remote media download's Content-Disposition "filename" is used as the
// filename instead (Client-Server API v1.19, GET .../download/{serverName}/{mediaId}).
// The remote server is untrusted, so its header is read strictly (ADR-0211).
SCENARIO("A remote Content-Disposition filename is read strictly", "[media][security][r17]")
{
    GIVEN("Content-Disposition values a remote server might send")
    {
        WHEN("the file name is read from each")
        {
            THEN("quoted, token and RFC 5987 forms are read, the extended form wins, and unsafe names are dropped")
            {
                REQUIRE(merovingian::media::content_disposition_filename(R"(inline; filename="photo.jpg")") ==
                        "photo.jpg");
                REQUIRE(merovingian::media::content_disposition_filename("attachment; filename=report.pdf") ==
                        "report.pdf");
                REQUIRE(merovingian::media::content_disposition_filename(
                            R"(inline; filename="fallback.txt"; filename*=UTF-8''caf%C3%A9.txt)") == "caf\xC3\xA9.txt");
                REQUIRE(merovingian::media::content_disposition_filename(R"(inline; filename="semi;colon.txt")") ==
                        "semi;colon.txt");
                REQUIRE(merovingian::media::content_disposition_filename("inline").empty());
                REQUIRE(merovingian::media::content_disposition_filename("inline; filename*=utf-8''a%0D%0Ab").empty());
                REQUIRE(
                    merovingian::media::content_disposition_filename("inline; filename*=iso-8859-1''a.txt").empty());
                REQUIRE(merovingian::media::content_disposition_filename(R"(inline; filename="../../x")").empty());
            }
        }
    }
}

SCENARIO("Remote media fetch policy honours the federation private-range allowlist",
         "[media][security][remote][ssrf][private-allowlist]")
{
    GIVEN("a remote media fetch from a peer on the Docker bridge")
    {
        auto request = merovingian::media::RemoteMediaFetchRequest{};
        request.origin_server = "media.example.org";
        request.media_id = "abc123";
        request.resolved_host = "media.example.org";
        request.resolved_addresses = {"172.18.0.3"};
        request.isolate_remote_media = true;
        request.private_address_fetches_blocked = true;

        auto allowlisted = request;
        allowlisted.allowed_private_ranges = {"172.16.0.0/12"};
        auto loopback_with_allowance = allowlisted;
        loopback_with_allowance.resolved_addresses = {"127.0.0.1"};

        WHEN("the policy is evaluated with and without the allowance")
        {
            auto const refused = merovingian::media::remote_media_fetch_policy(request);
            auto const accepted = merovingian::media::remote_media_fetch_policy(allowlisted);
            auto const loopback = merovingian::media::remote_media_fetch_policy(loopback_with_allowance);

            THEN("only the allowlisted bridge address is fetched; loopback never is")
            {
                REQUIRE(refused.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(accepted.disposition == merovingian::media::MediaDisposition::accept);
                REQUIRE(loopback.disposition == merovingian::media::MediaDisposition::reject);
                REQUIRE(loopback.reason == "remote media address is private or loopback");
            }
        }
    }

    GIVEN("a config that allowlists the Docker bridge for federation")
    {
        auto config = merovingian::config::Config{};
        config.security().federation.allow_private_ip_ranges = {"172.16.0.0/12"};

        WHEN("the runtime media config is built")
        {
            auto const runtime = merovingian::media::make_runtime_media_config(config);

            THEN("remote media fetches carry the same allowance")
            {
                REQUIRE(runtime.allowed_private_fetch_ranges == std::vector<std::string>{"172.16.0.0/12"});
            }
        }
    }
}

// Owner decision 2026-10-29: the declared and the sniffed type are
// treated as matching when they are equivalent. Media types compare
// case-insensitively (RFC 2045 section 5.1, RFC 6838 section 4.2) and the
// top-level type `img` is a common misspelling of `image`. Nothing else matches.
SCENARIO("media_types_are_equivalent matches only spelling variants of the sniffed type",
         "[media][security][mime][equivalence]")
{
    GIVEN("a sniffed image/png")
    {
        auto const sniffed = std::string{"image/png"};

        WHEN("the declared type differs only in letter case")
        {
            THEN("the types are equivalent")
            {
                REQUIRE(merovingian::media::media_types_are_equivalent("IMAGE/PNG", sniffed));
                REQUIRE(merovingian::media::media_types_are_equivalent("Image/Png", sniffed));
                REQUIRE(merovingian::media::media_types_are_equivalent("image/png", sniffed));
            }
        }

        WHEN("the declared top-level type is the misspelling img")
        {
            THEN("the types are equivalent in either letter case")
            {
                REQUIRE(merovingian::media::media_types_are_equivalent("img/png", sniffed));
                REQUIRE(merovingian::media::media_types_are_equivalent("IMG/PNG", sniffed));
            }
        }

        WHEN("the declared type names another subtype")
        {
            THEN("the types do not match")
            {
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("image/jpeg", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("img/jpeg", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("img/svg+xml", sniffed));
            }
        }

        WHEN("the declared type is anything else that merely resembles it")
        {
            THEN("the types do not match")
            {
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("image/png; charset=utf-8", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent(" image/png", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("image/png ", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("image/png/x", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("images/png", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("imag/png", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("img", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("text/img", sniffed));
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("application/octet-stream", sniffed));
            }
        }
    }

    GIVEN("a sniffed type outside the image family")
    {
        WHEN("the declared top-level type is img")
        {
            THEN("img is not rewritten to anything but image")
            {
                REQUIRE_FALSE(merovingian::media::media_types_are_equivalent("img/plain", "text/plain"));
                REQUIRE(merovingian::media::media_types_are_equivalent("TEXT/PLAIN", "text/plain"));
            }
        }
    }
}

SCENARIO("evaluate_media_upload treats an equivalent declared type as matching the content",
         "[media][security][upload][sniff][equivalence]")
{
    GIVEN("a policy that allows image/png and a PNG upload")
    {
        auto const policy = default_upload_policy();
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 64U;
        request.sniffed_mime_type = "image/png";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the declared type is img/png")
        {
            request.declared_mime_type = "img/png";
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is accepted, not quarantined")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::accept);
            }
        }

        WHEN("the declared type is IMAGE/PNG")
        {
            request.declared_mime_type = "IMAGE/PNG";
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the upload is accepted, not quarantined")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::accept);
            }
        }

        WHEN("the declared type is img/jpeg, which names another subtype")
        {
            request.declared_mime_type = "img/jpeg";
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("the mismatch is still quarantined")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::quarantine);
                REQUIRE(decision.reason == "declared MIME type does not match content");
            }
        }

        WHEN("the declared type is img/svg+xml")
        {
            request.declared_mime_type = "img/svg+xml";
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("an unsafe type is still quarantined")
            {
                REQUIRE(decision.disposition == merovingian::media::MediaDisposition::quarantine);
            }
        }
    }

    GIVEN("a policy that does not allow image/svg+xml and an upload that sniffs as octet-stream")
    {
        auto const policy = default_upload_policy();
        auto request = merovingian::media::MediaUploadRequest{};
        request.byte_size = 64U;
        request.declared_mime_type = "img/svg+xml";
        request.sniffed_mime_type = "application/octet-stream";
        request.content_hash = "sha256:abc";
        request.scanner_clean = true;

        WHEN("the upload is evaluated")
        {
            auto const decision = merovingian::media::evaluate_media_upload(policy, request);

            THEN("it is not accepted")
            {
                REQUIRE(decision.disposition != merovingian::media::MediaDisposition::accept);
            }
        }
    }
}

SCENARIO("content_type_is_inline_safe reads a spelling variant of a safe type as that type",
         "[media][security][mime][equivalence]")
{
    GIVEN("spelling variants of a listed type")
    {
        WHEN("the disposition is chosen")
        {
            THEN("the variants of the listed type are inline and the rest are not")
            {
                REQUIRE(merovingian::media::content_type_is_inline_safe("img/png"));
                REQUIRE(merovingian::media::content_type_is_inline_safe("IMAGE/PNG"));
                REQUIRE_FALSE(merovingian::media::content_type_is_inline_safe("img/svg+xml"));
                REQUIRE_FALSE(merovingian::media::content_type_is_inline_safe("img/png-evil"));
                REQUIRE_FALSE(merovingian::media::content_type_is_inline_safe("img/html"));
            }
        }
    }
}

SCENARIO("mxc_uri_is_valid accepts only mxc://<server-name>/<media-id> with a spec media ID", "[media][security][mxc]")
{
    GIVEN("candidate Matrix Content URIs")
    {
        WHEN("each is checked against the Matrix Content URI grammar")
        {
            THEN("well-formed URIs are accepted")
            {
                REQUIRE(merovingian::media::mxc_uri_is_valid("mxc://example.org/abc123"));
                REQUIRE(merovingian::media::mxc_uri_is_valid("mxc://hs2/AbC_-123"));
                REQUIRE(merovingian::media::mxc_uri_is_valid("mxc://example.org:8448/abc"));
            }
            AND_THEN("anything else is refused")
            {
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid(""));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("https://example.org/abc"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("MXC://example.org/abc"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://example.org"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://example.org/"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc:///abc"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://example.org/a/b"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://example.org/a.b"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://example.org/a?b"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid("mxc://exa mple.org/abc"));
                REQUIRE_FALSE(merovingian::media::mxc_uri_is_valid(std::string{"mxc://example.org/a\0b", 21U}));
            }
        }
    }
}
