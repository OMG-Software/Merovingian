// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/media/LocalMediaRecord.hpp"
#include "merovingian/media/LocalMediaRepository.hpp"
#include "merovingian/media/LocalMediaState.hpp"
#include "merovingian/media/LocalMediaUploadRequest.hpp"
#include "merovingian/media/LocalMediaUploadResult.hpp"
#include "merovingian/media/RemoteMediaDownloadRequest.hpp"
#include "merovingian/media/RemoteMediaDownloadResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace std::string_view_literals;

namespace
{

[[nodiscard]] auto test_repository() -> merovingian::media::LocalMediaRepository
{
    auto config = merovingian::media::RuntimeMediaConfig{};
    config.max_upload_bytes = 16U;
    config.allowed_mime_types = {"text/plain", "image/png"};
    config.quarantine_unknown_mime = true;
    config.enable_av_scanner = true;
    config.private_address_fetches_blocked = true;
    config.remote_fetch_timeout_seconds = 30U;
    config.remote_fetch_enabled = false;
    config.decode_in_sandbox = true;
    return merovingian::media::make_local_media_repository(config);
}

} // namespace

SCENARIO("Local media repository uploads, downloads, and deduplicates safe media", "[media][repository]")
{
    GIVEN("a configured local media repository")
    {
        auto repository = test_repository();

        WHEN("the same safe content is uploaded twice")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
            auto const downloaded = merovingian::media::resolve_local_media_download(repository, first.media_id);

            THEN("two media records reference one stored blob and bytes are served safely")
            {
                REQUIRE(first.ok);
                REQUIRE(first.hash_algorithm == "blake2b");
                REQUIRE(first.digest.size() == 64U);
                REQUIRE_FALSE(first.deduplicated);
                REQUIRE_FALSE(first.quarantined);
                REQUIRE(second.ok);
                REQUIRE(second.deduplicated);
                REQUIRE(repository.records.size() == 2U);
                REQUIRE(repository.blobs.size() == 1U);
                REQUIRE(repository.blobs.front().ref_count == 2U);
                REQUIRE(repository.metrics.deduplicated_uploads == 1U);
                REQUIRE(downloaded.ok);
                REQUIRE(downloaded.content_type == "text/plain");
                // ADR-0119: the repository resolves the blob; its bytes are read
                // from the database by the media service.
                REQUIRE(downloaded.storage_id == repository.blobs.front().storage_id);
            }
        }
    }
}

SCENARIO("Local media repository quarantines scanner failures and blocks downloads until release",
         "[media][repository][quarantine]")
{
    GIVEN("a configured local media repository")
    {
        auto repository = test_repository();

        WHEN("scanner failure quarantines an upload")
        {
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "image/png", "image/png", "png-bytes", false});
            auto const blocked = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);
            auto const released = merovingian::media::release_local_media(repository, uploaded.media_id);
            auto const downloaded = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);

            THEN("quarantined media cannot be served until an admin release")
            {
                REQUIRE(uploaded.ok);
                REQUIRE(uploaded.quarantined);
                REQUIRE(repository.metrics.uploads_quarantined == 1U);
                REQUIRE(repository.thumbnails.empty());
                REQUIRE_FALSE(blocked.ok);
                REQUIRE(blocked.status == 451U);
                REQUIRE(released.ok);
                REQUIRE(downloaded.ok);
                REQUIRE(downloaded.storage_id == repository.records.front().storage_id);
            }
        }
    }
}

SCENARIO("Local media repository rejects oversized media and removes stored references", "[media][repository]")
{
    GIVEN("a configured local media repository")
    {
        auto repository = test_repository();

        WHEN("an oversized upload and a removed media record are requested")
        {
            auto const oversized = merovingian::media::upload_local_media(
                repository, "example.org",
                {"@alice:example.org", "text/plain", "text/plain", "0123456789abcdefg", true});
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "small", true});
            auto const removed =
                merovingian::media::remove_local_media(repository, uploaded.media_id, "retention expired");
            auto const after_remove = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);

            THEN("oversized uploads fail closed and removed bytes are no longer served")
            {
                REQUIRE_FALSE(oversized.ok);
                REQUIRE(oversized.reason == "media upload exceeds size limit");
                REQUIRE(repository.metrics.uploads_rejected == 1U);
                REQUIRE(uploaded.ok);
                REQUIRE(removed.ok);
                // ADR-0636: the row goes with the last reference.
                REQUIRE(repository.blobs.empty());
                REQUIRE(merovingian::media::find_local_media_blob(
                            repository, merovingian::media::make_local_media_storage_id(
                                            uploaded.digest, uploaded.size_bytes)) == nullptr);
                REQUIRE_FALSE(after_remove.ok);
                REQUIRE(after_remove.status == 404U);
            }
        }
    }
}

SCENARIO("Local media repository revives removed storage without duplicate blob identities",
         "[media][repository][med-3]")
{
    GIVEN("a configured local media repository with removed media")
    {
        auto repository = test_repository();

        WHEN("the same bytes are uploaded after their previous record is removed")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "reupload", true});
            auto const removed =
                merovingian::media::remove_local_media(repository, first.media_id, "retention expired");
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "reupload", true});
            auto const downloaded = merovingian::media::resolve_local_media_download(repository, second.media_id);

            THEN("one live blob holds the re-upload and its final removal erases the bytes")
            {
                REQUIRE(first.ok);
                REQUIRE(removed.ok);
                REQUIRE(second.ok);
                REQUIRE_FALSE(second.deduplicated);
                CHECK(repository.blobs.size() == 1U);
                CHECK(repository.blobs.front().ref_count == 1U);
                CHECK(downloaded.ok);
                CHECK(downloaded.storage_id == repository.records.back().storage_id);
                auto const* stored =
                    merovingian::media::find_local_media_blob(repository, repository.records.back().storage_id);
                CHECK(stored != nullptr);
                if (stored != nullptr)
                {
                    CHECK(stored->size_bytes == 8U);
                }
                auto const removed_again =
                    merovingian::media::remove_local_media(repository, second.media_id, "removed again");
                CHECK(removed_again.ok);
                CHECK(repository.blobs.empty());
                CHECK(merovingian::media::find_local_media_blob(repository, repository.records.back().storage_id) ==
                      nullptr);
            }
        }
    }
}

SCENARIO("Remote media fetches fail closed for the MVP", "[media][repository][remote]")
{
    GIVEN("remote media is disabled")
    {
        auto repository = test_repository();

        WHEN("a remote media fetch is requested")
        {
            auto const result = merovingian::media::fetch_remote_media_disabled(
                repository, {"remote.example.org", "media123", "remote.example.org", {"203.0.113.20"}});

            THEN("the fetch is explicitly rejected and counted")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
                REQUIRE(result.reason == "remote media fetch disabled");
                REQUIRE(repository.metrics.remote_fetch_rejections == 1U);
            }
        }
    }
}

SCENARIO("The disabled remote media fetch stub says this server does not fetch remote media",
         "[media][repository][remote]")
{
    GIVEN("remote fetching is enabled in the repository but only the disabled stub is called")
    {
        auto repository = test_repository();
        repository.config.remote_fetch_enabled = true;

        WHEN("a remote media fetch from a public address is requested")
        {
            auto const result = merovingian::media::fetch_remote_media_disabled(
                repository, {"remote.example.org", "media123", "remote.example.org", {"203.0.113.20"}});

            THEN("the refusal names the server as not fetching remote media and counts it")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 501U);
                REQUIRE(result.reason == "remote media fetching is disabled on this server");
                REQUIRE(repository.metrics.remote_fetch_rejections == 1U);
            }
        }
    }
}

SCENARIO("Remote media fetch stores fetched bytes only after policy and processing boundaries pass",
         "[media][repository][remote]")
{
    GIVEN("remote media fetching is enabled with sandboxed processing")
    {
        auto repository = test_repository();
        repository.config.remote_fetch_enabled = true;
        // This scenario is about the scanner/decoder boundary, not the
        // acceptance-policy feature (see the dedicated
        // "Remote fetch acceptance policy" scenario below) — opt into
        // allow_after_scan explicitly rather than relying on the
        // fail-closed quarantine default for remote-fetched media.
        repository.config.remote_fetch_media_policy = merovingian::media::MediaAcceptancePolicy::allow_after_scan;

        WHEN("safe remote content and unsafe decoder work are requested")
        {
            // Real PNG magic bytes are required here: the repository now sniffs the
            // actual content and quarantines uploads whose declared MIME type doesn't
            // match (see media/Security.hpp sniff_mime_type) — a literal "png-bytes"
            // string sniffs as text/plain and would be quarantined, not accepted.
            // Kept to the PNG signature alone (8 bytes) — test_repository() caps
            // max_upload_bytes at 16, and any trailing payload counts against it.
            auto const png_bytes = std::string{"\x89PNG\r\n\x1a\n", 8U};
            auto const fetched =
                merovingian::media::fetch_remote_media(repository,
                                                       {"remote.example.org",
                                                        "media123",
                                                        "remote.example.org",
                                                        {"203.0.113.20"},
                                                        "image/png",
                                                        png_bytes,
                                                        true,
                                                        16U,
                                                        64U,
                                                        1U,
                                                        true},
                                                       merovingian::media::remote_media_cache_now_ms());
            auto const unsafe_decoder =
                merovingian::media::fetch_remote_media(repository,
                                                       {"remote.example.org",
                                                        "media124",
                                                        "remote.example.org",
                                                        {"203.0.113.20"},
                                                        "image/png",
                                                        png_bytes,
                                                        true,
                                                        2048U,
                                                        64U,
                                                        1U,
                                                        false},
                                                       merovingian::media::remote_media_cache_now_ms());

            THEN("accepted remote media is durable-repository ready and unsafe processing fails closed")
            {
                REQUIRE(fetched.ok);
                REQUIRE(fetched.status == 200U);
                REQUIRE(fetched.content_type == "image/png");
                REQUIRE(fetched.bytes == png_bytes);
                REQUIRE(fetched.hash_algorithm == "blake2b");
                REQUIRE_FALSE(fetched.storage_id.empty());
                REQUIRE(repository.records.size() == 1U);
                REQUIRE(repository.blobs.size() == 1U);
                REQUIRE(repository.thumbnails.size() == 1U);
                REQUIRE(repository.metrics.remote_fetches_accepted == 1U);
                REQUIRE(repository.metrics.thumbnails_generated == 1U);
                REQUIRE_FALSE(unsafe_decoder.ok);
                REQUIRE(unsafe_decoder.reason == "decoder is not allowed");
                REQUIRE(repository.metrics.processing_rejections == 1U);
            }
        }
    }
}

namespace
{

[[nodiscard]] auto remote_png_request(std::string media_id, std::string bytes = std::string{"\x89PNG\r\n\x1a\n", 8U})
    -> merovingian::media::RemoteMediaDownloadRequest
{
    return {"remote.example.org",
            std::move(media_id),
            "remote.example.org",
            {"203.0.113.20"},
            "image/png",
            std::move(bytes),
            true,
            16U,
            64U,
            1U,
            true};
}

[[nodiscard]] auto remote_cache_repository(std::uint64_t max_entries, std::uint32_t ttl_seconds)
    -> merovingian::media::LocalMediaRepository
{
    auto repository = test_repository();
    repository.config.remote_fetch_enabled = true;
    repository.config.remote_fetch_media_policy = merovingian::media::MediaAcceptancePolicy::allow_after_scan;
    repository.config.remote_media_cache_max_entries = max_entries;
    repository.config.remote_media_cache_ttl_seconds = ttl_seconds;
    return repository;
}

// What the media service does around its database commit (ADR-0119): admit,
// plan the displacement, then apply it.
[[nodiscard]] auto admit(merovingian::media::LocalMediaRepository& repository,
                         merovingian::media::RemoteMediaDownloadRequest const& request, std::uint64_t now)
    -> merovingian::media::RemoteMediaDownloadResult
{
    auto const result = merovingian::media::fetch_remote_media(repository, request, now);
    if (result.admitted_new_record)
    {
        auto const displaced = merovingian::media::plan_remote_media_admission(
            repository, request.origin_server, request.media_id, result.size_bytes, now);
        merovingian::media::apply_remote_media_admission(repository, request.origin_server, request.media_id,
                                                         result.local_media_id, now, displaced);
    }
    return result;
}

[[nodiscard]] auto cached_media_ids(merovingian::media::LocalMediaRepository const& repository)
    -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    for (auto const& entry : repository.remote_media_cache)
    {
        ids.push_back(entry.media_id);
    }
    return ids;
}

} // namespace

// OUT-4 / ADR-0119: remote media is stored like local media and the cache maps
// a remote (origin, media_id) to that stored copy. The media service looks the
// cache up before the network, so these scenarios drive that lookup and the
// admission's plan/apply steps rather than the network fetch.
SCENARIO("Admitted remote media is found in the cache by origin server and media ID",
         "[media][repository][remote][security][out-4]")
{
    GIVEN("remote media that has been fetched and admitted once")
    {
        auto repository = remote_cache_repository(1024U, 3600U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const admitted = admit(repository, remote_png_request("media123"), t0);
        REQUIRE(admitted.ok);

        WHEN("the same remote mxc:// URI is looked up within the TTL")
        {
            auto const* cached =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "media123", t0 + 1U);

            THEN("the admitted local record is returned, so no network fetch is "
                 "needed")
            {
                REQUIRE(cached != nullptr);
                REQUIRE(cached->media_id == admitted.local_media_id);
            }
        }

        WHEN("a different media ID or a different origin is looked up")
        {
            auto const* other_media =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "other", t0 + 1U);
            auto const* other_origin =
                merovingian::media::find_cached_remote_media(repository, "other.example.org", "media123", t0 + 1U);

            THEN("neither is a hit")
            {
                REQUIRE(other_media == nullptr);
                REQUIRE(other_origin == nullptr);
            }
        }

        WHEN("the same remote media is fetched again before the cache entry was "
             "consulted, as two concurrent "
             "misses would")
        {
            auto const second =
                merovingian::media::fetch_remote_media(repository, remote_png_request("media123"), t0 + 2U);

            THEN("the existing record is reused rather than admitted again")
            {
                REQUIRE(second.ok);
                REQUIRE_FALSE(second.admitted_new_record);
                REQUIRE(second.local_media_id == admitted.local_media_id);
                REQUIRE(repository.records.size() == 1U);
            }
        }
    }
}

SCENARIO("Re-admitting remote media after its TTL displaces the expired copy",
         "[media][repository][remote][security][out-4]")
{
    GIVEN("remote media admitted with a one-second cache TTL")
    {
        auto repository = remote_cache_repository(1024U, 1U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const first = admit(repository, remote_png_request("media123"), t0);
        REQUIRE(first.ok);
        auto const expiry = repository.remote_media_cache.front().expires_at_ms;

        WHEN("it is looked up at its expiry time")
        {
            auto const* cached =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "media123", expiry);

            THEN("it is a miss, but the entry is kept so its stored copy can be "
                 "released")
            {
                REQUIRE(cached == nullptr);
                REQUIRE(repository.remote_media_cache.size() == 1U);
            }

            AND_WHEN("the media is fetched and admitted again")
            {
                auto const second = admit(repository, remote_png_request("media123"), expiry);
                auto const* found = merovingian::media::find_cached_remote_media(repository, "remote.example.org",
                                                                                 "media123", expiry + 1U);

                THEN("the new copy replaces the old one instead of being added beside "
                     "it")
                {
                    REQUIRE(second.ok);
                    REQUIRE(second.admitted_new_record);
                    REQUIRE(repository.remote_media_cache.size() == 1U);
                    REQUIRE(repository.records.size() == 1U);
                    REQUIRE(found != nullptr);
                    REQUIRE(found->media_id == second.local_media_id);
                    REQUIRE(merovingian::media::find_local_media_record(repository, first.local_media_id) == nullptr);
                }
            }
        }
    }
}

SCENARIO("A remote media cache whose entry cap is zero keeps at most one "
         "stored copy",
         "[media][repository][remote][security][out-4]")
{
    GIVEN("remote media fetching enabled with remote_media_cache_max_entries = 0")
    {
        auto repository = remote_cache_repository(0U, 3600U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();

        WHEN("several distinct remote media are admitted")
        {
            auto const a = admit(repository, remote_png_request("mediaA"), t0);
            auto const b = admit(repository, remote_png_request("mediaB"), t0 + 1U);
            auto const c = admit(repository, remote_png_request("mediaC"), t0 + 2U);
            auto const* hit =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "mediaC", t0 + 2U);

            THEN("each admission displaces the last, and nothing is served from the "
                 "cache")
            {
                REQUIRE(a.ok);
                REQUIRE(b.ok);
                REQUIRE(c.ok);
                REQUIRE(repository.remote_media_cache.size() == 1U);
                REQUIRE(repository.records.size() == 1U);
                REQUIRE(hit == nullptr);
            }
        }
    }
}

SCENARIO("A cached remote media record is returned in its moderation state",
         "[media][repository][remote][security][out-4]")
{
    GIVEN("cached remote media that an administrator then removes")
    {
        auto repository = remote_cache_repository(1024U, 3600U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const admitted = admit(repository, remote_png_request("media123"), t0);
        REQUIRE(admitted.ok);
        REQUIRE(merovingian::media::remove_local_media(repository, admitted.local_media_id, "abuse").ok);

        WHEN("it is looked up within its TTL")
        {
            auto const* cached =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "media123", t0 + 1U);

            THEN("the removed record is returned, so the caller refuses it rather "
                 "than fetching it again")
            {
                REQUIRE(cached != nullptr);
                REQUIRE(cached->state == merovingian::media::LocalMediaState::removed);
            }
        }
    }
}

SCENARIO("Remote media cache evicts the least-recently-used entry when it "
         "reaches its cap",
         "[media][repository][remote][security][out-4]")
{
    GIVEN("a remote media cache that holds at most two entries, holding A and "
          "then B")
    {
        auto repository = remote_cache_repository(2U, 3600U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const a = admit(repository, remote_png_request("mediaA"), t0);
        auto const b =
            admit(repository, remote_png_request("mediaB", std::string{"\x89PNG\r\n\x1a\x0a\x01", 9U}), t0 + 1U);
        REQUIRE(a.ok);
        REQUIRE(b.ok);

        WHEN("A is looked up, making B the least recently used, and then C is "
             "admitted")
        {
            auto const* touched =
                merovingian::media::find_cached_remote_media(repository, "remote.example.org", "mediaA", t0 + 2U);
            auto const displaced = merovingian::media::plan_remote_media_admission(repository, "remote.example.org",
                                                                                   "mediaC", 9U, t0 + 3U);
            auto const c =
                admit(repository, remote_png_request("mediaC", std::string{"\x89PNG\r\n\x1a\x0a\x02", 9U}), t0 + 3U);

            THEN("the plan names B, and the cache keeps A and C")
            {
                REQUIRE(touched != nullptr);
                REQUIRE(c.ok);
                REQUIRE(displaced.size() == 1U);
                REQUIRE(displaced.front().media_id == "mediaB");
                auto const ids = cached_media_ids(repository);
                REQUIRE(ids.size() == 2U);
                REQUIRE(std::ranges::find(ids, "mediaA"sv) != ids.end());
                REQUIRE(std::ranges::find(ids, "mediaC"sv) != ids.end());
            }

            THEN("B's stored copy is forgotten, not left behind")
            {
                REQUIRE(merovingian::media::find_local_media_record(repository, b.local_media_id) == nullptr);
                REQUIRE(repository.records.size() == 2U);
            }
        }
    }
}
// Security audit finding: fetch_remote_media_live() fabricated
// scanner_clean=true for every federated fetch, so remote-fetched bytes were
// always treated as scanner-clean regardless of RuntimeMediaConfig's
// acceptance policy. RuntimeMediaConfig::remote_fetch_media_policy defaults
// to quarantine (unlike local_upload_policy's allow-after-scan default)
// specifically because remote media has no accountable local uploader and no
// real scanner verdict is ever produced for it today.
SCENARIO("Remote-fetched media is quarantined by the default acceptance policy even when reported scanner-clean",
         "[media][repository][remote][security][med-2]")
{
    GIVEN("a repository using RuntimeMediaConfig's default acceptance policies")
    {
        auto repository = test_repository();
        repository.config.remote_fetch_enabled = true;
        REQUIRE(repository.config.remote_fetch_media_policy == merovingian::media::MediaAcceptancePolicy::quarantine);
        REQUIRE(repository.config.local_upload_policy == merovingian::media::MediaAcceptancePolicy::allow_after_scan);

        WHEN("a remote fetch reports scanner_clean=true, exactly as fetch_remote_media_live() would if it "
             "fabricated the verdict")
        {
            auto const fetched =
                merovingian::media::fetch_remote_media(repository,
                                                       {
                                                           "remote.example.org",
                                                           "media999",
                                                           "remote.example.org",
                                                           {"203.0.113.20"},
                                                           "image/png",
                                                           std::string{"\x89PNG\r\n\x1a\n", 8U},
                                                           true,
                                                           16U,
                                                           64U,
                                                           1U,
                                                           true
            },
                                                       merovingian::media::remote_media_cache_now_ms());

            THEN("the bytes are still quarantined rather than served, because the acceptance policy overrides it")
            {
                CHECK_FALSE(fetched.ok);
                CHECK(fetched.status == 451U);
                CHECK(fetched.bytes.empty());
                REQUIRE(fetched.quarantined);
                REQUIRE(repository.records.front().state == merovingian::media::LocalMediaState::quarantined);
                CHECK(repository.metrics.remote_fetches_accepted == 0U);
                CHECK(repository.metrics.remote_fetch_rejections == 1U);
            }
        }

        WHEN("a local upload with an identical scanner-clean verdict is made")
        {
            auto request = merovingian::media::LocalMediaUploadRequest{};
            request.owner_user_id = "@alice:example.org";
            request.declared_mime_type = "text/plain";
            request.sniffed_mime_type = "text/plain";
            request.bytes = "hello";
            request.scanner_clean = true;
            auto const uploaded = merovingian::media::upload_local_media(repository, "example.org", request);

            THEN("it is accepted, since local_upload_policy defaults to allow-after-scan, not quarantine")
            {
                REQUIRE(uploaded.ok);
                REQUIRE_FALSE(uploaded.quarantined);
            }
        }
    }
}

SCENARIO("Local media processing rejects decompression bombs before blob storage", "[media][repository]")
{
    GIVEN("a repository with strict decoder limits")
    {
        auto repository = test_repository();

        WHEN("an upload estimates excessive decoded output")
        {
            auto request = merovingian::media::LocalMediaUploadRequest{
                "@alice:example.org", "image/png", "image/png", "png-bytes", true, 2048U, 64U, 1U, true};
            auto const rejected = merovingian::media::upload_local_media(repository, "example.org", request);

            THEN("the upload fails closed and no blob is retained")
            {
                REQUIRE_FALSE(rejected.ok);
                REQUIRE(rejected.status == 413U);
                REQUIRE(rejected.reason == "decoded output exceeds limit");
                REQUIRE(repository.blobs.empty());
                REQUIRE(repository.records.empty());
                REQUIRE(repository.metrics.processing_rejections == 1U);
            }
        }
    }
}

// --- 0.12.5 security audit, finding 8 ----------------------------------------
//
// build_federation_media_download_body() hardcoded "Content-Disposition: inline"
// for every content type, so a peer's clients were told to render whatever we
// served -- an executable, a scripted HTML document -- inline in the media
// origin's context, bypassing the inline-safe allow-list the local download path
// applies. Spec: CS API section "Serving inline content".

SCENARIO("Federation media download derives Content-Disposition from the inline-safe allow-list",
         "[media][repository][federation][security]")
{
    GIVEN("a non-inline-safe content type")
    {
        auto const content_type = std::string{"application/x-msdownload"};

        WHEN("the federation download body is built")
        {
            auto const envelope = merovingian::media::build_federation_media_download_body(content_type, "MZ-bytes");

            THEN("the media part is marked as an attachment, not inline")
            {
                REQUIRE(envelope.body.find("Content-Disposition: attachment") != std::string::npos);
                REQUIRE(envelope.body.find("Content-Disposition: inline") == std::string::npos);
            }
        }
    }

    GIVEN("no declared content type at all")
    {
        WHEN("the federation download body is built")
        {
            auto const envelope = merovingian::media::build_federation_media_download_body({}, "unknown-bytes");

            THEN("it falls back to application/octet-stream and fails closed to attachment")
            {
                REQUIRE(envelope.body.find("Content-Type: application/octet-stream") != std::string::npos);
                REQUIRE(envelope.body.find("Content-Disposition: attachment") != std::string::npos);
            }
        }
    }

    GIVEN("an inline-safe content type carrying a charset parameter")
    {
        WHEN("the federation download body is built")
        {
            auto const envelope =
                merovingian::media::build_federation_media_download_body("text/plain; charset=utf-8", "hello");

            THEN("it is served inline: the parameter must not defeat the allow-list match")
            {
                REQUIRE(envelope.body.find("Content-Disposition: inline") != std::string::npos);
            }
        }
    }

    GIVEN("a type that merely has an inline-safe type as a prefix")
    {
        WHEN("the federation download body is built")
        {
            auto const envelope =
                merovingian::media::build_federation_media_download_body("text/plain-evil", "payload");

            THEN("it is served as an attachment: a prefix must not pass the allow-list")
            {
                REQUIRE(envelope.body.find("Content-Disposition: attachment") != std::string::npos);
            }
        }
    }
}

// Owner decision 2026-10-29: a declared type that is a spelling variant of the
// sniffed type (letter case, or img for image) is not a mismatch, and the file
// is given back under the type the uploader declared.
SCENARIO("Local media repository serves an upload under its declared type when that is a spelling variant",
         "[media][repository][mime-equivalence]")
{
    GIVEN("a repository that allows image/png")
    {
        auto repository = test_repository();

        WHEN("a PNG is declared as img/png")
        {
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "img/png", "image/png", "png", true});
            auto const downloaded = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);

            THEN("it is stored available and served as img/png")
            {
                REQUIRE(uploaded.ok);
                REQUIRE_FALSE(uploaded.quarantined);
                REQUIRE(uploaded.content_type == "img/png");
                REQUIRE(downloaded.ok);
                REQUIRE(downloaded.content_type == "img/png");
            }
        }

        WHEN("a PNG is declared as img/jpeg")
        {
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "img/jpeg", "image/png", "png", true});
            auto const downloaded = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);

            THEN("it is quarantined and never served")
            {
                REQUIRE(uploaded.quarantined);
                REQUIRE_FALSE(downloaded.ok);
                REQUIRE(downloaded.status == 451U);
            }
        }

        WHEN("a PNG is declared as IMAGE/PNG")
        {
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "IMAGE/PNG", "image/png", "png", true});

            THEN("it is stored available")
            {
                REQUIRE(uploaded.ok);
                REQUIRE_FALSE(uploaded.quarantined);
                REQUIRE(uploaded.content_type == "IMAGE/PNG");
            }
        }
    }
}

SCENARIO("Federation media download body names the file the upload was made with",
         "[media][repository][federation][r17]")
{
    GIVEN("an inline-safe type and an upload filename")
    {
        WHEN("the body is built with a plain ASCII filename")
        {
            auto const envelope =
                merovingian::media::build_federation_media_download_body("image/png", "png-bytes", "photo.png");

            THEN("the media part's Content-Disposition carries the filename")
            {
                REQUIRE(envelope.body.find("Content-Disposition: inline; filename=\"photo.png\"\r\n\r\n") !=
                        std::string::npos);
            }
        }

        WHEN("the body is built with a non-ASCII filename")
        {
            auto const envelope =
                merovingian::media::build_federation_media_download_body("image/png", "png-bytes", "\xF0\x9F\x90\x94");

            THEN("the filename is encoded as an RFC 6266 extended value")
            {
                REQUIRE(envelope.body.find("Content-Disposition: inline; filename*=utf-8''%F0%9F%90%94\r\n\r\n") !=
                        std::string::npos);
            }
        }

        WHEN("the body is built with a filename a header could not carry")
        {
            auto const envelope = merovingian::media::build_federation_media_download_body("image/png", "png-bytes",
                                                                                           "evil\r\nX-Injected: 1");

            THEN("the filename is left out rather than cleaned")
            {
                REQUIRE(envelope.body.find("X-Injected") == std::string::npos);
                REQUIRE(envelope.body.find("filename") == std::string::npos);
            }
        }
    }

    GIVEN("a type that is not inline-safe and an upload filename")
    {
        WHEN("the body is built")
        {
            auto const envelope = merovingian::media::build_federation_media_download_body("application/x-msdownload",
                                                                                           "MZ-bytes", "setup.exe");

            THEN("the disposition stays attachment and still names the file")
            {
                REQUIRE(envelope.body.find("Content-Disposition: attachment; filename=\"setup.exe\"\r\n") !=
                        std::string::npos);
            }
        }
    }
}

SCENARIO("Federation media download body is a valid multipart/mixed envelope", "[media][repository][federation]")
{
    GIVEN("a media content type and raw bytes")
    {
        auto const content_type = std::string{"image/png"};
        auto const bytes = std::string{"png-bytes"};

        WHEN("the v1.19 federation download body is built")
        {
            auto const envelope = merovingian::media::build_federation_media_download_body(content_type, bytes);

            THEN("the outer Content-Type is multipart/mixed with a boundary and the body has two parseable parts")
            {
                REQUIRE_FALSE(envelope.body.empty());
                REQUIRE(envelope.content_type.starts_with("multipart/mixed; boundary="));
                auto const boundary_pos = envelope.content_type.find("boundary=");
                REQUIRE(boundary_pos != std::string::npos);
                auto const boundary = envelope.content_type.substr(boundary_pos + 9U);
                REQUIRE_FALSE(boundary.empty());

                auto const expected = std::string{"--"} + boundary + "\r\n" +
                                      "Content-Type: application/json\r\n\r\n{}\r\n" + "--" + boundary +
                                      "\r\nContent-Type: image/png\r\nContent-Disposition: inline\r\n\r\n" + bytes +
                                      "\r\n--" + boundary + "--\r\n";
                REQUIRE(envelope.body == expected);
            }
        }
    }
}

// --- 0.12.5 security audit, finding 19 ---------------------------------------
//
// upload_local_media() pushed every accepted blob into an in-memory vector with
// no cap on total records, total bytes, or per-user quota, and fetch_remote_media
// reused the same path. Upload spam — or a large remote media cache — grew the
// repository until the process was OOM-killed.

SCENARIO("Local media repository refuses uploads past its record cap", "[media][repository][security]")
{
    GIVEN("a repository configured to hold at most two media records")
    {
        auto repository = test_repository();
        repository.config.max_records = 2U;

        WHEN("a third distinct upload is attempted")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "one", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "two", true});
            auto const third = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "three", true});

            THEN("the uploads within the cap succeed and the one past it is refused")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
                REQUIRE_FALSE(third.ok);
                REQUIRE(third.status == 507U);
            }

            THEN("the refused upload stores nothing, so memory stays bounded")
            {
                REQUIRE(repository.records.size() == 2U);
                REQUIRE(repository.blobs.size() == 2U);
            }
        }
    }
}

SCENARIO("Local media repository refuses uploads past its total byte cap", "[media][repository][security]")
{
    GIVEN("a repository configured to hold at most eight bytes of media")
    {
        auto repository = test_repository();
        repository.config.max_total_bytes = 8U;

        WHEN("uploads exceed the total byte budget")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "67890", true});

            THEN("the upload that would cross the budget is refused and nothing is stored for it")
            {
                REQUIRE(first.ok);
                REQUIRE_FALSE(second.ok);
                REQUIRE(second.status == 507U);
                REQUIRE(repository.blobs.size() == 1U);
            }
        }
    }
}

SCENARIO("Local media repository enforces a per-user byte quota", "[media][repository][security]")
{
    GIVEN("a repository with a per-user quota of eight bytes")
    {
        auto repository = test_repository();
        repository.config.max_bytes_per_user = 8U;

        WHEN("one user exceeds the quota and another user uploads within it")
        {
            auto const alice_first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true});
            auto const alice_second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "67890", true});
            auto const bob = merovingian::media::upload_local_media(
                repository, "example.org", {"@bob:example.org", "text/plain", "text/plain", "abcde", true});

            THEN("only the over-quota user is refused; the quota is per user, not global")
            {
                REQUIRE(alice_first.ok);
                REQUIRE_FALSE(alice_second.ok);
                REQUIRE(alice_second.status == 507U);
                REQUIRE(bob.ok);
            }
        }
    }
}

SCENARIO("Deduplicated uploads do not consume repository capacity twice", "[media][repository][security]")
{
    GIVEN("a repository at its byte cap holding one blob")
    {
        auto repository = test_repository();
        repository.config.max_total_bytes = 5U;
        auto const first = merovingian::media::upload_local_media(
            repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true});
        REQUIRE(first.ok);

        WHEN("the identical content is uploaded again")
        {
            auto const duplicate = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true});

            THEN("it is accepted, because deduplication stores no additional bytes")
            {
                REQUIRE(duplicate.ok);
                REQUIRE(duplicate.deduplicated);
                REQUIRE(repository.blobs.size() == 1U);
            }
        }
    }
}

// MED-6 (security-audit-report-2026-09-29.md): media quotas defaulted to
// unlimited. Every blob is held in memory, so the server-wide cap is a memory
// budget and the defaults are sized for a small host (ADR-0113).
SCENARIO("Default media repository capacity limits suit a community server's disk",
         "[media][repository][security][med-6]")
{
    GIVEN("a runtime media config built from the default configuration")
    {
        auto const config = merovingian::media::make_runtime_media_config(merovingian::config::Config{});

        WHEN("the default capacity limits are inspected")
        {
            constexpr auto gib = std::uint64_t{1024U} * 1024U * 1024U;

            THEN("local media is capped at 250 GiB in 1,000,000 records, and 10 GiB per user")
            {
                REQUIRE(config.max_total_bytes == 250U * gib);
                REQUIRE(config.max_bytes_per_user == 10U * gib);
                REQUIRE(config.max_records == 1000000U);
            }

            THEN("cached remote media has its own budget of 25 GiB in 50,000 files")
            {
                REQUIRE(config.remote_media_cache_max_bytes == 25U * gib);
                REQUIRE(config.remote_media_cache_max_entries == 50000U);
            }

            THEN("one upload of the maximum size fits a user's quota, and one remote file fits the remote budget")
            {
                REQUIRE(config.max_upload_bytes > 0U);
                REQUIRE(config.max_bytes_per_user >= config.max_upload_bytes);
                REQUIRE(config.max_total_bytes >= config.max_bytes_per_user);
                REQUIRE(config.remote_media_cache_max_bytes >= config.max_upload_bytes);
            }
        }
    }
}

SCENARIO("A user past the default per-user media quota is refused with 507", "[media][repository][security][med-6]")
{
    GIVEN("a repository with the default limits and a user holding all but four "
          "bytes of the default quota")
    {
        auto repository = merovingian::media::LocalMediaRepository{};
        repository.config = merovingian::media::make_runtime_media_config(merovingian::config::Config{});
        repository.records.push_back(
            merovingian::media::LocalMediaRecord{"held",
                                                 "@alice:example.org",
                                                 "application/octet-stream",
                                                 repository.config.max_bytes_per_user - 4U,
                                                 "sha256",
                                                 "held-digest",
                                                 "held-storage",
                                                 merovingian::media::LocalMediaState::available,
                                                 {},
                                                 false});

        WHEN("that user uploads five more bytes and another user uploads the same "
             "amount")
        {
            auto const alice = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true});
            auto const bob = merovingian::media::upload_local_media(
                repository, "example.org", {"@bob:example.org", "text/plain", "text/plain", "67890", true});

            THEN("only the user past the quota is refused")
            {
                REQUIRE_FALSE(alice.ok);
                REQUIRE(alice.status == 507U);
                REQUIRE(bob.ok);
            }
        }
    }
}

// ADR-0120: cached remote media has its own byte and entry budget and is not
// charged to local quotas, so it can never make a local upload fail.
SCENARIO("Remote media is charged to its own budget, not to local quotas",
         "[media][repository][remote][security][med-6]")
{
    GIVEN("remote fetching enabled with a per-user quota of eight bytes and a local total of eight bytes")
    {
        auto repository = test_repository();
        repository.config.remote_fetch_enabled = true;
        repository.config.remote_fetch_media_policy = merovingian::media::MediaAcceptancePolicy::allow_after_scan;
        repository.config.max_bytes_per_user = 8U;
        repository.config.max_total_bytes = 8U;
        repository.config.remote_media_cache_max_bytes = 1024U;
        auto const fetch = [&repository](std::string media_id, std::string bytes) {
            return merovingian::media::fetch_remote_media(repository,
                                                          {"remote.example.org",
                                                           std::move(media_id),
                                                           "remote.example.org",
                                                           {"203.0.113.20"},
                                                           "image/png",
                                                           std::move(bytes),
                                                           true,
                                                           16U,
                                                           64U,
                                                           1U,
                                                           true},
                                                          merovingian::media::remote_media_cache_now_ms());
        };

        WHEN("one origin serves more than eight bytes of distinct media")
        {
            auto const first = fetch("first", std::string{"\x89PNG\r\n\x1a\n", 8U});
            auto const second = fetch("second", std::string{"\x89PNG\r\n\x1a\x0a\x00", 9U});

            THEN("both are admitted: neither the per-user quota nor the local total applies to remote media")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
            }

            AND_WHEN("a local user then uploads up to the local total")
            {
                auto const local = merovingian::media::upload_local_media(
                    repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});

                THEN("the upload succeeds: cached remote media does not use up local capacity")
                {
                    REQUIRE(local.ok);
                }
            }
        }

        AND_GIVEN("a remote budget of eight bytes")
        {
            repository.config.remote_media_cache_max_bytes = 8U;

            WHEN("a single remote file is larger than the whole remote budget")
            {
                auto const oversized = fetch("big", std::string{"\x89PNG\r\n\x1a\x0a\x00", 9U});

                THEN("it is refused with 507")
                {
                    REQUIRE_FALSE(oversized.ok);
                    REQUIRE(oversized.status == 507U);
                }
            }
        }
    }
}

SCENARIO("Remote media cache evicts least-recently-used files to stay within its byte budget",
         "[media][repository][remote][security][med-6]")
{
    GIVEN("a remote media cache with room for many entries but only sixteen bytes, holding an eight-byte file")
    {
        auto repository = remote_cache_repository(1024U, 3600U);
        repository.config.remote_media_cache_max_bytes = 16U;
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const a = admit(repository, remote_png_request("mediaA"), t0);
        REQUIRE(a.ok);

        WHEN("a nine-byte file is planned for admission")
        {
            auto const displaced =
                merovingian::media::plan_remote_media_admission(repository, "remote.example.org", "mediaB", 9U, t0);

            THEN("the eight-byte file is displaced, because together they would exceed the budget")
            {
                REQUIRE(displaced.size() == 1U);
                REQUIRE(displaced.front().media_id == "mediaA");
            }
        }

        WHEN("a four-byte file is planned for admission")
        {
            auto const displaced =
                merovingian::media::plan_remote_media_admission(repository, "remote.example.org", "mediaB", 4U, t0);

            THEN("nothing is displaced: both fit")
            {
                REQUIRE(displaced.empty());
            }
        }
    }
}

SCENARIO("An explicitly uncapped media repository keeps unbounded behaviour", "[media][repository][security]")
{
    GIVEN("a repository with every capacity limit explicitly set to zero")
    {
        auto repository = test_repository();
        repository.config.max_records = 0U;
        repository.config.max_total_bytes = 0U;
        repository.config.max_bytes_per_user = 0U;

        WHEN("several distinct uploads are made")
        {
            auto accepted = 0U;
            for (auto const* body : {"a1", "a2", "a3", "a4", "a5"})
            {
                if (merovingian::media::upload_local_media(
                        repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", body, true})
                        .ok)
                {
                    ++accepted;
                }
            }

            THEN("all of them are accepted")
            {
                REQUIRE(accepted == 5U);
            }
        }
    }
}

// --- 0.12.13 security audit, M05 --------------------------------------------
//
// Legacy /_matrix/media/v3/download and /thumbnail endpoints are unauthenticated
// and used predictable media IDs. The fix mints 128-bit random, URL-safe media
// IDs and freezes the legacy endpoints for media uploaded after the authenticated
// media upgrade.

[[nodiscard]] auto media_id_is_url_safe_base64(std::string_view media_id) noexcept -> bool
{
    if (media_id.size() != 22U)
    {
        return false;
    }
    for (auto const c : media_id)
    {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return false;
        }
    }
    return true;
}

SCENARIO("Local media repository mints unpredictable, URL-safe media IDs", "[media][repository][security][m05]")
{
    GIVEN("a configured local media repository")
    {
        auto repository = test_repository();

        WHEN("two distinct uploads are made")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "first", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "second", true});

            THEN("each media ID is 22 URL-safe base64 characters and the two are different")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
                REQUIRE(media_id_is_url_safe_base64(first.media_id));
                REQUIRE(media_id_is_url_safe_base64(second.media_id));
                REQUIRE(first.media_id != second.media_id);
            }
        }

        WHEN("the same content is uploaded twice")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});

            THEN("the blob is deduplicated but the media IDs remain distinct")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
                REQUIRE(second.deduplicated);
                REQUIRE(first.media_id != second.media_id);
                REQUIRE(repository.blobs.size() == 1U);
            }
        }
    }
}

SCENARIO("Legacy unauthenticated media endpoints are frozen for new uploads", "[media][repository][security][m05]")
{
    GIVEN("a configured local media repository with a fresh upload")
    {
        auto repository = test_repository();
        auto const uploaded = merovingian::media::upload_local_media(
            repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
        REQUIRE(uploaded.ok);

        WHEN("the authenticated v1 endpoint requests the media")
        {
            auto const authenticated =
                merovingian::media::resolve_local_media_download(repository, uploaded.media_id, false);

            THEN("the bytes are served")
            {
                REQUIRE(authenticated.ok);
                REQUIRE(authenticated.status == 200U);
            }
        }

        WHEN("the legacy unauthenticated v3 endpoint requests the same media")
        {
            auto const legacy = merovingian::media::resolve_local_media_download(repository, uploaded.media_id, true);

            THEN("the endpoint is frozen and returns a 404")
            {
                REQUIRE_FALSE(legacy.ok);
                REQUIRE(legacy.status == 404U);
                REQUIRE(legacy.reason == "media not found");
            }
        }

        WHEN("a pre-upgrade record is explicitly marked visible to legacy endpoints")
        {
            REQUIRE(!repository.records.empty());
            repository.records.front().legacy_endpoint_visible = true;
            auto const legacy = merovingian::media::resolve_local_media_download(repository, uploaded.media_id, true);

            THEN("the legacy endpoint serves it, preserving backward compatibility for old uploads")
            {
                REQUIRE(legacy.ok);
                REQUIRE(legacy.status == 200U);
            }
        }
    }
}

// ADR-0119: bytes are read with the runtime mutex released, so moderation can
// land between resolving a download and serving it. The re-check must refuse.
SCENARIO("Media resolved for download is refused if moderation lands before it is served",
         "[media][repository][media-on-demand]")
{
    GIVEN("an uploaded file resolved for download")
    {
        auto repository = test_repository();
        auto const uploaded = merovingian::media::upload_local_media(
            repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
        REQUIRE(uploaded.ok);
        auto const target = merovingian::media::resolve_local_media_download(repository, uploaded.media_id);
        REQUIRE(target.ok);

        WHEN("nothing changes before it is served")
        {
            THEN("it may still be served")
            {
                REQUIRE(
                    merovingian::media::local_media_still_servable(repository, uploaded.media_id, target.storage_id));
            }
        }

        WHEN("it is quarantined before it is served")
        {
            REQUIRE(merovingian::media::quarantine_local_media(repository, uploaded.media_id, "reported").ok);

            THEN("it may no longer be served")
            {
                REQUIRE_FALSE(
                    merovingian::media::local_media_still_servable(repository, uploaded.media_id, target.storage_id));
            }
        }

        WHEN("it is removed before it is served")
        {
            REQUIRE(merovingian::media::remove_local_media(repository, uploaded.media_id, "abuse").ok);

            THEN("it may no longer be served")
            {
                REQUIRE_FALSE(
                    merovingian::media::local_media_still_servable(repository, uploaded.media_id, target.storage_id));
            }
        }

        WHEN("it was resolved for the authenticated endpoint and is checked for the legacy one")
        {
            THEN("the legacy freeze still applies")
            {
                REQUIRE_FALSE(merovingian::media::local_media_still_servable(repository, uploaded.media_id,
                                                                             target.storage_id, true));
            }
        }
    }
}

// Security audit run-1 (med01.remote-media-owner-sentinel-localpart-collision): remote media is
// kept out of local quotas (ADR-0120), and that used to be decided by the owner string starting
// with "@remote-media:". A local account named "remote-media" produced exactly that prefix, so its
// uploads escaped max_total_size and max_records. Whether a record came from a remote fetch is now
// part of the record, set where it is created and never read back from the owner string.
SCENARIO("A local account whose owner string looks like the remote-media owner is still charged to local quotas",
         "[media][repository][remote][security][med01]")
{
    GIVEN("a repository that holds at most one local record")
    {
        auto repository = test_repository();
        repository.config.max_records = 1U;

        WHEN("the local user @remote-media:example.org uploads two files")
        {
            auto const first = merovingian::media::upload_local_media(
                repository, "example.org", {"@remote-media:example.org", "text/plain", "text/plain", "one", true});
            auto const second = merovingian::media::upload_local_media(
                repository, "example.org", {"@remote-media:example.org", "text/plain", "text/plain", "two", true});

            THEN("the first is a local record and the second is refused at the local record cap")
            {
                REQUIRE(first.ok);
                REQUIRE_FALSE(repository.records.front().from_remote_fetch);
                REQUIRE_FALSE(second.ok);
            }
        }
    }

    GIVEN("persisted owner strings, as hydration reads them back")
    {
        WHEN("they are classified for a server named example.org")
        {
            THEN("only the remote-media owner of another server is the remote cache")
            {
                REQUIRE(merovingian::media::is_remote_cache_owner("@remote-media:peer.example.org", "example.org"));
                REQUIRE_FALSE(merovingian::media::is_remote_cache_owner("@remote-media:example.org", "example.org"));
                REQUIRE_FALSE(merovingian::media::is_remote_cache_owner("@alice:example.org", "example.org"));
                REQUIRE_FALSE(merovingian::media::is_remote_cache_owner("@remote-media:", "example.org"));
            }
        }
    }
}

// ADR-0212: reservations made by POST /_matrix/media/v1/create.
SCENARIO("Pending upload reservations are bounded per user and server-wide", "[media][repository][async-upload]")
{
    GIVEN("a repository allowing two pending uploads per user and three in all")
    {
        auto repository = test_repository();
        repository.config.max_pending_uploads_per_user = 2U;
        repository.config.max_pending_uploads = 3U;
        repository.config.pending_upload_ttl_ms = 1000U;
        auto const reserve = [&repository](std::string const& user, std::uint64_t now) {
            auto plan = merovingian::media::plan_pending_media_upload(repository, user, now);
            if (plan.ok)
            {
                merovingian::media::apply_pending_media_upload(repository, plan);
            }
            return plan;
        };

        WHEN("users reserve past the caps")
        {
            auto const alice_first = reserve("@alice:example.org", 10U);
            auto const alice_second = reserve("@alice:example.org", 10U);
            auto const alice_third = reserve("@alice:example.org", 10U);
            auto const bob_first = reserve("@bob:example.org", 10U);
            auto const carol_first = reserve("@carol:example.org", 10U);

            THEN("the per-user and server caps refuse with 429 and reserve nothing")
            {
                REQUIRE(alice_first.ok);
                REQUIRE(alice_second.ok);
                REQUIRE_FALSE(alice_third.ok);
                REQUIRE(alice_third.status == 429U);
                REQUIRE(bob_first.ok);
                REQUIRE_FALSE(carol_first.ok);
                REQUIRE(carol_first.status == 429U);
                REQUIRE(repository.pending_uploads.size() == 3U);
            }

            THEN("each reservation expires one TTL after it was made")
            {
                REQUIRE(alice_first.reservation.expires_at_ms == 1010U);
                REQUIRE(merovingian::media::find_pending_media_upload(repository, alice_first.reservation.media_id,
                                                                      1009U) != nullptr);
                REQUIRE(merovingian::media::find_pending_media_upload(repository, alice_first.reservation.media_id,
                                                                      1010U) == nullptr);
            }

            AND_WHEN("the reservations expire and alice reserves again")
            {
                auto const later = reserve("@alice:example.org", 5000U);

                THEN("the expired reservations are listed for deletion and no longer count")
                {
                    REQUIRE(later.ok);
                    REQUIRE(later.expired_media_ids.size() == 3U);
                    REQUIRE(repository.pending_uploads.size() == 1U);
                }
            }
        }
    }
}

SCENARIO("Content for a reservation is admitted only from its creator, once", "[media][repository][async-upload]")
{
    GIVEN("alice's reservation")
    {
        auto repository = test_repository();
        auto plan = merovingian::media::plan_pending_media_upload(repository, "@alice:example.org", 10U);
        REQUIRE(plan.ok);
        merovingian::media::apply_pending_media_upload(repository, plan);
        auto const media_id = plan.reservation.media_id;

        THEN("alice is admitted, bob is forbidden, and an unknown or expired ID is not found")
        {
            using merovingian::media::PendingUploadAdmission;
            REQUIRE(merovingian::media::admit_pending_media_upload(repository, media_id, "@alice:example.org", 20U) ==
                    PendingUploadAdmission::accepted);
            REQUIRE(merovingian::media::admit_pending_media_upload(repository, media_id, "@bob:example.org", 20U) ==
                    PendingUploadAdmission::forbidden);
            REQUIRE(merovingian::media::admit_pending_media_upload(repository, "unknownMediaId", "@alice:example.org",
                                                                   20U) == PendingUploadAdmission::not_found);
            REQUIRE(merovingian::media::admit_pending_media_upload(repository, media_id, "@alice:example.org",
                                                                   plan.reservation.expires_at_ms) ==
                    PendingUploadAdmission::not_found);
        }

        WHEN("alice's content is stored under the reserved ID")
        {
            auto request = merovingian::media::LocalMediaUploadRequest{"@alice:example.org", "text/plain", "text/plain",
                                                                       "hello", true};
            request.media_id = media_id;
            auto const stored = merovingian::media::upload_local_media(repository, "example.org", request);
            merovingian::media::complete_pending_media_upload(repository, media_id);

            THEN("the record has the reserved ID and a second upload to it is refused")
            {
                REQUIRE(stored.ok);
                REQUIRE(stored.media_id == media_id);
                REQUIRE(stored.content_uri == "mxc://example.org/" + media_id);
                REQUIRE(
                    merovingian::media::admit_pending_media_upload(repository, media_id, "@alice:example.org", 20U) ==
                    merovingian::media::PendingUploadAdmission::already_uploaded);
                REQUIRE(merovingian::media::admit_pending_media_upload(repository, media_id, "@bob:example.org", 20U) ==
                        merovingian::media::PendingUploadAdmission::forbidden);
                auto const again = merovingian::media::upload_local_media(repository, "example.org", request);
                REQUIRE_FALSE(again.ok);
                REQUIRE(again.status == 409U);
            }
        }
    }
}

// F-46 (security audit run-2), ADR-0340: the local record cap is one budget for
// the whole server, so a single account that filled it denied every other
// account. Each owner has a share of records too.
namespace
{

[[nodiscard]] auto upload_as(merovingian::media::LocalMediaRepository& repository, std::string owner, std::string bytes)
    -> merovingian::media::LocalMediaUploadResult
{
    return merovingian::media::upload_local_media(
        repository, "example.org", {std::move(owner), "text/plain", "text/plain", std::move(bytes), true});
}

} // namespace

SCENARIO("One user cannot use up the local media record cap for everyone else",
         "[media][repository][security][f-46][record-share]")
{
    GIVEN("a repository that allows each user two records out of ten")
    {
        auto repository = test_repository();
        repository.config.max_records = 10U;
        repository.config.max_records_per_user = 2U;

        WHEN("one user uploads three distinct files and a second user uploads one")
        {
            auto const first = upload_as(repository, "@alice:example.org", "one");
            auto const second = upload_as(repository, "@alice:example.org", "two");
            auto const third = upload_as(repository, "@alice:example.org", "three");
            auto const bob = upload_as(repository, "@bob:example.org", "four");

            THEN("the first user is refused at their share and the second user is unaffected")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
                REQUIRE_FALSE(third.ok);
                REQUIRE(third.status == 507U);
                REQUIRE(bob.ok);
                REQUIRE(repository.records.size() == 3U);
            }
        }

        WHEN("one user uploads the same bytes again after reaching their share")
        {
            auto const first = upload_as(repository, "@alice:example.org", "same");
            auto const second = upload_as(repository, "@alice:example.org", "same");
            auto const duplicate = upload_as(repository, "@alice:example.org", "same");

            THEN("the deduplicated upload is charged a record like any other and is refused")
            {
                REQUIRE(first.ok);
                REQUIRE(second.ok);
                REQUIRE(second.deduplicated);
                REQUIRE_FALSE(duplicate.ok);
                REQUIRE(duplicate.status == 507U);
                REQUIRE(repository.blobs.size() == 1U);
            }
        }
    }

    GIVEN("a repository whose per-user share is zero")
    {
        auto repository = test_repository();
        repository.config.max_records = 100U;
        repository.config.max_records_per_user = 0U;

        WHEN("one user uploads many files")
        {
            auto all_ok = true;
            for (auto const* bytes : {"a", "b", "c", "d", "e"})
            {
                all_ok = upload_as(repository, "@alice:example.org", bytes).ok && all_ok;
            }

            THEN("only the server-wide cap applies")
            {
                REQUIRE(all_ok);
            }
        }
    }
}

SCENARIO("A removed or rolled-back record gives its slot back to its owner",
         "[media][repository][security][f-46][record-share]")
{
    GIVEN("a user who has used their whole share of two records")
    {
        auto repository = test_repository();
        repository.config.max_records = 10U;
        repository.config.max_records_per_user = 2U;
        auto const first = upload_as(repository, "@alice:example.org", "one");
        auto const second = upload_as(repository, "@alice:example.org", "two");
        REQUIRE(first.ok);
        REQUIRE(second.ok);
        REQUIRE_FALSE(upload_as(repository, "@alice:example.org", "three").ok);

        WHEN("an administrator removes one of their files")
        {
            auto const removed = merovingian::media::remove_local_media(repository, first.media_id, "abuse");
            auto const again = upload_as(repository, "@alice:example.org", "three");
            auto const over = upload_as(repository, "@alice:example.org", "four");

            THEN("they can upload exactly one more file")
            {
                REQUIRE(removed.ok);
                REQUIRE(again.ok);
                REQUIRE_FALSE(over.ok);
            }

            THEN("the removed record still counts against the server-wide cap, which bounds memory")
            {
                REQUIRE(repository.records.size() == 3U);
            }
        }

        WHEN("an upload of theirs is rolled back")
        {
            REQUIRE(merovingian::media::rollback_local_media_upload(repository, second.media_id));
            auto const again = upload_as(repository, "@alice:example.org", "three");

            THEN("the slot is free again")
            {
                REQUIRE(again.ok);
            }
        }
    }
}

SCENARIO("The record share is rebuilt from persisted records on start-up",
         "[media][repository][security][f-46][record-share]")
{
    GIVEN("a repository restored with two live and one removed record of one user")
    {
        auto repository = test_repository();
        repository.config.max_records = 10U;
        repository.config.max_records_per_user = 2U;
        auto records = std::vector<merovingian::media::LocalMediaRecord>{};
        for (auto const* id : {"live1", "live2", "gone1"})
        {
            auto record = merovingian::media::LocalMediaRecord{};
            record.media_id = id;
            record.owner_user_id = "@alice:example.org";
            record.size_bytes = 1U;
            record.storage_id = std::string{"blob-"} + id;
            record.state = std::string_view{id} == "gone1" ? merovingian::media::LocalMediaState::removed
                                                           : merovingian::media::LocalMediaState::available;
            records.push_back(std::move(record));
        }
        merovingian::media::restore_local_media_repository(repository, std::move(records), {});

        WHEN("that user and another user each upload")
        {
            auto const alice = upload_as(repository, "@alice:example.org", "new");
            auto const bob = upload_as(repository, "@bob:example.org", "new");

            THEN("the restored live records count, the removed one does not, and the other user is unaffected")
            {
                REQUIRE_FALSE(alice.ok);
                REQUIRE(alice.status == 507U);
                REQUIRE(bob.ok);
            }
        }
    }
}

SCENARIO("Cached remote media does not count against any user's record share",
         "[media][repository][security][f-46][record-share][remote]")
{
    GIVEN("a repository that allows one record per user and holds three cached remote files")
    {
        auto repository = remote_cache_repository(100U, 3600U);
        repository.config.max_records = 100U;
        repository.config.max_records_per_user = 1U;
        for (auto const* id : {"r1", "r2", "r3"})
        {
            REQUIRE(admit(repository, remote_png_request(id, std::string{"\x89PNG\r\n\x1a\n", 8U} + id), 1000U).ok);
        }
        REQUIRE(repository.records.size() == 3U);

        WHEN("a local account named like the remote cache owner uploads, and so does an ordinary user")
        {
            auto const imitator = upload_as(repository, "@remote-media:remote.example.org", "mine");
            auto const second = upload_as(repository, "@remote-media:remote.example.org", "mine too");
            auto const alice = upload_as(repository, "@alice:example.org", "hers");

            THEN("the imitator is charged only for its own local record")
            {
                REQUIRE(imitator.ok);
                REQUIRE_FALSE(second.ok);
                REQUIRE(alice.ok);
            }
        }
    }
}

SCENARIO("The default per-user record share is well below the server-wide cap",
         "[media][repository][security][f-46][record-share]")
{
    GIVEN("a runtime media config built from the default configuration")
    {
        auto const config = merovingian::media::make_runtime_media_config(merovingian::config::Config{});

        WHEN("the record limits are inspected")
        {
            THEN("one user's share is a small fraction of the whole")
            {
                REQUIRE(config.max_records_per_user > 0U);
                REQUIRE(config.max_records_per_user * 10U <= config.max_records);
            }
        }
    }
}

// F-47 (security audit run-2), ADR-0341: planning an admission sized every cache
// entry by scanning the whole record list, under the runtime lock. An entry now
// carries its own size, and an expired entry is dropped instead of holding the
// cap.
SCENARIO("A cache entry carries the size of the file it points at", "[media][repository][remote][security][f-47]")
{
    GIVEN("a remote media cache holding one eight-byte file")
    {
        auto repository = remote_cache_repository(10U, 3600U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        auto const a = admit(repository, remote_png_request("mediaA"), t0);
        REQUIRE(a.ok);

        WHEN("the entry is read, and again after the cache is restored from its persisted form")
        {
            auto const admitted_size = repository.remote_media_cache.front().size_bytes;
            auto persisted = repository.remote_media_cache;
            for (auto& entry : persisted)
            {
                entry.size_bytes = 0U;
            }
            merovingian::media::restore_remote_media_cache(repository, std::move(persisted));

            THEN("both carry the record's size")
            {
                REQUIRE(admitted_size == 8U);
                REQUIRE(repository.remote_media_cache.size() == 1U);
                REQUIRE(repository.remote_media_cache.front().size_bytes == 8U);
            }
        }
    }
}

SCENARIO("Planning an admission sizes cache entries from the entries themselves",
         "[media][repository][remote][security][f-47]")
{
    GIVEN("a cache of two entries that name no stored record, each declaring twelve bytes, and a sixteen-byte budget")
    {
        auto repository = remote_cache_repository(10U, 3600U);
        repository.config.remote_media_cache_max_bytes = 16U;
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        repository.remote_media_cache.push_back(
            {"remote.example.org", "old", "no-such-record-1", t0 + 100000U, t0, 12U});
        repository.remote_media_cache.push_back(
            {"remote.example.org", "newer", "no-such-record-2", t0 + 100000U, t0 + 1U, 12U});

        WHEN("a four-byte file is planned for admission")
        {
            auto const displaced = merovingian::media::plan_remote_media_admission(repository, "remote.example.org",
                                                                                   "incoming", 4U, t0 + 2U);

            THEN("the least recently used entry goes, so the budget is met without looking at any record")
            {
                REQUIRE(displaced.size() == 1U);
                REQUIRE(displaced.front().media_id == "old");
            }
        }
    }
}

SCENARIO("An expired cache entry is dropped by the next admission instead of holding the cap",
         "[media][repository][remote][security][f-47]")
{
    GIVEN("a cache of three entries that have all passed their lifetime")
    {
        auto repository = remote_cache_repository(10U, 1U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        for (auto const* id : {"mediaA", "mediaB", "mediaC"})
        {
            REQUIRE(admit(repository, remote_png_request(id, std::string{"\x89PNG\r\n\x1a\n", 8U} + id), t0).ok);
        }
        REQUIRE(repository.remote_media_cache.size() == 3U);
        auto const later = t0 + 5000U;

        WHEN("a new file is admitted although the cache has room")
        {
            auto const d =
                admit(repository, remote_png_request("mediaD", std::string{"\x89PNG\r\n\x1a\nD", 9U}), later);

            THEN("only the new entry remains and the expired files are forgotten")
            {
                REQUIRE(d.ok);
                REQUIRE(cached_media_ids(repository) == std::vector<std::string>{"mediaD"});
                REQUIRE(repository.records.size() == 1U);
            }
        }
    }

    GIVEN("a cache with one live entry and one expired entry")
    {
        auto repository = remote_cache_repository(10U, 100U);
        auto const t0 = merovingian::media::remote_media_cache_now_ms();
        REQUIRE(admit(repository, remote_png_request("mediaA"), t0).ok);
        REQUIRE(admit(repository, remote_png_request("mediaB", std::string{"\x89PNG\r\n\x1a\nB", 9U}), t0 + 10U).ok);
        repository.remote_media_cache.front().expires_at_ms = t0 + 1U;

        WHEN("a third file is planned for admission")
        {
            auto const displaced = merovingian::media::plan_remote_media_admission(repository, "remote.example.org",
                                                                                   "mediaC", 9U, t0 + 20U);

            THEN("the plan names the expired entry and leaves the live one")
            {
                REQUIRE(displaced.size() == 1U);
                REQUIRE(displaced.front().media_id == "mediaA");
            }
        }
    }
}

// C42 (ADR-0689): the per-user byte quota is charged for a deduplicated upload too, so a user at their quota cannot
// tell whether other users already hold the bytes they upload.
SCENARIO("A user at their byte quota is refused alike for bytes held by others and bytes not held",
         "[media][repository][security][c42]")
{
    GIVEN("a repository with a five byte quota per user, where alice holds a file and bob has filled his quota")
    {
        auto repository = test_repository();
        repository.config.max_bytes_per_user = 5U;
        REQUIRE(merovingian::media::upload_local_media(
                    repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "12345", true})
                    .ok);
        REQUIRE(merovingian::media::upload_local_media(repository, "example.org",
                                                       {"@bob:example.org", "text/plain", "text/plain", "abcde", true})
                    .ok);

        WHEN("bob uploads alice's bytes and then bytes nobody holds")
        {
            auto const held = merovingian::media::upload_local_media(
                repository, "example.org", {"@bob:example.org", "text/plain", "text/plain", "12345", true});
            auto const unheld = merovingian::media::upload_local_media(
                repository, "example.org", {"@bob:example.org", "text/plain", "text/plain", "zzzzz", true});

            THEN("both are refused with the same status and reason")
            {
                REQUIRE_FALSE(held.ok);
                REQUIRE_FALSE(unheld.ok);
                REQUIRE(held.status == 507U);
                REQUIRE(held.status == unheld.status);
                REQUIRE(held.reason == unheld.reason);
            }
        }

        WHEN("a user under their quota uploads alice's bytes")
        {
            auto const carol = merovingian::media::upload_local_media(
                repository, "example.org", {"@carol:example.org", "text/plain", "text/plain", "12345", true});

            THEN("it deduplicates onto the held blob and is admitted")
            {
                REQUIRE(carol.ok);
                REQUIRE(carol.deduplicated);
            }
        }
    }
}

SCENARIO("The media repository takes a media ID of at most 255 bytes", "[media][repository][security][boundary]")
{
    GIVEN("a repository and media IDs of 255 and 256 bytes")
    {
        auto repository = test_repository();
        auto const longest = std::string(255U, 'a');
        auto const too_long = std::string(256U, 'a');

        WHEN("each is downloaded")
        {
            auto const known_shape = merovingian::media::resolve_local_media_download(repository, longest);
            auto const refused = merovingian::media::resolve_local_media_download(repository, too_long);

            THEN("255 bytes are looked up, and 256 are an invalid media ID (ADR-0940)")
            {
                REQUIRE(known_shape.status == 404U);
                REQUIRE(refused.status == 400U);
                REQUIRE(refused.reason == "invalid media id");
            }
        }

        WHEN("an administrator acts on a stored item under 256 bytes")
        {
            auto const uploaded = merovingian::media::upload_local_media(
                repository, "example.org", {"@alice:example.org", "text/plain", "text/plain", "hello", true});
            REQUIRE(uploaded.ok);
            auto record = repository.records.front();
            record.media_id = too_long;
            repository.records.push_back(record);
            auto const quarantined = merovingian::media::quarantine_local_media(repository, too_long, "abuse");
            auto const released = merovingian::media::release_local_media(repository, too_long);
            auto const removed = merovingian::media::remove_local_media(repository, too_long, "abuse");

            THEN("it can be quarantined, released and removed (ADR-0940)")
            {
                REQUIRE(quarantined.status == 200U);
                REQUIRE(released.status == 200U);
                REQUIRE(removed.status == 200U);
            }
        }

        WHEN("a stored reservation under 256 bytes is loaded at start-up")
        {
            merovingian::media::restore_pending_media_uploads(repository,
                                                              {
                                                                  {too_long, "@alice:example.org", 1U, 1000U}
            });

            THEN("it is loaded as before, so that it is still swept when it expires")
            {
                REQUIRE(repository.pending_uploads.contains(too_long));
            }
        }
    }
}
