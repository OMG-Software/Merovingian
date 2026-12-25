// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/InboundRequest.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseResult.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/core/BoundedParallel.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/crypto/Ed25519Provider.hpp"
#include "merovingian/crypto/Ed25519PublicKey.hpp"
#include "merovingian/crypto/Ed25519SecretKeyHandle.hpp"
#include "merovingian/crypto/Ed25519Signature.hpp"
#include "merovingian/crypto/SignatureResult.hpp"
#include "merovingian/crypto/VerificationResult.hpp"
#include "merovingian/crypto/Ed25519.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/Event.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/federation/AuthorisingSignatureKey.hpp"
#include "merovingian/federation/BadSignatureBucket.hpp"
#include "merovingian/federation/FederationAcceptedTransaction.hpp"
#include "merovingian/federation/FederationDecision.hpp"
#include "merovingian/federation/FederationKeyRecord.hpp"
#include "merovingian/federation/FederationPdu.hpp"
#include "merovingian/federation/FederationQueryPolicy.hpp"
#include "merovingian/federation/FederationRateLimitBucket.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationResponse.hpp"
#include "merovingian/federation/FederationRoute.hpp"
#include "merovingian/federation/FederationRouteMatch.hpp"
#include "merovingian/federation/FederationRuntimeState.hpp"
#include "merovingian/federation/FederationSigningKey.hpp"
#include "merovingian/federation/FederationThumbnailQuery.hpp"
#include "merovingian/federation/FederationTransaction.hpp"
#include "merovingian/federation/InboundSignatureVerification.hpp"
#include "merovingian/federation/KeyQuery.hpp"
#include "merovingian/federation/KeyResolutionAskers.hpp"
#include "merovingian/federation/KeyResolutionBucket.hpp"
#include "merovingian/federation/KeyResolutionFailure.hpp"
#include "merovingian/federation/MembershipEventTemplate.hpp"
#include "merovingian/federation/PublicRoomsRefusal.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/federation/VerificationKeyResolution.hpp"
#include "merovingian/federation/VerifiedFederationIdentity.hpp"
#include "merovingian/federation/XMatrixCredentials.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/federation/InboundRequestProviders.hpp"
#include "merovingian/federation/InviteRoomState.hpp"
#include "merovingian/federation/KeyLookupCause.hpp"
#include "merovingian/federation/MembershipEndpoints.hpp"
#include "merovingian/federation/PublicRooms.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/federation/Transactions.hpp"
#include "merovingian/federation/WorkerRelayBinding.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/media/LocalMediaDownloadResult.hpp"
#include "merovingian/media/LocalMediaRepository.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/observability/BoundedText.hpp"
#include "merovingian/observability/Observability.hpp"
#include "merovingian/rooms/EventIdFormat.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::federation
{
namespace
{

    class FederationEd25519Verifier final : public crypto::Ed25519Provider
    {
    public:
        [[nodiscard]] auto sign(crypto::Ed25519SecretKeyHandle const&, std::string_view)
            -> crypto::SignatureResult override
        {
            return {{}, "federation verifier does not sign"};
        }

        [[nodiscard]] auto verify(crypto::Ed25519PublicKey const& public_key, std::string_view message,
                                  crypto::Ed25519Signature const& signature) -> crypto::VerificationResult override
        {
            return crypto::ed25519_verify(public_key, message, signature);
        }
    };

    // RFC 9110 §5.6.2 tchar: the characters allowed in an unquoted `token`.
    // The X-Matrix Authorization header lets a sender leave a token-shaped
    // parameter value unquoted, so the parser needs the same character set the
    // sender used to decide whether quoting was required.
    [[nodiscard]] auto is_rfc9110_tchar(char ch) noexcept -> bool
    {
        auto constexpr punctuation = std::string_view{"!#$%&'*+-.^_`|~"};
        auto const unsigned_ch = static_cast<unsigned char>(ch);
        return std::isalnum(unsigned_ch) != 0 || punctuation.find(ch) != std::string_view::npos;
    }

    // Bounds FederationRuntimeState::accepted_transactions (#416). Sized well
    // above any plausible legitimate transaction volume between dedup entries
    // aging out; a sustained flood of distinct transaction ids evicts the
    // oldest entries instead of growing memory without bound.

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("federation", event, fields, severity);
    }

    // The answer to a request this server has no memory for now is 503, so that the sender tries again (ADR-0910).
    constexpr auto memory_unavailable_reason =
        std::string_view{"the server is busy with other large requests; try again later"};

    struct FederationRequestPayload final
    {
        std::string text{};
        canonicaljson::ParseError error{canonicaljson::ParseError::none};
    };

    // Builds the Matrix canonical-JSON object signed for an X-Matrix request:
    // {content?, destination, method, origin, uri}. `content` is the request
    // body parsed as JSON and is omitted entirely for a body-less request.
    // An error is the reason why the body gives no such object. memory_unavailable
    // is this server's own shortage, so the caller must not blame the request.
    [[nodiscard]] auto federation_request_payload(std::string_view origin, std::string_view destination,
                                                  std::string_view method, std::string_view uri, std::string_view body)
        -> FederationRequestPayload
    {
        // The numbers go back as they came: authentication is about the bytes that were signed, and whether
        // this server can handle a number in them is decided later, PDU by PDU (ADR-0398).
        //
        // `parsed` is declared before `object`, which takes its tree, and so gives the tree's memory back after the
        // tree is gone (ADR-0910).
        auto parsed = body.empty() ? canonicaljson::ParseResult{} : canonicaljson::parse_preserving_numbers(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return {{}, parsed.error};
        }
        auto object = canonicaljson::Object{};
        if (!body.empty())
        {
            object.push_back(canonicaljson::make_member("content", std::move(parsed.value)));
        }
        object.push_back(canonicaljson::make_member("destination", canonicaljson::Value{std::string{destination}}));
        object.push_back(canonicaljson::make_member("method", canonicaljson::Value{std::string{method}}));
        object.push_back(canonicaljson::make_member("origin", canonicaljson::Value{std::string{origin}}));
        object.push_back(canonicaljson::make_member("uri", canonicaljson::Value{std::string{uri}}));
        auto serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(object)});
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return {{}, canonicaljson::ParseError::invalid_string};
        }
        return {std::move(serialized.output), canonicaljson::ParseError::none};
    }

    [[nodiscard]] auto split_fields(std::string_view input, char separator) -> std::vector<std::string>
    {
        auto fields = std::vector<std::string>{};
        while (!input.empty())
        {
            auto const position = input.find(separator);
            auto const field = input.substr(0U, position);
            fields.emplace_back(field);
            if (position == std::string_view::npos)
            {
                break;
            }
            input = input.substr(position + 1U);
        }
        return fields;
    }

    [[nodiscard]] auto find_remote(FederationRuntimeState& runtime, std::string_view server_name)
        -> FederationRemoteRuntime*
    {
        auto const iterator =
            std::ranges::find_if(runtime.remotes, [server_name](FederationRemoteRuntime const& remote) {
                return remote.server_name == server_name;
            });
        return iterator == runtime.remotes.end() ? nullptr : &(*iterator);
    }

    [[nodiscard]] auto find_remote(FederationRuntimeState const& runtime, std::string_view server_name)
        -> FederationRemoteRuntime const*
    {
        auto const iterator =
            std::ranges::find_if(runtime.remotes, [server_name](FederationRemoteRuntime const& remote) {
                return remote.server_name == server_name;
            });
        return iterator == runtime.remotes.end() ? nullptr : &(*iterator);
    }

    // The federation state mutex is not recursive (ADR-0518): a function that holds this guard must
    // not call another function that takes it. Add a helper that expects the guard to be held instead.
    [[nodiscard]] auto federation_guard(FederationRuntimeState const& runtime) -> std::unique_lock<std::mutex>
    {
        return runtime.mutex.acquire();
    }

    // The kept answer of a completed transaction, if any. The caller must hold `federation_guard`: the
    // mutex is not recursive (ADR-0518), so this must not take it again.
    [[nodiscard]] auto completed_answer_with_guard_held(FederationRuntimeState const& runtime, std::string_view origin,
                                                        std::string_view transaction_id) -> std::optional<std::string>
    {
        auto const entry = std::ranges::find_if(
            runtime.accepted_transactions, [origin, transaction_id](FederationAcceptedTransaction const& accepted) {
                return accepted.origin == origin && accepted.transaction_id == transaction_id;
            });
        if (entry == runtime.accepted_transactions.end())
        {
            return std::nullopt;
        }
        return entry->response_body;
    }

    [[nodiscard]] auto remote_snapshot(FederationRuntimeState const& runtime, std::string_view server_name)
        -> std::optional<FederationRemoteRuntime>
    {
        auto guard = federation_guard(runtime);
        auto const* remote = find_remote(runtime, server_name);
        return remote == nullptr ? std::nullopt : std::optional<FederationRemoteRuntime>{*remote};
    }

    auto persist_remote_trust(FederationRuntimeState& runtime, FederationRemoteRuntime const& remote) -> void
    {
        auto guard = federation_guard(runtime);
        auto* existing = find_remote(runtime, remote.server_name);
        if (existing != nullptr)
        {
            existing->trust = remote.trust;
        }
    }

    auto persist_remote_signing_key(FederationRuntimeState& runtime, FederationRemoteRuntime const& remote) -> void
    {
        auto guard = federation_guard(runtime);
        auto* existing = find_remote(runtime, remote.server_name);
        if (existing != nullptr)
        {
            existing->signing_key = remote.signing_key;
        }
    }

    [[nodiscard]] auto make_decision(bool accepted, std::uint16_t status, std::string reason) -> FederationDecision
    {
        return {accepted, status, std::move(reason)};
    }

    // Appendices, "Room IDs" and "Event IDs": `!opaque_id` / `$opaque_id`, valid non-surrogate
    // Unicode code points (the localpart of a room ID may not hold NUL), and at most 255 bytes
    // including the sigil. The opaque part is room-version specific, so nothing more is checked.
    // A value that is not even this is refused before it is relayed or looked up (F-08).
    [[nodiscard]] auto opaque_id_is_well_formed(std::string_view id, char sigil) noexcept -> bool
    {
        return id.size() >= 2U && id.size() <= 255U && id.front() == sigil && id.find('\0') == std::string_view::npos &&
               canonicaljson::utf8_is_valid(id);
    }

    [[nodiscard]] auto sender_domain(std::string_view sender) noexcept -> std::string_view
    {
        // A sender's server name may carry an explicit port (host:port), so
        // the user id must be split on the FIRST colon — splitting on the
        // last would yield just the port and break signature lookup for any
        // homeserver on a non-standard port (#414).
        return auth::user_id_server_name(sender);
    }

    struct FederationRateLimitDecision final
    {
        bool allowed{true};
        std::string reason{};
        std::uint32_t max_requests{0U};
        std::uint32_t window_seconds{0U};
        std::uint32_t requests_seen{0U};
        std::uint32_t weight{0U};
    };

    [[nodiscard]] auto rate_limit_bucket(FederationRuntimeState& runtime, std::string_view origin)
        -> FederationRateLimitBucket&
    {
        auto iterator = std::ranges::find_if(runtime.rate_limit_buckets, [origin](FederationRateLimitBucket const& b) {
            return b.origin == origin;
        });
        if (iterator == runtime.rate_limit_buckets.end())
        {
            runtime.rate_limit_buckets.push_back(FederationRateLimitBucket{.origin = std::string{origin}});
            return runtime.rate_limit_buckets.back();
        }
        return *iterator;
    }

    // Pre-auth containers must be bounded: they are reachable before any
    // identity is verified, so an attacker chooses how many distinct keys go in.

    enum class KeyResolutionFailureKind : unsigned char
    {
        resolution_failed,
        local_resource_denial,
    };

    // Result of the pre-authentication key-resolution budget check. Local
    // admission policy is not evidence of a failed remote key resolution.
    struct KeyResolutionAdmission final
    {
        bool allowed{true};
        std::string reason{};
        KeyResolutionFailureKind failure{KeyResolutionFailureKind::resolution_failed};
    };

    // Drops negative-cache entries whose TTL has elapsed. Caller holds the guard.
    auto expire_key_resolution_failures(FederationRuntimeState& runtime, std::chrono::steady_clock::time_point now)
        -> void
    {
        while (!runtime.key_resolution_failures.empty() && runtime.key_resolution_failures.front().expires_at <= now)
        {
            runtime.key_resolution_failures.pop_front();
        }
    }

    // True when this (origin, key_id) pair is in the negative cache. Caller holds
    // the guard. Scoping on both halves is load-bearing: an origin-only key let a
    // bogus key_id for a real server poison that server's genuine traffic.
    [[nodiscard]] auto key_resolution_recently_failed(FederationRuntimeState& runtime, std::string_view origin,
                                                      std::string_view key_id,
                                                      std::chrono::steady_clock::time_point now) -> bool
    {
        expire_key_resolution_failures(runtime, now);
        return std::ranges::any_of(
            runtime.key_resolution_failures, [origin, key_id, now](KeyResolutionFailure const& failure) {
                return failure.origin == origin && failure.key_id == key_id && failure.expires_at > now;
            });
    }

    auto remember_key_resolution_failure(FederationRuntimeState& runtime, std::string_view origin,
                                         std::string_view key_id, std::chrono::steady_clock::time_point now) -> void
    {
        auto const ttl = runtime.config.key_resolution_failure_ttl_seconds;
        if (ttl == 0U)
        {
            return;
        }
        auto guard = federation_guard(runtime);
        expire_key_resolution_failures(runtime, now);
        // FIFO eviction, mirroring accepted_transactions: entries are appended
        // in expiry order because the TTL is constant, so the oldest is always
        // at the front and pop_front is O(1).
        if (runtime.key_resolution_failures.size() >= runtime.config.key_resolution_cache_entries)
        {
            runtime.key_resolution_failures.pop_front();
        }
        runtime.key_resolution_failures.push_back(
            KeyResolutionFailure{std::string{origin}, std::string{key_id}, now + std::chrono::seconds{ttl}});
    }

    // Legacy opt-in for a complete network-free resolution, including discovery.
    // Mere key freshness is insufficient. Production does not set this hint;
    // absent probe => charge, which is the safe default.
    [[nodiscard]] auto key_resolution_is_cache_served(FederationRuntimeState const& runtime, std::string_view origin,
                                                      std::string_view key_id) -> bool
    {
        return runtime.remote_key_cache_probe && runtime.remote_key_cache_probe(origin, key_id);
    }

    // The key-resolution bucket of `source`, in the window that is open at `now`. Caller holds the guard.
    [[nodiscard]] auto open_key_resolution_bucket(FederationRuntimeState& runtime, std::string_view source,
                                                  std::chrono::steady_clock::time_point now) -> KeyResolutionBucket&
    {
        // An empty source (tests, and paths that never reach the network) all
        // share one bucket rather than bypassing the budget entirely.
        auto const key = source.empty() ? std::string_view{"<unknown>"} : source;
        auto iterator = std::ranges::find_if(runtime.key_resolution_buckets, [key](KeyResolutionBucket const& bucket) {
            return bucket.source == key;
        });
        if (iterator == runtime.key_resolution_buckets.end())
        {
            if (runtime.key_resolution_buckets.size() >= runtime.config.key_resolution_cache_entries)
            {
                runtime.key_resolution_buckets.pop_front();
            }
            runtime.key_resolution_buckets.push_back(KeyResolutionBucket{std::string{key}, 0U, now});
            iterator = std::prev(runtime.key_resolution_buckets.end());
        }
        auto const window = std::chrono::seconds{runtime.config.key_resolution_per_ip_rate.window_seconds};
        if (iterator->window_start == std::chrono::steady_clock::time_point{} || now - iterator->window_start >= window)
        {
            // A window starts with its first request, so one that began longer ago is not the one directly before.
            auto const directly_before = now - iterator->window_start < 2 * window;
            auto const ended = std::exchange(iterator->askers, {});
            iterator->askers_before = directly_before ? ended : KeyResolutionAskers{};
            iterator->resolutions_seen = 0U;
            iterator->by_deliverer.clear();
            iterator->by_causing_domain.clear();
            iterator->caused_by_servers = 0U;
            iterator->window_start = now;
        }
        return *iterator;
    }

    // Whose share a lookup uses. `causing_server` is set by a caller that knows one, and may be empty.
    [[nodiscard]] auto cause_of_lookup(std::string_view source, std::optional<std::string_view> causing_server)
        -> KeyLookupCause
    {
        using Kind = KeyLookupCause::Kind;
        if (!source.empty())
        {
            return {};
        }
        if (RecoveryKeyScope::made_for_recovery())
        {
            return {Kind::recovery, RecoveryKeyScope::delivering_server(), RecoveryKeyScope::delivering_domain()};
        }
        if (!causing_server.has_value())
        {
            return {};
        }
        auto domain = causing_server->empty() ? std::string{} : RecoveryKeyServers::domain_of(*causing_server);
        return {Kind::server, std::string{*causing_server}, std::move(domain)};
    }

    // The lookups that servers cause outside recoveries have this many times the budget of one source, and no domain
    // more than that budget (ADR-0966).
    constexpr auto caused_lookups_factor = std::uint64_t{8U};

    // Whether a domain that has had `used` of the `taken` places of `total` may not have another one. It may have a
    // quarter of what is left. So whoever comes next finds something, until dozens of domains have taken their part.
    [[nodiscard]] auto share_is_used_up(std::uint64_t used, std::uint64_t taken, std::uint64_t total) noexcept -> bool
    {
        return taken >= total || used * 4U >= total - taken;
    }

    [[nodiscard]] auto part_of(std::map<std::string, std::uint32_t> const& parts, std::string const& domain)
        -> std::uint64_t
    {
        auto const found = parts.find(domain);
        return found == parts.end() ? 0U : found->second;
    }

    [[nodiscard]] auto sum_of(std::map<std::string, std::uint32_t> const& parts) -> std::uint64_t
    {
        auto sum = std::uint64_t{0U};
        for (auto const& part : parts)
        {
            sum += part.second;
        }
        return sum;
    }

    // Whether `domain` may not cause another lookup in the window of `bucket` (ADR-0966).
    [[nodiscard]] auto causing_domain_used_its_lookups(FederationRuntimeState const& runtime,
                                                       KeyResolutionBucket const& bucket, std::string const& domain)
        -> bool
    {
        auto const budget = std::uint64_t{runtime.config.key_resolution_per_ip_rate.max_requests};
        // Lookups that nobody is named for count against everyone.
        auto const named = sum_of(bucket.by_deliverer) + bucket.caused_by_servers;
        auto const unnamed = bucket.resolutions_seen > named ? bucket.resolutions_seen - named : std::uint64_t{0U};
        auto const used = part_of(bucket.by_causing_domain, domain) + unnamed;
        return used >= budget ||
               share_is_used_up(used, bucket.caused_by_servers + unnamed, budget * caused_lookups_factor);
    }

    // The same for the slots: a server whose key servers are slow would otherwise hold them. All such lookups together
    // have half of the slots, so that recoveries and the queue always find one.
    [[nodiscard]] auto causing_domain_holds_its_slots(FederationRuntimeState const& runtime, std::string const& domain)
        -> bool
    {
        auto const& held = runtime.key_resolutions_in_flight_by_domain;
        auto const slots = std::max(runtime.config.key_resolution_max_in_flight / 2U, 1U);
        return share_is_used_up(part_of(held, domain), sum_of(held), slots);
    }

    // Remembers that a recovery asks for a key, before anything can refuse it: a domain that finds nothing left, or a
    // key server in its pause, is still one that the others must leave room for (ADR-0949).
    auto note_recovery_asks_for_key(FederationRuntimeState& runtime, KeyLookupCause const& cause) -> void
    {
        if (cause.kind != KeyLookupCause::Kind::recovery ||
            !http::rate_limit_policy_is_valid(runtime.config.key_resolution_per_ip_rate))
        {
            return;
        }
        auto guard = federation_guard(runtime);
        open_key_resolution_bucket(runtime, {}, std::chrono::steady_clock::now()).askers.add(cause.domain);
    }

    // Budgets a pre-authentication remote-key resolution. Reserves an in-flight
    // slot on success; the caller must release it.
    [[nodiscard]] auto admit_key_resolution(FederationRuntimeState& runtime, std::string_view source,
                                            std::string_view origin, std::string_view key_id,
                                            KeyLookupCause const& cause = {}) -> KeyResolutionAdmission
    {
        auto const now = std::chrono::steady_clock::now();
        auto const& policy = runtime.config.key_resolution_per_ip_rate;
        if (!http::rate_limit_policy_is_valid(policy))
        {
            // Fail closed: an unresolvable policy must never mean "no limit".
            return {false, "invalid key-resolution rate-limit policy", KeyResolutionFailureKind::local_resource_denial};
        }

        // Reject a malformed origin or key ID before anything else. This is both
        // cheaper than resolving one (no discovery, no outbound call) and what
        // bounds the negative cache: server_name_is_valid caps a server name at
        // 255 bytes with no control characters, and the key ID is capped here, so
        // an attacker cannot retain far more memory than the entry count suggests
        // by varying oversized origins. Nothing failing these could ever name a
        // real key, so nothing is lost by refusing it outright.
        auto constexpr max_key_id_bytes = std::size_t{255U};
        if (!server_name_is_valid(origin))
        {
            return {false, "origin is not a valid server name"};
        }
        if (key_id.empty() || key_id.size() > max_key_id_bytes)
        {
            return {false, "key id is missing or oversized"};
        }

        auto guard = federation_guard(runtime);

        if (key_resolution_recently_failed(runtime, origin, key_id, now))
        {
            return {false, "key resolution for this origin and key id recently failed"};
        }

        if (runtime.key_resolutions_in_flight >= runtime.config.key_resolution_max_in_flight)
        {
            // Reject rather than queue: queuing converts an overload into a
            // slower overload while still holding the resources.
            return {false, "too many key resolutions in flight", KeyResolutionFailureKind::local_resource_denial};
        }

        auto& bucket = open_key_resolution_bucket(runtime, source, now);
        if (cause.kind == KeyLookupCause::Kind::server)
        {
            if (causing_domain_used_its_lookups(runtime, bucket, cause.domain))
            {
                return {false, "key resolution rate exceeded for the causing domain",
                        KeyResolutionFailureKind::local_resource_denial};
            }
            if (causing_domain_holds_its_slots(runtime, cause.domain))
            {
                return {false, "too many key resolutions in flight for the causing domain",
                        KeyResolutionFailureKind::local_resource_denial};
            }
            ++bucket.by_causing_domain[cause.domain];
            ++bucket.caused_by_servers;
            ++bucket.resolutions_seen;
            ++runtime.key_resolutions_in_flight_by_domain[cause.domain];
            ++runtime.key_resolutions_in_flight;
            return {true, {}};
        }
        // What servers caused outside recoveries has a budget of its own, or relayed events and recoveries would use up
        // what the other needs (ADR-0966).
        if (bucket.resolutions_seen - bucket.caused_by_servers >= policy.max_requests)
        {
            return {false, "key resolution rate exceeded for source", KeyResolutionFailureKind::local_resource_denial};
        }
        // ADR-0949: all recoveries share the bucket without a source. While another domain asks for lookups too, one
        // that delivers events of ever new names may use up half of it at most, so that the other still finds room. A
        // domain that is alone has all of it: nobody gains from what it is refused.
        if (cause.kind == KeyLookupCause::Kind::recovery)
        {
            auto const& deliverer = cause.domain;
            auto const contested = bucket.askers.other_than(deliverer) || bucket.askers_before.other_than(deliverer);
            auto const share = std::max(policy.max_requests / 2U, 1U);
            auto& used = bucket.by_deliverer[deliverer];
            if (contested && used >= share)
            {
                return {false, "key resolution rate exceeded for the delivering domain",
                        KeyResolutionFailureKind::local_resource_denial};
            }
            ++used;
        }
        ++bucket.resolutions_seen;
        ++runtime.key_resolutions_in_flight;
        return {true, {}};
    }

    auto release_key_resolution(FederationRuntimeState& runtime, KeyLookupCause const& cause) -> void
    {
        {
            auto guard = federation_guard(runtime);
            if (cause.kind == KeyLookupCause::Kind::server)
            {
                auto& by_domain = runtime.key_resolutions_in_flight_by_domain;
                if (auto const held = by_domain.find(cause.domain); held != by_domain.end())
                {
                    --held->second;
                    if (held->second == 0U)
                    {
                        by_domain.erase(held);
                    }
                }
            }
            if (runtime.key_resolutions_in_flight > 0U)
            {
                --runtime.key_resolutions_in_flight;
            }
        }
        runtime.key_resolution_slot_released.notify_all();
    }

    // RAII release of the in-flight slot reserved by admit_key_resolution, so an
    // early return or a throwing resolver cannot leak the slot and wedge the cap
    // at its ceiling for the life of the process.
    class KeyResolutionSlot final
    {
    public:
        // The runtime is held by reference, not pointer: the slot is always
        // constructed from a live reference and always dereferences it in the
        // destructor, so a nullable representation would add a state that cannot
        // legally occur. Deleting the copy and move operations is what makes the
        // reference member safe here.
        // A cache-only resolution never reserves a slot and must not release
        // a reservation held by another concurrent lookup.
        explicit KeyResolutionSlot(FederationRuntimeState& runtime, bool owns_slot = true,
                                   KeyLookupCause cause = {}) noexcept
            : m_runtime(runtime)
            , m_owns_slot(owns_slot)
            , m_cause(std::move(cause))
        {
        }
        KeyResolutionSlot(KeyResolutionSlot const&) = delete;
        auto operator=(KeyResolutionSlot const&) -> KeyResolutionSlot& = delete;
        KeyResolutionSlot(KeyResolutionSlot&&) = delete;
        auto operator=(KeyResolutionSlot&&) -> KeyResolutionSlot& = delete;
        ~KeyResolutionSlot() noexcept
        {
            if (m_owns_slot)
            {
                release_key_resolution(m_runtime, m_cause);
            }
        }

    private:
        FederationRuntimeState& m_runtime;
        bool const m_owns_slot;
        KeyLookupCause const m_cause;
    };

    // Sender lookup can perform discovery even when the persistent key is fresh.
    // Unlike the origin bootstrap path, never exempt it on the boolean freshness
    // probe alone. Share the source budget, in-flight slots and pair failure cache.
    struct SenderKeyResolution final
    {
        std::optional<FederationKeyRecord> key{};
        KeyResolutionFailureKind failure{KeyResolutionFailureKind::resolution_failed};
    };

    // Has a key that was refused for want of room looked up later, when it is its causing domain's turn: a budget that
    // others have used up delays an event then, but cannot refuse it each time it is sent again (ADR-0966).
    auto queue_refused_lookup(KeyLookupCause const& cause, std::string_view server_name, std::string_view key_id)
        -> void
    {
        auto constexpr max_key_id_bytes = std::size_t{255U};
        if (!cause.server.empty() && server_name_is_valid(server_name) && !key_id.empty() &&
            key_id.size() <= max_key_id_bytes)
        {
            RecoveryKeyQueue::process().push(server_name, key_id, cause.server, RecoveryKeyQueue::Clock::now());
        }
    }

    [[nodiscard]] auto resolve_admitted_sender_key(FederationRuntimeState& runtime, std::string_view source,
                                                   std::string_view server_name, std::string_view key_id,
                                                   std::optional<std::string_view> causing_server = std::nullopt)
        -> SenderKeyResolution
    {
        if (runtime.cached_pdu_key_lookup)
        {
            auto key = runtime.cached_pdu_key_lookup(server_name, key_id);
            if (key.has_value() && key->server_name == server_name && key->key_id == key_id)
            {
                return {std::move(*key)};
            }
        }
        if (!runtime.remote_key_resolver)
        {
            return {std::nullopt, KeyResolutionFailureKind::resolution_failed};
        }
        auto const cause = cause_of_lookup(source, causing_server);
        note_recovery_asks_for_key(runtime, cause);
        // Before the admission, whose budget all recoveries share: one that may not wait for this server must not
        // use up what the others need (ADR-0949).
        auto lookup = RecoveryKeyScope::Lookup{server_name, key_id};
        if (lookup.refused())
        {
            return {std::nullopt, KeyResolutionFailureKind::resolution_failed};
        }
        auto const admission = admit_key_resolution(runtime, source, server_name, key_id, cause);
        if (!admission.allowed)
        {
            if (admission.failure == KeyResolutionFailureKind::local_resource_denial)
            {
                queue_refused_lookup(cause, server_name, key_id);
            }
            return {std::nullopt, admission.failure};
        }
        auto const slot = KeyResolutionSlot{runtime, true, cause};
        auto resolved = runtime.remote_key_resolver(server_name, key_id);
        auto const ran_out_of_time = lookup.ended(resolved.has_value());
        if (!resolved.has_value())
        {
            if (!ran_out_of_time)
            {
                remember_key_resolution_failure(runtime, server_name, key_id, std::chrono::steady_clock::now());
            }
            return {std::nullopt, KeyResolutionFailureKind::resolution_failed};
        }
        return {std::move(resolved->signing_key)};
    }

    // The public authorization resolver predates admission and returns optional.
    // Adapt only around its synchronous invocation: no denial flag is shared
    // across the parallel sender tasks, which return their own explicit results.
    // Sender keys a caller resolved ahead of verification (the /send
    // transaction's parallel pre-pass), keyed on (server name, key ID).
    using PrefetchedSenderKeys = std::map<std::pair<std::string, std::string>, SenderKeyResolution>;

    // Which checks of a received PDU's signatures a caller runs.
    struct PduSignatureChecks final
    {
        // Keys resolved ahead of time; consulted before any admitted lookup.
        PrefetchedSenderKeys const& prefetched;
        // A restricted join naming a user of this server is signed here, by
        // the send_join acceptor, after it has checked the allow conditions
        // (R04, ADR-0185), so it cannot already carry a signature from us.
        // Set to this server's name to leave that one check to the acceptor.
        std::string_view authorised_here{};
    };

    // The sender server's signature, then a restricted join's authorising
    // server's (EVT-1). Every candidate key goes through one admitted lookup
    // (FED-10); each check tries every listed key ID up to
    // max_signature_keys_per_server (R05, ADR-0183). `known_key` is the
    // X-Matrix key of the request, used without a lookup when it is the
    // sender's.
    [[nodiscard]] auto authorize_admitted_federation_pdu(FederationRuntimeState& runtime,
                                                         SignedFederationRequest const& request,
                                                         FederationPdu const& pdu,
                                                         std::optional<FederationKeyRecord> const& known_key,
                                                         PduSignatureChecks const& checks) -> FederationDecision
    {
        auto const resolve = [&runtime, &request, &checks](std::string_view server_name,
                                                           std::string_view key_id) -> VerificationKeyResolution {
            auto const prefetched = checks.prefetched.find(std::pair<std::string, std::string>{server_name, key_id});
            auto resolved = prefetched != checks.prefetched.end()
                                ? prefetched->second
                                : resolve_admitted_sender_key(runtime, request.remote_addr, server_name, key_id);
            return {std::move(resolved.key),
                    resolved.failure == KeyResolutionFailureKind::local_resource_denial && !resolved.key.has_value()};
        };
        auto const sender_decision = authorize_federation_pdu_sender(pdu, known_key, resolve);
        if (!sender_decision.accepted)
        {
            return sender_decision;
        }
        auto const* room_version =
            rooms::find_room_version_policy(pdu.room_version.empty() ? std::string{"12"} : pdu.room_version);
        if (room_version == nullptr)
        {
            return make_decision(false, 500U, "room version policy is unavailable");
        }
        auto const parsed = canonicaljson::parse_lossless(pdu.json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return make_decision(false, 400U, "PDU JSON is not canonical-parseable");
        }
        if (!checks.authorised_here.empty())
        {
            if (auto const authorising = join_authorising_signature_key(parsed.value);
                authorising.has_value() && authorising->server_name == checks.authorised_here)
            {
                return make_decision(true, 200U, {});
            }
        }
        auto verifier = FederationEd25519Verifier{};
        return verify_join_authorising_server_signature(parsed.value, *room_version, resolve, verifier);
    }

    // Failed X-Matrix signatures are charged to the SOURCE ADDRESS, never to the
    // origin the request claims (FED-4, ADR-0081): until the signature verifies,
    // the claimed origin is whatever the sender wrote, so a per-origin penalty
    // hands every unauthenticated sender a switch that refuses a real peer. The
    // container is pre-authentication and therefore capped, like the
    // key-resolution buckets above.

    // An empty source (tests, and paths that never reach the network) shares one
    // bucket rather than bypassing the bound, as for key resolution.
    [[nodiscard]] auto bad_signature_source_key(std::string_view source) noexcept -> std::string_view
    {
        return source.empty() ? std::string_view{"<unknown>"} : source;
    }

    // True when this address has already spent its failed-signature budget for
    // the current window. Read-only: charging happens in charge_bad_signature.
    [[nodiscard]] auto bad_signature_budget_exhausted(FederationRuntimeState& runtime, std::string_view source) -> bool
    {
        auto const& policy = runtime.config.bad_signature_per_ip_rate;
        if (!http::rate_limit_policy_is_valid(policy))
        {
            // Fail closed: an unresolvable policy must never mean "no limit".
            return true;
        }
        auto const now = std::chrono::steady_clock::now();
        auto const key = bad_signature_source_key(source);
        auto guard = federation_guard(runtime);
        auto const iterator =
            std::ranges::find_if(runtime.bad_signature_buckets, [key](BadSignatureBucket const& bucket) {
                return bucket.source == key;
            });
        if (iterator == runtime.bad_signature_buckets.end() ||
            now - iterator->window_start >= std::chrono::seconds{policy.window_seconds})
        {
            return false;
        }
        return iterator->failures_seen >= policy.max_requests;
    }

    auto charge_bad_signature(FederationRuntimeState& runtime, std::string_view source) -> void
    {
        auto const& policy = runtime.config.bad_signature_per_ip_rate;
        auto const now = std::chrono::steady_clock::now();
        auto const key = bad_signature_source_key(source);
        auto guard = federation_guard(runtime);
        auto iterator = std::ranges::find_if(runtime.bad_signature_buckets, [key](BadSignatureBucket const& bucket) {
            return bucket.source == key;
        });
        if (iterator == runtime.bad_signature_buckets.end())
        {
            if (runtime.bad_signature_buckets.size() >= runtime.config.bad_signature_cache_entries)
            {
                runtime.bad_signature_buckets.pop_front();
            }
            runtime.bad_signature_buckets.push_back(BadSignatureBucket{std::string{key}, 0U, now});
            iterator = std::prev(runtime.bad_signature_buckets.end());
        }
        if (now - iterator->window_start >= std::chrono::seconds{policy.window_seconds})
        {
            iterator->failures_seen = 0U;
            iterator->window_start = now;
        }
        if (iterator->failures_seen < std::numeric_limits<std::uint32_t>::max())
        {
            ++iterator->failures_seen;
        }
    }

    [[nodiscard]] auto prepare_weighted_bucket(std::uint32_t count, std::chrono::steady_clock::time_point window_start,
                                               http::RateLimitPolicy policy, std::uint32_t weight,
                                               std::chrono::steady_clock::time_point now, std::string reason)
        -> FederationRateLimitDecision
    {
        if (weight == 0U)
        {
            return FederationRateLimitDecision{.allowed = true};
        }
        if (!http::rate_limit_policy_is_valid(policy))
        {
            return FederationRateLimitDecision{.allowed = false, .reason = "invalid federation rate-limit policy"};
        }
        if (window_start == std::chrono::steady_clock::time_point{} ||
            now - window_start >= std::chrono::seconds{policy.window_seconds})
        {
            count = 0U;
        }
        if (weight > policy.max_requests || count > policy.max_requests - weight)
        {
            return FederationRateLimitDecision{
                .allowed = false,
                .reason = std::move(reason),
                .max_requests = policy.max_requests,
                .window_seconds = policy.window_seconds,
                .requests_seen = count,
                .weight = weight,
            };
        }
        return FederationRateLimitDecision{
            .allowed = true,
            .reason = {},
            .max_requests = policy.max_requests,
            .window_seconds = policy.window_seconds,
            .requests_seen = count + weight,
            .weight = weight,
        };
    }

    [[nodiscard]] auto check_federation_origin_rate_limit(FederationRuntimeState& runtime, std::string_view origin,
                                                          std::size_t pdu_count, std::size_t edu_count)
        -> FederationRateLimitDecision
    {
        auto guard = federation_guard(runtime);
        auto& bucket = rate_limit_bucket(runtime, origin);
        auto const now = std::chrono::steady_clock::now();
        auto transaction_count = bucket.transactions_seen;
        auto pdu_seen = bucket.pdus_seen;
        auto edu_seen = bucket.edus_seen;
        auto transaction_window_start = bucket.transaction_window_start;
        auto pdu_window_start = bucket.pdu_window_start;
        auto edu_window_start = bucket.edu_window_start;

        if (transaction_window_start == std::chrono::steady_clock::time_point{} ||
            now - transaction_window_start >=
                std::chrono::seconds{runtime.config.per_origin_transaction_rate.window_seconds})
        {
            transaction_count = 0U;
            transaction_window_start = now;
        }
        if (pdu_window_start == std::chrono::steady_clock::time_point{} ||
            now - pdu_window_start >= std::chrono::seconds{runtime.config.per_origin_pdu_rate.window_seconds})
        {
            pdu_seen = 0U;
            pdu_window_start = now;
        }
        if (edu_window_start == std::chrono::steady_clock::time_point{} ||
            now - edu_window_start >= std::chrono::seconds{runtime.config.per_origin_edu_rate.window_seconds})
        {
            edu_seen = 0U;
            edu_window_start = now;
        }

        auto const transaction_decision = prepare_weighted_bucket(transaction_count, transaction_window_start,
                                                                  runtime.config.per_origin_transaction_rate, 1U, now,
                                                                  "remote transaction rate limit exceeded");
        if (!transaction_decision.allowed)
        {
            return transaction_decision;
        }
        auto const pdu_weight =
            static_cast<std::uint32_t>(std::min<std::size_t>(pdu_count, std::numeric_limits<std::uint32_t>::max()));
        auto const pdu_decision =
            prepare_weighted_bucket(pdu_seen, pdu_window_start, runtime.config.per_origin_pdu_rate, pdu_weight, now,
                                    "remote PDU rate limit exceeded");
        if (!pdu_decision.allowed)
        {
            return pdu_decision;
        }
        auto const edu_weight =
            static_cast<std::uint32_t>(std::min<std::size_t>(edu_count, std::numeric_limits<std::uint32_t>::max()));
        auto const edu_decision =
            prepare_weighted_bucket(edu_seen, edu_window_start, runtime.config.per_origin_edu_rate, edu_weight, now,
                                    "remote EDU rate limit exceeded");
        if (!edu_decision.allowed)
        {
            return edu_decision;
        }

        bucket.transactions_seen = transaction_decision.requests_seen;
        bucket.pdus_seen = pdu_decision.requests_seen;
        bucket.edus_seen = edu_decision.requests_seen;
        bucket.transaction_window_start = transaction_window_start;
        bucket.pdu_window_start = pdu_window_start;
        bucket.edu_window_start = edu_window_start;
        return FederationRateLimitDecision{
            .allowed = true,
            .reason = {},
            .max_requests = runtime.config.per_origin_transaction_rate.max_requests,
            .window_seconds = runtime.config.per_origin_transaction_rate.window_seconds,
            .requests_seen = transaction_decision.requests_seen,
            .weight = 1U,
        };
    }

    // Per-origin cap for inbound federation requests OUTSIDE /send (query,
    // backfill, membership, key and state endpoints). Keyed by the verified
    // origin server name, not by IP, because the peer is authenticated by
    // X-Matrix before this point. /send keeps its own weighted
    // transaction/PDU/EDU trio and is exempt so a transaction and its
    // contents are never double-counted. Window reset happens here (not in
    // prepare_weighted_bucket) because the bucket's stored window_start must
    // be updated in the same step as the count.
    [[nodiscard]] auto check_federation_origin_request_rate(FederationRuntimeState& runtime, std::string_view origin)
        -> FederationRateLimitDecision
    {
        auto const& policy = runtime.config.per_origin_request_rate;
        if (!http::rate_limit_policy_is_valid(policy))
        {
            // Fail closed: an unresolvable policy must never mean "no limit".
            return FederationRateLimitDecision{.allowed = false, .reason = "invalid federation rate-limit policy"};
        }
        auto guard = federation_guard(runtime);
        auto& bucket = rate_limit_bucket(runtime, origin);
        auto const now = std::chrono::steady_clock::now();
        auto count = bucket.requests_seen;
        auto window_start = bucket.request_window_start;
        if (window_start == std::chrono::steady_clock::time_point{} ||
            now - window_start >= std::chrono::seconds{policy.window_seconds})
        {
            count = 0U;
            window_start = now;
        }
        if (count >= policy.max_requests)
        {
            return FederationRateLimitDecision{
                .allowed = false,
                .reason = "remote non-transaction request rate limit exceeded",
                .max_requests = policy.max_requests,
                .window_seconds = policy.window_seconds,
                .requests_seen = count,
                .weight = 1U,
            };
        }
        ++count;
        bucket.requests_seen = count;
        bucket.request_window_start = window_start;
        return FederationRateLimitDecision{
            .allowed = true,
            .reason = {},
            .max_requests = policy.max_requests,
            .window_seconds = policy.window_seconds,
            .requests_seen = count,
            .weight = 1U,
        };
    }

    // Reason codes that would indicate signature/token material leaked into
    // the audit log. Tracked incrementally so federation_audit_is_safe is
    // O(1) instead of a scan over the whole log (#423).
    [[nodiscard]] auto audit_reason_is_unsafe(std::string_view reason) noexcept -> bool
    {
        return reason.find("sig:v1:") != std::string_view::npos ||
               reason.find("verify_token") != std::string_view::npos;
    }

    auto audit_federation(FederationRuntimeState& runtime, std::string_view event_type, std::string_view origin,
                          std::string_view target, std::string_view reason) -> void
    {
        // F-11: the reason can name the origin (federation_route_audit_event), and a valid server name is up to 255
        // bytes before the reason's own prefix, so the stored reason is bounded too. The unsafe-marker count below is
        // taken on the bounded value, the same string eviction later judges.
        auto const bounded_reason = observability::bounded_utf8(reason, observability::max_audit_field_bytes);
        auto guard = federation_guard(runtime);
        // Bounded ring (#423): a remote sending sustained traffic (accepted or
        // rejected) must not grow the audit log without bound. Entries are
        // appended in order, so FIFO eviction drops the oldest first.
        if (runtime.audit_events.size() >= runtime.config.audit_event_cache_entries)
        {
            if (audit_reason_is_unsafe(runtime.audit_events.front().reason_code) && runtime.unsafe_audit_events > 0U)
            {
                --runtime.unsafe_audit_events;
            }
            runtime.audit_events.pop_front();
        }
        if (audit_reason_is_unsafe(bounded_reason))
        {
            ++runtime.unsafe_audit_events;
        }
        // F-11: the origin of a request that has not been authenticated yet is chosen by the sender, so it is bounded
        // here as PersistentStore bounds the actor of a stored audit row.
        runtime.audit_events.push_back(
            observability::make_audit_event(observability::AuditCategory::policy, event_type,
                                            observability::bounded_utf8(origin, observability::max_audit_field_bytes),
                                            target, bounded_reason, "federation"));
    }

    struct ParsedTransactionBody final
    {
        bool valid{false};
        // The body was not read at all: other large documents hold the memory for it. Not the sender's fault.
        bool memory_unavailable{false};
        std::string origin{};
        bool has_origin_server_ts{false};
        std::vector<std::string> pdus{};
        std::vector<std::pair<std::string, std::string>> edus{}; // (edu_type, content_json)
        std::string error{};
    };

    [[nodiscard]] auto serialize_canonical_value(canonicaljson::Value const& value) -> std::string
    {
        auto const serialized = canonicaljson::serialize_canonical(value);
        return serialized.error == canonicaljson::CanonicalJsonError::none ? serialized.output : std::string{};
    }

    [[nodiscard]] auto find_canonical_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Value const*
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

    // The ID to report an error under for a PDU refused only for a number Canonical JSON cannot represent, or empty
    // when `encoded` is refused for anything else. ADR-0150: such an event cannot be hashed, so it is not handled.
    [[nodiscard]] auto noncanonical_number_pdu_id(std::string_view encoded, RoomVersionResolver const& version_resolver)
        -> std::string
    {
        auto const strict = canonicaljson::parse_lossless(encoded);
        if (strict.error != canonicaljson::ParseError::invalid_number &&
            strict.error != canonicaljson::ParseError::integer_out_of_range)
        {
            return {};
        }
        auto const parsed = canonicaljson::parse_preserving_numbers(encoded);
        auto const* root = parsed.error == canonicaljson::ParseError::none
                               ? std::get_if<canonicaljson::Object>(&parsed.value.storage())
                               : nullptr;
        if (root == nullptr)
        {
            return {};
        }
        auto const string_field = [root](std::string_view name) {
            auto const* value = find_canonical_member(*root, name);
            auto const* text = value == nullptr ? nullptr : std::get_if<std::string>(&value->storage());
            return text == nullptr ? std::string{} : *text;
        };
        auto const resolved = version_resolver ? version_resolver(string_field("room_id")) : std::string{};
        auto const* policy = rooms::find_room_version_policy(resolved.empty() ? std::string_view{"12"} : resolved);
        if (policy == nullptr)
        {
            return {};
        }
        if (policy->event_id_format != rooms::EventIdFormat::reference_hash)
        {
            return string_field("event_id");
        }
        return events::make_noncanonical_event_id_label(parsed.value, *policy).event_id;
    }

    [[nodiscard]] auto parse_transaction_body(std::string_view body) -> ParsedTransactionBody
    {
        if (body.empty())
        {
            auto parsed_body = ParsedTransactionBody{};
            parsed_body.error = "transaction body must be a JSON object";
            return parsed_body;
        }

        // One PDU's or EDU's number does not decide the transaction (ADR-0398). Main and a worker both read the body
        // here, so the EDU bytes main binds a relay to and the bytes the worker relays stay identical (ADR-0395).
        auto const parsed = canonicaljson::parse_preserving_numbers(body);
        if (parsed.error == canonicaljson::ParseError::memory_unavailable)
        {
            auto parsed_body = ParsedTransactionBody{};
            parsed_body.memory_unavailable = true;
            parsed_body.error = memory_unavailable_reason;
            return parsed_body;
        }
        if (parsed.error != canonicaljson::ParseError::none)
        {
            auto parsed_body = ParsedTransactionBody{};
            parsed_body.error = "transaction body must be valid canonical JSON";
            return parsed_body;
        }

        auto const* root = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (root == nullptr)
        {
            auto parsed_body = ParsedTransactionBody{};
            parsed_body.error = "transaction body must be a JSON object";
            return parsed_body;
        }

        auto parsed_body = ParsedTransactionBody{};
        auto const* origin_value = find_canonical_member(*root, "origin");
        auto const* origin_text =
            origin_value == nullptr ? nullptr : std::get_if<std::string>(&origin_value->storage());
        if (origin_text == nullptr || origin_text->empty())
        {
            parsed_body.error = "transaction origin is required";
            return parsed_body;
        }
        parsed_body.origin = *origin_text;

        auto const* origin_server_ts_value = find_canonical_member(*root, "origin_server_ts");
        if (origin_server_ts_value == nullptr ||
            std::get_if<std::int64_t>(&origin_server_ts_value->storage()) == nullptr)
        {
            parsed_body.error = "transaction origin_server_ts is required";
            return parsed_body;
        }
        parsed_body.has_origin_server_ts = true;

        auto const* pdus_value = find_canonical_member(*root, "pdus");
        auto const* pdus_array =
            pdus_value == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&pdus_value->storage());
        if (pdus_array == nullptr)
        {
            parsed_body.error = "transaction pdus must be an array";
            return parsed_body;
        }
        for (auto const& pdu_value : *pdus_array)
        {
            auto serialized = serialize_canonical_value(pdu_value);
            if (serialized.empty())
            {
                // No event ID can be computed for this PDU, so the answer could not name it: the sender would see
                // no result for it. Refuse the transaction, as for a `pdus` that is not an array.
                parsed_body.error = "transaction pdus holds an entry that cannot be serialised as canonical JSON";
                parsed_body.pdus.clear();
                return parsed_body;
            }
            parsed_body.pdus.push_back(std::move(serialized));
        }

        auto const* edus_value = find_canonical_member(*root, "edus");
        if (edus_value != nullptr)
        {
            auto const* edus_array = std::get_if<canonicaljson::Array>(&edus_value->storage());
            if (edus_array == nullptr)
            {
                parsed_body.error = "transaction edus must be an array";
                return parsed_body;
            }
            for (auto const& edu_value : *edus_array)
            {
                auto const* edu_object = std::get_if<canonicaljson::Object>(&edu_value.storage());
                if (edu_object == nullptr)
                {
                    continue;
                }
                auto const* type_value = find_canonical_member(*edu_object, "edu_type");
                auto const* content_value = find_canonical_member(*edu_object, "content");
                if (type_value == nullptr || content_value == nullptr)
                {
                    continue;
                }
                auto const* type_text = std::get_if<std::string>(&type_value->storage());
                if (type_text == nullptr)
                {
                    continue;
                }
                // A number outside Canonical JSON drops this EDU alone, and nothing is bound or relayed for it
                // (ADR-0398): EDU sinks are only ever handed what the strict serializer accepts.
                auto content_canonical = canonicaljson::serialize_canonical_strict(*content_value);
                if (content_canonical.error != canonicaljson::CanonicalJsonError::none ||
                    content_canonical.output.empty())
                {
                    continue;
                }
                parsed_body.edus.emplace_back(*type_text, std::move(content_canonical.output));
            }
        }

        parsed_body.valid = true;
        return parsed_body;
    }

    // pdu_is_authorized() was removed in v0.5.23.
    //
    // It used a hardcoded room version "12" and a synthetic power level {50, 0},
    // which made ALL PDUs pass the check regardless of the room's actual auth
    // state (banned senders, insufficient power, bad membership transitions, etc.).
    // It was security theatre, not real authorization.
    //
    // Full Matrix event auth MUST be performed against the actual room state
    // (create event, power_levels, join_rules, sender membership) using
    // events::authorize_event_against_auth_events() before a PDU is persisted.
    // That call belongs at the persistence sink, where the auth state is available.

    [[nodiscard]] auto serialize_response_object(canonicaljson::Object object) -> std::string
    {
        auto const out = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(object)});
        return out.error == canonicaljson::CanonicalJsonError::none ? out.output : std::string{};
    }

    // The same event can fail twice in one transaction, and a JSON object cannot name it twice: the serializer would
    // refuse the whole answer, so the peer would get an empty 200 for every PDU in it. The first error stands.
    void keep_first_error_per_event(canonicaljson::Object& pdu_errors)
    {
        std::ranges::stable_sort(pdu_errors, {}, &canonicaljson::ObjectMember::key);
        auto const repeated = std::ranges::unique(pdu_errors, {}, &canonicaljson::ObjectMember::key);
        pdu_errors.erase(repeated.begin(), repeated.end());
    }

    [[nodiscard]] auto build_array_value(std::vector<std::string> const& canonical_json_entries) -> canonicaljson::Value
    {
        auto array = canonicaljson::Array{};
        for (auto const& entry : canonical_json_entries)
        {
            auto parsed = canonicaljson::parse_lossless(entry);
            if (parsed.error == canonicaljson::ParseError::none)
            {
                array.push_back(std::move(parsed.value));
            }
        }
        return canonicaljson::Value{std::move(array)};
    }

    [[nodiscard]] auto parse_supported_versions(std::string_view target) -> std::vector<std::string>
    {
        auto versions = std::vector<std::string>{};
        auto const q_position = target.find('?');
        if (q_position == std::string_view::npos)
        {
            return versions;
        }
        auto query = target.substr(q_position + 1U);
        while (!query.empty())
        {
            auto const amp = query.find('&');
            auto const segment = query.substr(0U, amp);
            auto const eq = segment.find('=');
            auto const key = segment.substr(0U, eq);
            if (key == "ver" && eq != std::string_view::npos)
            {
                auto value = segment.substr(eq + 1U);
                if (!value.empty())
                {
                    versions.emplace_back(value);
                }
            }
            if (amp == std::string_view::npos)
            {
                break;
            }
            query = query.substr(amp + 1U);
        }
        return versions;
    }

    [[nodiscard]] auto build_make_template_response(MembershipEventTemplate const& tmpl) -> std::string
    {
        auto event = canonicaljson::Object{};
        event.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"m.room.member"}}));
        event.push_back(canonicaljson::make_member("state_key", canonicaljson::Value{tmpl.user_id}));
        event.push_back(canonicaljson::make_member("sender", canonicaljson::Value{tmpl.user_id}));
        event.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{tmpl.room_id}));
        // The origin field was removed from events in room version 4, which
        // introduced hash-based event IDs (EventIdFormat::reference_hash).
        // Room versions 1-3 use server-name-based event IDs and include origin.
        auto const* policy = rooms::find_room_version_policy(tmpl.room_version);
        if (policy != nullptr && policy->event_id_format != rooms::EventIdFormat::reference_hash)
        {
            event.push_back(canonicaljson::make_member("origin", canonicaljson::Value{tmpl.origin}));
        }
        event.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{tmpl.origin_server_ts}));
        event.push_back(
            canonicaljson::make_member("depth", canonicaljson::Value{static_cast<std::int64_t>(tmpl.depth)}));
        auto content_value = canonicaljson::Value{};
        auto content_parsed = canonicaljson::parse_lossless(tmpl.content_json);
        if (content_parsed.error == canonicaljson::ParseError::none)
        {
            content_value = std::move(content_parsed.value);
        }
        else
        {
            auto content_obj = canonicaljson::Object{};
            content_obj.push_back(canonicaljson::make_member("membership", canonicaljson::Value{tmpl.membership}));
            content_value = canonicaljson::Value{std::move(content_obj)};
        }
        event.push_back(canonicaljson::make_member("content", std::move(content_value)));
        auto prev_array = canonicaljson::Array{};
        for (auto const& prev : tmpl.prev_events)
        {
            prev_array.push_back(canonicaljson::Value{prev});
        }
        event.push_back(canonicaljson::make_member("prev_events", canonicaljson::Value{std::move(prev_array)}));
        auto auth_array = canonicaljson::Array{};
        for (auto const& auth : tmpl.auth_events)
        {
            auth_array.push_back(canonicaljson::Value{auth});
        }
        event.push_back(canonicaljson::make_member("auth_events", canonicaljson::Value{std::move(auth_array)}));

        auto response = canonicaljson::Object{};
        response.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{tmpl.room_version}));
        response.push_back(canonicaljson::make_member("event", canonicaljson::Value{std::move(event)}));
        return serialize_response_object(std::move(response));
    }

    // The errcode a plain-text refusal of `status` carries once it is wrapped in
    // the standard error object. A handler that knows a more precise code builds
    // its own `matrix_error`; this is only the status-derived default.
    [[nodiscard]] auto errcode_for_status(std::uint16_t status) noexcept -> std::string_view
    {
        switch (status)
        {
        case 400U:
            return "M_INVALID_PARAM";
        case 401U:
            return "M_UNAUTHORIZED";
        case 403U:
            return "M_FORBIDDEN";
        case 404U:
            return "M_NOT_FOUND";
        case 413U:
            return "M_TOO_LARGE";
        case 429U:
            return "M_LIMIT_EXCEEDED";
        case 501U:
            return "M_UNRECOGNIZED";
        default:
            return "M_UNKNOWN";
        }
    }

    // Spec (SS API, "API standards"): "Any errors which occur at the Matrix API
    // level MUST return a 'standard error response'", a JSON object with `errcode`
    // and `error`. A refusal carrying a bare reason string becomes that object;
    // a body that is already a JSON object (including a handler's own
    // `matrix_error`, or an error carrying extra keys such as `room_version`) and
    // every non-error response is left as it is.
    [[nodiscard]] auto standard_error_body(FederationResponse response) -> FederationResponse
    {
        if (response.status < 400U || (!response.body.empty() && response.body.front() == '{'))
        {
            return response;
        }
        auto const reason = response.body.empty() ? std::string{"request refused"} : std::move(response.body);
        response.body = homeserver::matrix_error(errcode_for_status(response.status), reason);
        response.content_type.clear();
        return response;
    }

    [[nodiscard]] auto refusal_response(std::uint16_t status, std::string_view reason) -> FederationResponse
    {
        return {status, homeserver::matrix_error(errcode_for_status(status), reason)};
    }

    [[nodiscard]] auto handle_make_membership(FederationRuntimeState& runtime, SignedFederationRequest const& request,
                                              FederationRoute const& route) -> FederationResponse
    {
        if (!runtime.membership_template_provider)
        {
            return {501U, "make_* not implemented"};
        }
        auto const params = parse_membership_path(route.endpoint, request.target);
        if (!params.has_value())
        {
            return {400U, "membership path is malformed"};
        }
        // A remote server chose both identifiers. Refuse one that is not an identifier before the
        // provider sees it: a worker relays it to main (F-08).
        if (!opaque_id_is_well_formed(params->room_id, '!'))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "roomId path parameter is not a room ID")};
        }
        if (!auth::user_id_is_valid_federated(params->subject))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "userId path parameter is not a user ID")};
        }
        if (sender_domain(params->subject) != request.origin)
        {
            audit_federation(runtime, "federation.make_membership_rejected", request.origin, request.target,
                             "userId path parameter is not a user on the origin server");
            return {400U, homeserver::matrix_error("M_INVALID_PARAM",
                                                   "userId path parameter is not a user on the origin server")};
        }
        auto const supported = parse_supported_versions(request.target);
        auto const tmpl =
            runtime.membership_template_provider(route.endpoint, params->room_id, params->subject, supported);
        if (!tmpl.has_value())
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "Room not found or user not permitted")};
        }
        // Spec §GET /make_join and §GET /make_knock: when `ver` is explicitly provided
        // and the room's version is not listed, respond 400 M_INCOMPATIBLE_ROOM_VERSION.
        // The body MUST include `room_version` so the requesting server can retry.
        if (!supported.empty() && !tmpl->room_version.empty() &&
            (route.endpoint == FederationEndpoint::make_join || route.endpoint == FederationEndpoint::make_knock))
        {
            auto const version_ok = std::ranges::any_of(supported, [&](std::string const& v) {
                return v == tmpl->room_version;
            });
            if (!version_ok)
            {
                auto err = canonicaljson::Object{};
                err.push_back(canonicaljson::make_member(
                    "errcode", canonicaljson::Value{std::string{"M_INCOMPATIBLE_ROOM_VERSION"}}));
                err.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{tmpl->room_version}));
                err.push_back(canonicaljson::make_member(
                    "error", canonicaljson::Value{std::string{"Room version not supported"}}));
                return {400U, serialize_response_object(std::move(err))};
            }
        }
        auto populated = *tmpl;
        if (populated.origin.empty())
        {
            populated.origin = runtime.config.server_name;
        }
        if (populated.origin_server_ts == 0)
        {
            populated.origin_server_ts =
                static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                              std::chrono::system_clock::now().time_since_epoch())
                                              .count());
        }
        if (!populated.reason.empty())
        {
            return refusal_response(populated.error_status == 0U ? std::uint16_t{400U} : populated.error_status,
                                    populated.reason);
        }
        auto body = build_make_template_response(populated);
        if (body.empty())
        {
            return {500U, "failed to serialize membership template"};
        }
        return {200U, std::move(body)};
    }

    [[nodiscard]] auto handle_send_membership(FederationRuntimeState& runtime, SignedFederationRequest const& request,
                                              FederationRoute const& route, FederationRemoteRuntime& remote)
        -> FederationResponse
    {
        if (!runtime.membership_acceptor)
        {
            return {501U, "send_* not implemented"};
        }
        auto const params = parse_membership_path(route.endpoint, request.target);
        if (!params.has_value())
        {
            return {400U, "membership path is malformed"};
        }
        // Resolve the room version from local state so the event ID is computed
        // with the correct redaction rules for that version, not hardcoded "12".
        auto const send_room_ver =
            runtime.room_version_resolver ? runtime.room_version_resolver(params->room_id) : std::string{};
        auto envelope = parse_inbound_pdu_envelope(request.body, send_room_ver);
        if (!envelope.has_value())
        {
            return {400U,
                    homeserver::matrix_error("M_INVALID_PARAM", "membership event body is not a valid PDU envelope")};
        }
        // Spec v1.19 send_join/send_leave/send_knock: endpoint agreement and
        // identity checks precede the acceptor, which may persist and fan out.
        auto const expected_membership = [&]() -> std::string_view {
            switch (route.endpoint)
            {
            case FederationEndpoint::send_join:
                return "join";
            case FederationEndpoint::send_leave:
                return "leave";
            case FederationEndpoint::send_knock:
                return "knock";
            default:
                return {};
            }
        }();
        auto const parsed_membership = canonicaljson::parse_lossless(envelope->json);
        if (envelope->room_id != params->room_id || envelope->event_id != params->subject ||
            envelope->event_type != "m.room.member" || expected_membership.empty() ||
            sender_domain(envelope->sender) != request.origin || !envelope->state_key.has_value() ||
            *envelope->state_key != envelope->sender || parsed_membership.error != canonicaljson::ParseError::none ||
            events::extract_content_membership(parsed_membership.value) != expected_membership)
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM",
                                                   "membership event does not match endpoint, path or origin")};
        }
        // Security (#461): verify the PDU's own Ed25519 signature, content hash,
        // and sender/origin consistency before accepting it. This mirrors the
        // transaction/PDU path (lines ~2064-2169) and closes the forge-by-relay
        // gap where X-Matrix transport auth only proves the HTTP request came
        // from server A — not that the event's claimed sender is from server A.
        // Spec: src/federation/AGENTS.md rule 2 — "Verify every inbound PDU's
        // signature against the sending server's published key before allowing
        // it to enter the event graph. Unverified events must be silently dropped."
        {
            // Build a FederationPdu from the envelope for authorize_federation_pdu.
            auto pdu = FederationPdu{};
            pdu.event_id = envelope->event_id;
            pdu.room_id = envelope->room_id;
            pdu.event_type = envelope->event_type;
            pdu.sender = envelope->sender;
            pdu.signatures = envelope->signatures;
            pdu.json = envelope->json;
            pdu.room_version = send_room_ver.empty() ? std::string{"12"} : send_room_ver;

            // Signature verification (Ed25519 + key validity) against every
            // key ID the event lists for its sender's server (R05); the
            // request's X-Matrix key is tried first without a lookup. For
            // restricted joins the authorising user's homeserver signature is
            // also verified (EVT-1), except on send_join when that server is
            // this one: the acceptor checks the allow conditions and then adds
            // the signature itself (R04, ADR-0185).
            // Spec v1.19 send_join / send_leave / send_knock: "servers SHOULD
            // return `M_INVALID_PARAM` if: The ... event fails a signature check".
            // A local key-resolution overload is not a verdict: 503, retryable.
            auto const none = PrefetchedSenderKeys{};
            auto const pdu_decision = authorize_admitted_federation_pdu(
                runtime, request, pdu, remote.signing_key,
                PduSignatureChecks{none, route.endpoint == FederationEndpoint::send_join
                                             ? std::string_view{runtime.config.server_name}
                                             : std::string_view{}});
            if (!pdu_decision.accepted)
            {
                audit_federation(runtime, "federation.membership_rejected", request.origin, request.target,
                                 pdu_decision.reason);
                if (pdu_decision.status == 503U)
                {
                    return {503U, homeserver::matrix_error("M_UNKNOWN", pdu_decision.reason)};
                }
                return {400U, homeserver::matrix_error("M_INVALID_PARAM", pdu_decision.reason)};
            }

            // Audit R06: the content hash is NOT checked here. Spec "Checks
            // performed on receipt of a PDU", step 3: "Passes hash checks,
            // otherwise it is redacted before being processed further." The
            // membership acceptor redacts on a mismatch and stores, authorises
            // and returns the redacted copy (it runs on the worker-relay path
            // too, so the rule holds wherever the event is accepted).
        }
        envelope->origin = request.origin;
        // Spec v1.19 PUT /send_join, query parameter `omit_members`: "If true, indicates that that
        // calling server can accept a reduced response". Only a send_join has it.
        envelope->omit_members = route.endpoint == FederationEndpoint::send_join &&
                                 core::query_parameter(request.target, "omit_members") == "true";
        auto const acceptance =
            runtime.membership_acceptor(route.endpoint, params->room_id, params->subject, *envelope);
        if (!acceptance.accepted)
        {
            return refusal_response(acceptance.status == 0U ? std::uint16_t{400U} : acceptance.status,
                                    acceptance.reason);
        }
        // Each answer carries exactly what the spec defines for its endpoint, and nothing else:
        //   v2 send_join  200: auth_chain, event, members_omitted, servers_in_room, state
        //   v2 send_leave 200: "An empty response" ({})
        //   v1 send_knock 200: knock_room_state
        // v1 send_join historically used a [status, body] tuple; we always emit the v2 shape.
        auto response = canonicaljson::Object{};
        if (route.endpoint == FederationEndpoint::send_join)
        {
            // Spec (PUT /send_join): members_omitted is a REQUIRED field.
            // Without it Synapse raises a parse error and returns 500 to its
            // joining client, causing an infinite make_join/send_join retry loop.
            // True only when the request set omit_members and membership events were left out of
            // `state`; `servers_in_room` is then required (v1.6).
            response.push_back(
                canonicaljson::make_member("members_omitted", canonicaljson::Value{acceptance.members_omitted}));
            if (acceptance.members_omitted)
            {
                auto servers = canonicaljson::Array{};
                for (auto const& server : acceptance.servers_in_room)
                {
                    servers.push_back(canonicaljson::Value{server});
                }
                response.push_back(
                    canonicaljson::make_member("servers_in_room", canonicaljson::Value{std::move(servers)}));
            }
            response.push_back(canonicaljson::make_member("auth_chain", build_array_value(acceptance.auth_chain_json)));
            response.push_back(canonicaljson::make_member("state", build_array_value(acceptance.state_json)));
            // The accepted event under the "event" key, with the resident server's signature.
            if (!acceptance.signed_event_json.empty())
            {
                auto parsed_event = canonicaljson::parse_lossless(acceptance.signed_event_json);
                if (parsed_event.error == canonicaljson::ParseError::none)
                {
                    response.push_back(canonicaljson::make_member("event", std::move(parsed_event.value)));
                }
            }
        }
        // PUT /send_knock: the response MUST include knock_room_state, the stripped state shown to the
        // knocking user while waiting for the knock answer.
        if (route.endpoint == FederationEndpoint::send_knock)
        {
            response.push_back(
                canonicaljson::make_member("knock_room_state", build_array_value(acceptance.knock_room_state_json)));
        }
        auto body = serialize_response_object(std::move(response));
        if (body.empty())
        {
            return {500U, "failed to serialize membership response"};
        }
        return {200U, std::move(body)};
    }

    [[nodiscard]] auto handle_invite(FederationRuntimeState& runtime, SignedFederationRequest const& request,
                                     FederationRoute const& route, FederationRemoteRuntime& remote)
        -> FederationResponse
    {
        if (!runtime.invite_handler)
        {
            return {501U, "invite not implemented"};
        }
        auto const params = parse_membership_path(FederationEndpoint::invite, request.target);
        if (!params.has_value())
        {
            return {400U, "invite path is malformed"};
        }
        auto invite_request =
            parse_invite_body(request.body, params->room_id, params->subject, FederationEndpoint::invite);
        if (!invite_request.has_value())
        {
            return {400U, "invite body is malformed"};
        }
        // Security (#462): verify the invite event's Ed25519 signature, content
        // hash, and sender/origin consistency before dispatching to the invite
        // handler. Without this, a federated server with valid X-Matrix
        // credentials can forge an invite claiming a different sender's server,
        // and the victim re-signs and persists it. Spec §4217-4225: reject with
        // M_INVALID_PARAM when the signature fails or the sender is not on the
        // origin server.
        {
            // Parse the invite event to build a FederationPdu for verification.
            auto const parsed_event = canonicaljson::parse_lossless(invite_request->invite_event_json);
            if (parsed_event.error != canonicaljson::ParseError::none)
            {
                return {400U, homeserver::matrix_error("M_BAD_JSON", "invite event is not valid JSON")};
            }
            auto const event_envelope = events::parse_event_envelope(parsed_event.value);
            if (!event_envelope.error.empty())
            {
                return {400U, homeserver::matrix_error("M_BAD_JSON", event_envelope.error)};
            }
            // The invite's event is a PDU: `depth` is required (a missing or malformed one is not a depth of 0).
            if (auto const depth_violation = pdu_depth_violation(parsed_event.value); !depth_violation.empty())
            {
                return {400U, homeserver::matrix_error("M_BAD_JSON", depth_violation)};
            }
            // Spec: Matrix Server-Server API v1.19 —
            //   PUT /_matrix/federation/v1/invite/{roomId}/{eventId}
            // URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1inviteroomideventid
            //   "Servers which receive a v1 invite request must assume that the
            //    room version is either \"1\" or \"2\"."
            // A v2 invite body carries room_version explicitly; a v1 body does
            // not. Security (audit M-04): this used to fall back to "12", so the
            // reference-hash event ID and the Ed25519 signature check ran under
            // the wrong redaction rules for every non-v12 room. Resolve the
            // room's real version from local state where we have it (mirroring
            // send_join), and otherwise apply the spec-mandated v1 assumption.
            auto const resolved_room_ver =
                runtime.room_version_resolver ? runtime.room_version_resolver(invite_request->room_id) : std::string{};
            auto const room_ver = !invite_request->room_version.empty() ? invite_request->room_version
                                  : !resolved_room_ver.empty()          ? resolved_room_ver
                                                                        : std::string{"1"};
            auto const* room_version = rooms::find_room_version_policy(room_ver);
            if (room_version == nullptr)
            {
                // Spec (PUT /v2/invite, 400): M_INCOMPATIBLE_ROOM_VERSION, with
                // room_version "Required if the errcode is
                // M_INCOMPATIBLE_ROOM_VERSION". Covers the unsupported room
                // versions 1 and 2 (ADR-0076), which is also what a v1 invite for
                // a room we do not know resolves to.
                auto err = canonicaljson::Object{};
                err.push_back(canonicaljson::make_member(
                    "errcode", canonicaljson::Value{std::string{"M_INCOMPATIBLE_ROOM_VERSION"}}));
                err.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{room_ver}));
                err.push_back(canonicaljson::make_member(
                    "error", canonicaljson::Value{std::string{"Room version not supported"}}));
                return {400U, serialize_response_object(std::move(err))};
            }
            auto const event_id = events::make_reference_hash_event_id(parsed_event.value, *room_version);
            // Audit FED-5: the {eventId} in the URL is what the invite is filed
            // under (invite metadata, the stored event), so it must be the ID
            // the signed event really hashes to. The federation worker relay
            // already checks this on its own path (ADR-0071); this is the same
            // check for a request handled directly.
            if (event_id.event_id.empty() || event_id.event_id != invite_request->event_id)
            {
                audit_federation(runtime, "federation.invite_rejected", request.origin, request.target,
                                 "event-id-mismatch");
                return {400U, homeserver::matrix_error("M_INVALID_PARAM", "invite event ID does not match the event")};
            }
            auto pdu = FederationPdu{};
            pdu.event_id = event_id.event_id;
            pdu.room_id = event_envelope.event.room_id;
            pdu.event_type = event_envelope.event.event_type;
            pdu.sender = event_envelope.event.sender;
            pdu.signatures = event_envelope.event.signatures;
            pdu.json = invite_request->invite_event_json;
            pdu.room_version = room_ver;

            // Signature verification against every key ID the invite lists for
            // its sender's server (R05), through the admitted lookup; the
            // request's X-Matrix key is tried first without one. Spec v1.19
            // PUT /invite (v1 and v2): "servers SHOULD return `M_INVALID_PARAM`
            // if: The invite event fails a signature check". A local
            // key-resolution overload is not a verdict: 503, retryable.
            auto const resolve_invite_key = [&runtime, &request](std::string_view server_name,
                                                                 std::string_view key_id) -> VerificationKeyResolution {
                auto resolved = resolve_admitted_sender_key(runtime, request.remote_addr, server_name, key_id);
                auto const denied =
                    !resolved.key.has_value() && resolved.failure == KeyResolutionFailureKind::local_resource_denial;
                return {std::move(resolved.key), denied};
            };
            auto const pdu_decision = authorize_federation_pdu_sender(pdu, remote.signing_key, resolve_invite_key);
            if (!pdu_decision.accepted)
            {
                audit_federation(runtime, "federation.invite_rejected", request.origin, request.target,
                                 pdu_decision.reason);
                if (pdu_decision.status == 503U)
                {
                    return {503U, homeserver::matrix_error("M_UNKNOWN", pdu_decision.reason)};
                }
                return {400U, homeserver::matrix_error("M_INVALID_PARAM", pdu_decision.reason)};
            }

            // Spec v1.19 PUT /v2/invite: servers SHOULD apply the `invite_room_state` validation
            // to room versions 12 and up (it is MAY for 1 through 11, which
            // validate_invite_room_state leaves alone). Every entry's signature goes through
            // the same admitted key lookup as the invite's own, within a bounded entry count.
            auto const state_decision =
                validate_invite_room_state(invite_request->room_id, room_ver, invite_request->invite_room_state_json,
                                           remote.signing_key, resolve_invite_key);
            if (!state_decision.accepted)
            {
                audit_federation(runtime, "federation.invite_rejected", request.origin, request.target,
                                 state_decision.reason);
                // Only a 400 is about the request's own invite_room_state; a 500 or 503 is this
                // server's failure, which M_INVALID_PARAM would wrongly blame on the sender.
                auto const errcode = state_decision.status == 400U ? "M_INVALID_PARAM" : "M_UNKNOWN";
                return {state_decision.status, homeserver::matrix_error(errcode, state_decision.reason)};
            }

            // Audit R06: the content hash is NOT checked here. Spec "Checks
            // performed on receipt of a PDU", step 3: "Passes hash checks,
            // otherwise it is redacted before being processed further." The
            // invite handler redacts a mismatched invite before it authorises,
            // signs or stores it (it also serves the worker relay), so it must
            // know the room version the event was checked under.
            invite_request->room_version = room_ver;
        }
        // Forward the X-Matrix origin so the invite_handler can enforce the
        // sender/origin match (spec §4223).
        invite_request->origin = request.origin;
        auto const result = runtime.invite_handler(*invite_request);
        if (!result.accepted)
        {
            return {result.status == 0U ? std::uint16_t{400U} : result.status, result.reason};
        }
        // The signed event this server just produced must parse: never answer 200 with a null `event`, which the
        // inviting server would take as an accepted invite it cannot use.
        auto parsed_event = canonicaljson::parse_lossless(result.signed_event_json);
        if (parsed_event.error != canonicaljson::ParseError::none)
        {
            return {500U, "failed to build invite response"};
        }
        if (route.path_template == "/_matrix/federation/v2/invite/{roomId}/{eventId}")
        {
            auto response = canonicaljson::Object{};
            response.push_back(canonicaljson::make_member("event", std::move(parsed_event.value)));
            auto body = serialize_response_object(std::move(response));
            if (body.empty())
            {
                return {500U, "failed to serialize invite response"};
            }
            return {200U, std::move(body)};
        }
        // Spec (PUT /v1/invite, 200 response): "Array of `integer, Event Container`", that is
        // [200, {"event": <invite event>}], with the signed event under the container's `event` key.
        auto container = canonicaljson::Object{};
        container.push_back(canonicaljson::make_member("event", std::move(parsed_event.value)));
        auto tuple = canonicaljson::Array{};
        tuple.push_back(canonicaljson::Value{static_cast<std::int64_t>(200)});
        tuple.push_back(canonicaljson::Value{std::move(container)});
        auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(tuple)});
        if (serialized.error != canonicaljson::CanonicalJsonError::none)
        {
            return {500U, "failed to serialize invite response"};
        }
        return {200U, serialized.output};
    }

    [[nodiscard]] auto handle_backfill(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.backfill_provider)
        {
            return {501U, "backfill not implemented"};
        }
        auto parsed = parse_backfill_query(request.target, runtime.config.query_policy);
        if (!parsed.has_value())
        {
            return {400U, "backfill query is malformed"};
        }
        // FED-2: the provider decides whether this server may read the room, from
        // the authenticated origin and never from anything in the request.
        parsed->origin = request.origin;
        auto const result = runtime.backfill_provider(*parsed);
        if (!result.accepted)
        {
            return {result.status == 0U ? std::uint16_t{500U} : result.status, result.reason};
        }
        auto const now_ms = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
        auto response = canonicaljson::Object{};
        response.push_back(canonicaljson::make_member("origin", canonicaljson::Value{runtime.config.server_name}));
        response.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{now_ms}));
        response.push_back(canonicaljson::make_member("pdus", build_array_value(result.pdus_json)));
        auto body = serialize_response_object(std::move(response));
        if (body.empty())
        {
            return {500U, "failed to serialize backfill response"};
        }
        return {200U, std::move(body)};
    }

    // Spec: GET /_matrix/federation/v1/query/directory
    // ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1querydirectory
    //
    // Resolves a room alias to a room_id + list of resident servers.
    // The room_alias query parameter is percent-decoded before dispatch.
    [[nodiscard]] auto handle_query_directory(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.directory_query_provider)
        {
            return {501U, "query_directory not implemented"};
        }
        auto const alias = core::query_parameter(request.target, "room_alias");
        if (alias.empty())
        {
            return {400U, homeserver::matrix_error("M_MISSING_PARAM", "room_alias is required")};
        }
        // Appendices, "Room Aliases": `#localpart:domain`, at most 255 bytes. A malformed alias is a
        // bad request, as for query/profile's user_id, and never reaches the provider, which a
        // worker relays to main (F-08).
        if (!auth::room_alias_is_valid(alias))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "room_alias is not a valid room alias")};
        }
        auto const result = runtime.directory_query_provider(alias);
        if (!result.found)
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "Room alias not found")};
        }
        auto servers_array = canonicaljson::Array{};
        for (auto const& s : result.servers)
        {
            servers_array.push_back(canonicaljson::Value{s});
        }
        auto response = canonicaljson::Object{};
        response.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{result.room_id}));
        response.push_back(canonicaljson::make_member("servers", canonicaljson::Value{std::move(servers_array)}));
        auto body = serialize_response_object(std::move(response));
        if (body.empty())
        {
            return {500U, "failed to serialize directory response"};
        }
        return {200U, std::move(body)};
    }

    // Spec: GET and POST /_matrix/federation/v1/publicRooms
    // ../../docs/matrix-v1.19-spec/server-server-api.md#published-room-directory
    //
    // The request is read here, in whichever process took it, so a bad one is refused before it costs a
    // relay; main reads the relayed copy again. The X-Matrix check and the per-origin request cap have
    // already run in handle_inbound_federation_request.
    [[nodiscard]] auto handle_public_rooms(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.public_rooms_provider)
        {
            return {501U, "public_rooms not implemented"};
        }
        auto const parsed =
            request.method == "POST"
                ? parse_public_rooms_body(request.body)
                : parse_public_rooms_query(core::query_parameter(request.target, "limit"),
                                           core::query_parameter(request.target, "since"),
                                           core::query_parameter(request.target, "include_all_networks"),
                                           core::query_parameter(request.target, "third_party_instance_id"));
        if (auto const* const refusal = std::get_if<PublicRoomsRefusal>(&parsed); refusal != nullptr)
        {
            return {400U, homeserver::matrix_error(refusal->errcode, refusal->message)};
        }
        auto body = runtime.public_rooms_provider(std::get<PublicRoomsRequest>(parsed));
        if (!body.has_value())
        {
            return {503U, homeserver::matrix_error("M_UNAVAILABLE", "The room directory is unavailable")};
        }
        return {200U, std::move(*body)};
    }

    [[nodiscard]] auto handle_query_profile(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.profile_query_provider)
        {
            return {501U, "query_profile not implemented"};
        }
        auto const user_id = core::query_parameter(request.target, "user_id");
        if (user_id.empty())
        {
            return {400U, homeserver::matrix_error("M_MISSING_PARAM", "query/profile requires a user_id parameter")};
        }
        // Spec: `user_id` is a user ID, so it must meet the identifier grammar
        // (Appendices, "User Identifiers" and "Server Name": a port is 1 to 5
        // digits). A malformed ID is a bad request, not a user that does not exist.
        if (!auth::user_id_is_valid_federated(user_id))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "user_id is not a valid user ID")};
        }
        // Spec v1.19 (query/profile, `field`): "Defined values are `displayname`,
        // `avatar_url` and `m.tz`. In addition to these servers MAY allow users to
        // set additional key/value pairs." Any key is therefore a valid request; a key the user has not set
        // (`m.tz` included, audit R18) is a field the user does not have, which the spec answers with 404:
        // "the queried field does not exist".
        auto const field = core::query_parameter(request.target, "field");
        auto const profile = runtime.profile_query_provider(user_id);
        if (!profile.found)
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "Profile not found")};
        }
        // 200: "If the user does not have a particular field set on their profile,
        // the server MUST either exclude it from the response body or give it the
        // value null." An unset field is left out, never sent as "".
        auto response = canonicaljson::Object{};
        if ((field.empty() || field == "displayname") && !profile.displayname.empty())
        {
            response.push_back(canonicaljson::make_member("displayname", canonicaljson::Value{profile.displayname}));
        }
        if ((field.empty() || field == "avatar_url") && !profile.avatar_url.empty())
        {
            response.push_back(canonicaljson::make_member("avatar_url", canonicaljson::Value{profile.avatar_url}));
        }
        // Spec: `field` may name `m.tz` or any additional key a user set, and then "the server MUST only return
        // the given field"; without it the full public profile, which includes them.
        if (auto const fields = canonicaljson::parse_lossless(profile.fields_json);
            fields.error == canonicaljson::ParseError::none)
        {
            if (auto const* const object = std::get_if<canonicaljson::Object>(&fields.value.storage());
                object != nullptr)
            {
                for (auto const& member : *object)
                {
                    if (member.key != "displayname" && member.key != "avatar_url" &&
                        (field.empty() || field == member.key))
                    {
                        response.push_back(canonicaljson::make_member(member.key, *member.value));
                    }
                }
            }
        }
        if (!field.empty() && response.empty())
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "Profile field not found")};
        }
        auto body = serialize_response_object(std::move(response));
        if (body.empty())
        {
            return {500U, "failed to serialize profile response"};
        }
        return {200U, std::move(body)};
    }

    [[nodiscard]] auto handle_query_keys(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.device_keys_query_provider)
        {
            return {501U, "query_keys not implemented"};
        }
        // Refused before the provider reads any table: a request names a bounded number of entries (ADR-0604).
        if (key_request_exceeds_entry_cap(request.body, "device_keys"))
        {
            return {413U, homeserver::matrix_error("M_TOO_LARGE", "user/keys/query names too many users and devices")};
        }
        auto body = runtime.device_keys_query_provider(request.body);
        if (body.empty())
        {
            return {400U, "user/keys/query body is malformed"};
        }
        return {200U, std::move(body)};
    }

    [[nodiscard]] auto handle_claim_keys(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.one_time_keys_claim_provider)
        {
            return {501U, "claim_keys not implemented"};
        }
        if (key_request_exceeds_entry_cap(request.body, "one_time_keys"))
        {
            return {413U, homeserver::matrix_error("M_TOO_LARGE", "user/keys/claim names too many users and devices")};
        }
        auto body = runtime.one_time_keys_claim_provider(request.body);
        if (body.empty())
        {
            // The provider judged the body or, over the worker's channel, could not say why it has no answer.
            return {400U, "user/keys/claim body is malformed or the claim failed"};
        }
        return {200U, std::move(body)};
    }

    // The provider judges the request and answers its own refusals; this only carries the verified origin and body.
    [[nodiscard]] auto handle_livekit_token(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.livekit_token_provider)
        {
            return {501U, "livekit_token not implemented"};
        }
        return runtime.livekit_token_provider(request.origin, request.body);
    }

    [[nodiscard]] auto handle_user_devices(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.user_devices_provider)
        {
            return {501U, "query_user_devices not implemented"};
        }
        // The same extraction main binds a worker's relay of this call to (GHSA-3p5v-vrg8-f545, ADR-0595).
        auto const path_user_id = user_devices_path_user_id(request.target);
        if (!path_user_id.has_value())
        {
            return {400U, "user/devices path is malformed"};
        }
        auto const& user_id = *path_user_id;
        // As for query/profile: a malformed user ID is a bad request, and is never looked up or
        // relayed to main by a worker (F-08).
        if (!auth::user_id_is_valid_federated(user_id))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "userId is not a valid user ID")};
        }
        auto body = runtime.user_devices_provider(user_id);
        if (body.empty())
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "User has no published devices")};
        }
        return {200U, std::move(body)};
    }

    // Extracts a percent-decoded single path segment that immediately follows
    // `prefix`. Returns an empty string when the target does not start with
    // `prefix` or has no segment after it.
    [[nodiscard]] auto extract_path_segment(std::string_view target, std::string_view prefix) -> std::string
    {
        auto const path = target.substr(0U, target.find('?'));
        if (path.size() <= prefix.size() || path.substr(0U, prefix.size()) != prefix)
        {
            return {};
        }
        return core::percent_decode(path.substr(prefix.size()));
    }

    // Maps a room-scoped read provider's outcome to the HTTP response. `forbidden`
    // is FED-2: the origin has no joined user in the room and the room is not
    // world readable; it carries no room data.
    [[nodiscard]] auto room_read_response(RoomReadResult result, std::string_view not_found_message,
                                          std::string_view malformed_message) -> FederationResponse
    {
        switch (result.status)
        {
        case RoomReadStatus::ok:
            if (!result.body.empty())
            {
                return {200U, std::move(result.body)};
            }
            return {404U, homeserver::matrix_error("M_NOT_FOUND", std::string{not_found_message})};
        case RoomReadStatus::forbidden:
            return {403U, homeserver::matrix_error("M_FORBIDDEN", "The requesting server is not in the room")};
        case RoomReadStatus::malformed:
            return {400U, homeserver::matrix_error("M_BAD_JSON", std::string{malformed_message})};
        case RoomReadStatus::too_large:
            // ADR-0284: as the spec's media download answers content "too large for the server
            // to serve".
            return {502U, homeserver::matrix_error("M_TOO_LARGE", "The answer is too large for this server to serve")};
        case RoomReadStatus::busy:
            // The shortage is this server's own, so the answer blames nobody and invites a later try (ADR-0935).
            return {503U, homeserver::matrix_error("M_UNAVAILABLE", "This server has no memory for the answer now")};
        case RoomReadStatus::not_found:
            break;
        }
        return {404U, homeserver::matrix_error("M_NOT_FOUND", std::string{not_found_message})};
    }

    [[nodiscard]] auto handle_query_event(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.event_query_provider)
        {
            return {501U, "query_event not implemented"};
        }
        auto const event_id = extract_path_segment(request.target, "/_matrix/federation/v1/event/");
        if (event_id.empty())
        {
            return {400U, "event path is malformed"};
        }
        // Appendices, "Event IDs": `$opaque_id`, at most 255 bytes (F-08).
        if (!opaque_id_is_well_formed(event_id, '$'))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "eventId path parameter is not an event ID")};
        }
        return room_read_response(runtime.event_query_provider(event_id, request.origin), "Event not found",
                                  "event request is malformed");
    }

    [[nodiscard]] auto handle_query_state(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.state_query_provider)
        {
            return {501U, "query_state not implemented"};
        }
        auto const room_id = extract_path_segment(request.target, "/_matrix/federation/v1/state/");
        if (room_id.empty())
        {
            return {400U, "state path is malformed"};
        }
        // Spec: the event_id query parameter is REQUIRED — the response is the
        // resolved state of the room as of that event.
        auto const event_id = core::query_parameter(request.target, "event_id");
        if (event_id.empty())
        {
            return {400U, homeserver::matrix_error("M_MISSING_PARAM", "event_id query parameter is required")};
        }
        return room_read_response(runtime.state_query_provider(room_id, event_id, request.origin),
                                  "Room state not found", "state request is malformed");
    }

    [[nodiscard]] auto handle_query_state_ids(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.state_ids_query_provider)
        {
            return {501U, "query_state_ids not implemented"};
        }
        auto const room_id = extract_path_segment(request.target, "/_matrix/federation/v1/state_ids/");
        if (room_id.empty())
        {
            return {400U, "state_ids path is malformed"};
        }
        // Spec: the event_id query parameter is REQUIRED — the response is the
        // resolved state IDs of the room as of that event.
        auto const event_id = core::query_parameter(request.target, "event_id");
        if (event_id.empty())
        {
            return {400U, homeserver::matrix_error("M_MISSING_PARAM", "event_id query parameter is required")};
        }
        return room_read_response(runtime.state_ids_query_provider(room_id, event_id, request.origin),
                                  "Room state not found", "state_ids request is malformed");
    }

    // The room and event IDs of `GET /event_auth/{roomId}/{eventId}`, each percent-decoded. nullopt
    // unless the path has exactly those two non-empty segments.
    struct EventAuthPath final
    {
        std::string room_id{};
        std::string event_id{};
    };

    [[nodiscard]] auto parse_event_auth_path(std::string_view target) -> std::optional<EventAuthPath>
    {
        auto constexpr prefix = std::string_view{"/_matrix/federation/v1/event_auth/"};
        auto const path = target.substr(0U, target.find('?'));
        if (path.size() <= prefix.size() || path.substr(0U, prefix.size()) != prefix)
        {
            return std::nullopt;
        }
        auto const rest = path.substr(prefix.size());
        auto const slash = rest.find('/');
        if (slash == std::string_view::npos || slash == 0U || slash + 1U >= rest.size() ||
            rest.find('/', slash + 1U) != std::string_view::npos)
        {
            return std::nullopt;
        }
        return EventAuthPath{core::percent_decode(rest.substr(0U, slash)),
                             core::percent_decode(rest.substr(slash + 1U))};
    }

    // Spec: GET /_matrix/federation/v1/event_auth/{roomId}/{eventId}
    // ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1event_authroomideventid
    [[nodiscard]] auto handle_event_auth(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.event_auth_query_provider)
        {
            return {501U, "event_auth not implemented"};
        }
        auto const path = parse_event_auth_path(request.target);
        if (!path.has_value())
        {
            return {400U, "event_auth path is malformed"};
        }
        // FED-2: the provider decides from the authenticated origin whether it may read the room.
        return room_read_response(runtime.event_auth_query_provider(path->room_id, path->event_id, request.origin),
                                  "Event not found", "event_auth request is malformed");
    }

    [[nodiscard]] auto handle_get_missing_events(FederationRuntimeState& runtime,
                                                 SignedFederationRequest const& request) -> FederationResponse
    {
        if (!runtime.missing_events_query_provider)
        {
            return {501U, "get_missing_events not implemented"};
        }
        auto const room_id = extract_path_segment(request.target, "/_matrix/federation/v1/get_missing_events/");
        if (room_id.empty())
        {
            return {400U, "get_missing_events path is malformed"};
        }
        return room_read_response(runtime.missing_events_query_provider(room_id, request.body, request.origin),
                                  "Room not found", "get_missing_events body is malformed");
    }

    // Spec: GET /_matrix/federation/v1/timestamp_to_event/{roomId}
    // ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1timestamp_to_eventroomid
    // Both query parameters are required; `ts` is an integer, `dir` is `f` or `b`.
    [[nodiscard]] auto handle_timestamp_to_event(FederationRuntimeState& runtime,
                                                 SignedFederationRequest const& request) -> FederationResponse
    {
        if (!runtime.timestamp_to_event_query_provider)
        {
            return {501U, "timestamp_to_event not implemented"};
        }
        auto const room_id = extract_path_segment(request.target, "/_matrix/federation/v1/timestamp_to_event/");
        if (room_id.empty())
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "timestamp_to_event path is malformed")};
        }
        auto const ts_text = core::query_parameter(request.target, "ts");
        auto const dir_text = core::query_parameter(request.target, "dir");
        auto ts = std::int64_t{0};
        auto const parsed = std::from_chars(ts_text.data(), ts_text.data() + ts_text.size(), ts);
        if (ts_text.empty() || parsed.ec != std::errc{} || parsed.ptr != ts_text.data() + ts_text.size())
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "ts must be an integer number of milliseconds")};
        }
        if (dir_text != "f" && dir_text != "b")
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "dir must be f or b")};
        }
        auto const direction = dir_text == "f" ? database::TimeDirection::forwards : database::TimeDirection::backwards;
        // FED-2: the provider decides from the authenticated origin whether it may read the room.
        return room_read_response(runtime.timestamp_to_event_query_provider(room_id, ts, direction, request.origin),
                                  "Unable to find an event near the timestamp", "timestamp_to_event is malformed");
    }

    [[nodiscard]] auto handle_space_hierarchy(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.space_hierarchy_provider)
        {
            return {501U, "space_hierarchy not implemented"};
        }
        auto const room_id = extract_path_segment(request.target, "/_matrix/federation/v1/hierarchy/");
        if (room_id.empty())
        {
            return {400U, "hierarchy path is malformed"};
        }
        auto const suggested_only_param = core::query_parameter(request.target, "suggested_only");
        auto suggested_only = bool{false};
        if (!suggested_only_param.empty() && suggested_only_param != "false" && suggested_only_param != "true")
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "suggested_only must be true or false")};
        }
        if (suggested_only_param == "true")
        {
            suggested_only = true;
        }
        auto body = runtime.space_hierarchy_provider(room_id, suggested_only, request.origin);
        if (body.empty())
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", "Room not found")};
        }
        return {200U, std::move(body)};
    }

    // The standard error response for a refused media download or thumbnail.
    // `too_large_status` is the endpoint's own status for content too large:
    // the spec gives the download 502 ("too large for the server to serve") and
    // the thumbnail 413 ("The local content is too large ... to thumbnail").
    [[nodiscard]] auto media_failure_response(media::LocalMediaDownloadResult const& result,
                                              std::uint16_t too_large_status) -> FederationResponse
    {
        // A media policy refusal (media_policy_decision).
        if (result.status == 403U)
        {
            return {403U, homeserver::matrix_error("M_FORBIDDEN", result.reason)};
        }
        if (result.status == 404U)
        {
            return {404U, homeserver::matrix_error("M_NOT_FOUND", result.reason)};
        }
        if (result.status == 451U)
        {
            return {451U, homeserver::matrix_error("M_NOT_FOUND", result.reason)};
        }
        // ADR-0212: a reserved media ID whose content has not been
        // uploaded. Spec: 504 with errcode M_NOT_YET_UPLOADED.
        if (result.status == 504U)
        {
            return {504U, homeserver::matrix_error("M_NOT_YET_UPLOADED", result.reason)};
        }
        if (result.status == 413U)
        {
            return {too_large_status, homeserver::matrix_error("M_TOO_LARGE", result.reason)};
        }
        if (result.status == 429U)
        {
            return {429U, homeserver::matrix_error("M_LIMIT_EXCEEDED", result.reason)};
        }
        return {result.status, homeserver::matrix_error("M_UNKNOWN", result.reason)};
    }

    // Spec: Matrix Server-Server API v1.19 — GET /_matrix/federation/v1/media/download/{mediaId}
    // URL: ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1mediadownloadmediaid
    //
    // Returns local media to an authenticated remote homeserver as a
    // multipart/mixed response. The first part is empty application/json metadata;
    // the second part carries the media bytes.
    [[nodiscard]] auto handle_media_download(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.media_download_provider)
        {
            return {501U, "media download not implemented"};
        }
        auto const media_id = extract_path_segment(request.target, "/_matrix/federation/v1/media/download/");
        if (media_id.empty())
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "mediaId is required")};
        }
        auto const result = runtime.media_download_provider(media_id);
        if (!result.ok)
        {
            return media_failure_response(result, 502U);
        }
        auto envelope =
            media::build_federation_media_download_body(result.content_type, result.bytes, result.upload_name);
        if (envelope.body.empty())
        {
            return {500U, "failed to build media response"};
        }
        auto response = FederationResponse{200U, std::move(envelope.body)};
        response.content_type = std::move(envelope.content_type);
        return response;
    }

    // A thumbnail dimension: one to five decimal digits, not zero. Anything else (empty, signed,
    // fractional, huge) is a request "the server cannot thumbnail" (400).
    [[nodiscard]] auto parse_thumbnail_dimension(std::string_view text) noexcept -> std::optional<std::uint32_t>
    {
        auto constexpr max_digits = std::size_t{5U};
        if (text.empty() || text.size() > max_digits)
        {
            return std::nullopt;
        }
        auto value = std::uint32_t{0U};
        for (auto const ch : text)
        {
            if (ch < '0' || ch > '9')
            {
                return std::nullopt;
            }
            value = value * 10U + static_cast<std::uint32_t>(ch - '0');
        }
        return value == 0U ? std::nullopt : std::optional<std::uint32_t>{value};
    }

    // Spec: GET /_matrix/federation/v1/media/thumbnail/{mediaId}
    // ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1mediathumbnailmediaid
    //
    // A thumbnail of local media for an authenticated remote homeserver, answered like a download:
    // multipart/mixed with an empty JSON part and the thumbnail bytes.
    [[nodiscard]] auto handle_media_thumbnail(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> FederationResponse
    {
        if (!runtime.media_thumbnail_provider)
        {
            return {501U, "media thumbnail not implemented"};
        }
        auto query = FederationThumbnailQuery{};
        query.media_id = extract_path_segment(request.target, "/_matrix/federation/v1/media/thumbnail/");
        if (query.media_id.empty())
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "mediaId is required")};
        }
        auto const width = parse_thumbnail_dimension(core::query_parameter(request.target, "width"));
        auto const height = parse_thumbnail_dimension(core::query_parameter(request.target, "height"));
        if (!width.has_value() || !height.has_value())
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "width and height must be positive integers")};
        }
        query.width = *width;
        query.height = *height;
        if (auto const method = core::query_parameter(request.target, "method"); method == "crop")
        {
            query.method = media::ThumbnailMethod::crop;
        }
        else if (!method.empty() && method != "scale")
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "method must be crop or scale")};
        }
        query.origin = request.origin;
        auto const result = runtime.media_thumbnail_provider(query);
        if (!result.ok)
        {
            return media_failure_response(result, 413U);
        }
        auto envelope =
            media::build_federation_media_download_body(result.content_type, result.bytes, result.upload_name);
        if (envelope.body.empty())
        {
            return {500U, "failed to build media response"};
        }
        auto response = FederationResponse{200U, std::move(envelope.body)};
        response.content_type = std::move(envelope.content_type);
        return response;
    }

    // Spec: PUT /_matrix/federation/v1/exchange_third_party_invite/{roomId}
    // ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1exchange_third_party_inviteroomid
    //
    // The invited user's server asks the inviting server to turn a third-party invite into a real invite. The caller is
    // authenticated (X-Matrix) and must be the invited user's own server: it is the server the identity server told
    // about the binding (ADR-0485). Everything in the body is the caller's; the signature on `signed` is checked
    // against the room's `m.room.third_party_invite` by the exchanger, in the process that holds the room.
    [[nodiscard]] auto handle_exchange_third_party_invite(FederationRuntimeState& runtime,
                                                          SignedFederationRequest const& request) -> FederationResponse
    {
        if (!runtime.third_party_invite_exchanger)
        {
            return {501U, "exchange_third_party_invite not implemented"};
        }
        auto const room_id =
            extract_path_segment(request.target, "/_matrix/federation/v1/exchange_third_party_invite/");
        if (!events::matrix_id_is_valid(room_id, '!'))
        {
            return {400U, homeserver::matrix_error("M_INVALID_PARAM", "roomId is not a room ID")};
        }
        auto parsed = parse_third_party_invite_exchange(request.body, room_id);
        if (!parsed.exchange.has_value())
        {
            return {400U, homeserver::matrix_error("M_BAD_JSON", parsed.reason)};
        }
        if (std::string{auth::user_id_server_name(parsed.exchange->target_user_id)} != request.origin)
        {
            return {403U, homeserver::matrix_error("M_FORBIDDEN", "the invited user is not on the requesting server")};
        }
        auto const result = runtime.third_party_invite_exchanger(*parsed.exchange, request.origin);
        if (!result.ok)
        {
            return {result.status,
                    homeserver::matrix_error(result.status == 403U ? "M_FORBIDDEN" : "M_UNKNOWN", result.reason)};
        }
        return {200U, "{}"};
    }

    [[nodiscard]] auto dispatch_non_transaction_endpoint(FederationRuntimeState& runtime,
                                                         SignedFederationRequest const& request,
                                                         FederationRoute const& route,
                                                         [[maybe_unused]] FederationRemoteRuntime& remote)
        -> FederationResponse
    {
        switch (route.endpoint)
        {
        case FederationEndpoint::make_join:
        case FederationEndpoint::make_leave:
        case FederationEndpoint::make_knock:
            return handle_make_membership(runtime, request, route);
        case FederationEndpoint::send_join:
        case FederationEndpoint::send_leave:
        case FederationEndpoint::send_knock:
            return handle_send_membership(runtime, request, route, remote);
        case FederationEndpoint::invite:
            return handle_invite(runtime, request, route, remote);
        case FederationEndpoint::backfill:
            return handle_backfill(runtime, request);
        case FederationEndpoint::query_directory:
            return handle_query_directory(runtime, request);
        case FederationEndpoint::public_rooms:
            return handle_public_rooms(runtime, request);
        case FederationEndpoint::query_profile:
            return handle_query_profile(runtime, request);
        case FederationEndpoint::query_keys:
            return handle_query_keys(runtime, request);
        case FederationEndpoint::claim_keys:
            return handle_claim_keys(runtime, request);
        case FederationEndpoint::query_user_devices:
            return handle_user_devices(runtime, request);
        case FederationEndpoint::livekit_token:
            return handle_livekit_token(runtime, request);
        case FederationEndpoint::query_event:
            return handle_query_event(runtime, request);
        case FederationEndpoint::query_state:
            return handle_query_state(runtime, request);
        case FederationEndpoint::query_state_ids:
            return handle_query_state_ids(runtime, request);
        case FederationEndpoint::event_auth:
            return handle_event_auth(runtime, request);
        case FederationEndpoint::get_missing_events:
            return handle_get_missing_events(runtime, request);
        case FederationEndpoint::space_hierarchy:
            return handle_space_hierarchy(runtime, request);
        case FederationEndpoint::timestamp_to_event:
            return handle_timestamp_to_event(runtime, request);
        case FederationEndpoint::media_download:
            return handle_media_download(runtime, request);
        case FederationEndpoint::media_thumbnail:
            return handle_media_thumbnail(runtime, request);
        case FederationEndpoint::exchange_third_party_invite:
            return handle_exchange_third_party_invite(runtime, request);
        case FederationEndpoint::edu:
            // Plain send_edu requests have always been a 200 stub; ingestion
            // happens through the transaction path which carries EDUs.
            return {200U, "accepted endpoint=" + std::string{federation_endpoint_name(route.endpoint)}};
        case FederationEndpoint::transaction:
            return {500U, "transaction endpoint mis-dispatched"};
        }
        return {500U, "unknown endpoint"};
    }

} // namespace

auto resolve_verification_key(FederationRuntimeState& runtime, std::string_view source, std::string_view server_name,
                              std::string_view key_id) -> VerificationKeyResolution
{
    auto resolution = resolve_admitted_sender_key(runtime, source, server_name, key_id);
    auto const locally_denied =
        !resolution.key.has_value() && resolution.failure == KeyResolutionFailureKind::local_resource_denial;
    return {std::move(resolution.key), locally_denied};
}

auto resolve_verification_key_caused_by(FederationRuntimeState& runtime, std::string_view causing_server,
                                        std::string_view server_name, std::string_view key_id)
    -> VerificationKeyResolution
{
    auto resolution = resolve_admitted_sender_key(runtime, {}, server_name, key_id, causing_server);
    auto const locally_denied =
        !resolution.key.has_value() && resolution.failure == KeyResolutionFailureKind::local_resource_denial;
    return {std::move(resolution.key), locally_denied};
}

auto resolve_join_state_key(FederationRuntimeState& runtime, std::string_view server_name, std::string_view key_id,
                            std::chrono::steady_clock::time_point deadline) -> std::optional<FederationKeyRecord>
{
    if (runtime.cached_pdu_key_lookup)
    {
        auto key = runtime.cached_pdu_key_lookup(server_name, key_id);
        if (key.has_value() && key->server_name == server_name && key->key_id == key_id)
        {
            return key;
        }
    }
    auto constexpr max_key_id_bytes = std::size_t{255U};
    if (!runtime.remote_key_resolver || !server_name_is_valid(server_name) || key_id.empty() ||
        key_id.size() > max_key_id_bytes)
    {
        return std::nullopt;
    }
    {
        auto guard = federation_guard(runtime);
        if (key_resolution_recently_failed(runtime, server_name, key_id, std::chrono::steady_clock::now()))
        {
            return std::nullopt;
        }
        // Wait, rather than refuse, for a slot under the same process-wide cap
        // every other resolution is admitted against (ADR-0155).
        auto const slot_free = [&runtime] {
            return runtime.key_resolutions_in_flight < std::max(runtime.config.key_resolution_max_in_flight, 1U);
        };
        if (!runtime.key_resolution_slot_released.wait_until(guard, deadline, slot_free))
        {
            return std::nullopt;
        }
        ++runtime.key_resolutions_in_flight;
    }
    auto const slot = KeyResolutionSlot{runtime};
    auto resolved = runtime.remote_key_resolver(server_name, key_id);
    if (!resolved.has_value())
    {
        remember_key_resolution_failure(runtime, server_name, key_id, std::chrono::steady_clock::now());
        return std::nullopt;
    }
    return std::move(resolved->signing_key);
}

auto load_server_signing_key(std::string_view server_name, std::string_view key_id, std::string_view key_material)
    -> FederationSigningKey
{
    if (!server_name_is_valid(server_name) || key_id.empty() || key_material.empty())
    {
        return {};
    }
    return {std::string{server_name}, std::string{key_id}, std::string{key_material}, true};
}

auto signing_key_summary(FederationSigningKey const& key) -> std::string
{
    return "server=" + key.server_name + " key_id=" + key.key_id +
           " loaded=" + std::string{key.loaded ? "true" : "false"};
}

auto make_federation_signature(std::string_view origin, std::string_view destination, std::string_view method,
                               std::string_view target, std::string_view body, std::span<std::uint8_t const> secret_key)
    -> std::string
{
    auto constexpr expected_secret_bytes = crypto::ed25519_secret_key_bytes;
    if (secret_key.size() != expected_secret_bytes)
    {
        // Key size mismatch means no signature can be produced. Log so operators
        // can detect misconfiguration without needing a debugger attached.
        log_diagnostic("signature.key_size_invalid", {
                                                         {"expected", std::to_string(expected_secret_bytes), false},
                                                         {"actual",   std::to_string(secret_key.size()),     false},
                                                         {"origin",   std::string{origin},                   false},
                                                         {"target",   std::string{target},                   false}
        });
        return {};
    }
    auto const payload = federation_request_payload(origin, destination, method, target, body);
    if (payload.error != canonicaljson::ParseError::none)
    {
        // Body could not be parsed as canonical JSON — signature will be empty.
        log_diagnostic("signature.payload_build_failed", {
                                                             {"origin",      std::string{origin},         false},
                                                             {"destination", std::string{destination},    false},
                                                             {"method",      std::string{method},         false},
                                                             {"target",      std::string{target},         false},
                                                             {"body_bytes",  std::to_string(body.size()), false}
        });
        return {};
    }
    // libsodium Ed25519 secret keys are [seed(32) | public_key(32)]. Derive and
    // log the embedded public key so operators can compare it against the value
    // published at /_matrix/key/v2/server to catch signing/publishing key mismatches.
    auto const pk_span = secret_key.subspan(32U);
    auto const embedded_pk = events::matrix_base64_from_bytes(
        std::string_view{reinterpret_cast<char const*>(pk_span.data()), pk_span.size()});
    log_diagnostic("signature.signing", {
                                            {"origin",        std::string{origin},                 false},
                                            {"destination",   std::string{destination},            false},
                                            {"method",        std::string{method},                 false},
                                            {"target",        std::string{target},                 false},
                                            {"embedded_pk",   embedded_pk,                         false},
                                            {"payload_bytes", std::to_string(payload.text.size()), false}
    });
    auto const signed_bytes = crypto::ed25519_sign_detached(
        std::span<unsigned char const>{reinterpret_cast<unsigned char const*>(secret_key.data()), secret_key.size()},
        payload.text);
    if (!signed_bytes.has_value())
    {
        return {};
    }
    return events::matrix_base64_from_bytes(signed_bytes->bytes);
}

auto has_x_matrix_scheme(std::string_view header_value) noexcept -> bool
{
    auto constexpr prefix = std::string_view{"X-Matrix "};
    if (header_value.size() < prefix.size())
    {
        return false;
    }
    auto const lower = [](char ch) noexcept {
        return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
    };
    for (auto index = std::size_t{0U}; index < prefix.size(); ++index)
    {
        if (lower(header_value[index]) != lower(prefix[index]))
        {
            return false;
        }
    }
    return true;
}

auto parse_x_matrix_authorization_header(std::string_view header_value) -> std::optional<XMatrixCredentials>
{
    auto constexpr prefix = std::string_view{"X-Matrix "};
    if (!has_x_matrix_scheme(header_value))
    {
        return std::nullopt;
    }
    auto remaining = header_value.substr(prefix.size());
    auto credentials = XMatrixCredentials{};
    auto origin_found = false;
    auto key_found = false;
    auto sig_found = false;
    while (!remaining.empty())
    {
        while (!remaining.empty() && (remaining.front() == ' ' || remaining.front() == '\t'))
        {
            remaining = remaining.substr(1U);
        }
        if (remaining.empty())
        {
            break;
        }
        auto const eq_pos = remaining.find('=');
        if (eq_pos == std::string_view::npos)
        {
            return std::nullopt;
        }
        auto name = remaining.substr(0U, eq_pos);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t'))
        {
            name = name.substr(0U, name.size() - 1U);
        }
        remaining = remaining.substr(eq_pos + 1U);
        while (!remaining.empty() && (remaining.front() == ' ' || remaining.front() == '\t'))
        {
            remaining = remaining.substr(1U);
        }
        if (remaining.empty())
        {
            return std::nullopt;
        }
        auto value = std::string{};
        if (remaining.front() == '"')
        {
            remaining = remaining.substr(1U);
            // Scan the quoted value per RFC 7230 §3.2.6: a backslash escapes the
            // next character, so an embedded `\"` is part of the value, not the
            // closing delimiter. Decode `\"`→`"` and `\\`→`\` (and any other
            // quoted-pair by dropping the backslash and keeping the following
            // char). A trailing lone backslash is malformed → reject (issue #321).
            auto closed = false;
            auto i = std::size_t{0U};
            for (; i < remaining.size(); ++i)
            {
                auto const ch = remaining[i];
                if (ch == '"')
                {
                    closed = true;
                    break;
                }
                if (ch == '\\')
                {
                    if (i + 1U >= remaining.size())
                    {
                        return std::nullopt; // lone trailing backslash
                    }
                    value.push_back(remaining[i + 1U]);
                    ++i;
                    continue;
                }
                value.push_back(ch);
            }
            if (!closed)
            {
                return std::nullopt;
            }
            remaining = remaining.substr(i + 1U);
        }
        else
        {
            // Unquoted parameter value. Spec (Request Authentication): values "must be
            // enclosed in quotes if they contain characters that are not allowed in
            // `token`s ... if a value is a valid `token`, it may or may not be enclosed
            // in quotes." A bare token is therefore legal and MUST be accepted —
            // rejecting it discards the entire request, which for
            // PUT /_matrix/federation/v1/send/{txnId} silently drops a peer's PDUs.
            // Anything outside the RFC 9110 §5.6.2 tchar set was required to be quoted,
            // so it is still malformed here.
            auto length = std::size_t{0U};
            while (length < remaining.size() && is_rfc9110_tchar(remaining[length]))
            {
                ++length;
            }
            if (length == 0U)
            {
                // `token` is 1*tchar, so an empty or illegal-first-character value is
                // malformed however it is delimited.
                return std::nullopt;
            }
            value = std::string{remaining.substr(0U, length)};
            remaining = remaining.substr(length);
            // A token ends at a comma or at whitespace before one. Anything else means
            // the value carried a character the sender was obliged to quote.
            if (!remaining.empty() && remaining.front() != ',' && remaining.front() != ' ' && remaining.front() != '\t')
            {
                return std::nullopt;
            }
        }
        if (name == "origin")
        {
            credentials.origin = value;
            origin_found = true;
        }
        else if (name == "key")
        {
            credentials.key_id = value;
            key_found = true;
        }
        else if (name == "sig")
        {
            credentials.signature = value;
            sig_found = true;
        }
        else if (name == "destination")
        {
            credentials.destination = value;
        }
        while (!remaining.empty() && (remaining.front() == ' ' || remaining.front() == '\t'))
        {
            remaining = remaining.substr(1U);
        }
        if (!remaining.empty() && remaining.front() == ',')
        {
            remaining = remaining.substr(1U);
        }
    }
    if (!origin_found || !key_found || !sig_found || credentials.origin.empty() || credentials.key_id.empty() ||
        credentials.signature.empty())
    {
        return std::nullopt;
    }
    return credentials;
}

auto verify_signed_federation_request(SignedFederationRequest const& request, FederationKeyRecord const& key)
    -> FederationDecision
{
    if (request.origin != key.server_name || request.key_id != key.key_id)
    {
        return make_decision(false, 403U, "request signing key does not match origin");
    }
    // server-server-api.md, Publishing keys: old_verify_keys "are only valid
    // for signing events", never for a federation request.
    if (key.retired)
    {
        return make_decision(false, 403U, "request signing key is retired");
    }
    if (key.valid_until_ts != 0U && request.now_ts > key.valid_until_ts)
    {
        return make_decision(false, 403U, "request signing key has expired");
    }
    auto const payload =
        federation_request_payload(request.origin, request.destination, request.method, request.target, request.body);
    // A body that is not JSON gives nothing to check a signature against, so it says nothing about the signature.
    if (payload.error != canonicaljson::ParseError::none)
    {
        if (payload.error == canonicaljson::ParseError::memory_unavailable)
        {
            return make_decision(false, 503U, std::string{memory_unavailable_reason});
        }
        return make_decision(false, 400U, "request body is not valid JSON");
    }
    auto const signature = events::matrix_bytes_from_base64(request.signature);
    auto const verify_result = crypto::ed25519_verify(crypto::Ed25519PublicKey{std::string{key.public_key_bytes}},
                                                      payload.text, crypto::Ed25519Signature{std::string{signature}});
    if (!verify_result.valid)
    {
        return make_decision(false, 403U, "request signature verification failed");
    }
    auto const boundary = verify_federation_request_signature(
        {request.origin, request.key_id, request.signature, request.canonical_json_verified});
    if (!boundary.accepted)
    {
        return make_decision(false, 403U, boundary.reason);
    }
    return make_decision(true, 200U, {});
}

auto make_federation_runtime_state(RuntimeFederationConfig config) -> FederationRuntimeState
{
    auto runtime = FederationRuntimeState{};
    runtime.config = std::move(config);
    return runtime;
}

auto upsert_remote(FederationRuntimeState& runtime, FederationRemoteRuntime remote) -> void
{
    auto guard = federation_guard(runtime);
    auto* existing = find_remote(runtime, remote.server_name);
    if (existing != nullptr)
    {
        *existing = std::move(remote);
        return;
    }
    runtime.remotes.push_back(std::move(remote));
}

auto operator_policy_refusal(FederationRuntimeState const& runtime, std::string_view server_name) -> std::string
{
    if (server_name.empty() || server_name == runtime.config.server_name)
    {
        return {};
    }
    auto policy = federation_server_policy(runtime.config, server_name);
    if (!policy.allowed)
    {
        return std::move(policy.reason);
    }
    return runtime.server_policy_refusal_provider ? runtime.server_policy_refusal_provider(server_name) : std::string{};
}

auto authorize_federation_pdu(FederationPdu const& pdu, std::string_view expected_origin) -> FederationDecision
{
    return authorize_federation_pdu(pdu, expected_origin, std::nullopt);
}

auto authorize_federation_pdu(FederationPdu const& pdu, [[maybe_unused]] std::string_view expected_origin,
                              std::optional<FederationKeyRecord> const& key) -> FederationDecision
{
    if (pdu.event_id.empty() || pdu.room_id.empty() || pdu.event_type.empty() || pdu.sender.empty())
    {
        return make_decision(false, 400U, "PDU is missing required fields");
    }
    // Spec (SS API §signing-events): the PDU MUST carry a signature from the
    // sender's homeserver — sender_domain(pdu.sender) — not necessarily from
    // the transport origin. The origin is the TLS peer that sent this transaction
    // and may be a relay forwarding the event on behalf of the true author.
    auto const pdu_sender_domain = sender_domain(pdu.sender);
    auto const signature = verify_federation_event_signatures(pdu.signatures, pdu_sender_domain);
    if (!signature.accepted)
    {
        return make_decision(false, 403U, signature.reason);
    }
    // Fail-closed (#270): the sender's Ed25519 signature cannot be verified without
    // the sender domain's public signing key, so a PDU whose key is unavailable MUST
    // be rejected rather than admitted to the event graph. This closes the relayed-PDU
    // fail-open path (a transport origin forwards an event whose sender-domain key was
    // never resolved) and the test-only no-key path. Spec §signing-events: every PDU
    // MUST carry a verifiable signature from the sender's homeserver; unverified events
    // are silently dropped (src/federation/CLAUDE.md rule 2).
    if (!key.has_value() || key->server_name != pdu_sender_domain)
    {
        return make_decision(false, 403U, "sender domain signing key unavailable");
    }
    auto const room_ver = pdu.room_version.empty() ? std::string{"12"} : pdu.room_version;
    auto const* room_version = rooms::find_room_version_policy(room_ver);
    if (room_version == nullptr)
    {
        return make_decision(false, 500U, "room version policy is unavailable");
    }
    if (!pdu.json.empty())
    {
        auto const parsed = canonicaljson::parse_lossless(pdu.json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return make_decision(false, 400U, "PDU JSON is not canonical-parseable");
        }
        auto const validity = check_signing_key_valid_for_event(*key, parsed.value, *room_version);
        if (!validity.accepted)
        {
            return validity;
        }
        auto const& public_key = key->public_key_bytes;
        auto verifier = FederationEd25519Verifier{};
        // Use key->server_name (the sender domain) to look up the right signature
        // entry in the PDU's signatures object — correct for both direct and relayed PDUs.
        auto const verified =
            events::verify_event_signature(parsed.value, *room_version, {key->server_name, key->key_id},
                                           crypto::Ed25519PublicKey{public_key}, verifier);
        if (!verified.valid)
        {
            return make_decision(false, 403U, verified.error);
        }
    }
    else
    {
        return make_decision(false, 400U, "comma-delimited PDUs require JSON for cryptographic verification");
    }
    // Event-authorization rules (authorize_event_against_auth_events) are enforced
    // in the pdu_sink before persistence — see LocalHttpRouter.cpp wire_federation_callbacks_impl.
    return make_decision(true, 200U, {});
}

[[nodiscard]] auto verify_event_signature_for_server(canonicaljson::Value const& event,
                                                     rooms::RoomVersionPolicy const& room_version,
                                                     std::string_view server_name, FederationKeyRecord const& key,
                                                     crypto::Ed25519Provider& provider) -> FederationDecision
{
    auto const validity = check_signing_key_valid_for_event(key, event, room_version);
    if (!validity.accepted)
    {
        return validity;
    }
    auto const verified = events::verify_event_signature(event, room_version, {std::string{server_name}, key.key_id},
                                                         crypto::Ed25519PublicKey{key.public_key_bytes}, provider);
    if (!verified.valid)
    {
        return make_decision(false, 403U, verified.error);
    }
    return make_decision(true, 200U, {});
}

namespace
{

    // True for a signing key identifier whose algorithm this server
    // understands (appendices.md "Checking for a Signature", step 2).
    [[nodiscard]] auto signing_key_algorithm_is_supported(std::string_view key_id) noexcept -> bool
    {
        auto constexpr ed25519_prefix = std::string_view{"ed25519:"};
        return key_id.size() > ed25519_prefix.size() && key_id.starts_with(ed25519_prefix);
    }

    // The sender-signature loop (audit R05, ADR-0183). server-server-api.md
    // "Validating hashes and signatures on received events": "If a signature is
    // from an unknown or expired key, it is skipped" and "If all signatures
    // from known unexpired keys from the originating server(s) are found to be
    // valid, the expected content hash is calculated". So every listed key that
    // resolves and is valid at the event's origin_server_ts must verify, and at
    // least one must (appendices.md "Checking for a Signature", step 3: no
    // verification key, the check fails). A local admission denial or the
    // deadline leaves a key's status unknown, so the outcome is a retryable
    // 503 / 504 rather than a verdict, even when another key verified.
    [[nodiscard]] auto verify_every_known_listed_key(
        canonicaljson::Value const& event, rooms::RoomVersionPolicy const& room_version, std::string_view server_name,
        std::vector<std::string> const& key_ids, SignatureKeyResolver const& resolve_key,
        crypto::Ed25519Provider& provider, std::chrono::steady_clock::time_point deadline) -> FederationDecision
    {
        auto verified = std::size_t{0U};
        auto locally_denied = false;
        for (auto const& key_id : key_ids)
        {
            if (std::chrono::steady_clock::now() >= deadline)
            {
                return make_decision(false, 504U, "signing-key resolution exceeded the caller's deadline");
            }
            auto const resolved = resolve_key ? resolve_key(server_name, key_id) : VerificationKeyResolution{};
            if (resolved.locally_denied)
            {
                locally_denied = true;
                continue;
            }
            // Unknown: skipped. A key filed under another server is no key of
            // this one, so it is unknown too.
            if (!resolved.key.has_value() || resolved.key->server_name != server_name)
            {
                continue;
            }
            auto const validity = check_signing_key_valid_for_event(*resolved.key, event, room_version);
            if (!validity.accepted)
            {
                if (validity.status == 400U)
                {
                    return validity;
                }
                // Expired before the event was sent: skipped.
                continue;
            }
            auto const signature =
                events::verify_event_signature(event, room_version, {std::string{server_name}, key_id},
                                               crypto::Ed25519PublicKey{resolved.key->public_key_bytes}, provider);
            if (!signature.valid)
            {
                return make_decision(false, 403U, "signature by a known key does not verify: " + signature.error);
            }
            ++verified;
        }
        if (locally_denied)
        {
            return make_decision(false, 503U, "local signing-key resolution admission unavailable");
        }
        if (verified == 0U)
        {
            return make_decision(false, 403U, "no listed signing key of the server is known and unexpired");
        }
        return make_decision(true, 200U, {});
    }

} // namespace

auto signature_key_ids_for_server(std::vector<events::EventSignature> const& signatures, std::string_view server_name)
    -> std::vector<std::string>
{
    auto key_ids = std::vector<std::string>{};
    for (auto const& signature : signatures)
    {
        if (key_ids.size() == max_signature_keys_per_server)
        {
            break;
        }
        if (signature.server_name != server_name || !signing_key_algorithm_is_supported(signature.key_id) ||
            std::ranges::find(key_ids, signature.key_id) != key_ids.end())
        {
            continue;
        }
        key_ids.push_back(signature.key_id);
    }
    return key_ids;
}

auto lists_too_many_signature_keys(std::vector<events::EventSignature> const& signatures, std::string_view server_name)
    -> bool
{
    auto key_ids = std::vector<std::string_view>{};
    for (auto const& signature : signatures)
    {
        if (signature.server_name != server_name || !signing_key_algorithm_is_supported(signature.key_id) ||
            std::ranges::find(key_ids, std::string_view{signature.key_id}) != key_ids.end())
        {
            continue;
        }
        key_ids.push_back(signature.key_id);
        if (key_ids.size() > max_signature_keys_per_server)
        {
            return true;
        }
    }
    return false;
}

auto verify_server_signatures_on_event(canonicaljson::Value const& event, rooms::RoomVersionPolicy const& room_version,
                                       std::string_view server_name,
                                       std::vector<events::EventSignature> const& signatures,
                                       SignatureKeyResolver const& resolve_key, crypto::Ed25519Provider& provider,
                                       std::chrono::steady_clock::time_point deadline) -> FederationDecision
{
    if (lists_too_many_signature_keys(signatures, server_name))
    {
        return make_decision(false, 403U, "event lists more signing keys for the server than are checked");
    }
    auto const key_ids = signature_key_ids_for_server(signatures, server_name);
    if (key_ids.empty())
    {
        return make_decision(false, 403U, "event carries no supported signature from the server");
    }
    return verify_every_known_listed_key(event, room_version, server_name, key_ids, resolve_key, provider, deadline);
}

auto authorize_federation_pdu_sender(FederationPdu const& pdu, std::optional<FederationKeyRecord> const& known_key,
                                     SignatureKeyResolver const& resolve_key,
                                     std::chrono::steady_clock::time_point deadline) -> FederationDecision
{
    if (pdu.event_id.empty() || pdu.room_id.empty() || pdu.event_type.empty() || pdu.sender.empty())
    {
        return make_decision(false, 400U, "PDU is missing required fields");
    }
    auto const pdu_sender_domain = sender_domain(pdu.sender);
    auto const presence = verify_federation_event_signatures(pdu.signatures, pdu_sender_domain);
    if (!presence.accepted)
    {
        return make_decision(false, 403U, presence.reason);
    }
    if (pdu.json.empty())
    {
        return make_decision(false, 400U, "comma-delimited PDUs require JSON for cryptographic verification");
    }
    auto const* room_version =
        rooms::find_room_version_policy(pdu.room_version.empty() ? std::string{"12"} : pdu.room_version);
    if (room_version == nullptr)
    {
        return make_decision(false, 500U, "room version policy is unavailable");
    }
    auto const parsed = canonicaljson::parse_lossless(pdu.json);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return make_decision(false, 400U, "PDU JSON is not canonical-parseable");
    }
    // The key already in hand (a direct request's X-Matrix key) costs no
    // lookup when it is one of the sender's listed keys.
    auto const known_is_sender_key = known_key.has_value() && known_key->server_name == pdu_sender_domain;
    auto const resolve = [&](std::string_view server_name, std::string_view key_id) -> VerificationKeyResolution {
        if (known_is_sender_key && server_name == known_key->server_name && key_id == known_key->key_id)
        {
            return {known_key};
        }
        return resolve_key ? resolve_key(server_name, key_id) : VerificationKeyResolution{};
    };
    auto verifier = FederationEd25519Verifier{};
    return verify_server_signatures_on_event(parsed.value, *room_version, pdu_sender_domain, pdu.signatures, resolve,
                                             verifier, deadline);
}

auto join_authorising_signature_key(canonicaljson::Value const& event) -> std::optional<AuthorisingSignatureKey>
{
    auto const* root = std::get_if<canonicaljson::Object>(&event.storage());
    auto const* type = root == nullptr ? nullptr : find_canonical_member(*root, "type");
    auto const* type_text = type == nullptr ? nullptr : std::get_if<std::string>(&type->storage());
    if (type_text == nullptr || *type_text != "m.room.member")
    {
        return std::nullopt;
    }
    // The rule applies when content HAS the key (rule 4.2). A value that is
    // not a user ID denotes no homeserver: report it with an empty
    // server_name, which the verifier refuses, rather than as an absent key.
    auto const* content = find_canonical_member(*root, "content");
    auto const* content_obj = content == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&content->storage());
    auto const* authorised =
        content_obj == nullptr ? nullptr : find_canonical_member(*content_obj, "join_authorised_via_users_server");
    if (authorised == nullptr)
    {
        return std::nullopt;
    }
    auto const* authorised_user = std::get_if<std::string>(&authorised->storage());
    if (authorised_user == nullptr || !auth::user_id_is_valid_federated(*authorised_user))
    {
        return AuthorisingSignatureKey{};
    }
    auto key = AuthorisingSignatureKey{std::string{auth::user_id_server_name(*authorised_user)}, {}};
    if (key.server_name.empty())
    {
        return AuthorisingSignatureKey{};
    }
    // The key IDs the event lists under the authorising server, in the event's
    // own (canonical) order, up to max_authorising_signature_keys.
    auto const* signatures = find_canonical_member(*root, "signatures");
    auto const* signatures_obj =
        signatures == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&signatures->storage());
    auto const* server_signatures =
        signatures_obj == nullptr ? nullptr : find_canonical_member(*signatures_obj, key.server_name);
    auto const* server_signatures_obj =
        server_signatures == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&server_signatures->storage());
    if (server_signatures_obj != nullptr)
    {
        for (auto const& member : *server_signatures_obj)
        {
            if (key.key_ids.size() == max_authorising_signature_keys)
            {
                break;
            }
            // Only identifiers of an algorithm this server understands count
            // toward the cap (appendices.md "Checking for a Signature", step 2).
            if (signing_key_algorithm_is_supported(member.key))
            {
                key.key_ids.push_back(member.key);
            }
        }
    }
    return key;
}

auto verify_join_authorising_server_signature(canonicaljson::Value const& event,
                                              rooms::RoomVersionPolicy const& room_version,
                                              AuthorisingKeyResolver const& resolve_key,
                                              crypto::Ed25519Provider& provider,
                                              std::chrono::steady_clock::time_point deadline) -> FederationDecision
{
    // rooms/v8.md rule 4.2 introduced this rule ("New in this version"); in room versions 3 to 7 the
    // property is ordinary content, and refusing an event for it would strand every descendant that
    // the other servers accepted (F-38, ADR-0356).
    if (!room_version.restricted_join_rule)
    {
        return make_decision(true, 200U, {});
    }
    auto const signature_key = join_authorising_signature_key(event);
    if (!signature_key.has_value())
    {
        return make_decision(true, 200U, {});
    }
    auto const& authorising_server = signature_key->server_name;
    if (authorising_server.empty())
    {
        return make_decision(false, 403U, "join_authorised_via_users_server is not a user ID");
    }
    if (signature_key->key_ids.empty())
    {
        return make_decision(false, 403U, "restricted join PDU lacks a signature from the authorising user's server");
    }

    if (!resolve_key)
    {
        return make_decision(false, 403U, "could not resolve authorising user's server signing key");
    }
    // Any one of the authorising server's keys satisfies the rule, so try each
    // listed key (at most max_authorising_signature_keys) until one verifies.
    // A local admission denial on any candidate leaves the outcome unknown, so
    // it wins over a refusal: the caller retries rather than rejects. So does
    // running out of the caller's time before every candidate was tried.
    auto locally_denied = false;
    auto out_of_time = false;
    auto refusal = std::string{"could not resolve authorising user's server signing key"};
    for (auto const& authorising_key_id : signature_key->key_ids)
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            out_of_time = true;
            break;
        }
        auto const resolved = resolve_key(authorising_server, authorising_key_id);
        if (resolved.locally_denied)
        {
            locally_denied = true;
            continue;
        }
        if (!resolved.key.has_value())
        {
            continue;
        }
        if (resolved.key->server_name != authorising_server)
        {
            refusal = "resolved authorising key does not match expected server";
            continue;
        }
        auto decision =
            verify_event_signature_for_server(event, room_version, authorising_server, *resolved.key, provider);
        if (decision.accepted)
        {
            return decision;
        }
        refusal = std::move(decision.reason);
    }
    if (locally_denied)
    {
        return make_decision(false, 503U, "local signing-key resolution admission unavailable");
    }
    if (out_of_time)
    {
        return make_decision(false, 504U, "authorising-server key resolution exceeded the caller's deadline");
    }
    return make_decision(false, 403U, refusal);
}

auto verify_join_authorising_server_signature(canonicaljson::Value const& event,
                                              rooms::RoomVersionPolicy const& room_version,
                                              AuthorisingKeyResolver const& resolve_key,
                                              std::chrono::steady_clock::time_point deadline) -> FederationDecision
{
    auto verifier = FederationEd25519Verifier{};
    return verify_join_authorising_server_signature(event, room_version, resolve_key, verifier, deadline);
}

auto authorize_federation_pdu(FederationPdu const& pdu, [[maybe_unused]] std::string_view expected_origin,
                              std::optional<FederationKeyRecord> const& key,
                              RemoteKeyResolver const& remote_key_resolver, crypto::Ed25519Provider& provider)
    -> FederationDecision
{
    // A RemoteKeyResolver reports no local admission denial, so a failed
    // lookup here is reported as unresolved.
    auto const resolve_key = [&remote_key_resolver](std::string_view server_name,
                                                    std::string_view key_id) -> VerificationKeyResolution {
        if (!remote_key_resolver)
        {
            return {};
        }
        auto resolved = remote_key_resolver(server_name, key_id);
        if (!resolved.has_value())
        {
            return {};
        }
        return {std::move(resolved->signing_key)};
    };
    // R05: every key ID listed for the sender's server, `key` first.
    auto const sender_decision = authorize_federation_pdu_sender(pdu, key, resolve_key);
    if (!sender_decision.accepted)
    {
        return sender_decision;
    }

    auto const* room_version =
        rooms::find_room_version_policy(pdu.room_version.empty() ? std::string{"12"} : pdu.room_version);
    if (room_version == nullptr)
    {
        return make_decision(false, 500U, "room version policy is unavailable");
    }

    auto const parsed = canonicaljson::parse_lossless(pdu.json);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return make_decision(false, 400U, "PDU JSON is not canonical-parseable");
    }
    return verify_join_authorising_server_signature(parsed.value, *room_version, resolve_key, provider);
}

auto check_signing_key_valid_for_event(FederationKeyRecord const& key, canonicaljson::Value const& event,
                                       rooms::RoomVersionPolicy const& room_version) -> FederationDecision
{
    // rooms/v5.md, "Signing key validity period": the key's valid_until_ts
    // MUST be at least the event's origin_server_ts. Versions 1-4 ignore
    // valid_until_ts (ADR-0075).
    if (room_version.ignores_key_validity)
    {
        return make_decision(true, 200U, {});
    }
    auto const* root = std::get_if<canonicaljson::Object>(&event.storage());
    auto const* ts_value = root == nullptr ? nullptr : find_canonical_member(*root, "origin_server_ts");
    auto const* ts = ts_value == nullptr ? nullptr : std::get_if<std::int64_t>(&ts_value->storage());
    if (ts == nullptr || *ts < 0)
    {
        return make_decision(false, 400U, "PDU origin_server_ts is missing or invalid");
    }
    // A retired key (old_verify_keys) verifies an event only if it was sent
    // before the key expired; a missing expired_ts fails closed.
    if (key.retired && (key.expired_ts == 0U || static_cast<std::uint64_t>(*ts) >= key.expired_ts))
    {
        return make_decision(false, 403U, "sender domain signing key expired before the event was sent");
    }
    if (key.valid_until_ts < static_cast<std::uint64_t>(*ts))
    {
        return make_decision(false, 403U, "sender domain signing key expired before the event was sent");
    }
    return make_decision(true, 200U, {});
}

auto parse_federation_pdu(std::string_view encoded) -> FederationPdu
{
    return parse_federation_pdu(encoded, {});
}

auto parse_federation_pdu(std::string_view encoded, RoomVersionResolver const& version_resolver) -> FederationPdu
{
    if (!encoded.empty() && encoded.front() == '{')
    {
        auto const parsed = canonicaljson::parse_lossless(encoded);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return {};
        }
        auto const envelope = events::parse_event_envelope(parsed.value);
        if (!envelope.error.empty())
        {
            return {};
        }
        // Resolve room version from the room's m.room.create state when the
        // resolver is available; fall back to "12" for unknown rooms, which the
        // resolver answers with an empty string (as parse_inbound_pdu_envelope does).
        auto const resolved = version_resolver ? version_resolver(envelope.event.room_id) : std::string{};
        auto const room_ver = resolved.empty() ? std::string{"12"} : resolved;
        auto const* room_version = rooms::find_room_version_policy(room_ver);
        if (room_version == nullptr)
        {
            return {};
        }
        auto id = events::make_reference_hash_event_id(parsed.value, *room_version);
        return {id.event_id,
                room_id_for_received_event(envelope.event.room_id, envelope.event.event_type, id.event_id),
                envelope.event.event_type,
                envelope.event.sender,
                envelope.event.signatures,
                std::string{encoded},
                room_ver};
    }
    auto const fields = split_fields(encoded, ',');
    if (fields.size() != 7U || fields[6].empty())
    {
        return {};
    }
    // Comma-delimited PDUs do not carry a room version; default to "12".
    return {fields[0], fields[1], fields[2], fields[3], {{fields[4], fields[5], fields[6]}}, {}, "12"};
}

namespace
{

    // Outcome of resolving an inbound request's remote record and policy state
    // (#323 verify/handle split). On success `accepted` is true, `route_match`
    // holds the matched federation route, and `remote` points into `runtime`
    // (non-null). On failure `accepted` is false and `error` is the response to
    // return to the peer.
    struct InboundResolveOutcome final
    {
        bool accepted{false};
        FederationRouteMatch route_match{};
        FederationRemoteRuntime remote{};
        FederationResponse error{};
    };

    // Block A of the inbound pipeline: route match, TLS origin check, server
    // policy, remote key resolution (with cache refresh), discovery policy, and
    // trust policy. Shared by the main-process signature verifier and the
    // (worker-side) full handler so both walk the same gating sequence.
    [[nodiscard]] auto resolve_inbound_remote(FederationRuntimeState& runtime, SignedFederationRequest const& request)
        -> InboundResolveOutcome
    {
        auto const route_match = match_federation_route(request.method, request.target);
        if (!route_match.matched)
        {
            log_diagnostic(
                "request.route_not_found",
                {
                    {"method", request.method, false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"status", "404", false},
                    {"reason", route_match.reason, false}
            });
            // Spec (M_UNRECOGNIZED): an endpoint this server does not implement is 404
            // M_UNRECOGNIZED, as the client API answers; standard_error_body's status default
            // (M_NOT_FOUND) is for a resource that does not exist.
            return {
                .accepted = false, .error = {404U, homeserver::matrix_error("M_UNRECOGNIZED", route_match.reason)}
            };
        }
        // #323 / ADR-0110: when the main process has already verified the X-Matrix
        // signature and forwarded only the verified identity over the authenticated
        // IPC channel, the worker does not need its own remote resolver for read
        // endpoints that never consume the remote's signing key. Build a minimal
        // remote record from the verified identity so those endpoints can be
        // dispatched without requiring the worker to rediscover the peer. Server,
        // discovery and trust policy were already applied in main. Endpoints that
        // need the remote's signing key (membership accepts, invites, /send PDUs
        // where origin equals sender domain) keep the full resolution path.
        if (request.signature_verified)
        {
            switch (route_match.route.endpoint)
            {
            case FederationEndpoint::transaction:
            case FederationEndpoint::send_join:
            case FederationEndpoint::send_leave:
            case FederationEndpoint::send_knock:
            case FederationEndpoint::invite:
                break;
            default: {
                auto synthetic_remote = FederationRemoteRuntime{};
                synthetic_remote.server_name = request.origin;
                synthetic_remote.signing_key = {request.origin, request.key_id, 0U, std::string{}};
                return {.accepted = true,
                        .route_match = route_match,
                        .remote = std::move(synthetic_remote),
                        .error = FederationResponse{}};
            }
            }
        }
        // No TLS-peer-name-vs-X-Matrix-origin cross-check here: inbound Matrix
        // federation TLS is one-way (the originating server presents no client
        // certificate) and SNI on this connection carries our own hostname, not
        // theirs. There is no legitimate source for a peer server name on an
        // inbound connection to compare against, so no such check belongs here.
        // X-Matrix Ed25519 signature verification (below) is the actual,
        // fail-closed authentication gate for inbound federation requests.
        auto const server_policy = federation_server_policy(runtime.config, request.origin);
        if (!server_policy.allowed)
        {
            log_diagnostic(
                "request.rejected",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", "403", false},
                    {"reason", server_policy.reason, false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, server_policy.reason);
            return {
                .accepted = false, .error = {403U, server_policy.reason}
            };
        }
        auto remote = remote_snapshot(runtime, request.origin);
        if (!remote.has_value() && runtime.remote_key_resolver)
        {
            // Unknown remote: try the injected resolver to discover, fetch, and
            // verify the remote's published signing keys, then upsert a full
            // runtime record so the discovery/trust policy checks below have
            // something to validate against. The resolver caches through the
            // persistent store, so subsequent requests see the new record
            // without another network round-trip.
            // #487: this runs BEFORE the signature is checked -- verifying it
            // needs the key -- so it is reachable by an unauthenticated sender
            // naming any origin they like, and has to be budgeted.
            auto const cache_served = key_resolution_is_cache_served(runtime, request.origin, request.key_id);
            auto const admission =
                cache_served ? KeyResolutionAdmission{true, {}}
                             : admit_key_resolution(runtime, request.remote_addr, request.origin, request.key_id);
            if (!admission.allowed)
            {
                log_diagnostic(
                    "key_resolution.throttled",
                    {
                        {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                         false},
                        {"reason", admission.reason, false}
                },
                    observability::LogEventSeverity::warning);
                audit_federation(runtime, "federation.rejected", request.origin, request.target, admission.reason);
                return {
                    .accepted = false, .error = {429U, admission.reason}
                };
            }
            auto const slot = KeyResolutionSlot{runtime, !cache_served};
            auto resolved = runtime.remote_key_resolver(request.origin, request.key_id);
            if (!resolved.has_value())
            {
                remember_key_resolution_failure(runtime, request.origin, request.key_id,
                                                std::chrono::steady_clock::now());
            }
            // A retired key never authenticates a request (Publishing keys).
            if (resolved.has_value() && !resolved->signing_key.retired)
            {
                if (resolved->server_name.empty())
                {
                    resolved->server_name = std::string{request.origin};
                }
                if (resolved->trust.reputation_score == 0U)
                {
                    resolved->trust.reputation_score = 100U;
                }
                upsert_remote(runtime, std::move(*resolved));
                remote = remote_snapshot(runtime, request.origin);
            }
        }
        if (!remote.has_value())
        {
            log_diagnostic(
                "request.rejected",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", "403", false},
                    {"reason", "remote is unknown", false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, "remote is unknown");
            return {
                .accepted = false, .error = {403U, "remote is unknown"}
            };
        }
        // Known remote, but the cached key doesn't match the request key_id or
        // has expired: try the resolver to refresh before falling back to the
        // stored record. Federation peers rotate keys, so the cache must follow.
        // We keep the existing discovery/trust state and only swap in the new
        // signing key — discovery doesn't change just because a key rotated.
        auto const cached_key_id_mismatches = remote->signing_key.key_id != request.key_id;
        auto const cached_key_expired =
            remote->signing_key.valid_until_ts != 0U && request.now_ts >= remote->signing_key.valid_until_ts;
        if (runtime.remote_key_resolver && (cached_key_id_mismatches || cached_key_expired))
        {
            auto cached_key = runtime.cached_pdu_key_lookup
                                  ? runtime.cached_pdu_key_lookup(request.origin, request.key_id)
                                  : std::nullopt;
            if (cached_key.has_value() && !cached_key->retired && cached_key->server_name == request.origin &&
                cached_key->key_id == request.key_id && !cached_key->public_key_bytes.empty() &&
                (cached_key->valid_until_ts == 0U || request.now_ts < cached_key->valid_until_ts))
            {
                // A known peer already carries discovery/trust state. Rotate
                // only its verification key without invoking discovery or
                // acquiring (and therefore releasing) an outbound permit.
                remote->signing_key = std::move(*cached_key);
                persist_remote_signing_key(runtime, *remote);
            }
            else
            {
                // Every production resolver call here can perform discovery.
                // The optional legacy hint may exempt only a genuinely complete,
                // network-free resolution; persistent-key freshness alone cannot.
                auto const refresh_cache_served =
                    key_resolution_is_cache_served(runtime, request.origin, request.key_id);
                auto const refresh_admission =
                    refresh_cache_served
                        ? KeyResolutionAdmission{true, {}}
                        : admit_key_resolution(runtime, request.remote_addr, request.origin, request.key_id);
                if (!refresh_admission.allowed)
                {
                    log_diagnostic(
                        "key_resolution.throttled",
                        {
                            {"origin",
                             observability::bounded_utf8(request.origin, observability::max_audit_field_bytes), false},
                            {"reason", refresh_admission.reason, false}
                    },
                        observability::LogEventSeverity::warning);
                    return {
                        .accepted = false, .error = {429U, refresh_admission.reason}
                    };
                }
                auto const refresh_slot = KeyResolutionSlot{runtime, !refresh_cache_served};
                auto refreshed = runtime.remote_key_resolver(request.origin, request.key_id);
                if (refreshed.has_value() && !refreshed->signing_key.retired &&
                    !refreshed->signing_key.public_key_bytes.empty())
                {
                    remote->signing_key = std::move(refreshed->signing_key);
                    persist_remote_signing_key(runtime, *remote);
                }
            }
        }
        auto const discovery = federation_discovery_policy(remote->discovery, runtime.config.allow_private_ip_ranges);
        if (!discovery.accepted)
        {
            log_diagnostic(
                "request.rejected",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", "403", false},
                    {"reason", discovery.reason, false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, discovery.reason);
            return {
                .accepted = false, .error = {403U, discovery.reason}
            };
        }
        auto const trust = remote_trust_policy(remote->trust);
        if (!trust.accepted)
        {
            log_diagnostic(
                "request.rejected",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", std::to_string(trust.apply_backoff ? 429U : 403U), false},
                    {"reason", trust.reason, false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, trust.reason);
            auto const status = static_cast<std::uint16_t>(trust.apply_backoff ? 429U : 403U);
            return {
                .accepted = false, .error = {status, trust.reason}
            };
        }
        return {.accepted = true, .route_match = route_match, .remote = *remote, .error = FederationResponse{}};
    }

    // Block B: the X-Matrix request signature verify. Returns nullopt when the
    // signature is accepted, or the error FederationResponse on rejection (also
    // charges the failure to the source address, logs, and audits). Skipped by
    // the worker when the main process has already verified and set
    // request.signature_verified.
    //
    // FED-4 / ADR-0081: a failed signature is NEVER charged to the claimed
    // origin's trust record -- the origin is unauthenticated at this point -- so
    // it cannot be used to lock a real peer out. The bound is per source address
    // (SignedFederationRequest::remote_addr, resolved through trusted_proxies by
    // the main-process callers). The worker never reaches the failure branch: it
    // only handles requests main already verified.
    [[nodiscard]] auto check_inbound_request_signature(FederationRuntimeState& runtime,
                                                       SignedFederationRequest const& request,
                                                       FederationRemoteRuntime const& remote)
        -> std::optional<FederationResponse>
    {
        if (bad_signature_budget_exhausted(runtime, request.remote_addr))
        {
            auto constexpr reason = "too many failed signature checks from this address";
            log_diagnostic(
                "request.rate_limited",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", "429", false},
                    {"reason", reason, false}
            },
                observability::LogEventSeverity::warning);
            audit_federation(runtime, "federation.rate_limited", request.origin, request.target, reason);
            return FederationResponse{429U, homeserver::matrix_error("M_LIMIT_EXCEEDED", reason)};
        }
        auto const request_signature = verify_signed_federation_request(request, remote.signing_key);
        if (!request_signature.accepted)
        {
            // ADR-0398, ADR-0910: only a signature that was checked and failed is a bad signature. A body that is not
            // JSON (400) and one this server had no memory to read (503) say nothing about it.
            if (request_signature.status != 400U && request_signature.status != 503U)
            {
                charge_bad_signature(runtime, request.remote_addr);
            }
            log_diagnostic(
                "request.rejected",
                {
                    {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                     false},
                    {"target", observability::sanitized_http_target(request.target), false},
                    {"status", std::to_string(request_signature.status), false},
                    {"reason", request_signature.reason, false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, request_signature.reason);
            return FederationResponse{request_signature.status, request_signature.reason};
        }
        return std::nullopt;
    }

    // Returns the room_id for federation endpoints that the Matrix v1.19 spec
    // says MUST be protected by server ACLs. Endpoints without a room scope
    // (e.g. query/profile, query_keys) are not included here.
    [[nodiscard]] auto protected_endpoint_room_id(FederationEndpoint endpoint, std::string_view target,
                                                  FederationQueryPolicy const& query_policy)
        -> std::optional<std::string>
    {
        switch (endpoint)
        {
        case FederationEndpoint::make_join:
        case FederationEndpoint::make_leave:
        case FederationEndpoint::make_knock:
        case FederationEndpoint::send_join:
        case FederationEndpoint::send_leave:
        case FederationEndpoint::send_knock:
        case FederationEndpoint::invite: {
            auto const params = parse_membership_path(endpoint, target);
            return params.has_value() ? std::optional<std::string>{std::move(params->room_id)} : std::nullopt;
        }
        case FederationEndpoint::backfill: {
            auto const parsed = parse_backfill_query(target, query_policy);
            return parsed.has_value() ? std::optional<std::string>{std::move(parsed->room_id)} : std::nullopt;
        }
        case FederationEndpoint::query_state:
            return extract_path_segment(target, "/_matrix/federation/v1/state/");
        case FederationEndpoint::query_state_ids:
            return extract_path_segment(target, "/_matrix/federation/v1/state_ids/");
        case FederationEndpoint::event_auth: {
            auto const path = parse_event_auth_path(target);
            return path.has_value() ? std::optional<std::string>{path->room_id} : std::nullopt;
        }
        case FederationEndpoint::get_missing_events:
            return extract_path_segment(target, "/_matrix/federation/v1/get_missing_events/");
        case FederationEndpoint::space_hierarchy:
            return extract_path_segment(target, "/_matrix/federation/v1/hierarchy/");
        case FederationEndpoint::timestamp_to_event:
            return extract_path_segment(target, "/_matrix/federation/v1/timestamp_to_event/");
        case FederationEndpoint::exchange_third_party_invite:
            return extract_path_segment(target, "/_matrix/federation/v1/exchange_third_party_invite/");
        default:
            return std::nullopt;
        }
    }

    [[nodiscard]] auto forbidden_acl_response(std::string_view reason) -> FederationResponse
    {
        return {403U, homeserver::matrix_error("M_FORBIDDEN", std::string{reason})};
    }

    // Applies server ACLs to a non-transaction endpoint. Returns the 403
    // response when the requesting origin is denied access to the room.
    [[nodiscard]] auto check_room_acl_for_endpoint(FederationRuntimeState const& runtime,
                                                   SignedFederationRequest const& request, FederationRoute const& route)
        -> std::optional<FederationResponse>
    {
        if (!runtime.room_server_acl_provider)
        {
            return std::nullopt;
        }
        auto const room_id = protected_endpoint_room_id(route.endpoint, request.target, runtime.config.query_policy);
        if (!room_id.has_value() || room_id->empty())
        {
            return std::nullopt;
        }
        if (runtime.room_server_acl_provider(*room_id, request.origin))
        {
            return std::nullopt;
        }
        return forbidden_acl_response("server is denied by room ACL");
    }

    // Typing EDUs carry room_id at the top level. Receipts are keyed by room
    // and are ACL-checked per room at the receipt sink (including worker relays).
    [[nodiscard]] auto room_id_from_edu_content(EduType type, std::string_view content_json)
        -> std::optional<std::string>
    {
        if (type != EduType::typing)
        {
            return std::nullopt;
        }
        auto const parsed = canonicaljson::parse_json(content_json);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        for (auto const& member : *object)
        {
            if (member.key == "room_id")
            {
                auto const* text = std::get_if<std::string>(&member.value->storage());
                if (text != nullptr && !text->empty())
                {
                    return std::optional<std::string>{*text};
                }
                return std::nullopt;
            }
        }
        return std::nullopt;
    }

} // namespace

auto verify_inbound_federation_signature(FederationRuntimeState& runtime, SignedFederationRequest const& request)
    -> InboundSignatureVerification
{
    auto resolution = resolve_inbound_remote(runtime, request);
    if (!resolution.accepted)
    {
        return {.accepted = false,
                .identity = VerifiedFederationIdentity{},
                .error = standard_error_body(std::move(resolution.error))};
    }
    // Security (audit M-05): this verifier is exported and ALWAYS performs the
    // Ed25519 check. It deliberately ignores request.signature_verified — that
    // flag is a plain bool on a caller-supplied struct, so honouring it here
    // would turn any caller mistake into a silent bypass of X-Matrix
    // authentication. The worker fast path lives in
    // handle_inbound_federation_request, which is the only entry point allowed
    // to trust a verification main already performed over the authenticated IPC
    // channel.
    {
        auto const rejection = check_inbound_request_signature(runtime, request, resolution.remote);
        if (rejection.has_value())
        {
            return {
                .accepted = false, .identity = VerifiedFederationIdentity{}, .error = standard_error_body(*rejection)};
        }
    }
    return {
        .accepted = true,
        .identity = VerifiedFederationIdentity{request.origin, request.key_id},
        .error = FederationResponse{}
    };
}

namespace
{
    // File-local: the public handle_inbound_federation_request wraps this and gives
    // every refusal the standard JSON error body.
    [[nodiscard]] auto handle_inbound_federation_request_unchecked(FederationRuntimeState& runtime,
                                                                   SignedFederationRequest const& request)
        -> FederationResponse
    {
        log_diagnostic("request.received", {
                                               {"method",     request.method,                                       false},
                                               {"target",     observability::sanitized_http_target(request.target), false},
                                               {"origin",     request.origin,                                       false},
                                               {"key_id",     request.key_id,                                       false},
                                               {"body_bytes", std::to_string(request.body.size()),                  false}
        });
        auto const inbound_resolution = resolve_inbound_remote(runtime, request);
        if (!inbound_resolution.accepted)
        {
            return inbound_resolution.error;
        }
        auto const& route_match = inbound_resolution.route_match;
        auto remote = inbound_resolution.remote;
        // The main process verifies the X-Matrix signature before forwarding the
        // request to the worker over the authenticated IPC channel (#323). When
        // signature_verified is set we trust that result and skip the crypto check
        // here; the worker still ran resolve_inbound_remote above to obtain its
        // own remote record (PDU verification needs the peer's published key).
        if (!request.signature_verified)
        {
            auto const rejection = check_inbound_request_signature(runtime, request, remote);
            if (rejection.has_value())
            {
                return *rejection;
            }
        }
        if (auto const acl_rejection = check_room_acl_for_endpoint(runtime, request, route_match.route);
            acl_rejection.has_value())
        {
            audit_federation(runtime, "federation.rejected", request.origin, request.target,
                             "server ACL denied access to room");
            return *acl_rejection;
        }

        if (route_match.route.endpoint != FederationEndpoint::transaction)
        {
            // Per-origin cap on non-/send endpoints, keyed by the X-Matrix-verified
            // origin. /send traffic is exempt here (it keeps the weighted
            // transaction/PDU/EDU trio) so a transaction and its contents are
            // never double-counted.
            auto const request_rate = check_federation_origin_request_rate(runtime, request.origin);
            if (!request_rate.allowed)
            {
                log_diagnostic("request.rate_limited",
                               {
                                   {"origin",         request.origin,                                       false},
                                   {"target",         observability::sanitized_http_target(request.target), false},
                                   {"status",         "429",                                                false},
                                   {"reason",         request_rate.reason,                                  false},
                                   {"max_requests",   std::to_string(request_rate.max_requests),            false},
                                   {"window_seconds", std::to_string(request_rate.window_seconds),          false},
                                   {"requests_seen",  std::to_string(request_rate.requests_seen),           false}
                },
                               observability::LogEventSeverity::warning);
                audit_federation(runtime, "federation.rate_limited", request.origin, request.target,
                                 request_rate.reason);
                return {429U, homeserver::matrix_error("M_LIMIT_EXCEEDED", request_rate.reason)};
            }
            auto const non_transaction_response =
                dispatch_non_transaction_endpoint(runtime, request, route_match.route, remote);
            if (non_transaction_response.status >= 200U && non_transaction_response.status < 300U)
            {
                // F-59 / ADR-0347: no trust write here. Only a /send transaction is evidence about
                // the peer's PDUs, and `remote` may be a worker's synthetic record (ADR-0110) that
                // would overwrite the real one, clearing a backoff the peer earned.
                log_diagnostic(
                    "request.accepted",
                    {
                        {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                         false},
                        {"target", observability::sanitized_http_target(request.target), false},
                        {"status", std::to_string(non_transaction_response.status), false}
                });
                audit_federation(runtime, "federation.accepted", request.origin, request.target,
                                 federation_route_audit_event(route_match.route, request.origin));
            }
            else
            {
                log_diagnostic(
                    "request.rejected",
                    {
                        {"origin", observability::bounded_utf8(request.origin, observability::max_audit_field_bytes),
                         false},
                        {"target", observability::sanitized_http_target(request.target), false},
                        {"status", std::to_string(non_transaction_response.status), false},
                        {"reason", non_transaction_response.body, false}
                });
                audit_federation(runtime, "federation.rejected", request.origin, request.target,
                                 non_transaction_response.body);
            }
            return non_transaction_response;
        }

        auto const parsed_body = parse_transaction_body(request.body);
        auto const transaction_id = federation_send_transaction_id(request.target);
        if (parsed_body.memory_unavailable)
        {
            // Nothing is charged to the sender, and the transaction is not recorded, so its retry is processed.
            log_diagnostic("transaction.deferred", {
                                                       {"origin",         request.origin,    false},
                                                       {"transaction_id", transaction_id,    false},
                                                       {"status",         "503",             false},
                                                       {"reason",         parsed_body.error, false}
            });
            return refusal_response(503U, parsed_body.error);
        }
        if (!parsed_body.valid)
        {
            record_remote_trust_failure(remote.trust);
            persist_remote_trust(runtime, remote);
            log_diagnostic("transaction.rejected", {
                                                       {"origin",         request.origin,    false},
                                                       {"transaction_id", transaction_id,    false},
                                                       {"status",         "400",             false},
                                                       {"reason",         parsed_body.error, false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, parsed_body.error);
            return {400U, homeserver::matrix_error("M_BAD_JSON", parsed_body.error)};
        }
        if (parsed_body.origin != request.origin)
        {
            auto constexpr reason = "transaction origin does not match request origin";
            record_remote_trust_failure(remote.trust);
            persist_remote_trust(runtime, remote);
            log_diagnostic("transaction.rejected", {
                                                       {"origin",         request.origin, false},
                                                       {"transaction_id", transaction_id, false},
                                                       {"status",         "403",          false},
                                                       {"reason",         reason,         false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target, reason);
            return refusal_response(403U, reason);
        }
        auto transaction = FederationTransaction{};
        transaction.origin = parsed_body.origin;
        transaction.transaction_id = transaction_id;
        transaction.byte_size = request.body.size();
        transaction.pdus = parsed_body.pdus;
        for (auto const& [edu_type, edu_content] : parsed_body.edus)
        {
            transaction.edus.push_back(edu_type);
        }
        auto const transaction_decision =
            validate_federation_transaction(transaction, runtime.config.max_transaction_bytes,
                                            runtime.config.max_transaction_pdus, runtime.config.max_transaction_edus);
        if (!transaction_decision.accepted)
        {
            record_remote_trust_failure(remote.trust);
            persist_remote_trust(runtime, remote);
            log_diagnostic("transaction.rejected", {
                                                       {"origin",         request.origin,                          false},
                                                       {"transaction_id", transaction.transaction_id,              false},
                                                       {"status",         "400",                                   false},
                                                       {"reason",         transaction_decision.reason,             false},
                                                       {"pdu_count",      std::to_string(transaction.pdus.size()), false},
                                                       {"edu_count",      std::to_string(transaction.edus.size()), false}
            });
            audit_federation(runtime, "federation.rejected", request.origin, request.target,
                             transaction_decision.reason);
            return {400U, homeserver::matrix_error("M_BAD_JSON", transaction_decision.reason)};
        }
        auto const rate_limit = check_federation_origin_rate_limit(runtime, request.origin, transaction.pdus.size(),
                                                                   transaction.edus.size());
        if (!rate_limit.allowed)
        {
            log_diagnostic("transaction.rate_limited",
                           {
                               {"origin",         request.origin,                            false},
                               {"transaction_id", transaction.transaction_id,                false},
                               {"status",         "429",                                     false},
                               {"reason",         rate_limit.reason,                         false},
                               {"pdu_count",      std::to_string(transaction.pdus.size()),   false},
                               {"edu_count",      std::to_string(transaction.edus.size()),   false},
                               {"max_requests",   std::to_string(rate_limit.max_requests),   false},
                               {"window_seconds", std::to_string(rate_limit.window_seconds), false},
                               {"requests_seen",  std::to_string(rate_limit.requests_seen),  false},
                               {"weight",         std::to_string(rate_limit.weight),         false}
            },
                           observability::LogEventSeverity::warning);
            audit_federation(runtime, "federation.rate_limited", request.origin, request.target, rate_limit.reason);
            return {429U, homeserver::matrix_error("M_LIMIT_EXCEEDED", rate_limit.reason)};
        }
        if (auto const first_answer =
                completed_federation_transaction_answer(runtime, request.origin, transaction.transaction_id);
            first_answer.has_value())
        {
            // The peer's trust is left as the first attempt left it: the retry verifies
            // nothing, so it is no evidence either way, and resetting the failure count
            // here let a peer clear its backoff by resending the transaction that earned it.
            audit_federation(runtime, "federation.duplicate", request.origin, request.target,
                             "transaction already accepted");
            // The transaction is not processed again, so the retry gets the first answer, errors
            // included (ADR-0283).
            if (!first_answer->empty())
            {
                return {200U, *first_answer};
            }
            // That answer was too large to keep. Each PDU is answered as handled (an empty result);
            // a PDU that failed the first time is then reported as handled.
            auto handled = canonicaljson::Object{};
            for (auto const& encoded_pdu : transaction.pdus)
            {
                auto const event_id = parse_federation_pdu(encoded_pdu, runtime.room_version_resolver).event_id;
                auto const listed = std::ranges::any_of(handled, [&event_id](auto const& member) {
                    return member.key == event_id;
                });
                if (!event_id.empty() && !listed)
                {
                    handled.push_back(
                        canonicaljson::make_member(event_id, canonicaljson::Value{canonicaljson::Object{}}));
                }
            }
            return {200U, serialize_response_object(canonicaljson::Object{
                              canonicaljson::make_member("pdus", canonicaljson::Value{std::move(handled)}),
                          })};
        }
        auto pdus_appended = std::size_t{0U};
        auto pdus_rejected = std::size_t{0U};
        auto pdus_soft_failed = std::size_t{0U};
        auto pdus_missing_prev_state = std::size_t{0U};
        auto pdus_deferred = std::size_t{0U};
        // Per-spec (Matrix federation /send): individual PDU failures must be
        // reported in the response body as {"pdus": {"$id": {"error": "..."}}}
        // rather than as a non-200 HTTP status. Returning 4xx/5xx causes the
        // remote server (e.g. Synapse) to back off the entire destination for a
        // backoff period, blocking all subsequent federation.
        auto pdu_errors = canonicaljson::Object{};
        // Every PDU of the transaction, to give each one an entry in the response (below).
        auto processed_pdu_ids = std::vector<std::string>{};
        // Security (audit H-04): counts the PDUs in this transaction that failed a
        // trust check (signature, sender-key resolution, event authorization, or
        // content hash). `remote` is a local copy of the peer's trust record, so
        // the per-PDU increments below are only durable if they are persisted; the
        // handler used to overwrite them with zero at transaction completion, which
        // let a peer flood forged PDUs forever without ever tripping the backoff.
        // Room-ACL denials are deliberately excluded — an ACL is local policy, not
        // evidence that the peer is misbehaving.
        auto pdu_trust_failures = std::size_t{0U};
        // Every PDU that failed verification here, whoever it is charged to (F-22): a relayed one is
        // not the peer's fault, but a transaction carrying one is still no evidence of good behaviour.
        auto pdu_verification_failures = std::size_t{0U};
        auto local_key_resolution_denied = false;
        // The operator's policy for each server that wrote a PDU here (ADR-0390), judged once per transaction.
        auto policy_refusals = std::map<std::string, std::string, std::less<>>{};
        auto const policy_refusal_for = [&runtime, &policy_refusals](std::string_view server) -> std::string const& {
            auto const known = policy_refusals.find(server);
            if (known != policy_refusals.end())
            {
                return known->second;
            }
            return policy_refusals.emplace(std::string{server}, operator_policy_refusal(runtime, server)).first->second;
        };
        // Pre-resolve distinct relayed sender-domain signing keys in parallel so a
        // large inbound transaction carrying PDUs from many senders does not pay N
        // serial discovery+fetch round-trips. Each task writes a disjoint slot in
        // `resolved` (no synchronisation on the vector); the resolver callable is
        // thread-safe — PersistentStore reads are guarded, OutboundClient uses a
        // thread_local CURL handle, and CachedServerDiscovery is mutex-guarded.
        // Fan-out is capped by `join_parallelism` (the federation-wide concurrency
        // cap; see docs/user-manual.md). A configured value of 0 is clamped to 1
        // (sequential) — config validation already rejects 0, this is defensive.
        auto sender_key_map = PrefetchedSenderKeys{};
        if (runtime.remote_key_resolver && !transaction.pdus.empty())
        {
            auto distinct_pairs = std::vector<std::pair<std::string, std::string>>{};
            auto seen = std::set<std::pair<std::string, std::string>>{};
            for (auto const& encoded_pdu : transaction.pdus)
            {
                auto const pdu = parse_federation_pdu(encoded_pdu, runtime.room_version_resolver);
                auto const dom = std::string{sender_domain(pdu.sender)};
                if (dom.empty() || dom == request.origin)
                {
                    continue;
                }
                // ADR-0390: refused in the loop below, and no key is fetched from that server.
                if (!policy_refusal_for(dom).empty())
                {
                    continue;
                }
                // ADR-0285: a PDU already stored and judged is answered as handled without being
                // verified, so its sender's key is not fetched ahead either.
                if (runtime.pdu_already_stored && !pdu.event_id.empty() && !pdu.room_id.empty() &&
                    runtime.pdu_already_stored(pdu.room_id, pdu.event_id, request.origin))
                {
                    continue;
                }
                // Only the first listed key is fetched ahead: it is the one a
                // server signs with. Any further candidate (R05) is looked up only
                // if that one does not verify, through the same admitted path.
                auto const key_ids = signature_key_ids_for_server(pdu.signatures, dom);
                if (key_ids.empty())
                {
                    continue;
                }
                auto const key = std::make_pair(dom, key_ids.front());
                if (seen.insert(key).second)
                {
                    distinct_pairs.push_back(key);
                }
            }
            if (!distinct_pairs.empty())
            {
                auto const parallelism = sender_key_prepass_parallelism(runtime.config);
                auto resolved = std::vector<SenderKeyResolution>(distinct_pairs.size());
                auto const source = std::string{request.remote_addr};
                // Every task writes only its own slot of `resolved`, and the call
                // returns only once all of them have finished.
                core::run_bounded_parallel(
                    distinct_pairs.size(), static_cast<std::size_t>(parallelism), [&](std::size_t const i) {
                        auto const& pair = distinct_pairs[i];
                        resolved[i] = resolve_admitted_sender_key(runtime, source, pair.first, pair.second);
                    });
                for (auto i = std::size_t{0U}; i < distinct_pairs.size(); ++i)
                {
                    sender_key_map[distinct_pairs[i]] = std::move(resolved[i]);
                }
            }
        }
        for (auto const& encoded_pdu : transaction.pdus)
        {
            // Resolve room version from local state when the runtime provides a
            // resolver; otherwise fall back to "12". The resolved version is stored
            // in pdu.room_version and forwarded to authorize_federation_pdu so that
            // event-ID computation and signature verification both use the right rules.
            auto const pdu = parse_federation_pdu(encoded_pdu, runtime.room_version_resolver);
            if (!pdu.event_id.empty())
            {
                processed_pdu_ids.push_back(pdu.event_id);
            }
            // ADR-0398: this PDU's error, not the transaction's, and no reflection on the peer. Not counted among
            // verification failures: nothing was verified.
            else if (auto const label = noncanonical_number_pdu_id(encoded_pdu, runtime.room_version_resolver);
                     !label.empty())
            {
                log_diagnostic("pdu.rejected", {
                                                   {"origin",         request.origin,                  false},
                                                   {"transaction_id", transaction.transaction_id,      false},
                                                   {"event_id",       label,                           false},
                                                   {"reason",         "number outside Canonical JSON", false}
                });
                pdu_errors.push_back(canonicaljson::make_member(
                    label,
                    canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                        "error", canonicaljson::Value{std::string{"PDU holds a number outside Canonical JSON"}})}}));
                continue;
            }
            // For relayed PDUs (sender domain != transport origin), the transport peer's
            // signing key cannot verify the sender's PDU signature. Resolve the sender
            // domain's key separately so authorize_federation_pdu can perform real
            // Ed25519 verification. Fail-closed: if the resolver is wired but returns
            // no key, the PDU is rejected rather than persisted without verification.
            auto const pdu_sender_dom = sender_domain(pdu.sender);

            // Server ACL enforcement (MSC4436): each PDU must come from a server that
            // is allowed to participate in the room. Both the transport origin and
            // the PDU sender's homeserver are checked, so a denied server cannot
            // bypass the ACL by relaying events through an allowed peer.
            if (!pdu.room_id.empty() && runtime.room_server_acl_provider)
            {
                auto const origin_allowed = runtime.room_server_acl_provider(pdu.room_id, request.origin);
                auto const sender_allowed = runtime.room_server_acl_provider(pdu.room_id, pdu_sender_dom);
                if (!origin_allowed || !sender_allowed)
                {
                    auto const reason = std::string{"server is denied by room ACL"};
                    log_diagnostic("pdu.acl_rejected", {
                                                           {"origin",         request.origin,             false},
                                                           {"transaction_id", transaction.transaction_id, false},
                                                           {"event_id",       pdu.event_id,               false},
                                                           {"room_id",        pdu.room_id,                false},
                                                           {"reason",         reason,                     false}
                    });
                    audit_federation(runtime, "federation.acl_rejected", request.origin, request.target, reason);
                    pdu_errors.push_back(canonicaljson::make_member(
                        pdu.event_id, canonicaljson::Value{canonicaljson::Object{
                                          canonicaljson::make_member("error", canonicaljson::Value{reason})}}));
                    continue;
                }
            }

            // ADR-0390: the operator's policy holds for the server that wrote the PDU, whichever peer carried it.
            // Like the ACL above this says nothing about the peer, so it is charged nothing.
            if (auto const& refusal = policy_refusal_for(pdu_sender_dom); !refusal.empty())
            {
                auto const reason = std::string{"server is denied by operator policy"};
                log_diagnostic("pdu.policy_rejected", {
                                                          {"origin",         request.origin,              false},
                                                          {"transaction_id", transaction.transaction_id,  false},
                                                          {"event_id",       pdu.event_id,                false},
                                                          {"sender_server",  std::string{pdu_sender_dom}, false},
                                                          {"reason",         refusal,                     false}
                });
                audit_federation(runtime, "federation.policy_rejected", request.origin, request.target, refusal);
                pdu_errors.push_back(canonicaljson::make_member(
                    pdu.event_id, canonicaljson::Value{canonicaljson::Object{
                                      canonicaljson::make_member("error", canonicaljson::Value{reason})}}));
                continue;
            }

            // A PDU this server already stored was handled when it first arrived, so a re-send in
            // another transaction is answered as handled. An outlier that its own server delivers
            // is not such a PDU: the probe says no, and it goes on to the sink (ADR-0919). Spec:
            // server-server-api.md "PDU Processing Result" -- no `error` means the PDU "can
            // be considered successfully handled". It is not verified, authorised or stored
            // again and has no side effect (ADR-0285). The probe comes after the ACL check
            // (a denied server is still refused) and before signature verification, which
            // would otherwise cost a key lookup for an event whose verdict is already in.
            // A forged copy of a stored event ID gains nothing: nothing happens for it.
            if (runtime.pdu_already_stored && !pdu.event_id.empty() && !pdu.room_id.empty() &&
                runtime.pdu_already_stored(pdu.room_id, pdu.event_id, request.origin))
            {
                log_diagnostic("pdu.already_stored", {
                                                         {"origin",         request.origin,             false},
                                                         {"transaction_id", transaction.transaction_id, false},
                                                         {"event_id",       pdu.event_id,               false},
                                                         {"room_id",        pdu.room_id,                false}
                });
                continue;
            }

            // Signature verification (Ed25519 + key validity) against every key ID
            // the PDU lists for its sender's server, up to
            // max_signature_keys_per_server (R05, ADR-0183): the request's X-Matrix
            // key first when the sender is the origin, then the pre-resolved key
            // from the fan-out above, then an admitted lookup. Fail-closed: no key
            // that verifies → the PDU is rejected, not persisted; a local
            // admission denial with nothing verified is a retryable 503. For
            // restricted joins the authorising user's homeserver signature is
            // also verified (EVT-1).
            auto const pdu_decision = authorize_admitted_federation_pdu(runtime, request, pdu, remote.signing_key,
                                                                        PduSignatureChecks{sender_key_map});
            if (!pdu_decision.accepted)
            {
                if (pdu_decision.status == 503U)
                {
                    local_key_resolution_denied = true;
                }
                else
                {
                    ++pdu_verification_failures;
                    // F-22 / ADR-0346: only the peer's own events are evidence against the peer. A
                    // relayed PDU's verification depends on its author's keys, which the author
                    // controls and the relay cannot influence, so a third server must not be able to
                    // back an honest relay off. A sender whose domain cannot be read is no faithful
                    // relay of a valid event, so that PDU is the peer's own.
                    if (pdu_sender_dom.empty() || pdu_sender_dom == request.origin)
                    {
                        record_remote_trust_failure(remote.trust);
                        ++pdu_trust_failures;
                    }
                }
                log_diagnostic("pdu.rejected", {
                                                   {"origin",         request.origin,                      false},
                                                   {"transaction_id", transaction.transaction_id,          false},
                                                   {"event_id",       pdu.event_id,                        false},
                                                   {"room_id",        pdu.room_id,                         false},
                                                   {"event_type",     pdu.event_type,                      false},
                                                   {"status",         std::to_string(pdu_decision.status), false},
                                                   {"reason",         pdu_decision.reason,                 false}
                });
                audit_federation(runtime, "federation.rejected", request.origin, request.target, pdu_decision.reason);
                // Record the per-PDU error and continue processing remaining PDUs.
                pdu_errors.push_back(canonicaljson::make_member(
                    pdu.event_id, canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                                      "error", canonicaljson::Value{pdu_decision.reason})}}));
                continue;
            }
            if (!runtime.pdu_sink)
            {
                continue;
            }
            // Spec: Matrix Server-Server API v1.19 — "Checks performed on receipt
            // of a PDU", step 3 (hash). A content-hash mismatch is no longer
            // dropped here: the spec requires the event be REDACTED and
            // processing continued with the redacted form, not rejected. That
            // redact-or-continue decision needs the room version and the room's
            // recorded state, neither of which this loop has cheaply, so it is
            // made once, in order, alongside the rest of the receipt checks
            // inside the sink itself (homeserver::ingest_pdu_event). See
            // docs/adr/0064-spec-conformant-pdu-ingestion-with-delta-state-groups.md.
            //
            // PDU passed signature and format checks; hand it to the ingestion
            // sink for the remaining receipt-order checks (hash, auth against
            // auth_events, auth against state-before, auth against current
            // state) and persistence. Pass the already-resolved room version so
            // the envelope uses the correct redaction rules for event-ID
            // re-computation.
            auto envelope = parse_inbound_pdu_envelope(encoded_pdu, pdu.room_version);
            if (!envelope.has_value())
            {
                audit_federation(runtime, "federation.pdu_envelope_unparseable", request.origin, request.target,
                                 "ingestion-skip");
                pdu_errors.push_back(canonicaljson::make_member(
                    pdu.event_id, canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                                      "error", canonicaljson::Value{std::string{"event could not be parsed"}})}}));
                continue;
            }
            envelope->origin = request.origin;
            auto const ingestion = runtime.pdu_sink(*envelope);
            switch (ingestion.status)
            {
            case PduIngestionStatus::accepted:
                ++pdus_appended;
                break;
            case PduIngestionStatus::soft_failed:
                // Spec: "Soft failure" — stored, takes part in state resolution,
                // but never a forward extremity and never relayed to clients.
                // Not a rejection and not a trust-affecting event.
                ++pdus_soft_failed;
                audit_federation(runtime, "federation.pdu_soft_failed", request.origin, request.target,
                                 ingestion.reason);
                break;
            case PduIngestionStatus::rejected_state_conflict:
                // Legacy status; no production sink produces this any more
                // (ADR-0064 phase B2 removed the state-conflict-resolver
                // plumbing it existed for). Handled defensively as a rejection.
            case PduIngestionStatus::rejected_auth:
            case PduIngestionStatus::rejected_invalid:
                // Spec: "Rejection" — stored so later events can still be
                // authorised against it, but never updates state, never becomes
                // a forward extremity, never relayed to clients. Not a
                // transaction-level error (spec: a rejected PDU in a
                // transaction must not cause an error response).
                ++pdus_rejected;
                audit_federation(runtime, "federation.pdu_rejected", request.origin, request.target, ingestion.reason);
                break;
            case PduIngestionStatus::already_stored:
                // Stored by an earlier delivery (ADR-0285): handled, so no error entry, and
                // not counted as appended, rejected or deferred -- nothing happened.
                log_diagnostic("pdu.already_stored", {
                                                         {"origin",         request.origin,             false},
                                                         {"transaction_id", transaction.transaction_id, false},
                                                         {"event_id",       envelope->event_id,         false},
                                                         {"room_id",        envelope->room_id,          false}
                });
                break;
            case PduIngestionStatus::rejected_acl:
                // F-24 (ADR-0359): main's own room ACL denies the origin or the sender's server for a PDU
                // this process let through (a federation worker's snapshot of the room can be stale). Same
                // answer as the ACL check above: ignored, with an error for the event ID. No trust penalty.
                audit_federation(runtime, "federation.acl_rejected", request.origin, request.target, ingestion.reason);
                pdu_errors.push_back(canonicaljson::make_member(
                    envelope->event_id,
                    canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                        "error",
                        canonicaljson::Value{ingestion.reason.empty() ? std::string{"server is denied by room ACL"}
                                                                      : ingestion.reason})}}));
                break;
            case PduIngestionStatus::internal_error:
                // WARNING, not only an audit entry: the sender is told this PDU failed, and an
                // operator must be able to see why at the default log level (Complement run 12).
                LOG_WARNING("Inbound PDU could not be processed (internal error); event_id=" + envelope->event_id +
                            " room_id=" + envelope->room_id + " origin=" + request.origin +
                            " reason=" + ingestion.reason);
                audit_federation(runtime, "federation.pdu_internal_error", request.origin, request.target,
                                 ingestion.reason);
                // Not handled, and not kept for a retry: the sender must hear that, as for
                // missing_prev_state below.
                pdu_errors.push_back(canonicaljson::make_member(
                    envelope->event_id, canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                                            "error", canonicaljson::Value{"internal error: " + ingestion.reason})}}));
                break;
            case PduIngestionStatus::main_overloaded:
                // ADR-0065 (0.12.13 audit H2): main has hit its per-channel IPC
                // in-flight cap and explicitly rejected this pdu_ingest. Answer the
                // remote with a retryable 5xx rather than a 4xx, so the sending
                // server retries the whole transaction instead of dropping the PDU.
                audit_federation(runtime, "federation.pdu_main_overloaded", request.origin, request.target,
                                 ingestion.reason);
                // A later local denial must not discard genuine failures already
                // counted for earlier PDUs. Do not write/reset trust for denial alone.
                if (pdu_trust_failures != 0U)
                {
                    persist_remote_trust(runtime, remote);
                }
                return {503U, homeserver::matrix_error("M_UNKNOWN", ingestion.reason)};
            case PduIngestionStatus::missing_prev_state:
                // ADR-0064 phase B1: not stored, not a rejection. Spec: a
                // delayed-but-legitimate PDU is indistinguishable from one whose
                // history we simply have not fetched yet, so the transaction
                // still returns 200 (handled below, unconditionally) and this PDU
                // is counted separately so it can be revisited once a later
                // phase backfills the gap.
                ++pdus_missing_prev_state;
                audit_federation(runtime, "federation.pdu_missing_prev_state", request.origin, request.target,
                                 ingestion.reason);
                // R03: this PDU was NOT kept, so nothing will retry it and the
                // sender must hear that. Spec: server-server-api.md "Transactions"
                // -- the response maps each PDU to its processing result, and only
                // a PDU with no error "can be considered successfully handled".
                pdu_errors.push_back(canonicaljson::make_member(
                    envelope->event_id,
                    canonicaljson::Value{canonicaljson::Object{canonicaljson::make_member(
                        "error",
                        canonicaljson::Value{"could not be placed in the room's history: " + ingestion.reason})}}));
                break;
            case PduIngestionStatus::deferred:
                // R03 (ADR-0165): the PDU is kept, durably, and will be placed when
                // the history it depends on arrives. It is handled, so it has no
                // error entry. Counted apart from missing_prev_state, which was
                // dropped.
                ++pdus_deferred;
                audit_federation(runtime, "federation.pdu_deferred", request.origin, request.target, ingestion.reason);
                break;
            }
        }

        if (local_key_resolution_denied)
        {
            // Preserve penalties for actual failures in a mixed transaction, but do
            // not reset or write the peer's trust merely because local admission
            // failed. The original transaction ID must remain retryable (SS v1.19).
            if (pdu_trust_failures != 0U)
            {
                persist_remote_trust(runtime, remote);
            }
            auto const reason = std::string{"local signing-key resolution admission unavailable"};
            audit_federation(runtime, "federation.key_resolution_overloaded", request.origin, request.target, reason);
            keep_first_error_per_event(pdu_errors);
            return {503U, serialize_response_object(canonicaljson::Object{
                              canonicaljson::make_member("errcode", canonicaljson::Value{std::string{"M_UNKNOWN"}}),
                              canonicaljson::make_member("error", canonicaljson::Value{reason}),
                              canonicaljson::make_member("pdus", canonicaljson::Value{std::move(pdu_errors)}),
                          })};
        }

        auto edus_dispatched = std::size_t{0U};
        auto edus_dropped = std::size_t{0U};
        // The content of an EDU is parsed again, here and by the sink, and each of these parses can be refused while
        // other documents hold the memory (ADR-0910). The first refusal ends the loop: the sender sends them all again.
        auto const refusals_before_edus = core::ParseMemoryGate::refusals_on_this_thread();
        auto edu_memory_unavailable = false;
        // Why the sink wants the rest of the EDUs later, empty while it does not (ADR-0961).
        auto edu_rate_limited = std::string{};
        for (auto const& [edu_type, edu_content] : parsed_body.edus)
        {
            auto envelope = parse_inbound_edu_envelope(edu_type, request.origin, edu_content);
            auto const edu_room_id =
                envelope.has_value() ? room_id_from_edu_content(envelope->type, edu_content) : std::nullopt;
            // Before the ACL check: a room that could not be read must not count as an EDU without a room.
            if (core::ParseMemoryGate::refusals_on_this_thread() != refusals_before_edus)
            {
                edu_memory_unavailable = true;
                break;
            }
            if (!envelope.has_value())
            {
                ++edus_dropped;
                continue;
            }

            // Typing ACL enforcement (MSC4436). Receipt ACLs are applied per room
            // at the mutation boundary, so denied rooms cannot discard allowed ones.
            if (edu_room_id.has_value() && !edu_room_id->empty() && runtime.room_server_acl_provider)
            {
                if (!runtime.room_server_acl_provider(*edu_room_id, request.origin))
                {
                    auto const reason = std::string{"server is denied by room ACL"};
                    log_diagnostic("edu.acl_rejected", {
                                                           {"origin",         request.origin,             false},
                                                           {"transaction_id", transaction.transaction_id, false},
                                                           {"edu_type",       edu_type,                   false},
                                                           {"room_id",        *edu_room_id,               false},
                                                           {"reason",         reason,                     false}
                    });
                    audit_federation(runtime, "federation.acl_rejected", request.origin, request.target, reason);
                    ++edus_dropped;
                    continue;
                }
            }

            if (!runtime.edu_sink)
            {
                ++edus_dispatched;
                continue;
            }
            auto const disposition = runtime.edu_sink(*envelope);
            if (disposition.status == EduDispositionStatus::memory_unavailable ||
                core::ParseMemoryGate::refusals_on_this_thread() != refusals_before_edus)
            {
                edu_memory_unavailable = true;
                break;
            }
            if (disposition.status == EduDispositionStatus::rate_limited)
            {
                edu_rate_limited = disposition.reason.empty() ? std::string{"too many deliveries"} : disposition.reason;
                break;
            }
            if (disposition.status == EduDispositionStatus::accepted)
            {
                ++edus_dispatched;
            }
            else
            {
                ++edus_dropped;
            }
        }

        if (edu_memory_unavailable || !edu_rate_limited.empty())
        {
            // An EDU such as a room key would be lost with a 200. The transaction is not recorded, so the retry is
            // processed: its PDUs are stored already, and an EDU that was taken in is recognised or changes nothing.
            if (pdu_trust_failures != 0U)
            {
                persist_remote_trust(runtime, remote);
            }
        }
        if (!edu_rate_limited.empty())
        {
            log_diagnostic("transaction.deferred",
                           {
                               {"origin",         request.origin,   false},
                               {"transaction_id", transaction_id,   false},
                               {"status",         "429",            false},
                               {"reason",         edu_rate_limited, false}
            },
                           observability::LogEventSeverity::warning);
            audit_federation(runtime, "federation.rate_limited", request.origin, request.target, edu_rate_limited);
            return {429U, homeserver::matrix_error("M_LIMIT_EXCEEDED", edu_rate_limited)};
        }
        if (edu_memory_unavailable)
        {
            log_diagnostic("transaction.deferred", {
                                                       {"origin",         request.origin,                         false},
                                                       {"transaction_id", transaction_id,                         false},
                                                       {"status",         "503",                                  false},
                                                       {"reason",         std::string{memory_unavailable_reason}, false}
            });
            return refusal_response(503U, std::string{memory_unavailable_reason});
        }

        // Security (audit H-04): only a transaction in which every PDU passed its
        // trust checks resets the peer's consecutive-failure count. When PDUs were
        // rejected, `remote.trust.consecutive_failures` already carries the
        // incremented value (for a PDU the peer authored; F-22) and is persisted as-is, so a stream of forged-PDU
        // transactions eventually trips the backoff and circuit breaker instead of
        // zeroing the counter on every round trip.
        if (pdu_verification_failures == 0U)
        {
            remote.trust.consecutive_failures = 0U;
        }
        persist_remote_trust(runtime, remote);
        log_diagnostic("transaction.accepted", {
                                                   {"origin",           request.origin,                          false},
                                                   {"transaction_id",   transaction.transaction_id,              false},
                                                   {"pdu_count",        std::to_string(transaction.pdus.size()), false},
                                                   {"pdu_appended",     std::to_string(pdus_appended),           false},
                                                   {"pdu_rejected",     std::to_string(pdus_rejected),           false},
                                                   {"pdu_soft_failed",  std::to_string(pdus_soft_failed),        false},
                                                   {"pdu_missing_prev", std::to_string(pdus_missing_prev_state), false},
                                                   {"pdu_deferred",     std::to_string(pdus_deferred),           false},
                                                   {"edu_count",        std::to_string(transaction.edus.size()), false},
                                                   {"edu_dispatched",   std::to_string(edus_dispatched),         false},
                                                   {"edu_dropped",      std::to_string(edus_dropped),            false}
        });
        audit_federation(runtime, "federation.accepted", request.origin, request.target,
                         federation_route_audit_event(route_match.route, request.origin));
        // Spec (SS API "Transactions", response): `pdus` is "Required: The PDUs from the original
        // transaction", keyed by event ID, and an entry with no `error` is "successfully handled"
        // (`"$successful_event:example.org": {}`). Every PDU without an error above gets that entry,
        // including one retained for retry (R03), which has been handled.
        for (auto const& event_id : processed_pdu_ids)
        {
            auto const present = std::ranges::any_of(pdu_errors, [&event_id](auto const& member) {
                return member.key == event_id;
            });
            if (!present)
            {
                pdu_errors.push_back(
                    canonicaljson::make_member(event_id, canonicaljson::Value{canonicaljson::Object{}}));
            }
        }
        keep_first_error_per_event(pdu_errors);
        auto answer = serialize_response_object(canonicaljson::Object{
            canonicaljson::make_member("pdus", canonicaljson::Value{std::move(pdu_errors)}),
        });
        // Recorded with the answer, so a retry is given exactly this (ADR-0283).
        record_completed_federation_transaction(runtime, {request.origin, transaction.transaction_id,
                                                          transaction.pdus.size(), transaction.edus.size(), answer});
        return {200U, std::move(answer)};
    }

} // namespace

auto handle_inbound_federation_request(FederationRuntimeState& runtime, SignedFederationRequest const& request)
    -> FederationResponse
{
    // Every refusal leaves here as a standard error object, whichever handler
    // built it (SS API "API standards"); see standard_error_body.
    return standard_error_body(handle_inbound_federation_request_unchecked(runtime, request));
}

auto federation_runtime_summary(FederationRuntimeState const& runtime) -> std::string
{
    auto guard = federation_guard(runtime);
    return "Federation runtime remotes=" + std::to_string(runtime.remotes.size()) +
           " accepted_transactions=" + std::to_string(runtime.accepted_transactions.size()) +
           " audit_events=" + std::to_string(runtime.audit_events.size());
}

auto federation_audit_is_safe(FederationRuntimeState const& runtime) -> bool
{
    auto guard = federation_guard(runtime);
    // Maintained incrementally by audit_federation — O(1) instead of a full
    // scan per safety check (#423).
    return runtime.unsafe_audit_events == 0U;
}

auto federation_send_transaction_id(std::string_view target) -> std::string
{
    auto constexpr prefix = std::string_view{"/_matrix/federation/v1/send/"};
    if (target.size() <= prefix.size() || target.substr(0U, prefix.size()) != prefix)
    {
        return {};
    }
    auto const transaction_id = target.substr(prefix.size());
    return transaction_id.find('/') == std::string_view::npos ? std::string{transaction_id} : std::string{};
}

auto extract_transaction_edus(std::string_view body) -> std::vector<std::pair<std::string, std::string>>
{
    auto parsed_body = parse_transaction_body(body);
    if (parsed_body.memory_unavailable)
    {
        // An empty list would lose the EDUs: the worker could relay none and would still answer 200 for them.
        throw std::runtime_error{parsed_body.error};
    }
    if (!parsed_body.valid)
    {
        return {};
    }
    return std::move(parsed_body.edus);
}

auto federation_transaction_completed(FederationRuntimeState const& runtime, std::string_view origin,
                                      std::string_view transaction_id) -> bool
{
    return completed_federation_transaction_answer(runtime, origin, transaction_id).has_value();
}

auto completed_federation_transaction_answer(FederationRuntimeState const& runtime, std::string_view origin,
                                             std::string_view transaction_id) -> std::optional<std::string>
{
    auto guard = federation_guard(runtime);
    return completed_answer_with_guard_held(runtime, origin, transaction_id);
}

auto record_completed_federation_transaction(FederationRuntimeState& runtime, FederationAcceptedTransaction transaction)
    -> void
{
    auto guard = federation_guard(runtime);
    if (completed_answer_with_guard_held(runtime, transaction.origin, transaction.transaction_id).has_value())
    {
        return;
    }
    // ADR-0283: an answer larger than the whole budget is not kept; the
    // transaction is still recorded, so a retry is not processed again.
    auto const budget = runtime.config.accepted_transaction_cache_bytes;
    if (transaction.response_body.size() > budget)
    {
        transaction.response_body.clear();
    }
    // #416: cap the replay-dedup ring so a sustained stream of distinct
    // transaction ids (from a single origin with valid keys, or a Sybil of
    // many) cannot grow the main process's memory without bound, in entries
    // and in kept answer bytes. Entries are appended in completion order, so
    // the front is always the oldest.
    while (!runtime.accepted_transactions.empty() &&
           (runtime.accepted_transactions.size() >= runtime.config.accepted_transaction_cache_entries ||
            runtime.accepted_transaction_bytes + transaction.response_body.size() > budget))
    {
        runtime.accepted_transaction_bytes -= runtime.accepted_transactions.front().response_body.size();
        runtime.accepted_transactions.pop_front();
    }
    runtime.accepted_transaction_bytes += transaction.response_body.size();
    runtime.accepted_transactions.push_back(std::move(transaction));
}

} // namespace merovingian::federation
