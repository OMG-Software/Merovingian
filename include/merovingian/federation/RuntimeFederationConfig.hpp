// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/config/Config.hpp"
#include "merovingian/config/FederationBackfillConfig.hpp"
#include "merovingian/federation/FederationQueryPolicy.hpp"
#include "merovingian/federation/FederationServerPolicyDecision.hpp"
#include "merovingian/http/RateLimitPolicy.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::federation
{

struct RuntimeFederationConfig final
{
    bool enabled{false};
    std::string default_policy{};
    std::vector<std::string> allowed_servers{};
    std::vector<std::string> denied_servers{};
    bool require_valid_tls{true};
    bool verify_json_signatures{true};
    std::vector<std::string> deny_ip_ranges{};
    // security.federation.allow_private_ip_ranges (ADR-0231).
    std::vector<std::string> allow_private_ip_ranges{};
    std::uint64_t max_transaction_bytes{0U};
    std::uint32_t max_transaction_pdus{50U};
    std::uint32_t max_transaction_edus{100U};
    http::RateLimitPolicy per_origin_transaction_rate{600U, 60U};
    http::RateLimitPolicy per_origin_pdu_rate{6000U, 60U};
    http::RateLimitPolicy per_origin_edu_rate{12000U, 60U};
    // Per-origin cap on inbound federation requests OUTSIDE /send (query,
    // backfill, membership, key and state endpoints). /send keeps its own
    // weighted transaction/PDU/EDU trio and is exempt so a transaction and
    // its contents are never double-counted.
    http::RateLimitPolicy per_origin_request_rate{3000U, 60U};
    std::uint32_t remote_timeout_seconds{0U};
    // Separate budget for make_join/send_join/make_leave/send_leave (default 180s).
    std::uint32_t join_timeout_seconds{0U};
    // Cap on concurrent make_join candidate probes and inbound sender-key fan-out.
    std::uint32_t join_parallelism{0U};
    // Overall wall-clock budget for the whole make_join race, independent of
    // join_timeout_seconds (default 45s). With 0 the race ends only with the whole
    // join, after three times join_timeout_seconds (ADR-0927).
    std::uint32_t join_race_deadline_seconds{0U};
    // Hard cap on the number of via-derived candidates actually raced (default 20).
    std::uint32_t join_max_candidates{0U};
    // Cap on concurrent remote signing-key resolutions when verifying send_join
    // state/auth_chain event signatures (default 100). See Config.hpp.
    std::uint32_t join_state_key_parallelism{0U};
    // Response body cap for make_join/send_join, distinct from the general
    // 16 MiB http::OutboundRequest default (default 64 MiB). See Config.hpp.
    std::uint64_t join_response_max_bytes{0U};
    // Local server name (e.g. "matrix.example.org"). Surfaced into outbound
    // federation traffic and into response bodies that include the issuing
    // server's identity (notably the backfill response). Mirrors
    // `config::Config::server_name`.
    std::string server_name{};
    // Pre-authentication remote-key resolution budgets. See
    // config::FederationSecurityConfig for the full reasoning; in short,
    // resolving a signing key necessarily precedes verifying the signature that
    // key is for, so the resolution path is reachable by unauthenticated
    // senders and has to be budgeted rather than ordered away. Keyed on source
    // IP, not origin: the origin is the attacker-controlled field.
    http::RateLimitPolicy key_resolution_per_ip_rate{30U, 60U};
    std::uint32_t key_resolution_max_in_flight{16U};
    std::uint32_t key_resolution_failure_ttl_seconds{60U};
    // Bad X-Matrix signatures tolerated per source address per window (FED-4,
    // ADR-0081). The claimed origin of a request whose signature fails is
    // unauthenticated, so the failure is charged here, to the address the
    // transport saw, and never to the origin's trust record. Beyond the budget
    // the address is answered 429 M_LIMIT_EXCEEDED before any signature work.
    // Fixed at this default: not an operator setting, so a misconfiguration
    // cannot switch the bound off.
    http::RateLimitPolicy bad_signature_per_ip_rate{30U, 60U};
    config::FederationBackfillConfig backfill{};
    FederationQueryPolicy query_policy{};
    std::uint32_t backfill_timeout_seconds{45U};
    std::uint64_t backfill_response_max_bytes{16U * 1024U * 1024U};
    std::uint32_t accepted_transaction_cache_entries{50000U};
    std::uint32_t audit_event_cache_entries{10000U};
    std::uint32_t key_resolution_cache_entries{16384U};
    std::uint32_t bad_signature_cache_entries{4096U};
    std::uint32_t pending_join_max_rooms{32U};
    std::uint32_t pending_join_max_pdus{256U};
    std::uint64_t pending_join_max_bytes{4U * 1024U * 1024U};
    std::uint32_t outbound_queue_capacity{4096U};
    std::uint32_t outbound_max_retries{32U};
    std::uint32_t outbound_delivery_threads{4U};
    // Bytes of /send answers the accepted_transactions ring keeps for replay to
    // retries (ADR-0283). Fixed at this default, like bad_signature_per_ip_rate:
    // not an operator setting. Last, so the positional
    // initialiser in RuntimeFederationConfig.cpp leaves it at this default.
    std::uint64_t accepted_transaction_cache_bytes{16U * 1024U * 1024U};
};

[[nodiscard]] auto make_runtime_federation_config(config::Config const& config) -> RuntimeFederationConfig;
// FED-10, ADR-0153: one federation worker shard's share of the network key
// resolution budgets (key_resolution_max_in_flight and the per-source-IP rate's
// max_requests), so `shards` workers together stay within the configured
// limits. Each share is rounded down but never below 1; with more shards than
// a limit, the total is `shards`. Every other field is unchanged.
[[nodiscard]] auto shard_key_resolution_budget(RuntimeFederationConfig config, std::uint32_t shards)
    -> RuntimeFederationConfig;
// How many sender keys one transaction's pre-pass resolves at once:
// `join_parallelism` (1 to 64), but never more than `key_resolution_max_in_flight`.
// Admission refuses resolutions over that cap instead of queueing them, so a
// wider fan-out would have one transaction deny itself (PR #509 review).
[[nodiscard]] auto sender_key_prepass_parallelism(RuntimeFederationConfig const& config) noexcept -> std::uint32_t;
[[nodiscard]] auto federation_summary(RuntimeFederationConfig const& config) -> std::string;
[[nodiscard]] auto federation_server_policy(RuntimeFederationConfig const& config, std::string_view server_name)
    -> FederationServerPolicyDecision;

} // namespace merovingian::federation
