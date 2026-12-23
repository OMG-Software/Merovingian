// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/ConfigParser.hpp"

#include "merovingian/config/ConfigParseResult.hpp"
#include "merovingian/http/RateLimit.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::config
{

namespace
{

    [[nodiscard]] auto contains_key(std::vector<std::string> const& keys, std::string_view key) noexcept -> bool
    {
        for (auto const& existing : keys)
        {
            if (existing == key)
            {
                return true;
            }
        }

        return false;
    }

    inline auto add_parse_finding(std::vector<ConfigValidationFinding>& findings, std::string field,
                                  std::string message) -> void
    {
        findings.push_back({std::move(field), std::move(message)});
    }

    inline auto apply_config_value(ServerConfig& server, ListenersConfig& listeners, DatabaseConfig& database,
                                   SecurityConfig& security, ClientRateLimitsConfig& client_rate_limits,
                                   LogModulesConfig& log_modules, FederationWorkerConfig& federation_worker,
                                   AppserviceConfig& appservice, PresenceConfig& presence, std::string_view key,
                                   std::string_view value, std::vector<ConfigValidationFinding>& findings) -> void
    {
        // The client_rate_limits.per_ip, .per_user and .tier maps are keyed
        // by request target prefix (e.g. "/_matrix/client/v3/login") or tier
        // name, both of which contain '/' or '_' characters. We handle them
        // with prefix-matching before the literal-key branches so the rest
        // of the parser remains a clean if/else chain.
        // State resolution bounds: caps on state groups, events per group, total events and
        // conflicted keys keep a hostile fork from forcing unbounded work in the resolver.
        if (key == "security.federation.state_resolution.max_state_groups")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_state_groups))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_state_tips_per_server")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_state_tips_per_server))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_unprivileged_state_tips")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_unprivileged_state_tips))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_events_per_state_group")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_events_per_state_group))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_total_state_events")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_total_state_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_conflicted_state_keys")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_conflicted_state_keys))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_mainline_auth_chain_depth")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_mainline_auth_chain_depth))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.state_resolution.max_auth_chain_walk_events")
        {
            if (!parse_u32_value(value, security.federation.state_resolution.max_auth_chain_walk_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Client-API resource caps. Each bounds a per-user, per-device or global table so one
        // account or remote cannot grow memory or database rows without limit.
        else if (key == "server.client_api.max_registration_validation_sessions")
        {
            if (!parse_u32_value(value, server.client_api.max_registration_validation_sessions))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_registration_validation_sessions_per_remote")
        {
            if (!parse_u32_value(value, server.client_api.max_registration_validation_sessions_per_remote))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_uia_sessions")
        {
            if (!parse_u32_value(value, server.client_api.max_uia_sessions))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Retention and page-size limits for reports and notifications.
        else if (key == "server.client_api.max_safety_report_rows")
        {
            if (!parse_u32_value(value, server.client_api.max_safety_report_rows))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_notifications_retained_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_notifications_retained_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_notifications_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_notifications_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // To-device queue limits: message count, per-message size and total bytes per device,
        // so an offline device cannot accumulate unbounded queued traffic.
        else if (key == "server.client_api.max_to_device_messages_per_user_device")
        {
            if (!parse_u32_value(value, server.client_api.max_to_device_messages_per_user_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_to_device_message_bytes")
        {
            if (!parse_u32_value(value, server.client_api.max_to_device_message_bytes))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_to_device_bytes_per_user_device")
        {
            if (!parse_u32_value(value, server.client_api.max_to_device_bytes_per_user_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_to_device_messages_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_to_device_messages_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_to_device_bytes_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_to_device_bytes_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // End-to-end key material limits (one-time keys, cross-signing signatures).
        else if (key == "server.client_api.max_one_time_keys_per_device")
        {
            if (!parse_u32_value(value, server.client_api.max_one_time_keys_per_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_fallback_keys_per_device")
        {
            if (!parse_u32_value(value, server.client_api.max_fallback_keys_per_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_key_signatures_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_key_signatures_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_key_backup_sessions_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_key_backup_sessions_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_key_backup_versions_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_key_backup_versions_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_key_backup_bytes_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_key_backup_bytes_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Per-user stored data caps: filters, account data and push rules.
        else if (key == "server.client_api.max_filters_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_filters_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_global_account_data_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_global_account_data_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_room_account_data_per_room")
        {
            if (!parse_u32_value(value, server.client_api.max_room_account_data_per_room))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_account_data_bytes_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_account_data_bytes_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_push_rules_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_push_rules_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_room_aliases_per_user")
        {
            if (!parse_u32_value(value, server.client_api.max_room_aliases_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_room_aliases_per_room")
        {
            if (!parse_u32_value(value, server.client_api.max_room_aliases_per_room))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Queued to-device messages expire after this many seconds.
        else if (key == "server.client_api.to_device_message_ttl_seconds")
        {
            if (!parse_u32_value(value, server.client_api.to_device_message_ttl_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Page-size ceilings for threads and relations listings.
        else if (key == "server.client_api.max_threads_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_threads_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.query.max_backfill_pdus")
        {
            if (!parse_u32_value(value, security.federation.query.max_backfill_pdus))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.query.max_missing_events_pdus")
        {
            if (!parse_u32_value(value, security.federation.query.max_missing_events_pdus))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.query.max_missing_events_latest")
        {
            if (!parse_u32_value(value, security.federation.query.max_missing_events_latest))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.query.max_missing_events_traversal")
        {
            if (!parse_u32_value(value, security.federation.query.max_missing_events_traversal))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_relations_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_relations_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // createRoom request limits: invites and initial_state entries are bounded before any event is built.
        else if (key == "server.client_api.max_create_room_invites")
        {
            if (!parse_u32_value(value, server.client_api.max_create_room_invites))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_create_room_initial_state")
        {
            if (!parse_u32_value(value, server.client_api.max_create_room_initial_state))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Directory and space hierarchy page sizes.
        else if (key == "server.client_api.max_public_rooms_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_public_rooms_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_hierarchy_rooms")
        {
            if (!parse_u32_value(value, server.client_api.max_hierarchy_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Outbound federation delivery: queue depth, worker threads and retry ceiling.
        else if (key == "security.federation.outbound_queue_capacity")
        {
            if (!parse_u32_value(value, security.federation.outbound_queue_capacity))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.outbound_delivery_threads")
        {
            if (!parse_u32_value(value, security.federation.outbound_delivery_threads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.outbound_max_retries")
        {
            if (!parse_u32_value(value, security.federation.outbound_max_retries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Application-service outbound client: connect and total timeouts, response size and queue bound.
        else if (key == "appservice.connect_timeout_seconds")
        {
            if (!parse_u32_value(value, appservice.connect_timeout_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "appservice.total_timeout_seconds")
        {
            if (!parse_u32_value(value, appservice.total_timeout_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "appservice.response_max_size")
        {
            appservice.response_max_size = std::string{value};
        }
        else if (key == "appservice.max_queued_events")
        {
            if (!parse_u32_value(value, appservice.max_queued_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Sync and search work bounds: rooms and events visited per request.
        else if (key == "server.client_api.max_sync_rooms")
        {
            if (!parse_u32_value(value, server.client_api.max_sync_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_sync_events_per_room")
        {
            if (!parse_u32_value(value, server.client_api.max_sync_events_per_room))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_search_events_scanned")
        {
            if (!parse_u32_value(value, server.client_api.max_search_events_scanned))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // /messages and /context bounds: events examined and returned per request.
        else if (key == "server.client_api.max_messages_events_examined")
        {
            if (!parse_u32_value(value, server.client_api.max_messages_events_examined))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_messages_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_messages_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_context_events")
        {
            if (!parse_u32_value(value, server.client_api.max_context_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Search page and context-window limits.
        else if (key == "server.client_api.max_search_page_size")
        {
            if (!parse_u32_value(value, server.client_api.max_search_page_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.max_search_context_events")
        {
            if (!parse_u32_value(value, server.client_api.max_search_context_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Sliding sync (MSC4186) limits: timeline length, room subscriptions, required_state
        // entries and concurrent connections per device.
        else if (key == "server.client_api.sliding_sync_max_timeline_limit")
        {
            if (!parse_u32_value(value, server.client_api.sliding_sync_max_timeline_limit))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.sliding_sync_max_room_subscriptions")
        {
            if (!parse_u32_value(value, server.client_api.sliding_sync_max_room_subscriptions))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.sliding_sync_max_required_state_entries")
        {
            if (!parse_u32_value(value, server.client_api.sliding_sync_max_required_state_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.client_api.sliding_sync_connections_per_device")
        {
            if (!parse_u32_value(value, server.client_api.sliding_sync_connections_per_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Dedicated long-poll pool for /sync so slow pollers cannot starve the main request pool.
        else if (key == "server.http.sync_threads")
        {
            if (!parse_u32_value(value, server.http.sync_threads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.sync_max_in_flight")
        {
            if (!parse_u32_value(value, server.http.sync_max_in_flight))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.sync_max_per_user")
        {
            if (!parse_u32_value(value, server.http.sync_max_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.sync_max_per_device")
        {
            if (!parse_u32_value(value, server.http.sync_max_per_device))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Dedicated pool for remote media fetches, with global and per-client in-flight caps.
        else if (key == "server.http.media_fetch_threads")
        {
            if (!parse_u32_value(value, server.http.media_fetch_threads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.media_fetch_max_in_flight")
        {
            if (!parse_u32_value(value, server.http.media_fetch_max_in_flight))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.media_fetch_max_per_client")
        {
            if (!parse_u32_value(value, server.http.media_fetch_max_per_client))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // ADR-0751: client-triggered outbound calls one client address may have in flight.
        else if (key == "server.http.client_outbound_max_per_client")
        {
            if (!parse_u32_value(value, server.http.client_outbound_max_per_client))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Request-framing limits applied before any body is read.
        else if (key == "server.http.max_start_line_bytes")
        {
            if (!parse_u32_value(value, server.http.max_start_line_bytes))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.max_header_bytes")
        {
            if (!parse_u32_value(value, server.http.max_header_bytes))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.http.max_header_count")
        {
            if (!parse_u32_value(value, server.http.max_header_count))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_missing_events")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_missing_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_outbound_calls")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_outbound_calls))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_state_ids")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_state_ids))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_auth_chain_ids")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_auth_chain_ids))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_snapshot_events")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_snapshot_events))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_snapshot_outbound_calls")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_snapshot_outbound_calls))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.max_total_outbound_calls")
        {
            if (!parse_u32_value(value, security.federation.backfill.max_total_outbound_calls))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.backfill.timeout")
        {
            security.federation.backfill.timeout = std::string{value};
        }
        // Federation in-memory caches: accepted transactions, audited events, resolved keys and bad
        // signatures. Each is capped so a remote cannot grow them without bound.
        else if (key == "security.federation.accepted_transaction_cache_entries")
        {
            if (!parse_u32_value(value, security.federation.accepted_transaction_cache_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.audit_event_cache_entries")
        {
            if (!parse_u32_value(value, security.federation.audit_event_cache_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.key_resolution_cache_entries")
        {
            if (!parse_u32_value(value, security.federation.key_resolution_cache_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.bad_signature_cache_entries")
        {
            if (!parse_u32_value(value, security.federation.bad_signature_cache_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Pending-join bookkeeping caps (rooms and PDUs held while a join completes).
        else if (key == "security.federation.pending_join_max_rooms")
        {
            if (!parse_u32_value(value, security.federation.pending_join_max_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.pending_join_max_pdus")
        {
            if (!parse_u32_value(value, security.federation.pending_join_max_pdus))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Push delivery limits: fan-out per event, concurrent deliveries and pushers per user.
        else if (key == "server.push.max_pushers_per_delivery")
        {
            if (!parse_u32_value(value, server.push.max_pushers_per_delivery))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.push.max_in_flight_deliveries")
        {
            if (!parse_u32_value(value, server.push.max_in_flight_deliveries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.push.max_pushers_per_user")
        {
            if (!parse_u32_value(value, server.push.max_pushers_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Push gateway circuit breaker: failures before a gateway is skipped, and the cooldown.
        else if (key == "server.push.gateway_failure_threshold")
        {
            if (!parse_u32_value(value, server.push.gateway_failure_threshold))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "server.push.gateway_cooldown_seconds")
        {
            if (!parse_u32_value(value, server.push.gateway_cooldown_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // CASA 7.1.2, ADR-0889: the push gateway hosts pushers may name. validate() judges each entry; an empty value
        // is an empty list, which refuses every http pusher.
        else if (key == "server.push.allowed_gateway_hosts")
        {
            server.push.allowed_gateway_hosts = parse_string_list(value);
        }
        // Request body size limits are size strings (e.g. 1MiB), parsed by the size helper.
        else if (key == "server.client_api.max_body_size")
        {
            server.client_api.max_body_size = std::string{value};
        }
        else if (key == "server.http.max_body_size")
        {
            server.http.max_body_size = std::string{value};
        }
        else if (key == "security.federation.backfill.response_max_size")
        {
            security.federation.backfill.response_max_size = std::string{value};
        }
        // Size-string limits for pending joins and the bad-signature per-IP rate.
        else if (key == "security.federation.pending_join_max_size")
        {
            security.federation.pending_join_max_size = std::string{value};
        }
        else if (key == "security.federation.bad_signature_per_ip_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key}, "expected positive rate-limit policy N/Ws");
            }
            else
            {
                security.federation.bad_signature_per_ip_rate = *policy;
            }
        }
        else if (starts_with(key, "client_rate_limits.per_ip."))
        {
            auto const target = std::string{key.substr(std::string_view{"client_rate_limits.per_ip."}.size())};
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 20/60s)");
            }
            else
            {
                client_rate_limits.per_ip[target] = *policy;
            }
            return;
        }
        else if (starts_with(key, "client_rate_limits.per_user."))
        {
            auto const target = std::string{key.substr(std::string_view{"client_rate_limits.per_user."}.size())};
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 5/60s)");
            }
            else
            {
                client_rate_limits.per_user[target] = *policy;
            }
            return;
        }
        else if (starts_with(key, "client_rate_limits.tier."))
        {
            // Tier names are validated against the engine's tier table so a
            // typo (e.g. client_rate_limits.tier.login) becomes a parse
            // finding instead of a silently ignored key.
            auto const name = key.substr(std::string_view{"client_rate_limits.tier."}.size());
            auto const policy = parse_rate_limit_policy(value);
            if (!http::rate_limit_tier_from_name(name).has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "unknown rate-limit tier; expected one of auth_sensitive, media, sync, federation, "
                                  "admin, generic");
            }
            else if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 20/60s)");
            }
            else
            {
                client_rate_limits.tier[std::string{name}] = *policy;
            }
            return;
        }
        // Client rate-limit defaults and per-route maps; see the prefix handling at the top.
        else if (key == "client_rate_limits.default_per_ip")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 60/60s)");
            }
            else
            {
                client_rate_limits.default_per_ip = *policy;
            }
            return;
        }
        else if (starts_with(key, "log_modules."))
        {
            auto const name = std::string{key.substr(std::string_view{"log_modules."}.size())};
            auto const level = parse_log_level(value);
            if (!level.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected log level trace|debug|info|notice|warning|error|critical|off");
            }
            else
            {
                log_modules.levels[name] = *level;
            }
            return;
        }

        // Core server identity keys.
        else if (key == "server.name")
        {
            server.server_name = std::string{value};
        }
        else if (key == "server.public_baseurl")
        {
            server.public_baseurl = std::string{value};
        }
        else if (key == "server.trusted_proxies")
        {
            server.trusted_proxies = parse_string_list(value);
        }
        // CORS policy keys.
        else if (key == "server.cors.allowed_origins")
        {
            server.cors.allowed_origins = parse_string_list(value);
        }
        else if (key == "server.cors.allow_methods")
        {
            server.cors.allow_methods = std::string{value};
        }
        else if (key == "server.cors.allow_headers")
        {
            server.cors.allow_headers = std::string{value};
        }
        else if (key == "server.cors.allow_credentials")
        {
            if (!parse_bool_value(value, server.cors.allow_credentials))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.cors.max_age")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "value too large for uint32");
                }
                else
                {
                    server.cors.max_age = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        // HTTP keep-alive and connection-count tunables.
        else if (key == "server.http.keep_alive")
        {
            if (!parse_bool_value(value, server.http.keep_alive))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.http.keep_alive_idle_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.http.keep_alive_idle_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.http.keep_alive_max_connections")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.http.keep_alive_max_connections = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.http.request_threads")
        {
            // HTTP-1 (ADR-0077): the main request pool size. Parsed digit by
            // digit so a sign, a suffix or an overflow is a finding, not a
            // silently wrapped or truncated value.
            auto parsed = std::uint64_t{0U};
            auto valid = !value.empty() && value.size() <= 4U;
            for (auto const character : value)
            {
                if (character < '0' || character > '9')
                {
                    valid = false;
                    break;
                }
                parsed = (parsed * 10U) + static_cast<std::uint64_t>(character - '0');
            }
            if (!valid || parsed < 4U || parsed > 256U)
            {
                add_parse_finding(findings, std::string{key}, "expected an integer in 4..256");
            }
            else
            {
                server.http.request_threads = static_cast<std::uint32_t>(parsed);
            }
        }
        else if (key == "server.http.max_connections_per_ip")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > 65535U)
                {
                    add_parse_finding(findings, std::string{key}, "expected an integer in 1..65535");
                }
                else
                {
                    server.http.max_connections_per_ip = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected an integer in 1..65535");
            }
        }
        else if (key == "server.http.ipv6_client_prefix_length")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > 128U)
                {
                    add_parse_finding(findings, std::string{key}, "expected an integer in 1..128");
                }
                else
                {
                    server.http.ipv6_client_prefix_length = static_cast<std::uint8_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected an integer in 1..128");
            }
        }
        // TURN (VoIP) credentials: static username/password or a shared secret read from a file.
        else if (key == "server.turn.server")
        {
            server.turn.server = std::string{value};
        }
        else if (key == "server.turn.uris")
        {
            server.turn.uris = parse_string_list(value);
        }
        // MatrixRTC transport discovery (ADR-0822). validate() judges the URL.
        else if (key == "server.rtc.livekit.service_url")
        {
            server.rtc.livekit_service_url = std::string{value};
        }
        // The built-in MatrixRTC token service (ADR-0829). validate() judges every value and the combination.
        else if (key == "server.rtc.livekit.url")
        {
            server.rtc.token_service.url = std::string{value};
        }
        else if (key == "server.rtc.livekit.api_url")
        {
            server.rtc.token_service.api_url = std::string{value};
        }
        else if (key == "server.rtc.livekit.api_key")
        {
            server.rtc.token_service.api_key = std::string{value};
        }
        else if (key == "server.rtc.livekit.api_secret_file")
        {
            server.rtc.token_service.api_secret_file = std::string{value};
        }
        else if (key == "server.rtc.livekit.token_lifetime")
        {
            auto const lifetime = parse_duration_seconds(value);
            if (!lifetime.valid)
            {
                add_parse_finding(findings, std::string{key}, "expected a duration such as 600s or 60m");
            }
            else
            {
                server.rtc.token_service.token_lifetime_seconds = lifetime.seconds;
            }
        }
        // Delayed events (ADR-0826). validate() judges the ranges.
        else if (key == "server.delayed_events.enabled")
        {
            if (!parse_bool_value(value, server.delayed_events.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.delayed_events.max_delay_ms")
        {
            if (!parse_u64_value(value, server.delayed_events.max_delay_ms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer millisecond value");
            }
        }
        else if (key == "server.delayed_events.max_scheduled_per_user")
        {
            if (!parse_u32_value(value, server.delayed_events.max_scheduled_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer count");
            }
        }
        else if (key == "server.delayed_events.max_finalised_per_user")
        {
            if (!parse_u32_value(value, server.delayed_events.max_finalised_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer count");
            }
        }
        // Sticky events (ADR-0854). validate() judges the range.
        else if (key == "server.sticky_events.enabled")
        {
            if (!parse_bool_value(value, server.sticky_events.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.sticky_events.max_per_sender")
        {
            if (!parse_u32_value(value, server.sticky_events.max_per_sender))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer count");
            }
        }
        else if (key == "server.sticky_events.max_per_room")
        {
            if (!parse_u32_value(value, server.sticky_events.max_per_room))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer count");
            }
        }
        else if (key == "server.turn.username")
        {
            server.turn.username = std::string{value};
        }
        else if (key == "server.turn.password")
        {
            server.turn.password = std::string{value};
        }
        else if (key == "server.turn.shared_secret_file")
        {
            server.turn.shared_secret_file = std::string{value};
        }
        else if (key == "server.turn.ttl_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.turn.ttl_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        // The built-in OAuth 2.0 API (ADR-0812). validate() judges how the keys combine.
        else if (key == "server.oauth.enabled")
        {
            if (!parse_bool_value(value, server.oauth.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.oauth.legacy_api_enabled")
        {
            if (!parse_bool_value(value, server.oauth.legacy_api_enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.oauth.device_grant_enabled")
        {
            if (!parse_bool_value(value, server.oauth.device_grant_enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.oauth.hand_off_redirect_allowlist")
        {
            server.oauth.hand_off_redirect_allowlist = parse_string_list(value);
        }
        // ADR-0816: server.oidc.* only advertised an external server that could not log anyone in. It is refused, not
        // ignored, so an operator who set it learns that the server now answers auth_metadata itself.
        else if (starts_with(key, "server.oidc."))
        {
            add_parse_finding(findings, std::string{key},
                              "removed in 1.1.0: delete every server.oidc.* line; the OAuth 2.0 API is built in and "
                              "is turned on with server.oauth.enabled=true (ADR-0816)");
        }
        // Identity server client: allowlists and timeouts for outbound 3PID calls.
        else if (key == "server.identity_server.trusted_servers")
        {
            server.identity_server.trusted_servers = parse_string_list(value);
        }
        else if (key == "server.identity_server.allowed_bind_domains")
        {
            server.identity_server.allowed_bind_domains = parse_string_list(value);
        }
        else if (key == "server.identity_server.connect_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.identity_server.connect_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.identity_server.total_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.identity_server.total_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        // Push gateway client switch and timeouts.
        else if (key == "server.push.enabled")
        {
            if (!parse_bool_value(value, server.push.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.push.connect_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.push.connect_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.push.total_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.push.total_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        // Outbound email: relay URL, TLS requirement, credentials by file, timeouts and digest delays.
        else if (key == "server.email.smtp_url")
        {
            server.email.smtp_url = std::string{value};
        }
        else if (key == "server.email.require_tls")
        {
            if (!parse_bool_value(value, server.email.require_tls))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.email.from")
        {
            server.email.from = std::string{value};
        }
        else if (key == "server.email.username")
        {
            server.email.username = std::string{value};
        }
        else if (key == "server.email.password_file")
        {
            server.email.password_file = std::string{value};
        }
        else if (key == "server.email.connect_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.email.connect_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.email.total_timeout_seconds")
        {
            try
            {
                auto const parsed = std::stoul(std::string{value});
                if (parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max())
                {
                    add_parse_finding(findings, std::string{key}, "expected positive integer");
                }
                else
                {
                    server.email.total_timeout_seconds = static_cast<std::uint32_t>(parsed);
                }
            }
            catch (...)
            {
                add_parse_finding(findings, std::string{key}, "expected positive integer");
            }
        }
        else if (key == "server.email.notification_delay_seconds")
        {
            if (!parse_u32_value(value, server.email.notification_delay_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        else if (key == "server.email.notification_throttle_seconds")
        {
            if (!parse_u32_value(value, server.email.notification_throttle_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        // SSO login: only listed redirect URLs are accepted after authentication.
        else if (key == "server.sso.enabled")
        {
            if (!parse_bool_value(value, server.sso.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "server.sso.authorization_url")
        {
            server.sso.authorization_url = std::string{value};
        }
        else if (key == "server.sso.redirect_url_allowlist")
        {
            server.sso.redirect_url_allowlist = parse_string_list(value);
        }
        else if (starts_with(key, "server.sso.identity_providers."))
        {
            // Keyed as server.sso.identity_providers.<idpId>.<field>. idpId
            // is an opaque identifier (spec: Opaque identifier Grammar) that
            // may itself contain dots (reverse-DNS-style, e.g.
            // "com.example.idp.github"), so the *last* dot-delimited segment
            // is always the field name and everything before it is the id.
            auto const rest = key.substr(std::string_view{"server.sso.identity_providers."}.size());
            auto const last_dot = rest.rfind('.');
            if (last_dot == std::string_view::npos || last_dot == 0U || last_dot + 1U >= rest.size())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected server.sso.identity_providers.<idpId>.<name|icon|brand>");
                return;
            }
            auto const idp_id = std::string{rest.substr(0U, last_dot)};
            auto const field = rest.substr(last_dot + 1U);
            auto existing =
                std::ranges::find_if(server.sso.identity_providers, [&idp_id](SsoIdentityProvider const& idp) {
                    return idp.id == idp_id;
                });
            if (existing == server.sso.identity_providers.end())
            {
                server.sso.identity_providers.push_back(SsoIdentityProvider{idp_id, {}, {}, {}});
                existing = std::prev(server.sso.identity_providers.end());
            }
            if (field == "name")
            {
                existing->name = std::string{value};
            }
            else if (field == "icon")
            {
                existing->icon = std::string{value};
            }
            else if (field == "brand")
            {
                existing->brand = std::string{value};
            }
            else
            {
                add_parse_finding(findings, std::string{key}, "expected field name|icon|brand");
            }
        }
        // Client listener: bind address, TLS material and reverse-proxy mode.
        else if (key == "listeners.client.bind")
        {
            listeners.client.bind = std::string{value};
        }
        else if (key == "listeners.client.tls")
        {
            if (!parse_bool_value(value, listeners.client.tls))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "listeners.client.tls_certificate_file")
        {
            listeners.client.tls_certificate_file = std::string{value};
        }
        else if (key == "listeners.client.tls_private_key_file")
        {
            listeners.client.tls_private_key_file = std::string{value};
        }
        else if (key == "listeners.client.reverse_proxy")
        {
            if (!parse_bool_value(value, listeners.client.reverse_proxy))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Media storage quotas: total size, per-user size and record counts.
        else if (key == "security.media.max_total_size")
        {
            security.media.max_total_size = std::string{value};
        }
        else if (key == "security.media.max_size_per_user")
        {
            security.media.max_size_per_user = std::string{value};
        }
        else if (key == "security.media.max_records")
        {
            if (!parse_u64_value(value, security.media.max_records))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        else if (key == "security.media.max_records_per_user")
        {
            if (!parse_u64_value(value, security.media.max_records_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        // Accept-queue bound shared by both listeners.
        else if (key == "listeners.max_queued_connections")
        {
            if (!parse_u32_value(value, listeners.max_queued_connections))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        // Federation listener: same shape as the client listener.
        else if (key == "listeners.federation.bind")
        {
            listeners.federation.bind = std::string{value};
        }
        else if (key == "listeners.federation.tls")
        {
            if (!parse_bool_value(value, listeners.federation.tls))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "listeners.federation.tls_certificate_file")
        {
            listeners.federation.tls_certificate_file = std::string{value};
        }
        else if (key == "listeners.federation.tls_private_key_file")
        {
            listeners.federation.tls_private_key_file = std::string{value};
        }
        else if (key == "listeners.federation.reverse_proxy")
        {
            if (!parse_bool_value(value, listeners.federation.reverse_proxy))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Admin listener (G3, ADR-0887): the only listener that serves the operator routes.
        else if (key == "listeners.admin.enabled")
        {
            if (!parse_bool_value(value, listeners.admin.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "listeners.admin.bind")
        {
            listeners.admin.bind = std::string{value};
        }
        else if (key == "listeners.admin.tls")
        {
            if (!parse_bool_value(value, listeners.admin.tls))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "listeners.admin.tls_certificate_file")
        {
            listeners.admin.tls_certificate_file = std::string{value};
        }
        else if (key == "listeners.admin.tls_private_key_file")
        {
            listeners.admin.tls_private_key_file = std::string{value};
        }
        else if (key == "listeners.admin.metrics_token_file")
        {
            listeners.admin.metrics_token_file = std::string{value};
        }
        // Database selection and connection settings. Credentials come from a file, never inline.
        else if (key == "database.backend")
        {
            auto const backend = parse_database_backend(value);
            if (backend.has_value())
            {
                database.backend = *backend;
            }
            else
            {
                add_parse_finding(findings, std::string{key}, "expected database backend postgresql or sqlite");
            }
        }
        else if (key == "database.uri_file")
        {
            database.uri_file = std::string{value};
        }
        else if (key == "database.role")
        {
            auto const role = parse_database_role(value);
            if (role.has_value())
            {
                database.role = *role;
            }
            else
            {
                add_parse_finding(findings, std::string{key}, "expected database role runtime or migration");
            }
        }
        else if (key == "database.migration_role")
        {
            database.migration_role = std::string{value};
        }
        else if (key == "database.runtime_role")
        {
            database.runtime_role = std::string{value};
        }
        // SQLite file path and pool size.
        else if (key == "database.sqlite_path")
        {
            database.sqlite_path = std::string{value};
        }
        else if (key == "database.pool_size")
        {
            if (!parse_u32_value(value, database.pool_size))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer value");
            }
        }
        // Registration policy: open registration and token requirements are independent switches.
        else if (key == "security.registration.enabled")
        {
            if (!parse_bool_value(value, security.registration.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.registration.require_token")
        {
            if (!parse_bool_value(value, security.registration.require_token))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.registration.allow_open_registration")
        {
            if (!parse_bool_value(value, security.registration.allow_open_registration))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // ADR-0886: the token file held one registration token that never expired and could be used without limit
        // (CASA 1.1.2). An administrator now mints expiring tokens through /_merovingian/admin/registration_tokens.
        // The key is refused, not ignored, so no long-lived token survives an upgrade unnoticed.
        else if (key == "security.registration.token_file")
        {
            add_parse_finding(findings, std::string{key},
                              "retired in 1.1.3: registration tokens now expire and are minted with POST "
                              "/_merovingian/admin/registration_tokens on the admin listener; remove this line and "
                              "delete the token file (ADR-0886)");
        }
        // Presence switch.
        else if (key == "presence.enabled")
        {
            if (!parse_bool_value(value, presence.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Password policy and hashing concurrency.
        else if (key == "security.password_policy.min_length")
        {
            if (!parse_u32_value(value, security.password_policy.min_length))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.password_policy.require_character_classes")
        {
            if (!parse_bool_value(value, security.password_policy.require_character_classes))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.password_hashing.max_concurrent")
        {
            if (!parse_u32_value(value, security.password_hashing.max_concurrent))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Login throttling: failure budgets per source and per account within a window.
        else if (key == "security.login_throttle.max_failures_per_source")
        {
            if (!parse_u32_value(value, security.login_throttle.max_failures_per_source))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.login_throttle.max_failures_per_account")
        {
            if (!parse_u32_value(value, security.login_throttle.max_failures_per_account))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.login_throttle.window")
        {
            security.login_throttle.window = std::string{value};
        }
        // CS8 (ADR-0548): the login token that POST /login/get_token mints.
        else if (key == "security.login_token.enabled")
        {
            if (!parse_bool_value(value, security.login_token.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Token lifetimes and audit-log retention.
        else if (key == "security.access_token_lifetime_ms")
        {
            if (!parse_i64_value(value, security.access_token_lifetime_ms))
            {
                add_parse_finding(findings, std::string{key}, "expected integer millisecond value");
            }
        }
        else if (key == "security.refresh_token_lifetime_ms")
        {
            if (!parse_i64_value(value, security.refresh_token_lifetime_ms))
            {
                add_parse_finding(findings, std::string{key}, "expected integer millisecond value");
            }
        }
        else if (key == "security.audit_log_retention_days")
        {
            if (!parse_u32_value(value, security.audit_log_retention_days))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer day count");
            }
        }
        // Room encryption policy switches (default, required for DMs/private rooms, public-room exceptions).
        else if (key == "security.encryption.default_for_new_rooms")
        {
            if (!parse_bool_value(value, security.encryption.default_for_new_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.encryption.require_for_direct_messages")
        {
            if (!parse_bool_value(value, security.encryption.require_for_direct_messages))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.encryption.require_for_private_rooms")
        {
            if (!parse_bool_value(value, security.encryption.require_for_private_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.encryption.allow_unencrypted_public_rooms")
        {
            if (!parse_bool_value(value, security.encryption.allow_unencrypted_public_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.encryption.block_unencrypted_federated_private_rooms")
        {
            if (!parse_bool_value(value, security.encryption.block_unencrypted_federated_private_rooms))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Federation master switch and server allow/deny policy.
        else if (key == "security.federation.enabled")
        {
            if (!parse_bool_value(value, security.federation.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.federation.default_policy")
        {
            security.federation.default_policy = std::string{value};
        }
        else if (key == "security.federation.allowed_servers")
        {
            security.federation.allowed_servers = parse_string_list(value);
        }
        else if (key == "security.federation.denied_servers")
        {
            security.federation.denied_servers = parse_string_list(value);
        }
        // Transport and signature verification requirements for remote servers.
        else if (key == "security.federation.require_valid_tls")
        {
            if (!parse_bool_value(value, security.federation.require_valid_tls))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.federation.verify_json_signatures")
        {
            if (!parse_bool_value(value, security.federation.verify_json_signatures))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // IP range filtering for outbound federation targets (SSRF defence).
        else if (key == "security.federation.deny_ip_ranges")
        {
            security.federation.deny_ip_ranges = parse_string_list(value);
        }
        else if (key == "security.federation.allow_private_ip_ranges")
        {
            security.federation.allow_private_ip_ranges = parse_string_list(value);
        }
        // Inbound transaction size and PDU/EDU count limits.
        else if (key == "security.federation.max_transaction_size")
        {
            security.federation.max_transaction_size = std::string{value};
        }
        else if (key == "security.federation.max_transaction_pdus")
        {
            if (!parse_u32_value(value, security.federation.max_transaction_pdus))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer value");
            }
        }
        else if (key == "security.federation.max_transaction_edus")
        {
            if (!parse_u32_value(value, security.federation.max_transaction_edus))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer value");
            }
        }
        // Per-origin rate limits: transactions, PDUs, EDUs and requests.
        else if (key == "security.federation.per_origin_transaction_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 120/60s)");
            }
            else
            {
                security.federation.per_origin_transaction_rate = *policy;
            }
        }
        else if (key == "security.federation.per_origin_pdu_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 600/60s)");
            }
            else
            {
                security.federation.per_origin_pdu_rate = *policy;
            }
        }
        else if (key == "security.federation.per_origin_edu_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 1200/60s)");
            }
            else
            {
                security.federation.per_origin_edu_rate = *policy;
            }
        }
        else if (key == "security.federation.per_origin_request_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 600/60s)");
            }
            else
            {
                security.federation.per_origin_request_rate = *policy;
            }
        }
        // Remote key resolution throttles: rate, concurrency and failure TTL.
        else if (key == "security.federation.key_resolution_per_ip_rate")
        {
            auto const policy = parse_rate_limit_policy(value);
            if (!policy.has_value())
            {
                add_parse_finding(findings, std::string{key},
                                  "expected rate-limit policy of the form N/Ns (e.g. 10/60s)");
            }
            else
            {
                security.federation.key_resolution_per_ip_rate = *policy;
            }
        }
        else if (key == "security.federation.key_resolution_max_in_flight")
        {
            if (!parse_u32_value(value, security.federation.key_resolution_max_in_flight))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.key_resolution_failure_ttl")
        {
            security.federation.key_resolution_failure_ttl = std::string{value};
        }
        // Federation timeouts, and join concurrency / candidate / response limits.
        else if (key == "security.federation.remote_timeout")
        {
            security.federation.remote_timeout = std::string{value};
        }
        else if (key == "security.federation.join_timeout")
        {
            security.federation.join_timeout = std::string{value};
        }
        else if (key == "security.federation.join_parallelism")
        {
            if (!parse_u32_value(value, security.federation.join_parallelism))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.join_race_deadline")
        {
            security.federation.join_race_deadline = std::string{value};
        }
        else if (key == "security.federation.join_max_candidates")
        {
            if (!parse_u32_value(value, security.federation.join_max_candidates))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.join_state_key_parallelism")
        {
            if (!parse_u32_value(value, security.federation.join_state_key_parallelism))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.federation.join_response_max_size")
        {
            security.federation.join_response_max_size = std::string{value};
        }
        // Upload policy: size, MIME allowlist, quarantine and scanning.
        else if (key == "security.media.max_upload_size")
        {
            security.media.max_upload_size = std::string{value};
        }
        else if (key == "security.media.allowed_mime_types")
        {
            security.media.allowed_mime_types = parse_string_list(value);
        }
        else if (key == "security.media.quarantine_unknown_mime")
        {
            if (!parse_bool_value(value, security.media.quarantine_unknown_mime))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.media.enable_av_scanner")
        {
            if (!parse_bool_value(value, security.media.enable_av_scanner))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // G15, ADR-0565: the optional clamd malware scanner.
        else if (key == "security.media.clamd_socket_path")
        {
            security.media.clamd_socket_path = std::string{value};
        }
        else if (key == "security.media.clamd_timeout_ms")
        {
            if (!parse_u32_value(value, security.media.clamd_timeout_ms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.clamd_max_scan_size")
        {
            security.media.clamd_max_scan_size = std::string{value};
        }
        else if (key == "security.media.clamd_max_concurrent")
        {
            if (!parse_u32_value(value, security.media.clamd_max_concurrent))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Remote fetch policy: private-IP blocking, timeouts, sandboxed decoding and cache sizing.
        else if (key == "security.media.local_upload_policy")
        {
            security.media.local_upload_policy = std::string{value};
        }
        else if (key == "security.media.remote_fetch_media_policy")
        {
            security.media.remote_fetch_media_policy = std::string{value};
        }
        else if (key == "security.media.block_private_ip_fetches")
        {
            if (!parse_bool_value(value, security.media.block_private_ip_fetches))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.media.remote_fetch_timeout")
        {
            security.media.remote_fetch_timeout = std::string{value};
        }
        else if (key == "security.media.remote_fetch_enabled")
        {
            if (!parse_bool_value(value, security.media.remote_fetch_enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.media.decode_in_sandbox")
        {
            if (!parse_bool_value(value, security.media.decode_in_sandbox))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.media.remote_media_cache_ttl_seconds")
        {
            if (!parse_u32_value(value, security.media.remote_media_cache_ttl_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        else if (key == "security.media.remote_media_cache_max_size")
        {
            security.media.remote_media_cache_max_size = std::string{value};
        }
        else if (key == "security.media.thumbnail_cache_size")
        {
            security.media.thumbnail_cache_size = std::string{value};
        }
        else if (key == "security.media.thumbnail_max_concurrent_per_user")
        {
            if (!parse_u32_value(value, security.media.thumbnail_max_concurrent_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // Pending upload reservations: lifetime and per-user and global caps.
        else if (key == "security.media.pending_upload_ttl_seconds")
        {
            if (!parse_u32_value(value, security.media.pending_upload_ttl_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.max_pending_uploads_per_user")
        {
            if (!parse_u32_value(value, security.media.max_pending_uploads_per_user))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.max_pending_uploads")
        {
            if (!parse_u64_value(value, security.media.max_pending_uploads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.pending_upload_max_wait_ms")
        {
            if (!parse_u32_value(value, security.media.pending_upload_max_wait_ms))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        // URL preview: size, timeout, redirect and cache limits.
        else if (key == "security.media.url_preview_enabled")
        {
            if (!parse_bool_value(value, security.media.url_preview_enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.media.url_preview_max_page_size")
        {
            security.media.url_preview_max_page_size = std::string{value};
        }
        else if (key == "security.media.url_preview_max_image_size")
        {
            security.media.url_preview_max_image_size = std::string{value};
        }
        else if (key == "security.media.url_preview_timeout_seconds")
        {
            if (!parse_u32_value(value, security.media.url_preview_timeout_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.url_preview_max_redirects")
        {
            if (!parse_u32_value(value, security.media.url_preview_max_redirects))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.url_preview_cache_ttl_seconds")
        {
            if (!parse_u32_value(value, security.media.url_preview_cache_ttl_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.url_preview_cache_max_entries")
        {
            if (!parse_u32_value(value, security.media.url_preview_cache_max_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "security.media.remote_media_cache_max_entries")
        {
            if (!parse_u64_value(value, security.media.remote_media_cache_max_entries))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        // Trust and safety policy server settings.
        else if (key == "security.trust_safety.enabled")
        {
            if (!parse_bool_value(value, security.trust_safety.enabled))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.trust_safety.policy_server_url")
        {
            security.trust_safety.policy_server_url = std::string{value};
        }
        else if (key == "security.trust_safety.policy_server_timeout")
        {
            security.trust_safety.policy_server_timeout = std::string{value};
        }
        else if (key == "security.trust_safety.policy_server_allow_without_result")
        {
            if (!parse_bool_value(value, security.trust_safety.policy_server_allow_without_result))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Log redaction switches.
        else if (key == "security.logging.redact_tokens")
        {
            if (!parse_bool_value(value, security.logging.redact_tokens))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        else if (key == "security.logging.redact_event_content")
        {
            if (!parse_bool_value(value, security.logging.redact_event_content))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean value");
            }
        }
        // Master key location (file path only; the key never appears in config).
        else if (key == "security.secrets.master_key_file")
        {
            security.secrets.master_key_file = std::string{value};
        }
        // Federation worker process: IPC limits, thread counts, shards and hardening switches.
        else if (key == "federation.worker.request_timeout_seconds")
        {
            if (!parse_u32_value(value, federation_worker.request_timeout_seconds))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.ipc_max_in_flight_requests")
        {
            if (!parse_u32_value(value, federation_worker.ipc_max_in_flight_requests))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.ipc_max_dispatch_queue_count")
        {
            if (!parse_u32_value(value, federation_worker.ipc_max_dispatch_queue_count))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.ipc_max_dispatch_queue_bytes")
        {
            if (!parse_u64_value(value, federation_worker.ipc_max_dispatch_queue_bytes))
            {
                add_parse_finding(findings, std::string{key}, "expected non-negative integer");
            }
        }
        else if (key == "federation.worker.threads")
        {
            if (!parse_u32_value(value, federation_worker.threads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.relay_threads")
        {
            if (!parse_u32_value(value, federation_worker.relay_threads))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.shards")
        {
            if (!parse_u32_value(value, federation_worker.shards))
            {
                add_parse_finding(findings, std::string{key}, "expected unsigned integer");
            }
        }
        else if (key == "federation.worker.binary")
        {
            federation_worker.worker_binary = std::string{value};
        }
        else if (key == "federation.worker.apply_hardening")
        {
            if (!parse_bool_value(value, federation_worker.apply_hardening))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean (true/false)");
            }
        }
        // ADR-0736: these gave the federation worker a database login of its own. The worker no longer opens a
        // database (ADR-0733), so a configuration that still sets either is refused rather than half-honoured.
        else if (key == "federation.worker.database_uri_file" ||
                 key == "federation.worker.allow_shared_database_credentials")
        {
            add_parse_finding(findings, std::string{key},
                              "retired in 1.0.1: the federation worker no longer opens a database; remove this line "
                              "(ADR-0736)");
        }
        else if (key == "federation.worker.allow_without_landlock")
        {
            if (!parse_bool_value(value, federation_worker.allow_without_landlock))
            {
                add_parse_finding(findings, std::string{key}, "expected boolean (true/false)");
            }
        }
        // Application-service registration files and cleartext host allowance.
        else if (key == "appservice.registration_files")
        {
            appservice.registration_files = parse_string_list(value);
        }
        else if (key == "appservice.allow_cleartext_hosts")
        {
            appservice.allow_cleartext_hosts = parse_string_list(value);
        }
        else
        {
            add_parse_finding(findings, std::string{key}, "unknown configuration key");
        }
    }

} // namespace

auto trim_ascii(std::string_view value) noexcept -> std::string_view
{
    auto begin = std::size_t{0U};
    auto end = value.size();

    while (begin < end && (value[begin] == ' ' || value[begin] == '\t' || value[begin] == '\r'))
    {
        ++begin;
    }

    while (end > begin && (value[end - 1U] == ' ' || value[end - 1U] == '\t' || value[end - 1U] == '\r'))
    {
        --end;
    }

    return value.substr(begin, end - begin);
}

auto parse_bool_value(std::string_view value, bool& output) noexcept -> bool
{
    if (value == "true")
    {
        output = true;
        return true;
    }

    if (value == "false")
    {
        output = false;
        return true;
    }

    return false;
}

auto parse_u32_value(std::string_view value, std::uint32_t& output) noexcept -> bool
{
    if (value.empty())
    {
        return false;
    }

    auto parsed = std::uint32_t{0U};
    for (auto const character : value)
    {
        if (!is_ascii_digit(character))
        {
            return false;
        }

        auto const digit = static_cast<std::uint32_t>(character - '0');
        if (parsed > (std::numeric_limits<std::uint32_t>::max() - digit) / 10U)
        {
            return false;
        }
        parsed = (parsed * 10U) + digit;
    }

    output = parsed;
    return true;
}

auto parse_u64_value(std::string_view value, std::uint64_t& output) noexcept -> bool
{
    if (value.empty())
    {
        return false;
    }

    auto parsed = std::uint64_t{0U};
    for (auto const character : value)
    {
        if (!is_ascii_digit(character))
        {
            return false;
        }

        auto const digit = static_cast<std::uint64_t>(character - '0');
        if (parsed > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U)
        {
            return false;
        }
        parsed = (parsed * 10U) + digit;
    }

    output = parsed;
    return true;
}

auto parse_i64_value(std::string_view value, std::int64_t& output) noexcept -> bool
{
    if (value.empty())
    {
        return false;
    }
    auto index = std::size_t{0U};
    auto negative = false;
    if (value.front() == '+' || value.front() == '-')
    {
        negative = (value.front() == '-');
        index = 1U;
        if (value.size() == 1U)
        {
            return false;
        }
    }
    // Accumulate the magnitude unsigned: INT64_MIN's magnitude (2^63) is one
    // more than INT64_MAX, so a signed accumulator cannot represent it (#455).
    auto const limit = negative ? static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1ULL
                                : static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    auto parsed = std::uint64_t{0U};
    for (; index < value.size(); ++index)
    {
        auto const character = value[index];
        if (!is_ascii_digit(character))
        {
            return false;
        }
        auto const digit = static_cast<std::uint64_t>(character - '0');
        if (parsed > (limit - digit) / 10ULL)
        {
            return false;
        }
        parsed = (parsed * 10ULL) + digit;
    }
    // Two's complement: negating in unsigned space then casting yields
    // INT64_MIN for magnitude 2^63 without signed overflow.
    output = negative ? static_cast<std::int64_t>(0ULL - parsed) : static_cast<std::int64_t>(parsed);
    return true;
}

auto parse_string_list(std::string_view value) -> std::vector<std::string>
{
    auto result = std::vector<std::string>{};
    auto remaining = value;

    while (!remaining.empty())
    {
        auto const separator = remaining.find(',');
        auto const item = trim_ascii(remaining.substr(0U, separator));
        if (!item.empty())
        {
            result.emplace_back(item);
        }

        if (separator == std::string_view::npos)
        {
            break;
        }

        remaining = remaining.substr(separator + 1U);
    }

    return result;
}

auto parse_key_value_config(std::string_view input) -> ConfigParseResult
{
    auto server = ServerConfig{};
    auto listeners = ListenersConfig{};
    auto database = DatabaseConfig{};
    auto security = SecurityConfig{};
    auto client_rate_limits = ClientRateLimitsConfig{};
    auto log_modules = LogModulesConfig{};
    auto federation_worker = FederationWorkerConfig{};
    auto appservice = AppserviceConfig{};
    auto presence = PresenceConfig{};
    auto findings = std::vector<ConfigValidationFinding>{};
    auto seen_keys = std::vector<std::string>{};

    if (input.size() > max_config_bytes)
    {
        add_parse_finding(findings, "config", "configuration file is too large");
        return {Config{}, findings};
    }

    auto line_number = std::uint32_t{1U};
    while (!input.empty())
    {
        auto const newline = input.find('\n');
        auto const raw_line = input.substr(0U, newline);
        auto const line = trim_ascii(raw_line);

        if (raw_line.size() > max_config_line_bytes)
        {
            add_parse_finding(findings, "line " + std::to_string(line_number), "line is too long");
        }
        else if (!line.empty() && line[0] != '#')
        {
            auto const separator = line.find('=');
            if (separator == std::string_view::npos || separator == 0U)
            {
                add_parse_finding(findings, "line " + std::to_string(line_number), "expected key=value");
            }
            else
            {
                auto const key = trim_ascii(line.substr(0U, separator));
                auto const value = trim_ascii(line.substr(separator + 1U));
                if (key.empty())
                {
                    add_parse_finding(findings, "line " + std::to_string(line_number), "expected key=value");
                }
                else if (contains_key(seen_keys, key))
                {
                    add_parse_finding(findings, std::string{key}, "duplicate configuration key");
                }
                else
                {
                    seen_keys.emplace_back(key);
                    apply_config_value(server, listeners, database, security, client_rate_limits, log_modules,
                                       federation_worker, appservice, presence, key, value, findings);
                }
            }
        }

        if (newline == std::string_view::npos)
        {
            break;
        }
        input = input.substr(newline + 1U);
        ++line_number;
    }

    auto config = Config{server,      listeners,         database,   security, client_rate_limits,
                         log_modules, federation_worker, appservice, presence};
    auto validation_findings = validate(config);
    findings.insert(findings.end(), validation_findings.begin(), validation_findings.end());

    return {config, findings};
}

} // namespace merovingian::config
