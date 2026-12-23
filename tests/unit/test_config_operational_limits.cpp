// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/Config.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/ReloadPlan.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <string>
#include <vector>

SCENARIO("Operational limits can be tuned together and require a restart", "[config][operational-limits]")
{
    GIVEN("a deployment policy for a large room and many clients")
    {
        auto const input = std::string{"server.client_api.max_sync_rooms=2000\n"
                                       "server.client_api.max_notifications_retained_per_user=1500\n"
                                       "security.federation.state_resolution.max_state_groups=20\n"
                                       "security.federation.state_resolution.max_events_per_state_group=100000\n"
                                       "security.federation.state_resolution.max_total_state_events=250000\n"
                                       "security.federation.state_resolution.max_conflicted_state_keys=80000\n"
                                       "security.federation.state_resolution.max_mainline_auth_chain_depth=20000\n"
                                       "security.federation.state_resolution.max_auth_chain_walk_events=200000\n"
                                       "security.federation.state_resolution.max_state_tips_per_server=64\n"
                                       "server.client_api.max_body_size=2MiB\n"
                                       "server.client_api.sliding_sync_max_timeline_limit=750\n"
                                       "server.http.sync_threads=192\n"
                                       "server.http.max_body_size=2MiB\n"
                                       "security.federation.backfill.max_state_ids=100000\n"
                                       "security.federation.backfill.max_auth_chain_ids=100000\n"
                                       "security.federation.backfill.max_snapshot_events=200000\n"
                                       "security.federation.backfill.max_snapshot_outbound_calls=512\n"
                                       "security.federation.backfill.response_max_size=32MiB\n"
                                       "security.federation.accepted_transaction_cache_entries=60000\n"
                                       "security.federation.pending_join_max_size=8MiB\n"
                                       "server.push.max_pushers_per_delivery=32\n"};

        WHEN("the policy is parsed, validated and compared with the current deployment")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const validation = merovingian::config::validate(parsed.config);
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("the overrides survive parsing without misleading hot-reload claims")
            {
                auto finding_text = std::string{};
                for (auto const& finding : parsed.findings)
                {
                    finding_text += finding.field + ": " + finding.message + "\n";
                }
                INFO(finding_text);
                REQUIRE(parsed.findings.empty());
                REQUIRE(validation.empty());
                REQUIRE(parsed.config.server().client_api.max_sync_rooms == 2000U);
                REQUIRE(parsed.config.server().client_api.max_notifications_retained_per_user == 1500U);
                REQUIRE(parsed.config.security().federation.state_resolution.max_events_per_state_group == 100000U);
                REQUIRE(parsed.config.security().federation.state_resolution.max_total_state_events == 250000U);
                REQUIRE(parsed.config.security().federation.state_resolution.max_auth_chain_walk_events == 200000U);
                REQUIRE(parsed.config.security().federation.state_resolution.max_state_tips_per_server == 64U);
                REQUIRE(parsed.config.server().client_api.sliding_sync_max_timeline_limit == 750U);
                REQUIRE(parsed.config.server().http.sync_threads == 192U);
                REQUIRE(parsed.config.security().federation.backfill.max_state_ids == 100000U);
                REQUIRE(parsed.config.security().federation.backfill.max_snapshot_outbound_calls == 512U);
                REQUIRE(parsed.config.server().push.max_pushers_per_delivery == 32U);
                REQUIRE(plan.changes().size() == 21U);
                REQUIRE(plan.reloadable_change_count() == 0U);
                REQUIRE(plan.restart_required_change_count() == 21U);
            }
        }
    }
}

SCENARIO("Operational limits reject disabled bounds, malformed sizes and excessive allocations",
         "[config][operational-limits][boundary]")
{
    GIVEN("an invalid deployment override")
    {
        auto const input = GENERATE(
            "server.client_api.max_sync_rooms=0\n", "server.client_api.max_sync_rooms=4294967296\n",
            "server.client_api.max_notifications_retained_per_user=0\n",
            "server.client_api.max_notifications_retained_per_user=100001\n",
            "security.federation.state_resolution.max_state_groups=0\n",
            "security.federation.state_resolution.max_events_per_state_group=262145\n",
            "security.federation.state_resolution.max_total_state_events=1048577\n",
            "security.federation.state_resolution.max_conflicted_state_keys=0\n",
            "security.federation.state_resolution.max_mainline_auth_chain_depth=100001\n",
            "security.federation.state_resolution.max_auth_chain_walk_events=524289\n",
            "security.federation.state_resolution.max_state_tips_per_server=0\n",
            "security.federation.state_resolution.max_state_tips_per_server=4097\n",
            "server.client_api.sliding_sync_max_timeline_limit=-1\n", "server.client_api.max_body_size=0MiB\n",
            "server.http.sync_threads=0\n", "server.http.max_header_count=0\n", "server.http.max_header_count=201\n",
            "server.http.max_header_bytes=65537\n", "server.http.max_start_line_bytes=8193\n",
            "security.federation.backfill.max_state_ids=0\n",
            "security.federation.backfill.max_snapshot_outbound_calls=999999\n",
            "security.federation.backfill.response_max_size=unlimited\n",
            "security.federation.backfill.max_total_outbound_calls=0\n", "security.federation.backfill.timeout=0s\n",
            "security.federation.backfill.timeout=301s\n", "security.federation.key_resolution_cache_entries=0\n",
            "security.federation.pending_join_max_size=0\n", "server.push.max_in_flight_deliveries=0\n",
            "security.federation.max_transaction_size=65MiB\n", "appservice.connect_timeout_seconds=0\n",
            "appservice.connect_timeout_seconds=31\n", "appservice.response_max_size=unlimited\n",
            "appservice.max_queued_events=0\n", "appservice.max_queued_events=10000001\n",
            "appservice.max_queued_events=lots\n");

        WHEN("the configuration is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets a validation error instead of an unbounded or unusable policy")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}

SCENARIO("Federation rate changes report their actual startup lifecycle", "[config][operational-limits][reload]")
{
    GIVEN("a different authenticated peer budget")
    {
        auto current = merovingian::config::Config{};
        auto next = current;
        next.security().federation.per_origin_edu_rate.max_requests += 1U;

        WHEN("a reload plan is built")
        {
            auto const plan = merovingian::config::build_reload_plan(current, next);

            THEN("a restart is required because the federation runtime snapshots that budget")
            {
                REQUIRE(plan.restart_required_change_count() == 1U);
                REQUIRE(plan.reloadable_change_count() == 0U);
            }
        }
    }
}

// CSAZ-10: caps on per-user end-to-end key material and filters. Owner policy
// is to refuse over-cap uploads, so the caps are operator-tunable and a cap of
// zero (which would refuse every upload) is invalid.
SCENARIO("E2EE key and filter caps default to bounded values and can be tuned", "[config][operational-limits][csaz-10]")
{
    GIVEN("a configuration that does not mention the caps")
    {
        auto const parsed = merovingian::config::parse_key_value_config("");

        THEN("the defaults are bounded and valid")
        {
            REQUIRE(parsed.config.server().client_api.max_one_time_keys_per_device == 1000U);
            REQUIRE(parsed.config.server().client_api.max_fallback_keys_per_device == 16U);
            REQUIRE(parsed.config.server().client_api.max_key_signatures_per_user == 10000U);
            REQUIRE(parsed.config.server().client_api.max_key_backup_sessions_per_user == 500000U);
            REQUIRE(parsed.config.server().client_api.max_key_backup_versions_per_user == 100U);
            REQUIRE(parsed.config.server().client_api.max_key_backup_bytes_per_user == 268435456U);
            REQUIRE(parsed.config.server().client_api.max_account_data_bytes_per_user == 8388608U);
            REQUIRE(parsed.config.server().client_api.max_filters_per_user == 1000U);
            REQUIRE(parsed.config.server().client_api.max_global_account_data_per_user == 1000U);
            REQUIRE(parsed.config.server().client_api.max_room_account_data_per_room == 100U);
            REQUIRE(parsed.config.server().client_api.max_create_room_invites == 100U);
            REQUIRE(parsed.config.server().client_api.max_create_room_initial_state == 100U);
            REQUIRE(parsed.config.server().client_api.max_push_rules_per_user == 200U);
            REQUIRE(parsed.config.server().client_api.max_room_aliases_per_user == 100U);
            REQUIRE(parsed.config.server().client_api.max_room_aliases_per_room == 100U);
            REQUIRE(merovingian::config::validate(parsed.config).empty());
        }
    }

    GIVEN("a configuration that overrides every cap")
    {
        auto const parsed =
            merovingian::config::parse_key_value_config("server.client_api.max_one_time_keys_per_device=250\n"
                                                        "server.client_api.max_fallback_keys_per_device=4\n"
                                                        "server.client_api.max_key_signatures_per_user=500\n"
                                                        "server.client_api.max_key_backup_sessions_per_user=1234\n"
                                                        "server.client_api.max_key_backup_versions_per_user=7\n"
                                                        "server.client_api.max_key_backup_bytes_per_user=1048576\n"
                                                        "server.client_api.max_account_data_bytes_per_user=134217728\n"
                                                        "server.client_api.max_filters_per_user=40\n"
                                                        "server.client_api.max_global_account_data_per_user=60\n"
                                                        "server.client_api.max_room_account_data_per_room=30\n"
                                                        "server.client_api.max_push_rules_per_user=75\n"
                                                        "server.client_api.max_room_aliases_per_user=7\n"
                                                        "server.client_api.max_room_aliases_per_room=9\n"
                                                        "server.client_api.max_create_room_invites=20\n"
                                                        "server.client_api.max_create_room_initial_state=25\n");

        WHEN("it is parsed and validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the overrides are applied without findings")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(findings.empty());
                REQUIRE(parsed.config.server().client_api.max_one_time_keys_per_device == 250U);
                REQUIRE(parsed.config.server().client_api.max_fallback_keys_per_device == 4U);
                REQUIRE(parsed.config.server().client_api.max_key_signatures_per_user == 500U);
                REQUIRE(parsed.config.server().client_api.max_key_backup_sessions_per_user == 1234U);
                REQUIRE(parsed.config.server().client_api.max_key_backup_versions_per_user == 7U);
                REQUIRE(parsed.config.server().client_api.max_key_backup_bytes_per_user == 1048576U);
                REQUIRE(parsed.config.server().client_api.max_account_data_bytes_per_user == 134217728U);
                REQUIRE(parsed.config.server().client_api.max_filters_per_user == 40U);
                REQUIRE(parsed.config.server().client_api.max_global_account_data_per_user == 60U);
                REQUIRE(parsed.config.server().client_api.max_room_account_data_per_room == 30U);
                REQUIRE(parsed.config.server().client_api.max_push_rules_per_user == 75U);
                REQUIRE(parsed.config.server().client_api.max_room_aliases_per_user == 7U);
                REQUIRE(parsed.config.server().client_api.max_room_aliases_per_room == 9U);
                REQUIRE(parsed.config.server().client_api.max_create_room_invites == 20U);
                REQUIRE(parsed.config.server().client_api.max_create_room_initial_state == 25U);
            }
        }

        WHEN("a reload plan is built against the defaults")
        {
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("each cap is a restart-required change")
            {
                REQUIRE(plan.changes().size() == 15U);
                REQUIRE(plan.reloadable_change_count() == 0U);
                REQUIRE(plan.restart_required_change_count() == 15U);
            }
        }
    }
}

// ADR-0121: remote media fetches run on their own pool, so a client loading
// several remote images at once is not refused by a one-per-client budget that
// existed only to protect the main request pool.
SCENARIO("The remote media fetch pool defaults to bounded values and can be tuned",
         "[config][operational-limits][media-fetch-pool]")
{
    GIVEN("a configuration that does not mention the media fetch pool")
    {
        auto const parsed = merovingian::config::parse_key_value_config("");

        THEN("the pool and its admission caps have bounded, valid defaults")
        {
            REQUIRE(parsed.config.server().http.media_fetch_threads == 16U);
            REQUIRE(parsed.config.server().http.media_fetch_max_in_flight == 64U);
            REQUIRE(parsed.config.server().http.media_fetch_max_per_client == 8U);
            REQUIRE(merovingian::config::validate(parsed.config).empty());
        }
    }

    GIVEN("a configuration that overrides all three settings")
    {
        auto const parsed = merovingian::config::parse_key_value_config("server.http.media_fetch_threads=4\n"
                                                                        "server.http.media_fetch_max_in_flight=12\n"
                                                                        "server.http.media_fetch_max_per_client=3\n");

        WHEN("it is parsed and validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the overrides are applied without findings")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(findings.empty());
                REQUIRE(parsed.config.server().http.media_fetch_threads == 4U);
                REQUIRE(parsed.config.server().http.media_fetch_max_in_flight == 12U);
                REQUIRE(parsed.config.server().http.media_fetch_max_per_client == 3U);
            }
        }

        WHEN("a reload plan is built against the defaults")
        {
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("each setting is a restart-required change, because the pool is sized at startup")
            {
                REQUIRE(plan.changes().size() == 3U);
                REQUIRE(plan.reloadable_change_count() == 0U);
                REQUIRE(plan.restart_required_change_count() == 3U);
            }
        }
    }
}

SCENARIO("The remote media fetch pool rejects zero, malformed and excessive values",
         "[config][operational-limits][media-fetch-pool][boundary]")
{
    GIVEN("an invalid media fetch pool override")
    {
        auto const input =
            GENERATE("server.http.media_fetch_threads=0\n", "server.http.media_fetch_threads=257\n",
                     "server.http.media_fetch_threads=many\n", "server.http.media_fetch_max_in_flight=0\n",
                     "server.http.media_fetch_max_in_flight=1025\n", "server.http.media_fetch_max_per_client=0\n",
                     "server.http.media_fetch_max_per_client=257\n", "server.http.media_fetch_max_per_client=-1\n");

        WHEN("the configuration is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets an error instead of an unusable or unbounded pool")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}

SCENARIO("E2EE key and filter caps reject zero, malformed and excessive values",
         "[config][operational-limits][csaz-10][boundary]")
{
    GIVEN("an invalid cap override")
    {
        auto const input = GENERATE(
            "server.client_api.max_one_time_keys_per_device=0\n",
            "server.client_api.max_one_time_keys_per_device=100001\n",
            "server.client_api.max_one_time_keys_per_device=many\n",
            "server.client_api.max_fallback_keys_per_device=0\n",
            "server.client_api.max_fallback_keys_per_device=1025\n",
            "server.client_api.max_fallback_keys_per_device=many\n",
            "server.client_api.max_key_signatures_per_user=0\n",
            "server.client_api.max_key_backup_sessions_per_user=0\n",
            "server.client_api.max_key_backup_sessions_per_user=100000001\n",
            "server.client_api.max_key_backup_sessions_per_user=many\n",
            "server.client_api.max_key_backup_versions_per_user=0\n",
            "server.client_api.max_key_backup_versions_per_user=10001\n",
            "server.client_api.max_key_backup_bytes_per_user=0\n",
            "server.client_api.max_key_backup_bytes_per_user=1048575\n",
            "server.client_api.max_key_backup_bytes_per_user=1073741825\n",
            "server.client_api.max_key_backup_bytes_per_user=unlimited\n",
            "server.client_api.max_account_data_bytes_per_user=0\n",
            "server.client_api.max_account_data_bytes_per_user=1048575\n",
            "server.client_api.max_account_data_bytes_per_user=134217729\n",
            "server.client_api.max_account_data_bytes_per_user=unlimited\n",
            "server.client_api.max_key_signatures_per_user=1000001\n",
            "server.client_api.max_key_signatures_per_user=-1\n", "server.client_api.max_filters_per_user=0\n",
            "server.client_api.max_filters_per_user=100001\n", "server.client_api.max_global_account_data_per_user=0\n",
            "server.client_api.max_global_account_data_per_user=100001\n",
            "server.client_api.max_room_account_data_per_room=0\n",
            "server.client_api.max_room_account_data_per_room=100001\n",
            "server.client_api.max_room_aliases_per_user=0\n", "server.client_api.max_room_aliases_per_user=100001\n",
            "server.client_api.max_room_aliases_per_room=0\n", "server.client_api.max_room_aliases_per_room=100001\n",
            "server.client_api.max_push_rules_per_user=0\n", "server.client_api.max_push_rules_per_user=10001\n",
            "server.client_api.max_create_room_invites=0\n", "server.client_api.max_create_room_invites=10001\n",
            "server.client_api.max_create_room_initial_state=0\n",
            "server.client_api.max_create_room_initial_state=10001\n",
            "server.client_api.max_create_room_invites=many\n",
            "server.client_api.max_create_room_initial_state=many\n");

        WHEN("the configuration is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets an error instead of an unusable or unbounded cap")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}

// ADR-0191: an appservice that never returns must not grow its queue without bound, so the queue has
// a cap that defaults to 100000 rows per appservice and is tunable (restart required).
SCENARIO("The per-appservice outbox cap defaults to 100000 and is tunable",
         "[config][operational-limits][r01][adr-0191]")
{
    GIVEN("no appservice configuration at all")
    {
        THEN("the cap is 100000 and valid")
        {
            auto const config = merovingian::config::Config{};
            REQUIRE(config.appservice().max_queued_events == 100000U);
        }
    }

    GIVEN("an operator who lowers the cap")
    {
        auto const parsed = merovingian::config::parse_key_value_config("appservice.max_queued_events=250\n");

        WHEN("the configuration is parsed and compared with the current deployment")
        {
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);
            auto const requires_restart = std::ranges::any_of(plan.changes(), [](auto const& change) {
                return change.key == "appservice.max_queued_events" &&
                       change.policy == merovingian::config::ReloadPolicy::restart_required;
            });

            THEN("the new cap is used and the change is not claimed to be hot-reloadable")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(parsed.config.appservice().max_queued_events == 250U);
                REQUIRE(requires_restart);
            }
        }
    }
}

// Security audit run-2 F-14 (ADR-0335): the to-device queue is bounded in bytes as well as rows, and
// both byte limits are operator-tunable within a validated range.
SCENARIO("The to-device byte limits default to bounded values, can be tuned and reject unusable values",
         "[config][operational-limits][security][run2][f14]")
{
    GIVEN("a configuration that does not mention the byte limits")
    {
        auto const parsed = merovingian::config::parse_key_value_config("");

        THEN("the defaults are 64 KiB per message and 16 MiB per device, and valid")
        {
            REQUIRE(parsed.config.server().client_api.max_to_device_message_bytes == 65536U);
            REQUIRE(parsed.config.server().client_api.max_to_device_bytes_per_user_device == 16777216U);
            REQUIRE(merovingian::config::validate(parsed.config).empty());
        }
    }

    GIVEN("a configuration that overrides both byte limits")
    {
        auto const parsed =
            merovingian::config::parse_key_value_config("server.client_api.max_to_device_message_bytes=1000\n"
                                                        "server.client_api.max_to_device_bytes_per_user_device=5000\n");

        WHEN("it is parsed and validated, and a reload plan is built against the defaults")
        {
            auto const findings = merovingian::config::validate(parsed.config);
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("the overrides are applied without findings and each is a restart-required change")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(findings.empty());
                REQUIRE(parsed.config.server().client_api.max_to_device_message_bytes == 1000U);
                REQUIRE(parsed.config.server().client_api.max_to_device_bytes_per_user_device == 5000U);
                REQUIRE(plan.changes().size() == 2U);
                REQUIRE(plan.restart_required_change_count() == 2U);
            }
        }
    }

    GIVEN("the per-user limits (ADR-0618)")
    {
        auto const defaults = merovingian::config::parse_key_value_config("");
        auto const overridden =
            merovingian::config::parse_key_value_config("server.client_api.max_to_device_messages_per_user=7\n"
                                                        "server.client_api.max_to_device_bytes_per_user=70000\n");

        WHEN("they are read and a reload plan is built against the defaults")
        {
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, overridden.config);

            THEN("the defaults are 50000 rows and 64 MiB, the overrides apply, and each is a restart-required change")
            {
                REQUIRE(defaults.config.server().client_api.max_to_device_messages_per_user == 50000U);
                REQUIRE(defaults.config.server().client_api.max_to_device_bytes_per_user == 67108864U);
                REQUIRE(overridden.findings.empty());
                REQUIRE(merovingian::config::validate(overridden.config).empty());
                REQUIRE(overridden.config.server().client_api.max_to_device_messages_per_user == 7U);
                REQUIRE(overridden.config.server().client_api.max_to_device_bytes_per_user == 70000U);
                REQUIRE(plan.changes().size() == 2U);
                REQUIRE(plan.restart_required_change_count() == 2U);
            }
        }
    }

    GIVEN("an unusable override")
    {
        auto const input = GENERATE("server.client_api.max_to_device_message_bytes=0\n",
                                    "server.client_api.max_to_device_messages_per_user=0\n",
                                    "server.client_api.max_to_device_messages_per_user=10000001\n",
                                    "server.client_api.max_to_device_bytes_per_user=0\n",
                                    "server.client_api.max_to_device_bytes_per_user=1000\n",
                                    "server.client_api.max_to_device_message_bytes=16777217\n",
                                    "server.client_api.max_to_device_message_bytes=big\n",
                                    "server.client_api.max_to_device_bytes_per_user_device=0\n",
                                    "server.client_api.max_to_device_bytes_per_user_device=1073741825\n",
                                    "server.client_api.max_to_device_message_bytes=2000\nserver.client_api.max_to_"
                                    "device_bytes_per_user_device=1000\n");

        WHEN("the configuration is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets an error instead of a limit the queue could not honour")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}

SCENARIO("The joint cap on the tips of senders without power is parsed, bounded and needs a restart",
         "[config][operational-limits][unprivileged_tip_cap][boundary]")
{
    GIVEN("no override")
    {
        auto const config = merovingian::config::Config{};

        THEN("the default is 128")
        {
            REQUIRE(config.security().federation.state_resolution.max_unprivileged_state_tips == 128U);
        }
    }

    GIVEN("an override at each end of the allowed range")
    {
        auto const value = GENERATE(1U, 4096U);
        auto const input =
            "security.federation.state_resolution.max_unprivileged_state_tips=" + std::to_string(value) + "\n";

        WHEN("it is parsed, validated and compared with the default deployment")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("it is accepted, kept, and needs a restart")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(findings.empty());
                REQUIRE(parsed.config.security().federation.state_resolution.max_unprivileged_state_tips == value);
                REQUIRE(plan.restart_required_change_count() == 1U);
                REQUIRE(plan.reloadable_change_count() == 0U);
            }
        }
    }

    GIVEN("an override outside the allowed range or malformed")
    {
        auto const input = GENERATE("security.federation.state_resolution.max_unprivileged_state_tips=0\n",
                                    "security.federation.state_resolution.max_unprivileged_state_tips=4097\n",
                                    "security.federation.state_resolution.max_unprivileged_state_tips=many\n");

        WHEN("it is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets an error")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}

// ADR-0751: how many client-triggered outbound calls one client address may have in flight. Three by default; the
// policy never lets it exceed the global cap of request_threads / 2.
SCENARIO("The per-client outbound call cap defaults to three and can be tuned",
         "[config][operational-limits][client-outbound][adr0751]")
{
    GIVEN("a configuration that does not mention the per-client outbound cap")
    {
        auto const parsed = merovingian::config::parse_key_value_config("");

        THEN("each client address may have three outbound calls in flight")
        {
            REQUIRE(parsed.config.server().http.client_outbound_max_per_client == 3U);
            REQUIRE(merovingian::config::validate(parsed.config).empty());
        }
    }

    GIVEN("a configuration that sets it")
    {
        auto const parsed =
            merovingian::config::parse_key_value_config("server.http.client_outbound_max_per_client=16\n");

        WHEN("it is parsed and validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the value is applied without findings")
            {
                REQUIRE(parsed.findings.empty());
                REQUIRE(findings.empty());
                REQUIRE(parsed.config.server().http.client_outbound_max_per_client == 16U);
            }
        }

        WHEN("a reload plan is built against the defaults")
        {
            auto const plan = merovingian::config::build_reload_plan(merovingian::config::Config{}, parsed.config);

            THEN("it is a restart-required change, because the policy is built at startup")
            {
                REQUIRE(plan.changes().size() == 1U);
                REQUIRE(plan.reloadable_change_count() == 0U);
                REQUIRE(plan.restart_required_change_count() == 1U);
            }
        }
    }

    GIVEN("an invalid per-client outbound cap")
    {
        auto const input = GENERATE(
            "server.http.client_outbound_max_per_client=0\n", "server.http.client_outbound_max_per_client=129\n",
            "server.http.client_outbound_max_per_client=-1\n", "server.http.client_outbound_max_per_client=many\n");

        WHEN("the configuration is parsed and validated")
        {
            auto const parsed = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the operator gets an error instead of a cap that refuses every call or has no bound")
            {
                REQUIRE((!parsed.findings.empty() || !findings.empty()));
            }
        }
    }
}
