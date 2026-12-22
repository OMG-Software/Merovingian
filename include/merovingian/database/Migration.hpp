// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/MigrationApplyResult.hpp"
#include "merovingian/database/MigrationDirection.hpp"
#include "merovingian/database/MigrationPlan.hpp"
#include "merovingian/database/MigrationStep.hpp"
#include "merovingian/database/MigrationValidationResult.hpp"
#include "merovingian/database/SchemaState.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::database
{

[[nodiscard]] auto migration_direction_name(MigrationDirection direction) noexcept -> std::string_view;
[[nodiscard]] auto migration_step_is_valid(MigrationStep const& step) -> MigrationValidationResult;
[[nodiscard]] auto migration_plan_is_valid(MigrationPlan const& plan) -> MigrationValidationResult;
[[nodiscard]] auto migration_plan_summary(MigrationPlan const& plan) -> std::string;
[[nodiscard]] auto initial_schema_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_initial_schema_migration() -> MigrationStep;
// Migration 002 (1.1.0): the OAuth 2.0 client and session tables (ADR-0776, ADR-0778).
[[nodiscard]] auto oauth_tables_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_oauth_tables_migration() -> MigrationStep;
// Migration 003 (1.1.2): the delayed-events table (ADR-0824).
[[nodiscard]] auto delayed_events_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_delayed_events_migration() -> MigrationStep;
// Migration 004: the LiveKit delegations table (ADR-0832).
[[nodiscard]] auto livekit_delegations_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_livekit_delegations_migration() -> MigrationStep;
// Migration 005: the sticky-events tables (ADR-0854).
[[nodiscard]] auto sticky_events_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_sticky_events_migration() -> MigrationStep;
// Migration 006 (ADR-0887): the administrators' sealed TOTP secrets.
[[nodiscard]] auto admin_totp_secrets_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_admin_totp_secrets_migration() -> MigrationStep;
// Migration 007: the registration-tokens table (ADR-0886).
[[nodiscard]] auto registration_tokens_migration() -> MigrationStep;
[[nodiscard]] auto downgrade_registration_tokens_migration() -> MigrationStep;
[[nodiscard]] auto upgrade_migration_catalog() -> std::vector<MigrationStep>;
[[nodiscard]] auto downgrade_migration_catalog() -> std::vector<MigrationStep>;
[[nodiscard]] auto migration_plan_for(SchemaState const& state) -> MigrationPlan;
[[nodiscard]] auto migration_plan_between(std::uint32_t current_version, std::uint32_t target_version) -> MigrationPlan;
[[nodiscard]] auto apply_migration_plan(SchemaState state, MigrationPlan const& plan) -> MigrationApplyResult;
// Refuses a ledger with an upgrade row that does not name this build's step at
// that version, such as one a pre-1.0 build wrote before the v1 collapse.
[[nodiscard]] auto schema_ledger_is_known(SchemaState const& state) -> MigrationValidationResult;
[[nodiscard]] auto schema_state_is_compatible(SchemaState const& state) -> MigrationValidationResult;
[[nodiscard]] auto migration_rollback_policy() noexcept -> std::string_view;

} // namespace merovingian::database
