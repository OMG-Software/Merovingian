// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentAuditEvent.hpp"
#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/RegistrationTokenStoreOutcome.hpp"

#include <cstdint>
#include <optional>
#include <string_view>

namespace merovingian::database
{

struct PersistentStore;

// The registration tokens of migration 007 (ADR-0886). Every function here reads or writes
// `PersistentStore::registration_tokens` and, for a write, the database in one transaction with bound parameters only.
// Memory changes only after the commit returns true. None takes a lock; in main the caller holds `runtime.mutex`.

// Stores `row` as a new token. In one transaction every row that has expired at `now_ms` is deleted and `row` is
// inserted, so the table never grows with expired tokens. A used-up row stays until it expires (ADR-0893). `full`,
// writing nothing, when `max_registration_tokens` unexpired tokens remain after that; `refused` when `row` is not
// storable or its token ID or hash is held. With `audit`, its row is inserted in the same transaction and remembered
// after the commit (ADR-0629).
[[nodiscard]] auto store_registration_token(PersistentStore& store, PersistentRegistrationToken row,
                                            std::uint64_t now_ms,
                                            std::optional<PersistentAuditEvent> audit = std::nullopt)
    -> RegistrationTokenStoreOutcome;

// Sets the completed uses of the token `token_id` to `uses_completed`, in the database and then in memory. False,
// with memory unchanged, when the row is absent, the count breaks its use limit, or the commit fails.
[[nodiscard]] auto set_registration_token_uses(PersistentStore& store, std::string_view token_id,
                                               std::uint64_t uses_completed) -> bool;

// Deletes the token `token_id`. Always runs the DELETE (a row hydration skipped is in the database only). False only
// when the commit fails, with memory unchanged. With `audit`, its row is inserted in the same transaction and
// remembered after the commit (ADR-0629).
[[nodiscard]] auto delete_registration_token(PersistentStore& store, std::string_view token_id,
                                             std::optional<PersistentAuditEvent> audit = std::nullopt) -> bool;

} // namespace merovingian::database
