// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RegistrationTokenStore.hpp"

#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/database/RegistrationTokenTable.hpp"

#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace merovingian::database
{
namespace
{

    [[nodiscard]] auto text(std::string_view value) -> BoundValue
    {
        return {std::string{value}, false};
    }

    [[nodiscard]] auto number(std::uint64_t value) -> BoundValue
    {
        return {std::to_string(value), false};
    }

    [[nodiscard]] auto delete_statement(std::string_view token_id) -> PreparedStatement
    {
        return PreparedStatement{
            "delete_registration_token", "DELETE FROM registration_tokens WHERE token_id = $1", {text(token_id)}};
    }

} // namespace

auto store_registration_token(PersistentStore& store, PersistentRegistrationToken row, std::uint64_t now_ms,
                              std::optional<PersistentAuditEvent> audit) -> RegistrationTokenStoreOutcome
{
    auto& tokens = store.registration_tokens;
    if (!registration_token_is_storable(row) || tokens.find(row.token_id) != nullptr ||
        tokens.find_by_hash(row.token_hash) != nullptr)
    {
        return RegistrationTokenStoreOutcome::refused;
    }
    if (tokens.unexpired_count(now_ms) >= max_registration_tokens)
    {
        return RegistrationTokenStoreOutcome::full;
    }
    auto statements = std::vector<PreparedStatement>{};
    // Only expired rows go. A used-up row stays until it expires, because a registration may hold its last use while
    // the password is hashed, and deleting the row would refuse that registration and lose the use (ADR-0893).
    for (auto const& held : tokens.rows())
    {
        if (now_ms >= held.expires_ms)
        {
            statements.push_back(delete_statement(held.token_id));
        }
    }
    statements.push_back(PreparedStatement{
        "insert_registration_token",
        "INSERT INTO registration_tokens (token_id, token_hash, created_by, created_ms, expires_ms, uses_allowed, "
        "uses_completed) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        {text(row.token_id),
          {row.token_hash, true},
          text(row.created_by),
          number(row.created_ms),
          number(row.expires_ms),
          number(row.uses_allowed),
          number(row.uses_completed)}
    });
    if (audit.has_value())
    {
        audit = stamped_audit_row(std::move(*audit));
        statements.push_back(audit_row_insert_statement("registration_token_audit", *audit));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return RegistrationTokenStoreOutcome::failed;
    }
    if (audit.has_value())
    {
        remember_audit_event(store, std::move(*audit));
    }
    std::ignore = tokens.erase_expired(now_ms);
    return tokens.insert(std::move(row)) ? RegistrationTokenStoreOutcome::stored : RegistrationTokenStoreOutcome::failed;
}

auto set_registration_token_uses(PersistentStore& store, std::string_view token_id, std::uint64_t uses_completed)
    -> bool
{
    auto const* row = store.registration_tokens.find(token_id);
    if (row == nullptr || (row->uses_allowed != 0U && uses_completed > row->uses_allowed))
    {
        return false;
    }
    auto const statement = PreparedStatement{"update_registration_token_uses",
                                             "UPDATE registration_tokens SET uses_completed = $1 WHERE token_id = $2",
                                             {number(uses_completed), text(token_id)}};
    if (!commit_persistent_transaction(store, {statement}))
    {
        return false;
    }
    return store.registration_tokens.set_uses_completed(token_id, uses_completed);
}

auto delete_registration_token(PersistentStore& store, std::string_view token_id,
                               std::optional<PersistentAuditEvent> audit) -> bool
{
    auto statements = std::vector<PreparedStatement>{delete_statement(token_id)};
    if (audit.has_value())
    {
        audit = stamped_audit_row(std::move(*audit));
        statements.push_back(audit_row_insert_statement("registration_token_audit", *audit));
    }
    if (!commit_persistent_transaction(store, statements))
    {
        return false;
    }
    if (audit.has_value())
    {
        remember_audit_event(store, std::move(*audit));
    }
    std::ignore = store.registration_tokens.erase(token_id);
    return true;
}

} // namespace merovingian::database
