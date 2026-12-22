// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/RegistrationTokens.hpp"

#include "merovingian/auth/Token.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/Random.hpp"
#include "merovingian/crypto/TokenHmacKeys.hpp"
#include "merovingian/crypto/TokenKey.hpp"
#include "merovingian/database/RegistrationTokenStore.hpp"
#include "merovingian/database/RegistrationTokenTable.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalServices.hpp"
#include "merovingian/homeserver/OAuthClock.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // 256 bits drawn for each token: guessing one is out of reach, so a keyed hash protects it at rest.
    constexpr auto registration_token_bytes = std::size_t{32U};
    // The public token ID: 64 bits, 16 hex digits. It names a token for listing and revoking only.
    constexpr auto registration_token_id_bytes = std::size_t{8U};
    // The creator recorded for the test seed: not a user ID, so no account can claim it.
    constexpr auto test_seed_creator = std::string_view{"test-seed"};
    // The durable audit rows of an administrator's mint and revoke. Their target is the public token ID; the token
    // and its hash are never in an audit row or a log line.
    constexpr auto minted_audit_event = std::string_view{"admin.registration_token.minted"};
    constexpr auto revoked_audit_event = std::string_view{"admin.registration_token.revoked"};

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> const& fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("auth", event, fields, severity);
    }

    // The keyed hash of `token` under the v4 token key, or nullopt without a master key or for an empty token.
    // A token not handed back is wiped before its string is freed.
    auto wipe(std::string& token) -> void
    {
        core::secure_zero(std::as_writable_bytes(std::span{token}));
    }

    [[nodiscard]] auto token_hash_of(HomeserverRuntime const& runtime, std::string_view token)
        -> std::optional<std::string>
    {
        auto const keys = crypto::cached_token_hmac_keys(
            runtime.config.security().secrets.master_key_file); // SHARED_PTR: reviewed — locked keys shared by readers
        if (keys == nullptr)
        {
            return std::nullopt;
        }
        auto const& v4 = keys->v4;
        if (!v4.has_value())
        {
            return std::nullopt;
        }
        return auth::hash_registration_token(token, *v4);
    }

    // The stored row of `token` if it can register now, else nullptr.
    [[nodiscard]] auto live_row_of(HomeserverRuntime const& runtime, std::string_view token)
        -> database::PersistentRegistrationToken const*
    {
        if (token.empty())
        {
            return nullptr;
        }
        auto const hash = token_hash_of(runtime, token);
        if (!hash.has_value())
        {
            return nullptr;
        }
        auto const* row = runtime.database.persistent_store.registration_tokens.find_by_hash(*hash);
        if (row == nullptr || !database::registration_token_is_live(*row, registration_token_clock_ms(runtime)))
        {
            return nullptr;
        }
        return row;
    }

    // Stores `token` (already drawn) as a new row, with the administrator's audit row in the same transaction when
    // `audited`. The outcome, with the row when stored.
    [[nodiscard]] auto store_token(HomeserverRuntime& runtime, std::string token, std::string_view created_by,
                                   std::uint64_t lifetime_ms, std::uint64_t uses_allowed, bool audited)
        -> MintedRegistrationToken
    {
        auto const hash = token_hash_of(runtime, token);
        auto token_id = crypto::secure_random_hex(registration_token_id_bytes);
        if (!hash.has_value() || !token_id.has_value())
        {
            wipe(token);
            return {};
        }
        auto const now = registration_token_clock_ms(runtime);
        auto row = database::PersistentRegistrationToken{
            std::move(*token_id), *hash, std::string{created_by}, now, now + lifetime_ms, uses_allowed, 0U};
        auto stored_row = row;
        auto const reason =
            "expires_ms=" + std::to_string(stored_row.expires_ms) + " uses_allowed=" + std::to_string(uses_allowed);
        auto audit = std::optional<database::PersistentAuditEvent>{};
        if (audited)
        {
            audit = local_audit_row(observability::AuditCategory::admin, minted_audit_event, created_by,
                                    stored_row.token_id, reason);
        }
        auto const outcome = database::store_registration_token(runtime.database.persistent_store, std::move(row), now,
                                                                std::move(audit));
        if (outcome != database::RegistrationTokenStoreOutcome::stored)
        {
            wipe(token);
            return {outcome, {}, {}};
        }
        if (audited)
        {
            remember_local_audit(runtime.database, observability::AuditCategory::admin, minted_audit_event, created_by,
                                 stored_row.token_id, reason);
        }
        return {outcome, std::move(token), std::move(stored_row)};
    }

} // namespace

auto registration_token_clock_ms(HomeserverRuntime const& runtime) -> std::uint64_t
{
    return runtime.test_registration_token_clock_ms.value_or(oauth_wall_clock_ms());
}

auto mint_registration_token(HomeserverRuntime& runtime, std::string_view created_by, std::uint64_t lifetime_ms,
                             std::uint64_t uses_allowed) -> MintedRegistrationToken
{
    if (lifetime_ms < min_registration_token_lifetime_ms || lifetime_ms > max_registration_token_lifetime_ms ||
        uses_allowed > max_registration_token_uses)
    {
        return {database::RegistrationTokenStoreOutcome::refused, {}, {}};
    }
    auto random = crypto::secure_random_bytes(registration_token_bytes);
    if (!random.has_value())
    {
        return {};
    }
    // The encoder reads bytes as a string_view; a view of the random bytes avoids another copy of the secret.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto const random_view = std::string_view{reinterpret_cast<char const*>(random->data()), random->size()};
    auto token = crypto::base64_urlsafe_encode(random_view);
    // The random bytes are the token in another form: wiped before their vector is freed.
    core::secure_zero(std::as_writable_bytes(std::span{*random}));
    if (!token.has_value())
    {
        return {};
    }
    return store_token(runtime, std::move(*token), created_by, lifetime_ms, uses_allowed, true);
}

auto revoke_registration_token(HomeserverRuntime& runtime, std::string_view revoked_by, std::string_view token_id)
    -> RegistrationTokenRevocation
{
    if (runtime.database.persistent_store.registration_tokens.find(token_id) == nullptr)
    {
        return RegistrationTokenRevocation::not_found;
    }
    auto audit = local_audit_row(observability::AuditCategory::admin, revoked_audit_event, revoked_by, token_id, "");
    if (!database::delete_registration_token(runtime.database.persistent_store, token_id, std::move(audit)))
    {
        return RegistrationTokenRevocation::failed;
    }
    remember_local_audit(runtime.database, observability::AuditCategory::admin, revoked_audit_event, revoked_by,
                         token_id, "");
    return RegistrationTokenRevocation::revoked;
}

auto registration_token_is_valid(HomeserverRuntime const& runtime, std::string_view token) -> bool
{
    return live_row_of(runtime, token) != nullptr;
}

auto claim_registration_token_use(HomeserverRuntime& runtime, std::string_view token) -> std::optional<std::string>
{
    auto const* row = live_row_of(runtime, token);
    if (row == nullptr)
    {
        return std::nullopt;
    }
    auto token_id = row->token_id;
    if (!database::set_registration_token_uses(runtime.database.persistent_store, token_id, row->uses_completed + 1U))
    {
        log_diagnostic("registration.token_use_not_recorded",
                       {
                           {"token_id", token_id, false}
        },
                       observability::LogEventSeverity::warning);
        return std::nullopt;
    }
    return token_id;
}

auto registration_token_use_still_holds(HomeserverRuntime const& runtime, std::string_view token_id) -> bool
{
    auto const* row = runtime.database.persistent_store.registration_tokens.find(token_id);
    return row != nullptr && registration_token_clock_ms(runtime) < row->expires_ms;
}

auto release_registration_token_use(HomeserverRuntime& runtime, std::string_view token_id) -> void
{
    auto const* row = runtime.database.persistent_store.registration_tokens.find(token_id);
    if (row == nullptr || row->uses_completed == 0U)
    {
        return;
    }
    if (!database::set_registration_token_uses(runtime.database.persistent_store, token_id, row->uses_completed - 1U))
    {
        log_diagnostic("registration.token_use_not_released",
                       {
                           {"token_id", std::string{token_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
}

auto seed_registration_token_for_tests(HomeserverRuntime& runtime) -> bool
{
    auto const& seed = runtime.config.security().registration.test_seed_token;
    if (seed.empty())
    {
        return true;
    }
    auto const hash = token_hash_of(runtime, seed);
    if (!hash.has_value())
    {
        return false;
    }
    if (runtime.database.persistent_store.registration_tokens.find_by_hash(*hash) != nullptr)
    {
        return true;
    }
    return store_token(runtime, seed, test_seed_creator, default_registration_token_lifetime_ms, 0U, false).outcome ==
           database::RegistrationTokenStoreOutcome::stored;
}

} // namespace merovingian::homeserver
