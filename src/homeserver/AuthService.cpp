// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/AuthService.hpp"

#include "merovingian/appservice/MasqueradeIdentity.hpp"
#include "merovingian/appservice/MasqueradeToken.hpp"
#include "merovingian/appservice/Registration.hpp"
#include "merovingian/auth/AccountState.hpp"
#include "merovingian/auth/Argon2idAdmission.hpp"
#include "merovingian/auth/FailureWindowTable.hpp"
#include "merovingian/auth/Identity.hpp"
#include "merovingian/auth/Password.hpp"
#include "merovingian/auth/PasswordPolicy.hpp"
#include "merovingian/auth/Session.hpp"
#include "merovingian/auth/Token.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/RegistrationSecurityConfig.hpp"
#include "merovingian/config/SsoConfig.hpp"
#include "merovingian/config/SsoIdentityProvider.hpp"
#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/crypto/Random.hpp"
#include "merovingian/crypto/TokenHmacKey.hpp"
#include "merovingian/crypto/TokenHmacKeys.hpp"
#include "merovingian/crypto/TokenKey.hpp"
#include "merovingian/database/DelayedEventStore.hpp"
#include "merovingian/database/LiveKitDelegationStore.hpp"
#include "merovingian/database/OAuthStore.hpp"
#include "merovingian/database/StickyEventStore.hpp"
#include "merovingian/federation/KeySignatures.hpp"
#include "merovingian/homeserver/AccountSummary.hpp"
#include "merovingian/homeserver/AdminAuthResult.hpp"
#include "merovingian/homeserver/AdminSecondFactor.hpp"
#include "merovingian/homeserver/DeactivationAudit.hpp"
#include "merovingian/homeserver/DeviceLimits.hpp"
#include "merovingian/homeserver/LocalServices.hpp"
#include "merovingian/homeserver/OAuthSecret.hpp"
#include "merovingian/homeserver/OpenidTokenIssueResult.hpp"
#include "merovingian/homeserver/PasswordVerificationResult.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"
#include "merovingian/homeserver/SsoRedirectResult.hpp"
#include "merovingian/oauth/AccessTokenLifetime.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/BoundedText.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/Observability.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/platform/FileMetadataSupport.hpp"
#include "merovingian/trust_safety/PolicyEngine.hpp"
#include "merovingian/trust_safety/PolicySurface.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // F-62 (ADR-0416). A login that fails records the claimed user ID and device ID as the audit row's actor
    // and target, and the caller is unauthenticated: it chooses both. Only text that is a well-formed
    // identifier (the strict grammar a registration must meet, which has no space or '=') is recorded;
    // anything else is recorded as a fixed marker. The refusal the client receives is the same either way. The
    // diagnostic log line keeps the claimed text, where it is one field value.
    constexpr std::string_view audit_invalid_user_id = "(invalid user id)";
    constexpr std::string_view audit_invalid_device_id = "(invalid device id)";

    [[nodiscard]] auto audit_claimed_user_id(std::string_view user_id) -> std::string
    {
        return std::string{auth::user_id_is_valid(user_id) ? user_id : audit_invalid_user_id};
    }

    [[nodiscard]] auto audit_claimed_device_id(std::string_view device_id) -> std::string
    {
        return std::string{auth::device_id_is_valid(device_id) ? device_id : audit_invalid_device_id};
    }

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("auth", event, std::move(fields), severity);
    }

    [[nodiscard]] auto token_hash_is_v2(std::string_view token_hash) noexcept -> bool
    {
        return token_hash.starts_with("token-hash:v2:");
    }

    [[nodiscard]] auto token_hash_is_v3(std::string_view token_hash) noexcept -> bool
    {
        return token_hash.starts_with("token-hash:v3:");
    }

    [[nodiscard]] auto token_hash_is_v4(std::string_view token_hash) noexcept -> bool
    {
        return token_hash.starts_with("token-hash:v4:");
    }

    [[nodiscard]] auto dummy_password_hash() -> std::string const*
    {
        static auto const dummy = auth::hash_password("merovingian-invalid-login-dummy");
        return dummy.has_value() ? &(*dummy) : nullptr;
    }

    [[nodiscard]] auto user_id_from_localpart(std::string_view server_name, std::string_view localpart) -> std::string
    {
        return "@" + std::string{localpart} + ":" + std::string{server_name};
    }

    // DB-5 (2026-09-29 audit): revocation helpers return the number of in-memory
    // rows they updated, which is also the number of durable rows updated when the
    // backend commit succeeds. A backend failure returns 0, the same value as
    // "nothing to revoke". Callers must therefore check the persistent store state
    // after a revocation rather than trusting the count. These helpers answer
    // "are all targeted rows actually revoked?" for each scope used by the auth
    // service, so every revocation path can fail closed on a persistence failure.

    [[nodiscard]] auto access_token_is_revoked(database::PersistentStore const& store, std::string_view token_hash)
        -> bool
    {
        return !store.access_tokens.has_unrevoked_hash(token_hash);
    }

    [[nodiscard]] auto refresh_token_is_revoked(database::PersistentStore const& store, std::string_view token_hash)
        -> bool
    {
        return !store.refresh_tokens.has_unrevoked_hash(token_hash);
    }

    [[nodiscard]] auto device_tokens_are_revoked(database::PersistentStore const& store, std::string_view user_id,
                                                 std::string_view device_id) -> bool
    {
        return !store.access_tokens.has_unrevoked_for_device(user_id, device_id) &&
               !store.refresh_tokens.has_unrevoked_for_device(user_id, device_id);
    }

    [[nodiscard]] auto device_refresh_tokens_are_revoked(database::PersistentStore const& store,
                                                         std::string_view user_id, std::string_view device_id) -> bool
    {
        return !store.refresh_tokens.has_unrevoked_for_device(user_id, device_id);
    }

    [[nodiscard]] auto user_tokens_are_revoked(database::PersistentStore const& store, std::string_view user_id) -> bool
    {
        return !store.access_tokens.has_unrevoked_for_user(user_id) &&
               !store.refresh_tokens.has_unrevoked_for_user(user_id);
    }

    [[nodiscard]] auto user_tokens_except_device_are_revoked(database::PersistentStore const& store,
                                                             std::string_view user_id, std::string_view keep_device_id)
        -> bool
    {
        return !store.access_tokens.has_unrevoked_for_user_except_device(user_id, keep_device_id) &&
               !store.refresh_tokens.has_unrevoked_for_user_except_device(user_id, keep_device_id);
    }

    [[nodiscard]] auto refresh_tokens_with_predecessor_are_revoked(database::PersistentStore const& store,
                                                                   std::string_view predecessor_hash) -> bool
    {
        return !store.refresh_tokens.has_unrevoked_with_predecessor(predecessor_hash);
    }

    // Master key material loading is shared with the federation worker process
    // via crypto::load_master_key_material (declared in
    // merovingian/crypto/MasterKey.hpp) so both processes derive the same keys
    // from the same file without the material crossing the IPC boundary.

    // Both token HMAC keys come from crypto::cached_token_hmac_keys, derived
    // once per master key file and shared (#487, ISO-7, CRY-4): every
    // authenticated request looks them up, so a lookup costs one open and fstat
    // and never a fresh pair of locked copies. Replacing the master key file
    // takes effect without a restart. No master key, or an unreadable one, means
    // no keys: v4 issuance fails closed and v3 lookup is skipped.

    // The key `member` of the shared pair, sharing the pair's ownership.
    [[nodiscard]] auto token_hmac_key(HomeserverRuntime const& runtime,
                                      std::optional<crypto::TokenHmacKey> crypto::TokenHmacKeys::* member)
        -> std::shared_ptr<crypto::TokenHmacKey const> // SHARED_PTR: reviewed — locked keys shared by readers
    {
        auto keys = crypto::cached_token_hmac_keys(runtime.config.security().secrets.master_key_file);
        if (keys == nullptr || !((*keys).*member).has_value())
        {
            return nullptr;
        }
        auto const& key = *((*keys).*member);
        return {std::move(keys), &key};
    }

    // v3 HMAC key: derived from the master key with a domain separator distinct
    // from v4 (issue #322). Retained only for validating legacy tokens; affected
    // sessions are upgraded to v4 via upgrade_v3_access_token_to_v4.
    [[nodiscard]] auto token_hmac_key_v3(HomeserverRuntime const& runtime)
        -> std::shared_ptr<crypto::TokenHmacKey const> // SHARED_PTR: reviewed — locked keys shared by readers
    {
        return token_hmac_key(runtime, &crypto::TokenHmacKeys::v3);
    }

    // v4 HMAC key: derived from the operator's master key file, completely
    // independent from the Ed25519 signing secret. If no master key is configured,
    // v4 hashing is unavailable and new issuance fails closed. Legacy token
    // validation remains separate and retains its historical hash formats.
    [[nodiscard]] auto token_hmac_key_v4(HomeserverRuntime const& runtime)
        -> std::shared_ptr<crypto::TokenHmacKey const> // SHARED_PTR: reviewed — locked keys shared by readers
    {
        return token_hmac_key(runtime, &crypto::TokenHmacKeys::v4);
    }

    // Failed-login throttle (#487, AUTH-2, AUTH-10). Policy: docs/auth-identity.md
    // "Failed-login throttle".
    //
    // The HTTP rate limiter buckets /login per source IP only, and its per-user
    // tier is keyed on the authenticated user, which before a login succeeds is
    // nobody. Failures are therefore counted against the *claimed* user ID, which
    // is the identity an attacker is attacking, in two places:
    //   * per (account, client source): five failures refuse that account from
    //     that source only, so a stranger cannot lock the owner out from the
    //     owner's own address;
    //   * per account: a higher ceiling across all sources, which stops guessing
    //     spread over many addresses.
    // User-interactive-auth password checks are made with a valid access token, so
    // they get a third counter keyed (account, device) that login failures never
    // touch and that never feeds the other two.
    //
    // All three are FailureWindowTables on the runtime: bounded, fixed-size keys,
    // expired from a time-ordered queue. Callers hold runtime.mutex while using them.
    struct LoginThrottleSettings final
    {
        std::uint32_t max_per_source{5U};
        std::uint32_t max_per_account{50U};
        auth::FailureWindowTable::Clock::duration window{std::chrono::minutes{15}};
    };

    // What a caller refuses for when a key cannot be built. libsodium failing to
    // hash a few bytes does not happen in practice; refusing is the safe answer
    // if it ever did.
    constexpr auto throttle_fail_closed_retry = std::chrono::milliseconds{1000};

    [[nodiscard]] auto login_throttle_settings(HomeserverRuntime const& runtime) -> LoginThrottleSettings
    {
        auto const& configured = runtime.config.security().login_throttle;
        auto settings = LoginThrottleSettings{};
        settings.max_per_source = std::max(configured.max_failures_per_source, 1U);
        settings.max_per_account = std::max(configured.max_failures_per_account, 1U);
        if (auto const window = config::parse_duration_seconds(configured.window); window.valid)
        {
            settings.window = std::chrono::seconds{window.seconds};
        }
        return settings;
    }

    [[nodiscard]] auto remaining_to_ms(auth::FailureWindowTable::Clock::duration remaining) -> std::uint64_t
    {
        if (remaining <= auth::FailureWindowTable::Clock::duration::zero())
        {
            return 0U;
        }
        return static_cast<std::uint64_t>(std::chrono::ceil<std::chrono::milliseconds>(remaining).count());
    }

    // Milliseconds before a password login for `user_id` from `client_source` may
    // be attempted, or 0 when it may.
    [[nodiscard]] auto login_lockout_remaining_ms(HomeserverRuntime& runtime, std::string_view user_id,
                                                  std::string_view client_source) -> std::uint64_t
    {
        auto const now = auth::FailureWindowTable::Clock::now();
        auto const source_key = auth::make_failure_key("login-source", user_id, client_source);
        auto const account_key = auth::make_failure_key("login-account", user_id, {});
        if (!source_key.has_value() || !account_key.has_value())
        {
            return static_cast<std::uint64_t>(throttle_fail_closed_retry.count());
        }
        auto guard = std::lock_guard{runtime.mutex};
        auto const settings = login_throttle_settings(runtime);
        auto const remaining = std::max(runtime.login_failures_by_source.lockout_remaining(
                                            *source_key, now, settings.window, settings.max_per_source),
                                        runtime.login_failures_by_account.lockout_remaining(
                                            *account_key, now, settings.window, settings.max_per_account));
        return remaining_to_ms(remaining);
    }

    auto record_failed_login(HomeserverRuntime& runtime, std::string_view user_id, std::string_view client_source)
        -> void
    {
        auto const now = auth::FailureWindowTable::Clock::now();
        auto const source_key = auth::make_failure_key("login-source", user_id, client_source);
        auto const account_key = auth::make_failure_key("login-account", user_id, {});
        if (!source_key.has_value() || !account_key.has_value())
        {
            return;
        }
        auto guard = std::lock_guard{runtime.mutex};
        auto const settings = login_throttle_settings(runtime);
        runtime.login_failures_by_source.record_failure(*source_key, now, settings.window, settings.max_per_source);
        runtime.login_failures_by_account.record_failure(*account_key, now, settings.window, settings.max_per_account);
    }

    // A correct password clears the failures from that source only. It must not
    // clear the per-account ceiling: otherwise an attacker could spend almost the
    // whole ceiling, wait for the owner to log in, and start over.
    auto clear_failed_logins(HomeserverRuntime& runtime, std::string_view user_id, std::string_view client_source)
        -> void
    {
        auto const source_key = auth::make_failure_key("login-source", user_id, client_source);
        if (!source_key.has_value())
        {
            return;
        }
        auto guard = std::lock_guard{runtime.mutex};
        runtime.login_failures_by_source.clear(*source_key);
    }

    [[nodiscard]] auto uia_lockout_remaining_ms(HomeserverRuntime& runtime, std::string_view user_id,
                                                std::string_view device_id) -> std::uint64_t
    {
        auto const now = auth::FailureWindowTable::Clock::now();
        auto const key = auth::make_failure_key("uia-device", user_id, device_id);
        if (!key.has_value())
        {
            return static_cast<std::uint64_t>(throttle_fail_closed_retry.count());
        }
        auto guard = std::lock_guard{runtime.mutex};
        auto const settings = login_throttle_settings(runtime);
        return remaining_to_ms(
            runtime.uia_failures_by_device.lockout_remaining(*key, now, settings.window, settings.max_per_source));
    }

    auto record_failed_uia(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id) -> void
    {
        auto const now = auth::FailureWindowTable::Clock::now();
        auto const key = auth::make_failure_key("uia-device", user_id, device_id);
        if (!key.has_value())
        {
            return;
        }
        auto guard = std::lock_guard{runtime.mutex};
        auto const settings = login_throttle_settings(runtime);
        runtime.uia_failures_by_device.record_failure(*key, now, settings.window, settings.max_per_source);
    }

    auto clear_failed_uia(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id) -> void
    {
        auto const key = auth::make_failure_key("uia-device", user_id, device_id);
        if (!key.has_value())
        {
            return;
        }
        auto guard = std::lock_guard{runtime.mutex};
        runtime.uia_failures_by_device.clear(*key);
    }

    constexpr auto token_secret_bytes = std::size_t{32U};

    [[nodiscard]] auto issue_token_hash(HomeserverRuntime const& runtime, std::string_view token)
        -> std::optional<std::string>
    {
        // Issuance is v4-only. Legacy v2/v3 remain available solely for lookup.
        auto const key = token_hmac_key_v4(runtime);
        if (key == nullptr)
        {
            return std::nullopt;
        }
        return auth::hash_access_token_v4(token, *key);
    }

    [[nodiscard]] auto lookup_token_hashes(HomeserverRuntime const& runtime, std::string_view token)
        -> std::vector<std::string>
    {
        auto hashes = std::vector<std::string>{};
        if (auto const key = token_hmac_key_v4(runtime); key != nullptr)
        {
            if (auto const v4 = auth::hash_access_token_v4(token, *key); v4.has_value())
            {
                hashes.push_back(*v4);
            }
        }
        if (auto const key = token_hmac_key_v3(runtime); key != nullptr)
        {
            if (auto const v3 = auth::hash_access_token_v3(token, *key); v3.has_value())
            {
                hashes.push_back(*v3);
            }
        }
        if (auto const v2 = auth::hash_access_token_v2(token); v2.has_value())
        {
            hashes.push_back(*v2);
        }
        return hashes;
    }

    [[nodiscard]] auto token_hash_matches(std::string_view left, std::string_view right) noexcept -> bool
    {
        auto const same_version = (token_hash_is_v2(left) && token_hash_is_v2(right)) ||
                                  (token_hash_is_v3(left) && token_hash_is_v3(right)) ||
                                  (token_hash_is_v4(left) && token_hash_is_v4(right));
        return same_version && left.size() == right.size() && crypto::constant_time_equal(left, right);
    }

    // How many retired (revoked) refresh rows a device keeps for reuse detection (F-08, ADR-0590). A count, not a
    // grace window: it keeps detection across the last 32 rotations however slowly a client refreshes, and bounds the
    // rows even when `refresh_token_lifetime_ms` is 0.
    inline constexpr std::size_t max_retired_refresh_tokens_per_device = 32U;

    // The wall clock in milliseconds since the epoch, for the `issued_at_ms` of a refresh token (F-08).
    [[nodiscard]] auto wall_clock_ms() -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    [[nodiscard]] auto issue_token() -> std::optional<std::string>
    {
        auto const random_hex = crypto::secure_random_hex(token_secret_bytes);
        if (!random_hex.has_value())
        {
            return std::nullopt;
        }
        return "mvs_" + *random_hex;
    }

    [[nodiscard]] auto find_user(LocalDatabase& database, std::string_view user_id) -> LocalUser*
    {
        auto const iterator = std::ranges::find_if(database.users, [user_id](LocalUser const& user) {
            return user.user_id == user_id;
        });
        return iterator == database.users.end() ? nullptr : &(*iterator);
    }

    [[nodiscard]] auto find_user(LocalDatabase const& database, std::string_view user_id) -> LocalUser const*
    {
        auto const iterator = std::ranges::find_if(database.users, [user_id](LocalUser const& user) {
            return user.user_id == user_id;
        });
        return iterator == database.users.end() ? nullptr : &(*iterator);
    }

    [[nodiscard]] auto matches_any_token_hash(std::string_view stored_hash,
                                              std::vector<std::string> const& token_hashes) -> bool
    {
        return std::ranges::any_of(token_hashes, [stored_hash](std::string const& candidate) {
            return token_hash_matches(stored_hash, candidate);
        });
    }

    // SSO redirectUrl allowlist check (docs/threat-model.md, "open redirect
    // via SSO redirectUrl"): a prefix match against each operator-configured
    // HTTPS allowlist entry, terminated at a URL delimiter. Prefix (rather
    // than exact) matching lets an operator scope the allowlist down to a
    // specific path under a trusted origin when they want to; an entry that
    // names a bare origin still behaves as an origin allowlist.
    //
    // 0.12.5 audit, finding 15: the match used to be a bare starts_with(),
    // with no boundary. An entry naming a bare origin --
    // "https://client.example.com", the natural way to write "this whole
    // origin" -- therefore also matched
    // "https://client.example.com.evil.test/callback", and an attacker who
    // registered that domain received a freshly minted m.login.token.
    // Requiring the next character to be a URL delimiter closes it: `/` ends
    // the authority, `?` and `#` end the path, and end-of-string is the bare
    // origin itself. An entry that already ends in a delimiter (e.g. a
    // trailing `/`) has consumed its own boundary and needs no further check.
    [[nodiscard]] auto redirect_url_boundary_is_valid(std::string_view allowed, std::string_view redirect_url) noexcept
        -> bool
    {
        constexpr auto delimiters = std::string_view{"/?#"};
        if (!allowed.empty() && delimiters.find(allowed.back()) != std::string_view::npos)
        {
            return true;
        }
        if (redirect_url.size() == allowed.size())
        {
            return true;
        }
        return delimiters.find(redirect_url[allowed.size()]) != std::string_view::npos;
    }

    [[nodiscard]] auto redirect_url_is_allowed(config::SsoConfig const& sso, std::string_view redirect_url) noexcept
        -> bool
    {
        if (redirect_url.empty())
        {
            return false;
        }
        return std::ranges::any_of(sso.redirect_url_allowlist, [redirect_url](std::string const& allowed) {
            return !allowed.empty() && redirect_url.starts_with(allowed) &&
                   redirect_url_boundary_is_valid(allowed, redirect_url);
        });
    }

    [[nodiscard]] auto find_identity_provider(config::SsoConfig const& sso, std::string_view idp_id)
        -> config::SsoIdentityProvider const*
    {
        auto const it = std::ranges::find_if(sso.identity_providers, [idp_id](config::SsoIdentityProvider const& idp) {
            return idp.id == idp_id;
        });
        return it == sso.identity_providers.end() ? nullptr : &(*it);
    }

    [[nodiscard]] auto append_query_param(std::string url, std::string_view key, std::string_view value) -> std::string
    {
        url.push_back(url.find('?') == std::string::npos ? '?' : '&');
        url += key;
        url.push_back('=');
        url += core::percent_encode_path_component(value);
        return url;
    }

    // Strips every existing `loginToken` query parameter from `redirect_url`
    // before a new one is appended (spec step 4: "If it already includes one
    // or more loginToken parameters, they should be removed before adding
    // the new one"). Only the query string is touched; the path and any
    // fragment (there should not be one on a redirectUrl) are left intact.
    [[nodiscard]] auto strip_login_token_params(std::string_view redirect_url) -> std::string
    {
        auto const query_start = redirect_url.find('?');
        if (query_start == std::string_view::npos)
        {
            return std::string{redirect_url};
        }
        auto result = std::string{redirect_url.substr(0U, query_start)};
        auto kept = std::vector<std::string_view>{};
        auto query = redirect_url.substr(query_start + 1U);
        while (!query.empty())
        {
            auto const amp = query.find('&');
            auto const pair = query.substr(0U, amp);
            if (!pair.starts_with("loginToken="))
            {
                kept.push_back(pair);
            }
            if (amp == std::string_view::npos)
            {
                break;
            }
            query = query.substr(amp + 1U);
        }
        for (auto index = std::size_t{0U}; index < kept.size(); ++index)
        {
            result.push_back(index == 0U ? '?' : '&');
            result += kept[index];
        }
        return result;
    }

    // A session is expired when it has a finite expires_at that is now in the
    // past. nullopt means no expiry (legacy or explicitly non-expiring). Mirrors
    // the canonical policy in `auth::session::session_is_active` (src/auth/Session.cpp).
    [[nodiscard]] auto is_expired(std::optional<std::chrono::system_clock::time_point> const& expires_at,
                                  std::chrono::system_clock::time_point now) noexcept -> bool
    {
        return expires_at.has_value() && *expires_at <= now;
    }

    // Computes the expiry timestamp for a freshly issued token from its
    // configured lifetime in milliseconds. A non-positive lifetime disables
    // expiry for that token kind (returns nullopt), matching the config doc.
    [[nodiscard]] auto token_expires_at(std::int64_t lifetime_ms) noexcept
        -> std::optional<std::chrono::system_clock::time_point>
    {
        if (lifetime_ms <= 0)
        {
            return std::nullopt;
        }
        return std::chrono::system_clock::now() + std::chrono::milliseconds{lifetime_ms};
    }

    // P7: the lookup goes through the session table's index of token-hash digests, so its cost does not grow
    // with the number of sessions. The index only narrows the candidates; every candidate is still confirmed
    // with the constant-time hash comparison (src/auth/AGENTS.md rule 3).
    [[nodiscard]] auto find_session(LocalDatabase const& database, std::vector<std::string> const& token_hashes,
                                    std::chrono::system_clock::time_point now) -> LocalSession const*
    {
        return database.sessions.find(token_hashes, [now](LocalSession const& session, std::string const& hash) {
            return token_hash_matches(session.access_token_hash, hash) && !session.revoked &&
                   !is_expired(session.expires_at, now);
        });
    }

    // Disambiguates a find_session miss for audit reporting: returns true when a
    // session matching the token hash exists, is not revoked, but is expired —
    // i.e. the rejection reason is expiry rather than "no session". Distinct
    // reason strings keep the audit log actionable for #275.
    [[nodiscard]] auto session_expired_for_token(LocalDatabase const& database,
                                                 std::vector<std::string> const& token_hashes,
                                                 std::chrono::system_clock::time_point now) -> bool
    {
        return database.sessions.find(token_hashes, [now](LocalSession const& session, std::string const& hash) {
            return token_hash_matches(session.access_token_hash, hash) && !session.revoked &&
                   is_expired(session.expires_at, now);
        }) != nullptr;
    }

    // One-shot migration of a v3 access token to the master-key-derived v4 hash.
    // Called after a presented token successfully authenticates against a stored
    // v3 hash. The old v3 row is revoked and a new v4 row is inserted, and the
    // in-memory session is updated so subsequent requests use the v4 hash. If the
    // persistence step fails, the in-memory session is left on v3 and the next
    // successful auth will retry.
    auto upgrade_v3_access_token_to_v4(HomeserverRuntime& runtime, std::string_view token,
                                       std::string_view matched_v3_hash) -> void
    {
        if (!token_hash_is_v3(matched_v3_hash))
        {
            return;
        }
        auto const key = token_hmac_key_v4(runtime);
        if (key == nullptr)
        {
            return;
        }
        auto const v4_hash = auth::hash_access_token_v4(token, *key);
        if (!v4_hash.has_value())
        {
            return;
        }

        auto upgraded_any = false;
        auto user_id = std::string{};
        auto device_id = std::string{};
        auto expires_at = std::optional<std::chrono::system_clock::time_point>{};
        for (auto& session : runtime.database.sessions)
        {
            if (!session.revoked && token_hash_matches(session.access_token_hash, matched_v3_hash))
            {
                runtime.database.sessions.set_access_token_hash(session, *v4_hash);
                user_id = session.user_id;
                device_id = session.device_id;
                expires_at = session.expires_at;
                upgraded_any = true;
            }
        }
        if (!upgraded_any)
        {
            return;
        }

        if (database::revoke_access_token(runtime.database.persistent_store, matched_v3_hash) == 0U)
        {
            return;
        }
        auto const new_row = database::PersistentAccessToken{user_id, device_id, *v4_hash, false, expires_at};
        std::ignore = database::store_access_token(runtime.database.persistent_store, new_row);
    }

    auto trim_line_ending(std::span<std::uint8_t>& token) -> void
    {
        while (!token.empty() &&
               (token.back() == static_cast<std::uint8_t>('\n') || token.back() == static_cast<std::uint8_t>('\r')))
        {
            token = token.subspan(0U, token.size() - 1U);
        }
    }

    [[nodiscard]] auto read_registration_token_file(std::string const& path) -> std::optional<core::SecretBuffer>
    {
        return platform::read_secure_secret_file("security.registration.token_file", path, 4096U);
    }

    // AUTH-4: the answer when the Argon2id admission budget has no free slot.
    // 429 M_LIMIT_EXCEEDED with a delay to retry after, given before any hash work
    // starts. It changes nothing and is never a failed attempt: it must not be
    // counted by the login or the user-interactive-auth throttle.
    constexpr auto argon2id_admission_retry_after_ms = std::uint32_t{1000U};

    [[nodiscard]] auto argon2id_admission_refusal() -> OperationResult
    {
        auto throttled = make_operation_result(false, {}, "too many concurrent authentication attempts", 429U);
        throttled.retry_after_ms = argon2id_admission_retry_after_ms;
        return throttled;
    }

    // ADR-0236: the operator's password policy, as the auth rule takes it.
    [[nodiscard]] auto configured_password_policy(HomeserverRuntime const& runtime) -> auth::PasswordPolicy
    {
        auto const& configured = runtime.config.security().password_policy;
        return {.min_length = configured.min_length, .require_character_classes = configured.require_character_classes};
    }

    // Spec, "Password management": servers "MAY reject weak passwords with an
    // error code M_WEAK_PASSWORD".
    [[nodiscard]] auto weak_password_refusal() -> OperationResult
    {
        auto refused = make_operation_result(false, {}, "password rejected", 400U);
        refused.errcode = "M_WEAK_PASSWORD";
        return refused;
    }

    [[nodiscard]] auto make_user(HomeserverRuntime& runtime, std::string_view localpart, std::string_view password,
                                 bool admin, std::string_view audit_outcome, bool enforce_password_policy = true)
        -> OperationResult
    {
        auto const user_id = user_id_from_localpart(runtime.config.server().server_name, localpart);
        if (!auth::user_id_is_valid(user_id))
        {
            return make_operation_result(false, {}, "invalid user id");
        }
        // Application Service API registrations (register_appservice_user)
        // pass enforce_password_policy=false: the generated credential is a
        // random secret the appservice never sees and password login is
        // never the intended auth path for that account (masquerade/
        // m.login.application_service only), so the human-facing
        // configured password policy (auth::password_is_acceptable) does not
        // apply — it exists to push back on weak choices a HUMAN makes, not to
        // gate an internally-generated placeholder.
        if (enforce_password_policy && !auth::password_is_acceptable(password, configured_password_policy(runtime)))
        {
            return weak_password_refusal();
        }
        // Backstop for every creation path (registration, appservice registration, bootstrap
        // admin): the server's own localparts are never accounts (security audit run-1).
        if (auth::localpart_is_reserved(localpart))
        {
            return make_operation_result(false, {}, "user already exists");
        }
        if (find_user(runtime.database, user_id) != nullptr)
        {
            return make_operation_result(false, {}, "user already exists");
        }

        // AUTH-4: Argon2id is bounded by the shared admission budget and runs with
        // runtime.mutex released, so a burst of registrations cannot stall every
        // other request. Nothing in runtime state is read or written inside the
        // released region.
        auto const argon_slot = runtime.argon2id_admission->try_acquire();
        if (!argon_slot)
        {
            return argon2id_admission_refusal();
        }
        auto const password_hash = [&]() {
            auto const released = merovingian::homeserver::RuntimeLockRelease{};
            return auth::hash_password(password);
        }();
        if (!password_hash.has_value())
        {
            return make_operation_result(false, {}, "password hashing failed");
        }
        // The lock is held again. Another request may have registered this
        // username while it was released; the check above no longer holds, so make
        // it again and refuse with the same error rather than overwrite or
        // duplicate the account.
        if (find_user(runtime.database, user_id) != nullptr)
        {
            return make_operation_result(false, {}, "user already exists");
        }
        // The account and its empty profile (so GET /profile returns real data from first login) commit together.
        if (!database::store_user_with_profile(runtime.database.persistent_store,
                                               {user_id, *password_hash, false, false, admin}, {user_id, {}, {}}))
        {
            return make_operation_result(false, {}, "user persistence failed", 500U);
        }
        runtime.database.users.push_back({user_id, *password_hash, false, false, admin});
        append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.user_registered", user_id,
                           user_id, audit_outcome);
        log_diagnostic("registration.accepted",
                       {
                           {"user_id", user_id,                    false},
                           {"outcome", std::string{audit_outcome}, false}
        },
                       observability::LogEventSeverity::info);
        return make_operation_result(true, user_id);
    }

    // Spec (POST /login): the `device_id` "must not be the same as a cross-signing key ID", answered
    // 403 `M_FORBIDDEN`; the cross-signing section adds "servers MUST not allow devices to have the same
    // IDs as cross-signing keys". The comparison is with the account's own stored cross-signing keys.
    // Every path that can create a device ends in `complete_login` or `login_local_user_by_id`, which
    // call this. A server-generated ID is 32 hex characters and a key ID is an unpadded base64 public
    // key of 43, so a generated ID can never collide and needs no regeneration.
    [[nodiscard]] auto device_id_is_cross_signing_key_id(HomeserverRuntime& runtime, std::string_view user_id,
                                                         std::string_view device_id) -> bool
    {
        if (!federation::device_id_names_cross_signing_key(runtime.database.persistent_store, user_id, device_id))
        {
            return false;
        }
        log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                             {
                                 {"user_id",   std::string{user_id},                  false},
                                 {"device_id", std::string{device_id},                false},
                                 {"status",    "403",                                 false},
                                 {"reason",    "device id is a cross-signing key id", false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "login.rejected", std::string{user_id}, std::string{device_id},
                             "403:device id is a cross-signing key id");
        return true;
    }

    // What one pass over the device table finds for a login: whether the user already holds the device, and how
    // many devices the user holds (security audit run-4 F-05, ADR-0582).
    struct UserDeviceScan final
    {
        bool holds_device{false};
        std::size_t device_count{0U};
    };

    [[nodiscard]] auto scan_user_devices(database::PersistentStore const& store, std::string_view user_id,
                                         std::string_view device_id) -> UserDeviceScan
    {
        auto scan = UserDeviceScan{};
        for (auto const& device : store.devices)
        {
            if (device.user_id != user_id)
            {
                continue;
            }
            ++scan.device_count;
            if (device.device_id == device_id)
            {
                scan.holds_device = true;
            }
        }
        return scan;
    }

    // True, after auditing the refusal, when the login would create a device past `device_count_limit`. A device the
    // user already holds is never refused. The caller answers 403 `M_FORBIDDEN` before any row is written, as it does
    // for a device ID that names a cross-signing key.
    [[nodiscard]] auto device_creation_over_cap(HomeserverRuntime& runtime, std::string_view user_id,
                                                std::string_view device_id, UserDeviceScan const& scan) -> bool
    {
        if (scan.holds_device || scan.device_count < device_count_limit)
        {
            return false;
        }
        log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                             {
                                 {"user_id",   std::string{user_id},   false},
                                 {"device_id", std::string{device_id}, false},
                                 {"status",    "403",                  false},
                                 {"reason",    "device limit reached", false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "login.rejected", std::string{user_id}, audit_claimed_device_id(device_id),
                             "403:device limit reached");
        return true;
    }

    // Why the account may not log in, or nothing (ADR-0783). A deactivated account can never log in again (spec: POST
    // /account/deactivate, "removing all ability for the user to login again"); it is checked before the reversible
    // locked and suspended states because it outranks them and is permanent. Then auth::login_policy: a locked account
    // is answered "invalid login", as a wrong password is; a suspended one may log in (spec v1.19 "Account
    // suspension"), its session then refused by the M_USER_SUSPENDED request gate. Each refusal is logged and audited
    // as login.rejected. Shared by complete_login, login_local_user_by_id and verify_password_login, so the gate is one
    // piece of code.
    struct AccountStateRefusal final
    {
        bool deactivated{false};
        OperationResult result{};
    };

    [[nodiscard]] auto account_state_refusal(HomeserverRuntime& runtime, LocalUser const& user,
                                             std::string_view device_id) -> std::optional<AccountStateRefusal>
    {
        if (user.deactivated)
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,           false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "account deactivated",  false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, std::string{device_id}, "403:account deactivated");
            return AccountStateRefusal{true, make_operation_result(false, {}, "account deactivated", 403U)};
        }

        auto state = auth::AccountState::active;
        if (user.locked)
        {
            state = auth::AccountState::locked;
        }
        if (user.suspended)
        {
            state = auth::AccountState::suspended;
        }
        auto const login = auth::login_policy({user.user_id, state});
        if (!login.allowed)
        {
            // Account locked or suspended: still a 403, not a 400.
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,           false},
                                     {"device_id", std::string{device_id}, false},
                                     {"status",    "403",                  false},
                                     {"reason",    login.reason,           false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, std::string{device_id}, "403:" + login.reason);
            return AccountStateRefusal{false, make_operation_result(false, {}, "invalid login", 403U)};
        }
        return std::nullopt;
    }

    // What a session grant for a verified user may go ahead with: the user, and what the one pass over the device
    // table found.
    struct DeviceLoginAdmission final
    {
        LocalUser* user{nullptr};
        UserDeviceScan devices{};
    };

    // Every check login_local_user_by_id makes before it writes, shared with the OAuth 2.0 authorization code grant
    // (grant_oauth_session, ADR-0792) so the two cannot drift: the user exists, the device ID is valid, it is not one
    // of the user's cross-signing key IDs, a device the user does not hold yet fits under `device_count_limit`, and the
    // account-state gate (deactivated, locked; account_state_refusal). Each refusal is logged and audited as
    // login.rejected and returned as the OperationResult POST /login answers.
    [[nodiscard]] auto admit_device_login(HomeserverRuntime& runtime, std::string_view user_id,
                                          std::string_view device_id)
        -> std::variant<DeviceLoginAdmission, OperationResult>
    {
        auto* user = find_user(runtime.database, user_id);
        if (user == nullptr)
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   std::string{user_id},   false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "unknown user",         false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", std::string{user_id}, std::string{device_id}, "403:unknown user");
            return make_operation_result(false, {}, "invalid login", 403U);
        }
        if (!auth::device_id_is_valid(device_id))
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   std::string{user_id},   false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "invalid device id",    false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", std::string{user_id}, std::string{device_id}, "invalid device id");
            return make_operation_result(false, {}, "invalid device id");
        }
        if (device_id_is_cross_signing_key_id(runtime, user_id, device_id))
        {
            return make_operation_result(false, {}, "device id must not be a cross-signing key id", 403U);
        }
        auto const owned_devices = scan_user_devices(runtime.database.persistent_store, user->user_id, device_id);
        if (device_creation_over_cap(runtime, user->user_id, device_id, owned_devices))
        {
            return make_operation_result(false, {}, "too many devices", 403U);
        }
        // The account-state gate shared with complete_login and verify_password_login: deactivated (permanent, and
        // outranking the reversible moderation states), then locked or suspended.
        if (auto refusal = account_state_refusal(runtime, *user, device_id); refusal.has_value())
        {
            return std::move(refusal->result);
        }
        return DeviceLoginAdmission{user, owned_devices};
    }

    // A fresh opaque token and its v4 hash.
    struct MintedToken final
    {
        std::string token{};
        std::string hash{};
    };

    // Mints the access token of a session grant for `user_id` on `device_id`, as login_local_user_by_id always has: a
    // failure is logged and audited as login.rejected and returned as the OperationResult POST /login answers (400 for
    // the random source, 503 for a missing token key).
    [[nodiscard]] auto mint_login_token(HomeserverRuntime& runtime, std::string const& user_id,
                                        std::string_view device_id) -> std::variant<MintedToken, OperationResult>
    {
        auto const token = issue_token();
        if (!token.has_value())
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user_id,                   false},
                                     {"device_id", std::string{device_id},    false},
                                     {"reason",    "token generation failed", false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user_id, std::string{device_id}, "token generation failed");
            return make_operation_result(false, {}, "token generation failed");
        }
        auto const token_hash = issue_token_hash(runtime, *token);
        if (!token_hash.has_value())
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user_id,                false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "token hashing failed", false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user_id, std::string{device_id}, "token hashing failed");
            return make_operation_result(false, {}, "token key unavailable", 503U);
        }
        return MintedToken{*token, *token_hash};
    }

    // Shared tail of login_local_user() and login_appservice_user(): device
    // validation, account-state (locked/suspended) policy, token issuance,
    // and session persistence. The two callers differ only in how they got
    // to a validated `user` — one via password verification, the other via
    // as_token + namespace verification — everything after that point is
    // identical, so it lives here once rather than being duplicated.
    // NOLINTBEGIN(bugprone-easily-swappable-parameters)
    [[nodiscard]] auto complete_login(HomeserverRuntime& runtime, LocalUser& user, std::string_view device_id,
                                      bool with_ttl, std::string_view display_name) -> OperationResult
    {
        if (!auth::device_id_is_valid(device_id))
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,           false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "invalid device id",    false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, audit_claimed_device_id(device_id),
                                 "invalid device id");
            return make_operation_result(false, {}, "invalid device id");
        }
        if (device_id_is_cross_signing_key_id(runtime, user.user_id, device_id))
        {
            return make_operation_result(false, {}, "device id must not be a cross-signing key id", 403U);
        }
        auto const owned_devices = scan_user_devices(runtime.database.persistent_store, user.user_id, device_id);
        if (device_creation_over_cap(runtime, user.user_id, device_id, owned_devices))
        {
            return make_operation_result(false, {}, "too many devices", 403U);
        }

        // Deactivated, locked or suspended (the shared gate above).
        if (auto refusal = account_state_refusal(runtime, user, device_id); refusal.has_value())
        {
            return std::move(refusal->result);
        }

        auto const token = issue_token();
        if (!token.has_value())
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,              false},
                                     {"device_id", std::string{device_id},    false},
                                     {"reason",    "token generation failed", false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, std::string{device_id}, "token generation failed");
            return make_operation_result(false, {}, "token generation failed");
        }
        auto const token_hash = issue_token_hash(runtime, *token);
        if (!token_hash.has_value())
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,           false},
                                     {"device_id", std::string{device_id}, false},
                                     {"reason",    "token hashing failed", false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, std::string{device_id}, "token hashing failed");
            return make_operation_result(false, {}, "token key unavailable", 503U);
        }
        auto device = std::optional<database::PersistentDevice>{};
        if (!owned_devices.holds_device)
        {
            device = database::PersistentDevice{user.user_id, std::string{device_id}, std::string{display_name}};
        }
        // Only honour the configured TTL when the client opted into refresh tokens.
        // Spec §5.6.2: servers SHOULD NOT expire tokens without co-issuing a refresh token.
        auto const access_expires_at =
            token_expires_at(with_ttl ? runtime.config.security().access_token_lifetime_ms : 0LL);
        // A login on a device the user already holds replaces that device's credentials (spec, POST /login
        // `device_id`: "invalidate any access token previously associated with that device"; F-08, ADR-0590). The
        // earlier access and refresh rows are DELETED in the same transaction as the new row, never revoked: a revoked
        // refresh row that a stale client presents is treated as reuse (ADR-0074) and would end the device's session,
        // which is the login that just replaced it. An absent row is a plain 401 and harms nothing.
        if (!database::store_device_and_access_token(
                runtime.database.persistent_store, std::move(device),
                {user.user_id, std::string{device_id}, *token_hash, false, access_expires_at}, true))
        {
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   user.user_id,               false},
                                     {"device_id", std::string{device_id},     false},
                                     {"status",    "500",                      false},
                                     {"reason",    "login persistence failed", false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", user.user_id, std::string{device_id},
                                 "500:login persistence failed");
            return make_operation_result(false, {}, "login persistence failed", 500U);
        }
        ++runtime.database.next_session_id;
        std::ignore = runtime.database.sessions.erase_device(user.user_id, device_id);
        runtime.database.sessions.push_back(
            {user.user_id, std::string{device_id}, *token_hash, false, access_expires_at});
        append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.login", user.user_id,
                           std::string{device_id}, "accepted");
        log_diagnostic("login.accepted",
                       {
                           {"user_id",   user.user_id,           false},
                           {"device_id", std::string{device_id}, false}
        },
                       observability::LogEventSeverity::info);
        return make_operation_result(true, *token);
    }
    // NOLINTEND(bugprone-easily-swappable-parameters)

} // namespace

namespace
{

    // Identifies a particular *version* of a file on disk. The registration
    // token hash is cached because Argon2id on every registration would be a
    // self-inflicted DoS, but caching by path alone made the cache outlive the
    // secret it summarised: an operator who rotated the token kept serving the
    // old one until the next restart, which is precisely the failure that
    // credential rotation exists to prevent.
    //
    // Sub-second mtime and size are both included because a rotation is
    // typically a same-second rewrite, which an mtime-seconds check alone would
    // miss; device and inode catch an atomic replace-by-rename.
    struct RegistrationTokenFileIdentity final
    {
        std::uint64_t device{0U};
        std::uint64_t inode{0U};
        std::int64_t modified_seconds{0};
        std::int64_t modified_nanoseconds{0};
        std::uint64_t size{0U};

        [[nodiscard]] auto operator==(RegistrationTokenFileIdentity const&) const noexcept -> bool = default;
    };

    [[nodiscard]] auto registration_token_file_identity(std::string const& path)
        -> std::optional<RegistrationTokenFileIdentity>
    {
        auto const file = platform::open_secure_secret_file(path);
        struct ::stat info{};
        if (!file || ::fstat(file->get(), &info) != 0)
        {
            return std::nullopt;
        }
        return RegistrationTokenFileIdentity{
            static_cast<std::uint64_t>(info.st_dev), static_cast<std::uint64_t>(info.st_ino),
            static_cast<std::int64_t>(info.st_mtim.tv_sec), static_cast<std::int64_t>(info.st_mtim.tv_nsec),
            static_cast<std::uint64_t>(info.st_size)};
    }

    struct CachedRegistrationToken final
    {
        RegistrationTokenFileIdentity identity{};
        std::string hash{};
    };

} // namespace

// Load the registration token from disk, hash it with Argon2id, and cache the
// hash against the identity of the file version it was derived from.  The
// plaintext token is zeroised after hashing so it does not remain in server
// memory.  Exposed in AuthService.hpp so the registration-token validity
// endpoint compares via the hash rather than holding the plaintext token on the
// request path.
//
// A stat() per call is the price of honouring rotation; the Argon2id hash is
// what the cache is actually protecting.
[[nodiscard]] auto load_hashed_registration_token(config::RegistrationSecurityConfig const& registration)
    -> std::optional<std::string>
{
    if (registration.token_file.empty())
    {
        return std::nullopt;
    }

    // The cache and the report flag below are function-local statics read by every registration thread: every read
    // and write of either holds `mutex`.
    static auto mutex = std::mutex{};
    static auto cache = std::unordered_map<std::string, CachedRegistrationToken>{};
    // A configured token file that yields no hash refuses every registration with "registration token rejected",
    // which a client cannot tell from a wrong token. Say so once per outage, not once per request (the pattern of
    // crypto::cached_token_hmac_keys); a hash produced again re-arms it.
    static auto unusable_reported = false;

    auto const identity_before = registration_token_file_identity(registration.token_file);

    auto lock = std::lock_guard<std::mutex>{mutex};
    auto const it = cache.find(registration.token_file);
    if (it != cache.end() && identity_before.has_value() && it->second.identity == *identity_before)
    {
        return it->second.hash;
    }

    // Never the token, the path's contents or the hash: the event and the class of failure only.
    auto const report_unusable = [](std::string_view reason) {
        if (unusable_reported)
        {
            return;
        }
        unusable_reported = true;
        log_diagnostic("registration.token_file_unusable",
                       {
                           {"reason", std::string{reason}, false}
        },
                       observability::LogEventSeverity::warning);
    };

    auto secret = read_registration_token_file(registration.token_file);
    if (!secret.has_value())
    {
        report_unusable("token file unreadable, insecure, over 4096 bytes, or not lockable into memory");
        return std::nullopt;
    }

    auto token = secret->bytes();
    trim_line_ending(token);
    auto hash = auth::hash_registration_token(token);

    // The SecretBuffer destructor zeroises the plaintext token and releases the
    // mlock when `secret` goes out of scope.  We never keep the plaintext in an
    // unpinned std::string.

    if (!hash.has_value())
    {
        report_unusable("token empty or could not be hashed");
        return std::nullopt;
    }
    unusable_reported = false;

    // Only cache when the file did not change under us between the two stats.
    // Caching a hash against an identity it was not derived from would pin a
    // stale token permanently — worse than not caching at all.
    auto const identity_after = registration_token_file_identity(registration.token_file);
    if (identity_before.has_value() && identity_after.has_value() && *identity_before == *identity_after)
    {
        cache.insert_or_assign(registration.token_file, CachedRegistrationToken{*identity_after, *hash});
    }
    else
    {
        cache.erase(registration.token_file);
    }
    return hash;
}

namespace
{

    // The registration gates every password account passes (ADR-0783), in this order: the registration switch and
    // token requirement, the trust-and-safety registration policy for `client_key`, the registration token (Argon2id
    // inside an admission slot, runtime.mutex released), then make_user (user ID, password policy, reserved, exists,
    // hash, store). Shared by register_local_user and create_local_account.
    [[nodiscard]] auto register_password_account(HomeserverRuntime& runtime, std::string_view localpart,
                                                 std::string_view password, std::string_view registration_token,
                                                 std::string_view client_key) -> OperationResult;

} // namespace

auto register_local_user(HomeserverRuntime& runtime, std::string_view localpart, std::string_view password,
                         std::string_view registration_token) -> OperationResult
{
    // The registration policy has always been judged for the fixed address 127.0.0.1 on this path; kept so.
    return register_password_account(runtime, localpart, password, registration_token, "127.0.0.1");
}

auto create_local_account(HomeserverRuntime& runtime, AccountCreationRequest const& request) -> OperationResult
{
    // The username checks POST /register makes after user-interactive auth, in its order and with its answers.
    if (!auth::localpart_is_valid_new(request.localpart))
    {
        auto refused = make_operation_result(false, {}, "desired username is not valid", 400U);
        refused.errcode = "M_INVALID_USERNAME";
        return refused;
    }
    // The server's own localparts (the remote media cache owner) are never given to an account; answered as for a
    // name already in use (security audit run-1).
    if (auth::localpart_is_reserved(request.localpart))
    {
        auto refused = make_operation_result(false, {}, "desired username is already taken", 400U);
        refused.errcode = "M_USER_IN_USE";
        return refused;
    }
    // Spec (Application Service API): a user may not create an account inside a namespace an application service
    // holds exclusively, nor take an application service's sender.
    auto const& server_name = runtime.config.server().server_name;
    if (auto const desired_user_id = "@" + std::string{request.localpart} + ":" + server_name;
        runtime.appservices.user_namespace_exclusively_owned_by_other(desired_user_id, {}) ||
        runtime.appservices.is_sender_user_id(desired_user_id, server_name))
    {
        auto refused = make_operation_result(false, {}, "this username is reserved for a registered appservice", 400U);
        refused.errcode = "M_EXCLUSIVE";
        return refused;
    }
    return register_password_account(runtime, request.localpart, request.password, request.registration_token,
                                     request.client_key);
}

namespace
{

    auto register_password_account(HomeserverRuntime& runtime, std::string_view localpart, std::string_view password,
                                   std::string_view registration_token, std::string_view client_key) -> OperationResult
    {
        auto const user_id = user_id_from_localpart(runtime.config.server().server_name, localpart);
        auto const& registration = runtime.config.security().registration;
        auto const policy =
            auth::registration_policy({registration.enabled, registration.require_token, !registration_token.empty()});
        if (!policy.allowed)
        {
            auto const status = policy.reason == "registration token required" ? 403U : 400U;
            auto const reason = policy.reason == "registration disabled" ? "registration_disabled" : policy.reason;
            return make_operation_result(false, {}, reason, static_cast<std::uint16_t>(status));
        }

        auto const local_rule = find_policy_rule(runtime, "registration", user_id);
        auto const blocked_by_local_policy = local_rule.has_value() && local_rule->action != "allow";
        auto const decision = trust_safety::evaluate_registration_policy(
            {user_id, std::string{client_key}, runtime.config.security().registration.enabled, blocked_by_local_policy,
             resolve_policy_server_hook(runtime, trust_safety::PolicySurface::registration, user_id)});
        if (!decision.allowed)
        {
            return make_operation_result(false, {}, decision.reason.code, 403U);
        }

        if (registration.require_token)
        {
            // AUTH-4: registration-token verification is Argon2id and must respect
            // the same admission cap as /login. Shed load with 429 before doing any
            // hash work.
            auto const argon_slot = runtime.argon2id_admission->try_acquire();
            if (!argon_slot)
            {
                return argon2id_admission_refusal();
            }
            auto const expected_hash = load_hashed_registration_token(registration);
            auto const token_ok = [expected_hash = expected_hash.value_or(std::string{}), registration_token]() {
                // AUTH-4: registration-token verification is also Argon2id; release
                // the runtime mutex while it runs.
                auto const released = merovingian::homeserver::RuntimeLockRelease{};
                return !expected_hash.empty() && auth::registration_token_matches(expected_hash, registration_token);
            }();
            if (!token_ok)
            {
                return make_operation_result(false, {}, "registration token rejected", 403U);
            }
        }

        return make_user(runtime, localpart, password, false, "created");
    }

} // namespace

auto bootstrap_admin_user(HomeserverRuntime& runtime, std::string_view localpart, std::string_view password)
    -> OperationResult
{
    return make_user(runtime, localpart, password, true, "bootstrapped_admin");
}

// Application Service API (Matrix v1.19) §"Server admin style permissions":
// `POST /register` with `type: m.login.application_service` bypasses the
// ordinary registration flow entirely (no registration-token UIA, no
// trust-safety registration policy hook, no captcha) — "This involves
// bypassing the registration flows entirely." The caller (ClientServerRuntime.cpp)
// has already verified the presented as_token and that `localpart` falls
// within the appservice's namespace (or is its own sender_localpart) before
// calling this.
//
// Passwordless per spec ("have a 'passwordless' user"): the account is
// created with a freshly generated random password that is immediately
// discarded and never returned to the caller, so `m.login.password` can
// never succeed for it by chance — the appservice authenticates as this
// user exclusively via its as_token (masquerade) or m.login.application_service.
auto register_appservice_user(HomeserverRuntime& runtime, std::string_view localpart) -> OperationResult
{
    auto const user_id = user_id_from_localpart(runtime.config.server().server_name, localpart);
    if (find_user(runtime.database, user_id) != nullptr)
    {
        return make_operation_result(false, {}, "user already exists");
    }
    auto const random_password = crypto::secure_random_hex(32U);
    if (!random_password.has_value())
    {
        return make_operation_result(false, {}, "password hashing failed");
    }
    return make_user(runtime, localpart, *random_password, false, "created_by_appservice",
                     /*enforce_password_policy=*/false);
}

namespace
{

    // The password check of a login (ADR-0783), shared by POST /login (login_local_user) and the OAuth 2.0 login page
    // (verify_password_login). In this order, which must not change (src/auth/AGENTS.md):
    //  1. log login.started;
    //  2. the failed-login throttle, (account, source) and per account: a refusal is not a failure and costs no hash;
    //  3. an Argon2id admission slot: none free is `busy`, never a failed attempt;
    //  4. snapshot the stored hash, or the dummy hash for an unknown user, so the time does not reveal which accounts
    //     exist (the dummy's first use hashes, inside the slot: ADR-0246);
    //  5. release runtime.mutex around only the Argon2id verification;
    //  6. re-take it and re-validate: the user still exists and its stored hash is still the snapshot;
    //  7. on any failure count it against the claimed user ID (existing or not) and audit login.rejected; on success
    //     clear this source's failures only, never the per-account ceiling.
    // The account-state gate is not here: /login applies it in login_local_user_by_id after its device checks.
    [[nodiscard]] auto verify_login_credentials(HomeserverRuntime& runtime, PasswordLoginRequest const& request)
        -> PasswordLoginVerification
    {
        auto const user_id = request.user_id;
        auto const device_id = request.device_id;
        log_diagnostic("login.started",
                       {
                           {"user_id",   std::string{user_id},   false},
                           {"device_id", std::string{device_id}, false}
        });

        // #487, AUTH-2: failures are counted per (account, client source) and per
        // account. A refusal here is before the password is looked at, so it neither
        // counts as a failure nor costs any Argon2id work.
        if (auto const retry_after_ms = login_lockout_remaining_ms(runtime, user_id, request.client_source);
            retry_after_ms > 0U)
        {
            log_diagnostic_audit(runtime.database, "auth", "login.throttled",
                                 {
                                     {"user_id",        std::string{user_id},           false},
                                     {"device_id",      std::string{device_id},         false},
                                     {"retry_after_ms", std::to_string(retry_after_ms), false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.throttled", audit_claimed_user_id(user_id), audit_claimed_device_id(device_id),
                                 "429:too many failed login attempts");
            return {PasswordLoginVerification::Outcome::throttled,
                    {},
                    static_cast<std::uint32_t>(
                        std::min<std::uint64_t>(retry_after_ms, std::numeric_limits<std::uint32_t>::max()))};
        }

        // Snapshot the claimed identity and the hash to verify against. The user
        // pointer itself must not outlive the RuntimeLockRelease below: the vector
        // may be reallocated while runtime.mutex is dropped around Argon2id.
        auto const verified_user_id = std::string{user_id};
        // AUTH-4: bound concurrent Argon2id work before it can start. Shedding load
        // here returns 429/M_LIMIT_EXCEEDED and never counts as a failed login, so
        // an admission-saturated pile-on does not also exhaust the lockout budget.
        // Taken before the dummy hash below: its first use hashes, and that hash
        // must count against the cap too (ADR-0246).
        auto const argon_slot = runtime.argon2id_admission->try_acquire();
        if (!argon_slot)
        {
            return {PasswordLoginVerification::Outcome::busy, {}, argon2id_admission_retry_after_ms};
        }
        // An unknown user is verified against the dummy hash so the response time
        // does not reveal which accounts exist. The dummy is absent only if hashing
        // it failed at first use; there is then nothing to verify against and the
        // login is refused like any other bad credential.
        auto const password_hash = [&]() -> std::optional<std::string> {
            if (auto const* initial_user = find_user(runtime.database, verified_user_id); initial_user != nullptr)
            {
                return initial_user->password_hash;
            }
            if (auto const* dummy = dummy_password_hash(); dummy != nullptr)
            {
                return *dummy;
            }
            return std::nullopt;
        }();
        // AUTH-4: release the runtime mutex around Argon2id verification so a pile
        // of login attempts cannot serialise every other request. Snapshot the hash
        // by value first; then verify outside the lock.
        auto password_valid = false;
        {
            auto const released = merovingian::homeserver::RuntimeLockRelease{};
            password_valid = password_hash.has_value() && auth::password_matches(*password_hash, request.password);
        }
        // RuntimeLockRelease has re-acquired the lock. Re-find the user and insist
        // the stored password hash is still the one we just verified. A concurrent
        // password change (or account deletion) during Argon2id must not issue a
        // session against the old credentials.
        auto const* user = find_user(runtime.database, verified_user_id);
        if (user == nullptr || !password_valid || user->password_hash != *password_hash)
        {
            // Counted against the *claimed* user_id whether or not it exists, so the
            // lockout cannot be used to probe which accounts are real.
            record_failed_login(runtime, verified_user_id, request.client_source);
            auto const audit_reason = user == nullptr ? "unknown user" : "bad credentials";
            log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                                 {
                                     {"user_id",   std::string{user_id},   false},
                                     {"device_id", std::string{device_id}, false},
                                     {"status",    "403",                  false},
                                     {"reason",    audit_reason,           false}
            },
                                 observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                                 "login.rejected", audit_claimed_user_id(user_id), audit_claimed_device_id(device_id),
                                 std::string{"403:"} + audit_reason);
            return {PasswordLoginVerification::Outcome::invalid_login, {}, 0U};
        }
        // A correct password clears this source's failure history, so an interrupted
        // legitimate login attempt cannot accumulate toward a lockout. The
        // per-account ceiling is deliberately left alone.
        clear_failed_logins(runtime, user->user_id, request.client_source);
        return {PasswordLoginVerification::Outcome::verified, user->user_id, 0U};
    }

} // namespace

auto login_identifier_user_id(std::string_view server_name, std::string_view identifier) -> std::string
{
    if (identifier.starts_with("@"))
    {
        return std::string{identifier};
    }
    return "@" + std::string{identifier} + ":" + std::string{server_name};
}

auto verify_password_login(HomeserverRuntime& runtime, PasswordLoginRequest const& request) -> PasswordLoginVerification
{
    auto verified = verify_login_credentials(runtime, request);
    if (verified.outcome != PasswordLoginVerification::Outcome::verified)
    {
        return verified;
    }
    // The lock has been held since the re-validation inside verify_login_credentials, so the user is still there.
    if (auto const gate = account_sign_in_gate(runtime, verified.user_id, request.device_id);
        gate != PasswordLoginVerification::Outcome::verified)
    {
        return {gate, {}, 0U};
    }
    return verified;
}

auto account_sign_in_gate(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id)
    -> PasswordLoginVerification::Outcome
{
    auto const* user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return PasswordLoginVerification::Outcome::invalid_login;
    }
    if (auto const refusal = account_state_refusal(runtime, *user, device_id); refusal.has_value())
    {
        return refusal->deactivated ? PasswordLoginVerification::Outcome::account_deactivated
                                    : PasswordLoginVerification::Outcome::invalid_login;
    }
    return PasswordLoginVerification::Outcome::verified;
}

auto user_credential_stamp(HomeserverRuntime const& runtime, std::string_view user_id) -> std::optional<std::string>
{
    auto const* user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return std::nullopt;
    }
    // The stored hash carries its own random salt, so an unkeyed hash of it is as unguessable as an OAuth secret.
    return oauth_secret_hash(user->password_hash);
}

auto user_credential_stamp_matches(HomeserverRuntime const& runtime, std::string_view user_id, std::string_view stamp)
    -> bool
{
    if (stamp.empty())
    {
        return false;
    }
    auto const current = user_credential_stamp(runtime, user_id);
    return current.has_value() && crypto::constant_time_equal(*current, stamp);
}

// NOLINTBEGIN(bugprone-easily-swappable-parameters)
auto login_local_user(HomeserverRuntime& runtime, std::string_view user_id, std::string_view password,
                      std::string_view device_id, bool with_ttl, std::string_view client_source,
                      std::string_view display_name) -> OperationResult
{
    // The password check is shared with the OAuth 2.0 login page (verify_password_login, ADR-0783); the account-state
    // gate stays in login_local_user_by_id, after the device checks, where /login has always applied it.
    auto const verified = verify_login_credentials(runtime, {user_id, password, client_source, device_id});
    switch (verified.outcome)
    {
    case PasswordLoginVerification::Outcome::verified:
        return login_local_user_by_id(runtime, verified.user_id, device_id, with_ttl, display_name);
    case PasswordLoginVerification::Outcome::throttled: {
        auto throttled = make_operation_result(false, {}, "too many failed login attempts", 429U);
        // Carry the delay already computed so the caller can render the Matrix-standard M_LIMIT_EXCEEDED with
        // retry_after_ms rather than a 429 a compliant client cannot schedule a retry from.
        throttled.retry_after_ms = verified.retry_after_ms;
        return throttled;
    }
    case PasswordLoginVerification::Outcome::busy:
        return argon2id_admission_refusal();
    case PasswordLoginVerification::Outcome::invalid_login:
    case PasswordLoginVerification::Outcome::account_deactivated:
        break;
    }
    // Matrix spec §5.7.2: login failures must be 403 M_FORBIDDEN.
    return make_operation_result(false, {}, "invalid login", 403U);
}
// NOLINTEND(bugprone-easily-swappable-parameters)

// Grants a session for an already-authenticated `user_id`: device-id
// validation, the account lock/suspend gate, token issuance/persistence,
// and session bookkeeping. This is the second half of login_local_user
// (everything after its password check), factored out so the SSO
// login-token exchange (redeem_login_token has already established the
// caller's identity) can share it instead of duplicating the account-state
// gate and token-issuance plumbing. Neither caller re-checks a credential
// here -- this function trusts that `user_id` is already verified and only
// answers "should this account be allowed a new session, and if so, issue
// one."
// NOLINTBEGIN(bugprone-easily-swappable-parameters)
auto login_local_user_by_id(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id,
                            bool with_ttl, std::string_view display_name) -> OperationResult
{
    // The checks and the token are shared with the OAuth 2.0 grant (grant_oauth_session, ADR-0792).
    auto admitted = admit_device_login(runtime, user_id, device_id);
    if (auto* refusal = std::get_if<OperationResult>(&admitted); refusal != nullptr)
    {
        return std::move(*refusal);
    }
    auto* const user = std::get<DeviceLoginAdmission>(admitted).user;
    auto const owned_devices = std::get<DeviceLoginAdmission>(admitted).devices;

    auto minted = mint_login_token(runtime, user->user_id, device_id);
    if (auto* refusal = std::get_if<OperationResult>(&minted); refusal != nullptr)
    {
        return std::move(*refusal);
    }
    auto const token = std::optional<std::string>{std::get<MintedToken>(minted).token};
    auto const token_hash = std::optional<std::string>{std::get<MintedToken>(minted).hash};
    auto device = std::optional<database::PersistentDevice>{};
    if (!owned_devices.holds_device)
    {
        device = database::PersistentDevice{user->user_id, std::string{device_id}, std::string{display_name}};
    }
    // Only honour the configured TTL when the client opted into refresh tokens.
    // Spec §5.6.2: servers SHOULD NOT expire tokens without co-issuing a refresh token.
    auto const access_expires_at =
        token_expires_at(with_ttl ? runtime.config.security().access_token_lifetime_ms : 0LL);
    // Replaces the device's earlier credentials in the same transaction (F-08, ADR-0590); see complete_login.
    if (!database::store_device_and_access_token(
            runtime.database.persistent_store, std::move(device),
            {user->user_id, std::string{device_id}, *token_hash, false, access_expires_at}, true))
    {
        log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                             {
                                 {"user_id",   user->user_id,              false},
                                 {"device_id", std::string{device_id},     false},
                                 {"status",    "500",                      false},
                                 {"reason",    "login persistence failed", false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "login.rejected", user->user_id, std::string{device_id}, "500:login persistence failed");
        return make_operation_result(false, {}, "login persistence failed", 500U);
    }
    ++runtime.database.next_session_id;
    std::ignore = runtime.database.sessions.erase_device(user->user_id, device_id);
    runtime.database.sessions.push_back({user->user_id, std::string{device_id}, *token_hash, false, access_expires_at});
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.login", user->user_id,
                       std::string{device_id}, "accepted");
    log_diagnostic("login.accepted",
                   {
                       {"user_id",   user->user_id,          false},
                       {"device_id", std::string{device_id}, false}
    },
                   observability::LogEventSeverity::info);
    return make_operation_result(true, *token);
}
// NOLINTEND(bugprone-easily-swappable-parameters)

auto grant_oauth_session(HomeserverRuntime& runtime, OAuthGrantRequest const& request) -> SessionRefreshResult
{
    // The same checks and the same access token as a login (login_local_user_by_id); only the write differs.
    auto admitted = admit_device_login(runtime, request.user_id, request.device_id);
    if (auto const* refusal = std::get_if<OperationResult>(&admitted); refusal != nullptr)
    {
        return {false, refusal->status, {}, {}, request.user_id, request.device_id, refusal->reason};
    }
    auto* const user = std::get<DeviceLoginAdmission>(admitted).user;
    auto const holds_device = std::get<DeviceLoginAdmission>(admitted).devices.holds_device;
    auto minted = mint_login_token(runtime, user->user_id, request.device_id);
    if (auto const* refusal = std::get_if<OperationResult>(&minted); refusal != nullptr)
    {
        // A token the server could not make is its own failure, never the client's.
        return {false, 500U, {}, {}, request.user_id, request.device_id, refusal->reason};
    }
    auto const& access = std::get<MintedToken>(minted);
    auto const refresh_token = issue_token();
    auto const refresh_hash = refresh_token.has_value() ? issue_token_hash(runtime, *refresh_token) : std::nullopt;
    if (!refresh_hash.has_value())
    {
        return {false, 500U, {}, {}, request.user_id, request.device_id, "refresh token generation failed"};
    }

    auto device = std::optional<database::PersistentDevice>{};
    if (!holds_device)
    {
        device = database::PersistentDevice{user->user_id, request.device_id, request.display_name};
    }
    // The spec's MUST: an OAuth access token is short-lived, so it always has an expiry (ADR-0791).
    auto const access_expires_at =
        token_expires_at(oauth::access_token_lifetime_ms(runtime.config.security().access_token_lifetime_ms));
    auto const refresh_expires_at = token_expires_at(runtime.config.security().refresh_token_lifetime_ms);
    // ONE transaction (ADR-0792): the device, the deletion of its earlier credentials and OAuth session (a device the
    // user holds has its earlier tokens invalidated, as a login on it does, ADR-0590), the access and refresh rows and
    // the oauth_sessions row and the durable audit row (as auth.login is for a password login: actor the user, target
    // the client, reason the device). A failed commit leaves none of them.
    if (!database::store_oauth_grant(
            runtime.database.persistent_store, std::move(device),
            {user->user_id, request.device_id, access.hash, false, access_expires_at},
            {user->user_id, request.device_id, *refresh_hash, false, refresh_expires_at, {}, wall_clock_ms()},
            {user->user_id, request.device_id, request.client_id, request.scope, request.created_at_ms},
            local_audit_row(observability::AuditCategory::auth, "oauth.session.granted", user->user_id,
                            request.client_id, request.device_id)))
    {
        observability::log_diagnostic("oauth", "oauth.session.persistence_failed",
                                      {
                                          {"user_id",   user->user_id,     false},
                                          {"device_id", request.device_id, false},
                                          {"client_id", request.client_id, false}
        },
                                      observability::LogEventSeverity::warning);
        return {false, 500U, {}, {}, request.user_id, request.device_id, "session persistence failed"};
    }
    ++runtime.database.next_session_id;
    std::ignore = runtime.database.sessions.erase_device(user->user_id, request.device_id);
    runtime.database.sessions.push_back({user->user_id, request.device_id, access.hash, false, access_expires_at});
    remember_local_audit(runtime.database, observability::AuditCategory::auth, "oauth.session.granted", user->user_id,
                         request.client_id, request.device_id);
    observability::log_diagnostic("oauth", "oauth.session.granted",
                                  {
                                      {"user_id",   user->user_id,     false},
                                      {"device_id", request.device_id, false},
                                      {"client_id", request.client_id, false}
    },
                                  observability::LogEventSeverity::info);
    return {true, 200U, access.token, *refresh_token, user->user_id, request.device_id, {}};
}

// Application Service API (Matrix v1.19) §"Server admin style permissions":
// logs in as `user_id` WITHOUT a password check, for a `POST /login` call
// authenticated with an appservice's `as_token` and
// `type: m.login.application_service`. The caller (ClientServerRuntime.cpp) is
// responsible for verifying the as_token and that `user_id` falls within
// the appservice's namespace (or is its own sender_localpart) before
// calling this — the same division of responsibility as
// register_appservice_user below. Locked/suspended accounts are still
// rejected: masquerading does not bypass account-state moderation.
auto login_appservice_user(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id,
                           std::string_view display_name) -> OperationResult
{
    log_diagnostic("login.appservice.started",
                   {
                       {"user_id",   std::string{user_id},   false},
                       {"device_id", std::string{device_id}, false}
    });
    auto* user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        log_diagnostic_audit(runtime.database, "auth", "login.rejected",
                             {
                                 {"user_id",   std::string{user_id},   false},
                                 {"device_id", std::string{device_id}, false},
                                 {"status",    "403",                  false},
                                 {"reason",    "unknown user",         false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "login.rejected", std::string{user_id}, std::string{device_id}, "403:unknown user");
        return make_operation_result(false, {}, "invalid login", 403U);
    }
    return complete_login(runtime, *user, device_id, false, display_name);
}

auto issue_refresh_token_for_session(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id)
    -> OperationResult
{
    if (find_user(runtime.database, user_id) == nullptr || !auth::device_id_is_valid(device_id))
    {
        return make_operation_result(false, {}, "invalid refresh subject", 400U);
    }
    auto const refresh_token = issue_token();
    if (!refresh_token.has_value())
    {
        return make_operation_result(false, {}, "refresh token generation failed", 500U);
    }
    auto const refresh_hash = issue_token_hash(runtime, *refresh_token);
    if (!refresh_hash.has_value())
    {
        return make_operation_result(false, {}, "token key unavailable", 503U);
    }
    auto const refresh_expires_at = token_expires_at(runtime.config.security().refresh_token_lifetime_ms);
    if (!database::store_refresh_token(runtime.database.persistent_store, {std::string{user_id},
                                                                           std::string{device_id},
                                                                           *refresh_hash,
                                                                           false,
                                                                           refresh_expires_at,
                                                                           {},
                                                                           wall_clock_ms()}))
    {
        return make_operation_result(false, {}, "refresh token persistence failed", 500U);
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.issue", std::string{user_id},
                       std::string{device_id}, "issued");
    return make_operation_result(true, *refresh_token);
}

namespace
{

    // Whether the API presenting a refresh token of (`user_id`, `device_id`) may use it (ADR-0793): the legacy
    // POST /refresh (`oauth_client_id` nullopt) only for a device with no `oauth_sessions` row, the OAuth 2.0 token
    // endpoint only for a device whose row names the presented client. The two APIs never mix.
    [[nodiscard]] auto refresh_api_matches_device(HomeserverRuntime const& runtime, std::string_view user_id,
                                                  std::string_view device_id,
                                                  std::optional<std::string_view> oauth_client_id) -> bool
    {
        auto const* session = database::find_oauth_session(runtime.database.persistent_store, user_id, device_id);
        if (!oauth_client_id.has_value())
        {
            return session == nullptr;
        }
        return session != nullptr && session->client_id == *oauth_client_id;
    }

} // namespace

auto refresh_local_session(HomeserverRuntime& runtime, std::string_view refresh_token,
                           std::optional<std::string_view> oauth_client_id) -> SessionRefreshResult
{
    if (token_hmac_key_v4(runtime) == nullptr)
    {
        return {false, 503U, {}, {}, {}, {}, "token key unavailable"};
    }
    auto const refresh_hashes = lookup_token_hashes(runtime, refresh_token);
    if (refresh_hashes.empty())
    {
        return {false, 401U, {}, {}, {}, {}, "unauthenticated"};
    }

    auto const now = std::chrono::system_clock::now();
    // The table narrows by an index and confirms each candidate with constant_time_equal; the version check of
    // token_hash_matches is applied to the row it returns.
    auto const* refresh = runtime.database.persistent_store.refresh_tokens.find(refresh_hashes);
    if (refresh != nullptr && !matches_any_token_hash(refresh->token_hash, refresh_hashes))
    {
        refresh = nullptr;
    }
    if (refresh == nullptr || is_expired(refresh->expires_at, now))
    {
        return {false, 401U, {}, {}, {}, {}, "refresh token rejected"};
    }

    auto const user_id = refresh->user_id;
    auto const device_id = refresh->device_id;
    // Copied now: storing the new tokens below may reallocate the vector.
    auto const presented_hash = refresh->token_hash;
    auto const predecessor_hash = refresh->predecessor_hash;

    // ADR-0793: before anything is rotated or revoked, the token must belong to a device of the presenting API. A
    // legacy refresh token at the OAuth token endpoint, an OAuth one at POST /refresh, or another client's, is
    // answered as an unknown token and changes nothing: not even a retired token's reuse detection runs for it.
    if (!refresh_api_matches_device(runtime, user_id, device_id, oauth_client_id))
    {
        if (oauth_client_id.has_value())
        {
            observability::log_diagnostic("oauth", "oauth.refresh.refused",
                                          {
                                              {"user_id",   user_id,                       false},
                                              {"client_id", std::string{*oauth_client_id}, false},
                                              {"reason",    "not a session of the client", false}
            },
                                          observability::LogEventSeverity::warning);
        }
        return {false, 401U, {}, {}, {}, {}, "refresh token rejected"};
    }

    // ADR-0074 (Matrix v1.19 CS API, refresh tokens): "The homeserver SHOULD
    // consider that the session is compromised if an old, invalidated refresh
    // token is used, and SHOULD revoke the session." A refresh token is
    // invalidated once the pair minted from it has been used, by logout, or by
    // a password change, so presenting one ends the device's session.
    if (refresh->revoked)
    {
        // With the device's OAuth session row, in one transaction (ADR-0808).
        std::ignore = database::revoke_device_tokens(runtime.database.persistent_store, user_id, device_id);
        if (!device_tokens_are_revoked(runtime.database.persistent_store, user_id, device_id))
        {
            append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.reuse_detected",
                               user_id, device_id, "token revocation persistence failed");
            return {false, 500U, {}, {}, {}, {}, "token revocation persistence failed"};
        }
        for (auto& session : runtime.database.sessions)
        {
            if (session.user_id == user_id && session.device_id == device_id)
            {
                session.revoked = true;
            }
        }
        append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.reuse_detected", user_id,
                           device_id, "retired refresh token presented; session revoked");
        return {false, 401U, {}, {}, {}, {}, "refresh token rejected"};
    }
    auto const* refresh_user = find_user(runtime.database, user_id);
    if (refresh_user == nullptr || !auth::device_id_is_valid(device_id))
    {
        return {false, 401U, {}, {}, {}, {}, "refresh subject rejected"};
    }
    // A deactivated account must never mint a new credential, whatever state its
    // stored rows are in. Checking only that the user still exists made a single
    // failed revocation during deactivation directly exploitable; this is the
    // second, independent gate that makes that failure non-exploitable rather
    // than merely unlikely.
    if (refresh_user->deactivated)
    {
        return {false, 401U, {}, {}, {}, {}, "account deactivated"};
    }
    // Spec §Account locking: a locked account MUST receive 401 M_USER_LOCKED
    // with soft_logout on every Client-Server API except POST /logout and
    // POST /logout/all, and §Soft logout is explicit that such a client
    // "cannot obtain a new access token until the account has been unlocked".
    // The dispatcher's moderation gate authenticates with an access token, so
    // it never sees /refresh — without this check a locked account keeps
    // minting access tokens indefinitely and the lock is defeated everywhere.
    //
    // Suspension is deliberately not a refusal. The spec leaves a suspended
    // account's permitted actions to the implementation but SHOULD-lists
    // logging in, creating further sessions, and reading through /sync and
    // /messages; this server's own suspension allowlist already permits
    // POST /login, which mints unlimited fresh access tokens. Refusing a
    // rotation while permitting a fresh login would deny the reads the spec
    // asks servers to preserve and buy nothing.
    if (refresh_user->locked)
    {
        append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.rejected", user_id,
                           device_id, "account locked");
        return {false, 401U, {}, {}, {}, {}, "This account has been locked", "M_USER_LOCKED", true};
    }
    // A refresh token must name a device that still exists. The token lifecycle
    // binds every credential to a device row; a token that outlives its row can
    // only have got there through a failure (a partial deactivation, a
    // revocation race, a leak), and honouring it would resurrect a session for
    // a device the user believes is gone. Fail closed rather than recreate it.
    auto const device_exists = database::has_user_device(runtime.database.persistent_store, user_id, device_id);
    if (!device_exists)
    {
        append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.rejected", user_id,
                           device_id, "device no longer exists");
        return {false, 401U, {}, {}, {}, {}, "refresh device rejected"};
    }
    // Finish all fallible key work before any credential mutation.
    auto const access_token = issue_token();
    auto const new_refresh_token = issue_token();
    if (!access_token.has_value() || !new_refresh_token.has_value())
    {
        return {false, 500U, {}, {}, {}, {}, "token generation failed"};
    }
    auto const access_hash = issue_token_hash(runtime, *access_token);
    auto const new_refresh_hash = issue_token_hash(runtime, *new_refresh_token);
    if (!access_hash.has_value() || !new_refresh_hash.has_value())
    {
        return {false, 503U, {}, {}, {}, {}, "token key unavailable"};
    }

    // ADR-0074: "The old refresh token remains valid until the new access token
    // or refresh token is used, at which point the old refresh token is
    // revoked." So the presented token is not revoked here: the client may not
    // receive this response and must be able to retry. Instead:
    //   - using this token completes the rotation that minted it, so its own
    //     predecessor is revoked now;
    //   - a pair minted from this same token by an earlier request whose
    //     response was lost is superseded by the pair minted below.
    if (!predecessor_hash.empty())
    {
        std::ignore = database::revoke_refresh_token(runtime.database.persistent_store, predecessor_hash);
        if (!refresh_token_is_revoked(runtime.database.persistent_store, predecessor_hash))
        {
            return {false, 500U, {}, {}, {}, {}, "token revocation persistence failed"};
        }
    }
    std::ignore = database::revoke_refresh_tokens_with_predecessor(runtime.database.persistent_store, presented_hash);
    if (!refresh_tokens_with_predecessor_are_revoked(runtime.database.persistent_store, presented_hash))
    {
        return {false, 500U, {}, {}, {}, {}, "token revocation persistence failed"};
    }
    // The device's earlier access tokens and sessions go with the rotation (the spec leaves this to the server);
    // that includes a lost earlier pair's token. They are deleted in the transaction below, not left revoked for
    // the sweep (F-08, ADR-0590). A revoked access token is answered like an absent one, and no reader looks at a
    // revoked access row, so deleting changes no answer.
    //
    // History kept for reuse detection is bounded: a device holds at most `max_retired_refresh_tokens_per_device`
    // retired refresh rows, and the oldest are deleted past that. An unrevoked row is never named. This runs after the
    // revocations above, so the rows they just retired are counted.
    auto const evicted_refresh_hashes = runtime.database.persistent_store.refresh_tokens.oldest_retired_beyond(
        user_id, device_id, max_retired_refresh_tokens_per_device);

    // An OAuth access token always expires (ADR-0791); a legacy one keeps the configured lifetime, 0 meaning none.
    auto const configured_access_lifetime_ms = runtime.config.security().access_token_lifetime_ms;
    auto const new_access_expires_at =
        token_expires_at(oauth_client_id.has_value() ? oauth::access_token_lifetime_ms(configured_access_lifetime_ms)
                                                     : configured_access_lifetime_ms);
    auto const new_refresh_expires_at = token_expires_at(runtime.config.security().refresh_token_lifetime_ms);
    if (!database::rotate_device_credentials(
            runtime.database.persistent_store,
            {user_id, device_id, *access_hash, false, new_access_expires_at, presented_hash},
            {user_id, device_id, *new_refresh_hash, false, new_refresh_expires_at, presented_hash, wall_clock_ms()},
            evicted_refresh_hashes))
    {
        return {false, 500U, {}, {}, {}, {}, "refreshed token persistence failed"};
    }

    ++runtime.database.next_session_id;
    std::ignore = runtime.database.sessions.erase_device(user_id, device_id);
    runtime.database.sessions.push_back(
        {user_id, device_id, *access_hash, false, new_access_expires_at, presented_hash});
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh", user_id, device_id,
                       "rotated");
    return {true, 200U, *access_token, *new_refresh_token, user_id, device_id, {}};
}

auto asserted_user_is_active(HomeserverRuntime const& runtime, std::string_view user_id) -> bool
{
    auto const* user = find_user(runtime.database, user_id);
    return user != nullptr && !user->deactivated;
}

namespace
{
    // Everything an asserted identity must still satisfy at the point it is
    // used: the appservice is still registered, the user is in its namespace
    // and not exclusively reserved by another service (AUTH-7), and the user
    // is a registered, active account (AUTH-12).
    [[nodiscard]] auto masquerade_identity_is_valid(HomeserverRuntime const& runtime,
                                                    appservice::MasqueradeIdentity const& identity) -> bool
    {
        auto const* registration = runtime.appservices.find_by_id(identity.appservice_id);
        if (registration == nullptr ||
            !appservice::appservice_owns_user(*registration, runtime.config.server().server_name, identity.user_id))
        {
            return false;
        }
        if (runtime.appservices.user_namespace_exclusively_owned_by_other(identity.user_id, registration->id))
        {
            return false;
        }
        return asserted_user_is_active(runtime, identity.user_id);
    }
} // namespace

auto authenticated_user(HomeserverRuntime& runtime, std::string_view access_token) -> std::optional<std::string>
{
    // Application Service API (Matrix v1.19) identity-assertion masquerade.
    // ClientServerRuntime.cpp's dispatch entry point synthesizes this internal
    // token shape exactly once per request, only after verifying the
    // presented as_token via constant-time comparison against the registry
    // and validating the asserted user_id against the appservice's
    // namespaces — see appservice/MasqueradeToken.hpp's doc comment for why
    // a raw externally-supplied token in this shape can never reach here.
    // Re-validated here anyway (appservice still registered, user_id still
    // within its namespace) as defense in depth against a stale token
    // surviving a config reload that removed/changed the appservice.
    if (auto const identity = appservice::decode_masquerade_token(access_token); identity.has_value())
    {
        if (!masquerade_identity_is_valid(runtime, *identity))
        {
            return std::nullopt;
        }
        return identity->user_id;
    }

    // An absent token is refused before any hash is attempted, so the audit
    // trail says what happened: no token was presented. lookup_token_hashes
    // also refuses an empty token, and reporting that as a hashing failure
    // sent operators looking for a key problem that did not exist.
    auto const token_hashes =
        access_token.empty() ? std::vector<std::string>{} : lookup_token_hashes(runtime, access_token);
    if (token_hashes.empty())
    {
        // Security: never pass the raw bearer token to the audit log.
        // With no token, or no hash of it, there is no identity to report — use "<unknown>".
        auto const rejection_reason =
            access_token.empty() ? std::string{"missing token"} : std::string{"token hashing failed"};
        log_diagnostic_audit(runtime.database, "auth", "access_token.rejected",
                             {
                                 {"reason", rejection_reason, false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "access_token.rejected", "<unknown>", "<unknown>", rejection_reason);
        return std::nullopt;
    }
    auto const now = std::chrono::system_clock::now();
    auto const* session = find_session(runtime.database, token_hashes, now);
    if (session == nullptr)
    {
        // Security: no live session for this token hash — report without leaking the raw token.
        // Distinguish an expired (but otherwise valid) token from a genuinely unknown one so
        // the audit log is actionable for #275 server-side token expiry.
        auto const rejection_reason = session_expired_for_token(runtime.database, token_hashes, now)
                                          ? std::string{"token expired"}
                                          : std::string{"session not found"};
        log_diagnostic_audit(runtime.database, "auth", "access_token.rejected",
                             {
                                 {"reason", rejection_reason, false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "access_token.rejected", "<unknown>", "<unknown>", rejection_reason);
        return std::nullopt;
    }
    // If the session still uses a v3 hash, opportunistically rehash to the
    // master-key-derived v4 hash on successful use. Post-#322 the v3 key is
    // itself master-key-derived (no longer the Ed25519 seed); legacy seed-derived
    // v3 hashes fail closed earlier and force a re-login. This path migrates any
    // remaining v3 sessions (e.g. v3 hashes created under the new key) to v4.
    upgrade_v3_access_token_to_v4(runtime, access_token, session->access_token_hash);
    auto const* const session_user = find_user(runtime.database, session->user_id);
    if (session_user == nullptr)
    {
        // Security: session exists but the owning user record is gone — use the
        // user_id from the session record, not the raw bearer token.
        log_diagnostic_audit(runtime.database, "auth", "access_token.rejected",
                             {
                                 {"reason", "user not found", false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "access_token.rejected", session->user_id, session->user_id, "user not found");
        return std::nullopt;
    }
    // ADR-0626: deactivation revokes the account's credentials after it sets the flag, and a revocation that failed
    // leaves a live session until the retry. The flag alone closes the gate, as it closes login and refresh.
    if (session_user->deactivated)
    {
        log_diagnostic_audit(runtime.database, "auth", "access_token.rejected",
                             {
                                 {"reason", "account deactivated", false}
        },
                             observability::LogEventSeverity::warning, observability::AuditCategory::auth,
                             "access_token.rejected", session->user_id, session->user_id, "account deactivated");
        return std::nullopt;
    }
    // ADR-0074: the first use of an access token minted by POST /refresh
    // completes that rotation, so the refresh token it replaced is revoked
    // ("The old refresh token remains valid until the new access token or
    // refresh token is used"). Every authenticated route passes through here.
    if (!session->predecessor_refresh_hash.empty())
    {
        auto const hash = session->access_token_hash;
        std::ignore =
            database::revoke_refresh_token(runtime.database.persistent_store, session->predecessor_refresh_hash);
        // DB-5: do not clear the predecessor marker if the revocation did not
        // actually persist. Leaving it set means the next authenticated use will
        // retry the idempotent revocation; clearing it would silently leave the
        // old refresh token valid.
        if (refresh_token_is_revoked(runtime.database.persistent_store, session->predecessor_refresh_hash))
        {
            for (auto& live : runtime.database.sessions)
            {
                if (live.access_token_hash == hash)
                {
                    live.predecessor_refresh_hash.clear();
                }
            }
        }
        else
        {
            append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.refresh.predecessor_revoke",
                               session->user_id, session->device_id, "failed to persist predecessor revocation");
        }
    }
    log_diagnostic("access_token.accepted",
                   {
                       {"user_id",   session->user_id,   false},
                       {"device_id", session->device_id, false}
    });
    return session->user_id;
}

auto authenticated_session(HomeserverRuntime const& runtime, std::string_view access_token)
    -> std::optional<LocalSession>
{
    // See authenticated_user() above for why this branch is safe.
    if (auto const identity = appservice::decode_masquerade_token(access_token); identity.has_value())
    {
        if (!masquerade_identity_is_valid(runtime, *identity))
        {
            return std::nullopt;
        }
        // No DB-backed access-token hash exists for a masquerade identity —
        // it is not a real session row. access_token_hash is left empty;
        // callers of authenticated_session must not treat it as a lookup
        // key back into the session store.
        return LocalSession{identity->user_id, identity->device_id, {}, false, std::nullopt};
    }

    auto const token_hashes = lookup_token_hashes(runtime, access_token);
    if (token_hashes.empty())
    {
        return std::nullopt;
    }
    auto const* session = find_session(runtime.database, token_hashes, std::chrono::system_clock::now());
    if (session == nullptr)
    {
        return std::nullopt;
    }
    // ADR-0626: a deactivated account has no session, whether or not its revocation finished.
    auto const* const session_user = find_user(runtime.database, session->user_id);
    if (session_user == nullptr || session_user->deactivated)
    {
        return std::nullopt;
    }
    return *session;
}

auto authenticated_admin_user(HomeserverRuntime const& runtime, std::string_view access_token)
    -> std::optional<std::string>
{
    // `authenticated_user` is non-const because the audit-routing helper
    // (0.5.0) writes a row to audit_log on token rejection. The admin
    // path holds the runtime mutex; the const cast is safe because
    // `audit_log` is an append-only log that does not race with the
    // admin lookup.
    auto const user_id = authenticated_user(const_cast<HomeserverRuntime&>(runtime), access_token);
    auto const* user = user_id.has_value() ? find_user(runtime.database, *user_id) : nullptr;
    // ADR-0611: an application service asserting a user never holds that user's administrator authority. A locked or
    // suspended administrator holds none either, as `require_admin_identity` judges (G3, ADR-0887): a step-up taken
    // before the account was locked does not outlive the lock.
    if (user == nullptr || !user->admin || user->locked || user->suspended ||
        appservice::decode_masquerade_token(access_token).has_value())
    {
        return std::nullopt;
    }
    // G3 (ADR-0887): administrator authority needs a live step-up of this session.
    if (!admin_session_is_stepped_up(runtime, access_token, user->user_id))
    {
        return std::nullopt;
    }
    return user->user_id;
}

auto require_admin(HomeserverRuntime& runtime, std::string_view access_token) -> AdminAuthResult
{
    auto admin = require_admin_identity(runtime, access_token);
    // G3 (ADR-0887): the token alone is not enough; the session must have stepped up with the second factor.
    if (admin.user_id.has_value() && !admin_session_is_stepped_up(runtime, access_token, *admin.user_id))
    {
        return {std::nullopt, AdminAuthResult::Denial::second_factor_required};
    }
    return admin;
}

auto require_admin_identity(HomeserverRuntime& runtime, std::string_view access_token) -> AdminAuthResult
{
    // Two-step gate so /_merovingian/admin/* routes return 401 for a
    // missing/expired/unknown token and 403 for a valid token whose user is
    // not an admin — matching the /_matrix/client/v3/admin/* convention.
    // authenticated_user already emits the access_token.rejected audit event
    // for the missing-token case, so no duplicate logging here.
    auto const user_id = authenticated_user(runtime, access_token);
    if (!user_id.has_value())
    {
        return {std::nullopt, AdminAuthResult::Denial::missing_token};
    }
    // ADR-0611: an application service asserting a user never holds that user's administrator authority.
    if (appservice::decode_masquerade_token(access_token).has_value())
    {
        return {std::nullopt, AdminAuthResult::Denial::not_admin};
    }
    auto const* user = find_user(runtime.database, *user_id);
    // The dispatcher sends operator routes here before its general user-token
    // gate, so a locked or suspended account's standing is judged here or nowhere.
    if (user == nullptr || !user->admin || user->locked || user->suspended)
    {
        return {std::nullopt, AdminAuthResult::Denial::not_admin};
    }
    return {user->user_id, AdminAuthResult::Denial::none};
}

auto logout_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult
{
    auto const token_hashes = lookup_token_hashes(runtime, access_token);
    if (token_hashes.empty())
    {
        return make_operation_result(false, {}, "unauthenticated");
    }
    auto user_id = std::string{};
    auto device_id = std::string{};
    auto persisted_hash = std::string{};
    auto revoked_any = false;

    // F-67: find the session but do not mark it revoked yet. Marking it before the persists below
    // closed the retry gate on a failure: the client's retry then found no live session and was
    // answered unauthenticated, while the refresh token the failure left unrevoked could still mint.
    // The sessions are marked once every persist has succeeded.
    for (auto const& session : runtime.database.sessions)
    {
        if (matches_any_token_hash(session.access_token_hash, token_hashes) && !session.revoked)
        {
            if (user_id.empty())
            {
                user_id = session.user_id;
                device_id = session.device_id;
                persisted_hash = session.access_token_hash;
            }
            revoked_any = true;
        }
    }
    if (!revoked_any)
    {
        return make_operation_result(false, {}, "unauthenticated");
    }
    // Shared with OAuth 2.0 revocation, which ends a session exactly as logout does (ADR-0795).
    return end_device_session(runtime, user_id, device_id, persisted_hash, "auth.logout");
}

auto end_device_session(HomeserverRuntime& runtime, std::string_view user_id_view, std::string_view device_id_view,
                        std::string_view persisted_hash, std::string_view audit_event) -> OperationResult
{
    auto const user_id = std::string{user_id_view};
    auto const device_id = std::string{device_id_view};
    // P13 (ADR-0491): the presented token, the device's refresh tokens and the device's access tokens are
    // revoked in one transaction; the checks below confirm the store agrees before anything is marked.
    std::ignore =
        database::revoke_device_credentials(runtime.database.persistent_store, persisted_hash, user_id, device_id);
    if (!access_token_is_revoked(runtime.database.persistent_store, persisted_hash))
    {
        return make_operation_result(false, {}, "token revocation persistence failed", 500U);
    }
    // M-04: revoke the device's refresh token too. Revoking only the access
    // token left the paired refresh token valid, and refresh_local_session()
    // admits any refresh row that is merely unrevoked — so a logged-out client
    // (or anyone holding a stolen refresh token) could mint a fresh access token
    // immediately after logout, making logout cosmetic. logout_all, device
    // deletion, and password change all already revoke refresh tokens; this was
    // the one path that did not.
    //
    // Spec: docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3logout
    // — the device's access token and refresh token are both invalidated.
    if (!device_refresh_tokens_are_revoked(runtime.database.persistent_store, user_id, device_id))
    {
        return make_operation_result(false, {}, "token revocation persistence failed", 500U);
    }
    // The device is deleted next, and deleting a device "invalidates any access token associated
    // with it" (DELETE /devices/{deviceId}): another login under the same device ID holds a token of
    // its own, which must not outlive the device. The transaction above revoked those too.
    if (!device_tokens_are_revoked(runtime.database.persistent_store, user_id, device_id))
    {
        return make_operation_result(false, {}, "token revocation persistence failed", 500U);
    }
    // The presented token is one of the device's, so marking the device's sessions marks it too.
    for (auto& session : runtime.database.sessions)
    {
        if (session.user_id == user_id && session.device_id == device_id)
        {
            session.revoked = true;
        }
    }
    // Spec (POST /logout): "The device associated with the access token is also deleted." The
    // tokens are already revoked, so a failure here leaves a listed device nobody can use; it is
    // retried by nothing, so it is logged rather than turned into a failed logout.
    if (!database::delete_device(runtime.database.persistent_store, user_id, device_id))
    {
        log_diagnostic("logout.device_not_deleted",
                       {
                           {"user_id",   user_id,   false},
                           {"device_id", device_id, false}
        },
                       observability::LogEventSeverity::warning);
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, audit_event, user_id, device_id,
                       "revoked");
    log_diagnostic("logout.accepted",
                   {
                       {"user_id",   user_id,   false},
                       {"device_id", device_id, false}
    },
                   observability::LogEventSeverity::info);
    return make_operation_result(true, user_id);
}

auto revocable_session_of_token(HomeserverRuntime const& runtime, std::string_view token) -> std::optional<LocalSession>
{
    // Hashed the same way whatever the token turns out to be, and looked up as both kinds, so the work does not depend
    // on which kind it is or whether it is held. lookup_token_hashes refuses an empty token.
    auto const token_hashes = lookup_token_hashes(runtime, token);
    if (token_hashes.empty())
    {
        return std::nullopt;
    }
    auto const now = std::chrono::system_clock::now();
    auto const* session = find_session(runtime.database, token_hashes, now);
    auto const* refresh = runtime.database.persistent_store.refresh_tokens.find(token_hashes);
    if (session != nullptr)
    {
        return *session;
    }
    if (refresh != nullptr && matches_any_token_hash(refresh->token_hash, token_hashes) && !refresh->revoked &&
        !is_expired(refresh->expires_at, now))
    {
        return LocalSession{refresh->user_id, refresh->device_id, {}, false, std::nullopt};
    }
    return std::nullopt;
}

auto logout_all_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult
{
    auto const session = authenticated_session(runtime, access_token);
    if (!session.has_value())
    {
        return make_operation_result(false, {}, "unauthenticated", 401U);
    }
    // With the user's OAuth session rows, in one transaction (ADR-0808).
    std::ignore = database::revoke_user_credentials(runtime.database.persistent_store, session->user_id, std::nullopt);
    if (!user_tokens_are_revoked(runtime.database.persistent_store, session->user_id))
    {
        return make_operation_result(false, {}, "session revocation persistence failed", 500U);
    }
    // F-77: the user's OpenID tokens are credentials derived from the sessions just revoked.
    if (!database::revoke_openid_tokens_for_user(runtime.database.persistent_store, session->user_id))
    {
        return make_operation_result(false, {}, "openid token revocation persistence failed", 500U);
    }
    for (auto& candidate : runtime.database.sessions)
    {
        if (candidate.user_id == session->user_id)
        {
            candidate.revoked = true;
        }
    }
    // Spec (POST /logout/all): "All devices for the user are also deleted." Taken as a copy: the
    // store erases from its own list as each device goes.
    auto devices_to_delete = std::vector<std::string>{};
    for (auto const& device : runtime.database.persistent_store.devices)
    {
        if (device.user_id == session->user_id)
        {
            devices_to_delete.push_back(device.device_id);
        }
    }
    for (auto const& device_id : devices_to_delete)
    {
        if (!database::delete_device(runtime.database.persistent_store, session->user_id, device_id))
        {
            log_diagnostic("logout_all.device_not_deleted",
                           {
                               {"user_id",   session->user_id, false},
                               {"device_id", device_id,        false}
            },
                           observability::LogEventSeverity::warning);
        }
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.logout_all", session->user_id,
                       session->device_id, "revoked");
    log_diagnostic("logout_all.accepted",
                   {
                       {"user_id",   session->user_id,   false},
                       {"device_id", session->device_id, false}
    },
                   observability::LogEventSeverity::info);
    return make_operation_result(true, session->user_id);
}

namespace
{

    // Deletes pushers of `user_id`, forgetting each one's email-digest entry and dropping its queued
    // retries. With `kept_device_id`, only the pushers that a device other than it set go: a password
    // change that revokes those devices' tokens ends their notifications with them (Complement
    // TestChangePasswordPushers; the spec says nothing of pushers), and a pusher with no recorded
    // device is kept. With none, every pusher goes: a deactivated account keeps no pusher, because
    // nobody can sign in to remove one (the rule EmailPush.cpp applies to email pushers). Returns
    // false when one could not be deleted. Call under runtime.mutex.
    [[nodiscard]] auto delete_pushers_of_user(HomeserverRuntime& runtime, std::string_view user_id,
                                              std::optional<std::string_view> kept_device_id) -> bool
    {
        auto& store = runtime.database.persistent_store;
        auto all_deleted = true;
        // A copy: delete_pusher erases from the store's mirror.
        for (auto const& pusher : database::list_pushers_for_user(store, user_id))
        {
            if (kept_device_id.has_value() && (pusher.device_id.empty() || pusher.device_id == *kept_device_id))
            {
                continue;
            }
            if (!database::delete_pusher(store, user_id, pusher.app_id, pusher.pushkey))
            {
                all_deleted = false;
                continue;
            }
            if (runtime.email_digest_queue_ != nullptr)
            {
                runtime.email_digest_queue_->forget(push::EmailDigestKey{std::string{user_id}, pusher.pushkey});
            }
            if (runtime.push_retry_queue_ != nullptr)
            {
                std::ignore = runtime.push_retry_queue_->drop_pusher(user_id, pusher.app_id, pusher.pushkey);
            }
        }
        return all_deleted;
    }

    // Ends what the account pages hold for `user_id`: every signed-in page session and any cross-signing reset
    // approval (ADR-0796, ADR-0797, ADR-0798). Run by every password change, reset and deactivation, so a browser left
    // signed in to the pages, or an approval granted before, does not outlive the credential that opened it.
    auto end_account_page_access(HomeserverRuntime& runtime, std::string_view user_id) -> void
    {
        std::ignore = runtime.account_sessions.end_user(user_id);
        runtime.cross_signing_reset_approvals.withdraw(user_id);
    }

} // namespace

// Permanently deactivates `user_id`: the one deactivation, run for the account's owner after UIA (spec:
// POST /_matrix/client/v3/account/deactivate, through deactivate_local_user) and for an administrator
// (POST /_merovingian/admin/accounts/{userId}, ADR-0506). The caller has already proven who may do it.
// Repeating it on a deactivated account runs every step again, which is how a deactivation that failed
// part way is completed. Irreversible by design.
//
// The localpart is never reissued: the users row is retained with
// deactivated = true, so make_user's existing duplicate check keeps rejecting
// a re-registration of the same user_id.
auto deactivate_user_account(HomeserverRuntime& runtime, std::string_view user_id, DeactivationAudit const& audit)
    -> OperationResult
{
    auto* user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return make_operation_result(false, {}, "unknown user", 404U);
    }
    // ADR-0629: the flag and its audit row commit together, so the row exists exactly when the account is closed, and
    // before any revocation that may fail. A repeat on an account already closed (how a half-finished deactivation is
    // completed) writes the flag again and no second row.
    auto const first_deactivation = !user->deactivated;
    auto const flag_persisted =
        first_deactivation ? database::commit_user_deactivation_with_audit(
                                 runtime.database.persistent_store, user_id,
                                 local_audit_row(observability::AuditCategory::auth, "auth.account_deactivated",
                                                 audit.actor, audit.target, audit.reason))
                           : database::set_user_deactivated(runtime.database.persistent_store, user_id);
    if (!flag_persisted)
    {
        return make_operation_result(false, {}, "deactivation persistence failed", 500U);
    }
    user->deactivated = true;
    if (first_deactivation)
    {
        remember_local_audit(runtime.database, observability::AuditCategory::auth, "auth.account_deactivated",
                             audit.actor, audit.target, audit.reason);
    }
    end_account_page_access(runtime, user_id);

    // Every credential dies with the account, including the caller's own -- unlike
    // a password change, there is no session to preserve.
    //
    // These results are checked, not discarded. A failed refresh-token update is
    // immediately exploitable: refresh_local_session accepts any unrevoked row,
    // so a held refresh token could still mint fresh access and refresh tokens
    // for an account the endpoint had just reported closed. A failed access-token
    // update restores the token on the next restart, when the persistent rows are
    // rehydrated over the in-memory revocations below. Reporting 200 while either
    // is true tells the user their account is closed when it is not.
    //
    // revoke_*_for_user return the number of rows changed, so zero is the normal
    // answer for an account with no tokens of that kind and is not a failure.
    // What must not pass is a persistence failure, which store_* surfaces by
    // leaving the row unchanged; both calls are re-checked below against the
    // store to make the outcome, not the return count, the thing that decides.
    // With the user's OAuth session rows, in one transaction (ADR-0808).
    std::ignore = database::revoke_user_credentials(runtime.database.persistent_store, user_id, std::nullopt);
    if (!user_tokens_are_revoked(runtime.database.persistent_store, user_id))
    {
        return make_operation_result(false, {}, "token revocation failed during deactivation", 500U);
    }
    // F-77: OpenID tokens are credentials of the account too, kept in a table of their own (ADR-0031).
    if (!database::revoke_openid_tokens_for_user(runtime.database.persistent_store, user_id))
    {
        return make_operation_result(false, {}, "openid token revocation failed during deactivation", 500U);
    }
    for (auto& candidate : runtime.database.sessions)
    {
        if (candidate.user_id == user_id)
        {
            candidate.revoked = true;
        }
    }
    // Every pusher goes too, with its queued retries: nobody can sign in to remove one, and a pusher
    // that an earlier compromised session registered would keep receiving the account's room
    // messages. Delivery also refuses a deactivated recipient, so a pusher that could not be deleted
    // sends nothing.
    if (!delete_pushers_of_user(runtime, user_id, std::nullopt))
    {
        log_diagnostic("account.deactivated.pusher_removal_failed",
                       {
                           {"user_id", std::string{user_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // Every delayed event of the account, scheduled and finalised, goes too (MSC4140, ADR-0824): a deactivated
    // account sends nothing. A failure is logged and deactivation goes on, because the send-time account check of
    // the delayed-events job refuses a deactivated sender (ADR-0825).
    if (!database::delete_delayed_events_of_user(runtime.database.persistent_store, user_id))
    {
        log_diagnostic("account.deactivated.delayed_events_removal_failed",
                       {
                           {"user_id", std::string{user_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // Every LiveKit delegation of the account goes too (MSC4195, ADR-0832): a deactivated account keeps no delayed
    // leave alive. A failure is logged and deactivation goes on.
    if (!database::delete_livekit_delegations_of_user(runtime.database.persistent_store, user_id))
    {
        log_diagnostic("account.deactivated.livekit_delegations_removal_failed",
                       {
                           {"user_id", std::string{user_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // Every sticky event the account sent stops being sticky with it (MSC4354, ADR-0854). A failure is logged and
    // deactivation goes on.
    if (!database::delete_sticky_events_of_user(runtime.database.persistent_store, user_id))
    {
        log_diagnostic("account.deactivated.sticky_events_removal_failed",
                       {
                           {"user_id", std::string{user_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // An administrator's TOTP secret goes too (G3, ADR-0887): a deactivated account holds no authority, and a later
    // account of the same name must enrol its own. The first deactivation deletes it in its own transaction
    // (`commit_user_deactivation_with_audit`); this delete covers an account deactivated before that, and runs on
    // every repeat. A failure is logged and deactivation goes on: the deactivated account cannot authenticate, so the
    // secret alone grants nothing.
    if (!database::delete_admin_totp_secret(runtime.database.persistent_store, user_id))
    {
        log_diagnostic("account.deactivated.admin_totp_removal_failed",
                       {
                           {"user_id", std::string{user_id}, false}
        },
                       observability::LogEventSeverity::warning);
    }
    // The password hash is replaced with a value no password can produce, so a
    // credential leak predating deactivation cannot be replayed even if a future
    // change were to soften the login gate.
    // The in-memory hash follows the stored one only when the write took, so the two never disagree;
    // the deactivated flag, already durable, is what closes the login gate either way.
    if (database::update_user_password(runtime.database.persistent_store, user_id, "!deactivated"))
    {
        user->password_hash = "!deactivated";
    }

    log_diagnostic("account.deactivated",
                   {
                       {"user_id", std::string{user_id}, false},
                       {"actor",   audit.actor,          false}
    },
                   observability::LogEventSeverity::info);
    return make_operation_result(true, std::string{user_id});
}

auto deactivate_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult
{
    auto const session = authenticated_session(runtime, access_token);
    if (!session.has_value())
    {
        return make_operation_result(false, {}, "unauthenticated", 401U);
    }
    return deactivate_user_account(runtime, session->user_id, {session->user_id, session->device_id, "deactivated"});
}

auto set_local_user_moderation(HomeserverRuntime& runtime, std::string_view admin_id, std::string_view user_id,
                               bool suspended, bool locked, std::string_view audit_event, std::string_view reason_code)
    -> OperationResult
{
    // Persist first. set_user_account_state changes its own mirror only after the write took, and the
    // LocalUser copy is changed only after that, so a failed write leaves both copies as they were.
    // ADR-0629: the state change and its audit row are one transaction.
    if (!database::commit_user_account_state_with_audit(
            runtime.database.persistent_store, user_id, suspended, locked,
            local_audit_row(observability::AuditCategory::admin, audit_event, admin_id, user_id, reason_code)))
    {
        return make_operation_result(false, {}, "failed to persist account state", 500U);
    }
    auto* const user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return make_operation_result(false, {}, "unknown user", 404U);
    }
    user->suspended = suspended;
    user->locked = locked;
    remember_local_audit(runtime.database, observability::AuditCategory::admin, audit_event, admin_id, user_id,
                         reason_code);
    return make_operation_result(true, std::string{user_id});
}

auto local_account_summary(HomeserverRuntime const& runtime, std::string_view user_id) -> std::optional<AccountSummary>
{
    auto const* const user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return std::nullopt;
    }
    auto const& devices = runtime.database.persistent_store.devices;
    return AccountSummary{
        user->deactivated, user->locked, user->suspended, user->admin,
        static_cast<std::size_t>(std::ranges::count(devices, user_id, &database::PersistentDevice::user_id))};
}

auto delete_local_device(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id)
    -> OperationResult
{
    if (!auth::user_id_is_valid(user_id) || !auth::device_id_is_valid(device_id))
    {
        return make_operation_result(false, {}, "invalid device", 400U);
    }
    // F-67: the same order as logout_all_local_user. The device row is deleted last, so that a
    // failure anywhere leaves the device present and the call retryable, and a retry (or a repeat
    // of a call that answered 404) still revokes tokens an earlier failure left behind. Deleting
    // the row first made it the retry gate: the retry saw "not found" and never revoked.
    // Through the user's own device rows and the session (user, device) index, not the two tables (run-3 C02).
    auto const device_known = database::has_user_device(runtime.database.persistent_store, user_id, device_id);
    // Revoke only when a token is still live, so a repeated delete of a gone device writes nothing.
    if (!device_tokens_are_revoked(runtime.database.persistent_store, user_id, device_id))
    {
        // With the device's OAuth session row, in one transaction (ADR-0808).
        std::ignore = database::revoke_device_tokens(runtime.database.persistent_store, user_id, device_id);
        if (!device_tokens_are_revoked(runtime.database.persistent_store, user_id, device_id))
        {
            return make_operation_result(false, {}, "token revocation persistence failed", 500U);
        }
    }
    std::ignore = runtime.database.sessions.revoke_device(user_id, device_id);
    if (!device_known)
    {
        return make_operation_result(false, {}, "device not found", 404U);
    }
    if (!database::delete_device(runtime.database.persistent_store, user_id, device_id))
    {
        return make_operation_result(false, {}, "device deletion failed", 500U);
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "device.deleted", user_id, device_id,
                       "deleted");
    return make_operation_result(true, std::string{device_id});
}

auto change_local_user_password(HomeserverRuntime& runtime, std::string_view access_token,
                                std::string_view new_password, bool logout_devices) -> OperationResult
{
    auto const session = authenticated_session(runtime, access_token);
    if (!session.has_value())
    {
        return make_operation_result(false, {}, "unauthenticated", 401U);
    }
    auto const& user_id = session->user_id;
    if (!auth::password_is_acceptable(new_password, configured_password_policy(runtime)))
    {
        return weak_password_refusal();
    }
    // AUTH-4: snapshot what this change is replacing, then hash with
    // runtime.mutex released and the shared Argon2id budget held. The user
    // pointer must not outlive the release (the vector may be reallocated while
    // the lock is dropped), so only the hash is copied out.
    auto const* const initial_user = find_user(runtime.database, user_id);
    if (initial_user == nullptr)
    {
        return make_operation_result(false, {}, "unauthenticated", 401U);
    }
    auto const hash_replaced = initial_user->password_hash;
    auto const argon_slot = runtime.argon2id_admission->try_acquire();
    if (!argon_slot)
    {
        return argon2id_admission_refusal();
    }
    auto const new_hash = [&]() {
        auto const released = merovingian::homeserver::RuntimeLockRelease{};
        return auth::hash_password(new_password);
    }();
    if (!new_hash.has_value())
    {
        return make_operation_result(false, {}, "password hashing failed", 500U);
    }
    // The lock is held again. This change was authorised by an access token and
    // by the old password; refuse, and write nothing, unless both still stand: the
    // session must still be valid (a logout or device deletion during the hash
    // revokes it) and the stored hash must still be the one this change set out to
    // replace (a concurrent password change or deactivation altered it). A refusal
    // here is 403, not 401, which the handler would map to M_UNKNOWN_TOKEN and
    // sign the client out.
    auto const session_now = authenticated_session(runtime, access_token);
    if (!session_now.has_value() || session_now->user_id != user_id || session_now->device_id != session->device_id)
    {
        return make_operation_result(false, {}, "session ended during password change", 403U);
    }
    auto const* const user_now = find_user(runtime.database, user_id);
    if (user_now == nullptr || user_now->password_hash != hash_replaced)
    {
        return make_operation_result(false, {}, "password changed concurrently", 403U);
    }
    // The pushers of the devices this change revokes go first, before the password or any token is
    // written: a failure here then commits no credential change and the client can retry with its old
    // password. A failure after some deletions only ends notifications early for devices that were
    // about to lose them.
    if (logout_devices && !delete_pushers_of_user(runtime, user_id, session->device_id))
    {
        return make_operation_result(false, {}, "pusher removal persistence failed", 500U);
    }
    if (!database::update_user_password(runtime.database.persistent_store, user_id, *new_hash))
    {
        return make_operation_result(false, {}, "password update failed", 500U);
    }
    // Mirror the change into the in-memory LocalUser so subsequent logins see the new hash.
    auto const it = std::ranges::find_if(runtime.database.users, [&](LocalUser const& u) {
        return u.user_id == user_id;
    });
    if (it != runtime.database.users.end())
    {
        it->password_hash = *new_hash;
    }
    if (logout_devices)
    {
        // Spec §5.5 (POST /account/password, logout_devices defaults to true): the
        // server MUST revoke the access tokens of all the user's OTHER devices. A
        // token stolen from another device must not survive a password change.
        //
        // M-05: revoke the other devices directly rather than revoking everything
        // and restoring this one. The restore step could not distinguish tokens it
        // had just revoked from tokens revoked earlier — by a logout, an admin
        // action, or a previous password change — so it un-revoked those too. A
        // password change is the action a user takes *after* a compromise, and it
        // was handing the attacker's revoked token back. This call never touches
        // the caller's device, so no revoked credential is ever reinstated.
        // With the other devices' OAuth session rows, in one transaction (ADR-0808).
        std::ignore = database::revoke_user_credentials(runtime.database.persistent_store, user_id,
                                                        std::string_view{session->device_id});
        if (!user_tokens_except_device_are_revoked(runtime.database.persistent_store, user_id, session->device_id))
        {
            return make_operation_result(false, {}, "token revocation persistence failed", 500U);
        }
        // F-77: an OpenID token is not tied to a device, so the other devices' tokens cannot be told
        // apart from this one's; all of the user's go.
        if (!database::revoke_openid_tokens_for_user(runtime.database.persistent_store, user_id))
        {
            return make_operation_result(false, {}, "openid token revocation persistence failed", 500U);
        }
        for (auto& candidate : runtime.database.sessions)
        {
            if (candidate.user_id == user_id && candidate.device_id != session->device_id)
            {
                candidate.revoked = true;
            }
        }
    }
    end_account_page_access(runtime, user_id);
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.password_changed", user_id,
                       session->device_id, logout_devices ? "changed; revoked other devices" : "changed");
    return make_operation_result(true, std::string{user_id});
}

namespace
{

    // What a password change with no calling device audits: the email reset (ADR-0481) and the account page
    // (ADR-0798) share one core, so the two can never drift apart.
    struct DevicelessPasswordAudit final
    {
        std::string_view event{};
        std::string_view reason{};
    };

    // Sets `new_password` for `user_id` with no device to keep: with `logout_devices`, every access, refresh and
    // OpenID token and every pusher of the account goes. Hashes with runtime.mutex released and the Argon2id budget
    // held, then writes nothing unless the account is still active and still holds the hash this change set out to
    // replace. Ends the user's account-page sessions and reset approvals on success.
    [[nodiscard]] auto replace_password_without_device(HomeserverRuntime& runtime, std::string_view user_id,
                                                       std::string_view new_password, bool logout_devices,
                                                       DevicelessPasswordAudit const& audit) -> OperationResult
    {
        if (!asserted_user_is_active(runtime, user_id))
        {
            return make_operation_result(false, {}, "account is not active", 403U);
        }
        if (!auth::password_is_acceptable(new_password, configured_password_policy(runtime)))
        {
            return weak_password_refusal();
        }
        auto const* const initial_user = find_user(runtime.database, user_id);
        if (initial_user == nullptr)
        {
            return make_operation_result(false, {}, "account is not active", 403U);
        }
        auto const hash_replaced = initial_user->password_hash;
        auto const argon_slot = runtime.argon2id_admission->try_acquire();
        if (!argon_slot)
        {
            return argon2id_admission_refusal();
        }
        auto const new_hash = std::invoke([&]() {
            auto const released = merovingian::homeserver::RuntimeLockRelease{};
            return auth::hash_password(new_password);
        });
        if (!new_hash.has_value())
        {
            return make_operation_result(false, {}, "password hashing failed", 500U);
        }
        // The lock is held again: write nothing unless the account is still active and still holds the hash this
        // reset set out to replace (a concurrent change or deactivation altered it).
        auto const* const user_now = find_user(runtime.database, user_id);
        if (user_now == nullptr || user_now->password_hash != hash_replaced ||
            !asserted_user_is_active(runtime, user_id))
        {
            return make_operation_result(false, {}, "password changed concurrently", 403U);
        }
        // Pushers go first, as in change_local_user_password: a failure then commits no credential change.
        if (logout_devices && !delete_pushers_of_user(runtime, user_id, std::nullopt))
        {
            return make_operation_result(false, {}, "pusher removal persistence failed", 500U);
        }
        if (!database::update_user_password(runtime.database.persistent_store, user_id, *new_hash))
        {
            return make_operation_result(false, {}, "password update failed", 500U);
        }
        auto const it = std::ranges::find_if(runtime.database.users, [&](LocalUser const& u) {
            return u.user_id == user_id;
        });
        if (it != runtime.database.users.end())
        {
            it->password_hash = *new_hash;
        }
        if (logout_devices)
        {
            // Spec (POST /account/password): with logout_devices the server revokes the access tokens of all the
            // user's devices; there is no device to keep, so none is spared.
            // With the user's OAuth session rows, in one transaction (ADR-0808).
            std::ignore = database::revoke_user_credentials(runtime.database.persistent_store, user_id, std::nullopt);
            if (!user_tokens_are_revoked(runtime.database.persistent_store, user_id) ||
                !database::revoke_openid_tokens_for_user(runtime.database.persistent_store, user_id))
            {
                return make_operation_result(false, {}, "token revocation persistence failed", 500U);
            }
            for (auto& candidate : runtime.database.sessions)
            {
                if (candidate.user_id == user_id)
                {
                    candidate.revoked = true;
                }
            }
        }
        end_account_page_access(runtime, user_id);
        append_local_audit(runtime.database, observability::AuditCategory::auth, audit.event, user_id, {},
                           audit.reason);
        return make_operation_result(true, std::string{user_id});
    }

} // namespace

auto reset_local_user_password(HomeserverRuntime& runtime, std::string_view user_id, std::string_view new_password,
                               bool logout_devices) -> OperationResult
{
    return replace_password_without_device(
        runtime, user_id, new_password, logout_devices,
        {"auth.password_reset", logout_devices ? "reset by email; revoked all devices" : "reset by email"});
}

auto change_password_on_account_page(HomeserverRuntime& runtime, std::string_view user_id,
                                     std::string_view new_password) -> OperationResult
{
    return replace_password_without_device(
        runtime, user_id, new_password, true,
        {"auth.password_changed", "changed on the account page; revoked all devices"});
}

auto verify_local_user_password(HomeserverRuntime& runtime, std::string_view access_token, std::string_view password)
    -> PasswordVerificationResult
{
    auto const user_id = authenticated_user(runtime, access_token);
    if (!user_id.has_value())
    {
        return {false, 0U};
    }
    auto const* user = find_user(runtime.database, *user_id);
    if (user == nullptr)
    {
        return {false, 0U};
    }
    // AUTH-4: copy the hash now. The user pointer must not outlive the lock
    // release around Argon2id below.
    auto const hash_verified_against = user->password_hash;

    // M-02, AUTH-2: a re-authentication (UIA) password check has its own failure
    // counter, keyed (account, device) with the per-source limit. An attacker with
    // a stolen access token but not the password still gets a bounded guessing
    // budget, but the counter is not the /login one: a stranger failing logins as
    // this user must not be able to stop the signed-in owner changing their
    // password or deleting a device, and the owner's own UIA mistakes must not
    // lock them out of logging in. Appservice masquerade has no device; it falls
    // under the empty-device key.
    auto const device_id = [&]() -> std::string {
        auto const session = authenticated_session(runtime, access_token);
        return session.has_value() ? session->device_id : std::string{};
    }();
    if (auto const retry_after_ms = uia_lockout_remaining_ms(runtime, *user_id, device_id); retry_after_ms > 0U)
    {
        return {false, retry_after_ms};
    }

    // AUTH-4: bound concurrent Argon2id work before it starts. Saturation is
    // reported as a retry delay, which every caller already renders as 429
    // M_LIMIT_EXCEEDED, and is not a failed attempt.
    auto const argon_slot = runtime.argon2id_admission->try_acquire();
    if (!argon_slot)
    {
        return {false, argon2id_admission_retry_after_ms};
    }
    auto const valid = [&]() {
        auto const released = merovingian::homeserver::RuntimeLockRelease{};
        return auth::password_matches(hash_verified_against, password);
    }();
    if (!valid)
    {
        record_failed_uia(runtime, *user_id, device_id);
        return {false, 0U};
    }
    // The lock is held again. The password was right for the hash it was checked
    // against; accept it only if that is still the account's hash and the same
    // session is still valid. A password change, deactivation or logout during
    // the verification must not let the old credential through. This is not a
    // wrong guess, so it is not counted against the device.
    auto const* const user_now = find_user(runtime.database, *user_id);
    auto const user_id_now = authenticated_user(runtime, access_token);
    if (user_now == nullptr || user_now->password_hash != hash_verified_against || user_id_now != user_id)
    {
        return {false, 0U};
    }

    clear_failed_uia(runtime, *user_id, device_id);
    return {true, 0U};
}

auto account_state_for_user(HomeserverRuntime const& runtime, std::string_view user_id)
    -> std::optional<auth::AccountState>
{
    auto const* user = find_user(runtime.database, user_id);
    if (user == nullptr)
    {
        return std::nullopt;
    }
    // Locked takes precedence over suspended: a locked account is fully gated
    // (M_USER_LOCKED on all but logout), whereas a suspended account keeps a
    // spec-defined allowlist of permitted actions.
    if (user->locked)
    {
        return auth::AccountState::locked;
    }
    if (user->suspended)
    {
        return auth::AccountState::suspended;
    }
    return auth::AccountState::active;
}

auto access_token_is_soft_logout(HomeserverRuntime& runtime, std::string_view access_token) -> bool
{
    if (access_token.empty())
    {
        return false;
    }
    auto const token_hashes = lookup_token_hashes(runtime, access_token);
    if (token_hashes.empty())
    {
        return false;
    }
    auto const now = std::chrono::system_clock::now();
    return session_expired_for_token(runtime.database, token_hashes, now);
}

auto request_openid_token(HomeserverRuntime& runtime, std::string_view user_id) -> OpenidTokenIssueResult
{
    log_diagnostic("openid.request_token.started", {
                                                       {"user_id", std::string{user_id}, false}
    });
    auto const token = issue_token();
    if (!token.has_value())
    {
        log_diagnostic("openid.request_token.rejected",
                       {
                           {"user_id", std::string{user_id},      false},
                           {"reason",  "token generation failed", false}
        },
                       observability::LogEventSeverity::warning);
        return {false, 500U, {}, {}, 0U, "token generation failed"};
    }
    // Reuses the same keyed-hash machinery access tokens use (issue_token_hash
    // prefers the master-key-derived v4 HMAC, falling back to v3/v2) -- the
    // hash function itself is not what separates OpenID tokens from access
    // tokens; the *table* they land in and the *lookup path* that consults
    // that table are. This row only ever goes into openid_tokens, and only
    // federation_openid_userinfo below ever reads that table.
    auto const token_hash = issue_token_hash(runtime, *token);
    if (!token_hash.has_value())
    {
        log_diagnostic("openid.request_token.rejected",
                       {
                           {"user_id", std::string{user_id},   false},
                           {"reason",  "token hashing failed", false}
        },
                       observability::LogEventSeverity::warning);
        return {false, 500U, {}, {}, 0U, "token hashing failed"};
    }
    // Matrix v1.19 SS API §OpenID: the token is a narrow, short-lived
    // credential good only for GET /openid/userinfo. One hour mirrors the
    // default access_token_lifetime_ms and the spec's own `expires_in`
    // example; there is no operator config knob for it because -- unlike an
    // access token -- a longer-lived OpenID token still cannot reach the
    // ordinary client-server surface, so the usual "shorten this to reduce
    // blast radius" tradeoff does not apply the same way.
    constexpr auto openid_token_lifetime = std::chrono::seconds{3600};
    auto const expires_at = std::chrono::system_clock::now() + openid_token_lifetime;
    if (!database::store_openid_token(runtime.database.persistent_store,
                                      {std::string{user_id}, *token_hash, expires_at}))
    {
        log_diagnostic("openid.request_token.rejected",
                       {
                           {"user_id", std::string{user_id},       false},
                           {"reason",  "token persistence failed", false}
        },
                       observability::LogEventSeverity::warning);
        return {false, 500U, {}, {}, 0U, "token persistence failed"};
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.openid.request_token",
                       std::string{user_id}, {}, "issued");
    log_diagnostic("openid.request_token.accepted",
                   {
                       {"user_id", std::string{user_id}, false}
    },
                   observability::LogEventSeverity::info);
    return {true,
            200U,
            *token,
            runtime.config.server().server_name,
            static_cast<std::uint64_t>(openid_token_lifetime.count()),
            {}};
}

auto federation_openid_userinfo(HomeserverRuntime const& runtime, std::string_view openid_access_token)
    -> std::optional<std::string>
{
    if (openid_access_token.empty())
    {
        return std::nullopt;
    }
    // Deliberately independent of authenticated_user/find_session: those
    // consult database.sessions / persistent_store.access_tokens, and an
    // OpenID token must never authenticate as one (docs/threat-model.md,
    // "OpenID token confusion"). Only persistent_store.openid_tokens is
    // consulted below. lookup_token_hashes/matches_any_token_hash are reused
    // purely for their hashing/constant-time-compare properties, not as a
    // shared trust boundary with access tokens.
    auto const candidate_hashes = lookup_token_hashes(runtime, openid_access_token);
    if (candidate_hashes.empty())
    {
        return std::nullopt;
    }
    auto const now = std::chrono::system_clock::now();
    // One index lookup per candidate hash, whatever the number of tokens held (ADR-0681); the row it names is
    // confirmed with the constant-time comparison below.
    for (auto const& candidate : candidate_hashes)
    {
        auto const* const found = database::find_openid_token(runtime.database.persistent_store, candidate);
        if (found == nullptr)
        {
            continue;
        }
        auto const& row = *found;
        // A match on an expired row still falls through to nullopt below --
        // "unknown token" and "expired token" are indistinguishable to the
        // caller, so a probing third party cannot tell a token merely lapsed
        // from one that was never valid (Matrix v1.19 SS API §OpenID: both
        // are the same 401 response).
        if (matches_any_token_hash(row.token_hash, candidate_hashes) && row.expires_at > now)
        {
            // F-77, defence in depth: the revocation paths delete a user's rows, but a token must
            // also never name an account that is gone or closed (a row restored by a failed write,
            // or one minted in the moment before a deactivation).
            auto const* const owner = find_user(runtime.database, row.user_id);
            if (owner == nullptr || owner->deactivated)
            {
                return std::nullopt;
            }
            return row.user_id;
        }
    }
    return std::nullopt;
}

auto sso_is_configured(config::SsoConfig const& sso) noexcept -> bool
{
    return sso.enabled && !sso.authorization_url.empty() && !sso.redirect_url_allowlist.empty();
}

auto sso_redirect_target(HomeserverRuntime const& runtime, std::string_view idp_id, std::string_view redirect_url,
                         std::string_view action) -> SsoRedirectResult
{
    auto const& sso = runtime.config.server().sso;
    // Fail closed: an unconfigured or disabled SSO setup behaves exactly
    // like the route does not exist, matching what GET /login already
    // advertises (no m.login.sso flow) rather than half-serving the flow.
    if (!sso_is_configured(sso))
    {
        return {false, 404U, {}, "M_UNRECOGNIZED", "SSO not supported"};
    }
    if (!idp_id.empty() && find_identity_provider(sso, idp_id) == nullptr)
    {
        // Spec: "404 The IdP ID was not recognized by the server."
        return {false, 404U, {}, "M_NOT_FOUND", "unknown identity provider"};
    }
    if (!redirect_url_is_allowed(sso, redirect_url))
    {
        log_diagnostic("sso.redirect.rejected",
                       {
                           {"reason", "redirectUrl not allowlisted", false}
        },
                       observability::LogEventSeverity::warning);
        return {false, 400U, {}, "M_INVALID_PARAM", "redirectUrl is not an allowed destination"};
    }

    auto location = sso.authorization_url;
    if (!idp_id.empty())
    {
        location = append_query_param(std::move(location), "idp", idp_id);
    }
    if (!action.empty())
    {
        location = append_query_param(std::move(location), "action", action);
    }
    // The validated redirectUrl is threaded through so the operator's
    // external SSO adapter knows where to send the browser once it calls
    // back into complete_sso_login below.
    location = append_query_param(std::move(location), "redirectUrl", redirect_url);
    return {true, 302U, std::move(location), {}, {}};
}

auto complete_sso_login(HomeserverRuntime& runtime, std::string_view user_id, std::string_view redirect_url)
    -> OperationResult
{
    auto const& sso = runtime.config.server().sso;
    if (!sso_is_configured(sso))
    {
        return make_operation_result(false, {}, "SSO not supported", 404U);
    }
    // Never trust a redirectUrl across an integration boundary without
    // re-checking it -- the caller here is the operator's external SSO
    // adapter, not the original browser request, so re-validate exactly as
    // sso_redirect_target did before minting anything.
    if (!redirect_url_is_allowed(sso, redirect_url))
    {
        return make_operation_result(false, {}, "redirectUrl is not an allowed destination", 400U);
    }
    if (find_user(runtime.database, user_id) == nullptr)
    {
        return make_operation_result(false, {}, "unknown user", 400U);
    }

    auto const token = issue_token();
    if (!token.has_value())
    {
        return make_operation_result(false, {}, "token generation failed", 500U);
    }
    auto const token_hash = issue_token_hash(runtime, *token);
    if (!token_hash.has_value())
    {
        return make_operation_result(false, {}, "token hashing failed", 500U);
    }
    // Matrix v1.19 CS API §"Client login via SSO": "The lifetime of this
    // token SHOULD be limited to around five seconds." A short, fixed
    // lifetime (not operator-configurable, like the OpenID token lifetime
    // above) keeps the exposure window tight regardless of how quickly the
    // client's browser redirect completes the round trip.
    constexpr auto login_token_lifetime = std::chrono::seconds{30};
    auto const expires_at = std::chrono::system_clock::now() + login_token_lifetime;
    if (!database::store_login_token(runtime.database.persistent_store,
                                     {std::string{user_id}, *token_hash, expires_at, false}))
    {
        return make_operation_result(false, {}, "login token persistence failed", 500U);
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.sso.login_token.issued",
                       std::string{user_id}, {}, "issued");
    log_diagnostic("sso.login_token.issued",
                   {
                       {"user_id", std::string{user_id}, false}
    },
                   observability::LogEventSeverity::info);

    auto const location = append_query_param(strip_login_token_params(redirect_url), "loginToken", *token);
    return make_operation_result(true, location);
}

auto redeem_login_token(HomeserverRuntime& runtime, std::string_view login_token) -> std::optional<std::string>
{
    if (login_token.empty())
    {
        return std::nullopt;
    }
    // Deliberately independent of authenticated_user/find_session, exactly
    // like federation_openid_userinfo above: a login token must never
    // authenticate as an ordinary access token, so only login_tokens is
    // ever consulted here.
    auto const candidate_hashes = lookup_token_hashes(runtime, login_token);
    if (candidate_hashes.empty())
    {
        return std::nullopt;
    }
    auto const user_id = database::consume_login_token(runtime.database.persistent_store, candidate_hashes);
    if (!user_id.has_value())
    {
        return std::nullopt;
    }
    append_local_audit(runtime.database, observability::AuditCategory::auth, "auth.sso.login_token.redeemed", *user_id,
                       {}, "redeemed");
    return user_id;
}

} // namespace merovingian::homeserver
