// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/AdminSecondFactor.hpp"

#include "merovingian/auth/FailureKey.hpp"
#include "merovingian/auth/FailureWindowTable.hpp"
#include "merovingian/auth/Identity.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/AdminTotpSecret.hpp"
#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/crypto/Totp.hpp"
#include "merovingian/database/PersistentAdminTotpSecret.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/AdminAuthResult.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalServices.hpp"
#include "merovingian/homeserver/LocalUser.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/platform/FileMetadataSupport.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    constexpr auto issuer_prefix = std::string_view{"Merovingian "};
    constexpr auto scrape_token_label = std::string_view{"merovingian:admin-scrape-token:1"};
    constexpr auto min_scrape_token_bytes = std::size_t{32U};
    constexpr auto max_scrape_token_bytes = std::size_t{256U};

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> const& fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("admin_mfa", event, fields, severity);
    }

    [[nodiscard]] auto refusal(std::uint16_t status, std::string reason) -> OperationResult
    {
        return make_operation_result(false, {}, std::move(reason), status);
    }

    [[nodiscard]] auto step_up_clock_now(HomeserverRuntime const& runtime) -> AdminStepUpTable::Clock::time_point
    {
        return AdminStepUpTable::Clock::now() +
               std::chrono::milliseconds{runtime.test_admin_second_factor_clock_advance_ms};
    }

    [[nodiscard]] auto failure_clock_now(HomeserverRuntime const& runtime) -> auth::FailureWindowTable::Clock::time_point
    {
        return auth::FailureWindowTable::Clock::now() +
               std::chrono::milliseconds{runtime.test_admin_second_factor_clock_advance_ms};
    }

    [[nodiscard]] auto unix_seconds_now(HomeserverRuntime const& runtime) -> std::uint64_t
    {
        auto const seconds =
            std::chrono::duration_cast<std::chrono::seconds>(admin_second_factor_now(runtime).time_since_epoch())
                .count();
        return seconds < 0 ? 0U : static_cast<std::uint64_t>(seconds);
    }

    [[nodiscard]] auto unix_ms_now() -> std::uint64_t
    {
        auto const ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();
        return ms < 0 ? 0U : static_cast<std::uint64_t>(ms);
    }

    // RFC 3986 unreserved characters pass; every other byte is %XX. Used for the otpauth label and issuer.
    [[nodiscard]] auto uri_escape(std::string_view text) -> std::string
    {
        constexpr auto hex = std::string_view{"0123456789ABCDEF"};
        auto escaped = std::string{};
        escaped.reserve(text.size() * 3U);
        for (auto const character : text)
        {
            auto const byte = static_cast<unsigned char>(character);
            auto const unreserved = (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
                                    (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' ||
                                    byte == '~';
            if (unreserved)
            {
                escaped.push_back(character);
            }
            else
            {
                escaped.push_back('%');
                escaped.push_back(hex[byte >> 4U]);
                escaped.push_back(hex[byte & 0x0FU]);
            }
        }
        return escaped;
    }

    // Erases a string's bytes with `core::secure_zero`, which the compiler may not remove as a dead store.
    auto wipe(std::string& text) noexcept -> void
    {
        core::secure_zero(std::as_writable_bytes(std::span{text.data(), text.size()}));
    }

    // The otpauth URI an authenticator reads (Key Uri Format): issuer and account in the label, then the secret in
    // unpadded base32 and the parameters this server checks. The URI holds the secret, so it is built in one buffer
    // reserved to its full size, and the base32 copy is wiped: no buffer holding the secret is freed unwiped.
    [[nodiscard]] auto otpauth_uri(std::string_view server_name, std::string_view user_id,
                                   std::span<std::uint8_t const> secret) -> std::string
    {
        auto const issuer = uri_escape(std::string{issuer_prefix} + std::string{server_name});
        auto const account = uri_escape(user_id);
        auto const parameters = "&issuer=" + issuer +
                                "&algorithm=SHA512&digits=" + std::to_string(crypto::totp_code_digits) +
                                "&period=" + std::to_string(crypto::totp_step_seconds);
        auto encoded = crypto::base32_encode_unpadded(secret);
        constexpr auto scheme = std::string_view{"otpauth://totp/"};
        constexpr auto secret_key = std::string_view{"?secret="};
        auto uri = std::string{};
        uri.reserve(scheme.size() + issuer.size() + 1U + account.size() + secret_key.size() + encoded.size() +
                    parameters.size());
        uri.append(scheme)
            .append(issuer)
            .append(":")
            .append(account)
            .append(secret_key)
            .append(encoded)
            .append(parameters);
        wipe(encoded);
        return uri;
    }

    [[nodiscard]] auto find_local_user(HomeserverRuntime const& runtime, std::string_view user_id) -> LocalUser const*
    {
        auto const found = std::ranges::find(runtime.database.users, user_id, &LocalUser::user_id);
        return found == runtime.database.users.end() ? nullptr : &*found;
    }

    // The body's `code`, when the body is a JSON object whose `code` is a string of exactly six ASCII digits.
    [[nodiscard]] auto step_up_code(std::string_view body) -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(body);
        if (parsed.error != canonicaljson::ParseError::none)
        {
            return std::nullopt;
        }
        auto const* object = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (object == nullptr)
        {
            return std::nullopt;
        }
        auto const member =
            std::ranges::find_if(*object, [](canonicaljson::ObjectMember const& entry) { return entry.key == "code"; });
        if (member == object->end() || member->value == nullptr)
        {
            return std::nullopt;
        }
        auto const* code = std::get_if<std::string>(&member->value->storage());
        if (code == nullptr || code->size() != crypto::totp_code_digits ||
            !std::ranges::all_of(*code, [](char const c) { return c >= '0' && c <= '9'; }))
        {
            return std::nullopt;
        }
        return *code;
    }

    [[nodiscard]] auto scrape_token_hash(std::string_view token) -> std::optional<std::string>
    {
        auto const pieces = std::array{scrape_token_label, token};
        return crypto::generic_hash(pieces);
    }

} // namespace

auto admin_second_factor_now(HomeserverRuntime const& runtime) -> std::chrono::system_clock::time_point
{
    auto const advance = std::chrono::milliseconds{runtime.test_admin_second_factor_clock_advance_ms};
    if (runtime.test_admin_second_factor_frozen_clock_ms.has_value())
    {
        return std::chrono::system_clock::time_point{
                   std::chrono::milliseconds{*runtime.test_admin_second_factor_frozen_clock_ms}} +
               advance;
    }
    return std::chrono::system_clock::now() + advance;
}

auto enrol_admin_totp(HomeserverRuntime& runtime, std::string_view localpart,
                      std::function<bool(std::string_view)> const& deliver) -> OperationResult
{
    if (!auth::localpart_is_valid_new(localpart))
    {
        return refusal(400U, "malformed localpart");
    }
    auto const& server_name = runtime.config.server().server_name;
    auto const user_id = "@" + std::string{localpart} + ":" + server_name;
    auto const* user = find_local_user(runtime, user_id);
    if (user == nullptr || user->deactivated || !user->admin)
    {
        return refusal(404U, "no administrator account of that name");
    }
    auto const& master_key_file = runtime.config.security().secrets.master_key_file;
    auto const secret = crypto::generate_admin_totp_secret();
    auto sealed = secret.has_value() && !master_key_file.empty()
                      ? crypto::seal_admin_totp_secret(secret->bytes(), master_key_file)
                      : std::nullopt;
    if (!secret.has_value() || !sealed.has_value())
    {
        log_diagnostic("admin.totp.enrolment_failed",
                       {
                           {"user_id", user_id,                 false},
                           {"reason",  "secret cannot be sealed", false}
        },
                       observability::LogEventSeverity::error);
        return refusal(500U, "the secret cannot be sealed: is security.secrets.master_key_file set?");
    }
    // The URI reaches the operator before the secret replaces the one in use: an enrolment whose URI was lost never
    // leaves the administrator with a secret no authenticator holds.
    {
        auto uri = otpauth_uri(server_name, user_id, secret->bytes());
        auto const delivered = deliver(uri);
        wipe(uri);
        if (!delivered)
        {
            log_diagnostic("admin.totp.enrolment_failed",
                           {
                               {"user_id", user_id,                       false},
                               {"reason",  "the URI could not be delivered", false}
            },
                           observability::LogEventSeverity::error);
            return refusal(500U, "the otpauth URI cannot be delivered; nothing was changed");
        }
    }
    auto const audit =
        local_audit_row(observability::AuditCategory::auth, "admin.totp_enrolled", user_id, user_id, "enrolled");
    auto row = database::PersistentAdminTotpSecret{user_id, std::move(*sealed), 0U, unix_ms_now()};
    if (!database::commit_admin_totp_enrolment_with_audit(runtime.database.persistent_store, std::move(row), audit))
    {
        return refusal(500U, "the secret cannot be stored");
    }
    remember_local_audit(runtime.database, observability::AuditCategory::auth, "admin.totp_enrolled", user_id, user_id,
                         "enrolled");
    runtime.admin_step_ups.revoke_user(user_id);
    log_diagnostic("admin.totp.enrolled",
                   {
                       {"user_id", user_id, false}
    },
                   observability::LogEventSeverity::info);
    return make_operation_result(true, {});
}

auto step_up_admin_session(HomeserverRuntime& runtime, std::string_view access_token, std::string_view body)
    -> OperationResult
{
    auto const admin = require_admin_identity(runtime, access_token);
    if (!admin.user_id.has_value())
    {
        return admin.denial == AdminAuthResult::Denial::missing_token
                   ? refusal(401U, "admin authentication required")
                   : refusal(403U, "admin privileges required");
    }
    auto const& user_id = *admin.user_id;
    // The session is read once, here: the grant below names this session, so a code is never spent on a request that
    // then cannot be granted. A later use of the authority judges the token again.
    auto const session = authenticated_session(runtime, access_token);
    if (!session.has_value() || session->user_id != user_id)
    {
        return refusal(401U, "admin authentication required");
    }
    auto const code = step_up_code(body);
    if (!code.has_value())
    {
        return refusal(400U, R"(the body must be {"code":"<6 digits>"})");
    }
    auto const failure_key = auth::make_failure_key("admin_mfa", user_id, {});
    if (!failure_key.has_value())
    {
        return refusal(500U, "second factor unavailable");
    }
    auto const failure_now = failure_clock_now(runtime);
    auto const window = std::chrono::duration_cast<auth::FailureWindowTable::Clock::duration>(
        admin_step_up_failure_window);
    auto const remaining =
        runtime.admin_mfa_failures.lockout_remaining(*failure_key, failure_now, window, admin_step_up_max_failures);
    if (remaining > auth::FailureWindowTable::Clock::duration::zero())
    {
        auto throttled = refusal(429U, "too many wrong codes");
        throttled.retry_after_ms = static_cast<std::uint32_t>(
            std::max<std::int64_t>(1, std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count()));
        return throttled;
    }
    auto const& rows = runtime.database.persistent_store.admin_totp_secrets;
    auto const row = rows.find(user_id);
    if (row == rows.end())
    {
        return refusal(403U, "no second factor enrolled");
    }
    auto const secret =
        crypto::open_admin_totp_secret(row->second.sealed_secret, runtime.config.security().secrets.master_key_file);
    if (!secret.has_value())
    {
        log_diagnostic("admin.mfa.secret_unavailable",
                       {
                           {"user_id", user_id, false}
        },
                       observability::LogEventSeverity::error);
        return refusal(500U, "second factor unavailable");
    }
    auto const step =
        crypto::verify_totp_code(secret->bytes(), *code, unix_seconds_now(runtime), row->second.last_used_step);
    if (!step.has_value())
    {
        runtime.admin_mfa_failures.record_failure(*failure_key, failure_now, window, admin_step_up_max_failures);
        append_local_audit(runtime.database, observability::AuditCategory::auth, "admin.mfa_failed", user_id, user_id,
                           "wrong or used code");
        log_diagnostic("admin.mfa.failed",
                       {
                           {"user_id", user_id, false}
        },
                       observability::LogEventSeverity::warning);
        return refusal(403U, "invalid code");
    }
    // The step is durable before the session gains authority, so the same code is refused again, also after a
    // restart.
    auto const audit =
        local_audit_row(observability::AuditCategory::auth, "admin.mfa_verified", user_id, user_id, "stepped up");
    if (!database::commit_admin_totp_step_with_audit(runtime.database.persistent_store, user_id, *step, audit))
    {
        return refusal(500U, "the step cannot be recorded");
    }
    remember_local_audit(runtime.database, observability::AuditCategory::auth, "admin.mfa_verified", user_id, user_id,
                         "stepped up");
    runtime.admin_mfa_failures.clear(*failure_key);
    auto const now = step_up_clock_now(runtime);
    runtime.admin_step_ups.grant(session->access_token_hash, user_id, now + admin_step_up_lifetime, now);
    log_diagnostic("admin.mfa.verified",
                   {
                       {"user_id", user_id, false}
    },
                   observability::LogEventSeverity::info);
    auto const lifetime_ms = std::chrono::duration_cast<std::chrono::milliseconds>(admin_step_up_lifetime).count();
    return make_operation_result(true, R"({"expires_in_ms":)" + std::to_string(lifetime_ms) + "}");
}

auto admin_session_is_stepped_up(HomeserverRuntime const& runtime, std::string_view access_token,
                                 std::string_view user_id) -> bool
{
    auto const session = authenticated_session(runtime, access_token);
    if (!session.has_value() || session->user_id != user_id)
    {
        return false;
    }
    return runtime.admin_step_ups.holds(session->access_token_hash, user_id, step_up_clock_now(runtime));
}

auto admin_scrape_token_matches(HomeserverRuntime const& runtime, std::string_view token) -> bool
{
    if (runtime.admin_scrape_token_hash.empty() || token.empty())
    {
        return false;
    }
    auto const presented = scrape_token_hash(token);
    return presented.has_value() && crypto::constant_time_equal(*presented, runtime.admin_scrape_token_hash);
}

auto load_admin_scrape_token(HomeserverRuntime& runtime) -> bool
{
    runtime.admin_scrape_token_hash.clear();
    auto const& path = runtime.config.listeners().admin.metrics_token_file;
    if (path.empty())
    {
        return true;
    }
    auto const line =
        platform::read_secure_secret_line("listeners.admin.metrics_token_file", path, max_scrape_token_bytes + 2U);
    if (!line.has_value())
    {
        log_diagnostic("admin.scrape_token.unreadable", {}, observability::LogEventSeverity::error);
        return false;
    }
    auto const bytes = line->bytes();
    // A view of the locked buffer, never a copy: the token must not be left in unwiped heap memory.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    auto const token = std::string_view{reinterpret_cast<char const*>(bytes.data()), bytes.size()};
    auto const printable = std::ranges::all_of(token, [](char const c) { return c > ' ' && c < '\x7f'; });
    if (token.size() < min_scrape_token_bytes || token.size() > max_scrape_token_bytes || !printable)
    {
        log_diagnostic("admin.scrape_token.malformed", {}, observability::LogEventSeverity::error);
        return false;
    }
    auto hash = scrape_token_hash(token);
    if (!hash.has_value())
    {
        return false;
    }
    runtime.admin_scrape_token_hash = std::move(*hash);
    return true;
}

} // namespace merovingian::homeserver
