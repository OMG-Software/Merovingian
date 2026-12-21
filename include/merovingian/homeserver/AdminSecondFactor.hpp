// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/OperationResult.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <string_view>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// G3 (CASA 3.3.1, ASVS 4.3.1, ADR-0887): the administrator second factor. Every use of server-administrator authority
// needs the session to have stepped up with a TOTP code in the last `admin_step_up_lifetime`; `require_admin` and
// `authenticated_admin_user` (AuthService.cpp) ask `admin_session_is_stepped_up`.

// The step-up route. Served on the admin listener only, like every operator route.
inline constexpr auto admin_step_up_path = std::string_view{"/_merovingian/admin/mfa"};
// How long a step-up lasts, from the accepted code. Fixed: it is not renewed by use and has no config key.
inline constexpr auto admin_step_up_lifetime = std::chrono::minutes{15};
// Wrong codes allowed per administrator account in `admin_step_up_failure_window`; past them the step-up answers 429,
// even to the right code, until the window has passed.
inline constexpr auto admin_step_up_max_failures = std::uint32_t{5U};
inline constexpr auto admin_step_up_failure_window = std::chrono::minutes{15};

// The wall clock the TOTP codes are judged against: the system clock, or
// `HomeserverRuntime::test_admin_second_factor_frozen_clock_ms` when a test sets it, plus
// `HomeserverRuntime::test_admin_second_factor_clock_advance_ms` (empty and 0 in production).
[[nodiscard]] auto admin_second_factor_now(HomeserverRuntime const& runtime) -> std::chrono::system_clock::time_point;

// Enrols (or enrols again) the administrator `localpart` of this server: a new random secret, sealed under the master
// key, replaces any earlier one in one transaction with its audit row (`admin.totp_enrolled`), and every step-up of
// the account ends. `deliver` is given the otpauth URI for the administrator's authenticator (it holds the secret:
// the caller writes it to an owner-only file and never logs it) after the secret is sealed and BEFORE anything is
// committed; it returns whether the URI is safely delivered. A false return is a 500 with nothing stored, so a URI
// that never reached the operator never replaces the secret in use. If the commit then fails, the caller discards what
// it delivered. Refused, storing nothing and delivering nothing, for a malformed localpart, an unknown, deactivated or
// non-administrator account, or a server with no usable master key (fail closed). `value` is empty.
[[nodiscard]] auto enrol_admin_totp(HomeserverRuntime& runtime, std::string_view localpart,
                                    std::function<bool(std::string_view)> const& deliver) -> OperationResult;

// `POST /_merovingian/admin/mfa` with `{"code":"<6 digits>"}`. In order: 401 for a missing or unknown token, 403 for a
// token that is not an administrator's own (locked, suspended or asserted by an application service included), 400
// for a body that is not that object, 429 (with `retry_after_ms`) while the account's wrong codes are over the limit,
// 403 for an administrator with no secret, 500 when the secret cannot be opened, 403 for a wrong or used code (counted
// and audited as `admin.mfa_failed`), then the step is recorded with `admin.mfa_verified` and the session holds
// administrator authority for `admin_step_up_lifetime`. On success `value` is `{"expires_in_ms":900000}`.
[[nodiscard]] auto step_up_admin_session(HomeserverRuntime& runtime, std::string_view access_token,
                                         std::string_view body) -> OperationResult;

// Whether the session of `access_token` stepped up as `user_id` and the step-up has not expired.
[[nodiscard]] auto admin_session_is_stepped_up(HomeserverRuntime const& runtime, std::string_view access_token,
                                               std::string_view user_id) -> bool;

// Whether `token` is the configured scrape token (`listeners.admin.metrics_token_file`). Compared as a keyed hash in
// constant time; false when no scrape token is configured.
[[nodiscard]] auto admin_scrape_token_matches(HomeserverRuntime const& runtime, std::string_view token) -> bool;

// Reads `listeners.admin.metrics_token_file`, when set, into the runtime as a hash. The file must be a secure secret
// file (owner-only), hold one line of 32 to 256 printable ASCII characters, and is read once at start. False when it
// is set but cannot be used: the server then refuses to start.
[[nodiscard]] auto load_admin_scrape_token(HomeserverRuntime& runtime) -> bool;

} // namespace merovingian::homeserver
