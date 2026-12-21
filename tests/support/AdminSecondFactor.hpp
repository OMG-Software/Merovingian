// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// G3 (ADR-0887): the administrator second factor, for the scenarios that act as an administrator. Operator routes are
// served only on the admin listener, and every use of administrator authority needs a live step-up, so a test that
// acts as an administrator dispatches on that listener and steps its token up through the real route.

#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/crypto/AdminTotpSecret.hpp"
#include "merovingian/crypto/Totp.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/AdminSecondFactor.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerDispatchOptions.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/DispatchResult.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::tests
{

// `request` as the admin listener dispatches it.
inline auto dispatch_on_admin_listener(homeserver::ClientServerRuntime& runtime,
                                       homeserver::LocalHttpRequest const& request) -> homeserver::DispatchResult
{
    return homeserver::handle_client_server_request(runtime, request,
                                                    homeserver::ClientServerDispatchOptions{.admin_listener = true});
}

// A request of `method` on `target` as the admin listener dispatches it, from a fixed loopback address.
inline auto send_on_admin_listener(homeserver::ClientServerRuntime& runtime, std::string method, std::string target,
                                   std::string token = {}, std::string body = {}) -> homeserver::LocalHttpResponse
{
    auto request =
        homeserver::LocalHttpRequest{std::move(method), std::move(target), std::move(token), std::move(body)};
    request.remote_addr = "127.0.0.1";
    return dispatch_on_admin_listener(runtime, request).response;
}

// The TOTP secret enrolled for `user_id`, opened with the runtime's master key; enrols one first when there is none.
// REQUIREs that the user is an administrator and that the runtime has a master key.
inline auto admin_second_factor_secret(homeserver::HomeserverRuntime& runtime, std::string_view user_id)
    -> core::SecretBuffer
{
    auto const& rows = runtime.database.persistent_store.admin_totp_secrets;
    if (!rows.contains(user_id))
    {
        auto const localpart = user_id.substr(1U, user_id.find(':') - 1U);
        // The URI is not kept: the secret is read back from the store below.
        auto const enrolled = homeserver::enrol_admin_totp(runtime, localpart, [](std::string_view) { return true; });
        INFO(enrolled.reason);
        REQUIRE(enrolled.ok);
    }
    auto const row = rows.find(user_id);
    REQUIRE(row != rows.end());
    auto opened =
        crypto::open_admin_totp_secret(row->second.sealed_secret, runtime.config.security().secrets.master_key_file);
    REQUIRE(opened.has_value());
    return std::move(*opened);
}

// A code for `user_id` that the step-up will accept: the earliest step at or after the current one that is after the
// last step used. Never the previous step: the window moves on at the next 30-second boundary, and a slow run (the
// coverage build) can cross one between choosing the code and the step-up checking it. The current and next steps
// stay in the window across one boundary. When neither is after the last step used (two step-ups inside one step),
// the second-factor clock is moved on to the next step first, which ages every step-up by at most 30 seconds.
inline auto next_admin_second_factor_code(homeserver::HomeserverRuntime& runtime, std::string_view user_id)
    -> std::string
{
    auto const secret = admin_second_factor_secret(runtime, user_id);
    auto const unix_seconds = [&runtime] {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                              homeserver::admin_second_factor_now(runtime).time_since_epoch())
                                              .count());
    };
    auto const last_used = runtime.database.persistent_store.admin_totp_secrets.find(user_id)->second.last_used_step;
    auto current = crypto::totp_step_at(unix_seconds());
    while (last_used >= current + 1U)
    {
        runtime.test_admin_second_factor_clock_advance_ms +=
            static_cast<std::int64_t>(crypto::totp_step_seconds) * 1000;
        current = crypto::totp_step_at(unix_seconds());
    }
    auto const step = last_used >= current ? last_used + 1U : current;
    auto code = crypto::totp_code(secret.bytes(), step);
    REQUIRE(code.has_value());
    return std::move(*code);
}

// Steps `access_token` up through `POST /_merovingian/admin/mfa` on the admin listener, enrolling its administrator
// first when needed. REQUIREs a 200.
inline auto step_up_admin_token(homeserver::ClientServerRuntime& runtime, std::string const& access_token) -> void
{
    // The reads and the enrolment hold the runtime lock, as a request would: a test may serve requests on other
    // threads meanwhile. The dispatch below takes the lock itself.
    auto const code = [&] {
        auto const lock = std::lock_guard{runtime.homeserver.mutex};
        auto const user_id = homeserver::authenticated_user(runtime.homeserver, access_token);
        REQUIRE(user_id.has_value());
        return next_admin_second_factor_code(runtime.homeserver, *user_id);
    }();
    auto const response = send_on_admin_listener(runtime, "POST", std::string{homeserver::admin_step_up_path},
                                                 access_token, R"({"code":")" + code + R"("})");
    INFO(response.body);
    REQUIRE(response.status == 200U);
}

// Steps `access_token` up on a runtime that has no client-server dispatcher (`start_runtime`), through the function
// the route calls. REQUIREs success.
inline auto step_up_admin_token_on_runtime(homeserver::HomeserverRuntime& runtime, std::string const& access_token)
    -> void
{
    // The route runs under the runtime lock; so does this.
    auto const lock = std::lock_guard{runtime.mutex};
    auto const user_id = homeserver::authenticated_user(runtime, access_token);
    REQUIRE(user_id.has_value());
    auto const code = next_admin_second_factor_code(runtime, *user_id);
    auto const result = homeserver::step_up_admin_session(runtime, access_token, R"({"code":")" + code + R"("})");
    INFO(result.reason);
    REQUIRE(result.ok);
}

} // namespace merovingian::tests
