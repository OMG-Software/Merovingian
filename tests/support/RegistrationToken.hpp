// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/config/Config.hpp"
#include "merovingian/config/SecurityConfig.hpp"

#include <string>
#include <string_view>

namespace merovingian::tests
{

inline constexpr auto registration_token = std::string_view{"test-registration-token"};

// Registration tokens live in the database and expire (ADR-0881). A test registers with this known token, which
// start_runtime seeds as an ordinary token (24-hour lifetime, no use limit) through the test-only
// `RegistrationSecurityConfig::test_seed_token`, which no configuration file can set.
inline auto enable_token_registration(config::SecurityConfig& security) -> void
{
    security.registration.enabled = true;
    security.registration.require_token = true;
    security.registration.test_seed_token = std::string{registration_token};
}

inline auto registration_json(std::string_view username, std::string_view password) -> std::string
{
    return std::string{R"({"username":")"} + std::string{username} + R"(","password":")" + std::string{password} +
           R"(","auth":{"type":"m.login.registration_token","token":"test-registration-token"}})";
}

inline auto registration_pipe(std::string_view localpart, std::string_view password) -> std::string
{
    return std::string{localpart} + "|" + std::string{password} + "|" + std::string{registration_token};
}

} // namespace merovingian::tests
