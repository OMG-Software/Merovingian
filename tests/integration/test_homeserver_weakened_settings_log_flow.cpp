// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// A setting that weakens the server is announced at CRITICAL every time the
// server starts (ADR-0232, ADR-0236, ADR-0880): open registration, a password
// policy weaker than the default, and each host application-service traffic may
// reach in cleartext, the retired registration token-file key (ADR-0891), and a
// federation worker left without its hardening (ADR-0894). A server at its defaults
// announces none of them.

#include "../support/ConsoleLogCapture.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/MasterKey.hpp"
#include "merovingian/config/AppserviceConfig.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/PasswordPolicyConfig.hpp"
#include "merovingian/config/RegistrationSecurityConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/observability/LogLevel.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <functional>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

[[nodiscard]] auto config_with(merovingian::config::RegistrationSecurityConfig registration,
                               merovingian::config::PasswordPolicyConfig password_policy) -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    security.registration = std::move(registration);
    security.password_policy = password_policy;
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// The lines of `text` that carry the level tag, the event name and `needle` together.
[[nodiscard]] auto lines_with(std::string const& text, std::string_view level, std::string_view event,
                              std::string_view needle) -> std::size_t
{
    auto const tag = "<" + std::string{level} + ">";
    auto lines = std::istringstream{text};
    auto count = std::size_t{0U};
    for (auto line = std::string{}; std::getline(lines, line);)
    {
        if (line.find(tag) != std::string::npos && line.find(event) != std::string::npos &&
            line.find(needle) != std::string::npos)
        {
            ++count;
        }
    }
    return count;
}

} // namespace

SCENARIO("Weakened registration and password settings are logged at CRITICAL on start",
         "[homeserver][startup][security][password-policy][open-registration]")
{
    GIVEN("a server with open registration and the most relaxed password policy")
    {
        auto const config = config_with({.enabled = true, .require_token = false, .allow_open_registration = true},
                                        {.min_length = 1U, .require_character_classes = false});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("both weakenings are announced at CRITICAL")
            {
                REQUIRE(started.started);
                REQUIRE(capture.has_line("CRITICAL", "registration.open"));
                REQUIRE(capture.has_line("CRITICAL", "registration.password_policy_relaxed"));
            }
        }
    }

    GIVEN("a server whose password policy only drops the character classes")
    {
        auto const config = config_with({}, {.min_length = 12U, .require_character_classes = false});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("the weaker policy is announced, and closed registration is not")
            {
                REQUIRE(started.started);
                REQUIRE(capture.has_line("CRITICAL", "registration.password_policy_relaxed"));
                REQUIRE_FALSE(capture.has_line("CRITICAL", "registration.open"));
            }
        }
    }

    GIVEN("a server at its defaults, and one with a stricter password policy")
    {
        auto const defaults = config_with({}, {});
        auto const stricter = config_with({}, {.min_length = 20U, .require_character_classes = true});

        WHEN("each starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started_defaults = merovingian::homeserver::start_client_server(defaults);
            auto started_stricter = merovingian::homeserver::start_client_server(stricter);

            THEN("neither announces a weakening")
            {
                REQUIRE(started_defaults.started);
                REQUIRE(started_stricter.started);
                REQUIRE_FALSE(capture.has_line("CRITICAL", "registration.open"));
                REQUIRE_FALSE(capture.has_line("CRITICAL", "registration.password_policy_relaxed"));
            }
        }
    }
}

// CASA 4.1.1 and 7.1.1, ADR-0880: application-service traffic, with the hs_token, may go over plain http to a host
// the operator lists in appservice.allow_cleartext_hosts. The exemption is for a backend on the same machine or a
// private container network, and each listed host is announced at CRITICAL on every start so it is never forgotten.
SCENARIO("Each host listed in appservice.allow_cleartext_hosts is logged at CRITICAL on start",
         "[homeserver][startup][security][appservice][casa]")
{
    GIVEN("a server that lists two cleartext application-service hosts")
    {
        auto config = config_with({}, {});
        config.appservice().allow_cleartext_hosts = {"bridge.internal", "Host.Docker.Internal"};

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("each host is announced once at CRITICAL, by name")
            {
                REQUIRE(started.started);
                auto const text = capture.text();
                REQUIRE(lines_with(text, "CRITICAL", "appservice.cleartext_host_allowed", "bridge.internal") == 1U);
                REQUIRE(lines_with(text, "CRITICAL", "appservice.cleartext_host_allowed", "Host.Docker.Internal") ==
                        1U);
            }
        }
    }

    GIVEN("a server at its defaults, which lists none")
    {
        auto const config = config_with({}, {});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("no cleartext application-service host is announced")
            {
                REQUIRE(started.started);
                REQUIRE_FALSE(capture.has_line("CRITICAL", "appservice.cleartext_host_allowed"));
            }
        }
    }
}

// ADR-0891: the retired security.registration.token_file key no longer stops the server, so a package upgrade that
// keeps it does not take the server down. Its file is never read, and the key is announced at CRITICAL, with the path,
// on every start until the operator removes it.
SCENARIO("The retired registration token file key is logged at CRITICAL on start, and its file is never read",
         "[homeserver][startup][security][registration][casa]")
{
    GIVEN("a server whose configuration still names a token file that does not exist")
    {
        auto registration = merovingian::config::RegistrationSecurityConfig{};
        registration.enabled = true;
        registration.retired_token_file = std::string{"/nonexistent/merovingian/registration-token"};
        auto const config = config_with(std::move(registration), {});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("it starts without reading the file, and announces the key once at CRITICAL with its path")
            {
                REQUIRE(started.started);
                REQUIRE(lines_with(capture.text(), "CRITICAL", "registration.token_file_ignored",
                                   "/nonexistent/merovingian/registration-token") == 1U);
            }
        }
    }

    GIVEN("a server at its defaults, which names no token file")
    {
        auto const config = config_with({}, {});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("no retired token file is announced")
            {
                REQUIRE(started.started);
                REQUIRE_FALSE(capture.has_line("CRITICAL", "registration.token_file_ignored"));
            }
        }
    }
}

SCENARIO("Turning off the federation worker's hardening is logged at CRITICAL on start",
         "[homeserver][startup][security][federation][casa]")
{
    GIVEN("a federating server with federation.worker.apply_hardening=false")
    {
        auto config = config_with({}, {});
        config.federation_worker().apply_hardening = false;

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("it announces the key once at CRITICAL, as exception E3 requires (ADR-0894)")
            {
                REQUIRE(started.started);
                REQUIRE(lines_with(capture.text(), "CRITICAL", "federation.worker_hardening_disabled",
                                   "apply_hardening=false") == 1U);
            }
        }
    }

    GIVEN("a server at its defaults")
    {
        auto const config = config_with({}, {});

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("nothing is announced")
            {
                REQUIRE(started.started);
                REQUIRE_FALSE(capture.has_line("CRITICAL", "federation.worker_hardening_disabled"));
            }
        }
    }

    GIVEN("a non-federating server with the key off, which starts no worker")
    {
        auto config = config_with({}, {});
        config.federation_worker().apply_hardening = false;
        config.security().federation.enabled = false;

        WHEN("it starts")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto started = merovingian::homeserver::start_client_server(config);

            THEN("nothing is announced")
            {
                REQUIRE(started.started);
                REQUIRE_FALSE(capture.has_line("CRITICAL", "federation.worker_hardening_disabled"));
            }
        }
    }
}
