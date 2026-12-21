// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G3 (ADR-0887): the operator routes' own listener, `listeners.admin.*`. Config validation enforces
// `observability::admin_surface_is_safe`: loopback in cleartext, or a private address with TLS, and never a bind the
// client or federation listener uses.
#include "merovingian/config/AdminListenerConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/ConfigValidationFinding.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/ReloadChange.hpp"
#include "merovingian/config/ReloadPlan.hpp"
#include "merovingian/config/ReloadPolicy.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

[[nodiscard]] auto config_with(merovingian::config::ListenersConfig listeners) -> merovingian::config::Config
{
    return merovingian::config::Config{merovingian::config::ServerConfig{},
                                       std::move(listeners),
                                       merovingian::config::DatabaseConfig{},
                                       merovingian::config::SecurityConfig{},
                                       {},
                                       {}};
}

[[nodiscard]] auto admin_findings(merovingian::config::Config const& config) -> std::vector<std::string>
{
    auto fields = std::vector<std::string>{};
    for (auto const& finding : merovingian::config::validate(config))
    {
        if (finding.field.starts_with("listeners.admin."))
        {
            fields.push_back(finding.field);
        }
    }
    return fields;
}

[[nodiscard]] auto admin_listener(std::string bind, bool tls) -> merovingian::config::ListenersConfig
{
    auto listeners = merovingian::config::ListenersConfig{};
    listeners.admin.bind = std::move(bind);
    listeners.admin.tls = tls;
    if (tls)
    {
        listeners.admin.tls_certificate_file = "/etc/merovingian/admin.pem";
        listeners.admin.tls_private_key_file = "/etc/merovingian/admin.key";
    }
    return listeners;
}

} // namespace

SCENARIO("The admin listener is on by default, in cleartext on loopback port 8010", "[config][admin][g3]")
{
    GIVEN("a default listeners section")
    {
        auto const listeners = merovingian::config::ListenersConfig{};

        WHEN("the config is validated")
        {
            auto const config = config_with(listeners);

            THEN("the admin listener is enabled on 127.0.0.1:8010 without TLS or a scrape token, and is valid")
            {
                REQUIRE(listeners.admin.enabled);
                REQUIRE(listeners.admin.bind == "127.0.0.1:8010");
                REQUIRE_FALSE(listeners.admin.tls);
                REQUIRE(listeners.admin.metrics_token_file.empty());
                REQUIRE(admin_findings(config).empty());
                REQUIRE(merovingian::config::is_valid(config));
            }
        }
    }
}

SCENARIO("Every listeners.admin key is parsed", "[config][admin][g3][parser]")
{
    GIVEN("a config file naming every admin listener key")
    {
        constexpr auto text = std::string_view{"listeners.admin.enabled=false\n"
                                               "listeners.admin.bind=10.1.2.3:9443\n"
                                               "listeners.admin.tls=true\n"
                                               "listeners.admin.tls_certificate_file=/etc/merovingian/admin.pem\n"
                                               "listeners.admin.tls_private_key_file=/etc/merovingian/admin.key\n"
                                               "listeners.admin.metrics_token_file=/etc/merovingian/metrics-token\n"};

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::config::parse_key_value_config(text);
            auto const& admin = parsed.config.listeners().admin;

            THEN("each value lands in the admin listener section")
            {
                REQUIRE_FALSE(admin.enabled);
                REQUIRE(admin.bind == "10.1.2.3:9443");
                REQUIRE(admin.tls);
                REQUIRE(admin.tls_certificate_file == "/etc/merovingian/admin.pem");
                REQUIRE(admin.tls_private_key_file == "/etc/merovingian/admin.key");
                REQUIRE(admin.metrics_token_file == "/etc/merovingian/metrics-token");
            }
        }
    }
}

SCENARIO("A malformed listeners.admin boolean is refused at parse time", "[config][admin][g3][parser]")
{
    GIVEN("a non-boolean listeners.admin.enabled and listeners.admin.tls")
    {
        constexpr auto text = std::string_view{"listeners.admin.enabled=maybe\nlisteners.admin.tls=yes please\n"};

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::config::parse_key_value_config(text);
            auto const names = [&parsed](std::string_view field) {
                return std::ranges::any_of(parsed.findings, [field](auto const& finding) {
                    return finding.field == field;
                });
            };

            THEN("both keys are reported")
            {
                REQUIRE(names("listeners.admin.enabled"));
                REQUIRE(names("listeners.admin.tls"));
            }
        }
    }
}

SCENARIO("The admin listener may bind a private address only with TLS", "[config][admin][g3][security]")
{
    GIVEN("private-address admin listeners with and without TLS, and a cleartext loopback IPv6 one")
    {
        auto const private_tls = config_with(admin_listener("10.20.30.40:9443", true));
        auto const private_cleartext = config_with(admin_listener("192.168.5.6:8010", false));
        auto const ipv6_loopback = config_with(admin_listener("[::1]:8010", false));
        auto const ula_tls = config_with(admin_listener("[fd00::10]:9443", true));

        WHEN("they are validated")
        {
            THEN("TLS on a private address and cleartext loopback are accepted; private cleartext is refused")
            {
                REQUIRE(admin_findings(private_tls).empty());
                REQUIRE(admin_findings(ipv6_loopback).empty());
                REQUIRE(admin_findings(ula_tls).empty());
                REQUIRE(admin_findings(private_cleartext) == std::vector<std::string>{"listeners.admin.bind"});
            }
        }
    }
}

SCENARIO("The admin listener never binds a public, wildcard or named address", "[config][admin][g3][security]")
{
    GIVEN("admin listeners on public, wildcard, link-local and named binds, all with TLS")
    {
        WHEN("each is validated")
        {
            THEN("each is refused on listeners.admin.bind")
            {
                for (auto const* bind : {"0.0.0.0:8010", "[::]:8010", "203.0.113.9:8010", "169.254.0.1:8010",
                                         "[fe80::1]:8010", "localhost:8010", "admin.example.org:8010", "8010",
                                         "127.0.0.1:0", "127.0.0.1:"})
                {
                    INFO(bind);
                    REQUIRE(admin_findings(config_with(admin_listener(bind, true))) ==
                            std::vector<std::string>{"listeners.admin.bind"});
                }
            }
        }
    }
}

SCENARIO("The admin listener's TLS needs a certificate and a key", "[config][admin][g3][security]")
{
    GIVEN("a private TLS admin listener with no certificate or key")
    {
        auto listeners = admin_listener("10.0.0.7:9443", true);
        listeners.admin.tls_certificate_file.clear();
        listeners.admin.tls_private_key_file.clear();

        WHEN("it is validated")
        {
            auto const findings = admin_findings(config_with(std::move(listeners)));

            THEN("both files are reported")
            {
                REQUIRE(std::ranges::find(findings, std::string_view{"listeners.admin.tls_certificate_file"}) !=
                        findings.end());
                REQUIRE(std::ranges::find(findings, std::string_view{"listeners.admin.tls_private_key_file"}) !=
                        findings.end());
            }
        }
    }
}

SCENARIO("The admin listener never shares a bind with the client or federation listener",
         "[config][admin][g3][security]")
{
    GIVEN("admin listeners on the client's and the federation listener's binds")
    {
        auto on_client = merovingian::config::ListenersConfig{};
        on_client.admin.bind = on_client.client.bind;
        auto on_federation = merovingian::config::ListenersConfig{};
        on_federation.admin.bind = on_federation.federation.bind;

        WHEN("they are validated")
        {
            THEN("each is refused on listeners.admin.bind")
            {
                REQUIRE(admin_findings(config_with(on_client)) == std::vector<std::string>{"listeners.admin.bind"});
                REQUIRE(admin_findings(config_with(on_federation)) ==
                        std::vector<std::string>{"listeners.admin.bind"});
            }
        }
    }

    GIVEN("admin listeners whose bind is the client's spelled another way, or under the client's wildcard")
    {
        struct Case final
        {
            std::string_view client;
            std::string_view admin;
        };
        auto const cases = std::array{
            Case{"[0:0:0:0:0:0:0:1]:8010", "[::1]:8010"    },
            Case{"::1:8010",               "[::1]:8010"    },
            Case{"0.0.0.0:8010",           "127.0.0.1:8010"},
            Case{"[::]:8010",              "127.0.0.1:8010"},
            Case{"localhost:8010",         "127.0.0.1:8010"},
            Case{"127.000.000.001:8010",   "127.0.0.1:8010"},
            Case{"[::ffff:127.0.0.1]:8010", "127.0.0.1:8010"},
        };

        WHEN("they are validated")
        {
            THEN("each is refused on listeners.admin.bind, because the two listeners would need one socket")
            {
                for (auto const& entry : cases)
                {
                    auto listeners = merovingian::config::ListenersConfig{};
                    listeners.client.bind = std::string{entry.client};
                    listeners.admin.bind = std::string{entry.admin};
                    INFO(std::string{entry.client} + " / " + std::string{entry.admin});
                    REQUIRE(admin_findings(config_with(listeners)) == std::vector<std::string>{"listeners.admin.bind"});
                }
            }
        }
    }

    GIVEN("an admin listener on the client's address with another port, and one on [::1] beside an IPv4 wildcard")
    {
        auto other_port = merovingian::config::ListenersConfig{};
        other_port.client.bind = "127.0.0.1:8008";
        other_port.admin.bind = "127.0.0.1:8010";
        auto other_family = merovingian::config::ListenersConfig{};
        other_family.client.bind = "0.0.0.0:8010";
        other_family.admin.bind = "[::1]:8010";

        WHEN("they are validated")
        {
            THEN("neither is refused")
            {
                REQUIRE(admin_findings(config_with(other_port)).empty());
                REQUIRE(admin_findings(config_with(other_family)).empty());
            }
        }
    }
}

SCENARIO("A disabled admin listener is not judged", "[config][admin][g3]")
{
    GIVEN("a disabled admin listener with a public bind")
    {
        auto listeners = admin_listener("0.0.0.0:8010", false);
        listeners.admin.enabled = false;

        WHEN("it is validated")
        {
            THEN("nothing is reported for it")
            {
                REQUIRE(admin_findings(config_with(listeners)).empty());
            }
        }
    }
}

SCENARIO("Changing an admin listener key needs a restart", "[config][admin][g3][reload]")
{
    GIVEN("every listeners.admin key")
    {
        WHEN("its reload policy is asked")
        {
            THEN("each needs a restart")
            {
                for (auto const* key : {"listeners.admin.enabled", "listeners.admin.bind", "listeners.admin.tls",
                                        "listeners.admin.tls_certificate_file", "listeners.admin.tls_private_key_file",
                                        "listeners.admin.metrics_token_file"})
                {
                    INFO(key);
                    REQUIRE(merovingian::config::reload_policy_for_key(key) ==
                            merovingian::config::ReloadPolicy::restart_required);
                }
            }
        }
    }

    GIVEN("a config in which one listeners.admin key at a time differs from the defaults")
    {
        using Admin = merovingian::config::AdminListenerConfig;
        struct Change final
        {
            std::string_view key;
            void (*apply)(Admin&);
        };
        auto const changes = std::array{
            Change{"listeners.admin.enabled", [](Admin& admin) { admin.enabled = !admin.enabled; }},
            Change{"listeners.admin.bind", [](Admin& admin) { admin.bind = "[::1]:8011"; }},
            Change{"listeners.admin.tls", [](Admin& admin) { admin.tls = !admin.tls; }},
            Change{"listeners.admin.tls_certificate_file", [](Admin& admin) { admin.tls_certificate_file = "/c.pem"; }},
            Change{"listeners.admin.tls_private_key_file", [](Admin& admin) { admin.tls_private_key_file = "/k.pem"; }},
            Change{"listeners.admin.metrics_token_file", [](Admin& admin) { admin.metrics_token_file = "/token.txt"; }},
        };

        WHEN("a reload plan is built against the defaults")
        {
            THEN("the plan names that key, and only that key, as needing a restart")
            {
                for (auto const& change : changes)
                {
                    auto listeners = merovingian::config::ListenersConfig{};
                    change.apply(listeners.admin);
                    auto const plan = merovingian::config::build_reload_plan(config_with({}), config_with(listeners));
                    INFO(change.key);
                    REQUIRE(plan.changes().size() == 1U);
                    REQUIRE(plan.changes().front().key == change.key);
                    REQUIRE(plan.changes().front().policy == merovingian::config::ReloadPolicy::restart_required);
                }
            }
        }
    }
}
