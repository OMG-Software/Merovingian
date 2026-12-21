// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// server.push.allowed_gateway_hosts: the push gateway hosts a pusher may name (CASA 7.1.2, G8, ADR-0889).
// Project rule, not in the Matrix v1.19 spec: the Push Gateway API defines no check that a gateway wants a server's
// notifications, so the operator lists the gateways instead.

#include "merovingian/config/Config.hpp"
#include "merovingian/config/ConfigParseResult.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/ConfigValidationFinding.hpp"
#include "merovingian/config/ReloadPlan.hpp"
#include "merovingian/config/ReloadPolicy.hpp"
#include "merovingian/config/ServerConfig.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace
{

[[nodiscard]] auto has_finding(std::vector<merovingian::config::ConfigValidationFinding> const& findings,
                               std::string_view field) -> bool
{
    for (auto const& finding : findings)
    {
        if (finding.field == field)
        {
            return true;
        }
    }
    return false;
}

[[nodiscard]] auto parse_hosts(std::string const& hosts) -> merovingian::config::ConfigParseResult
{
    return merovingian::config::parse_key_value_config("server.push.allowed_gateway_hosts=" + hosts + "\n");
}

// `count` distinct host names, comma-separated.
[[nodiscard]] auto numbered_hosts(int count) -> std::string
{
    auto list = std::string{};
    for (int i = 0; i < count; ++i)
    {
        list += (i == 0 ? "" : ",");
        list += "push" + std::to_string(i) + ".example.org";
    }
    return list;
}

} // namespace

SCENARIO("server.push.allowed_gateway_hosts defaults to matrix.org and takes the operator's list", "[config][push][g8]")
{
    GIVEN("a config that does not set the key")
    {
        auto const text = std::string{"server.push.enabled=true\n"};

        WHEN("it is parsed")
        {
            auto const parsed = merovingian::config::parse_key_value_config(text);

            THEN("matrix.org is the one allowed host and the config is valid")
            {
                REQUIRE(merovingian::config::is_valid(parsed.config));
                CHECK(parsed.config.server().push.allowed_gateway_hosts == std::vector<std::string>{"matrix.org"});
            }
        }
    }

    GIVEN("a list of two hosts")
    {
        auto const hosts = std::string{"push.example.org, matrix.org"};

        WHEN("it is parsed")
        {
            auto const parsed = parse_hosts(hosts);

            THEN("both are kept in order, replacing the default, and nothing is reported")
            {
                REQUIRE(merovingian::config::is_valid(parsed.config));
                REQUIRE(parsed.findings.empty());
                CHECK(parsed.config.server().push.allowed_gateway_hosts ==
                      std::vector<std::string>{"push.example.org", "matrix.org"});
            }
        }
    }

    GIVEN("an empty value")
    {
        auto const hosts = std::string{};

        WHEN("it is parsed")
        {
            auto const parsed = parse_hosts(hosts);

            THEN("the list is empty, so every http pusher is refused, and the config is valid")
            {
                REQUIRE(merovingian::config::is_valid(parsed.config));
                CHECK(parsed.config.server().push.allowed_gateway_hosts.empty());
            }
        }
    }

    GIVEN("the key's name")
    {
        auto const key = std::string_view{"server.push.allowed_gateway_hosts"};

        WHEN("its reload policy is looked up")
        {
            auto const policy = merovingian::config::reload_policy_for_key(key);

            THEN("a change to the list needs a restart, as every server.push key does")
            {
                CHECK(policy == merovingian::config::ReloadPolicy::restart_required);
            }
        }
    }
}

SCENARIO("server.push.allowed_gateway_hosts refuses anything but distinct lowercase host names", "[config][push][g8]")
{
    GIVEN("entries that are lowercase host names")
    {
        auto const good =
            std::vector<std::string>{"matrix.org",  "push.example.org",      "localhost",
                                     "a-b.example", "xn--bcher-kva.example", std::string(63U, 'a') + ".example"};

        WHEN("each is parsed and validated on its own")
        {
            THEN("each is accepted")
            {
                for (auto const& entry : good)
                {
                    CAPTURE(entry);
                    auto const parsed = parse_hosts(entry);
                    CHECK_FALSE(has_finding(parsed.findings, "server.push.allowed_gateway_hosts"));
                    CHECK(merovingian::config::is_valid(parsed.config));
                }
            }
        }
    }

    GIVEN("entries that are not, each of which delivery could never match or would match too widely")
    {
        auto const bad =
            std::vector<std::string>{"Matrix.org", "matrix.org.", "*.matrix.org", "https://matrix.org",
                                     "matrix.org:443", "matrix.org/_matrix/push/v1/notify", "[2001:db8::1]",
                                     "-matrix.org", "matrix-.org", "matrix..org", ".matrix.org", "user@matrix.org",
                                     "matrix_org", std::string(64U, 'a') + ".example", std::string(250U, 'a') + ".org",
                                     // Address literals in every form an IPv4 parser accepts: an
                                     // entry names a host, never an address (ADR-0889).
                                     "203.0.113.10", "127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1"};

        WHEN("each is parsed and validated on its own")
        {
            THEN("each is refused, never repaired")
            {
                for (auto const& entry : bad)
                {
                    CAPTURE(entry);
                    auto const parsed = parse_hosts(entry);
                    CHECK(
                        has_finding(merovingian::config::validate(parsed.config), "server.push.allowed_gateway_hosts"));
                    CHECK_FALSE(merovingian::config::is_valid(parsed.config));
                }
            }
        }
    }

    GIVEN("a host listed twice")
    {
        auto const hosts = std::string{"matrix.org,push.example.org,matrix.org"};

        WHEN("the list is parsed and validated")
        {
            auto const parsed = parse_hosts(hosts);

            THEN("the list is refused")
            {
                CHECK(has_finding(merovingian::config::validate(parsed.config), "server.push.allowed_gateway_hosts"));
                CHECK_FALSE(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("64 hosts, then 65")
    {
        auto const at_cap_text = numbered_hosts(64);
        auto const over_cap_text = numbered_hosts(65);

        WHEN("each list is parsed and validated")
        {
            auto const at_cap = parse_hosts(at_cap_text);
            auto const over_cap = parse_hosts(over_cap_text);

            THEN("64 are accepted and 65 are refused")
            {
                CHECK(merovingian::config::is_valid(at_cap.config));
                CHECK(has_finding(merovingian::config::validate(over_cap.config), "server.push.allowed_gateway_hosts"));
            }
        }
    }
}

SCENARIO("a change to server.push.allowed_gateway_hosts appears in the reload plan as needing a restart",
         "[config][push][reload][g8]")
{
    GIVEN("two configs that differ only in the gateway list")
    {
        auto const current = merovingian::config::parse_key_value_config("server.push.enabled=true\n").config;
        auto const next =
            merovingian::config::parse_key_value_config(
                "server.push.enabled=true\nserver.push.allowed_gateway_hosts=matrix.org,push.example.org\n")
                .config;

        WHEN("the reload plan is built")
        {
            auto const plan = merovingian::config::build_reload_plan(current, next);

            THEN("it names the key once, as a restart-required change")
            {
                REQUIRE(plan.changes().size() == 1U);
                CHECK(plan.changes()[0].key == "server.push.allowed_gateway_hosts");
                CHECK(plan.changes()[0].policy == merovingian::config::ReloadPolicy::restart_required);
                CHECK(plan.has_restart_required_changes());
            }
        }
    }

    GIVEN("two configs with the same list")
    {
        auto const text = std::string{"server.push.allowed_gateway_hosts=push.example.org\n"};
        auto const current = merovingian::config::parse_key_value_config(text).config;
        auto const next = merovingian::config::parse_key_value_config(text).config;

        WHEN("the reload plan is built")
        {
            auto const plan = merovingian::config::build_reload_plan(current, next);

            THEN("it has no change")
            {
                CHECK_FALSE(plan.has_changes());
            }
        }
    }
}
