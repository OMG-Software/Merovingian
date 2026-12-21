// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// server.turn.ttl_seconds: the lifetime of a TURN credential is at most 24 hours. With
// server.turn.shared_secret_file each credential is a stateless HMAC (ADR-0480) that the server cannot revoke, and
// CASA v2.1.1 requirement 2.2.3 (ASVS 4.0.3 3.3.2) requires such a token to expire within 24 hours of being issued.
// See docs/casa-requirements.md, row 2.2.3. This is a project-level check, not a Matrix v1.19 rule.

#include "merovingian/config/Config.hpp"
#include "merovingian/config/ConfigParseResult.hpp"
#include "merovingian/config/ConfigParser.hpp"
#include "merovingian/config/ConfigValidationFinding.hpp"
#include "merovingian/config/ServerConfig.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace
{

constexpr auto ttl_key = std::string_view{"server.turn.ttl_seconds"};

// The findings validate() reports for `field`.
[[nodiscard]] auto findings_for(std::vector<merovingian::config::ConfigValidationFinding> const& findings,
                                std::string_view field) -> std::vector<merovingian::config::ConfigValidationFinding>
{
    auto matching = std::vector<merovingian::config::ConfigValidationFinding>{};
    for (auto const& finding : findings)
    {
        if (finding.field == field)
        {
            matching.push_back(finding);
        }
    }
    return matching;
}

// A shared-secret TURN configuration, the mode whose credentials cannot be revoked, with `ttl` as the lifetime.
[[nodiscard]] auto parse_shared_secret_ttl(std::string_view ttl) -> merovingian::config::ConfigParseResult
{
    return merovingian::config::parse_key_value_config("server.turn.uris=turn:turn.example.org:3478\n"
                                                       "server.turn.shared_secret_file=/run/secrets/turn\n"
                                                       "server.turn.ttl_seconds=" +
                                                       std::string{ttl} + "\n");
}

// A static-credential TURN configuration with `ttl` as the advertised lifetime.
[[nodiscard]] auto parse_static_ttl(std::string_view ttl) -> merovingian::config::ConfigParseResult
{
    return merovingian::config::parse_key_value_config("server.turn.server=turn:turn.example.org:3478\n"
                                                       "server.turn.username=u\n"
                                                       "server.turn.password=p\n"
                                                       "server.turn.ttl_seconds=" +
                                                       std::string{ttl} + "\n");
}

} // namespace

SCENARIO("server.turn.ttl_seconds accepts a lifetime of up to 24 hours", "[config][turn][turn-ttl][security]")
{
    GIVEN("a shared-secret TURN configuration with server.turn.ttl_seconds=86400, exactly 24 hours")
    {
        auto const parsed = parse_shared_secret_ttl("86400");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the lifetime is kept and nothing is reported")
            {
                REQUIRE(parsed.findings.empty());
                CHECK(parsed.config.server().turn.ttl_seconds == 86400U);
                CHECK(findings_for(findings, ttl_key).empty());
                CHECK(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("a shared-secret TURN configuration with server.turn.ttl_seconds=1, the shortest lifetime")
    {
        auto const parsed = parse_shared_secret_ttl("1");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("it is accepted")
            {
                REQUIRE(parsed.findings.empty());
                CHECK(parsed.config.server().turn.ttl_seconds == 1U);
                CHECK(findings_for(findings, ttl_key).empty());
                CHECK(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("a configuration that does not set server.turn.ttl_seconds")
    {
        auto const parsed = merovingian::config::parse_key_value_config("");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the default is the 24-hour maximum and nothing is reported")
            {
                CHECK(parsed.config.server().turn.ttl_seconds == merovingian::config::max_turn_credential_ttl_seconds);
                CHECK(merovingian::config::max_turn_credential_ttl_seconds == 86400U);
                CHECK(findings_for(findings, ttl_key).empty());
            }
        }
    }
}

SCENARIO("server.turn.ttl_seconds refuses a lifetime longer than 24 hours", "[config][turn][turn-ttl][security]")
{
    GIVEN("a shared-secret TURN configuration with server.turn.ttl_seconds=86401, one second over 24 hours")
    {
        auto const parsed = parse_shared_secret_ttl("86401");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the configuration is refused with one finding on server.turn.ttl_seconds that names the range")
            {
                // The parser keeps the value; validate() refuses it, and the parse result carries that finding.
                CHECK(parsed.config.server().turn.ttl_seconds == 86401U);
                CHECK(findings_for(parsed.findings, ttl_key).size() == 1U);
                auto const ttl_findings = findings_for(findings, ttl_key);
                REQUIRE(ttl_findings.size() == 1U);
                CHECK(ttl_findings.front().message == "must be between 1 and 86400");
                CHECK_FALSE(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("a shared-secret TURN configuration with server.turn.ttl_seconds=4294967295, the largest value it parses")
    {
        auto const parsed = parse_shared_secret_ttl("4294967295");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the configuration is refused")
            {
                // The parser keeps the value; validate() refuses it, and the parse result carries that finding.
                CHECK(parsed.config.server().turn.ttl_seconds == 4294967295U);
                CHECK(findings_for(parsed.findings, ttl_key).size() == 1U);
                CHECK(findings_for(findings, ttl_key).size() == 1U);
                CHECK_FALSE(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("a static-credential TURN configuration with server.turn.ttl_seconds=86401")
    {
        auto const parsed = parse_static_ttl("86401");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("the same limit applies, so changing the credential mode cannot keep a longer lifetime")
            {
                // The parser keeps the value; validate() refuses it, and the parse result carries that finding.
                CHECK(parsed.config.server().turn.ttl_seconds == 86401U);
                CHECK(findings_for(parsed.findings, ttl_key).size() == 1U);
                CHECK(findings_for(findings, ttl_key).size() == 1U);
                CHECK_FALSE(merovingian::config::is_valid(parsed.config));
            }
        }
    }

    GIVEN("server.turn.ttl_seconds=86401 with no TURN server configured")
    {
        auto const parsed = merovingian::config::parse_key_value_config("server.turn.ttl_seconds=86401\n");

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(parsed.config);

            THEN("it is refused too, so a later TURN server cannot inherit an over-long lifetime")
            {
                // The parser keeps the value; validate() refuses it, and the parse result carries that finding.
                CHECK(parsed.config.server().turn.ttl_seconds == 86401U);
                CHECK(findings_for(parsed.findings, ttl_key).size() == 1U);
                CHECK(findings_for(findings, ttl_key).size() == 1U);
                CHECK_FALSE(merovingian::config::is_valid(parsed.config));
            }
        }
    }
}
