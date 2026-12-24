// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/ConfigParser.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

SCENARIO("Key-value config parser preserves secure defaults for empty input", "[config][parser]")
{
    GIVEN("empty config input")
    {
        auto const input = std::string{};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("secure defaults are preserved")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.server().server_name == "example.org");
                REQUIRE(result.config.security().encryption.default_for_new_rooms);
            }
        }
    }
}

SCENARIO("Key-value config parser applies known scalar values", "[config][parser]")
{
    GIVEN("config input with known scalar values")
    {
        auto const input = std::string{"server.name=matrix.example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "listeners.client.bind=127.0.0.1:9008\n"
                                       "database.pool_size=32\n"
                                       "security.federation.default_policy=deny\n"
                                       "security.federation.allowed_servers=matrix.org\n"
                                       "security.federation.max_transaction_size=8MiB\n"
                                       "security.federation.max_transaction_pdus=50\n"
                                       "security.federation.max_transaction_edus=100\n"
                                       "security.federation.per_origin_transaction_rate=60/60s\n"
                                       "security.federation.per_origin_pdu_rate=300/60s\n"
                                       "security.federation.per_origin_edu_rate=900/60s\n"
                                       "security.federation.per_origin_request_rate=700/60s\n"
                                       "security.federation.remote_timeout=45s\n"
                                       "security.secrets.master_key_file=/etc/merovingian/master.key\n"
                                       "security.media.max_upload_size=25MiB\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the scalar values are applied")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.server().server_name == "matrix.example.org");
                REQUIRE(result.config.listeners().client.bind == "127.0.0.1:9008");
                REQUIRE(result.config.database().pool_size == 32U);
                REQUIRE(result.config.security().federation.default_policy == "deny");
                REQUIRE(result.config.security().federation.allowed_servers.size() == 1U);
                REQUIRE(result.config.security().federation.allowed_servers.front() == "matrix.org");
                REQUIRE(result.config.security().federation.max_transaction_size == "8MiB");
                REQUIRE(result.config.security().federation.max_transaction_pdus == 50U);
                REQUIRE(result.config.security().federation.max_transaction_edus == 100U);
                REQUIRE(result.config.security().federation.per_origin_transaction_rate.max_requests == 60U);
                REQUIRE(result.config.security().federation.per_origin_pdu_rate.max_requests == 300U);
                REQUIRE(result.config.security().federation.per_origin_edu_rate.max_requests == 900U);
                REQUIRE(result.config.security().federation.per_origin_request_rate.max_requests == 700U);
                REQUIRE(result.config.security().federation.remote_timeout == "45s");
                REQUIRE(result.config.security().secrets.master_key_file == "/etc/merovingian/master.key");
                REQUIRE(result.config.security().media.max_upload_size == "25MiB");
            }
        }
    }
}

SCENARIO("Key-value config parser applies booleans and lists", "[config][parser]")
{
    GIVEN("config input with booleans and lists")
    {
        auto const input = std::string{"server.trusted_proxies=127.0.0.1, 10.0.0.1\n"
                                       "listeners.client.tls=true\n"
                                       "listeners.client.tls_certificate_file=/etc/merovingian/client.crt\n"
                                       "listeners.client.tls_private_key_file=/etc/merovingian/client.key\n"
                                       "security.media.enable_av_scanner=false\n"
                                       "security.media.remote_fetch_enabled=true\n"
                                       "security.media.local_upload_policy=allow\n"
                                       "security.media.remote_fetch_media_policy=deny\n"
                                       "security.trust_safety.enabled=true\n"
                                       "security.trust_safety.policy_server_url=https://policy.example.org/check\n"
                                       "security.trust_safety.policy_server_timeout=7s\n"
                                       "security.trust_safety.policy_server_allow_without_result=true\n"
                                       "security.federation.allowed_servers=matrix.org, example.net\n"
                                       "security.federation.denied_servers=bad.example, abuse.example\n"
                                       "security.federation.deny_ip_ranges=127.0.0.0/8, ::1/128\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the typed values are applied")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.server().trusted_proxies.size() == 2U);
                REQUIRE(result.config.listeners().client.tls);
                REQUIRE(result.config.listeners().client.reverse_proxy);
                REQUIRE(result.config.listeners().client.tls_certificate_file == "/etc/merovingian/client.crt");
                REQUIRE(result.config.listeners().client.tls_private_key_file == "/etc/merovingian/client.key");
                REQUIRE_FALSE(result.config.security().media.enable_av_scanner);
                REQUIRE(result.config.security().media.remote_fetch_enabled);
                REQUIRE(result.config.security().media.local_upload_policy == "allow");
                REQUIRE(result.config.security().media.remote_fetch_media_policy == "deny");
                REQUIRE(result.config.security().trust_safety.enabled);
                REQUIRE(result.config.security().trust_safety.policy_server_url == "https://policy.example.org/check");
                REQUIRE(result.config.security().trust_safety.policy_server_timeout == "7s");
                REQUIRE(result.config.security().trust_safety.policy_server_allow_without_result);
                REQUIRE(result.config.security().federation.allowed_servers.size() == 2U);
                REQUIRE(result.config.security().federation.denied_servers.size() == 2U);
                REQUIRE(result.config.security().federation.deny_ip_ranges.size() == 2U);
            }
        }
    }
}

SCENARIO("Key-value config parser applies TLS certificate paths", "[config][parser][tls]")
{
    GIVEN("config input with client and federation TLS certificate paths")
    {
        auto const input = std::string{"listeners.client.tls=true\n"
                                       "listeners.client.tls_certificate_file=/etc/merovingian/client.pem\n"
                                       "listeners.client.tls_private_key_file=/etc/merovingian/client.key\n"
                                       "listeners.federation.tls=true\n"
                                       "listeners.federation.tls_certificate_file=/etc/merovingian/federation.pem\n"
                                       "listeners.federation.tls_private_key_file=/etc/merovingian/federation.key\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the listener TLS file paths are preserved")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.listeners().client.tls);
                REQUIRE(result.config.listeners().client.tls_certificate_file == "/etc/merovingian/client.pem");
                REQUIRE(result.config.listeners().client.tls_private_key_file == "/etc/merovingian/client.key");
                REQUIRE(result.config.listeners().federation.tls);
                REQUIRE(result.config.listeners().federation.tls_certificate_file == "/etc/merovingian/federation.pem");
                REQUIRE(result.config.listeners().federation.tls_private_key_file == "/etc/merovingian/federation.key");
            }
        }
    }
}

SCENARIO("Key-value config parser applies public listener reverse_proxy declarations", "[config][parser][tls]")
{
    GIVEN("config input with public listeners and reverse_proxy=false")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "listeners.client.bind=0.0.0.0:8443\n"
                                       "listeners.client.tls=true\n"
                                       "listeners.client.reverse_proxy=false\n"
                                       "listeners.client.tls_certificate_file=/etc/merovingian/client.pem\n"
                                       "listeners.client.tls_private_key_file=/etc/merovingian/client.key\n"
                                       "listeners.federation.bind=0.0.0.0:8448\n"
                                       "listeners.federation.tls=true\n"
                                       "listeners.federation.reverse_proxy=false\n"
                                       "listeners.federation.tls_certificate_file=/etc/merovingian/federation.pem\n"
                                       "listeners.federation.tls_private_key_file=/etc/merovingian/federation.key\n"};

        WHEN("the config is parsed and validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the reverse_proxy flags are preserved and the config is valid")
            {
                REQUIRE(result.findings.empty());
                REQUIRE_FALSE(result.config.listeners().client.reverse_proxy);
                REQUIRE_FALSE(result.config.listeners().federation.reverse_proxy);
                REQUIRE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

SCENARIO("Key-value config parser rejects TLS listeners without certificate paths", "[config][parser][tls]")
{
    GIVEN("config input enabling TLS without key material paths")
    {
        auto const input = std::string{"listeners.client.tls=true\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the missing TLS files are reported")
            {
                REQUIRE(result.findings.size() == 2U);
                REQUIRE(result.findings[0].field == "listeners.client.tls_certificate_file");
                REQUIRE(result.findings[1].field == "listeners.client.tls_private_key_file");
            }
        }
    }
}

SCENARIO("Key-value config parser rejects deny-by-default federation without allowed servers", "[config][parser]")
{
    GIVEN("config input with deny-by-default federation and no allowed servers")
    {
        auto const input = std::string{"security.federation.default_policy=deny\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the missing allowed server list is reported")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE(result.findings.front().field == "security.federation.allowed_servers");
            }
        }
    }
}

SCENARIO("Key-value config parser rejects invalid federation server list entries", "[config][parser]")
{
    GIVEN("config input with malformed allowed and denied server entries")
    {
        auto const allowed_input = std::string{"security.federation.allowed_servers=bad server\n"};
        auto const denied_input = std::string{"security.federation.denied_servers=bad/server\n"};

        WHEN("the configs are parsed")
        {
            auto const allowed_result = merovingian::config::parse_key_value_config(allowed_input);
            auto const denied_result = merovingian::config::parse_key_value_config(denied_input);

            THEN("the malformed server names are reported")
            {
                REQUIRE_FALSE(allowed_result.findings.empty());
                REQUIRE(allowed_result.findings.front().field == "security.federation.allowed_servers");
                REQUIRE_FALSE(denied_result.findings.empty());
                REQUIRE(denied_result.findings.front().field == "security.federation.denied_servers");
            }
        }
    }
}

SCENARIO("Key-value config parser rejects invalid federation transaction caps and origin rates", "[config][parser]")
{
    GIVEN("config input with abuse-control values outside allowed bounds")
    {
        auto const pdu_input = std::string{"security.federation.max_transaction_pdus=51\n"};
        auto const edu_input = std::string{"security.federation.max_transaction_edus=101\n"};
        auto const rate_input = std::string{"security.federation.per_origin_transaction_rate=0/60s\n"};

        WHEN("the configs are parsed")
        {
            auto const pdu_result = merovingian::config::parse_key_value_config(pdu_input);
            auto const edu_result = merovingian::config::parse_key_value_config(edu_input);
            auto const rate_result = merovingian::config::parse_key_value_config(rate_input);

            THEN("Matrix count caps and rate-policy syntax are enforced")
            {
                REQUIRE_FALSE(pdu_result.findings.empty());
                REQUIRE(pdu_result.findings.front().field == "security.federation.max_transaction_pdus");
                REQUIRE_FALSE(edu_result.findings.empty());
                REQUIRE(edu_result.findings.front().field == "security.federation.max_transaction_edus");
                REQUIRE_FALSE(rate_result.findings.empty());
                REQUIRE(rate_result.findings.front().field == "security.federation.per_origin_transaction_rate");
            }
        }
    }
}

SCENARIO("Key-value config parser ignores comments and blank lines", "[config][parser]")
{
    GIVEN("config input with comments and blank lines")
    {
        auto const input = std::string{"# comment\n"
                                       "\n"
                                       " server.name = matrix.example.org \n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("comments and blanks are ignored")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.server().server_name == "matrix.example.org");
            }
        }
    }
}

SCENARIO("Key-value config parser rejects unknown keys and malformed lines", "[config][parser]")
{
    GIVEN("config input with unknown and malformed lines")
    {
        auto const input = std::string{"unknown.key=value\n"
                                       "not a key value line\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("both issues are reported")
            {
                REQUIRE(result.findings.size() == 2U);
            }
        }
    }
}

// G1 (CASA 1.1.2, ADR-0886): the token file held one registration token that never expired. ADR-0891: its key is
// accepted, so a package upgrade with the key still set does not stop the server, but only the path is kept, for the
// CRITICAL announcement at start; nothing reads the file.
SCENARIO("Key-value config parser accepts the retired registration token file key and keeps only its path",
         "[config][parser][casa]")
{
    GIVEN("a configuration that still names a registration token file")
    {
        auto const input = std::string{"security.registration.enabled=true\n"
                                       "security.registration.token_file=/etc/merovingian/registration-token\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("it raises no finding and records the path as retired")
            {
                REQUIRE(result.findings.empty());
                auto const& retired = result.config.security().registration.retired_token_file;
                REQUIRE(retired.has_value());
                REQUIRE(retired.value_or(std::string{}) == "/etc/merovingian/registration-token");
            }
        }
    }

    GIVEN("a configuration that does not name one")
    {
        auto const input = std::string{"security.registration.enabled=true\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("no retired path is recorded")
            {
                REQUIRE_FALSE(result.config.security().registration.retired_token_file.has_value());
            }
        }
    }

    GIVEN("a configuration that tries to set the test-only seed token")
    {
        auto const input = std::string{"security.registration.test_seed_token=known-token\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the key is unknown and no seed token is set, so no configuration file can plant a token")
            {
                REQUIRE(result.findings.size() == 1U);
                REQUIRE(result.config.security().registration.test_seed_token.empty());
            }
        }
    }
}

SCENARIO("Key-value config parser rejects duplicate keys", "[config][parser]")
{
    GIVEN("config input with duplicate keys")
    {
        auto const input = std::string{"server.name=one.example.org\n"
                                       "server.name=two.example.org\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the duplicate is reported and the first value is retained")
            {
                REQUIRE(result.findings.size() == 1U);
                REQUIRE(result.config.server().server_name == "one.example.org");
            }
        }
    }
}

SCENARIO("Key-value config parser rejects oversized input", "[config][parser]")
{
    GIVEN("config input larger than the configured maximum")
    {
        auto input = std::string(merovingian::config::max_config_bytes + 1U, '#');

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the oversized input is rejected")
            {
                REQUIRE(result.findings.size() == 1U);
            }
        }
    }
}

SCENARIO("Key-value config parser rejects oversized lines", "[config][parser]")
{
    GIVEN("config input with an oversized line")
    {
        auto const input = std::string{"server.name="} + std::string(merovingian::config::max_config_line_bytes, 'a');

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the oversized line is rejected")
            {
                REQUIRE_FALSE(result.findings.empty());
            }
        }
    }
}

SCENARIO("Key-value config parser rejects invalid typed values", "[config][parser]")
{
    GIVEN("config input with invalid typed values")
    {
        auto const input = std::string{"listeners.client.tls=yes\n"
                                       "database.pool_size=-1\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("each invalid value is reported")
            {
                REQUIRE(result.findings.size() == 2U);
            }
        }
    }
}

SCENARIO("Key-value config parser validates parsed insecure settings", "[config][parser]")
{
    GIVEN("config input with insecure settings")
    {
        auto const input = std::string{"server.public_baseurl=http://matrix.example.org\n"
                                       "listeners.client.bind=0.0.0.0:8008\n"
                                       "security.registration.enabled=true\n"
                                       "security.registration.require_token=false\n"
                                       "security.federation.max_transaction_size=unbounded\n"
                                       "security.federation.remote_timeout=forever\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("validation findings are reported")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE_FALSE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

SCENARIO("Key-value config parser applies CORS policy keys", "[config][parser][cors]")
{
    GIVEN("a config with the CORS keys set to non-default values")
    {
        auto const input =
            std::string{"server.name=example.org\n"
                        "server.public_baseurl=https://matrix.example.org\n"
                        "server.cors.allowed_origins=https://app.example.com, https://other.example.com\n"
                        "server.cors.allow_methods=GET, POST, PUT, DELETE, OPTIONS\n"
                        "server.cors.allow_headers=authorization, content-type\n"
                        "server.cors.allow_credentials=false\n"
                        "server.cors.max_age=3600\n"};
        WHEN("the config is parsed and validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);
            REQUIRE(result.findings.empty());

            THEN("the CORS policy is round-tripped into the config struct")
            {
                REQUIRE(result.config.server().cors.allowed_origins.size() == 2U);
                REQUIRE(result.config.server().cors.allowed_origins.front() == "https://app.example.com");
                REQUIRE(result.config.server().cors.allow_methods == "GET, POST, PUT, DELETE, OPTIONS");
                REQUIRE(result.config.server().cors.allow_headers == "authorization, content-type");
                REQUIRE(result.config.server().cors.allow_credentials == false);
                REQUIRE(result.config.server().cors.max_age == 3600U);
            }
        }
    }
}

SCENARIO("Key-value config parser rejects wildcard origin with credentials enabled", "[config][parser][cors]")
{
    GIVEN("a config combining wildcard '*' with allow_credentials=true")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "server.cors.allowed_origins=*\n"
                                       "server.cors.allow_credentials=true\n"};
        WHEN("the config is validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);
            auto const findings = merovingian::config::validate(result.config);

            THEN("a finding names the offending field")
            {
                auto found = false;
                for (auto const& f : findings)
                {
                    if (f.field == "server.cors.allowed_origins")
                    {
                        found = true;
                        break;
                    }
                }
                REQUIRE(found);
            }
        }
    }
}

SCENARIO("Key-value config parser applies federation worker shard count", "[config][parser][federation-worker]")
{
    GIVEN("a config with multiple federation worker shards")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "federation.worker.shards=4\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the shard count is stored and the config is valid")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.federation_worker().shards == 4U);
                REQUIRE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

SCENARIO("Key-value config parser rejects zero shards for the federation worker", "[config][parser][federation-worker]")
{
    GIVEN("a config with federation.worker.shards=0")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "federation.worker.shards=0\n"};

        WHEN("the config is parsed and validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("a validation finding names the shards field")
            {
                auto found = false;
                for (auto const& f : merovingian::config::validate(result.config))
                {
                    if (f.field == "federation.worker.shards")
                    {
                        found = true;
                        break;
                    }
                }
                REQUIRE(found);
                REQUIRE_FALSE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

SCENARIO("Key-value config parser rejects zero threads for the federation worker",
         "[config][parser][federation-worker]")
{
    GIVEN("a config with federation.worker.threads=0")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "federation.worker.threads=0\n"};

        WHEN("the config is parsed and validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("a validation finding names the threads field")
            {
                auto found = false;
                for (auto const& f : merovingian::config::validate(result.config))
                {
                    if (f.field == "federation.worker.threads")
                    {
                        found = true;
                        break;
                    }
                }
                REQUIRE(found);
                REQUIRE_FALSE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

SCENARIO("Key-value config parser rejects zero request timeout for the federation worker",
         "[config][parser][federation-worker]")
{
    GIVEN("a config with federation.worker.request_timeout_seconds=0")
    {
        auto const input = std::string{"server.name=example.org\n"
                                       "server.public_baseurl=https://matrix.example.org\n"
                                       "federation.worker.request_timeout_seconds=0\n"};

        WHEN("the config is parsed and validated")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("a validation finding names the request_timeout_seconds field")
            {
                auto found = false;
                for (auto const& f : merovingian::config::validate(result.config))
                {
                    if (f.field == "federation.worker.request_timeout_seconds")
                    {
                        found = true;
                        break;
                    }
                }
                REQUIRE(found);
                REQUIRE_FALSE(merovingian::config::is_valid(result.config));
            }
        }
    }
}

// Regression for #455: parse_i64_value computed the magnitude in a signed
// accumulator and rejected anything above INT64_MAX, so the legal literal
// -9223372036854775808 (INT64_MIN) could not be configured.
SCENARIO("Key-value config parser accepts the full signed 64-bit range", "[config][parser][i64]")
{
    GIVEN("token lifetimes at the extremes of the i64 range")
    {
        auto const input = std::string{"security.access_token_lifetime_ms=-9223372036854775808\n"
                                       "security.refresh_token_lifetime_ms=9223372036854775807\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("INT64_MIN and INT64_MAX both parse without an overflow finding")
            {
                REQUIRE(result.config.security().access_token_lifetime_ms == std::numeric_limits<std::int64_t>::min());
                REQUIRE(result.config.security().refresh_token_lifetime_ms == std::numeric_limits<std::int64_t>::max());
            }
        }
    }
}

SCENARIO("Key-value config parser still rejects i64 values beyond the representable range", "[config][parser][i64]")
{
    GIVEN("token lifetimes one past each end of the i64 range")
    {
        auto const too_negative = std::string{"security.access_token_lifetime_ms=-9223372036854775809\n"};
        auto const too_positive = std::string{"security.access_token_lifetime_ms=9223372036854775808\n"};

        WHEN("the configs are parsed")
        {
            auto const negative_result = merovingian::config::parse_key_value_config(too_negative);
            auto const positive_result = merovingian::config::parse_key_value_config(too_positive);

            THEN("both report a finding instead of wrapping")
            {
                REQUIRE_FALSE(negative_result.findings.empty());
                REQUIRE_FALSE(positive_result.findings.empty());
            }
        }
    }
}

SCENARIO("Key-value config parser applies the per-client connection limits", "[config][parser][connection_limit]")
{
    GIVEN("no per-client connection keys")
    {
        auto const result = merovingian::config::parse_key_value_config(std::string{});

        THEN("the cap is 256 connections and IPv6 clients are grouped by /64")
        {
            REQUIRE(result.config.server().http.max_connections_per_ip == 256U);
            REQUIRE(result.config.server().http.ipv6_client_prefix_length == 64U);
        }
    }

    GIVEN("config input overriding both keys")
    {
        auto const input = std::string{"server.http.max_connections_per_ip=16\n"
                                       "server.http.ipv6_client_prefix_length=56\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the values are applied")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.server().http.max_connections_per_ip == 16U);
                REQUIRE(result.config.server().http.ipv6_client_prefix_length == 56U);
                REQUIRE(merovingian::config::is_valid(result.config));
            }
        }
    }

    GIVEN("out-of-range values")
    {
        auto const inputs = std::vector<std::pair<std::string, std::string>>{
            {"server.http.max_connections_per_ip=0\n",      "server.http.max_connections_per_ip"   },
            {"server.http.max_connections_per_ip=65536\n",  "server.http.max_connections_per_ip"   },
            {"server.http.ipv6_client_prefix_length=0\n",   "server.http.ipv6_client_prefix_length"},
            {"server.http.ipv6_client_prefix_length=129\n", "server.http.ipv6_client_prefix_length"},
        };

        WHEN("each is parsed")
        {
            THEN("each is rejected with a finding and the default is kept")
            {
                for (auto const& [input, field] : inputs)
                {
                    INFO(input);
                    auto const result = merovingian::config::parse_key_value_config(input);
                    REQUIRE(std::ranges::any_of(result.findings, [&](auto const& finding) {
                        return finding.field == field;
                    }));
                    REQUIRE(result.config.server().http.max_connections_per_ip == 256U);
                    REQUIRE(result.config.server().http.ipv6_client_prefix_length == 64U);
                }
            }
        }
    }
}

SCENARIO("Key-value config parser applies the main request pool size", "[config][parser][http-1]")
{
    GIVEN("no request-thread key")
    {
        auto const result = merovingian::config::parse_key_value_config(std::string{});

        THEN("the main request pool has thirty-two threads")
        {
            REQUIRE(result.config.server().http.request_threads == 32U);
        }
    }

    GIVEN("config input setting the pool size to each end of its range")
    {
        WHEN("the config is parsed")
        {
            auto const smallest = merovingian::config::parse_key_value_config("server.http.request_threads=4\n");
            auto const largest = merovingian::config::parse_key_value_config("server.http.request_threads=256\n");

            THEN("the values are applied and the config is valid")
            {
                REQUIRE(smallest.findings.empty());
                REQUIRE(smallest.config.server().http.request_threads == 4U);
                REQUIRE(merovingian::config::is_valid(smallest.config));
                REQUIRE(largest.findings.empty());
                REQUIRE(largest.config.server().http.request_threads == 256U);
                REQUIRE(merovingian::config::is_valid(largest.config));
            }
        }
    }

    GIVEN("out-of-range or malformed values")
    {
        auto const inputs = std::vector<std::string>{
            "server.http.request_threads=0\n",   "server.http.request_threads=3\n",
            "server.http.request_threads=257\n", "server.http.request_threads=-8\n",
            "server.http.request_threads=16x\n", "server.http.request_threads=99999999999999999999\n",
        };

        WHEN("each is parsed")
        {
            THEN("each is rejected with a finding and the default is kept")
            {
                for (auto const& input : inputs)
                {
                    INFO(input);
                    auto const result = merovingian::config::parse_key_value_config(input);
                    REQUIRE(std::ranges::any_of(result.findings, [](auto const& finding) {
                        return finding.field == "server.http.request_threads";
                    }));
                    REQUIRE(result.config.server().http.request_threads == 32U);
                }
            }
        }
    }

    GIVEN("a Config built in code with a pool size outside 4..256")
    {
        auto config = merovingian::config::Config{};
        config.server().http.request_threads = 2U;

        WHEN("it is validated")
        {
            auto const findings = merovingian::config::validate(config);

            THEN("validation names the key")
            {
                REQUIRE(std::ranges::any_of(findings, [](auto const& finding) {
                    return finding.field == "server.http.request_threads";
                }));
            }
        }
    }
}

SCENARIO("Key-value config parser applies the HTTP keep-alive transport policy", "[config][parser][keep-alive]")
{
    GIVEN("config input overriding the keep-alive transport keys")
    {
        auto const input = std::string{"server.http.keep_alive=false\n"
                                       "server.http.keep_alive_idle_seconds=45\n"
                                       "server.http.keep_alive_max_connections=64\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("the keep-alive policy values are applied")
            {
                REQUIRE(result.findings.empty());
                REQUIRE_FALSE(result.config.server().http.keep_alive);
                REQUIRE(result.config.server().http.keep_alive_idle_seconds == 45U);
                REQUIRE(result.config.server().http.keep_alive_max_connections == 64U);
                REQUIRE(merovingian::config::is_valid(result.config));
            }
        }
    }

    GIVEN("config input with a zero-valued keep-alive bound")
    {
        auto const zero_idle = std::string{"server.http.keep_alive_idle_seconds=0\n"};
        auto const zero_max = std::string{"server.http.keep_alive_max_connections=0\n"};

        WHEN("the configs are parsed")
        {
            auto const zero_idle_result = merovingian::config::parse_key_value_config(zero_idle);
            auto const zero_max_result = merovingian::config::parse_key_value_config(zero_max);

            THEN("the zero values are rejected at parse time and the defaults are kept")
            {
                auto has_finding = [](std::vector<merovingian::config::ConfigValidationFinding> const& findings,
                                      std::string const& field) {
                    for (auto const& finding : findings)
                    {
                        if (finding.field == field)
                        {
                            return true;
                        }
                    }
                    return false;
                };
                REQUIRE(has_finding(zero_idle_result.findings, "server.http.keep_alive_idle_seconds"));
                REQUIRE(zero_idle_result.config.server().http.keep_alive_idle_seconds == 15U);
                REQUIRE(has_finding(zero_max_result.findings, "server.http.keep_alive_max_connections"));
                REQUIRE(zero_max_result.config.server().http.keep_alive_max_connections == 256U);
            }
        }
    }

    GIVEN("config input with an over-cap keep-alive idle window")
    {
        auto const over_cap_idle = std::string{"server.http.keep_alive_idle_seconds=301\n"};

        WHEN("the config is parsed and validated")
        {
            auto const over_cap_idle_result = merovingian::config::parse_key_value_config(over_cap_idle);

            THEN("the over-cap window is applied by the parser and rejected by validation")
            {
                REQUIRE(over_cap_idle_result.config.server().http.keep_alive_idle_seconds == 301U);
                auto has_finding = [](std::vector<merovingian::config::ConfigValidationFinding> const& findings,
                                      std::string const& field) {
                    for (auto const& finding : findings)
                    {
                        if (finding.field == field)
                        {
                            return true;
                        }
                    }
                    return false;
                };
                REQUIRE(has_finding(merovingian::config::validate(over_cap_idle_result.config),
                                    "server.http.keep_alive_idle_seconds"));
                REQUIRE_FALSE(merovingian::config::is_valid(over_cap_idle_result.config));
            }
        }
    }
}

// --- 0.12.5 audit, findings 11 and 19: the new capacity keys ----------------
//
// These four keys are the operator's only control over how much memory a
// connection flood or upload spam can consume. A parser that silently dropped
// one -- or accepted a malformed value and left the field at its default --
// would leave a server running unbounded while its config file said otherwise,
// which is the failure mode hardest to notice.

SCENARIO("Key-value config parser applies the resource capacity limits", "[config][parser][security]")
{
    GIVEN("a config setting every capacity key introduced in 0.12.5")
    {
        auto const input = std::string{"listeners.max_queued_connections=2048\n"
                                       "security.media.max_total_size=10GiB\n"
                                       "security.media.max_size_per_user=512MiB\n"
                                       "security.media.max_records=100000\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("each value is applied rather than silently left at its default")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.listeners().max_queued_connections == 2048U);
                REQUIRE(result.config.security().media.max_total_size == "10GiB");
                REQUIRE(result.config.security().media.max_size_per_user == "512MiB");
                REQUIRE(result.config.security().media.max_records == 100000U);
            }
        }
    }

    GIVEN("a config that disables every capacity limit explicitly")
    {
        auto const input = std::string{"listeners.max_queued_connections=0\n"
                                       "security.media.max_records=0\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("zero is accepted, since it is the documented way to turn a cap off")
            {
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.listeners().max_queued_connections == 0U);
                REQUIRE(result.config.security().media.max_records == 0U);
            }
        }
    }
}

// F-46, ADR-0340: one user's share of the local media record cap.
SCENARIO("Key-value config parser reads the per-user media record share", "[config][parser][security][f-46]")
{
    GIVEN("a config that sets the share, one that turns it off and one that sets it badly")
    {
        auto const set = merovingian::config::parse_key_value_config("security.media.max_records_per_user=500\n");
        auto const off = merovingian::config::parse_key_value_config("security.media.max_records_per_user=0\n");
        auto const bad = merovingian::config::parse_key_value_config("security.media.max_records_per_user=lots\n");

        WHEN("the defaults are read from an empty config")
        {
            auto const defaults = merovingian::config::parse_key_value_config("");

            THEN("the share is applied, zero turns it off, junk is a finding, and the default is a small share")
            {
                REQUIRE(set.findings.empty());
                REQUIRE(set.config.security().media.max_records_per_user == 500U);
                REQUIRE(off.findings.empty());
                REQUIRE(off.config.security().media.max_records_per_user == 0U);
                REQUIRE_FALSE(bad.findings.empty());
                REQUIRE(bad.findings.front().field == "security.media.max_records_per_user");
                REQUIRE(defaults.config.security().media.max_records_per_user > 0U);
                REQUIRE(defaults.config.security().media.max_records_per_user * 10U <=
                        defaults.config.security().media.max_records);
            }
        }
    }
}

SCENARIO("Key-value config parser rejects malformed resource capacity limits", "[config][parser][security]")
{
    GIVEN("a non-numeric connection queue depth")
    {
        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config("listeners.max_queued_connections=lots\n");

            THEN("the key is reported rather than quietly falling back to the default")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE(std::ranges::any_of(result.findings, [](auto const& finding) {
                    return finding.field == "listeners.max_queued_connections";
                }));
            }
        }
    }

    GIVEN("a non-numeric media record cap")
    {
        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config("security.media.max_records=many\n");

            THEN("the key is reported")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE(std::ranges::any_of(result.findings, [](auto const& finding) {
                    return finding.field == "security.media.max_records";
                }));
            }
        }
    }

    GIVEN("a negative media record cap")
    {
        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config("security.media.max_records=-1\n");

            THEN("it is rejected: an unsigned cap has no negative form, and wrapping it would disable the cap")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE(std::ranges::any_of(result.findings, [](auto const& finding) {
                    return finding.field == "security.media.max_records";
                }));
            }
        }
    }
}

SCENARIO("Key-value config parser accepts the full unsigned 64-bit range for a record cap",
         "[config][parser][security][u64]")
{
    GIVEN("a media record cap at the maximum representable value")
    {
        auto const input = std::string{"security.media.max_records=18446744073709551615\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("it is accepted exactly, without overflowing to zero")
            {
                // Overflowing to zero would read as "no limit" -- the opposite
                // of what the operator asked for.
                REQUIRE(result.findings.empty());
                REQUIRE(result.config.security().media.max_records == std::numeric_limits<std::uint64_t>::max());
            }
        }
    }

    GIVEN("a media record cap one digit beyond the representable range")
    {
        auto const input = std::string{"security.media.max_records=18446744073709551616\n"};

        WHEN("the config is parsed")
        {
            auto const result = merovingian::config::parse_key_value_config(input);

            THEN("it is rejected rather than wrapping")
            {
                REQUIRE_FALSE(result.findings.empty());
                REQUIRE(std::ranges::any_of(result.findings, [](auto const& finding) {
                    return finding.field == "security.media.max_records";
                }));
            }
        }
    }
}

SCENARIO("Key-value config parser rejects negative token lifetimes", "[config][parser][ops4-negative-lifetime]")
{
    GIVEN("a healthy parsed default configuration and its two token lifetime fields")
    {
        auto const healthy = merovingian::config::parse_key_value_config("");
        auto const fields =
            std::vector<std::string>{"security.access_token_lifetime_ms", "security.refresh_token_lifetime_ms"};

        WHEN("negative token lifetimes are parsed and validated for admission")
        {
            THEN("each negative lifetime is rejected with a finding for its exact field")
            {
                REQUIRE(healthy.findings.empty());
                REQUIRE(merovingian::config::is_valid(healthy.config));
                REQUIRE(healthy.config.security().access_token_lifetime_ms == 3600000);
                REQUIRE(healthy.config.security().refresh_token_lifetime_ms == 2592000000);

                auto const never_expiring = merovingian::config::parse_key_value_config(
                    "security.access_token_lifetime_ms=0\nsecurity.refresh_token_lifetime_ms=0\n");
                REQUIRE(never_expiring.findings.empty());
                REQUIRE(merovingian::config::is_valid(never_expiring.config));
                REQUIRE(never_expiring.config.security().access_token_lifetime_ms == 0);
                REQUIRE(never_expiring.config.security().refresh_token_lifetime_ms == 0);

                for (auto const& field : fields)
                {
                    for (auto const& value : std::vector<std::string>{"-1", "-9223372036854775808"})
                    {
                        auto const result = merovingian::config::parse_key_value_config(field + "=" + value + "\n");
                        auto const findings = merovingian::config::validate(result.config);

                        CHECK(
                            std::any_of(result.findings.begin(), result.findings.end(), [&field](auto const& finding) {
                                return finding.field == field;
                            }));
                        CHECK(std::any_of(findings.begin(), findings.end(), [&field](auto const& finding) {
                            return finding.field == field;
                        }));
                        CHECK_FALSE(merovingian::config::is_valid(result.config));
                    }
                }
            }
        }
    }
}

SCENARIO("Every federation deny range must be a well-formed address or CIDR range", "[config][federation][fed10]")
{
    // PR #509 review: the federation boundary treats an unparsable deny entry
    // as "deny every address" so a typo can never open it. Validation only
    // checked that a private range was listed, so a typo such as `/33` passed
    // and silently stopped all federation. It is now a startup error.
    GIVEN("the default deny ranges plus one more entry")
    {
        auto const findings_with = [](std::string const& entry) {
            auto config = merovingian::config::Config{};
            config.security().federation.deny_ip_ranges.push_back(entry);
            auto const findings = merovingian::config::validate(config);
            return std::ranges::count_if(findings, [](auto const& finding) {
                return finding.field == "security.federation.deny_ip_ranges";
            });
        };

        WHEN("the extra entry is malformed")
        {
            THEN("validation names the deny ranges")
            {
                for (auto const* entry : {"10.0.0.0/33", "::/129", " 10.0.0.0/8", "10.0.0.0/8 # lab", "10.0.0.0/",
                                          "10.0.0.0/+8", "10.0.0/8", "example.org", "", "/8", "10.0.0.0/8/8"})
                {
                    INFO(entry);
                    CHECK(findings_with(entry) == 1);
                }
            }
        }

        WHEN("the extra entry is a well-formed address or range")
        {
            THEN("validation accepts it")
            {
                for (auto const* entry : {"100.64.0.0/10", "198.18.0.0/15", "192.0.2.1", "::ffff:0:0/96",
                                          "2001:db8::/32", "fe80::/10", "0.0.0.0/0", "::/0", "10.0.0.0/32"})
                {
                    INFO(entry);
                    CHECK(findings_with(entry) == 0);
                }
            }
        }
    }
}

// Spec: SS API v1.19 "Transactions" - at most 50 PDUs and 100 EDUs per transaction. A lower configured limit would
// make /send refuse a legal transaction, so only the spec's own values are accepted.
SCENARIO("Key-value config parser refuses a transaction cap below the spec limit", "[config][parser][low-ss11]")
{
    GIVEN("transaction caps of zero, one below and exactly the spec limit")
    {
        WHEN("each is parsed")
        {
            auto const pdu_low =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_pdus=49\n");
            auto const pdu_zero =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_pdus=0\n");
            auto const edu_low =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_edus=99\n");
            auto const edu_zero =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_edus=0\n");
            auto const pdu_ok =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_pdus=50\n");
            auto const edu_ok =
                merovingian::config::parse_key_value_config("security.federation.max_transaction_edus=100\n");

            THEN("every value below the spec limit is refused and the spec limit is accepted")
            {
                REQUIRE_FALSE(pdu_low.findings.empty());
                REQUIRE(pdu_low.findings.front().field == "security.federation.max_transaction_pdus");
                REQUIRE_FALSE(pdu_zero.findings.empty());
                REQUIRE_FALSE(edu_low.findings.empty());
                REQUIRE(edu_low.findings.front().field == "security.federation.max_transaction_edus");
                REQUIRE_FALSE(edu_zero.findings.empty());
                REQUIRE(pdu_ok.findings.empty());
                REQUIRE(edu_ok.findings.empty());
            }
        }
    }
}
