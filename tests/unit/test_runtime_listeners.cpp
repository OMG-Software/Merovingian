// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/net/ListenerRole.hpp"
#include "merovingian/net/RuntimeListeners.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

SCENARIO("Runtime listener planning includes client, federation and admin listeners by default", "[net][listener]")
{
    GIVEN("the default configuration")
    {
        auto const config = merovingian::config::Config{};

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("client, federation and admin listeners are included")
            {
                REQUIRE(listeners.count() == 3U);
                REQUIRE_FALSE(listeners.empty());
                REQUIRE(listeners.plans()[0].role == merovingian::net::ListenerRole::client);
                REQUIRE(listeners.plans()[0].bind == "127.0.0.1:8008");
                REQUIRE_FALSE(listeners.plans()[0].tls);
                REQUIRE(listeners.plans()[0].reverse_proxy);
                REQUIRE(listeners.plans()[0].tls_certificate_file.empty());
                REQUIRE(listeners.plans()[0].tls_private_key_file.empty());
                REQUIRE(listeners.plans()[1].role == merovingian::net::ListenerRole::federation);
                REQUIRE(listeners.plans()[1].bind == "127.0.0.1:8009");
                REQUIRE_FALSE(listeners.plans()[1].tls);
                REQUIRE(listeners.plans()[1].reverse_proxy);
                // G3 (ADR-0881): the operator routes' own listener, on loopback, never behind a reverse proxy.
                REQUIRE(listeners.plans()[2].role == merovingian::net::ListenerRole::admin);
                REQUIRE(listeners.plans()[2].bind == "127.0.0.1:8010");
                REQUIRE_FALSE(listeners.plans()[2].tls);
                REQUIRE_FALSE(listeners.plans()[2].reverse_proxy);
            }
        }
    }
}

SCENARIO("Runtime listener planning preserves configured federation bind", "[net][listener][config]")
{
    GIVEN("configuration with a custom internal federation listener")
    {
        auto listeners_config = merovingian::config::ListenersConfig{};
        listeners_config.federation.bind = "127.0.0.1:8011";
        auto const config = merovingian::config::Config{
            merovingian::config::ServerConfig{},           listeners_config,
            merovingian::config::DatabaseConfig{},         merovingian::config::SecurityConfig{},
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
        };

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("the federation listener uses the configured bind address")
            {
                REQUIRE(listeners.count() == 3U);
                REQUIRE(listeners.plans()[1].role == merovingian::net::ListenerRole::federation);
                REQUIRE(listeners.plans()[1].bind == "127.0.0.1:8011");
            }
        }
    }
}

SCENARIO("Runtime listener planning carries TLS certificate paths", "[net][listener][tls]")
{
    GIVEN("configuration with TLS enabled for both runtime listeners")
    {
        auto listeners_config = merovingian::config::ListenersConfig{};
        listeners_config.client.tls = true;
        listeners_config.client.tls_certificate_file = "/etc/merovingian/client.pem";
        listeners_config.client.tls_private_key_file = "/etc/merovingian/client.key";
        listeners_config.federation.tls = true;
        listeners_config.federation.tls_certificate_file = "/etc/merovingian/federation.pem";
        listeners_config.federation.tls_private_key_file = "/etc/merovingian/federation.key";
        auto const config = merovingian::config::Config{
            merovingian::config::ServerConfig{},           listeners_config,
            merovingian::config::DatabaseConfig{},         merovingian::config::SecurityConfig{},
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
        };

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("the TLS key material paths are retained for listener startup")
            {
                REQUIRE(listeners.count() == 3U);
                REQUIRE(listeners.plans()[0].tls);
                REQUIRE(listeners.plans()[0].reverse_proxy);
                REQUIRE(listeners.plans()[0].tls_certificate_file == "/etc/merovingian/client.pem");
                REQUIRE(listeners.plans()[0].tls_private_key_file == "/etc/merovingian/client.key");
                REQUIRE(listeners.plans()[1].tls);
                REQUIRE(listeners.plans()[1].reverse_proxy);
                REQUIRE(listeners.plans()[1].tls_certificate_file == "/etc/merovingian/federation.pem");
                REQUIRE(listeners.plans()[1].tls_private_key_file == "/etc/merovingian/federation.key");
            }
        }
    }
}

SCENARIO("Runtime listener planning omits federation listener when federation is disabled", "[net][listener]")
{
    GIVEN("configuration with federation disabled")
    {
        auto security = merovingian::config::SecurityConfig{};
        security.federation.enabled = false;
        auto const config = merovingian::config::Config{
            merovingian::config::ServerConfig{},           merovingian::config::ListenersConfig{},
            merovingian::config::DatabaseConfig{},         security,
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
        };

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("the client and admin listeners are included, and no federation listener")
            {
                REQUIRE(listeners.count() == 2U);
                REQUIRE(listeners.plans()[0].role == merovingian::net::ListenerRole::client);
                REQUIRE(listeners.plans()[1].role == merovingian::net::ListenerRole::admin);
            }
        }
    }
}

SCENARIO("Runtime listener planning omits the admin listener when it is disabled", "[net][listener][g3]")
{
    GIVEN("configuration with the admin listener disabled")
    {
        auto listeners_config = merovingian::config::ListenersConfig{};
        listeners_config.admin.enabled = false;
        auto const config = merovingian::config::Config{
            merovingian::config::ServerConfig{},           listeners_config,
            merovingian::config::DatabaseConfig{},         merovingian::config::SecurityConfig{},
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
        };

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("only the client and federation listeners are included")
            {
                REQUIRE(listeners.count() == 2U);
                REQUIRE(listeners.plans()[0].role == merovingian::net::ListenerRole::client);
                REQUIRE(listeners.plans()[1].role == merovingian::net::ListenerRole::federation);
            }
        }
    }
}

SCENARIO("Runtime listener planning carries the admin listener's TLS files", "[net][listener][tls][g3]")
{
    GIVEN("configuration with a private TLS admin listener")
    {
        auto listeners_config = merovingian::config::ListenersConfig{};
        listeners_config.admin.bind = "10.0.0.5:9443";
        listeners_config.admin.tls = true;
        listeners_config.admin.tls_certificate_file = "/etc/merovingian/admin.pem";
        listeners_config.admin.tls_private_key_file = "/etc/merovingian/admin.key";
        auto const config = merovingian::config::Config{
            merovingian::config::ServerConfig{},           listeners_config,
            merovingian::config::DatabaseConfig{},         merovingian::config::SecurityConfig{},
            merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
        };

        WHEN("runtime listeners are planned")
        {
            auto const listeners = merovingian::net::make_runtime_listeners(config);

            THEN("the admin plan carries the bind and both files")
            {
                REQUIRE(listeners.plans()[2].role == merovingian::net::ListenerRole::admin);
                REQUIRE(listeners.plans()[2].bind == "10.0.0.5:9443");
                REQUIRE(listeners.plans()[2].tls);
                REQUIRE(listeners.plans()[2].tls_certificate_file == "/etc/merovingian/admin.pem");
                REQUIRE(listeners.plans()[2].tls_private_key_file == "/etc/merovingian/admin.key");
            }
        }
    }
}

SCENARIO("Runtime listener role names are stable for logs", "[net][listener]")
{
    GIVEN("listener roles")
    {
        auto constexpr client = merovingian::net::ListenerRole::client;
        auto constexpr federation = merovingian::net::ListenerRole::federation;
        auto constexpr admin = merovingian::net::ListenerRole::admin;

        WHEN("their names are requested")
        {
            auto const client_name = std::string{merovingian::net::listener_role_name(client)};
            auto const federation_name = std::string{merovingian::net::listener_role_name(federation)};
            auto const admin_name = std::string{merovingian::net::listener_role_name(admin)};

            THEN("the diagnostic names are stable")
            {
                REQUIRE(client_name == "client");
                REQUIRE(federation_name == "federation");
                REQUIRE(admin_name == "admin");
            }
        }
    }
}
