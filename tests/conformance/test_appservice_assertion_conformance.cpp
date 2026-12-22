// SPDX-License-Identifier: GPL-3.0-or-later
//
// +-------------------------------------------------------------------------+
// |      APPLICATION SERVICE API — EXCLUSIVITY, ASSERTION, ACCOUNT MGMT     |
// |                                                                         |
// |  Spec: Matrix Application Service API v1.19                            |
// |  URL:  ../../docs/matrix-v1.19-spec/application-service-api.md          |
// |                                                                         |
// |  Security-audit 2026-09-29 findings AUTH-7 (other services' exclusive   |
// |  namespaces), AUTH-12 (asserting a missing or deactivated user) and     |
// |  AUTH-8 (identity assertion on Account Management endpoints).           |
// +-------------------------------------------------------------------------+

#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/OwnerReadOnlyFile.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>

namespace
{

using namespace merovingian::tests;

constexpr auto service_a_token = "service-a-as-token-secret";
constexpr auto service_b_token = "service-b-as-token-secret";

// Service A claims every user but exclusively none of them; service B
// exclusively owns `@_b_.*`. A therefore overlaps B's exclusive namespace.
auto write_overlapping_registrations(std::filesystem::path const& path_a, std::filesystem::path const& path_b) -> void
{
    {
        auto out = std::ofstream{path_a, std::ios::binary};
        out << R"({
            "id": "service-a",
            "url": null,
            "as_token": "service-a-as-token-secret",
            "hs_token": "service-a-hs-token-secret",
            "sender_localpart": "_a_bot",
            "namespaces": {
                "users": [{"exclusive": false, "regex": "@.*"}],
                "aliases": [],
                "rooms": []
            }
        })";
        out.close();
        REQUIRE(out.good());
    }
    {
        auto out = std::ofstream{path_b, std::ios::binary};
        out << R"({
            "id": "service-b",
            "url": null,
            "as_token": "service-b-as-token-secret",
            "hs_token": "service-b-hs-token-secret",
            "sender_localpart": "_b_bot",
            "namespaces": {
                "users": [{"exclusive": true, "regex": "@_b_.*"}],
                "aliases": [],
                "rooms": []
            }
        })";
        out.close();
        REQUIRE(out.good());
    }
}

[[nodiscard]] auto overlapping_services_config(std::filesystem::path const& path_a, std::filesystem::path const& path_b)
    -> merovingian::config::Config
{
    write_overlapping_registrations(path_a, path_b);
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    auto config = merovingian::config::Config{
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
    merovingian::tests::make_owner_read_only(path_a);
    merovingian::tests::make_owner_read_only(path_b);
    config.appservice().registration_files = {path_a.string(), path_b.string()};
    return config;
}

[[nodiscard]] auto register_as_user(merovingian::homeserver::ClientServerRuntime& runtime, std::string_view as_token,
                                    std::string_view username) -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/register", std::string{as_token},
                  R"({"type":"m.login.application_service","inhibit_login":true,"username":")" + std::string{username} +
                      R"("})"});
}

[[nodiscard]] auto as_login_body(std::string_view localpart) -> std::string
{
    return R"({"type":"m.login.application_service","identifier":{"type":"m.id.user","user":")" +
           std::string{localpart} + R"("}})";
}

[[nodiscard]] auto whoami_as(merovingian::homeserver::ClientServerRuntime& runtime, std::string_view as_token,
                             std::string_view asserted_user) -> merovingian::homeserver::DispatchResult
{
    auto target = std::string{"/_matrix/client/v3/account/whoami"};
    if (!asserted_user.empty())
    {
        target += "?user_id=" + std::string{asserted_user};
    }
    return merovingian::homeserver::handle_client_server_request(runtime, {"GET", target, std::string{as_token}, {}});
}

[[nodiscard]] auto find_local_user(merovingian::homeserver::ClientServerRuntime& runtime, std::string_view user_id)
    -> merovingian::homeserver::LocalUser*
{
    auto& users = runtime.homeserver.database.users;
    auto const found = std::ranges::find_if(users, [user_id](merovingian::homeserver::LocalUser const& user) {
        return user.user_id == user_id;
    });
    return found == users.end() ? nullptr : &*found;
}

[[nodiscard]] auto whoami_user_id(merovingian::homeserver::DispatchResult const& response) -> std::string
{
    auto const body = parse_object(response.response.body);
    auto const* user_id = string_member(body, "user_id");
    return user_id == nullptr ? std::string{} : *user_id;
}

} // namespace

SCENARIO("an appservice cannot register, log in as, or assert a user in another service's exclusive namespace",
         "[appservice][conformance][exclusivity][auth-7]")
{
    // Spec (application-service-api.md, "Registration"): "An exclusive
    // namespace prevents humans and other application services from
    // creating/deleting entities in that namespace."
    // Spec (client-server-api.md, error codes): "M_EXCLUSIVE: The resource
    // being requested is reserved by an application service ..."
    // Spec (client-server-api.md, POST /register, 400): "M_EXCLUSIVE: The
    // desired user ID is in the exclusive namespace claimed by an
    // application service."
    GIVEN("service A (non-exclusive @.*) and service B (exclusive @_b_.*)")
    {
        auto const path_a = merovingian::tests::unique_temporary_path("merovingian-conformance-auth7-a", ".json");
        auto const path_b = merovingian::tests::unique_temporary_path("merovingian-conformance-auth7-b", ".json");
        auto const config = overlapping_services_config(path_a, path_b);
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        WHEN("service A registers a user inside B's exclusive namespace")
        {
            auto const response = register_as_user(runtime, service_a_token, "_b_x");

            THEN("the registration is refused with M_EXCLUSIVE and no user is created")
            {
                CHECK(response.response.status == 400U);
                CHECK(response.response.body.find("M_EXCLUSIVE") != std::string::npos);
                CHECK(find_local_user(runtime, "@_b_x:example.org") == nullptr);
            }
        }

        WHEN("service A registers a user outside every exclusive namespace")
        {
            auto const response = register_as_user(runtime, service_a_token, "_a_ok");

            THEN("the registration succeeds")
            {
                CHECK(response.response.status == 200U);
                CHECK(find_local_user(runtime, "@_a_ok:example.org") != nullptr);
            }
        }

        WHEN("service B registers a user inside its own exclusive namespace")
        {
            auto const response = register_as_user(runtime, service_b_token, "_b_x");

            THEN("the registration succeeds")
            {
                CHECK(response.response.status == 200U);
                CHECK(find_local_user(runtime, "@_b_x:example.org") != nullptr);
            }
        }

        AND_GIVEN("service B has registered the user _b_x")
        {
            REQUIRE(register_as_user(runtime, service_b_token, "_b_x").response.status == 200U);

            WHEN("service A logs in as that user with m.login.application_service")
            {
                auto const response = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/login", service_a_token, as_login_body("_b_x")});

                THEN("the login is refused with M_EXCLUSIVE and no access token is issued")
                {
                    CHECK(response.response.status == 403U);
                    CHECK(response.response.body.find("M_EXCLUSIVE") != std::string::npos);
                    CHECK(response.response.body.find("access_token") == std::string::npos);
                }
            }

            WHEN("service B logs in as that user")
            {
                auto const response = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/login", service_b_token, as_login_body("_b_x")});

                THEN("the login succeeds")
                {
                    CHECK(response.response.status == 200U);
                }
            }

            WHEN("service A asserts that user with ?user_id=")
            {
                auto const response = whoami_as(runtime, service_a_token, "@_b_x:example.org");

                THEN("the request is refused with M_EXCLUSIVE and does not act as that user")
                {
                    CHECK(response.response.status == 403U);
                    CHECK(response.response.body.find("M_EXCLUSIVE") != std::string::npos);
                    CHECK(response.response.body.find("@_b_x:example.org") == std::string::npos);
                }
            }

            WHEN("service B asserts that user with ?user_id=")
            {
                auto const response = whoami_as(runtime, service_b_token, "@_b_x:example.org");

                THEN("the assertion is honoured")
                {
                    REQUIRE(response.response.status == 200U);
                    CHECK(whoami_user_id(response) == "@_b_x:example.org");
                }
            }
        }

        std::filesystem::remove(path_a);
        std::filesystem::remove(path_b);
    }
}

SCENARIO("an appservice cannot assert a user that does not exist or is deactivated",
         "[appservice][conformance][auth][auth-12]")
{
    // Spec (client-server-api.md, Appservice Login): "If the access token is
    // not valid, does not correspond to an appservice or the user has not
    // previously been registered then the homeserver will respond with an
    // errcode of M_FORBIDDEN."
    // Spec (application-service-api.md, Identity assertion): "The user
    // specified in the query string must be covered by one of the
    // application service's user namespaces." The spec does not say that
    // assertion registers the user; the project owner chose to refuse an
    // unregistered or deactivated user with 403 M_FORBIDDEN.
    GIVEN("service A (non-exclusive @.*) on a freshly started server")
    {
        auto const path_a = merovingian::tests::unique_temporary_path("merovingian-conformance-auth12-a", ".json");
        auto const path_b = merovingian::tests::unique_temporary_path("merovingian-conformance-auth12-b", ".json");
        auto const config = overlapping_services_config(path_a, path_b);
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        WHEN("service A asserts a user inside its namespace that was never registered")
        {
            auto const response = whoami_as(runtime, service_a_token, "@_a_ghost:example.org");

            THEN("the request is refused with 403 M_FORBIDDEN")
            {
                CHECK(response.response.status == 403U);
                CHECK(response.response.body.find("M_FORBIDDEN") != std::string::npos);
            }
        }

        WHEN("service A acts as its own sender_localpart user, implicitly")
        {
            auto const response = whoami_as(runtime, service_a_token, {});

            THEN("the request succeeds as the sender user")
            {
                REQUIRE(response.response.status == 200U);
                CHECK(whoami_user_id(response) == "@_a_bot:example.org");
            }
        }

        WHEN("service A acts as its own sender_localpart user, explicitly")
        {
            auto const response = whoami_as(runtime, service_a_token, "@_a_bot:example.org");

            THEN("the request succeeds as the sender user")
            {
                REQUIRE(response.response.status == 200U);
                CHECK(whoami_user_id(response) == "@_a_bot:example.org");
            }
        }

        AND_GIVEN("service A has registered the user _a_alice through /register")
        {
            REQUIRE(register_as_user(runtime, service_a_token, "_a_alice").response.status == 200U);

            WHEN("service A asserts that user")
            {
                auto const response = whoami_as(runtime, service_a_token, "@_a_alice:example.org");

                THEN("the assertion is honoured")
                {
                    REQUIRE(response.response.status == 200U);
                    CHECK(whoami_user_id(response) == "@_a_alice:example.org");
                }
            }

            WHEN("that user is deactivated and service A asserts it")
            {
                auto* const alice = find_local_user(runtime, "@_a_alice:example.org");
                REQUIRE(alice != nullptr);
                alice->deactivated = true;
                auto const response = whoami_as(runtime, service_a_token, "@_a_alice:example.org");

                THEN("the request is refused with 403 M_FORBIDDEN")
                {
                    CHECK(response.response.status == 403U);
                    CHECK(response.response.body.find("M_FORBIDDEN") != std::string::npos);
                }
            }
        }

        std::filesystem::remove(path_a);
        std::filesystem::remove(path_b);
    }
}

SCENARIO("identity assertion does not apply to Account Management", "[appservice][conformance][auth][auth-8]")
{
    // Spec (application-service-api.md, Identity assertion): "This applies
    // to all aspects of the Client-Server API, except for Account
    // Management." The spec's own example is GET /account/whoami with
    // ?user_id=, so whoami stays assertable.
    GIVEN("service A with a registered virtual user, and an ordinary human user")
    {
        auto const path_a = merovingian::tests::unique_temporary_path("merovingian-conformance-auth8-a", ".json");
        auto const path_b = merovingian::tests::unique_temporary_path("merovingian-conformance-auth8-b", ".json");
        auto const config = overlapping_services_config(path_a, path_b);
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        REQUIRE(register_as_user(runtime, service_a_token, "_a_alice").response.status == 200U);
        auto const human = merovingian::homeserver::handle_client_server_request(
            runtime, {"POST", "/_matrix/client/v3/register", {}, registration_json("plainuser", "CorrectHorse7!")});
        REQUIRE(human.response.status == 200U);
        auto const human_body = parse_object(human.response.body);
        auto const* human_token = string_member(human_body, "access_token");
        REQUIRE(human_token != nullptr);

        struct AccountRoute final
        {
            char const* method;
            char const* path;
        };
        constexpr auto account_management_routes = std::array<AccountRoute, 12>{
            {
             {"POST", "/_matrix/client/v3/account/password"},
             {"POST", "/_matrix/client/v3/account/password/email/requestToken"},
             {"POST", "/_matrix/client/v3/account/password/msisdn/requestToken"},
             {"POST", "/_matrix/client/v3/account/deactivate"},
             {"GET", "/_matrix/client/v3/account/3pid"},
             {"POST", "/_matrix/client/v3/account/3pid"},
             {"POST", "/_matrix/client/v3/account/3pid/add"},
             {"POST", "/_matrix/client/v3/account/3pid/bind"},
             {"POST", "/_matrix/client/v3/account/3pid/delete"},
             {"POST", "/_matrix/client/v3/account/3pid/email/requestToken"},
             {"POST", "/_matrix/client/v3/account/3pid/msisdn/requestToken"},
             {"POST", "/_matrix/client/v3/account/3pid/unbind"},
             }
        };
        auto const* const alice_before = find_local_user(runtime, "@_a_alice:example.org");
        REQUIRE(alice_before != nullptr);
        auto const password_hash_before = alice_before->password_hash;

        WHEN("each Account Management endpoint is called with an asserted ?user_id=")
        {
            THEN("every one is refused with 403 M_FORBIDDEN")
            {
                for (auto const& route : account_management_routes)
                {
                    INFO(route.method << ' ' << route.path);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        runtime, {route.method, std::string{route.path} + "?user_id=@_a_alice:example.org",
                                  service_a_token, "{}"});
                    CHECK(response.response.status == 403U);
                    CHECK(response.response.body.find("M_FORBIDDEN") != std::string::npos);
                }
            }

            THEN("the asserted account is neither deactivated nor has its password changed")
            {
                // Both are refused at the Account Management gate, ahead of the handlers that a query
                // string no longer hides them from: the status is what shows it was the gate.
                auto const deactivate = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/account/deactivate?user_id=@_a_alice:example.org",
                              service_a_token, R"({"erase":true})"});
                auto const password = merovingian::homeserver::handle_client_server_request(
                    runtime, {"POST", "/_matrix/client/v3/account/password?user_id=@_a_alice:example.org",
                              service_a_token, R"({"new_password":"AnotherHorse8!"})"});
                CHECK(deactivate.response.status == 403U);
                CHECK(password.response.status == 403U);
                auto const* const alice = find_local_user(runtime, "@_a_alice:example.org");
                REQUIRE(alice != nullptr);
                CHECK_FALSE(alice->deactivated);
                CHECK(alice->password_hash == password_hash_before);
            }
        }

        WHEN("each Account Management endpoint is called with the implicit sender_localpart identity")
        {
            THEN("every one is refused with 403 M_FORBIDDEN")
            {
                for (auto const& route : account_management_routes)
                {
                    INFO(route.method << ' ' << route.path);
                    auto const response = merovingian::homeserver::handle_client_server_request(
                        runtime, {route.method, route.path, service_a_token, "{}"});
                    CHECK(response.response.status == 403U);
                    CHECK(response.response.body.find("M_FORBIDDEN") != std::string::npos);
                }
            }
        }

        WHEN("whoami is called with an asserted ?user_id=")
        {
            auto const response = whoami_as(runtime, service_a_token, "@_a_alice:example.org");

            THEN("the assertion is honoured, as in the spec's own example")
            {
                REQUIRE(response.response.status == 200U);
                CHECK(whoami_user_id(response) == "@_a_alice:example.org");
            }
        }

        WHEN("an ordinary user calls an Account Management endpoint with their own access token")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/account/3pid", *human_token, {}});

            THEN("the endpoint is unaffected")
            {
                CHECK(response.response.status == 200U);
            }
        }

        std::filesystem::remove(path_a);
        std::filesystem::remove(path_b);
    }
}

// Spec: Matrix Application Service API v1.19, Identity assertion: "the application service may set
// the `user_id` query parameter on a request to act as a user", for "all aspects of the Client-Server
// API, except for Account Management". The query string must not hide the endpoint from the router.
SCENARIO("an appservice asserts a user on an endpoint matched by its whole path",
         "[appservice][conformance][assertion][route][query-string]")
{
    GIVEN("service A with a registered virtual user")
    {
        auto const path_a = merovingian::tests::unique_temporary_path("merovingian-conformance-qs-a", ".json");
        auto const path_b = merovingian::tests::unique_temporary_path("merovingian-conformance-qs-b", ".json");
        auto const config = overlapping_services_config(path_a, path_b);
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        REQUIRE(register_as_user(runtime, service_a_token, "_a_alice").response.status == 200U);

        WHEN("GET /joined_rooms is called with an asserted ?user_id=")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"GET", "/_matrix/client/v3/joined_rooms?user_id=@_a_alice:example.org", service_a_token, {}});

            THEN("the endpoint answers for the asserted user")
            {
                REQUIRE(response.response.status == 200U);
                CHECK(response.response.body.find("joined_rooms") != std::string::npos);
            }
        }

        WHEN("POST /register is called with m.login.application_service and a ?kind= parameter")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                runtime, {"POST", "/_matrix/client/v3/register?kind=user", service_a_token,
                          R"({"type":"m.login.application_service","inhibit_login":true,"username":"_a_carol"})"});

            THEN("the virtual user is created")
            {
                CHECK(response.response.status == 200U);
                CHECK(find_local_user(runtime, "@_a_carol:example.org") != nullptr);
            }
        }

        std::filesystem::remove(path_a);
        std::filesystem::remove(path_b);
    }
}

// Security audit run 2, F-66. The device-known check of an appservice's ?device_id= assertion reads
// the store's device list, which every login, registration and device deletion changes under
// runtime.mutex. The check runs ahead of the dispatcher's own lock, so it must take the lock itself.
//
// Spec: Matrix Application Service API v1.19, Identity assertion
// URL: ../../docs/matrix-v1.19-spec/application-service-api.md
//
// Spec MUST: "If the given device ID is not known to belong to the user, the server will return a
// 400 M_UNKNOWN_DEVICE error."
SCENARIO("an appservice's device_id assertion reads the device table under the runtime lock",
         "[appservice][conformance][auth][f66]")
{
    GIVEN("service A with a registered user, and this thread holding the runtime lock")
    {
        auto const path_a = merovingian::tests::unique_temporary_path("merovingian-conformance-f66-a", ".json");
        auto const path_b = merovingian::tests::unique_temporary_path("merovingian-conformance-f66-b", ".json");
        auto const config = overlapping_services_config(path_a, path_b);
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        REQUIRE(register_as_user(runtime, service_a_token, "_a_alice").response.status == 200U);

        auto lock = merovingian::homeserver::RuntimeLock{runtime.homeserver.mutex};
        auto pending = std::async(std::launch::async, [&runtime]() {
            return merovingian::homeserver::handle_client_server_request(
                runtime, {"GET",
                          "/_matrix/client/v3/account/whoami?user_id=@_a_alice:example.org&device_id=NODEVICE",
                          std::string{service_a_token},
                          {}});
        });

        WHEN("service A asserts a device_id while the lock is held elsewhere")
        {
            auto const waited = pending.wait_for(std::chrono::milliseconds{300});

            THEN("the check waits for the lock instead of reading the device list unprotected")
            {
                REQUIRE(waited == std::future_status::timeout);
            }

            AND_WHEN("the lock is released")
            {
                lock.unlock();
                auto const response = pending.get();

                THEN("the unknown device is refused with 400 M_UNKNOWN_DEVICE")
                {
                    CHECK(response.response.status == 400U);
                    CHECK(response.response.body.find("M_UNKNOWN_DEVICE") != std::string::npos);
                }
            }
        }

        if (lock.owns_lock())
        {
            lock.unlock();
        }
        if (pending.valid())
        {
            pending.wait();
        }
        std::filesystem::remove(path_a);
        std::filesystem::remove(path_b);
    }
}
