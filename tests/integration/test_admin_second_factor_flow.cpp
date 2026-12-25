// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G3 (CASA 3.3.1, ASVS 4.3.1, ADR-0887): administrator authority needs a TOTP step-up, and the operator routes are
// served only on the admin listener. These are choices of this server, not Matrix spec, so they are integration tests.
#include "../support/AdminSecondFactor.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/OwnerReadOnlyFile.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/SqliteInsertFault.hpp"
#include "ScratchFile.hpp"
#include "ScratchPostgresqlDatabase.hpp"
#include "merovingian/config/AdminListenerConfig.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/crypto/AdminTotpSecret.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/crypto/Totp.hpp"
#include "merovingian/database/PersistentAdminTotpSecret.hpp"
#include "merovingian/database/PersistentAuditEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/AdminSecondFactor.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerDispatchOptions.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/OperationResult.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"
#include "merovingian/http/Header.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <sys/stat.h>

namespace
{

using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::LocalHttpRequest;
using merovingian::homeserver::LocalHttpResponse;

constexpr auto password = std::string_view{"CorrectHorse7!"};
constexpr auto audit_path = std::string_view{"/_merovingian/admin/audit"};
constexpr auto metrics_path = std::string_view{"/_merovingian/admin/metrics"};
constexpr auto step_up_path = std::string_view{"/_merovingian/admin/mfa"};
constexpr auto lock_alice_path = std::string_view{"/_matrix/client/v1/admin/lock/%40alice%3Aexample.org"};
constexpr auto scrape_token = std::string_view{"scrape-0123456789abcdef0123456789abcdef"};
constexpr auto allowed_origin = std::string_view{"https://app.example.com"};

[[nodiscard]] auto make_config(merovingian::config::DatabaseConfig database =
                                   merovingian::tests::in_memory_database_config()) -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return merovingian::config::Config{
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        std::move(database),
        std::move(security),
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// A request on the client listener, from a documentation address.
[[nodiscard]] auto send(ClientServerRuntime& runtime, std::string method, std::string target, std::string token = {},
                        std::string body = {}) -> LocalHttpResponse
{
    auto request = LocalHttpRequest{std::move(method), std::move(target), std::move(token), std::move(body)};
    request.remote_addr = "192.0.2.44";
    return merovingian::homeserver::handle_client_server_request(runtime, request).response;
}

[[nodiscard]] auto admin_send(ClientServerRuntime& runtime, std::string method, std::string_view target,
                              std::string token = {}, std::string body = {}) -> LocalHttpResponse
{
    return merovingian::tests::send_on_admin_listener(runtime, std::move(method), std::string{target},
                                                      std::move(token), std::move(body));
}

// A request from the browser origin `allowed_origin`, on the admin listener or on the client listener.
[[nodiscard]] auto send_from_origin(ClientServerRuntime& runtime, bool on_admin_listener, std::string method,
                                    std::string_view target, std::string token = {}) -> LocalHttpResponse
{
    auto request = LocalHttpRequest{std::move(method), std::string{target}, std::move(token), {}};
    request.remote_addr = on_admin_listener ? "127.0.0.1" : "192.0.2.44";
    request.headers = {
        merovingian::http::Header{"Origin", std::string{allowed_origin}}
    };
    auto const options = merovingian::homeserver::ClientServerDispatchOptions{.admin_listener = on_admin_listener};
    return merovingian::homeserver::handle_client_server_request(runtime, request, options).response;
}

// Whether `response` carries any CORS header, in any letter case, or the `Vary: Origin` that goes with one.
[[nodiscard]] auto has_cors_header(LocalHttpResponse const& response) -> bool
{
    return std::ranges::any_of(response.headers, [](auto const& header) {
        auto name = header.first;
        std::ranges::transform(name, name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return name.starts_with("access-control-") || (name == "vary" && header.second == "Origin");
    });
}

[[nodiscard]] auto has_header(LocalHttpResponse const& response, std::string_view name, std::string_view value)
    -> bool
{
    return std::ranges::any_of(response.headers, [name, value](auto const& header) {
        return header.first == name && header.second == value;
    });
}

[[nodiscard]] auto login(ClientServerRuntime& runtime, std::string_view localpart, std::string_view device)
    -> std::string
{
    auto const body = std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} +
                      std::string{localpart} + R"(:example.org"},"password":")" + std::string{password} +
                      R"(","device_id":")" + std::string{device} + R"("})";
    auto const response = send(runtime, "POST", "/_matrix/client/v3/login", {}, body);
    REQUIRE(response.status == 200U);
    auto const parsed = merovingian::tests::parse_object(response.body);
    auto const* token = merovingian::tests::string_member(parsed, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

[[nodiscard]] auto register_and_login(ClientServerRuntime& runtime, std::string_view localpart) -> std::string
{
    REQUIRE(send(runtime, "POST", "/_matrix/client/v3/register", {},
                 merovingian::tests::registration_json(localpart, password))
                .status == 200U);
    return login(runtime, localpart, std::string{localpart} + "_DEV");
}

[[nodiscard]] auto admin_login(ClientServerRuntime& runtime, std::string_view localpart, std::string_view device)
    -> std::string
{
    REQUIRE(
        merovingian::homeserver::bootstrap_admin_user(runtime.homeserver, std::string{localpart}, std::string{password})
            .ok);
    return login(runtime, localpart, device);
}

[[nodiscard]] auto step_up(ClientServerRuntime& runtime, std::string const& token, std::string const& code)
    -> LocalHttpResponse
{
    return admin_send(runtime, "POST", step_up_path, token, R"({"code":")" + code + R"("})");
}

// A code that is valid and unused but wrong for the step: the current code of another secret.
[[nodiscard]] auto wrong_code(ClientServerRuntime& runtime, std::string_view user_id) -> std::string
{
    auto const right = merovingian::tests::next_admin_second_factor_code(runtime.homeserver, user_id);
    return right == "000000" ? std::string{"000001"} : std::string{"000000"};
}

[[nodiscard]] auto audit_rows_of(ClientServerRuntime& runtime, std::string_view event_type) -> std::size_t
{
    auto const& rows = runtime.homeserver.database.persistent_store.audit_log;
    return static_cast<std::size_t>(
        std::ranges::count(rows, event_type, &merovingian::database::PersistentAuditEvent::event_type));
}

[[nodiscard]] auto advertises_account_moderation(ClientServerRuntime& runtime, std::string const& token) -> bool
{
    auto const response = send(runtime, "GET", "/_matrix/client/v3/capabilities", token);
    REQUIRE(response.status == 200U);
    return response.body.find("m.account_moderation") != std::string::npos;
}

// A scrape token file the scenario owns: unique, removed when the scenario ends, holding `contents` at mode 0400.
class ScrapeTokenFile final
{
public:
    explicit ScrapeTokenFile(std::string_view contents)
    {
        merovingian::tests::write_owner_read_only_file(m_file.path(), contents);
    }

    [[nodiscard]] auto path() const noexcept -> std::filesystem::path const&
    {
        return m_file.path();
    }

private:
    merovingian::tests::ScratchFile m_file{"merovingian-scrape-token", ".txt"};
};

struct Enrolment final
{
    merovingian::homeserver::OperationResult result;
    std::string uri;
};

// Enrols `localpart`, keeping the otpauth URI the enrolment delivers. `deliver` says whether the delivery succeeds.
[[nodiscard]] auto enrol(ClientServerRuntime& runtime, std::string_view localpart, bool deliver = true) -> Enrolment
{
    auto enrolment = Enrolment{};
    enrolment.result = merovingian::homeserver::enrol_admin_totp(runtime.homeserver, localpart,
                                                                 [&enrolment, deliver](std::string_view uri) {
                                                                     enrolment.uri = std::string{uri};
                                                                     return deliver;
                                                                 });
    return enrolment;
}

struct World final
{
    merovingian::homeserver::ClientServerStartResult started;
    std::string admin;
    std::string alice;
};

[[nodiscard]] auto make_world(merovingian::config::Config const& config) -> World
{
    auto world = World{merovingian::homeserver::start_client_server(config), {}, {}};
    REQUIRE(world.started.started);
    world.admin = admin_login(world.started.runtime, "admin", "ADMIN_DEV");
    world.alice = register_and_login(world.started.runtime, "alice");
    return world;
}

// What the first run of a restart scenario leaves: the administrator's token, the code it stepped up with, and the
// secret row as the store committed it.
struct BeforeRestart final
{
    std::string admin;
    std::string used_code;
    merovingian::database::PersistentAdminTotpSecret row;
};

// Starts a server on `config`, steps its administrator up once, and stops it.
[[nodiscard]] auto step_up_before_restart(merovingian::config::Config const& config) -> BeforeRestart
{
    auto before = BeforeRestart{};
    auto world = make_world(config);
    before.admin = world.admin;
    before.used_code =
        merovingian::tests::next_admin_second_factor_code(world.started.runtime.homeserver, "@admin:example.org");
    REQUIRE(step_up(world.started.runtime, before.admin, before.used_code).status == 200U);
    auto const& rows = world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets;
    REQUIRE(rows.contains("@admin:example.org"));
    before.row = rows.at("@admin:example.org");
    REQUIRE(before.row.last_used_step > 0U);
    return before;
}

// The restart scenarios' WHEN and THEN: a server started again on the store `before` was left in hydrates the secret
// and the last used step as committed, and the session must step up again.
auto restart_and_require_a_new_step_up(merovingian::config::Config const& config, BeforeRestart const& before) -> void
{
    WHEN("the server restarts over the same store")
    {
        auto restarted = merovingian::homeserver::start_client_server(config);
        REQUIRE(restarted.started);
        auto& runtime = restarted.runtime;

        THEN("the secret and the last used step are read back as stored, the session must step up again, the used "
             "code stays spent, and a new code works")
        {
            auto const& rows = runtime.homeserver.database.persistent_store.admin_totp_secrets;
            REQUIRE(rows.size() == 1U);
            REQUIRE(rows.contains("@admin:example.org"));
            REQUIRE(rows.at("@admin:example.org").sealed_secret == before.row.sealed_secret);
            REQUIRE(rows.at("@admin:example.org").last_used_step == before.row.last_used_step);
            REQUIRE(rows.at("@admin:example.org").enrolled_at_ms == before.row.enrolled_at_ms);
            REQUIRE(admin_send(runtime, "GET", audit_path, before.admin).status == 403U);
            REQUIRE(step_up(runtime, before.admin, before.used_code).status == 403U);
            merovingian::tests::step_up_admin_token(runtime, before.admin);
            REQUIRE(admin_send(runtime, "GET", audit_path, before.admin).status == 200U);
        }
    }
}

} // namespace

SCENARIO("The operator routes are served on the admin listener only", "[g3][admin-listener]")
{
    GIVEN("an administrator who has stepped up")
    {
        auto world = make_world(make_config());
        merovingian::tests::step_up_admin_token(world.started.runtime, world.admin);

        WHEN("the administrator asks for an operator route on the client listener")
        {
            auto const target = GENERATE(audit_path, metrics_path, step_up_path,
                                         std::string_view{"/_merovingian/admin/accounts/%40alice%3Aexample.org"});
            auto const method = target == step_up_path ? std::string{"POST"} : std::string{"GET"};
            auto const response = send(world.started.runtime, method, std::string{target}, world.admin, "{}");

            THEN("the client listener answers that no such route exists")
            {
                INFO(target);
                REQUIRE(response.status == 404U);
            }
        }

        WHEN("a client API route is asked for on the admin listener")
        {
            auto const target = GENERATE(std::string_view{"/_matrix/client/v3/account/whoami"}, lock_alice_path,
                                         std::string_view{"/_matrix/client/versions"});
            auto const response = admin_send(world.started.runtime, "GET", target, world.admin);

            THEN("the admin listener answers that no such route exists")
            {
                INFO(target);
                REQUIRE(response.status == 404U);
            }
        }

        WHEN("the administrator asks for an operator route on the admin listener")
        {
            auto const response = admin_send(world.started.runtime, "GET", audit_path, world.admin);

            THEN("it is served")
            {
                REQUIRE(response.status == 200U);
            }
        }

        WHEN("an OPTIONS request names a declared or an undeclared operator path on the admin listener")
        {
            auto const target = GENERATE(audit_path, std::string_view{"/_merovingian/admin/not-a-route"});
            auto const response = admin_send(world.started.runtime, "OPTIONS", target);

            THEN("it is the plain 404 of an undeclared route, with no CORS header: the table has no OPTIONS row")
            {
                INFO(target);
                REQUIRE(response.status == 404U);
                REQUIRE(response.body == "route not found");
                REQUIRE(std::ranges::none_of(response.headers, [](auto const& header) {
                    return header.first.starts_with("Access-Control-");
                }));
            }
        }
    }
}

SCENARIO("The admin listener sends no CORS header, even for an allowed origin", "[g3][admin-listener][cors]")
{
    // ADR-0887: the admin listener is no browser API, so no answer it gives, served, refused or failed, may let
    // another origin read it. The client listener's CORS answer for the same origin proves CORS is on in this test.
    GIVEN("a server whose CORS policy allows an origin, with a scrape token and a stepped-up administrator")
    {
        auto config = make_config();
        config.server().cors.allowed_origins = {std::string{allowed_origin}};
        auto const token_file = ScrapeTokenFile{std::string{scrape_token} + "\n"};
        config.listeners().admin.metrics_token_file = token_file.path().string();
        auto world = make_world(config);
        auto& runtime = world.started.runtime;
        auto const unstepped = login(runtime, "admin", "ADMIN_SECOND_DEV");
        merovingian::tests::step_up_admin_token(runtime, world.admin);

        WHEN("that origin asks the client listener for a client API route")
        {
            auto const response = send_from_origin(runtime, false, "GET", "/_matrix/client/versions");

            THEN("the client listener grants it, so CORS is on")
            {
                REQUIRE(response.status == 200U);
                REQUIRE(has_header(response, "Access-Control-Allow-Origin", allowed_origin));
            }
        }

        WHEN("that origin gets an answer from the admin listener that is served, refused, missing or a preflight")
        {
            auto const served = send_from_origin(runtime, true, "GET", audit_path, world.admin);
            auto const scraped = send_from_origin(runtime, true, "GET", metrics_path, std::string{scrape_token});
            auto const refused = send_from_origin(runtime, true, "GET", audit_path, unstepped);
            auto const missing = send_from_origin(runtime, true, "GET", "/_merovingian/admin/not-a-route");
            auto const preflight = send_from_origin(runtime, true, "OPTIONS", audit_path);

            THEN("none carries a CORS header")
            {
                REQUIRE(served.status == 200U);
                REQUIRE(scraped.status == 200U);
                REQUIRE(refused.status == 403U);
                REQUIRE(missing.status == 404U);
                REQUIRE(preflight.status == 404U);
                for (auto const* response : {&served, &scraped, &refused, &missing, &preflight})
                {
                    INFO(response->status);
                    REQUIRE_FALSE(has_cors_header(*response));
                }
            }
        }

        WHEN("an operator route fails with an exception the dispatch boundary answers")
        {
            // Both 500 answers of the boundary: the exhausted sync counter and any other exception.
            runtime.homeserver.test_client_request_hook = [](std::string_view path) {
                if (path == audit_path)
                {
                    throw std::overflow_error{"counter"};
                }
                if (path == metrics_path)
                {
                    throw std::runtime_error{"handler"};
                }
            };
            auto const overflowed = send_from_origin(runtime, true, "GET", audit_path, world.admin);
            auto const failed = send_from_origin(runtime, true, "GET", metrics_path, world.admin);

            THEN("each is a 500 without a CORS header")
            {
                REQUIRE(overflowed.status == 500U);
                REQUIRE(failed.status == 500U);
                REQUIRE_FALSE(has_cors_header(overflowed));
                REQUIRE_FALSE(has_cors_header(failed));
            }
        }
    }
}

SCENARIO("An administrator's token alone holds no administrator authority", "[g3][admin-mfa]")
{
    GIVEN("an enrolled administrator who has not stepped up")
    {
        auto world = make_world(make_config());
        std::ignore =
            merovingian::tests::admin_second_factor_secret(world.started.runtime.homeserver, "@admin:example.org");

        WHEN("the administrator calls an operator route and a Matrix administrator route")
        {
            auto const audit = admin_send(world.started.runtime, "GET", audit_path, world.admin);
            auto const lock = send(world.started.runtime, "PUT", std::string{lock_alice_path}, world.admin,
                                   R"({"locked":true})");
            auto const whois = send(world.started.runtime, "GET",
                                    "/_matrix/client/v3/admin/whois/%40alice%3Aexample.org", world.admin);

            THEN("each is refused as needing the second factor, and nothing changed")
            {
                REQUIRE(audit.status == 403U);
                REQUIRE(audit.body.find("admin second factor required") != std::string::npos);
                REQUIRE(lock.status == 403U);
                REQUIRE(lock.body.find("M_FORBIDDEN") != std::string::npos);
                REQUIRE(whois.status == 403U);
                REQUIRE(send(world.started.runtime, "GET", "/_matrix/client/v3/account/whoami", world.alice).status ==
                        200U);
            }
        }

        WHEN("the client asks for its capabilities")
        {
            THEN("account moderation is not advertised")
            {
                REQUIRE_FALSE(advertises_account_moderation(world.started.runtime, world.admin));
            }
        }
    }

    GIVEN("an administrator who never enrolled a second factor")
    {
        auto world = make_world(make_config());

        WHEN("the administrator tries to step up and to call an operator route")
        {
            auto const stepped = step_up(world.started.runtime, world.admin, "123456");
            auto const audit = admin_send(world.started.runtime, "GET", audit_path, world.admin);

            THEN("both are refused")
            {
                REQUIRE(stepped.status == 403U);
                REQUIRE(stepped.body.find("no second factor enrolled") != std::string::npos);
                REQUIRE(audit.status == 403U);
            }
        }
    }
}

SCENARIO("A correct TOTP code steps the administrator's session up", "[g3][admin-mfa]")
{
    GIVEN("an enrolled administrator")
    {
        auto world = make_world(make_config());
        auto const code =
            merovingian::tests::next_admin_second_factor_code(world.started.runtime.homeserver, "@admin:example.org");

        // ADR-0887 rule 2: a correct code steps up only the access token that posted it, for a fixed 15 minutes.
        // The AND_WHEN blocks below each try one way to keep or move that authority: a reused code, another
        // session, a new login with the same device ID, the lifetime ending, sign-out, a lock and a suspension.
        // Rule 1 requires every one of them to end with no administrator authority (CASA 3.3.1).
        WHEN("the administrator posts the current code")
        {
            auto const stepped = step_up(world.started.runtime, world.admin, code);

            THEN("the session holds administrator authority on both surfaces")
            {
                REQUIRE(stepped.status == 200U);
                REQUIRE(stepped.body.find(R"("expires_in_ms":900000)") != std::string::npos);
                REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 200U);
                REQUIRE(send(world.started.runtime, "PUT", std::string{lock_alice_path}, world.admin,
                             R"({"locked":true})")
                            .status == 200U);
                REQUIRE(advertises_account_moderation(world.started.runtime, world.admin));
                REQUIRE(audit_rows_of(world.started.runtime, "admin.mfa_verified") == 1U);
            }

            AND_WHEN("the same code is posted again")
            {
                auto const replayed = step_up(world.started.runtime, world.admin, code);

                THEN("it is refused: a code is used once")
                {
                    REQUIRE(replayed.status == 403U);
                    REQUIRE(audit_rows_of(world.started.runtime, "admin.mfa_failed") == 1U);
                }
            }

            AND_WHEN("the same administrator signs in on another device")
            {
                auto const other = login(world.started.runtime, "admin", "ADMIN_OTHER");

                THEN("that session has not stepped up")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, other).status == 403U);
                }
            }

            AND_WHEN("the administrator signs in again with the same device ID")
            {
                auto const again = login(world.started.runtime, "admin", "ADMIN_DEV");

                THEN("the new token has not stepped up")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, again).status == 403U);
                }
            }

            AND_WHEN("fifteen minutes pass")
            {
                world.started.runtime.homeserver.test_admin_second_factor_clock_advance_ms += 15 * 60 * 1000 + 1000;

                THEN("the step-up has expired")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                    REQUIRE_FALSE(advertises_account_moderation(world.started.runtime, world.admin));
                }
            }

            AND_WHEN("the stepped-up session is revoked by signing out")
            {
                REQUIRE(send(world.started.runtime, "POST", "/_matrix/client/v3/logout", world.admin).status == 200U);

                THEN("the step-up gives the revoked token nothing: authority is judged on the session at each use")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 401U);
                    auto const guard = std::lock_guard{world.started.runtime.homeserver.mutex};
                    REQUIRE_FALSE(merovingian::homeserver::admin_session_is_stepped_up(
                        world.started.runtime.homeserver, world.admin, "@admin:example.org"));
                    REQUIRE_FALSE(
                        merovingian::homeserver::authenticated_admin_user(world.started.runtime.homeserver, world.admin)
                            .has_value());
                }
            }

            AND_WHEN("the administrator's account is locked")
            {
                // One administrator may not lock another through the routes, so the operator's write is used.
                REQUIRE(merovingian::homeserver::set_local_user_moderation(world.started.runtime.homeserver,
                                                                           "@ops:example.org", "@admin:example.org",
                                                                           false, true, "account.locked", "locked")
                            .ok);

                THEN("the step-up does not keep the locked administrator's authority")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                    auto const guard = std::lock_guard{world.started.runtime.homeserver.mutex};
                    REQUIRE_FALSE(
                        merovingian::homeserver::authenticated_admin_user(world.started.runtime.homeserver, world.admin)
                            .has_value());
                }

                AND_WHEN("the account is unlocked well inside the fifteen minutes")
                {
                    REQUIRE(merovingian::homeserver::set_local_user_moderation(
                                world.started.runtime.homeserver, "@ops:example.org", "@admin:example.org", false,
                                false, "account.unlocked", "unlocked")
                                .ok);

                    THEN("the lock ended the step-up: the same token needs a fresh code")
                    {
                        REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                        auto const guard = std::lock_guard{world.started.runtime.homeserver.mutex};
                        REQUIRE_FALSE(merovingian::homeserver::admin_session_is_stepped_up(
                            world.started.runtime.homeserver, world.admin, "@admin:example.org"));
                    }
                }
            }

            AND_WHEN("the administrator's account is suspended")
            {
                REQUIRE(merovingian::homeserver::set_local_user_moderation(world.started.runtime.homeserver,
                                                                           "@ops:example.org", "@admin:example.org",
                                                                           true, false, "account.suspended",
                                                                           "suspended")
                            .ok);

                THEN("the step-up does not keep the suspended administrator's authority either")
                {
                    REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                    auto const guard = std::lock_guard{world.started.runtime.homeserver.mutex};
                    REQUIRE_FALSE(
                        merovingian::homeserver::authenticated_admin_user(world.started.runtime.homeserver, world.admin)
                            .has_value());
                }

                AND_WHEN("the suspension is lifted well inside the fifteen minutes")
                {
                    REQUIRE(merovingian::homeserver::set_local_user_moderation(
                                world.started.runtime.homeserver, "@ops:example.org", "@admin:example.org", false,
                                false, "account.unsuspended", "unsuspended")
                                .ok);

                    THEN("the suspension ended the step-up: the same token needs a fresh code")
                    {
                        REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                        auto const guard = std::lock_guard{world.started.runtime.homeserver.mutex};
                        REQUIRE_FALSE(merovingian::homeserver::admin_session_is_stepped_up(
                            world.started.runtime.homeserver, world.admin, "@admin:example.org"));
                    }
                }
            }
        }
    }
}

SCENARIO("A code chosen before a 30-second boundary is still accepted after it", "[g3][admin-mfa]")
{
    GIVEN("an enrolled administrator, a TOTP clock frozen one second into a step, and the code the helper chooses then")
    {
        auto world = make_world(make_config());
        auto& runtime = world.started.runtime.homeserver;
        // The TOTP clock is frozen, so real time does not move it: the test alone chooses each step. It is frozen one
        // second into the step after the current one, so no step this administrator has used comes later.
        constexpr auto step_ms = static_cast<std::int64_t>(merovingian::crypto::totp_step_seconds) * 1000;
        auto const now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                merovingian::homeserver::admin_second_factor_now(runtime).time_since_epoch())
                                .count();
        auto const frozen_ms = ((now_ms / step_ms) + 1) * step_ms + 1000;
        runtime.test_admin_second_factor_frozen_clock_ms = frozen_ms;
        auto const code = merovingian::tests::next_admin_second_factor_code(runtime, "@admin:example.org");
        REQUIRE(merovingian::homeserver::admin_second_factor_now(runtime).time_since_epoch() ==
                std::chrono::milliseconds{frozen_ms});

        WHEN("the clock moves on exactly one step before the code is posted, as a slow run can")
        {
            runtime.test_admin_second_factor_clock_advance_ms += step_ms;
            auto const stepped = step_up(world.started.runtime, world.admin, code);

            THEN("the code is still in the window of one step either side, and the session steps up")
            {
                INFO(stepped.body);
                REQUIRE(stepped.status == 200U);
            }
        }
    }
}

SCENARIO("The step-up refuses wrong codes and throttles guessing", "[g3][admin-mfa][security]")
{
    GIVEN("an enrolled administrator")
    {
        auto world = make_world(make_config());
        auto const user_id = std::string{"@admin:example.org"};
        auto const bad = wrong_code(world.started.runtime, user_id);

        WHEN("a malformed body or code is posted")
        {
            auto const body = GENERATE(std::string{""}, std::string{"{}"}, std::string{R"({"code":123456})"},
                                       std::string{R"({"code":"12345"})"}, std::string{R"({"code":"1234567"})"},
                                       std::string{R"({"code":" 123456"})"}, std::string{"not json"});
            auto const response = admin_send(world.started.runtime, "POST", step_up_path, world.admin, body);

            THEN("it is refused before any code is judged")
            {
                INFO(body);
                REQUIRE(response.status == 400U);
                REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
            }
        }

        WHEN("five wrong codes are posted")
        {
            for (auto attempt = 0; attempt < 5; ++attempt)
            {
                REQUIRE(step_up(world.started.runtime, world.admin, bad).status == 403U);
            }
            auto const right =
                merovingian::tests::next_admin_second_factor_code(world.started.runtime.homeserver, user_id);
            auto const throttled = step_up(world.started.runtime, world.admin, right);

            THEN("even the right code is refused for a while, and each failure is audited")
            {
                REQUIRE(throttled.status == 429U);
                REQUIRE(admin_send(world.started.runtime, "GET", audit_path, world.admin).status == 403U);
                REQUIRE(audit_rows_of(world.started.runtime, "admin.mfa_failed") == 5U);
            }
        }

        WHEN("there is no token, or the token is not an administrator's")
        {
            auto const missing = step_up(world.started.runtime, {}, "123456");
            auto const not_admin = step_up(world.started.runtime, world.alice, "123456");

            THEN("the step-up answers 401 and 403")
            {
                REQUIRE(missing.status == 401U);
                REQUIRE(not_admin.status == 403U);
            }
        }
    }
}

SCENARIO("Enrolment gives an administrator a TOTP secret as an otpauth URI", "[g3][admin-mfa][enrolment]")
{
    GIVEN("a server with an administrator and an ordinary user")
    {
        auto world = make_world(make_config());

        // ADR-0887 rule 3: enrolment makes a 32-byte random secret and hands it out once, as an otpauth URI for
        // RFC 6238 with HMAC-SHA512 (ADR-0890). The secret is stored only encrypted under the master key, so the checks
        // below look for it in the store's plain columns and must not find it. A failed hand-off commits nothing.
        WHEN("the operator enrols the administrator")
        {
            auto const enrolled = enrol(world.started.runtime, "admin");

            THEN("the URI names the issuer, the account and the SHA-256 parameters, and nothing stores it plain")
            {
                REQUIRE(enrolled.result.ok);
                auto const& uri = enrolled.uri;
                REQUIRE(uri.starts_with("otpauth://totp/Merovingian%20example.org:%40admin%3Aexample.org?"));
                REQUIRE(uri.find("algorithm=SHA512") != std::string::npos);
                REQUIRE(uri.find("digits=6") != std::string::npos);
                REQUIRE(uri.find("period=30") != std::string::npos);
                REQUIRE(uri.find("issuer=Merovingian%20example.org") != std::string::npos);
                auto const secret_at = uri.find("secret=");
                REQUIRE(secret_at != std::string::npos);
                auto const secret = uri.substr(secret_at + 7U, 52U);
                REQUIRE(secret.size() == 52U);
                auto const& rows = world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets;
                auto const row = rows.find("@admin:example.org");
                REQUIRE(row != rows.end());
                auto const& sealed = row->second.sealed_secret;
                REQUIRE(sealed.find(secret) == std::string::npos);
                REQUIRE(audit_rows_of(world.started.runtime, "admin.totp_enrolled") == 1U);

                // The row holds the secret the URI hands out: it opens under the server's master key to those bytes.
                auto const opened =
                    merovingian::crypto::open_admin_totp_secret(sealed, merovingian::tests::shared_master_key_file());
                if (!opened.has_value())
                {
                    FAIL("the stored secret does not open under the server's master key");
                    return;
                }
                REQUIRE(merovingian::crypto::base32_encode_unpadded(opened->bytes()) == secret);
                // The stored form is the prefix and base64url. Decoded, the payload holds no copy of the raw secret,
                // so it is not the secret in another encoding: it is ciphertext.
                REQUIRE(sealed.starts_with(merovingian::crypto::admin_totp_storage_prefix));
                auto const payload = merovingian::crypto::base64_urlsafe_decode(
                    std::string_view{sealed}.substr(merovingian::crypto::admin_totp_storage_prefix.size()));
                if (!payload.has_value())
                {
                    FAIL("the stored payload is not base64url");
                    return;
                }
                auto const raw = std::string{opened->bytes().begin(), opened->bytes().end()};
                REQUIRE(payload->size() > raw.size());
                REQUIRE(payload->find(raw) == std::string::npos);
                // And only the master key opens it: another 32-byte key does not.
                auto const other_key = merovingian::tests::ScratchFile{"merovingian-other-master", ".key"};
                auto other_key_bytes = std::string(32U, '\0');
                auto device = std::random_device{};
                std::ranges::generate(other_key_bytes, [&device] { return static_cast<char>(device() & 0xFFU); });
                merovingian::tests::write_owner_read_only_file(other_key.path(), other_key_bytes);
                REQUIRE_FALSE(merovingian::crypto::open_admin_totp_secret(sealed, other_key.string()).has_value());
            }

            AND_WHEN("the administrator is enrolled again")
            {
                auto const old_code = merovingian::tests::next_admin_second_factor_code(
                    world.started.runtime.homeserver, "@admin:example.org");
                auto const again = enrol(world.started.runtime, "admin");

                THEN("the new secret replaces the old one")
                {
                    REQUIRE(again.result.ok);
                    REQUIRE(again.uri != enrolled.uri);
                    REQUIRE(step_up(world.started.runtime, world.admin, old_code).status == 403U);
                    merovingian::tests::step_up_admin_token(world.started.runtime, world.admin);
                }
            }

            AND_WHEN("the administrator is enrolled again and the new URI cannot be delivered")
            {
                auto const& rows = world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets;
                auto const sealed_before = rows.at("@admin:example.org").sealed_secret;
                auto const old_code = merovingian::tests::next_admin_second_factor_code(
                    world.started.runtime.homeserver, "@admin:example.org");
                auto const failed = enrol(world.started.runtime, "admin", false);

                THEN("enrolment fails, nothing is committed, and the old secret still steps up")
                {
                    REQUIRE_FALSE(failed.result.ok);
                    REQUIRE(failed.result.status == 500U);
                    REQUIRE(rows.at("@admin:example.org").sealed_secret == sealed_before);
                    REQUIRE(audit_rows_of(world.started.runtime, "admin.totp_enrolled") == 1U);
                    REQUIRE(step_up(world.started.runtime, world.admin, old_code).status == 200U);
                }
            }
        }

        WHEN("the operator enrols an ordinary user, an unknown user and a malformed name")
        {
            auto const ordinary = enrol(world.started.runtime, "alice");
            auto const unknown = enrol(world.started.runtime, "nobody");
            auto const malformed = enrol(world.started.runtime, "Bad Name");

            THEN("each is refused and no secret is stored")
            {
                REQUIRE_FALSE(ordinary.result.ok);
                REQUIRE_FALSE(unknown.result.ok);
                REQUIRE_FALSE(malformed.result.ok);
                REQUIRE(world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets.empty());
            }
        }

        WHEN("an enrolled administrator's account is deactivated")
        {
            std::ignore =
                merovingian::tests::admin_second_factor_secret(world.started.runtime.homeserver, "@admin:example.org");
            // One administrator may not deactivate another through the routes, so the shared write is used.
            auto const guard = merovingian::homeserver::RuntimeLock{world.started.runtime.homeserver.mutex};
            auto const deactivated = merovingian::homeserver::deactivate_user_account(
                world.started.runtime.homeserver, "@admin:example.org",
                {"@admin:example.org", "@admin:example.org", "test"});

            THEN("the deactivated account's secret is deleted")
            {
                INFO(deactivated.reason);
                REQUIRE(deactivated.ok);
                REQUIRE_FALSE(world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets.contains(
                    "@admin:example.org"));
            }
        }
    }

    GIVEN("a server with no master key")
    {
        auto config = make_config();
        auto world = make_world(config);
        world.started.runtime.homeserver.config.security().secrets.master_key_file.clear();

        WHEN("the operator enrols the administrator")
        {
            auto const enrolled = enrol(world.started.runtime, "admin");

            THEN("enrolment fails closed")
            {
                REQUIRE_FALSE(enrolled.result.ok);
                REQUIRE(world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets.empty());
            }
        }
    }
}

SCENARIO("The secret and the last used step survive a restart, and step-ups do not", "[g3][admin-mfa][persistence]")
{
    GIVEN("a file-backed SQLite store with an administrator who stepped up")
    {
        // Removed with its -wal and -shm files when the scenario ends, however it ends.
        auto const database_file = merovingian::tests::ScratchFile{"merovingian-admin-mfa", ".sqlite3"};
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        database.sqlite_path = database_file.string();
        auto const config = make_config(database);
        auto const before = step_up_before_restart(config);

        restart_and_require_a_new_step_up(config, before);
    }
}

// The PostgreSQL store hydrates admin_totp_secrets with its own code (PostgresqlStore.cpp), so the restart is proved on
// it too, with the row it hydrates compared with the one the first run committed.
SCENARIO("The secret and the last used step survive a restart of a PostgreSQL server, and step-ups do not",
         "[g3][admin-mfa][persistence][postgresql]")
{
    GIVEN("a PostgreSQL store of its own with an administrator who stepped up")
    {
        auto const* const server_uri = std::getenv("MEROVINGIAN_TEST_POSTGRESQL_URI");
        if (server_uri == nullptr || *server_uri == '\0')
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        // Not the shared test database: another run's @admin:example.org and its secret would be hydrated with it.
        // Declared first, so it is dropped after every connection to it has closed.
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{std::string{server_uri}};
        REQUIRE(scratch.created());
        // The runtime reads its database URI only from an owner-read-only file (ISO-7).
        auto const uri_file = merovingian::tests::ScratchFile{"merovingian-admin-mfa-pg-uri", ".txt"};
        merovingian::tests::write_owner_read_only_file(uri_file.path(), scratch.conninfo() + "\n");
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::postgresql;
        database.uri_file = uri_file.string();
        auto const config = make_config(database);
        auto const before = step_up_before_restart(config);

        restart_and_require_a_new_step_up(config, before);
    }
}

SCENARIO("Deactivation deletes the administrator's secret in its own transaction", "[g3][admin-mfa][persistence]")
{
    GIVEN("a file-backed SQLite store with an enrolled administrator, and a fault on every delete of a secret")
    {
        // Removed with its -wal and -shm files when the scenario ends, however it ends.
        auto const database_file = merovingian::tests::ScratchFile{"merovingian-admin-mfa-deactivate", ".sqlite3"};
        auto const& path = database_file.path();
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        database.sqlite_path = path.string();
        auto const config = make_config(database);
        {
            auto world = make_world(config);
            std::ignore =
                merovingian::tests::admin_second_factor_secret(world.started.runtime.homeserver, "@admin:example.org");
            auto fault = merovingian::tests::SqliteInsertFault{path, "admin_totp_secrets", "fail_admin_totp_delete",
                                                                {}, "DELETE"};

            WHEN("the administrator's account is deactivated")
            {
                auto const guard = merovingian::homeserver::RuntimeLock{world.started.runtime.homeserver.mutex};
                auto const deactivated = merovingian::homeserver::deactivate_user_account(
                    world.started.runtime.homeserver, "@admin:example.org",
                    {"@admin:example.org", "@admin:example.org", "test"});

                THEN("the deactivation fails whole: the account stays active and its secret stays")
                {
                    REQUIRE_FALSE(deactivated.ok);
                    auto const& store = world.started.runtime.homeserver.database.persistent_store;
                    REQUIRE(store.admin_totp_secrets.contains("@admin:example.org"));
                    auto const user = std::ranges::find_if(store.users, [](auto const& row) {
                        return row.user_id == "@admin:example.org";
                    });
                    REQUIRE(user != store.users.end());
                    REQUIRE_FALSE(user->deactivated);
                }

                AND_WHEN("the fault is lifted and the account is deactivated again")
                {
                    fault.clear();
                    auto const retried = merovingian::homeserver::deactivate_user_account(
                        world.started.runtime.homeserver, "@admin:example.org",
                        {"@admin:example.org", "@admin:example.org", "test"});

                    THEN("the account is deactivated and its secret is gone")
                    {
                        INFO(retried.reason);
                        REQUIRE(retried.ok);
                        REQUIRE_FALSE(
                            world.started.runtime.homeserver.database.persistent_store.admin_totp_secrets.contains(
                                "@admin:example.org"));
                    }
                }
            }
        }
    }
}

SCENARIO("A step-up and an enrolment fail closed when the store or the sealed secret fails",
         "[g3][admin-mfa][security]")
{
    GIVEN("a file-backed SQLite store with an enrolled administrator")
    {
        // Removed with its -wal and -shm files when the scenario ends, however it ends.
        auto const database_file = merovingian::tests::ScratchFile{"merovingian-admin-mfa-faults", ".sqlite3"};
        auto const& path = database_file.path();
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::sqlite;
        database.sqlite_path = path.string();
        auto const config = make_config(database);
        {
            auto world = make_world(config);
            auto& runtime = world.started.runtime;
            auto& rows = runtime.homeserver.database.persistent_store.admin_totp_secrets;

            WHEN("the used step cannot be recorded")
            {
                auto const code =
                    merovingian::tests::next_admin_second_factor_code(runtime.homeserver, "@admin:example.org");
                auto const last_used_before = rows.find("@admin:example.org")->second.last_used_step;
                auto fault = merovingian::tests::SqliteInsertFault{path, "admin_totp_secrets", "fail_admin_totp_step",
                                                                    {}, "UPDATE"};
                auto const response = step_up(runtime, world.admin, code);

                THEN("the step-up is a 500, the step is not spent, and the session holds no authority")
                {
                    REQUIRE(response.status == 500U);
                    REQUIRE(response.body.find("the step cannot be recorded") != std::string::npos);
                    REQUIRE(rows.find("@admin:example.org")->second.last_used_step == last_used_before);
                    REQUIRE(audit_rows_of(runtime, "admin.mfa_verified") == 0U);
                    REQUIRE(admin_send(runtime, "GET", audit_path, world.admin).status == 403U);
                }

                AND_WHEN("the fault is lifted and the same code is sent again")
                {
                    fault.clear();

                    THEN("the code steps the session up")
                    {
                        REQUIRE(step_up(runtime, world.admin, code).status == 200U);
                        REQUIRE(admin_send(runtime, "GET", audit_path, world.admin).status == 200U);
                    }
                }
            }

            WHEN("the stored secret does not open under the master key")
            {
                auto const code =
                    merovingian::tests::next_admin_second_factor_code(runtime.homeserver, "@admin:example.org");
                rows.find("@admin:example.org")->second.sealed_secret =
                    std::string{merovingian::crypto::admin_totp_storage_prefix} + "AAAA";
                auto const response = step_up(runtime, world.admin, code);

                THEN("the step-up is a 500, never a grant, and no failure is counted against the administrator")
                {
                    REQUIRE(response.status == 500U);
                    REQUIRE(response.body.find("second factor unavailable") != std::string::npos);
                    REQUIRE(audit_rows_of(runtime, "admin.mfa_failed") == 0U);
                    REQUIRE(admin_send(runtime, "GET", audit_path, world.admin).status == 403U);
                }
            }

            WHEN("a new administrator's secret cannot be stored")
            {
                REQUIRE(
                    merovingian::homeserver::bootstrap_admin_user(runtime.homeserver, "second", std::string{password})
                        .ok);
                auto fault =
                    merovingian::tests::SqliteInsertFault{path, "admin_totp_secrets", "fail_admin_totp_insert"};
                auto const enrolled = enrol(runtime, "second");

                THEN("the enrolment is a 500 and nothing is stored, though the URI was delivered")
                {
                    REQUIRE(enrolled.result.status == 500U);
                    REQUIRE(enrolled.result.reason == "the secret cannot be stored");
                    REQUIRE_FALSE(rows.contains("@second:example.org"));
                    REQUIRE(audit_rows_of(runtime, "admin.totp_enrolled") == 0U);
                }
            }
        }
    }
}

SCENARIO("The scrape token reads metrics and health on the admin listener and nothing else", "[g3][scrape-token]")
{
    GIVEN("a server configured with a scrape token file")
    {
        auto config = make_config();
        auto const token_file = ScrapeTokenFile{std::string{scrape_token} + "\n"};
        config.listeners().admin.metrics_token_file = token_file.path().string();
        auto world = make_world(config);

        // ADR-0887: unattended metrics use a separate scrape token, not an exemption from the second factor.
        // It may read only the metrics and health routes on the admin listener. It is no user, holds no other
        // authority, and is compared in constant time, so a near miss in its last character is refused too.
        // The GIVEN blocks after this one prove the token file itself is a checked secret file (CASA 6.7.1).
        WHEN("the scrape token reads the metrics, the media metrics and the health routes on the admin listener")
        {
            auto const target = GENERATE(metrics_path, std::string_view{"/_merovingian/admin/media/metrics"},
                                         std::string_view{"/_merovingian/admin/health"});
            auto const response = admin_send(world.started.runtime, "GET", target, std::string{scrape_token});

            THEN("each is served")
            {
                INFO(target);
                REQUIRE(response.status == 200U);
            }
        }

        WHEN("the scrape token asks for anything else")
        {
            auto const audit = admin_send(world.started.runtime, "GET", audit_path, std::string{scrape_token});
            auto const account = admin_send(world.started.runtime, "POST",
                                            "/_merovingian/admin/accounts/%40alice%3Aexample.org",
                                            std::string{scrape_token}, R"({"action":"lock"})");
            auto const stepped = step_up(world.started.runtime, std::string{scrape_token}, "123456");
            auto const on_client =
                send(world.started.runtime, "GET", std::string{metrics_path}, std::string{scrape_token});
            auto const whoami =
                send(world.started.runtime, "GET", "/_matrix/client/v3/account/whoami", std::string{scrape_token});

            THEN("it is no user and holds no other authority")
            {
                REQUIRE(audit.status == 401U);
                REQUIRE(account.status == 401U);
                REQUIRE(stepped.status == 401U);
                REQUIRE(on_client.status == 404U);
                REQUIRE(whoami.status == 401U);
            }
        }

        WHEN("a token that differs from the scrape token in its last character reads the metrics")
        {
            auto altered = std::string{scrape_token};
            altered.back() = 'e';
            auto const response = admin_send(world.started.runtime, "GET", metrics_path, altered);

            THEN("it is refused")
            {
                REQUIRE(response.status == 401U);
            }
        }
    }

    GIVEN("a server with no scrape token file")
    {
        auto world = make_world(make_config());

        WHEN("an administrator's token that has not stepped up reads the metrics")
        {
            std::ignore =
                merovingian::tests::admin_second_factor_secret(world.started.runtime.homeserver, "@admin:example.org");
            auto const response = admin_send(world.started.runtime, "GET", metrics_path, world.admin);

            THEN("the second factor is needed")
            {
                REQUIRE(response.status == 403U);
            }
        }
    }

    GIVEN("a scrape token file whose token is too short or holds a space")
    {
        auto const contents = GENERATE(std::string{"short-token"},
                                       std::string{"scrape-0123456789abcdef 0123456789abcdef"});
        auto config = make_config();
        auto const token_file = ScrapeTokenFile{contents};
        config.listeners().admin.metrics_token_file = token_file.path().string();

        WHEN("the server starts")
        {
            auto const started = merovingian::homeserver::start_client_server(config);

            THEN("it refuses to start")
            {
                REQUIRE_FALSE(started.started);
            }
        }
    }

    GIVEN("a scrape token file that others can read")
    {
        auto config = make_config();
        auto const token_file = ScrapeTokenFile{scrape_token};
        REQUIRE(::chmod(token_file.path().c_str(), S_IRUSR | S_IRGRP | S_IROTH) == 0);
        config.listeners().admin.metrics_token_file = token_file.path().string();

        WHEN("the server starts")
        {
            auto const started = merovingian::homeserver::start_client_server(config);

            THEN("it refuses to start")
            {
                REQUIRE_FALSE(started.started);
            }
        }
    }
}

SCENARIO("An administrator's power to redact another user's event needs the step-up", "[g3][admin-mfa][redaction]")
{
    GIVEN("a room alice created, which the enrolled administrator joined without power")
    {
        auto world = make_world(make_config());
        std::ignore =
            merovingian::tests::admin_second_factor_secret(world.started.runtime.homeserver, "@admin:example.org");
        auto const created = send(world.started.runtime, "POST", "/_matrix/client/v3/createRoom", world.alice,
                                  R"({"preset":"public_chat"})");
        REQUIRE(created.status == 200U);
        auto const room = merovingian::tests::parse_object(created.body);
        auto const* room_id = merovingian::tests::string_member(room, "room_id");
        REQUIRE(room_id != nullptr);
        REQUIRE(send(world.started.runtime, "POST", "/_matrix/client/v3/join/" + *room_id, world.admin, "{}").status ==
                200U);
        auto const sent = send(world.started.runtime, "PUT",
                               "/_matrix/client/v3/rooms/" + *room_id + "/send/m.room.message/txn1", world.alice,
                               R"({"msgtype":"m.text","body":"hello"})");
        REQUIRE(sent.status == 200U);
        auto const event = merovingian::tests::parse_object(sent.body);
        auto const* event_id = merovingian::tests::string_member(event, "event_id");
        REQUIRE(event_id != nullptr);
        auto const redact_path = "/_matrix/client/v3/rooms/" + *room_id + "/redact/" + *event_id;

        WHEN("the administrator redacts alice's event without stepping up")
        {
            auto const redacted = send(world.started.runtime, "PUT", redact_path + "/r1", world.admin, "{}");

            THEN("the redaction is refused")
            {
                REQUIRE(redacted.status == 403U);
            }
        }

        WHEN("the administrator steps up and redacts alice's event")
        {
            merovingian::tests::step_up_admin_token(world.started.runtime, world.admin);
            auto const redacted = send(world.started.runtime, "PUT", redact_path + "/r2", world.admin, "{}");

            THEN("the redaction is accepted")
            {
                REQUIRE(redacted.status == 200U);
            }
        }
    }
}
