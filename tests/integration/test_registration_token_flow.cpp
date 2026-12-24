// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// G1 (CASA 1.1.2, ASVS 2.3.1; ADR-0886): registration tokens are minted by an administrator, expire within 48 hours,
// may carry a use limit, and can be revoked. These scenarios drive the operator routes and `POST /register` through the
// client-server stack, and pin the token clock with `test_registration_token_clock_ms`, never with a sleep.
#include "../support/AdminSecondFactor.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/OwnerReadOnlyFile.hpp"
#include "../support/RegistrationToken.hpp"
#include "ScratchFile.hpp"
#include "ScratchPostgresqlDatabase.hpp"
#include "merovingian/auth/Token.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/database/PersistentAuditEvent.hpp"
#include "merovingian/database/PersistentRegistrationToken.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/RegistrationTokenStoreOutcome.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalUser.hpp"
#include "merovingian/homeserver/MintedRegistrationToken.hpp"
#include "merovingian/homeserver/RegistrationTokenRevocation.hpp"
#include "merovingian/homeserver/RegistrationTokens.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace
{

using merovingian::homeserver::ClientServerRuntime;
using merovingian::homeserver::LocalHttpRequest;

constexpr auto password = std::string_view{"CorrectHorse7!"};
constexpr auto tokens_path = std::string_view{"/_merovingian/admin/registration_tokens"};
constexpr auto hour_ms = std::uint64_t{60U} * 60U * 1000U;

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

[[nodiscard]] auto sqlite_config(std::filesystem::path const& path) -> merovingian::config::Config
{
    auto database = merovingian::config::DatabaseConfig{};
    database.backend = merovingian::config::DatabaseBackend::sqlite;
    database.sqlite_path = path.string();
    return make_config(std::move(database));
}

// A SQLite database file under a unique temporary path, removed with its WAL and shared-memory files on scope exit.
class SqliteFile
{
public:
    explicit SqliteFile(std::string_view stem) : m_path{merovingian::tests::unique_temporary_path(stem, ".db")}
    {
    }
    SqliteFile(SqliteFile const&) = delete;
    auto operator=(SqliteFile const&) -> SqliteFile& = delete;
    SqliteFile(SqliteFile&&) = delete;
    auto operator=(SqliteFile&&) -> SqliteFile& = delete;
    ~SqliteFile()
    {
        auto ignored = std::error_code{};
        for (auto const* suffix : {"", "-wal", "-shm"})
        {
            std::filesystem::remove(m_path.string() + suffix, ignored);
        }
    }

    [[nodiscard]] auto path() const -> std::filesystem::path const&
    {
        return m_path;
    }

private:
    std::filesystem::path m_path;
};

// The bytes of the database file and its WAL file, as written so far.
[[nodiscard]] auto sqlite_bytes(std::filesystem::path const& path) -> std::string
{
    auto bytes = std::string{};
    for (auto const* suffix : {"", "-wal"})
    {
        auto file = std::ifstream{path.string() + suffix, std::ios::binary};
        bytes.append(std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{});
    }
    return bytes;
}

[[nodiscard]] auto send(ClientServerRuntime& runtime, std::string method, std::string target, std::string token = {},
                        std::string body = {}) -> merovingian::homeserver::LocalHttpResponse
{
    auto req = LocalHttpRequest{std::move(method), std::move(target), std::move(token), std::move(body)};
    req.remote_addr = "192.0.2.45";
    return merovingian::homeserver::handle_client_server_request(runtime, req).response;
}

// An operator route, as the admin listener serves it (G3, ADR-0887): operator routes are served only there.
[[nodiscard]] auto send_admin(ClientServerRuntime& runtime, std::string method, std::string target,
                              std::string token = {}, std::string body = {})
    -> merovingian::homeserver::LocalHttpResponse
{
    return merovingian::tests::send_on_admin_listener(runtime, std::move(method), std::move(target), std::move(token),
                                                      std::move(body));
}

[[nodiscard]] auto login(ClientServerRuntime& runtime, std::string_view localpart) -> std::string
{
    auto const body = std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} +
                      std::string{localpart} + R"(:example.org"},"password":")" + std::string{password} + R"("})";
    auto const response = send(runtime, "POST", "/_matrix/client/v3/login", {}, body);
    REQUIRE(response.status == 200U);
    auto const parsed = merovingian::tests::parse_object(response.body);
    auto const* token = merovingian::tests::string_member(parsed, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

[[nodiscard]] auto admin_login(ClientServerRuntime& runtime) -> std::string
{
    REQUIRE(merovingian::homeserver::bootstrap_admin_user(runtime.homeserver, "admin", std::string{password}).ok);
    auto token = login(runtime, "admin");
    // Administrator authority needs a live second-factor step-up of the session (G3, ADR-0887).
    merovingian::tests::step_up_admin_token(runtime, token);
    return token;
}

[[nodiscard]] auto register_with(ClientServerRuntime& runtime, std::string_view localpart, std::string_view token)
    -> std::uint16_t
{
    auto const body = std::string{R"({"username":")"} + std::string{localpart} + R"(","password":")" +
                      std::string{password} + R"(","auth":{"type":"m.login.registration_token","token":")" +
                      std::string{token} + R"("}})";
    return send(runtime, "POST", "/_matrix/client/v3/register", {}, body).status;
}

[[nodiscard]] auto validity(ClientServerRuntime& runtime, std::string_view token)
    -> merovingian::homeserver::LocalHttpResponse
{
    return send(runtime, "GET",
                std::string{"/_matrix/client/v1/register/m.login.registration_token/validity?token="} +
                    std::string{token});
}

[[nodiscard]] auto is_valid(ClientServerRuntime& runtime, std::string_view token) -> bool
{
    auto const response = validity(runtime, token);
    REQUIRE(response.status == 200U);
    auto const parsed = merovingian::tests::parse_object(response.body);
    auto const* valid = merovingian::tests::bool_member(parsed, "valid");
    REQUIRE(valid != nullptr);
    return *valid;
}

struct Minted final
{
    std::string token;
    std::string token_id;
    std::int64_t created_ms{0};
    std::int64_t expires_ms{0};
    std::int64_t uses_allowed{0};
};

[[nodiscard]] auto mint(ClientServerRuntime& runtime, std::string const& admin, std::string body = {}) -> Minted
{
    auto const response = send_admin(runtime, "POST", std::string{tokens_path}, admin, std::move(body));
    INFO(response.body);
    REQUIRE(response.status == 200U);
    auto const parsed = merovingian::tests::parse_object(response.body);
    auto const* token = merovingian::tests::string_member(parsed, "token");
    auto const* token_id = merovingian::tests::string_member(parsed, "token_id");
    auto const* created = merovingian::tests::int_member(parsed, "created_ms");
    auto const* expires = merovingian::tests::int_member(parsed, "expires_ms");
    auto const* uses = merovingian::tests::int_member(parsed, "uses_allowed");
    REQUIRE(token != nullptr);
    REQUIRE(token_id != nullptr);
    REQUIRE(created != nullptr);
    REQUIRE(expires != nullptr);
    REQUIRE(uses != nullptr);
    return {*token, *token_id, *created, *expires, *uses};
}

[[nodiscard]] auto has_audit_row(merovingian::database::PersistentStore const& store, std::string_view event_type,
                                 std::string_view target) -> bool
{
    return std::ranges::any_of(store.audit_log, [&](merovingian::database::PersistentAuditEvent const& row) {
        return row.event_type == event_type && row.target == target;
    });
}

[[nodiscard]] auto token_is_opaque_identifier(std::string_view token) -> bool
{
    // Matrix v1.19 "Token-authenticated registration": [A-Za-z0-9._~-], at most 64 characters.
    return !token.empty() && token.size() <= 64U && std::ranges::all_of(token, [](char character) {
        return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
               (character >= '0' && character <= '9') || character == '.' || character == '_' || character == '~' ||
               character == '-';
    });
}

// What the first run of a restart scenario leaves: the token it minted and every row the store committed.
struct BeforeRestart final
{
    Minted minted;
    std::vector<merovingian::database::PersistentRegistrationToken> rows;
};

// Starts a server on `config`, mints a token allowing two uses, registers one account with it, and stops the server.
[[nodiscard]] auto mint_and_use_once_before_restart(merovingian::config::Config const& config) -> BeforeRestart
{
    auto before = BeforeRestart{};
    auto started = merovingian::homeserver::start_client_server(config);
    REQUIRE(started.started);
    auto const admin = admin_login(started.runtime);
    before.minted = mint(started.runtime, admin, R"({"uses_allowed":2})");
    REQUIRE(register_with(started.runtime, "first", before.minted.token) == 200U);
    before.rows = started.runtime.homeserver.database.persistent_store.registration_tokens.rows();
    return before;
}

// The restart scenarios' WHEN and THEN: a server started again on the store `before` was left in hydrates every token
// row as committed, and the token registers one more account and then no more.
auto restart_and_require_the_kept_count(merovingian::config::Config const& config, BeforeRestart const& before) -> void
{
    WHEN("the server starts again on the same database")
    {
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        THEN("every token is read back as stored, the seed is not stored twice, and the token keeps its count, "
             "registers one more account and then no more")
        {
            auto const& tokens = runtime.homeserver.database.persistent_store.registration_tokens;
            REQUIRE(tokens.size() == before.rows.size());
            for (auto const& row : before.rows)
            {
                INFO(row.token_id);
                auto const* const read = tokens.find(row.token_id);
                REQUIRE(read != nullptr);
                REQUIRE(read->token_hash == row.token_hash);
                REQUIRE(read->created_by == row.created_by);
                REQUIRE(read->created_ms == row.created_ms);
                REQUIRE(read->expires_ms == row.expires_ms);
                REQUIRE(read->uses_allowed == row.uses_allowed);
                REQUIRE(read->uses_completed == row.uses_completed);
            }
            REQUIRE(tokens.find(before.minted.token_id) != nullptr);
            REQUIRE(tokens.find(before.minted.token_id)->uses_completed == 1U);
            REQUIRE(register_with(runtime, "second", before.minted.token) == 200U);
            REQUIRE(register_with(runtime, "third", before.minted.token) == 403U);
        }
    }
}

} // namespace

SCENARIO("An administrator mints a registration token that expires in 24 hours by default",
         "[registration-token][operator-admin][casa]")
{
    GIVEN("a server with token registration and an administrator")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);

        WHEN("the administrator mints a token with an empty body")
        {
            auto const minted = mint(runtime, admin);

            THEN("the token is an opaque identifier of 43 characters with a 24-hour lifetime and no use limit")
            {
                REQUIRE(minted.token.size() == 43U);
                REQUIRE(token_is_opaque_identifier(minted.token));
                REQUIRE(minted.expires_ms - minted.created_ms == static_cast<std::int64_t>(24U * hour_ms));
                REQUIRE(minted.uses_allowed == 0);
            }

            THEN("the answer that carries the token may not be cached")
            {
                auto const answer = send_admin(runtime, "POST", std::string{tokens_path}, admin);
                REQUIRE(answer.status == 200U);
                REQUIRE(std::ranges::any_of(answer.headers, [](auto const& header) {
                    return header.first == "Cache-Control" && header.second == "no-store";
                }));
            }

            THEN("the list shows the token's fields but neither the token nor its hash")
            {
                auto const listed = send_admin(runtime, "GET", std::string{tokens_path}, admin);
                REQUIRE(listed.status == 200U);
                REQUIRE(listed.body.find(minted.token_id) != std::string::npos);
                REQUIRE(listed.body.find(minted.token) == std::string::npos);
                REQUIRE(listed.body.find(merovingian::auth::registration_token_hash_prefix) == std::string::npos);
                REQUIRE(listed.body.find("\"valid\":true") != std::string::npos);
            }

            THEN("a durable audit row names the administrator and the token ID, and no audit row holds the token")
            {
                auto const& store = runtime.homeserver.database.persistent_store;
                REQUIRE(has_audit_row(store, "admin.registration_token.minted", minted.token_id));
                REQUIRE(
                    std::ranges::none_of(store.audit_log, [&](merovingian::database::PersistentAuditEvent const& row) {
                        return row.actor.find(minted.token) != std::string::npos ||
                               row.target.find(minted.token) != std::string::npos ||
                               row.reason.find(minted.token) != std::string::npos;
                    }));
            }

            THEN("the token registers an account")
            {
                REQUIRE(register_with(runtime, "carol", minted.token) == 200U);
            }
        }

        WHEN("a caller with no token and a caller who is not an administrator ask to mint")
        {
            REQUIRE(register_with(runtime, "mallory", merovingian::tests::registration_token) == 200U);
            auto const mallory = login(runtime, "mallory");
            auto const before = runtime.homeserver.database.persistent_store.registration_tokens.size();
            auto const anonymous = send_admin(runtime, "POST", std::string{tokens_path});
            auto const user = send_admin(runtime, "POST", std::string{tokens_path}, mallory);
            auto const user_list = send_admin(runtime, "GET", std::string{tokens_path}, mallory);

            THEN("they are refused with 401 and 403, and no token is minted")
            {
                REQUIRE(anonymous.status == 401U);
                REQUIRE(user.status == 403U);
                REQUIRE(user_list.status == 403U);
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }
    }
}

SCENARIO("The registration-token routes need the admin listener and a second-factor step-up",
         "[registration-token][operator-admin][g3]")
{
    GIVEN("an administrator who has logged in but not stepped up")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        REQUIRE(merovingian::homeserver::bootstrap_admin_user(runtime.homeserver, "admin", std::string{password}).ok);
        auto const admin = login(runtime, "admin");
        auto const before = runtime.homeserver.database.persistent_store.registration_tokens.size();

        WHEN("the administrator mints and lists on the admin listener without a step-up")
        {
            auto const minted = send_admin(runtime, "POST", std::string{tokens_path}, admin);
            auto const listed = send_admin(runtime, "GET", std::string{tokens_path}, admin);

            THEN("both are refused with 403 for the missing second factor, and no token is minted")
            {
                REQUIRE(minted.status == 403U);
                REQUIRE(minted.body.find("admin second factor required") != std::string::npos);
                REQUIRE(listed.status == 403U);
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }

        WHEN("the administrator steps up and then mints on the client listener")
        {
            merovingian::tests::step_up_admin_token(runtime, admin);
            auto const minted = send(runtime, "POST", std::string{tokens_path}, admin);

            THEN("the client listener does not serve the route, and no token is minted")
            {
                REQUIRE(minted.status == 404U);
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }
    }
}

SCENARIO("A registration token cannot be minted to live longer than 48 hours or with a malformed request",
         "[registration-token][operator-admin][casa]")
{
    GIVEN("a server and an administrator")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const before = runtime.homeserver.database.persistent_store.registration_tokens.size();

        WHEN("a mint names a lifetime or use limit out of bounds, or a body that is not the request")
        {
            auto const body = GENERATE(as<std::string>{}, R"({"lifetime_ms":172800001})", R"({"lifetime_ms":59999})",
                                       R"({"lifetime_ms":0})", R"({"uses_allowed":100001})", R"({"lifetime_ms":-1})",
                                       R"({"lifetime_ms":"3600000"})", R"({"uses_allowed":true})",
                                       R"({"expires_ms":1})", R"([])", R"(not json)");
            INFO(body);
            auto const response = send_admin(runtime, "POST", std::string{tokens_path}, admin, body);

            THEN("it is refused with 400 and no token is stored")
            {
                REQUIRE(response.status == 400U);
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }

        WHEN("a mint body is larger than 1 KiB")
        {
            auto const body = R"({"lifetime_ms":3600000)" + std::string(1100U, ' ') + "}";
            auto const response = send_admin(runtime, "POST", std::string{tokens_path}, admin, body);

            THEN("it is refused with 413 and no token is stored")
            {
                REQUIRE(response.status == 413U);
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }

        WHEN("the mint function itself is asked for a lifetime or use limit out of bounds, bypassing the route")
        {
            namespace hs = merovingian::homeserver;
            auto const [lifetime, uses] = GENERATE(table<std::uint64_t, std::uint64_t>({
                {hs::max_registration_token_lifetime_ms + 1U, 0U                                  },
                {hs::min_registration_token_lifetime_ms - 1U, 0U                                  },
                {hs::default_registration_token_lifetime_ms,  hs::max_registration_token_uses + 1U},
            }));
            auto const guard = std::lock_guard{runtime.homeserver.mutex};
            auto const minted = hs::mint_registration_token(runtime.homeserver, "@admin:example.org", lifetime, uses);

            THEN("it is refused, returns no token and stores nothing")
            {
                REQUIRE(minted.outcome == merovingian::database::RegistrationTokenStoreOutcome::refused);
                REQUIRE(minted.token.empty());
                REQUIRE(runtime.homeserver.database.persistent_store.registration_tokens.size() == before);
            }
        }

        WHEN("a mint names exactly 48 hours and a use limit of 100000")
        {
            auto const minted = mint(runtime, admin, R"({"lifetime_ms":172800000,"uses_allowed":100000})");

            THEN("it is stored with that lifetime and limit")
            {
                REQUIRE(minted.expires_ms - minted.created_ms == static_cast<std::int64_t>(48U * hour_ms));
                REQUIRE(minted.uses_allowed == 100000);
            }
        }
    }
}

SCENARIO("A registration token stops registering accounts when it expires", "[registration-token][casa][expiry]")
{
    GIVEN("a token minted with a one-hour lifetime and the longest allowed token")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        // Pinned after start-up, so the seeded token was stored at or before it, and the minted ones exactly at it.
        auto const start_ms = merovingian::homeserver::registration_token_clock_ms(runtime.homeserver);
        runtime.homeserver.test_registration_token_clock_ms = start_ms;
        auto const hourly = mint(runtime, admin, R"({"lifetime_ms":3600000})");
        auto const longest = mint(runtime, admin, R"({"lifetime_ms":172800000})");
        REQUIRE(is_valid(runtime, hourly.token));

        WHEN("the clock is one millisecond short of the hour")
        {
            runtime.homeserver.test_registration_token_clock_ms = start_ms + hour_ms - 1U;

            THEN("the token is still valid and registers an account")
            {
                REQUIRE(is_valid(runtime, hourly.token));
                REQUIRE(register_with(runtime, "before", hourly.token) == 200U);
            }
        }

        WHEN("the clock reaches the hour")
        {
            runtime.homeserver.test_registration_token_clock_ms = start_ms + hour_ms;

            THEN("the token is not valid and registration with it is refused with 403")
            {
                REQUIRE_FALSE(is_valid(runtime, hourly.token));
                REQUIRE(register_with(runtime, "after", hourly.token) == 403U);
                REQUIRE_FALSE(merovingian::homeserver::login_local_user(runtime.homeserver, "@after:example.org",
                                                                        std::string{password}, "DEV")
                                  .ok);
            }
        }

        WHEN("the clock reaches 48 hours")
        {
            runtime.homeserver.test_registration_token_clock_ms = start_ms + 48U * hour_ms;

            THEN("even the longest token is no longer valid: no token outlives 48 hours")
            {
                REQUIRE_FALSE(is_valid(runtime, longest.token));
                REQUIRE(register_with(runtime, "late", longest.token) == 403U);
            }
        }

        WHEN("the clock reaches 24 hours")
        {
            runtime.homeserver.test_registration_token_clock_ms = start_ms + 24U * hour_ms;

            THEN("the token the test configuration seeded has expired too")
            {
                REQUIRE_FALSE(is_valid(runtime, merovingian::tests::registration_token));
                REQUIRE(register_with(runtime, "seeded", merovingian::tests::registration_token) == 403U);
            }
        }
    }
}

SCENARIO("A registration token with a use limit registers that many accounts and no more",
         "[registration-token][casa][use-limit]")
{
    GIVEN("a token allowing two uses")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const minted = mint(runtime, admin, R"({"uses_allowed":2})");

        WHEN("its validity is asked many times")
        {
            for (auto ask = 0; ask < 5; ++ask)
            {
                REQUIRE(is_valid(runtime, minted.token));
            }

            THEN("asking spends no use")
            {
                auto const* row =
                    runtime.homeserver.database.persistent_store.registration_tokens.find(minted.token_id);
                REQUIRE(row != nullptr);
                REQUIRE(row->uses_completed == 0U);
            }
        }

        WHEN("three accounts register with it")
        {
            auto const first = register_with(runtime, "one", minted.token);
            auto const second = register_with(runtime, "two", minted.token);
            auto const third = register_with(runtime, "three", minted.token);

            THEN("the first two are created, the third is refused, and the token reads used up")
            {
                REQUIRE(first == 200U);
                REQUIRE(second == 200U);
                REQUIRE(third == 403U);
                REQUIRE_FALSE(is_valid(runtime, minted.token));
                auto const listed = send_admin(runtime, "GET", std::string{tokens_path}, admin);
                REQUIRE(listed.body.find("\"uses_completed\":2") != std::string::npos);
                REQUIRE(listed.body.find("\"valid\":false") != std::string::npos);
            }
        }
    }

    GIVEN("a token allowing one use and an account that already exists")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const minted = mint(runtime, admin, R"({"uses_allowed":1})");
        REQUIRE(register_with(runtime, "taken", merovingian::tests::registration_token) == 200U);

        WHEN("an account that cannot be created uses the token")
        {
            auto const failed =
                merovingian::homeserver::register_local_user(runtime.homeserver, "taken", password, minted.token);

            THEN("the use is given back, so the token still registers a new account")
            {
                REQUIRE_FALSE(failed.ok);
                auto const* row =
                    runtime.homeserver.database.persistent_store.registration_tokens.find(minted.token_id);
                REQUIRE(row != nullptr);
                REQUIRE(row->uses_completed == 0U);
                REQUIRE(register_with(runtime, "fresh", minted.token) == 200U);
                REQUIRE(register_with(runtime, "extra", minted.token) == 403U);
            }
        }
    }
}

SCENARIO("A revoked registration token registers nothing more", "[registration-token][operator-admin][revoke]")
{
    GIVEN("a minted token that has registered one account")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const minted = mint(runtime, admin);
        REQUIRE(register_with(runtime, "early", minted.token) == 200U);

        WHEN("the administrator revokes it, and revokes it again")
        {
            auto const path = std::string{tokens_path} + "/" + minted.token_id;
            auto const revoked = send_admin(runtime, "DELETE", path, admin);
            auto const again = send_admin(runtime, "DELETE", path, admin);

            THEN("the first answers 200, the second 404, and the token no longer registers")
            {
                REQUIRE(revoked.status == 200U);
                REQUIRE(again.status == 404U);
                REQUIRE_FALSE(is_valid(runtime, minted.token));
                REQUIRE(register_with(runtime, "late", minted.token) == 403U);
                REQUIRE(has_audit_row(runtime.homeserver.database.persistent_store, "admin.registration_token.revoked",
                                      minted.token_id));
            }

            THEN("the account it already created stays")
            {
                REQUIRE_FALSE(login(runtime, "early").empty());
            }
        }

        WHEN("a caller who is not an administrator asks to revoke it")
        {
            auto const mallory = [&runtime] {
                REQUIRE(register_with(runtime, "mallory", merovingian::tests::registration_token) == 200U);
                return login(runtime, "mallory");
            }();
            auto const refused =
                send_admin(runtime, "DELETE", std::string{tokens_path} + "/" + minted.token_id, mallory);

            THEN("it is refused with 403 and the token stays valid")
            {
                REQUIRE(refused.status == 403U);
                REQUIRE(is_valid(runtime, minted.token));
            }
        }
    }
}

SCENARIO("A registration token revoked or expired while the password is hashed creates no account",
         "[registration-token][revoke][expiry][race]")
{
    GIVEN("a minted token, and a registration that reaches the password hash with the token use claimed")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const minted = mint(runtime, admin);

        WHEN("the administrator revokes the token while the password is hashed")
        {
            // The hook runs with runtime.mutex released, as a concurrent revoke request would.
            runtime.homeserver.test_registration_password_hash_hook = [&runtime, &minted]() {
                auto const guard = std::lock_guard{runtime.homeserver.mutex};
                auto const revoked = merovingian::homeserver::revoke_registration_token(
                    runtime.homeserver, "@admin:example.org", minted.token_id);
                REQUIRE(revoked == merovingian::homeserver::RegistrationTokenRevocation::revoked);
            };
            auto const status = register_with(runtime, "racer", minted.token);
            runtime.homeserver.test_registration_password_hash_hook = {};

            THEN("the registration is refused with 403 and no account exists")
            {
                REQUIRE(status == 403U);
                auto const& users = runtime.homeserver.database.users;
                REQUIRE(std::ranges::none_of(users, [](merovingian::homeserver::LocalUser const& user) {
                    return user.user_id == "@racer:example.org";
                }));
                auto const body = std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user",)"
                                              R"("user":"@racer:example.org"},"password":")"} +
                                  std::string{password} + R"("})";
                REQUIRE(send(runtime, "POST", "/_matrix/client/v3/login", {}, body).status == 403U);
            }
        }

        WHEN("the token expires while the password is hashed")
        {
            runtime.homeserver.test_registration_token_clock_ms = static_cast<std::uint64_t>(minted.created_ms);
            runtime.homeserver.test_registration_password_hash_hook = [&runtime, &minted]() {
                auto const guard = std::lock_guard{runtime.homeserver.mutex};
                runtime.homeserver.test_registration_token_clock_ms = static_cast<std::uint64_t>(minted.expires_ms);
            };
            auto const status = register_with(runtime, "slow", minted.token);
            runtime.homeserver.test_registration_password_hash_hook = {};

            THEN("the registration is refused with 403, no account exists and no use is counted")
            {
                REQUIRE(status == 403U);
                auto const& users = runtime.homeserver.database.users;
                REQUIRE(std::ranges::none_of(users, [](merovingian::homeserver::LocalUser const& user) {
                    return user.user_id == "@slow:example.org";
                }));
                auto const* row =
                    runtime.homeserver.database.persistent_store.registration_tokens.find(minted.token_id);
                REQUIRE(row != nullptr);
                REQUIRE(row->uses_completed == 0U);
            }
        }
    }
}

SCENARIO("A token whose last use is held while the password is hashed survives a mint", "[registration-token][race]")
{
    GIVEN("a SQLite server, a one-use token, and a registration that reaches the password hash holding that use")
    {
        auto const database = SqliteFile{"merovingian-registration-token-race"};
        auto started = merovingian::homeserver::start_client_server(sqlite_config(database.path()));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);
        auto const minted = mint(runtime, admin, R"({"uses_allowed":1})");

        WHEN("the administrator mints another token while the password is hashed")
        {
            // The hook runs with runtime.mutex released, as a concurrent mint request would. ADR-0893: a mint purges
            // only expired tokens, so the used-up row this registration holds is still there when the hash ends.
            auto other_outcome = merovingian::database::RegistrationTokenStoreOutcome::failed;
            runtime.homeserver.test_registration_password_hash_hook = [&runtime, &other_outcome]() {
                auto const guard = std::lock_guard{runtime.homeserver.mutex};
                other_outcome = merovingian::homeserver::mint_registration_token(
                                    runtime.homeserver, "@admin:example.org",
                                    merovingian::homeserver::default_registration_token_lifetime_ms, 0U)
                                    .outcome;
            };
            auto const status = register_with(runtime, "patient", minted.token);
            runtime.homeserver.test_registration_password_hash_hook = {};

            THEN("the registration succeeds, the use is counted once, and the other token is stored")
            {
                REQUIRE(other_outcome == merovingian::database::RegistrationTokenStoreOutcome::stored);
                REQUIRE(status == 200U);
                auto const& users = runtime.homeserver.database.users;
                REQUIRE(std::ranges::any_of(users, [](merovingian::homeserver::LocalUser const& user) {
                    return user.user_id == "@patient:example.org";
                }));
                auto const* row =
                    runtime.homeserver.database.persistent_store.registration_tokens.find(minted.token_id);
                REQUIRE(row != nullptr);
                REQUIRE(row->uses_completed == 1U);
                REQUIRE(register_with(runtime, "second", minted.token) == 403U);
            }
        }
    }
}

SCENARIO("A minted registration token is stored only as its keyed hash", "[registration-token][casa][storage]")
{
    GIVEN("a SQLite server and an administrator")
    {
        auto const database = SqliteFile{"merovingian-registration-token-hash"};
        auto started = merovingian::homeserver::start_client_server(sqlite_config(database.path()));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const admin = admin_login(runtime);

        WHEN("a token is minted")
        {
            auto const minted = mint(runtime, admin);

            THEN("its row holds the keyed hash, not the token, no row anywhere holds the token, and nor does the "
                 "database file")
            {
                REQUIRE(sqlite_bytes(database.path()).find(minted.token) == std::string::npos);
                auto const& tokens = runtime.homeserver.database.persistent_store.registration_tokens;
                auto const* row = tokens.find(minted.token_id);
                REQUIRE(row != nullptr);
                REQUIRE(row->token_hash.starts_with(merovingian::auth::registration_token_hash_prefix));
                REQUIRE(row->token_hash.find(minted.token) == std::string::npos);
                REQUIRE(row->token_id.find(minted.token) == std::string::npos);
                REQUIRE(std::ranges::none_of(tokens.rows(), [&minted](auto const& held) {
                    return held.token_hash.find(minted.token) != std::string::npos || held.token_id == minted.token ||
                           held.created_by.find(minted.token) != std::string::npos;
                }));
            }
        }
    }
}

SCENARIO("The registration token validity endpoint answers only while registration is enabled",
         "[registration-token][validity]")
{
    GIVEN("a server with registration disabled")
    {
        auto config = make_config();
        config.security().registration.enabled = false;
        auto started = merovingian::homeserver::start_client_server(config);
        REQUIRE(started.started);

        WHEN("the validity of a token is asked")
        {
            auto const response = validity(started.runtime, merovingian::tests::registration_token);

            THEN("it is refused with 403 M_FORBIDDEN")
            {
                REQUIRE(response.status == 403U);
                REQUIRE(response.body.find("M_FORBIDDEN") != std::string::npos);
            }
        }
    }

    GIVEN("a server with token registration")
    {
        auto started = merovingian::homeserver::start_client_server(make_config());
        REQUIRE(started.started);

        WHEN("an unknown token and no token are asked about")
        {
            THEN("the unknown token is not valid and a missing token is 400")
            {
                REQUIRE_FALSE(is_valid(started.runtime, "no-such-token"));
                REQUIRE(validity(started.runtime, "").status == 400U);
            }
        }
    }
}

SCENARIO("Registration tokens and their uses survive a restart of a SQLite server",
         "[registration-token][sqlite][restart]")
{
    GIVEN("a SQLite server where a token allowing two uses has registered one account")
    {
        // Removed with its -wal and -shm files when the scenario ends, however it ends.
        auto const database_file = merovingian::tests::ScratchFile{"merovingian-registration-token-restart", ".db"};
        auto const config = sqlite_config(database_file.path());
        auto const before = mint_and_use_once_before_restart(config);

        restart_and_require_the_kept_count(config, before);
    }
}

// The PostgreSQL store hydrates registration_tokens with its own code (PostgresqlStore.cpp), so the restart is proved
// on it too, with each hydrated row compared with the one the first run committed.
SCENARIO("Registration tokens and their uses survive a restart of a PostgreSQL server",
         "[registration-token][postgresql][restart]")
{
    GIVEN("a PostgreSQL server of its own where a token allowing two uses has registered one account")
    {
        auto const* const server_uri = std::getenv("MEROVINGIAN_TEST_POSTGRESQL_URI");
        if (server_uri == nullptr || *server_uri == '\0')
        {
            SUCCEED("skipped: MEROVINGIAN_TEST_POSTGRESQL_URI is not set");
            return;
        }
        // Not the shared test database: the tokens and accounts other runs left there would be hydrated with these.
        // Declared first, so it is dropped after every connection to it has closed.
        auto const scratch = merovingian::tests::ScratchPostgresqlDatabase{std::string{server_uri}};
        REQUIRE(scratch.created());
        // The runtime reads its database URI only from an owner-read-only file (ISO-7).
        auto const uri_file = merovingian::tests::ScratchFile{"merovingian-registration-token-pg-uri", ".txt"};
        merovingian::tests::write_owner_read_only_file(uri_file.path(), scratch.conninfo() + "\n");
        auto database = merovingian::config::DatabaseConfig{};
        database.backend = merovingian::config::DatabaseBackend::postgresql;
        database.uri_file = uri_file.string();
        auto const config = make_config(std::move(database));
        auto const before = mint_and_use_once_before_restart(config);

        restart_and_require_the_kept_count(config, before);
    }
}
