// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/PostgresqlStore.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
[[nodiscard]] auto environment_value(std::string const& name) -> std::optional<std::string>
{
    if (auto const* value = std::getenv(name.c_str()); value != nullptr)
    {
        return std::string{value};
    }
    return std::nullopt;
}

class ScopedEnvironmentVariable final
{
public:
    ScopedEnvironmentVariable(std::string name, std::optional<std::string> const& value)
        : name_{std::move(name)}
        , previous_{environment_value(name_)}
    {
        applied_ = value.has_value() ? ::setenv(name_.c_str(), value->c_str(), 1) == 0 : ::unsetenv(name_.c_str()) == 0;
    }
    ScopedEnvironmentVariable(ScopedEnvironmentVariable const&) = delete;
    auto operator=(ScopedEnvironmentVariable const&) -> ScopedEnvironmentVariable& = delete;
    ScopedEnvironmentVariable(ScopedEnvironmentVariable&&) = delete;
    auto operator=(ScopedEnvironmentVariable&&) -> ScopedEnvironmentVariable& = delete;

    ~ScopedEnvironmentVariable() noexcept
    {
        if (previous_.has_value())
        {
            std::ignore = ::setenv(name_.c_str(), previous_->c_str(), 1);
        }
        else
        {
            std::ignore = ::unsetenv(name_.c_str());
        }
    }

    [[nodiscard]] auto applied() const noexcept -> bool
    {
        return applied_;
    }

private:
    std::string name_;
    std::optional<std::string> previous_;
    bool applied_{false};
};
// Whether the policy admits `base` with ` keyword=value` appended.
[[nodiscard]] auto validate_postgresql_conninfo_with(std::string const& base, std::string_view keyword,
                                                     std::string_view value) -> bool
{
    auto const conninfo = base + " " + std::string{keyword} + "=" + std::string{value};
    return merovingian::database::validate_postgresql_conninfo(conninfo).allowed;
}
} // namespace

SCENARIO("Remote PostgreSQL TLS admission requires an explicit mode even with secure inherited defaults",
         "[database][db8][db8-explicit-mode]")
{
    GIVEN("a securely configured parent environment that is not inherited by the minimal worker")
    {
        WHEN("connection options are admitted before any network access")
        {
            THEN("both formats require the explicit mode and preserve local exemptions and environment state")
            {
                auto const names = std::array<std::string, 4>{"PGHOST", "PGHOSTADDR", "PGSERVICE", "PGSSLMODE"};
                auto const before = std::array{environment_value(names[0]), environment_value(names[1]),
                                               environment_value(names[2]), environment_value(names[3])};
                {
                    auto const host = ScopedEnvironmentVariable{names[0], std::nullopt};
                    auto const address = ScopedEnvironmentVariable{names[1], std::nullopt};
                    auto const service = ScopedEnvironmentVariable{names[2], std::nullopt};
                    auto const inherited_mode = ScopedEnvironmentVariable{names[3], std::string{"verify-full"}};
                    REQUIRE(host.applied());
                    REQUIRE(address.applied());
                    REQUIRE(service.applied());
                    REQUIRE(inherited_mode.applied());

                    auto const destination = std::string{"db.remote.invalid"};
                    auto const bases = std::array{std::string{"postgresql"} + "://" + destination + "/",
                                                  std::string{"host"} + "=" + destination};
                    auto const separators = std::array<std::string, 2>{"?", " "};
                    for (auto i = std::size_t{0}; i < bases.size(); ++i)
                    {
                        INFO("connection format index: " << i);
                        auto const mode_prefix = bases[i] + separators[i] + "sslmode" + "=";
                        auto const control =
                            merovingian::database::validate_postgresql_conninfo(mode_prefix + "verify-full").allowed;
                        REQUIRE(control);
                        auto const missing = merovingian::database::validate_postgresql_conninfo(bases[i]).allowed;
                        CHECK_FALSE(missing);
                        auto const empty = merovingian::database::validate_postgresql_conninfo(mode_prefix).allowed;
                        CHECK_FALSE(empty);
                        for (auto const weaker :
                             std::array<std::string_view, 5>{"disable", "allow", "prefer", "require", "verify-ca"})
                        {
                            auto const allowed =
                                merovingian::database::validate_postgresql_conninfo(mode_prefix + std::string{weaker})
                                    .allowed;
                            CHECK_FALSE(allowed);
                        }
                    }
                    for (auto const destination_local :
                         std::array<std::string_view, 4>{"localhost", "127.0.0.1", "::1", "/run/postgresql"})
                    {
                        auto const local = merovingian::database::validate_postgresql_conninfo(
                                               std::string{"host"} + "=" + std::string{destination_local})
                                               .allowed;
                        CHECK(local);
                    }
                }
                for (auto i = std::size_t{0}; i < names.size(); ++i)
                {
                    auto const restored = environment_value(names[i]) == before[i];
                    CHECK(restored);
                }
            }
        }
    }
}

SCENARIO("Remote PostgreSQL requires authenticated TLS across every destination", "[database][db8]")
{
    GIVEN("libpq URI and key value connection options")
    {
        WHEN("the policy validates every host and address")
        {
            THEN("missing weaker and bypassed TLS are rejected")
            {
                for (auto const conninfo : std::array{
                    "host=db.example.org dbname=matrix", "host=db.example.org sslmode=prefer", "host=db.example.org sslmode=require",
                    "host=localhost,db.example.org", "host=localhost hostaddr=203.0.113.5", "hostaddr=127.0.0.1,203.0.113.5",
                    "postgresql://localhost,db.example.org/matrix", "postgresql://localhost/matrix?hostaddr=203.0.113.5",
                    "postgresql:///matrix?host=db.example.org", "host=db.example.org sslmode=verify-full sslmode=disable",
                    "host=localhost service=external", "host=localhost unknown_option=x", "host='unterminated"})
                {
                    auto const allowed = merovingian::database::validate_postgresql_conninfo(conninfo).allowed;
                    REQUIRE_FALSE(allowed);
                }
                for (auto const conninfo : std::array{
                    "host=db.example.org sslmode=verify-full", "host=127.0.0.1 sslmode=disable", "host=::1 sslmode=disable",
                    "host=/var/run/postgresql sslmode=disable", "host=localhost,127.0.0.2 sslmode=disable",
                    "postgresql://db.example.org/matrix?sslmode=verify-full", "host=localhost hostaddr=127.0.0.1"})
                {
                    auto const allowed = merovingian::database::validate_postgresql_conninfo(conninfo).allowed;
                    REQUIRE(allowed);
                }
            }
        }
    }
}
SCENARIO("PostgreSQL diagnostics never include connection options", "[database][db9]")
{
    GIVEN("spaced quoted escaped and URI credential forms")
    {
        // Construct markers at runtime; assertions only print booleans, never credentials.
        auto const marker = std::string(17, 'q') + " " + std::string(19, 'z');
        auto const samples = std::array<std::string, 4>{
            "host=localhost password = '" + marker + "'", "host=localhost password='" + marker + "'",
            "postgresql://user:" + std::string(17, 'q') + "%20" + std::string(19, 'z') + "@localhost/db",
            "host=localhost options='" + marker + "' password='unfinished"};
        WHEN("diagnostic identities and rejected-open errors are produced")
        {
            THEN("none reproduces either marker or the original connection options")
            {
                for (auto const& conninfo : samples)
                {
                    auto const identity = merovingian::database::redact_postgresql_conninfo(conninfo);
                    auto const safe = identity.find(std::string(17, 'q')) == std::string::npos && identity.find(std::string(19, 'z')) == std::string::npos && identity.find("host=") == std::string::npos;
                    REQUIRE(safe);
                }
                auto const opened = merovingian::database::open_postgresql_connection("host=localhost options='" + marker + "' password='unfinished");
                REQUIRE_FALSE(opened.ok);
                auto const safe = opened.reason.find(std::string(17, 'q')) == std::string::npos && opened.reason.find(std::string(19, 'z')) == std::string::npos;
                REQUIRE(safe);
            }
        }
    }
}

// The project's minimum is TLS 1.3 on every connection (ADR-0880), above CASA 4.1.1's TLS 1.2. A connection string
// may repeat the floor, but never lower it, on a remote or a local destination alike. A keyword given with an empty
// value is a setting too, and is refused like any other value that is not TLSv1.3.
SCENARIO("PostgreSQL connection options that lower the TLS 1.3 floor are refused", "[database][tls][casa]")
{
    GIVEN("remote and local destinations that set ssl_min_protocol_version or ssl_max_protocol_version")
    {
        auto const destinations = std::array{"host=db.example.org sslmode=verify-full", "host=/var/run/postgresql"};

        WHEN("the policy validates them")
        {
            THEN("any floor or ceiling other than TLS 1.3, empty included, is refused, and TLS 1.3 itself is admitted")
            {
                for (auto const* const destination : destinations)
                {
                    auto const base = std::string{destination};
                    for (auto const* const lower :
                         std::array{"TLSv1", "TLSv1.1", "TLSv1.2", "tlsv1.2", "SSLv3", "TLSv1.4", "", "''"})
                    {
                        auto const floor = validate_postgresql_conninfo_with(base, "ssl_min_protocol_version", lower);
                        auto const ceiling = validate_postgresql_conninfo_with(base, "ssl_max_protocol_version", lower);
                        REQUIRE_FALSE(floor);
                        REQUIRE_FALSE(ceiling);
                    }
                    for (auto const* const same : std::array{"TLSv1.3", "tlsv1.3"})
                    {
                        auto const floor = validate_postgresql_conninfo_with(base, "ssl_min_protocol_version", same);
                        auto const ceiling = validate_postgresql_conninfo_with(base, "ssl_max_protocol_version", same);
                        REQUIRE(floor);
                        REQUIRE(ceiling);
                    }
                }
                auto const uri = merovingian::database::validate_postgresql_conninfo(
                    "postgresql://db.example.org/matrix?sslmode=verify-full&ssl_min_protocol_version=TLSv1.2");
                REQUIRE_FALSE(uri.allowed);
                auto const empty_uri = merovingian::database::validate_postgresql_conninfo(
                    "postgresql://db.example.org/matrix?sslmode=verify-full&ssl_max_protocol_version=");
                REQUIRE_FALSE(empty_uri.allowed);
            }
        }
    }
}

SCENARIO("Every PostgreSQL connection is opened with ssl_min_protocol_version TLSv1.3", "[database][tls][casa]")
{
    GIVEN("remote, local, URI and floor-repeating connection strings")
    {
        auto const conninfos = std::array{
            "host=db.example.org sslmode=verify-full dbname=matrix", "host=/var/run/postgresql dbname=matrix",
            "postgresql://db.example.org/matrix?sslmode=verify-full",
            "host=db.example.org sslmode=verify-full ssl_min_protocol_version=TLSv1.3 gssencmode=prefer"};

        WHEN("the parameters handed to libpq are built")
        {
            THEN("each carries the TLS 1.3 floor and gssencmode=disable exactly once, and keeps the given options")
            {
                for (auto const* const conninfo : conninfos)
                {
                    auto const parameters = merovingian::database::postgresql_connection_parameters(conninfo);
                    // Reached through a guarded expression: clang-tidy does not take a REQUIRE as a check.
                    auto const* const list = parameters.has_value() ? &*parameters : nullptr;
                    REQUIRE(list != nullptr);
                    auto floors = std::vector<std::string>{};
                    auto gss = std::vector<std::string>{};
                    auto has_host = false;
                    for (auto const& [keyword, value] : *list)
                    {
                        if (keyword == "ssl_min_protocol_version")
                        {
                            floors.push_back(value);
                        }
                        if (keyword == "gssencmode")
                        {
                            gss.push_back(value);
                        }
                        has_host = has_host || keyword == "host";
                    }
                    REQUIRE(floors == std::vector<std::string>{"TLSv1.3"});
                    REQUIRE(gss == std::vector<std::string>{"disable"});
                    REQUIRE(has_host);
                }
            }
        }

        WHEN("the environment asks libpq for a lower floor")
        {
            auto const lowered = ScopedEnvironmentVariable{"PGSSLMINPROTOCOLVERSION", std::string{"TLSv1.2"}};
            REQUIRE(lowered.applied());
            auto const parameters =
                merovingian::database::postgresql_connection_parameters("host=db.example.org sslmode=verify-full");

            THEN("the explicit TLS 1.3 floor is still passed, so it overrides the environment")
            {
                auto const* const list = parameters.has_value() ? &*parameters : nullptr;
                REQUIRE(list != nullptr);
                auto found = false;
                for (auto const& [keyword, value] : *list)
                {
                    found = found || (keyword == "ssl_min_protocol_version" && value == "TLSv1.3");
                }
                REQUIRE(found);
            }
        }

        WHEN("the options do not parse")
        {
            auto const parameters = merovingian::database::postgresql_connection_parameters("host='unterminated");

            THEN("no parameters are built")
            {
                REQUIRE_FALSE(parameters.has_value());
            }
        }
    }
}
