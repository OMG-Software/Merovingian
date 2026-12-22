// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Integration test: secret-file metadata checks at startup.
//
// `validate_existing_secret_files` in src/main.cpp inspects every configured
// secret file for owner-only non-executable regular-file permissions before the
// server opens it. Application-service registration files hold the as_token and
// hs_token, so they are secret files too (CASA 6.7.1, ADR-0888). This test
// spawns the real merovingian-server binary with --check-config against temp
// files with known permissions, so it exercises the real kernel metadata path
// (TOCTOU-safe `lstat`) rather than a mock.

#include "../support/TempDirectory.hpp"
#include "merovingian/appservice/Registration.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MEROVINGIAN_TEST_SERVER_BINARY
#define MEROVINGIAN_TEST_SERVER_BINARY ""
#endif

// environ is a POSIX global; declare it for posix_spawn envp building.
extern char** environ; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

namespace
{

[[nodiscard]] auto server_binary() -> std::string_view
{
    return MEROVINGIAN_TEST_SERVER_BINARY;
}

// RAII temp directory removed on destruction.
struct TempDir final
{
    std::filesystem::path path;

    explicit TempDir()
    {
        auto rng = std::mt19937{std::random_device{}()};
        auto dist = std::uniform_int_distribution<std::uint64_t>{};
        auto const base = merovingian::tests::temporary_directory();
        while (true)
        {
            auto candidate = base / ("merv-secret-files-" + std::to_string(dist(rng)));
            if (!std::filesystem::exists(candidate))
            {
                std::filesystem::create_directories(candidate);
                path = std::move(candidate);
                return;
            }
        }
    }

    ~TempDir() noexcept
    {
        try
        {
            std::filesystem::remove_all(path);
        }
        catch (...)
        {
        }
    }

    TempDir(TempDir const&) = delete;
    auto operator=(TempDir const&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
};

auto write_master_key_file(std::filesystem::path const& path) -> void
{
    auto output = std::ofstream{path, std::ios::binary};
    auto constexpr key_bytes = std::size_t{32U};
    auto key = std::array<std::uint8_t, key_bytes>{};
    for (auto i = std::size_t{0U}; i < key_bytes; ++i)
    {
        key[i] = static_cast<std::uint8_t>(i);
    }
    output.write(reinterpret_cast<char const*>(key.data()), static_cast<std::streamsize>(key.size()));
}

auto write_minimal_config(std::filesystem::path const& config_path, std::filesystem::path const& db_path,
                          std::string_view master_key_path) -> void
{
    auto f = std::ofstream{config_path};
    f << "server.name=localhost.test\n"
      << "server.public_baseurl=https://localhost.test\n"
      << "listeners.client.bind=127.0.0.1:8008\n"
      << "listeners.client.tls=false\n"
      << "listeners.federation.bind=127.0.0.1:8009\n"
      << "listeners.federation.tls=false\n"
      << "database.backend=sqlite\n"
      << "database.sqlite_path=" << db_path.string() << "\n"
      << "security.secrets.master_key_file=" << master_key_path << "\n";
    // The config file itself must pass is_secure_config_file (no group/other write).
    ::chmod(config_path.c_str(), 0644); // NOLINT(google-runtime-int)
}

auto write_registration_file(std::filesystem::path const& path) -> void
{
    auto output = std::ofstream{path, std::ios::binary};
    output << "id: secret-file-bridge\n"
              "as_token: as-token-secret-file-bridge\n"
              "hs_token: hs-token-secret-file-bridge\n"
              "url: null\n"
              "sender_localpart: _secret_file_bot\n"
              "namespaces:\n"
              "  users: []\n"
              "  rooms: []\n"
              "  aliases: []\n";
}

// A registration file padded with YAML comment lines to exactly `size` bytes.
auto write_registration_file_of_size(std::filesystem::path const& path, std::size_t const size) -> void
{
    write_registration_file(path);
    auto const written = static_cast<std::size_t>(std::filesystem::file_size(path));
    auto output = std::ofstream{path, std::ios::binary | std::ios::app};
    auto remaining = size - written;
    while (remaining > 0U)
    {
        // Each padding line is "#xxx...\n", at most 64 bytes; a 1-byte remainder is a bare newline.
        auto const line_length = remaining < 64U ? remaining : std::size_t{64U};
        if (line_length == 1U)
        {
            output << '\n';
        }
        else
        {
            output << '#' << std::string(line_length - 2U, 'x') << '\n';
        }
        remaining -= line_length;
    }
}

// A minimal configuration with a secure master key and one appservice registration file.
auto write_config_with_registration(std::filesystem::path const& directory,
                                    std::string_view registration_path) -> std::filesystem::path
{
    auto const master_key_path = directory / "master.key";
    write_master_key_file(master_key_path);
    ::chmod(master_key_path.c_str(), 0400); // NOLINT(google-runtime-int)
    auto const config_path = directory / "registration.conf";
    write_minimal_config(config_path, directory / "registration.sqlite3", master_key_path.string());
    auto output = std::ofstream{config_path, std::ios::app};
    output << "appservice.registration_files=" << registration_path << "\n";
    return config_path;
}

// Spawn the server binary with --check-config and return its exit status, or
// -1 if the process could not be spawned or did not exit cleanly.
[[nodiscard]] auto run_check_config(std::string_view binary, std::filesystem::path const& config_path) -> int
{
    auto config_str = config_path.string();
    // argv must be char* (not const char*) per POSIX — spawn treats argv as read-only.
    char* argv[] = {const_cast<char*>(binary.data()), const_cast<char*>("--check-config"),
                    const_cast<char*>(config_str.c_str()), nullptr};

    auto env_ptrs = std::vector<char*>{};
    for (auto** p = environ; *p != nullptr; ++p)
    {
        env_ptrs.push_back(*p);
    }
    env_ptrs.push_back(nullptr);

    auto pid = pid_t{};
    auto const rc = ::posix_spawn(&pid, binary.data(), nullptr, nullptr, argv, env_ptrs.data());
    if (rc != 0)
    {
        return -1;
    }

    auto status = int{};
    auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline)
    {
        auto const wr = ::waitpid(pid, &status, WNOHANG);
        if (wr > 0)
        {
            if (WIFEXITED(status))
            {
                return WEXITSTATUS(status);
            }
            return -1;
        }
        if (wr < 0)
        {
            return -1;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }

    ::kill(pid, SIGKILL);                     // NOLINT(cppcoreguidelines-pro-type-vararg)
    std::ignore = ::waitpid(pid, &status, 0); // reap the killed child
    return -1;
}

} // namespace

SCENARIO("Master key file with group-readable permissions is rejected", "[secret_files][security][integration]")
{
    GIVEN("a master key file readable by group and a minimal configuration")
    {
        auto const tmp = TempDir{};
        auto const master_key_path = tmp.path / "group-readable.key";
        auto const config_path = tmp.path / "group-readable.conf";
        auto const db_path = tmp.path / "group-readable.sqlite3";
        write_master_key_file(master_key_path);
        ::chmod(master_key_path.c_str(), 0640); // NOLINT(google-runtime-int)
        write_minimal_config(config_path, db_path, master_key_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the secret file is not owner-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Master key file with other-readable permissions is rejected", "[secret_files][security][integration]")
{
    GIVEN("a master key file readable by others and a minimal configuration")
    {
        auto const tmp = TempDir{};
        auto const master_key_path = tmp.path / "other-readable.key";
        auto const config_path = tmp.path / "other-readable.conf";
        auto const db_path = tmp.path / "other-readable.sqlite3";
        write_master_key_file(master_key_path);
        ::chmod(master_key_path.c_str(), 0644); // NOLINT(google-runtime-int)
        write_minimal_config(config_path, db_path, master_key_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the secret file is not owner-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Master key file writable by owner is rejected", "[secret_files][security][integration]")
{
    GIVEN("a master key file that is owner-readable and owner-writable")
    {
        auto const tmp = TempDir{};
        auto const master_key_path = tmp.path / "owner-writable.key";
        auto const config_path = tmp.path / "owner-writable.conf";
        auto const db_path = tmp.path / "owner-writable.sqlite3";
        write_master_key_file(master_key_path);
        ::chmod(master_key_path.c_str(), 0600); // NOLINT(google-runtime-int)
        write_minimal_config(config_path, db_path, master_key_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the secret file must be read-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Symlinked master key file is rejected", "[secret_files][security][integration]")
{
    GIVEN("a master key file reached through a symlink")
    {
        auto const tmp = TempDir{};
        auto const real_key_path = tmp.path / "real.key";
        auto const symlink_key_path = tmp.path / "symlink.key";
        auto const config_path = tmp.path / "symlink.conf";
        auto const db_path = tmp.path / "symlink.sqlite3";
        write_master_key_file(real_key_path);
        ::chmod(real_key_path.c_str(), 0400); // NOLINT(google-runtime-int)
        std::filesystem::create_symlink(real_key_path.filename(), symlink_key_path);
        write_minimal_config(config_path, db_path, symlink_key_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because secret files must be regular files")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Owner-only read-only master key file is accepted", "[secret_files][security][integration]")
{
    GIVEN("a master key file with owner-read-only permissions and a minimal configuration")
    {
        auto const tmp = TempDir{};
        auto const master_key_path = tmp.path / "secure.key";
        auto const config_path = tmp.path / "secure.conf";
        auto const db_path = tmp.path / "secure.sqlite3";
        write_master_key_file(master_key_path);
        ::chmod(master_key_path.c_str(), 0400); // NOLINT(google-runtime-int)
        write_minimal_config(config_path, db_path, master_key_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation passes")
            {
                REQUIRE(exit_code == 0);
            }
        }
    }
}

SCENARIO("Appservice registration file with group-readable permissions is rejected",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a registration file holding an as_token and hs_token, readable by its group")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "group-readable.yaml";
        write_registration_file(registration_path);
        ::chmod(registration_path.c_str(), 0440); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the registration file is not owner-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Appservice registration file with world-readable permissions is rejected",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a registration file readable by everyone, as a plain copy leaves it")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "world-readable.yaml";
        write_registration_file(registration_path);
        ::chmod(registration_path.c_str(), 0644); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the registration file is not owner-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Appservice registration file writable by its owner is rejected",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a registration file with mode 0600")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "owner-writable.yaml";
        write_registration_file(registration_path);
        ::chmod(registration_path.c_str(), 0600); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because the registration file must be read-only")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Symlinked appservice registration file is rejected", "[secret_files][appservice][security][integration]")
{
    GIVEN("a mode-0400 registration file reached through a symlink")
    {
        auto const tmp = TempDir{};
        auto const real_path = tmp.path / "real.yaml";
        auto const symlink_path = tmp.path / "symlink.yaml";
        write_registration_file(real_path);
        ::chmod(real_path.c_str(), 0400); // NOLINT(google-runtime-int)
        std::filesystem::create_symlink(real_path.filename(), symlink_path);
        auto const config_path = write_config_with_registration(tmp.path, symlink_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails because a registration file must be a regular file")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("Owner-only read-only appservice registration file is accepted",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a registration file with mode 0400 owned by the server's user")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "secure.yaml";
        write_registration_file(registration_path);
        ::chmod(registration_path.c_str(), 0400); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation passes")
            {
                REQUIRE(exit_code == 0);
            }
        }
    }
}

SCENARIO("An empty appservice registration file is rejected", "[secret_files][appservice][security][integration]")
{
    GIVEN("an empty registration file with mode 0400")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "empty.yaml";
        {
            auto const output = std::ofstream{registration_path, std::ios::binary};
        }
        ::chmod(registration_path.c_str(), 0400); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails, so start never leaves that appservice out without stopping")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("An appservice registration file over the size bound is rejected",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a mode-0400 registration file one byte over 256 KiB")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "oversized.yaml";
        write_registration_file_of_size(registration_path, merovingian::appservice::max_registration_file_bytes + 1U);
        ::chmod(registration_path.c_str(), 0400); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation fails, so start never leaves that appservice out without stopping")
            {
                REQUIRE(exit_code == 79);
            }
        }
    }
}

SCENARIO("An appservice registration file exactly at the size bound is accepted",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a mode-0400 registration file of exactly 256 KiB")
    {
        auto const tmp = TempDir{};
        auto const registration_path = tmp.path / "at-bound.yaml";
        write_registration_file_of_size(registration_path, merovingian::appservice::max_registration_file_bytes);
        ::chmod(registration_path.c_str(), 0400); // NOLINT(google-runtime-int)
        auto const config_path = write_config_with_registration(tmp.path, registration_path.string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation passes")
            {
                REQUIRE(exit_code == 0);
            }
        }
    }
}

SCENARIO("A missing appservice registration file does not fail the configuration check",
         "[secret_files][appservice][security][integration]")
{
    GIVEN("a configuration naming a registration file that does not exist")
    {
        auto const tmp = TempDir{};
        auto const config_path = write_config_with_registration(tmp.path, (tmp.path / "absent.yaml").string());

        WHEN("the server checks the configuration")
        {
            auto const exit_code = run_check_config(server_binary(), config_path);

            THEN("config validation passes; at start the server drops that appservice with a warning, as before")
            {
                REQUIRE(exit_code == 0);
            }
        }
    }
}
