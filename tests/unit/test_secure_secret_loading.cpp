// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/ConsoleLogCapture.hpp"
#include "../support/JoiningThreads.hpp"
#include "../support/ModuleLogLevel.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/observability/LogLevel.hpp"
#include "merovingian/platform/FileMetadataSupport.hpp"

#include <catch2/catch_test_macros.hpp>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace
{
class SecretScratch final
{
public:
    SecretScratch()
    {
        auto pattern = (std::filesystem::temp_directory_path() / "merov-secret-boundary-XXXXXX").string();
        auto const* created = ::mkdtemp(pattern.data());
        if (created == nullptr)
        {
            throw std::runtime_error{"temporary directory unavailable"};
        }
        path = created;
    }
    ~SecretScratch() noexcept
    {
        auto error = std::error_code{};
        std::filesystem::remove_all(path, error);
    }
    std::filesystem::path path;
};

auto write_fixture(std::filesystem::path const& path, std::string_view bytes) -> void
{
    auto stream = std::ofstream{path, std::ios::binary};
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.close();
    REQUIRE(::chmod(path.c_str(), 0400) == 0);
}

[[nodiscard]] auto source(std::string_view relative) -> std::string
{
    auto stream = std::ifstream{std::filesystem::path{MEROVINGIAN_TEST_SOURCE_ROOT} / relative};
    REQUIRE(stream.good());
    return {std::istreambuf_iterator<char>{stream}, std::istreambuf_iterator<char>{}};
}
} // namespace

SCENARIO("PostgreSQL bootstrap refuses unchecked secret paths before parsing", "[platform][iso7-loaders]")
{
    GIVEN("a URI file whose contents are deliberately not connection options")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "connection.uri";
        write_fixture(file, "not-connection-options\n");
        auto const link = scratch.path / "alias.uri";
        std::filesystem::create_symlink(file, link);
        WHEN("bootstrap receives a symlink or unsafe file permissions")
        {
            THEN("each is rejected at the file boundary before the database parser")
            {
                for (auto const mode : std::array<mode_t, 3>{0400, 0600, 0440})
                {
                    REQUIRE(::chmod(file.c_str(), mode) == 0);
                    auto database = merovingian::config::DatabaseConfig{};
                    database.uri_file = (mode == 0400 ? link : file).string();
                    auto const config = merovingian::config::Config{merovingian::config::ServerConfig{},
                                                                    merovingian::config::ListenersConfig{},
                                                                    database,
                                                                    merovingian::config::SecurityConfig{},
                                                                    merovingian::config::ClientRateLimitsConfig{},
                                                                    merovingian::config::LogModulesConfig{}};
                    auto const opened = merovingian::homeserver::bootstrap_local_database(config, {});
                    CHECK_FALSE(opened.opened);
                    CHECK_FALSE(opened.schema_validated);
                }
            }
        }
    }
}

SCENARIO("Secret reads remain bound to the validated descriptor after path replacement", "[platform][iso7-descriptor]")
{
    GIVEN("a secure open descriptor and a replacement at the same pathname")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "secret";
        write_fixture(file, std::string(32, 'a'));
        auto descriptor = merovingian::platform::open_secure_secret_file(file.string());
        REQUIRE(descriptor.has_value());
        std::filesystem::rename(file, scratch.path / "original");
        write_fixture(file, std::string(32, 'b'));
        WHEN("the validated descriptor is read")
        {
            // The GIVEN has already required the descriptor; the guard is for clang-tidy, which does not see REQUIRE
            // as one. An empty result still fails the THEN.
            auto const loaded =
                descriptor.has_value()
                    ? merovingian::platform::read_secure_secret_file(*descriptor, "test.secret_file", file.string(), 32)
                    : std::optional<merovingian::core::SecretBuffer>{};
            THEN("the original object is read rather than the replaceable pathname")
            {
                REQUIRE(loaded.has_value());
                auto const original = loaded->bytes().size() == 32 && loaded->bytes().front() == 'a';
                REQUIRE(original);
                REQUIRE(loaded->is_locked());
            }
        }
    }
}

SCENARIO("Secret reads reject special files oversized inputs and embedded NUL paths", "[platform][iso7-descriptor]")
{
    GIVEN("nonregular oversized empty and malformed inputs")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "secret";
        auto const fifo = scratch.path / "pipe";
        REQUIRE(::mkfifo(fifo.c_str(), 0400) == 0);
        WHEN("the bounded descriptor reader opens them")
        {
            THEN("every invalid input fails without blocking or truncation")
            {
                CHECK_FALSE(
                    merovingian::platform::read_secure_secret_file("test.secret_file", fifo.string(), 32).has_value());
                CHECK_FALSE(
                    merovingian::platform::read_secure_secret_file("test.secret_file", scratch.path.string(), 32)
                        .has_value());
                write_fixture(file, std::string(33, 'a'));
                CHECK_FALSE(
                    merovingian::platform::read_secure_secret_file("test.secret_file", file.string(), 32).has_value());
                CHECK_FALSE(merovingian::platform::read_secure_secret_file(
                                "test.secret_file", file.string() + std::string{"\0suffix", 7}, 32)
                                .has_value());
                std::filesystem::remove(file);
                write_fixture(file, "");
                CHECK_FALSE(
                    merovingian::platform::read_secure_secret_file("test.secret_file", file.string(), 32).has_value());
            }
        }
    }
}

SCENARIO("All text secret loaders use the descriptor-bound locked reader", "[platform][iso7-loaders][ops6]")
{
    GIVEN("main and worker startup secret loaders")
    {
        WHEN("the production loader bodies are inspected")
        {
            THEN("they share the bounded validated reader without file stream plaintext buffers")
            {
                for (auto const& entry : std::array{
                         std::pair{"src/homeserver/HomeserverRuntime.cpp", "auto read_database_uri_file("       },
                         std::pair{"src/main.cpp",                         "auto read_bootstrap_admin_password("}
                })
                {
                    auto const text = source(entry.first);
                    auto const start = text.find(entry.second);
                    REQUIRE(start != std::string::npos);
                    auto const end = text.find("\n}", start);
                    auto const body = text.substr(start, end - start);
                    CHECK(body.find("read_secure_secret_line(") != std::string::npos);
                    CHECK(body.find("std::ifstream") == std::string::npos);
                }
                // CASA 6.7.1, ADR-0888: a registration file holds the as_token and hs_token.
                auto const registration = source("src/appservice/Registration.cpp");
                auto const registration_start = registration.find("auto load_registration_file(");
                REQUIRE(registration_start != std::string::npos);
                auto const registration_body = registration.substr(
                    registration_start, registration.find("\n}", registration_start) - registration_start);
                CHECK(registration_body.find("read_secure_secret_file(") != std::string::npos);
                CHECK(registration_body.find("std::ifstream") == std::string::npos);
                auto const main = source("src/main.cpp");
                CHECK(
                    main.find(
                        "auto read_bootstrap_admin_password(std::string const& path) -> std::optional<std::string>") ==
                    std::string::npos);
            }
        }
    }
}

namespace
{
// Counts the lines of `text` that hold every one of `parts`.
[[nodiscard]] auto count_lines_with(std::string const& text, std::vector<std::string> const& parts) -> std::size_t
{
    auto count = std::size_t{0U};
    auto start = std::size_t{0U};
    while (start < text.size())
    {
        auto end = text.find('\n', start);
        if (end == std::string::npos)
        {
            end = text.size();
        }
        auto const line = std::string_view{text}.substr(start, end - start);
        auto has_all = true;
        for (auto const& part : parts)
        {
            has_all = has_all && line.find(part) != std::string_view::npos;
        }
        count += has_all ? 1U : 0U;
        start = end + 1U;
    }
    return count;
}
} // namespace

// CASA 6.7.1 (ASVS 6.4.1), ADR-0888: every read of a secret file is logged by the configuration key that names it and
// its path, never its content: at info the first time and whenever the file changed, at debug when it is unchanged.
SCENARIO("Secret file reads are logged by name and path, at info when new or changed and debug when unchanged",
         "[platform][secret_files][logging]")
{
    GIVEN("a mode-0400 secret file and the console log captured at debug")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "api-secret";
        write_fixture(file, "first-secret-value-0123456789abcdef\n");
        auto const module_level =
            merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
        auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};
        auto const name_field = std::string{"name=test.logged_secret_file"};
        auto const path_field = "path=" + file.string();

        WHEN("it is read twice, replaced with new content, and read again")
        {
            auto const first =
                merovingian::platform::read_secure_secret_line("test.logged_secret_file", file.string(), 64);
            auto const second =
                merovingian::platform::read_secure_secret_file("test.logged_secret_file", file.string(), 64);
            std::filesystem::remove(file);
            write_fixture(file, "second-secret-value-0123456789abcdef\n");
            auto const third =
                merovingian::platform::read_secure_secret_file("test.logged_secret_file", file.string(), 64);

            THEN("two info lines (new, changed) and one debug line (unchanged) name it, and no content is logged")
            {
                REQUIRE(first.has_value());
                REQUIRE(second.has_value());
                REQUIRE(third.has_value());
                auto const text = capture.text();
                CHECK(count_lines_with(text, {"<INFO>", "secret_files:", "event=secret_file.loaded", name_field,
                                              path_field, "change=new"}) == 1U);
                CHECK(count_lines_with(text, {"<INFO>", "event=secret_file.loaded", name_field, path_field,
                                              "change=changed"}) == 1U);
                CHECK(count_lines_with(text, {"<DEBUG>", "event=secret_file.loaded", name_field, path_field,
                                              "change=unchanged"}) == 1U);
                CHECK(count_lines_with(text, {"event=secret_file.loaded", name_field}) == 3U);
                CHECK(text.find("secret-value") == std::string::npos);
            }
        }
    }
}

SCENARIO("One secret file read under two configuration keys logs a new load for each key",
         "[platform][secret_files][logging]")
{
    GIVEN("a mode-0400 secret file that two settings name, as two listeners may share one TLS key")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "shared-secret";
        write_fixture(file, "shared-secret-value-0123456789abcdef\n");
        auto const module_level =
            merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
        auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};
        auto const path_field = "path=" + file.string();

        WHEN("it is read under the first key and then under the second")
        {
            auto const first =
                merovingian::platform::read_secure_secret_file("test.first_shared_key", file.string(), 64);
            auto const second =
                merovingian::platform::read_secure_secret_file("test.second_shared_key", file.string(), 64);

            THEN("each key's first read logs an info line with change=new, so a monitor keyed by name sees both")
            {
                REQUIRE(first.has_value());
                REQUIRE(second.has_value());
                auto const text = capture.text();
                CHECK(count_lines_with(text, {"<INFO>", "event=secret_file.loaded", "name=test.first_shared_key",
                                              path_field, "change=new"}) == 1U);
                CHECK(count_lines_with(text, {"<INFO>", "event=secret_file.loaded", "name=test.second_shared_key",
                                              path_field, "change=new"}) == 1U);
                CHECK(count_lines_with(text, {"change=unchanged"}) == 0U);
            }
        }
    }
}

SCENARIO("Past 256 remembered secret files the oldest is forgotten and its next read logs a new load",
         "[platform][secret_files][logging]")
{
    GIVEN("one secret file read once, then 256 other secret files read once each")
    {
        auto scratch = SecretScratch{};
        auto const first = scratch.path / "first-secret";
        write_fixture(first, "first-remembered-secret-value\n");
        auto const module_level =
            merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
        auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};
        auto const first_read =
            merovingian::platform::read_secure_secret_file("test.evicted_secret_file", first.string(), 64);
        auto others_read = std::size_t{0U};
        for (auto index = 0; index < 256; ++index)
        {
            auto const other = scratch.path / ("other-secret-" + std::to_string(index));
            write_fixture(other, "other-remembered-secret-value\n");
            auto const other_secret =
                merovingian::platform::read_secure_secret_file("test.filler_secret_file", other.string(), 64);
            if (other_secret.has_value())
            {
                ++others_read;
            }
        }

        WHEN("the first file is read again, unchanged")
        {
            auto const again =
                merovingian::platform::read_secure_secret_file("test.evicted_secret_file", first.string(), 64);

            THEN("it was forgotten, so the read logs a new load at info again, not an unchanged one at debug")
            {
                REQUIRE(first_read.has_value());
                REQUIRE(others_read == 256U);
                REQUIRE(again.has_value());
                auto const text = capture.text();
                auto const name_field = std::string{"name=test.evicted_secret_file"};
                CHECK(count_lines_with(text, {"<INFO>", "event=secret_file.loaded", name_field, "change=new"}) == 2U);
                CHECK(count_lines_with(text, {"event=secret_file.loaded", name_field, "change=unchanged"}) == 0U);
            }
        }
    }
}

SCENARIO("The descriptor reader refuses a descriptor that does not name an owner-read-only regular file",
         "[platform][secret_files][iso7-descriptor]")
{
    // open_secure_secret_file refuses these before the read, so only a descriptor opened elsewhere reaches the
    // reader's own checks. They must hold on their own.
    auto scratch = SecretScratch{};
    auto const module_level =
        merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
    auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};
    auto const read_descriptor = [](merovingian::core::FileDescriptor const& descriptor, std::string const& path) {
        return merovingian::platform::read_secure_secret_file(descriptor, "test.refused_descriptor", path, 64);
    };

    GIVEN("a descriptor that is not open")
    {
        auto const descriptor = merovingian::core::FileDescriptor{};

        WHEN("it is read")
        {
            auto const loaded = read_descriptor(descriptor, "unopened");

            THEN("the read fails")
            {
                CHECK_FALSE(loaded.has_value());
            }
        }
    }

    GIVEN("a descriptor of a directory")
    {
        auto const descriptor =
            merovingian::core::FileDescriptor{::open(scratch.path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        REQUIRE(descriptor.valid());

        WHEN("it is read")
        {
            auto const loaded = read_descriptor(descriptor, scratch.path.string());

            THEN("the read fails because it is not a regular file")
            {
                CHECK_FALSE(loaded.has_value());
            }
        }
    }

    GIVEN("a descriptor of a world-readable file")
    {
        auto const file = scratch.path / "world-readable";
        write_fixture(file, "world-readable-secret-value\n");
        REQUIRE(::chmod(file.c_str(), 0644) == 0);
        auto const descriptor = merovingian::core::FileDescriptor{::open(file.c_str(), O_RDONLY | O_CLOEXEC)};
        REQUIRE(descriptor.valid());

        WHEN("it is read")
        {
            auto const loaded = read_descriptor(descriptor, file.string());

            THEN("the read fails because the mode is not 0400")
            {
                CHECK_FALSE(loaded.has_value());
            }
        }
    }

    GIVEN("a descriptor of a file its owner can write")
    {
        auto const file = scratch.path / "owner-writable";
        write_fixture(file, "owner-writable-secret-value\n");
        REQUIRE(::chmod(file.c_str(), 0600) == 0);
        auto const descriptor = merovingian::core::FileDescriptor{::open(file.c_str(), O_RDONLY | O_CLOEXEC)};
        REQUIRE(descriptor.valid());

        WHEN("it is read")
        {
            auto const loaded = read_descriptor(descriptor, file.string());

            THEN("the read fails because the mode is not 0400")
            {
                CHECK_FALSE(loaded.has_value());
            }
        }
    }

    // Whichever case ran, a refused descriptor logs no load.
    CHECK(count_lines_with(capture.text(), {"event=secret_file.loaded", "name=test.refused_descriptor"}) == 0U);
}

SCENARIO("A refused secret file read is not logged as a load", "[platform][secret_files][logging]")
{
    GIVEN("a group-readable secret file and the console log captured at debug")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "refused-secret";
        write_fixture(file, "refused-secret-value\n");
        REQUIRE(::chmod(file.c_str(), 0440) == 0);
        auto const module_level =
            merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
        auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};

        WHEN("it is read")
        {
            auto const loaded =
                merovingian::platform::read_secure_secret_file("test.refused_secret_file", file.string(), 64);

            THEN("the read fails and no load is logged for it")
            {
                CHECK_FALSE(loaded.has_value());
                CHECK(count_lines_with(capture.text(), {"event=secret_file.loaded", "name=test.refused_secret_file"}) ==
                      0U);
            }
        }
    }
}

SCENARIO("Concurrent first reads of one secret file log exactly one new load", "[platform][secret_files][logging]")
{
    GIVEN("a mode-0400 secret file, eight threads held at a barrier and the console log captured at debug")
    {
        auto scratch = SecretScratch{};
        auto const file = scratch.path / "shared-secret";
        write_fixture(file, "shared-secret-value-0123456789abcdef");
        auto const module_level =
            merovingian::tests::ModuleLogLevel{"secret_files", merovingian::observability::LogLevel::debug};
        auto const capture = merovingian::tests::ConsoleLogCapture{merovingian::observability::LogLevel::debug};
        constexpr auto thread_count = std::size_t{8U};
        auto ready = std::atomic<std::size_t>{0U};
        auto go = std::atomic<bool>{false};
        auto loaded = std::atomic<std::size_t>{0U};

        WHEN("every thread reads it at once")
        {
            {
                auto threads = merovingian::tests::JoiningThreads{};
                for (auto index = std::size_t{0U}; index < thread_count; ++index)
                {
                    threads.emplace_back([&] {
                        ready.fetch_add(1U);
                        while (!go.load())
                        {
                            std::this_thread::yield();
                        }
                        if (merovingian::platform::read_secure_secret_file("test.shared_secret_file", file.string(), 64)
                                .has_value())
                        {
                            loaded.fetch_add(1U);
                        }
                    });
                }
                while (ready.load() < thread_count)
                {
                    std::this_thread::yield();
                }
                go.store(true);
            }

            THEN("every read succeeds, one is logged as new and the rest as unchanged")
            {
                CHECK(loaded.load() == thread_count);
                auto const text = capture.text();
                CHECK(count_lines_with(
                          text, {"event=secret_file.loaded", "name=test.shared_secret_file", "change=new"}) == 1U);
                CHECK(count_lines_with(text, {"event=secret_file.loaded", "name=test.shared_secret_file",
                                              "change=unchanged"}) == thread_count - 1U);
            }
        }
    }
}
