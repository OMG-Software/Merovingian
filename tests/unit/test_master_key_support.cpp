// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The test master key files (tests/support/MasterKey.hpp) are removed when the process that wrote them exits, and
// never by a child forked from it. Every secret file a test writes (tests/support/OwnerReadOnlyFile.hpp) is its owner's
// alone from the moment it exists.

#include "../support/MasterKey.hpp"
#include "../support/OwnerReadOnlyFile.hpp"
#include "../support/TempDirectory.hpp"
#include "../support/UmaskScope.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <system_error>
#include <tuple>

namespace
{

[[nodiscard]] auto written_scratch_file() -> std::filesystem::path
{
    auto const path = merovingian::tests::unique_temporary_path("merovingian-removed-by-owner", ".key");
    auto output = std::ofstream{path, std::ios::binary};
    output << "key";
    output.close();
    auto const written = output.good() && std::filesystem::exists(path);
    if (!written)
    {
        auto error = std::error_code{};
        std::ignore = std::filesystem::remove(path, error);
    }
    REQUIRE(written);
    return path;
}

[[nodiscard]] auto mode_of(std::filesystem::path const& path) -> unsigned
{
    struct stat status = {};
    return ::stat(path.c_str(), &status) == 0 ? static_cast<unsigned>(status.st_mode & 07777U) : 0U;
}

} // namespace

SCENARIO("A test master key file is removed when the process that wrote it exits, and only by that process",
         "[test-support][master-key]")
{
    GIVEN("a file held for removal by this process")
    {
        auto const path = written_scratch_file();
        auto files = std::optional<merovingian::tests::FilesRemovedByOwner>{};
        files.emplace(::getpid());
        files->add(path);

        WHEN("the holder is destroyed, as it is when the process exits")
        {
            files.reset();

            THEN("the file is gone")
            {
                auto const left = std::filesystem::exists(path);
                auto error = std::error_code{};
                std::ignore = std::filesystem::remove(path, error);
                REQUIRE_FALSE(left);
            }
        }
    }

    GIVEN("a file held for removal by another process, as a forked child holds its parent's files")
    {
        auto const path = written_scratch_file();
        auto files = std::optional<merovingian::tests::FilesRemovedByOwner>{};
        files.emplace(::getppid());
        files->add(path);

        WHEN("the holder is destroyed in this process")
        {
            files.reset();

            THEN("the file is left for the process that wrote it")
            {
                auto const kept = std::filesystem::exists(path);
                auto error = std::error_code{};
                std::ignore = std::filesystem::remove(path, error);
                REQUIRE(kept);
            }
        }
    }

    GIVEN("a process that needs a master key")
    {
        WHEN("it writes a master key file")
        {
            auto const path = std::filesystem::path{merovingian::tests::master_key_file()};

            THEN("the file is held for removal when this process exits")
            {
                REQUIRE(std::filesystem::exists(path));
                REQUIRE(merovingian::tests::master_key_files_removed_at_exit().holds(path));
            }
        }
    }
}

SCENARIO("A test secret file is its owner's alone before anything is written to it", "[test-support][owner-only]")
{
    GIVEN("a umask that leaves new files readable by every user")
    {
        auto const path = merovingian::tests::unique_temporary_path("merovingian-owner-only", ".key");
        auto files = merovingian::tests::FilesRemovedByOwner{::getpid()};
        files.add(path);
        auto const mask = merovingian::tests::UmaskScope{0022};

        WHEN("the file is created, before its contents are written")
        {
            merovingian::tests::create_owner_only_file(path);

            THEN("only its owner may open it, and it cannot be created again over the first")
            {
                REQUIRE(mode_of(path) == 0600U);
                REQUIRE_THROWS(merovingian::tests::write_owner_read_only_file(path, "secret"));
            }
        }

        WHEN("the file is written")
        {
            merovingian::tests::write_owner_read_only_file(path, "secret");

            THEN("it is read-only to its owner")
            {
                REQUIRE(mode_of(path) == 0400U);
                REQUIRE(std::filesystem::file_size(path) == 6U);
            }
        }
    }
}
