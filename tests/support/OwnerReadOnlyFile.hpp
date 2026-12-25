// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace merovingian::tests
{

// Sets mode 0400 on a file a test wrote, as the server requires of every secret file (an application-service
// registration file included, CASA 6.7.1). Throws if the mode cannot be set, so a test never runs against a file the
// server would refuse for a reason the test did not intend.
inline auto make_owner_read_only(std::filesystem::path const& path) -> void
{
    if (::chmod(path.c_str(), S_IRUSR) != 0)
    {
        throw std::runtime_error("failed to chmod " + path.string() + " to 0400: " + std::strerror(errno));
    }
}

// Creates an empty file at `path` that only its owner can open, whatever the umask, so nothing written to it is ever
// readable by another user. Throws if anything is already at `path`.
inline auto create_owner_only_file(std::filesystem::path const& path) -> void
{
    auto const descriptor =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (descriptor < 0)
    {
        throw std::runtime_error("failed to create " + path.string() + ": " + std::strerror(errno));
    }
    if (::close(descriptor) != 0)
    {
        throw std::runtime_error("failed to close " + path.string() + ": " + std::strerror(errno));
    }
}

// Writes `contents` to a new owner-only file at `path` and then sets mode 0400 on it, for a secret file a scenario
// hands to the server (a token file, a database URI file). Throws if the file cannot be written in full or its mode
// cannot be set, so a test never runs against another run's leftover file or a short one (ADR-0753).
inline auto write_owner_read_only_file(std::filesystem::path const& path, std::string_view contents) -> void
{
    create_owner_only_file(path);
    {
        auto output = std::ofstream{path, std::ios::binary | std::ios::trunc};
        output.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        output.close();
        if (!output)
        {
            throw std::runtime_error("failed to write " + path.string());
        }
    }
    make_owner_read_only(path);
}

} // namespace merovingian::tests
