// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/stat.h>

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

// Writes `contents` to a new file at `path` and sets mode 0400 on it, for a secret file a scenario hands to the server
// (a token file, a database URI file). Throws if the file cannot be written in full or its mode cannot be set, so a
// test never runs against another run's leftover file or a short one (ADR-0753).
inline auto write_owner_read_only_file(std::filesystem::path const& path, std::string_view contents) -> void
{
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
