// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/stat.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>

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

} // namespace merovingian::tests
