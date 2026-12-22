// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/platform/FileKind.hpp"
#include "merovingian/platform/PosixFileMode.hpp"

#include <cstdint>

namespace merovingian::platform
{

struct FileMetadata final
{
    FileKind kind{FileKind::missing};
    PosixFileMode mode{};
    // The size lstat reports, in bytes: 0 for a missing file. For a symbolic link it is the length of the target
    // path, not the size of the file it names.
    std::uintmax_t size{};
};

} // namespace merovingian::platform
