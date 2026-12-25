// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// A scratch file a scenario makes, removed when the object goes, however the
// scenario ends. Its path is unique to the process and call (ADR-0753). The
// SQLite companions of the path (`-wal`, `-shm`, `-journal`) are removed too, so
// a file-backed store leaves nothing behind. A mode-0400 file is removed as well:
// unlinking needs write access to the directory, not to the file. Declare it
// before anything that opens the file, so it is removed after that is closed.

#include "../support/TempDirectory.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>

namespace merovingian::tests
{

class ScratchFile final
{
public:
    // A path from `unique_temporary_path(stem, extension)`. The file is not created.
    ScratchFile(std::string_view stem, std::string_view extension)
        : m_path{unique_temporary_path(stem, extension)}
    {
    }
    ScratchFile(ScratchFile const& other) = delete;
    auto operator=(ScratchFile const& other) -> ScratchFile& = delete;
    ScratchFile(ScratchFile&& other) = delete;
    auto operator=(ScratchFile&& other) -> ScratchFile& = delete;
    ~ScratchFile() noexcept
    {
        for (auto const* suffix : {"", "-wal", "-shm", "-journal"})
        {
            auto error = std::error_code{};
            std::ignore = std::filesystem::remove(m_path.string() + suffix, error);
        }
    }

    [[nodiscard]] auto path() const noexcept -> std::filesystem::path const&
    {
        return m_path;
    }

    [[nodiscard]] auto string() const -> std::string
    {
        return m_path.string();
    }

private:
    std::filesystem::path m_path;
};

} // namespace merovingian::tests
