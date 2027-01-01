// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <system_error>
#include <utility>

namespace merovingian::tests
{

// Removes one file when the scope ends, so a scenario whose assertion fails leaves nothing behind. A file that is
// already gone, or cannot be removed, is not an error.
class RemoveOnExit final
{
public:
    explicit RemoveOnExit(std::filesystem::path path)
        : m_path{std::move(path)}
    {
    }
    RemoveOnExit(RemoveOnExit const&) = delete;
    auto operator=(RemoveOnExit const&) -> RemoveOnExit& = delete;
    RemoveOnExit(RemoveOnExit&&) = delete;
    auto operator=(RemoveOnExit&&) -> RemoveOnExit& = delete;
    ~RemoveOnExit() noexcept
    {
        auto ignored = std::error_code{};
        std::filesystem::remove(m_path, ignored);
    }

private:
    std::filesystem::path m_path{};
};

} // namespace merovingian::tests
