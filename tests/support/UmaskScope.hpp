// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <sys/stat.h>
#include <sys/types.h>

#include <tuple>

namespace merovingian::tests
{

// Sets the process umask and restores the previous one on scope exit, so a scenario that throws or fails an assertion
// does not leave its umask to the scenarios after it.
class UmaskScope final
{
public:
    explicit UmaskScope(mode_t mask) noexcept
        : m_previous{::umask(mask)}
    {
    }
    ~UmaskScope()
    {
        std::ignore = ::umask(m_previous);
    }
    UmaskScope(UmaskScope const&) = delete;
    auto operator=(UmaskScope const&) -> UmaskScope& = delete;
    UmaskScope(UmaskScope&&) = delete;
    auto operator=(UmaskScope&&) -> UmaskScope& = delete;

private:
    mode_t m_previous;
};

} // namespace merovingian::tests
