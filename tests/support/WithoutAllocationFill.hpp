// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdlib>
#include <tuple>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace merovingian::tests
{

// Meson runs the tests with MALLOC_PERTURB_, which makes glibc write to every byte it gives out and takes back. The
// memory a test measures would then all be resident, and to free a large text would take time in proportion to its size.
// Off while this lives.
class WithoutAllocationFill final
{
public:
    WithoutAllocationFill()
    {
        set_fill(0);
    }

    WithoutAllocationFill(WithoutAllocationFill const&) = delete;
    auto operator=(WithoutAllocationFill const&) -> WithoutAllocationFill& = delete;
    WithoutAllocationFill(WithoutAllocationFill&&) = delete;
    auto operator=(WithoutAllocationFill&&) -> WithoutAllocationFill& = delete;

    ~WithoutAllocationFill() noexcept
    {
        auto const* const configured = std::getenv("MALLOC_PERTURB_");
        set_fill(configured == nullptr ? 0 : static_cast<int>(std::strtol(configured, nullptr, 10)));
    }

private:
    static auto set_fill([[maybe_unused]] int value) noexcept -> void
    {
#if defined(__GLIBC__)
        std::ignore = ::mallopt(M_PERTURB, value);
#endif
    }
};

} // namespace merovingian::tests
