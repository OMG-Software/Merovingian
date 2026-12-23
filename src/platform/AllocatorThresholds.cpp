// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/platform/AllocatorThresholds.hpp"

// Defines __GLIBC__ on glibc. musl and the BSDs have neither the macro nor mallopt.
#include <cstdlib>
#include <tuple>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace merovingian::platform
{

auto fix_allocator_thresholds() noexcept -> void
{
#if defined(__GLIBC__)
    // mallopt refuses only a mapping threshold above 32 MiB. Setting either one ends the growth of both.
    std::ignore = mallopt(M_TRIM_THRESHOLD, static_cast<int>(allocator_kept_bytes));
    std::ignore = mallopt(M_MMAP_THRESHOLD, static_cast<int>(allocator_kept_bytes));
#endif
}

} // namespace merovingian::platform
