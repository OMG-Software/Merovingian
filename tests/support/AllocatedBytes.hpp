// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Any standard header defines __GLIBC__ on glibc. musl and the BSDs have neither the macro nor mallinfo2.
#include <cstdint>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace merovingian::tests
{

// Bytes the C library has handed out and not had back, where it can say; 0 elsewhere.
[[nodiscard]] inline auto allocated_bytes() -> std::int64_t
{
    // Two conditions, not one: without glibc, __GLIBC_PREREQ is no macro and cannot stand in the same line.
#if defined(__GLIBC__)
#if __GLIBC_PREREQ(2, 33)
    auto const info = ::mallinfo2();
    return static_cast<std::int64_t>(info.uordblks + info.hblkhd);
#endif
#endif
    return 0;
}

} // namespace merovingian::tests
