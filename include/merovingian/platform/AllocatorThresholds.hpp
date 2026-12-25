// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>

namespace merovingian::platform
{

// What each arena of glibc's allocator may keep free at its end before it gives it back, and the size from which a
// block is a mapping of its own that goes back at once. Left alone, glibc raises both whenever a large block is freed,
// to 64 and 32 MiB, and then every arena, up to eight for each processor, keeps that much for good (ADR-0911).
//
// 1 MiB is the size of the largest client body, so ordinary requests stay below it and do not pay for new pages.
inline constexpr auto allocator_kept_bytes = std::size_t{1024U * 1024U};

// Fixes both for the process. The main() of every process that serves requests calls this before it starts a thread.
// It does nothing where the C library is not glibc: the others give freed memory back by themselves.
auto fix_allocator_thresholds() noexcept -> void;

} // namespace merovingian::platform
