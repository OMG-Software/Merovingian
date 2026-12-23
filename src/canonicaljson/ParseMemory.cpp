// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/ParseMemory.hpp"

// The standard headers define __GLIBC__ on glibc. musl and the BSDs have neither the macro nor malloc_trim.
#include <cstddef>
#include <cstdlib>
#include <new>
#include <optional>
#include <tuple>
#include <utility>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace merovingian::canonicaljson
{
namespace
{

#if defined(__GLIBC__)
    // More than the 64 KiB from which glibc looks at the end of an arena, and less than any size that is a mapping of
    // its own (128 KiB by default).
    constexpr auto arena_trim_bytes = std::size_t{96U * 1024U};
#endif

} // namespace

ParseMemory::ParseMemory(std::size_t input_bytes, std::optional<core::ParseMemoryPermit> permit) noexcept
    : m_permit{std::move(permit)}
    , m_large{(m_permit.has_value() && m_permit->held_bytes() != 0U) || input_bytes >= large_parse_bytes}
{
}

ParseMemory::ParseMemory(ParseMemory&& other) noexcept
    : m_permit{std::move(other.m_permit)}
    , m_large{std::exchange(other.m_large, false)}
{
}

auto ParseMemory::operator=(ParseMemory&& other) noexcept -> ParseMemory&
{
    if (this == &other)
    {
        return *this;
    }
    // As in the destructor: the memory goes back first, and only then may others count on it.
    return_freed_memory();
    m_permit.reset();
    if (other.m_permit.has_value())
    {
        m_permit.emplace(std::move(*other.m_permit));
        other.m_permit.reset();
    }
    m_large = std::exchange(other.m_large, false);
    return *this;
}

ParseMemory::~ParseMemory() noexcept
{
    return_freed_memory();
}

auto ParseMemory::return_freed_memory() const noexcept -> void
{
#if defined(__GLIBC__)
    if (m_large)
    {
        // The result only says whether any memory was given back.
        std::ignore = malloc_trim(0U);
        // malloc_trim gives back whole pages in the middle of every arena, and the free end of the first arena only. It
        // also joins the small freed blocks to that end, which makes it larger. An arena gives its end back when a
        // block of 64 KiB or more is freed in it, so free one here, where the tree was freed.
        ::operator delete(::operator new(arena_trim_bytes, std::nothrow));
    }
#endif
}

} // namespace merovingian::canonicaljson
