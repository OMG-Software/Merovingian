// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/ParseMemory.hpp"

// Defines __GLIBC__ on glibc. musl and the BSDs have neither the macro nor malloc_trim.
#include <cstdlib>
#include <tuple>
#include <utility>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace merovingian::canonicaljson
{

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
    }
#endif
}

} // namespace merovingian::canonicaljson
