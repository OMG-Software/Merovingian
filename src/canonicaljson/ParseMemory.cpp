// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/ParseMemory.hpp"

// The standard headers define __GLIBC__ on glibc. musl and the BSDs have neither the macro nor malloc_trim.
#include <cstddef>
#include <cstdint>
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
    constexpr auto arena_trim_bytes = std::size_t{96U} * 1024U;
#endif

    // What this thread still has to give back once nothing defers it.
    struct DeferredReturn final
    {
        std::size_t deferrals{0U};
        bool wanted{false};
        std::optional<core::ParseMemoryPermit> permit{};
    };

    thread_local auto deferred = DeferredReturn{};
    thread_local auto returns = std::uint64_t{0U};

    auto give_memory_back() noexcept -> void
    {
        ++returns;
#if defined(__GLIBC__)
        // The result only says whether any memory was given back.
        std::ignore = malloc_trim(0U);
        // malloc_trim gives back whole pages in the middle of every arena, and the free end of the first arena only. It
        // also joins the small freed blocks to that end, which makes it larger. An arena gives its end back when a
        // block of 64 KiB or more is freed in it, so free one here, where the tree was freed.
        ::operator delete(::operator new(arena_trim_bytes, std::nothrow));
#endif
    }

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

auto ParseMemory::return_freed_memory() noexcept -> void
{
    if (!m_large)
    {
        return;
    }
    if (deferred.deferrals == 0U)
    {
        give_memory_back();
        return;
    }
    deferred.wanted = true;
    // The next tree of this thread takes the place of this one, so the largest share covers them all.
    if (m_permit.has_value() &&
        (!deferred.permit.has_value() || deferred.permit->held_bytes() < m_permit->held_bytes()))
    {
        deferred.permit.reset();
        deferred.permit.emplace(std::move(*m_permit));
    }
}

auto defer_memory_return() noexcept -> void
{
    ++deferred.deferrals;
}

auto resume_memory_return() noexcept -> void
{
    if (--deferred.deferrals != 0U || !std::exchange(deferred.wanted, false))
    {
        return;
    }
    give_memory_back();
    // Only now may others count on it.
    deferred.permit.reset();
}

auto memory_returns_on_this_thread() noexcept -> std::uint64_t
{
    return returns;
}

} // namespace merovingian::canonicaljson
