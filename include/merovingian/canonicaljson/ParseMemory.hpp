// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/ParseMemoryPermit.hpp"

#include <cstddef>
#include <optional>

namespace merovingian::canonicaljson
{

// Input of this size or more is a large parse, and so is every document that holds a permit. Everything else is common:
// client bodies stop at 1 MiB and a federation transaction of 50 events at 64 KiB is 3.2 MiB. Giving memory back walks
// the whole heap, so it is worth its cost only for the large ones.
inline constexpr auto large_parse_bytes = std::size_t{4U * 1024U * 1024U};

// What a parsed tree takes of the process, for as long as the tree lives: its share of core::ParseMemoryGate, and the
// duty to give the memory of a large tree back to the operating system. glibc keeps what a thread freed for that
// thread, so without this each request thread that once read a large document keeps the size of its tree (ADR-0908).
// Other C libraries return freed memory by themselves.
//
// Whoever moves the tree out of a ParseResult has to move this along and destroy it after the tree.
class ParseMemory final
{
public:
    ParseMemory() noexcept = default;
    ParseMemory(std::size_t input_bytes, std::optional<core::ParseMemoryPermit> permit) noexcept;
    ~ParseMemory() noexcept;

    // The source of a move holds no tree any more, so only the target cleans up.
    ParseMemory(ParseMemory&& other) noexcept;
    // Gives back what this holds before it takes over the other's, so the tree this belongs to must be gone by then.
    auto operator=(ParseMemory&& other) noexcept -> ParseMemory&;
    ParseMemory(ParseMemory const&) = delete;
    auto operator=(ParseMemory const&) -> ParseMemory& = delete;

private:
    auto return_freed_memory() const noexcept -> void;

    // Released after the memory is given back: members are destroyed after the destructor's body.
    std::optional<core::ParseMemoryPermit> m_permit{};
    bool m_large{false};
};

} // namespace merovingian::canonicaljson
