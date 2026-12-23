// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/core/ParseMemoryPermit.hpp"

#include "merovingian/core/ParseMemoryGate.hpp"

#include <utility>

namespace merovingian::core
{

ParseMemoryPermit::ParseMemoryPermit(ParseMemoryGate& gate, std::uint64_t held) noexcept
    : m_gate{gate}
    , m_held{held}
{
}

ParseMemoryPermit::ParseMemoryPermit(ParseMemoryPermit&& other) noexcept
    : m_gate{other.m_gate}
    , m_held{std::exchange(other.m_held, 0U)}
{
}

ParseMemoryPermit::~ParseMemoryPermit() noexcept
{
    if (m_held != 0U)
    {
        m_gate.release(m_held);
    }
}

auto ParseMemoryPermit::held_bytes() const noexcept -> std::uint64_t
{
    return m_held;
}

auto ParseMemoryPermit::shrink_to(std::uint64_t bytes) noexcept -> void
{
    if (bytes < m_held)
    {
        m_gate.release(m_held - bytes);
        m_held = bytes;
    }
}

} // namespace merovingian::core
