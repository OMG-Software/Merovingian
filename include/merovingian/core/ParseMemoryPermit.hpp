// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::core
{

class ParseMemoryGate;

// The bytes one parsed document takes of a ParseMemoryGate. They are given back when it is destroyed, on every path, so
// it has to live as long as the tree. Move-only; the moved-from permit holds nothing. The gate must outlive every
// permit it hands out.
class ParseMemoryPermit final
{
public:
    ParseMemoryPermit(ParseMemoryPermit const&) = delete;
    auto operator=(ParseMemoryPermit const&) -> ParseMemoryPermit& = delete;
    ParseMemoryPermit(ParseMemoryPermit&& other) noexcept;
    auto operator=(ParseMemoryPermit&&) -> ParseMemoryPermit& = delete;
    ~ParseMemoryPermit() noexcept;

    // What it holds of the budget; 0 for a document that needs no permit.
    [[nodiscard]] auto held_bytes() const noexcept -> std::uint64_t;
    // Gives back what is held above `bytes`, when the document has become smaller. Never takes more.
    auto shrink_to(std::uint64_t bytes) noexcept -> void;

private:
    friend class ParseMemoryGate;
    ParseMemoryPermit(ParseMemoryGate& gate, std::uint64_t held) noexcept;

    ParseMemoryGate& m_gate;
    std::uint64_t m_held;
};

} // namespace merovingian::core
