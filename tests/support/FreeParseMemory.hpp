// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"

#include <optional>
#include <utility>

namespace merovingian::tests
{

// Puts everything of the parse memory (ADR-0910) that is free now into `held`. Another document may be read at the same
// moment and give its share back later, so a caller that needs the whole budget compares held_bytes().
[[nodiscard]] inline auto take_free_parse_memory(std::optional<core::ParseMemoryPermit>& held) -> bool
{
    auto& gate = core::ParseMemoryGate::process_wide();
    auto const taken = gate.held_bytes();
    auto permit =
        taken < core::parse_memory_budget ? gate.try_acquire(core::parse_memory_budget - taken) : std::nullopt;
    if (permit.has_value())
    {
        held.emplace(std::move(*permit));
    }
    return permit.has_value();
}

} // namespace merovingian::tests
