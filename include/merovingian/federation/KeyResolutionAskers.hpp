// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace merovingian::federation
{

// Which delivering domains asked for a key lookup in one window, whether it was given or refused. Only the first is
// named: for the rest it is enough that there was more than one, so refused domains cannot make this grow.
struct KeyResolutionAskers final
{
    std::string first{};
    bool several{false};

    auto add(std::string_view domain) -> void
    {
        if (first.empty())
        {
            first = domain;
        }
        several = several || first != domain;
    }

    // Whether a domain other than `domain` asked.
    [[nodiscard]] auto other_than(std::string_view domain) const noexcept -> bool
    {
        return several || (!first.empty() && first != domain);
    }
};

} // namespace merovingian::federation
