// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/StrictDecimal.hpp"

#include <limits>

namespace merovingian::database
{

auto parse_strict_u64(std::string_view text) noexcept -> std::optional<std::uint64_t>
{
    if (text.empty())
    {
        return std::nullopt;
    }
    auto value = std::uint64_t{0U};
    for (auto const character : text)
    {
        if (character < '0' || character > '9')
        {
            return std::nullopt;
        }
        auto const digit = static_cast<std::uint64_t>(character - '0');
        if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U)
        {
            return std::nullopt;
        }
        value = (value * 10U) + digit;
    }
    return value;
}

} // namespace merovingian::database
