// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/AdminTotpRowText.hpp"

#include <cstdint>
#include <limits>
#include <string_view>

namespace merovingian::database
{
namespace
{

    [[nodiscard]] auto strict_u64(std::string_view text) noexcept -> std::optional<std::uint64_t>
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

    [[nodiscard]] auto field_is_storable(std::string_view text) noexcept -> bool
    {
        return !text.empty() && text.size() <= max_admin_totp_field_bytes && text.find('\0') == std::string_view::npos;
    }

} // namespace

auto parse_admin_totp_row(std::span<std::string const> columns) -> std::optional<PersistentAdminTotpSecret>
{
    if (columns.size() < admin_totp_row_columns || !field_is_storable(columns[0]) || !field_is_storable(columns[1]))
    {
        return std::nullopt;
    }
    auto const last_used_step = strict_u64(columns[2]);
    auto const enrolled_at_ms = strict_u64(columns[3]);
    if (!last_used_step.has_value() || !enrolled_at_ms.has_value())
    {
        return std::nullopt;
    }
    return PersistentAdminTotpSecret{columns[0], columns[1], *last_used_step, *enrolled_at_ms};
}

} // namespace merovingian::database
