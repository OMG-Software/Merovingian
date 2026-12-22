// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace merovingian::database
{

// The strict reading of a stored decimal number, shared by the row readers of the tables that keep numbers as TEXT:
// one or more ASCII digits whose value fits 64 bits. Nullopt for anything else (empty, a sign, a space, a letter,
// 21 digits); never repaired or guessed.
[[nodiscard]] auto parse_strict_u64(std::string_view text) noexcept -> std::optional<std::uint64_t>;

} // namespace merovingian::database
