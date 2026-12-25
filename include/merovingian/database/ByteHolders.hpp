// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::database
{

// How many bytes each name holds, with the names in the order of what they hold, so that the largest is found without a
// walk however many there are (ADR-0965). A name that holds nothing is not kept.
class ByteHolders final
{
public:
    // (bytes, name), smallest first.
    using Ranking = std::set<std::pair<std::uint64_t, std::string>>;

    [[nodiscard]] auto bytes_of(std::string_view name) const -> std::uint64_t;
    [[nodiscard]] auto ranking() const noexcept -> Ranking const&;

    // Sets what `name` holds.
    auto set(std::string_view name, std::uint64_t bytes) -> void;
    auto clear() -> void;

private:
    std::map<std::string, std::uint64_t, std::less<>> m_bytes{};
    Ranking m_ranking{};
};

} // namespace merovingian::database
