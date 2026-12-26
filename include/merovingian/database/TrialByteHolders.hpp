// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/ByteHolders.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::database
{

// What `ByteHolders` would hold after some changes, without changing it or copying it: a plan tries what ending invites
// would free before anything is ended (ADR-0965). The holders must outlive it and not change meanwhile.
class TrialByteHolders final
{
public:
    explicit TrialByteHolders(ByteHolders const& holders) noexcept;

    [[nodiscard]] auto bytes_of(std::string_view name) const -> std::uint64_t;

    // The name that holds the most, and how much. Nothing if nobody holds anything.
    [[nodiscard]] auto largest() -> std::optional<std::pair<std::string, std::uint64_t>>;

    auto set(std::string_view name, std::uint64_t bytes) -> void;

private:
    ByteHolders const* m_holders;
    // Down to here every name of the ranking is one that was changed.
    ByteHolders::Ranking::const_reverse_iterator m_next;
    ByteHolders m_changed{};
    // Names that were changed to nothing, which `m_changed` does not keep.
    std::set<std::string, std::less<>> m_emptied{};
};

} // namespace merovingian::database
