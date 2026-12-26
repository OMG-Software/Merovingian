// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/sync/SlidingSyncConnectionState.hpp"

#include <cstdint>
#include <string_view>

namespace merovingian::sync
{

// What a tree or hash node costs beside its value: links, the cached hash and the allocation header. The buckets of a
// hash container are counted apart, because they stay when its entries go.
inline constexpr auto retained_node_bytes = std::uint64_t{48U};

// A string in a container, with its allocation when it does not fit in the object.
[[nodiscard]] auto retained_string_bytes(std::string_view text) noexcept -> std::uint64_t;

// The memory a sliding sync connection keeps: the state of the last acknowledged response and that of the response not
// yet acknowledged (ADR-0975). A field added to either struct is added here.
[[nodiscard]] auto sliding_sync_state_bytes(SlidingSyncConnectionState const& state) noexcept -> std::uint64_t;

} // namespace merovingian::sync
