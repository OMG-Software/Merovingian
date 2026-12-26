// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string_view>

namespace merovingian::database
{

// The `rel_type` of an event's `content."m.relates_to"`: the three that the server aggregates
// (client-server-api.md, "Aggregations of child events"), and `other` for every other one, `m.annotation`
// included ("not aggregated by the server"), and for a relation without one. Only `/relations` lists those
// (ADR-0990).
enum class RelationKind : unsigned char
{
    replace,
    thread,
    reference,
    other,
};

// How many kinds there are: each has its own list under the event it relates to.
inline constexpr std::size_t relation_kind_count{4U};

[[nodiscard]] constexpr auto relation_kind_of(std::string_view rel_type) noexcept -> RelationKind
{
    if (rel_type == "m.replace")
    {
        return RelationKind::replace;
    }
    if (rel_type == "m.thread")
    {
        return RelationKind::thread;
    }
    if (rel_type == "m.reference")
    {
        return RelationKind::reference;
    }
    return RelationKind::other;
}

} // namespace merovingian::database
