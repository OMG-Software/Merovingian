// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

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

} // namespace merovingian::database
