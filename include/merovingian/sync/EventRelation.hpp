// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>

namespace merovingian::sync
{

// What finding an event's thread needs from one of its parents: the parent's own `m.relates_to`. `event_id` is empty
// when the parent relates to nothing, or its JSON cannot be read.
struct EventRelation final
{
    std::string event_id{};
    // The relation's `rel_type` is `m.thread`, so `event_id` is the thread root.
    bool is_thread{false};
};

} // namespace merovingian::sync
