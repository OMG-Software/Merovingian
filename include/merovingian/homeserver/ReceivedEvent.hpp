// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStateGroupStateEntry.hpp"
#include "merovingian/homeserver/StateBeforeResult.hpp"

#include <optional>
#include <vector>

namespace merovingian::homeserver
{

// An event that came from another server, judged, with everything that is to be recorded of it (ADR-0952).
struct ReceivedEvent final
{
    // With the verdict as its status. Of an event that is stored already only the status is written.
    database::PersistentEvent event{};
    // Its own current-state row and membership, for an accepted event that becomes a forward extremity.
    std::optional<database::PersistentStateEvent> state{};
    std::optional<database::MembershipProjection> membership{};
    // The state it was judged on. nullopt when that is not known: no state is then recorded for it (ADR-0070).
    std::optional<StateBeforeResult> state_before{};
    // The state after it: `state_before` without the event for one that is rejected or withheld.
    std::vector<database::PersistentStateGroupStateEntry> state_after{};
    // Whether it takes the place of its prev_events as a forward extremity.
    bool becomes_extremity{false};
    // Whether the room's current state is brought to the resolution of its forward extremities.
    bool recomputes_current_state{false};
};

} // namespace merovingian::homeserver
