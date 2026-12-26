// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/sync/InviteInRoomState.hpp"

#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/events/Authorization.hpp"

namespace merovingian::sync
{

auto invite_in_room_state(database::PersistentStore const& store, std::string_view room_id, std::string_view user_id)
    -> database::PersistentEvent const*
{
    auto const event_id = database::find_current_state_event_id(store, room_id, "m.room.member", user_id);
    if (!event_id.has_value())
    {
        return nullptr;
    }
    auto const event = store.events.find(*event_id);
    if (event == store.events.end())
    {
        return nullptr;
    }
    auto const parsed = canonicaljson::parse_lossless(event->json);
    return events::extract_content_membership(parsed.value) == "invite" ? &*event : nullptr;
}

} // namespace merovingian::sync
