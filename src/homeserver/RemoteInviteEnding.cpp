// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/RemoteInviteEnding.hpp"

#include "merovingian/homeserver/RoomResidency.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{
namespace
{

    // Whether this server is in the room and the room's state holds the user's stored invite.
    [[nodiscard]] auto room_holds_invite(HomeserverRuntime const& runtime, database::InviteKey const& key) -> bool
    {
        auto const& store = runtime.database.persistent_store;
        auto const& [room_id, user_id] = key;
        auto const* const record = database::find_invite_row(store, room_id, user_id);
        auto const current = database::find_current_state_event_id(store, room_id, "m.room.member", user_id);
        return record != nullptr && current == record->event_id &&
               room_state_is_current(store, room_id, runtime.config.server().server_name);
    }

} // namespace

auto end_remote_invites(HomeserverRuntime& runtime, std::vector<database::InviteKey> const& invites) -> bool
{
    if (invites.empty())
    {
        return true;
    }
    auto& store = runtime.database.persistent_store;
    auto ended = std::vector<database::InviteKey>{};
    auto records_only = std::vector<database::InviteKey>{};
    for (auto const& key : invites)
    {
        (room_holds_invite(runtime, key) ? records_only : ended).push_back(key);
    }
    // Before anything commits: the allocator throws at its ceiling (ADR-0315).
    auto sync_stream_id = std::uint64_t{0U};
    try
    {
        sync_stream_id = database::allocate_sync_stream_id(store);
    }
    catch (std::overflow_error const&)
    {
        return false;
    }
    if (!database::end_invites(store, ended, records_only, allocate_stream_ordering(runtime.database)))
    {
        return false;
    }
    observability::log_diagnostic("rooms", "remote_invites.ended",
                                  {
                                      {"rooms_left",      std::to_string(ended.size()),        false},
                                      {"records_removed", std::to_string(records_only.size()), false}
    },
                                  observability::LogEventSeverity::info);
    if (runtime.sync_notifier != nullptr)
    {
        runtime.sync_notifier->publish(visible_stream_position(runtime.database), sync_stream_id);
    }
    return true;
}

} // namespace merovingian::homeserver
