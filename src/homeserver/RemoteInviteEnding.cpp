// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/RemoteInviteEnding.hpp"

#include "merovingian/homeserver/RoomResidency.hpp"
#include "merovingian/homeserver/RoomService.hpp"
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

    // Whether this server is in the room and the room's own state says that the user is invited, by the stored invite
    // or by another: a second one replaces the record before its transaction places it in the room (ADR-0301).
    [[nodiscard]] auto room_holds_invite(HomeserverRuntime const& runtime, database::InviteKey const& key) -> bool
    {
        auto const& store = runtime.database.persistent_store;
        auto const& [room_id, user_id] = key;
        return current_state_membership(store, room_id, user_id) == "invite" &&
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
    auto const ended = remote_invites_to_end(runtime, invites);
    if (!database::end_invites(store, ended))
    {
        return false;
    }
    log_ended_invites(ended);
    if (runtime.sync_notifier != nullptr)
    {
        runtime.sync_notifier->publish(visible_stream_position(runtime.database), sync_stream_id);
    }
    return true;
}

auto remote_invites_to_end(HomeserverRuntime& runtime, std::vector<database::InviteKey> const& invites)
    -> database::EndedInvites
{
    auto ended = database::EndedInvites{};
    if (invites.empty())
    {
        return ended;
    }
    for (auto const& key : invites)
    {
        (room_holds_invite(runtime, key) ? ended.records_only : ended.left).push_back(key);
    }
    ended.stream_ordering = allocate_stream_ordering(runtime.database);
    return ended;
}

auto log_ended_invites(database::EndedInvites const& ended) -> void
{
    if (ended.left.empty() && ended.records_only.empty())
    {
        return;
    }
    observability::log_diagnostic("rooms", "remote_invites.ended",
                                  {
                                      {"rooms_left",      std::to_string(ended.left.size()),         false},
                                      {"records_removed", std::to_string(ended.records_only.size()), false}
    },
                                  observability::LogEventSeverity::info);
}

} // namespace merovingian::homeserver
