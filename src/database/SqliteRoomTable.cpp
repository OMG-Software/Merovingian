// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteRoomTable.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string_view>

namespace merovingian::database::detail
{
namespace
{

    constexpr auto names = std::array<std::string_view, sqlite_room_table_count>{"rooms",
                                                                                 "membership",
                                                                                 "invites",
                                                                                 "events",
                                                                                 "current_state",
                                                                                 "state_groups",
                                                                                 "state_group_state",
                                                                                 "event_state_groups",
                                                                                 "forward_extremities",
                                                                                 "sticky_events",
                                                                                 "event_edges",
                                                                                 "event_auth",
                                                                                 "event_signatures"};

} // namespace

auto sqlite_room_table_name(SqliteRoomTable table) noexcept -> std::string_view
{
    return names[static_cast<std::size_t>(table)];
}

auto sqlite_room_table_of(std::string_view name) noexcept -> std::optional<SqliteRoomTable>
{
    auto const* const found = std::ranges::find(names, name);
    if (found == names.end())
    {
        return std::nullopt;
    }
    return static_cast<SqliteRoomTable>(found - names.begin());
}

} // namespace merovingian::database::detail
