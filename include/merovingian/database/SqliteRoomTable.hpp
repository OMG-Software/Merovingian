// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace merovingian::database::detail
{

// The tables a room snapshot is read from, in the order they are read (ADR-0967).
enum class SqliteRoomTable : std::uint8_t
{
    rooms,
    membership,
    invites,
    events,
    current_state,
    state_groups,
    state_group_state,
    event_state_groups,
    forward_extremities,
    sticky_events,
    event_edges,
    event_auth,
    event_signatures,
};

inline constexpr auto sqlite_room_table_count = std::size_t{13U};

[[nodiscard]] auto sqlite_room_table_name(SqliteRoomTable table) noexcept -> std::string_view;
// Nullopt for a table no room snapshot reads.
[[nodiscard]] auto sqlite_room_table_of(std::string_view name) noexcept -> std::optional<SqliteRoomTable>;

} // namespace merovingian::database::detail
