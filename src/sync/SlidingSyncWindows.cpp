// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/SlidingSyncWindows.hpp"

#include "merovingian/sync/SlidingSyncStateSize.hpp"

#include <string_view>
#include <unordered_map>
#include <utility>

namespace merovingian::sync
{

SlidingSyncWindows::SlidingSyncWindows(std::map<std::string, RoomListResult> const& results)
{
    // The views point into `results`, which outlives this constructor.
    auto places = std::unordered_map<std::string_view, std::uint32_t>{};
    for (auto const& [list_name, result] : results)
    {
        auto window = std::vector<std::uint32_t>{};
        window.reserve(result.windowed_room_ids.size());
        for (auto const& room_id : result.windowed_room_ids)
        {
            auto const [place, added] = places.try_emplace(room_id, static_cast<std::uint32_t>(m_rooms.size()));
            if (added)
            {
                m_rooms.push_back(room_id);
            }
            window.push_back(place->second);
        }
        m_places.emplace(list_name, std::move(window));
    }
    m_rooms.shrink_to_fit();
}

auto SlidingSyncWindows::contains(std::string const& list_name) const -> bool
{
    return m_places.contains(list_name);
}

auto SlidingSyncWindows::rooms_of(std::string const& list_name) const -> std::vector<std::string>
{
    auto rooms = std::vector<std::string>{};
    if (auto const window = m_places.find(list_name); window != m_places.end())
    {
        rooms.reserve(window->second.size());
        for (auto const place : window->second)
        {
            rooms.push_back(m_rooms[place]);
        }
    }
    return rooms;
}

auto SlidingSyncWindows::retained_bytes() const noexcept -> std::uint64_t
{
    auto total = std::uint64_t{0U};
    for (auto const& room_id : m_rooms)
    {
        total += retained_string_bytes(room_id);
    }
    for (auto const& [list_name, window] : m_places)
    {
        total += retained_node_bytes + retained_string_bytes(list_name) + sizeof(std::vector<std::uint32_t>) +
                 window.capacity() * sizeof(std::uint32_t);
    }
    return total;
}

} // namespace merovingian::sync
