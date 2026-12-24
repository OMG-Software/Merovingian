// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/ParsedEvent.hpp"

#include "merovingian/sync/ReadMarkers.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::sync
{

auto unread_pool_bytes(std::size_t rooms) noexcept -> std::size_t
{
    auto const full_rooms = request_unread_pool_bytes / max_unread_bytes_parsed;
    return std::max(std::min(rooms, full_rooms) * max_unread_bytes_parsed, request_unread_base_bytes);
}

EventReadBudget::EventReadBudget() noexcept
    : EventReadBudget{unread_pool_bytes(0U)}
{
    m_per_room = true;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): three limits, each named by the constant its caller passes.
EventReadBudget::EventReadBudget(std::size_t bytes, std::size_t rows, std::size_t kept_bytes) noexcept
    : m_per_room{false}
    , m_pool_left{bytes}
    , m_rows_left{rows}
    , m_walk_rows_left{rows}
    , m_keep_bytes_left{kept_bytes}
    , m_share{bytes, 0U}
{
}

auto EventReadBudget::new_room_share() noexcept -> RoomShare
{
    if (!m_per_room)
    {
        return RoomShare{std::min(m_pool_left, max_unread_bytes_parsed), 0U};
    }
    m_pool_left += unread_pool_bytes(m_rooms + 1U) - unread_pool_bytes(m_rooms);
    ++m_rooms;
    return RoomShare{max_unread_bytes_parsed, unread_room_reserve_bytes};
}

auto EventReadBudget::next_walk() -> void
{
    if (!m_walked_room.empty())
    {
        m_shares.insert_or_assign(std::exchange(m_walked_room, std::string{}), m_share);
    }
    m_refused = false;
    m_cut_by_request = false;
    if (m_per_room)
    {
        m_rows_left += m_walks < request_unread_full_grant_walks ? unread_walk_grant_rows : unread_walk_late_grant_rows;
        ++m_walks;
    }
    m_walk_rows_left = std::min(m_rows_left, max_unread_rows_examined);
    m_walk_has_all_rows = m_rows_left >= max_unread_rows_examined;
}

auto EventReadBudget::begin_room_walk(std::string_view room_id) -> void
{
    next_walk();
    auto const known = m_shares.find(room_id);
    m_share = known == m_shares.end() ? new_room_share() : known->second;
    m_walk_has_all_bytes = m_share.bytes_left >= max_unread_bytes_parsed;
    m_walked_room = room_id;
}

auto EventReadBudget::begin_room_walk() -> void
{
    next_walk();
    m_share = new_room_share();
    m_walk_has_all_bytes = m_share.bytes_left >= max_unread_bytes_parsed;
}

auto EventReadBudget::spend_row() noexcept -> bool
{
    if (m_walk_rows_left == 0U)
    {
        m_cut_by_request = m_cut_by_request || !m_walk_has_all_rows;
        return false;
    }
    --m_walk_rows_left;
    --m_rows_left;
    return true;
}

auto EventReadBudget::spend_parse(std::size_t json_bytes) noexcept -> bool
{
    // The pool first; the room's reserve is for when the pool is used up.
    auto const from_pool = std::min(json_bytes, m_pool_left);
    auto const from_reserve = json_bytes - from_pool;
    if (json_bytes > m_share.bytes_left || from_reserve > m_share.reserve_left)
    {
        m_refused = true;
        // What the room's own share still had room for was refused because the pool was used up.
        m_cut_by_request = m_cut_by_request || !m_walk_has_all_bytes || json_bytes <= m_share.bytes_left;
        return false;
    }
    m_share.bytes_left -= json_bytes;
    m_share.reserve_left -= from_reserve;
    m_pool_left -= from_pool;
    m_bytes_spent += json_bytes;
    return true;
}

auto EventReadBudget::spend_search(std::size_t text_bytes) noexcept -> bool
{
    return spend_parse(text_bytes / event_search_cost_divisor);
}

auto EventReadBudget::parse(database::PersistentEvent const& event) -> ParsedEvent
{
    if (auto const kept = m_kept.find(event.event_id); kept != m_kept.end())
    {
        return spend_search(event.json.size()) ? ParsedEvent{&kept->second} : ParsedEvent{};
    }
    if (!spend_parse(event.json.size()))
    {
        return ParsedEvent{};
    }
    auto parsed = canonicaljson::parse_lossless(event.json);
    auto value = parsed.error == canonicaljson::ParseError::none ? std::move(parsed.value) : canonicaljson::Value{};
    if (event.json.size() > m_keep_bytes_left)
    {
        return ParsedEvent{std::move(value)};
    }
    m_keep_bytes_left -= event.json.size();
    return ParsedEvent{&m_kept.emplace(event.event_id, std::move(value)).first->second};
}

auto EventReadBudget::refused() const noexcept -> bool
{
    return m_refused;
}

auto EventReadBudget::cut_by_request() const noexcept -> bool
{
    return m_cut_by_request;
}

auto EventReadBudget::bytes_spent() const noexcept -> std::size_t
{
    return m_bytes_spent;
}

auto EventReadBudget::known_relation(std::string_view event_id) const -> EventRelation const*
{
    auto const found = m_relations.find(event_id);
    return found == m_relations.end() ? nullptr : &found->second;
}

auto EventReadBudget::remember_relation(std::string_view event_id, EventRelation relation) -> EventRelation const&
{
    return m_relations.insert_or_assign(std::string{event_id}, std::move(relation)).first->second;
}

} // namespace merovingian::sync
