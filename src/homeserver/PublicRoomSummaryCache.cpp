// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <algorithm>
#include <utility>
#include <variant>

namespace merovingian::homeserver
{
namespace
{

    // The state event and the member of its content that a field is read from.
    struct FieldSource final
    {
        std::string_view event_type{};
        std::string_view key{};
    };

    [[nodiscard]] auto source_of(PublicRoomField field) noexcept -> FieldSource
    {
        switch (field)
        {
        case PublicRoomField::room_type:
            return {"m.room.create", "type"};
        case PublicRoomField::name:
            return {"m.room.name", "name"};
        case PublicRoomField::topic:
            return {"m.room.topic", "topic"};
        case PublicRoomField::canonical_alias:
            return {"m.room.canonical_alias", "alias"};
        case PublicRoomField::join_rule:
            return {"m.room.join_rules", "join_rule"};
        case PublicRoomField::history_visibility:
            return {"m.room.history_visibility", "history_visibility"};
        case PublicRoomField::guest_access:
            return {"m.room.guest_access", "guest_access"};
        case PublicRoomField::avatar_url:
            return {"m.room.avatar", "url"};
        }
        std::unreachable();
    }

    // The room's current event of the field, or nullptr. An index lookup, never a scan of the store's state (ADR-0344).
    [[nodiscard]] auto current_event(database::PersistentStore const& store, std::string_view room_id,
                                     PublicRoomField field) -> database::PersistentEvent const*
    {
        auto const event_id = database::find_current_state_event_id(store, room_id, source_of(field).event_type, {});
        auto const event = event_id.has_value() ? store.events.find(*event_id) : store.events.end();
        return event == store.events.end() ? nullptr : &*event;
    }

    // How many values the JSON can hold at most. Every value but the first follows one of these characters; those
    // inside strings are counted too, which spares telling them apart.
    [[nodiscard]] auto most_values(std::string_view json) noexcept -> std::uint64_t
    {
        return 1U + static_cast<std::uint64_t>(std::ranges::count_if(json, [](char character) {
                   return character == ',' || character == ':' || character == '[' || character == '{';
               }));
    }

    [[nodiscard]] auto member_of(canonicaljson::Value const* value, std::string_view key) noexcept
        -> canonicaljson::Value const*
    {
        auto const* const members = value == nullptr ? nullptr : std::get_if<canonicaljson::Object>(&value->storage());
        if (members == nullptr)
        {
            return nullptr;
        }
        auto const found = std::ranges::find_if(*members, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key && member.value;
        });
        return found == members->end() ? nullptr : found->value.get();
    }

    [[nodiscard]] auto string_of(canonicaljson::Value const* value) noexcept -> std::string const*
    {
        return value == nullptr ? nullptr : std::get_if<std::string>(&value->storage());
    }

    // The text of a JSON string, quotes included; nullopt when it is none.
    [[nodiscard]] auto decoded(std::string_view token) -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(token);
        auto const* const text = parsed.error == canonicaljson::ParseError::none ? string_of(&parsed.value) : nullptr;
        return text == nullptr ? std::nullopt : std::optional{*text};
    }

    // Notes where in the JSON a string with the value `text` is. Any one will do, as equal strings read the same.
    // Every string is looked at once, so this is linear in the JSON, which has been parsed and is valid. False when no
    // string is found.
    [[nodiscard]] auto locate(std::string_view json, std::string_view text, PublicRoomText& kept) -> bool
    {
        auto start = json.find('"');
        while (start != std::string_view::npos)
        {
            auto end = start + 1U;
            auto escaped = false;
            while (end < json.size() && json[end] != '"')
            {
                escaped = escaped || json[end] == '\\';
                end += json[end] == '\\' ? 2U : 1U;
            }
            if (end >= json.size())
            {
                return false;
            }
            auto const token = json.substr(start, end + 1U - start);
            // An escape is never shorter than what it stands for.
            if (token.size() >= text.size() + 2U &&
                (escaped ? decoded(token) == text : token.substr(1U, token.size() - 2U) == text))
            {
                kept.token_offset = start;
                kept.token_bytes = token.size();
                return true;
            }
            start = json.find('"', end + 1U);
        }
        return false;
    }

} // namespace

PublicRoomSummaryCache::PublicRoomSummaryCache(std::size_t max_rooms, std::size_t max_bytes) noexcept
    : m_max_rooms{max_rooms}
    , m_max_bytes{max_bytes}
{
}

auto PublicRoomSummaryCache::current(database::PersistentStore const& store, std::string_view room_id) -> Room&
{
    auto const revision = database::room_state_revision(store, room_id);
    if (auto const found = m_index.find(room_id); found != m_index.end())
    {
        m_rooms.splice(m_rooms.begin(), m_rooms, found->second);
    }
    else
    {
        m_rooms.push_front(Room{std::string{room_id}, revision, {}, 0U});
        m_index.emplace(m_rooms.front().room_id, m_rooms.begin());
        recount(m_rooms.front());
    }
    auto& room = m_rooms.front();
    if (room.state_revision == revision)
    {
        return room;
    }
    for (auto index = std::size_t{0U}; index < room.texts.size(); ++index)
    {
        auto& text = room.texts[index];
        if (!text.has_value())
        {
            continue;
        }
        auto const* const event = current_event(store, room_id, static_cast<PublicRoomField>(index));
        auto const same = event == nullptr
                              ? text->event_id.empty()
                              : text->event_id == event->event_id && text->event_bytes == event->json.size();
        if (!same)
        {
            text.reset();
        }
    }
    room.state_revision = revision;
    recount(room);
    return room;
}

auto PublicRoomSummaryCache::recount(Room& room) -> void
{
    // The room, its place in the list and the index, and what its strings allocate.
    constexpr auto node_bytes = std::size_t{128U};
    auto const before = room.bytes;
    room.bytes = sizeof(Room) + node_bytes + room.room_id.size();
    for (auto const& text : room.texts)
    {
        room.bytes += text.has_value() ? text->event_id.size() + text->text.size() : 0U;
    }
    m_bytes = m_bytes - before + room.bytes;
    // The first room is the one in use.
    while (m_rooms.size() > 1U && (m_rooms.size() > m_max_rooms || m_bytes > m_max_bytes))
    {
        m_bytes -= m_rooms.back().bytes;
        m_index.erase(m_rooms.back().room_id);
        m_rooms.pop_back();
    }
}

auto PublicRoomSummaryCache::cost_of(database::PersistentStore const& store, std::string_view room_id,
                                     std::span<PublicRoomField const> fields) -> PublicRoomReadCost
{
    auto cost = PublicRoomReadCost{};
    auto const& room = current(store, room_id);
    for (auto const field : fields)
    {
        if (auto const& kept = room.texts[static_cast<std::size_t>(field)]; kept.has_value())
        {
            cost.bytes += kept_text_cost + std::max(kept->text.size(), kept->token_bytes);
        }
        else if (auto const* const event = current_event(store, room_id, field); event != nullptr)
        {
            cost.bytes += event->json.size();
            cost.values += most_values(event->json);
        }
    }
    return cost;
}

auto PublicRoomSummaryCache::read(database::PersistentStore const& store, std::string_view room_id,
                                  PublicRoomField field) -> std::optional<std::string>
{
    auto& room = current(store, room_id);
    auto& kept = room.texts[static_cast<std::size_t>(field)];
    if (kept.has_value() && kept->token_bytes == 0U)
    {
        return kept->present ? std::optional{kept->text} : std::nullopt;
    }
    auto const* const event = current_event(store, room_id, field);
    if (kept.has_value() && event != nullptr)
    {
        return decoded(std::string_view{event->json}.substr(kept->token_offset, kept->token_bytes));
    }

    auto read = PublicRoomText{};
    auto answer = std::optional<std::string>{};
    if (event != nullptr)
    {
        ++m_parsed_events;
        auto const parsed = canonicaljson::parse_lossless(event->json);
        if (parsed.error == canonicaljson::ParseError::memory_unavailable)
        {
            return std::nullopt; // says nothing about the event, so nothing is kept
        }
        read.event_id = event->event_id;
        read.event_bytes = event->json.size();
        auto const* const text = parsed.error == canonicaljson::ParseError::none
                                     ? string_of(member_of(member_of(&parsed.value, "content"), source_of(field).key))
                                     : nullptr;
        if (text != nullptr)
        {
            answer = *text;
            read.present = true;
            if (text->size() <= max_kept_text_bytes)
            {
                read.text = *text;
            }
            else if (!locate(event->json, *text, read))
            {
                return answer;
            }
        }
    }
    kept = std::move(read);
    recount(room);
    return answer;
}

auto PublicRoomSummaryCache::clear() noexcept -> void
{
    m_index.clear();
    m_rooms.clear();
    m_bytes = 0U;
}

auto PublicRoomSummaryCache::parsed_events() const noexcept -> std::uint64_t
{
    return m_parsed_events;
}

auto PublicRoomSummaryCache::rooms() const noexcept -> std::size_t
{
    return m_rooms.size();
}

auto PublicRoomSummaryCache::bytes() const noexcept -> std::size_t
{
    return m_bytes;
}

} // namespace merovingian::homeserver
