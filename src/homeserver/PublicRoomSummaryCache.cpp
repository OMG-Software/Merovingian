// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/ParseResult.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/crypto/GenericHash.hpp"
#include "merovingian/homeserver/PublicRoomAllowList.hpp"
#include "merovingian/homeserver/RestrictedJoin.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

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
        case PublicRoomField::room_version:
            return {"m.room.create", "room_version"};
        case PublicRoomField::encryption:
            return {"m.room.encryption", "algorithm"};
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

    using EventDigest = std::array<std::uint64_t, 2U>;

    // The first 128 bits of the BLAKE2b digest of an event's JSON. A cryptographic one, because senders choose the
    // JSON. nullopt when it cannot be made: what is read from the event is then not kept.
    [[nodiscard]] auto digest_of(std::string_view json) -> std::optional<EventDigest>
    {
        constexpr auto digits = std::size_t{16U};
        auto const hex = crypto::hash_bytes_to_hex(json);
        if (!hex.has_value() || hex->size() < 2U * digits)
        {
            return std::nullopt;
        }
        auto digest = EventDigest{};
        auto const* first = hex->data();
        for (auto& part : digest)
        {
            if (std::from_chars(first, first + digits, part, 16).ec != std::errc{})
            {
                return std::nullopt;
            }
            first += digits;
        }
        return digest;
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

    // The rooms that an `allow` list names, as RestrictedJoin.cpp counts its entries.
    auto read_allowed_rooms(canonicaljson::Value const* allow, PublicRoomAllowList& list) -> void
    {
        auto const* const entries = allow == nullptr ? nullptr : std::get_if<canonicaljson::Array>(&allow->storage());
        if (entries == nullptr)
        {
            return;
        }
        auto examined = std::size_t{0U};
        for (auto const& entry : *entries)
        {
            auto const judged = ++examined <= max_restricted_join_conditions;
            auto const* const type = string_of(member_of(&entry, "type"));
            auto const* const room_id = string_of(member_of(&entry, "room_id"));
            if (type == nullptr || *type != "m.room_membership" || room_id == nullptr)
            {
                continue;
            }
            list.room_ids.push_back(*room_id);
            list.judged += judged ? 1U : 0U;
        }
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
        m_rooms.push_front(Room{std::string{room_id}, revision, {}, {}, 0U});
        m_index.emplace(m_rooms.front().room_id, m_rooms.begin());
        recount(m_rooms.front());
    }
    auto& room = m_rooms.front();
    if (room.state_revision == revision)
    {
        return room;
    }
    auto const drop_if_changed = [&](auto& kept, PublicRoomField field) {
        if (!kept.has_value())
        {
            return;
        }
        auto const* const event = current_event(store, room_id, field);
        if (event == nullptr ? !kept->event_id.empty()
                             : kept->event_id != event->event_id || digest_of(event->json) != kept->event_digest)
        {
            kept.reset();
        }
    };
    for (auto index = std::size_t{0U}; index < room.texts.size(); ++index)
    {
        drop_if_changed(room.texts[index], static_cast<PublicRoomField>(index));
    }
    drop_if_changed(room.allow_list, PublicRoomField::join_rule);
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
    if (room.allow_list.has_value())
    {
        room.bytes += room.allow_list->event_id.size() + room.allow_list->room_ids.capacity() * sizeof(std::string);
        for (auto const& allowed : room.allow_list->room_ids)
        {
            room.bytes += allowed.size();
        }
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
    auto const lock = std::lock_guard{m_mutex};
    auto cost = PublicRoomReadCost{};
    auto parsed = std::vector<std::string_view>{};
    auto const& room = current(store, room_id);
    for (auto const field : fields)
    {
        if (auto const& kept = room.texts[static_cast<std::size_t>(field)]; kept.has_value())
        {
            cost.bytes += kept_text_cost + std::max(kept->text.size(), kept->token_bytes);
            continue;
        }
        auto const* const event = current_event(store, room_id, field);
        if (event == nullptr || std::ranges::find(parsed, source_of(field).event_type) != parsed.end())
        {
            continue;
        }
        parsed.push_back(source_of(field).event_type);
        auto const parse = parse_cost_of(event->json);
        cost.bytes += parse.bytes;
        cost.values += parse.values;
    }
    return cost;
}

auto PublicRoomSummaryCache::read(database::PersistentStore const& store, std::string_view room_id,
                                  PublicRoomField field) -> std::optional<std::string>
{
    auto const lock = std::lock_guard{m_mutex};
    auto& room = current(store, room_id);
    auto const& kept = room.texts[static_cast<std::size_t>(field)];
    if (kept.has_value() && kept->token_bytes == 0U)
    {
        return kept->present ? std::optional{kept->text} : std::nullopt;
    }
    if (auto const* const event = current_event(store, room_id, field); kept.has_value() && event != nullptr)
    {
        return decoded(std::string_view{event->json}.substr(kept->token_offset, kept->token_bytes));
    }
    return read_event(store, room, field);
}

auto PublicRoomSummaryCache::read_event(database::PersistentStore const& store, Room& room, PublicRoomField field)
    -> std::optional<std::string>
{
    auto const event_type = source_of(field).event_type;
    auto const* const event = current_event(store, room.room_id, field);
    auto parsed = canonicaljson::ParseResult{};
    if (event != nullptr)
    {
        ++m_parsed_events;
        parsed = canonicaljson::parse_lossless(event->json);
        if (parsed.error == canonicaljson::ParseError::memory_unavailable)
        {
            return std::nullopt; // says nothing about the event, so nothing is kept
        }
    }
    auto const* const content = event != nullptr && parsed.error == canonicaljson::ParseError::none
                                    ? member_of(&parsed.value, "content")
                                    : nullptr;
    auto const digest = event == nullptr ? std::optional{EventDigest{}} : digest_of(event->json);
    auto answer = std::optional<std::string>{};
    for (auto index = std::size_t{0U}; index < room.texts.size(); ++index)
    {
        auto const other = source_of(static_cast<PublicRoomField>(index));
        if (other.event_type != event_type)
        {
            continue;
        }
        auto read = PublicRoomText{};
        auto keep = digest.has_value();
        if (event != nullptr)
        {
            read.event_id = event->event_id;
            read.event_digest = digest.value_or(EventDigest{});
        }
        if (auto const* const text = string_of(member_of(content, other.key)); text != nullptr)
        {
            if (index == static_cast<std::size_t>(field))
            {
                answer = *text;
            }
            read.present = true;
            if (text->size() <= max_kept_text_bytes)
            {
                read.text = *text;
            }
            else
            {
                keep = locate(event->json, *text, read) && keep;
            }
        }
        if (keep)
        {
            room.texts[index] = std::move(read);
        }
    }
    if (field == PublicRoomField::join_rule)
    {
        auto list = PublicRoomAllowList{};
        if (event != nullptr)
        {
            list.event_id = event->event_id;
            list.event_digest = digest.value_or(EventDigest{});
        }
        read_allowed_rooms(member_of(content, "allow"), list);
        room.allow_list = std::move(list);
    }
    recount(room);
    return answer;
}

auto PublicRoomSummaryCache::cost_of_allow_list(database::PersistentStore const& store, std::string_view room_id)
    -> PublicRoomReadCost
{
    auto const lock = std::lock_guard{m_mutex};
    auto const& room = current(store, room_id);
    if (!room.allow_list.has_value())
    {
        auto const* const event = current_event(store, room_id, PublicRoomField::join_rule);
        return event == nullptr ? PublicRoomReadCost{} : parse_cost_of(event->json);
    }
    auto cost = PublicRoomReadCost{};
    for (auto const& allowed : room.allow_list->room_ids)
    {
        cost.bytes += kept_text_cost + allowed.size();
    }
    return cost;
}

auto PublicRoomSummaryCache::read_allow_list(database::PersistentStore const& store, std::string_view room_id)
    -> PublicRoomAllowList
{
    auto const lock = std::lock_guard{m_mutex};
    auto& room = current(store, room_id);
    if (!room.allow_list.has_value())
    {
        std::ignore = read_event(store, room, PublicRoomField::join_rule);
    }
    return room.allow_list.value_or(PublicRoomAllowList{});
}

auto PublicRoomSummaryCache::clear() noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_index.clear();
    m_rooms.clear();
    m_bytes = 0U;
}

auto PublicRoomSummaryCache::parsed_events() const noexcept -> std::uint64_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_parsed_events;
}

auto PublicRoomSummaryCache::rooms() const noexcept -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_rooms.size();
}

auto PublicRoomSummaryCache::bytes() const noexcept -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_bytes;
}

} // namespace merovingian::homeserver
