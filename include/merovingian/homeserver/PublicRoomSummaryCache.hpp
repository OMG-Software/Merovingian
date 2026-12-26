// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/PublicRoomAllowList.hpp"
#include "merovingian/homeserver/PublicRoomField.hpp"
#include "merovingian/homeserver/PublicRoomReadCost.hpp"
#include "merovingian/homeserver/PublicRoomText.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

namespace merovingian::homeserver
{

// The texts that the entries of the room directory, a space hierarchy and a room summary are made from, read from the
// state events once and kept while the room holds the same events (ADR-0981). An unchanged directory is listed and
// searched without parsing an event.
//
// Nothing has to clear it. A room's texts are used while `database::room_state_revision` is the one they were checked
// at. When it moved, each text whose state event is still the same one, with the same JSON by its digest, stays, so a
// join in a room costs its entry no parse.
//
// Its own mutex guards it, because the readers of a federation worker share the lock of the worker's store. Nobody may
// change the store during a call: in main that is what HomeserverRuntime::mutex is held for. The mutex is a leaf.
class PublicRoomSummaryCache final
{
public:
    static constexpr auto default_max_rooms = std::size_t{65'536U};
    static constexpr auto default_max_bytes = std::size_t{64U * 1024U * 1024U};
    // A longer text is read from its event each time, which is a copy and no parse of the event.
    static constexpr auto max_kept_text_bytes = std::size_t{256U};

    // What a kept text costs to read, in bytes of a request's budget, beside its length.
    static constexpr auto kept_text_cost = std::uint64_t{32U};

    PublicRoomSummaryCache() = default;
    PublicRoomSummaryCache(std::size_t max_rooms, std::size_t max_bytes) noexcept;
    ~PublicRoomSummaryCache() = default;

    PublicRoomSummaryCache(PublicRoomSummaryCache const&) = delete;
    auto operator=(PublicRoomSummaryCache const&) -> PublicRoomSummaryCache& = delete;
    PublicRoomSummaryCache(PublicRoomSummaryCache&&) = delete;
    auto operator=(PublicRoomSummaryCache&&) -> PublicRoomSummaryCache& = delete;

    // What `read` of these fields costs now: each event that is not kept once, else the length of the text.
    [[nodiscard]] auto cost_of(database::PersistentStore const& store, std::string_view room_id,
                               std::span<PublicRoomField const> fields) -> PublicRoomReadCost;

    // The text of the field, or nullopt when the room has none. Charge `cost_of` to the request's budget first.
    [[nodiscard]] auto read(database::PersistentStore const& store, std::string_view room_id, PublicRoomField field)
        -> std::optional<std::string>;

    // The `allow` list of the room's join rule, empty when it has none. Charge `cost_of_allow_list` first. It is kept
    // whole: all of it is in a room's summary.
    [[nodiscard]] auto cost_of_allow_list(database::PersistentStore const& store, std::string_view room_id)
        -> PublicRoomReadCost;
    [[nodiscard]] auto read_allow_list(database::PersistentStore const& store, std::string_view room_id)
        -> PublicRoomAllowList;

    // Forgets every room. Needed only when the store itself is replaced, whose revisions start again.
    auto clear() noexcept -> void;

    // State events parsed so far, rooms held and their estimated bytes. For tests and metrics.
    [[nodiscard]] auto parsed_events() const noexcept -> std::uint64_t;
    [[nodiscard]] auto rooms() const noexcept -> std::size_t;
    [[nodiscard]] auto bytes() const noexcept -> std::size_t;

private:
    struct Room final
    {
        std::string room_id{};
        std::uint64_t state_revision{0U};
        std::array<std::optional<PublicRoomText>, public_room_field_count> texts{};
        std::optional<PublicRoomAllowList> allow_list{};
        std::size_t bytes{0U};
    };

    // All of these expect the mutex to be held.
    // The room, first in the list and holding only texts that are still right.
    [[nodiscard]] auto current(database::PersistentStore const& store, std::string_view room_id) -> Room&;
    // Counts the room again after its texts changed, and drops the rooms not used for the longest time.
    auto recount(Room& room) -> void;
    // Parses the event of the field, and keeps what each field of that event says, and the allow list if it has one.
    // The text of the field itself, also when it cannot be kept.
    [[nodiscard]] auto read_event(database::PersistentStore const& store, Room& room, PublicRoomField field)
        -> std::optional<std::string>;

    mutable std::mutex m_mutex{};
    std::size_t m_max_rooms{default_max_rooms};
    std::size_t m_max_bytes{default_max_bytes};
    // Most recently used first.
    std::list<Room> m_rooms{};
    // The keys are views of the rooms' own IDs: a list never moves its elements.
    std::unordered_map<std::string_view, std::list<Room>::iterator> m_index{};
    std::size_t m_bytes{0U};
    std::uint64_t m_parsed_events{0U};
};

} // namespace merovingian::homeserver
