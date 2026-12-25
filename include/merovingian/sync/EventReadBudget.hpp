// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/sync/EventRelation.hpp"
#include "merovingian/sync/ParsedEvent.hpp"

#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace merovingian::database
{
struct PersistentEvent;
} // namespace merovingian::database

namespace merovingian::sync
{

// What the unread counts and read markers of one request may parse between them (ADR-0904). A user may be joined to a
// thousand rooms, so the bound of one room does not bound a request.
//
// Every room the request walks adds `max_unread_bytes_parsed` (512 KiB) to a pool all its rooms share, up to
// `request_unread_pool_bytes`. No room takes more than that share, its two walks (for its markers and for its count)
// together. So a request of 24 rooms or fewer has all of it for each room, and one of more rooms stops at a maximum.
inline constexpr std::size_t request_unread_pool_bytes{12U * 1024U * 1024U};
// What reads outside any room's walk may use, and the smallest pool.
inline constexpr std::size_t request_unread_base_bytes{1024U * 1024U};
// Kept back for each room: what it may still parse when the rooms before it used up the pool.
inline constexpr std::size_t unread_room_reserve_bytes{4U * 1024U};

// The pool of a request that walks `rooms` rooms.
[[nodiscard]] auto unread_pool_bytes(std::size_t rooms) noexcept -> std::size_t;

// The same for the event rows the walks look at, which cost far less than a parse.
inline constexpr std::size_t request_unread_base_rows{64000U};
inline constexpr std::size_t request_unread_full_grant_walks{400U};
inline constexpr std::size_t unread_walk_grant_rows{160U};
inline constexpr std::size_t unread_walk_late_grant_rows{16U};

// A search of an event's text for a key, or a second use of an event kept parsed, costs this many times less than a
// parse of it, so its bytes are charged at this fraction.
inline constexpr std::size_t event_search_cost_divisor{16U};

// The event JSON that reads of unread events may parse under runtime.mutex: the sender chooses how large an event and
// its parents are, so a bound on rows does not bound the work (ADR-0655, ADR-0904). A reader charges it BEFORE each
// parse or search. When a charge is refused it must stop as capped, and must not count the event it was reading.
//
// It also keeps the relation of every parent it was charged for, so a thousand replies to one large event cost one
// parse of it. The relations are never larger than the bytes charged for them.
//
// One request, or the push badges of one hold of runtime.mutex, owns one and lends it by reference. It is not
// thread-safe, and an event it has read must not change while it is in use.
class EventReadBudget final
{
public:
    // A request's budget: the pool above, which grows with the rooms begin_room_walk() names.
    EventReadBudget() noexcept;
    // `bytes` and `rows` in all, however many rooms are walked. The parsed form of the first events read, up to
    // `kept_bytes` of their JSON, is kept, for a caller that reads the same events for several users.
    explicit EventReadBudget(std::size_t bytes, std::size_t rows = request_unread_base_rows,
                             std::size_t kept_bytes = 0U) noexcept;

    // Starts one walk of `room_id`'s events: until the next call, the walk may use at most one room's rows, and what
    // the room's earlier walks left of one room's bytes. Clears `refused`. Without a call, the whole budget is one
    // walk.
    auto begin_room_walk(std::string_view room_id) -> void;
    // The same for a room that no other walk reads.
    auto begin_room_walk() -> void;

    // Charges one event row. False when the walk may read no more rows.
    [[nodiscard]] auto spend_row() noexcept -> bool;
    // Charges the parse of `json_bytes` of event JSON. False, and nothing charged, when they do not fit.
    [[nodiscard]] auto spend_parse(std::size_t json_bytes) noexcept -> bool;
    // Charges a search of, or a copy of, `text_bytes` of event text. False, and nothing charged, when it does not fit.
    [[nodiscard]] auto spend_search(std::size_t text_bytes) noexcept -> bool;

    // The parsed JSON of the stored `event`, charged first; a null Value when it is not valid JSON. No value when
    // the charge was refused.
    [[nodiscard]] auto parse(database::PersistentEvent const& event) -> ParsedEvent;

    // True once this walk was refused a parse or a search.
    [[nodiscard]] auto refused() const noexcept -> bool;
    // True once this walk was refused a row, a parse or a search while it had less than one room's bounds, because the
    // walks before it had used up what the request had. The same walk with a budget of its own could read on; one that
    // reached the room's own bounds could not.
    [[nodiscard]] auto cut_by_request() const noexcept -> bool;
    // Bytes charged in total: a test proves the bound by count, not by time.
    [[nodiscard]] auto bytes_spent() const noexcept -> std::size_t;

    // The relation remembered for the stored event `event_id`, or nullptr. A returned relation lives as long as the
    // budget.
    [[nodiscard]] auto known_relation(std::string_view event_id) const -> EventRelation const*;
    auto remember_relation(std::string_view event_id, EventRelation relation) -> EventRelation const&;

private:
    // What one room may still parse.
    struct RoomShare final
    {
        std::size_t bytes_left{0U};
        // The part of them that does not need the pool.
        std::size_t reserve_left{0U};
    };

    // The share of a room no walk has read yet, which adds its bytes to the pool.
    [[nodiscard]] auto new_room_share() noexcept -> RoomShare;
    // Ends the current walk: keeps what its room has left, and gives the next walk its rows.
    auto next_walk() -> void;

    bool m_per_room;
    std::size_t m_rooms{0U};
    std::size_t m_walks{0U};
    std::size_t m_pool_left;
    std::size_t m_rows_left;
    std::size_t m_walk_rows_left;
    std::size_t m_keep_bytes_left;
    std::size_t m_bytes_spent{0U};
    // Of the room being walked, or without a walk the whole pool.
    RoomShare m_share;
    // The ID of that room, when it has one.
    std::string m_walked_room{};
    std::map<std::string, RoomShare, std::less<>> m_shares{};
    bool m_refused{false};
    bool m_walk_has_all_rows{true};
    bool m_walk_has_all_bytes{true};
    bool m_cut_by_request{false};
    std::map<std::string, EventRelation, std::less<>> m_relations{};
    std::map<std::string, canonicaljson::Value, std::less<>> m_kept{};
};

} // namespace merovingian::sync
