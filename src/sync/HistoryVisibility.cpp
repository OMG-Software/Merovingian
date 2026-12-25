// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/HistoryVisibility.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/SerializedJson.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentStickyEvent.hpp"
#include "merovingian/database/StickyEventView.hpp"
#include "merovingian/events/Limits.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/GroupLookup.hpp"
#include "merovingian/sync/HistoryVisibilityValue.hpp"
#include "merovingian/sync/StateGroupLookup.hpp"

#include <algorithm>
#include <functional>
#include <string>
#include <unordered_set>
#include <utility>
#include <variant>

namespace merovingian::sync
{

namespace
{

    constexpr auto history_visibility_type = std::string_view{"m.room.history_visibility"};
    constexpr auto member_type = std::string_view{"m.room.member"};

    // Whether a stored event's JSON is an m.room.member event whose state_key is `user_id`.
    [[nodiscard]] auto is_membership_of(std::string_view event_json, std::string_view user_id) -> bool
    {
        auto const parsed = canonicaljson::parse_lossless(event_json);
        auto const* event = std::get_if<canonicaljson::Object>(&parsed.value.storage());
        if (parsed.error != canonicaljson::ParseError::none || event == nullptr)
        {
            return false;
        }
        auto type_matches = false;
        auto key_matches = false;
        for (auto const& member : *event)
        {
            auto const* text = std::get_if<std::string>(&member.value->storage());
            if (member.key == "type")
            {
                type_matches = text != nullptr && *text == member_type;
            }
            else if (member.key == "state_key")
            {
                key_matches = text != nullptr && *text == user_id;
            }
        }
        return type_matches && key_matches;
    }

    // Lends `reads` to a filter for as long as this lives.
    class LentBudget final
    {
    public:
        LentBudget(EventReadBudget*& slot, EventReadBudget& reads) noexcept
            : m_slot{slot}
        {
            m_slot = &reads;
        }
        ~LentBudget()
        {
            m_slot = nullptr;
        }
        LentBudget(LentBudget const&) = delete;
        LentBudget(LentBudget&&) = delete;
        auto operator=(LentBudget const&) -> LentBudget& = delete;
        auto operator=(LentBudget&&) -> LentBudget& = delete;

    private:
        EventReadBudget*& m_slot;
    };

    // The string at `content.<key>` of a parsed event.
    [[nodiscard]] auto content_string_of(canonicaljson::Value const& parsed, std::string_view key)
        -> std::optional<std::string>
    {
        auto const* event = std::get_if<canonicaljson::Object>(&parsed.storage());
        if (event == nullptr)
        {
            return std::nullopt;
        }
        for (auto const& member : *event)
        {
            if (member.key != "content")
            {
                continue;
            }
            auto const* content = std::get_if<canonicaljson::Object>(&member.value->storage());
            // Text that is already serialised hides the value. The strictest one stands for it, never the default
            // (ADR-0909).
            if (std::holds_alternative<canonicaljson::SerializedJson>(member.value->storage()))
            {
                return key == "history_visibility" ? std::optional<std::string>{"joined"} : std::nullopt;
            }
            if (content == nullptr)
            {
                return std::nullopt;
            }
            for (auto const& field : *content)
            {
                if (field.key == key)
                {
                    auto const* text = std::get_if<std::string>(&field.value->storage());
                    return text == nullptr ? std::nullopt : std::optional<std::string>{*text};
                }
            }
            return std::nullopt;
        }
        return std::nullopt;
    }

    // The string at `content.<key>` of a stored event's JSON.
    [[nodiscard]] auto content_string_of(std::string_view event_json, std::string_view key)
        -> std::optional<std::string>
    {
        auto const parsed = canonicaljson::parse_lossless(event_json);
        return parsed.error == canonicaljson::ParseError::none ? content_string_of(parsed.value, key) : std::nullopt;
    }

    [[nodiscard]] auto event_is_withheld(database::PersistentEvent const& event) noexcept -> bool
    {
        // ADR-0064 phase B2: a rejected or soft-failed event is never relayed to clients.
        return event.status == "rejected" || event.status == "soft_failed";
    }

} // namespace

auto parse_history_visibility(std::string_view value) noexcept -> HistoryVisibilityValue
{
    if (value == "world_readable")
    {
        return HistoryVisibilityValue::world_readable;
    }
    if (value == "invited")
    {
        return HistoryVisibilityValue::invited;
    }
    if (value == "joined")
    {
        return HistoryVisibilityValue::joined;
    }
    return HistoryVisibilityValue::shared;
}

auto current_history_visibility(database::PersistentStore const& store, std::string_view room_id)
    -> HistoryVisibilityValue
{
    for (auto const& state : store.state)
    {
        if (state.room_id != room_id || state.event_type != history_visibility_type || !state.state_key.empty())
        {
            continue;
        }
        auto const event = store.events.find(state.event_id);
        if (event != store.events.end())
        {
            auto const value = content_string_of(event->json, "history_visibility");
            return value.has_value() ? parse_history_visibility(*value) : HistoryVisibilityValue::shared;
        }
        return HistoryVisibilityValue::shared;
    }
    return HistoryVisibilityValue::shared;
}

auto room_is_world_readable(database::PersistentStore const& store, std::string_view room_id) -> bool
{
    return current_history_visibility(store, room_id) == HistoryVisibilityValue::world_readable;
}

HistoryVisibility::HistoryVisibility(database::PersistentStore const& store, std::string_view user_id)
    : store_{store}
    , user_id_{user_id}
{
}

auto HistoryVisibility::find_event(std::string_view event_id) -> database::PersistentEvent const*
{
    auto const found = store_.events.find(event_id);
    return found == store_.events.end() ? nullptr : &*found;
}

auto HistoryVisibility::state_group_of(std::string_view event_id) -> std::optional<std::string_view>
{
    return store_.event_state_groups.state_group_of(event_id);
}

auto HistoryVisibility::has_state_group(std::string_view event_id) -> bool
{
    return state_group_of(event_id).has_value();
}

// Finds the event ID that `group_id`'s full state holds for (event_type, state_key); see lookup_state_in_group.
auto HistoryVisibility::lookup_in_group(std::string_view group_id, std::string_view event_type,
                                        std::string_view state_key) -> LookupResult
{
    auto const result = lookup_state_in_group(store_, group_id, event_type, state_key);
    switch (result.outcome)
    {
    case GroupLookup::found:
        return {Lookup::found, result.event_id};
    case GroupLookup::absent:
        return {Lookup::absent, {}};
    case GroupLookup::broken:
        break;
    }
    return {Lookup::broken, {}};
}

auto HistoryVisibility::content_string(std::string_view event_id, std::string_view key) -> std::optional<std::string>
{
    auto cache_key = std::string{event_id};
    cache_key.push_back('\0');
    cache_key.append(key);
    if (auto const cached = content_cache_.find(cache_key); cached != content_cache_.end())
    {
        return cached->second;
    }
    auto const* event = find_event(event_id);
    auto value = std::optional<std::string>{};
    if (event != nullptr && reads_ != nullptr)
    {
        auto const parsed = reads_->parse(*event);
        if (!parsed.has_value())
        {
            // Not kept: the value is not known. can_see() answers "not visible" once a read was refused.
            return std::nullopt;
        }
        value = content_string_of(parsed.value(), key);
    }
    else if (event != nullptr)
    {
        value = content_string_of(event->json, key);
    }
    content_cache_.emplace(std::move(cache_key), value);
    return value;
}

auto HistoryVisibility::view_of_group(std::string_view group_id) -> GroupView const&
{
    auto const key = std::string{group_id};
    if (auto const cached = group_views_.find(key); cached != group_views_.end())
    {
        return cached->second;
    }
    auto view = GroupView{};
    auto const visibility_event = lookup_in_group(group_id, history_visibility_type, "");
    auto const member_event = lookup_in_group(group_id, member_type, user_id_);
    if (visibility_event.outcome != Lookup::broken && member_event.outcome != Lookup::broken)
    {
        view.valid = true;
        if (visibility_event.outcome == Lookup::found)
        {
            if (find_event(visibility_event.event_id) == nullptr)
            {
                view.valid = false; // the group names an event this store does not hold
            }
            else if (auto const value = content_string(visibility_event.event_id, "history_visibility");
                     value.has_value())
            {
                view.visibility = parse_history_visibility(*value);
            }
        }
        if (view.valid && member_event.outcome == Lookup::found)
        {
            if (find_event(member_event.event_id) == nullptr)
            {
                view.valid = false;
            }
            else if (auto const value = content_string(member_event.event_id, "membership"); value.has_value())
            {
                view.membership = *value;
            }
        }
    }
    return group_views_.emplace(key, std::move(view)).first->second;
}

// The depth of the newest accepted `join` event of the user in `room_id`: its place in the room's
// history (ADR-0308). Every `m.room.member` event of the user that was ever part of a room's state is
// named by some state group row (or by the current state), so scanning those rows finds them without
// parsing the room's events.
auto HistoryVisibility::max_join_depth(std::string_view room_id) -> std::optional<std::uint64_t>
{
    auto const key = std::string{room_id};
    if (auto const cached = join_depths_.find(key); cached != join_depths_.end())
    {
        return cached->second;
    }
    auto candidates = std::unordered_set<std::string_view>{};
    for (auto const& entry : store_.state_group_state)
    {
        if (entry.event_type == member_type && entry.state_key == user_id_)
        {
            candidates.insert(entry.event_id);
        }
    }
    for (auto const& state : store_.state)
    {
        if (state.room_id == room_id && state.event_type == member_type && state.state_key == user_id_)
        {
            candidates.insert(state.event_id);
        }
    }
    // Deepest first, and no further than the depth of the first join: each one read is a parse, and a user may have
    // changed their profile in the room any number of times (ADR-0977).
    auto held = std::vector<std::reference_wrapper<database::PersistentEvent const>>{};
    for (auto const candidate : candidates)
    {
        auto const* event = find_event(candidate);
        if (event != nullptr && event->room_id == room_id && !event_is_withheld(*event))
        {
            held.push_back(std::cref(*event));
        }
    }
    std::ranges::sort(held, std::ranges::greater{}, [](database::PersistentEvent const& event) noexcept {
        return event.depth;
    });
    auto newest = std::optional<std::uint64_t>{};
    auto newest_ids = std::vector<std::string_view>{};
    for (database::PersistentEvent const& event : held)
    {
        if (newest.has_value() && event.depth < *newest)
        {
            break;
        }
        if (content_string(event.event_id, "membership") == std::optional<std::string>{"join"})
        {
            newest = event.depth;
            newest_ids.push_back(event.event_id);
        }
    }
    join_depths_.emplace(key, newest);
    newest_join_ids_.emplace(key, std::move(newest_ids));
    return newest;
}

// The chain of the user's m.room.member events, walked back from their current one through the
// recorded predecessors. A user with no member state at all has an empty (determined) timeline.
// A missing event, a cycle or a chain past the bound is undeterminable.
auto HistoryVisibility::membership_timeline(std::string_view room_id)
    -> std::optional<std::vector<MembershipStep>> const&
{
    auto const key = std::string{room_id};
    if (auto const cached = membership_timelines_.find(key); cached != membership_timelines_.end())
    {
        return cached->second;
    }
    auto timeline = std::optional<std::vector<MembershipStep>>{std::vector<MembershipStep>{}};
    // Copied out: `current` below is a view, and the walk moves it on to rows of the store.
    auto const current_member_event = database::find_current_state_event_id(store_, room_id, member_type, user_id_);
    auto current = current_member_event.has_value() ? std::string_view{*current_member_event} : std::string_view{};
    constexpr auto max_chain = std::size_t{4096U};
    auto steps = std::size_t{0U};
    while (!current.empty())
    {
        auto const* event = find_event(current);
        if (event == nullptr || event->room_id != room_id || ++steps > max_chain)
        {
            timeline = std::nullopt;
            break;
        }
        if (!event_is_withheld(*event))
        {
            auto const membership = content_string(current, "membership");
            if (!membership.has_value())
            {
                timeline = std::nullopt;
                break;
            }
            timeline->push_back({event->stream_ordering, *membership});
        }
        auto const* transition = database::find_state_transition(store_, room_id, member_type, user_id_, current);
        if (transition == nullptr)
        {
            break;
        }
        current = transition->previous_event_id;
    }
    if (timeline.has_value())
    {
        std::ranges::sort(*timeline, {}, &MembershipStep::ordering);
    }
    return membership_timelines_.emplace(key, std::move(timeline)).first->second;
}

auto HistoryVisibility::joined_when_sent(database::PersistentEvent const& event) -> bool
{
    auto const& timeline = membership_timeline(event.room_id);
    if (!timeline.has_value())
    {
        return false;
    }
    auto latest = std::string_view{};
    for (auto const& step : *timeline)
    {
        if (step.ordering > event.stream_ordering)
        {
            break;
        }
        latest = step.membership;
    }
    return latest == "join";
}

auto HistoryVisibility::membership_at(database::PersistentEvent const& event) -> std::optional<std::string>
{
    if (auto const group_id = state_group_of(event.event_id); group_id.has_value())
    {
        auto const& view = view_of_group(*group_id);
        if (!view.valid)
        {
            return std::nullopt;
        }
        return view.membership.empty() ? std::string{"leave"} : view.membership;
    }
    auto const& timeline = membership_timeline(event.room_id);
    if (!timeline.has_value())
    {
        return std::nullopt;
    }
    auto latest = std::string{"leave"};
    for (auto const& step : *timeline)
    {
        if (step.ordering > event.stream_ordering)
        {
            break;
        }
        latest = step.membership;
    }
    return latest;
}

auto HistoryVisibility::allows(HistoryVisibilityValue visibility, std::string_view membership,
                               database::PersistentEvent const& event) -> bool
{
    if (visibility == HistoryVisibilityValue::world_readable)
    {
        return true; // rule 1
    }
    if (membership == "join")
    {
        return true; // rule 2
    }
    if (visibility == HistoryVisibilityValue::shared)
    {
        // Rule 3: the user joined the room at any point after the event was sent. "After" is the room's
        // history, not this server's: a join deeper than the event comes after it (ADR-0308). The order
        // events were stored in is not it, since an event fetched as history is stored after the join it
        // precedes. Depth stops at 2^53-1, so a join can share a depth with an event it descends from
        // (ADR-0320); a concurrent event of equal depth is not before the join (fails closed).
        auto const joined = max_join_depth(event.room_id);
        if (!joined.has_value() || *joined < event.depth)
        {
            return false;
        }
        if (*joined == event.depth && !ancestors_of_newest_joins(event.room_id).contains(event.event_id))
        {
            return false;
        }
        // Depth is chosen by whoever creates an event, a federated join's by the resident's make_join
        // template, so depth alone could show a user who left events sent after they left. For such a
        // user, an event that descends from their leave is not before their join (ADR-0311).
        auto const& departure = departure_of(event.room_id);
        return !departure.has_value() || !may_descend_from_departure(event, *departure);
    }
    // Rule 4; rule 5 (deny) otherwise.
    return membership == "invite" && visibility == HistoryVisibilityValue::invited;
}

namespace
{

    // The most held events one departure walk visits (ADR-0311) before it gives up and hides the event.
    constexpr auto max_departure_walk = std::size_t{500U};

    // The most held events one walk back from a join visits (ADR-0320) before it stops, leaving the rest hidden.
    constexpr auto max_join_ancestor_walk = std::size_t{500U};

} // namespace

auto HistoryVisibility::ancestors_of_newest_joins(std::string_view room_id)
    -> std::unordered_set<std::string_view> const&
{
    auto const key = std::string{room_id};
    if (auto const cached = join_ancestors_.find(key); cached != join_ancestors_.end())
    {
        return cached->second;
    }
    auto const join_depth = max_join_depth(room_id).value_or(0U);
    auto pending = std::vector<std::string_view>{};
    for (auto const join_id : newest_join_ids_[key])
    {
        if (auto const* join = find_event(join_id); join != nullptr)
        {
            pending.insert(pending.end(), join->prev_event_ids.begin(), join->prev_event_ids.end());
        }
    }
    auto ancestors = std::unordered_set<std::string_view>{};
    auto walked = std::size_t{0U};
    while (!pending.empty() && walked < max_join_ancestor_walk)
    {
        auto const id = pending.back();
        pending.pop_back();
        auto const* ancestor = find_event(id);
        // Below the join's depth the comparison already decides it, so the walk need not go further.
        if (ancestor == nullptr || ancestor->room_id != room_id || ancestor->depth < join_depth ||
            !ancestors.insert(ancestor->event_id).second)
        {
            continue;
        }
        ++walked;
        pending.insert(pending.end(), ancestor->prev_event_ids.begin(), ancestor->prev_event_ids.end());
    }
    return join_ancestors_.emplace(key, std::move(ancestors)).first->second;
}

auto HistoryVisibility::departure_of(std::string_view room_id) -> std::optional<Departure> const&
{
    auto const key = std::string{room_id};
    if (auto const cached = departures_.find(key); cached != departures_.end())
    {
        return cached->second;
    }
    auto departure = std::optional<Departure>{};
    auto const row = std::ranges::find_if(store_.memberships, [&](database::PersistentMembership const& membership) {
        return membership.room_id == room_id && membership.user_id == user_id_;
    });
    if (row != store_.memberships.end() && (row->membership == "leave" || row->membership == "ban"))
    {
        departure.emplace();
        departure->ordering = row->stream_ordering;
        // The leave itself, when it is held as the user's current member state. A federated leave of a room
        // this server is no longer in keeps only the membership row.
        auto const state = std::ranges::find_if(store_.state, [&](database::PersistentStateEvent const& entry) {
            return entry.room_id == room_id && entry.event_type == member_type && entry.state_key == user_id_;
        });
        if (state != store_.state.end())
        {
            auto const membership = content_string(state->event_id, "membership");
            if (membership == std::optional<std::string>{"leave"} || membership == std::optional<std::string>{"ban"})
            {
                departure->event_id = state->event_id;
            }
        }
    }
    return departures_.emplace(key, std::move(departure)).first->second;
}

auto HistoryVisibility::may_descend_from_departure(database::PersistentEvent const& event, Departure const& departure)
    -> bool
{
    // Stored before the user left: nothing built on their leave can have been stored before it.
    if (event.stream_ordering < departure.ordering)
    {
        return false;
    }
    if (!departure.event_id.has_value())
    {
        return true;
    }
    if (event.event_id == *departure.event_id)
    {
        return false;
    }
    auto pending = std::vector<std::string_view>{event.prev_event_ids.begin(), event.prev_event_ids.end()};
    auto visited = std::unordered_set<std::string_view>{};
    auto walked = std::size_t{0U};
    while (!pending.empty())
    {
        auto const id = pending.back();
        pending.pop_back();
        if (id == *departure.event_id)
        {
            return true;
        }
        if (!visited.insert(id).second)
        {
            continue;
        }
        auto const* prev = find_event(id);
        if (prev == nullptr || prev->room_id != event.room_id || prev->stream_ordering < departure.ordering)
        {
            continue;
        }
        if (++walked > max_departure_walk)
        {
            return true;
        }
        pending.insert(pending.end(), prev->prev_event_ids.begin(), prev->prev_event_ids.end());
    }
    return false;
}

auto HistoryVisibility::is_sticky_for_joined_user(database::PersistentEvent const& event) -> bool
{
    if (event.status != "accepted" || store_.sticky_events.size() == 0U)
    {
        return false;
    }
    if (!sticky_now_ms_.has_value())
    {
        sticky_now_ms_ = database::sticky_clock_now_ms(store_);
    }
    auto const* row = store_.sticky_events.find(event.event_id, *sticky_now_ms_);
    if (row == nullptr || row->room_id != event.room_id)
    {
        return false;
    }
    auto const* membership = database::find_membership_row(store_, event.room_id, user_id_);
    return membership != nullptr && membership->membership == "join";
}

auto HistoryVisibility::can_see(database::PersistentEvent const& event) -> bool
{
    if (event_is_withheld(event))
    {
        return false;
    }
    // CSAZ-11. rooms/v3.md "Handling redactions": a redaction is not sent to clients until it has
    // been applied, so a redaction that is waiting for its target, or that does not apply, is
    // never returned by any read path that goes through this check.
    if (database::redaction_is_withheld(store_, event.event_id))
    {
        return false;
    }
    // MSC4354: "History visibility checks MUST NOT be applied to unexpired sticky events ... Any joined user ... is
    // authorised to see unexpired sticky events for the duration they remain sticky" (ADR-0858).
    if (is_sticky_for_joined_user(event))
    {
        return true;
    }
    auto const group_id = state_group_of(event.event_id);
    if (!group_id.has_value())
    {
        // ADR-0304: the user's own membership event held as an outlier (an invite received for a room
        // whose state is not held, or the leave that rejected one, ADR-0294) has no recorded state. The
        // user was sent it already (the invite in /sync, the leave in rooms.leave), so it is theirs to
        // see. This covers no other event and no other user.
        if (event.status == "outlier" && is_membership_of(event.json, user_id_))
        {
            return true;
        }
        // ADR-0415. An outlier with no recorded state was fetched as history (ADR-0069, ADR-0070): its
        // place in the room is unknown and its stream ordering is when it was fetched, so rule 2 cannot be
        // judged from it. Deny. It is judged normally once a later snapshot gives it a state group.
        if (event.status == "outlier")
        {
            return false;
        }
        // No recorded state (history from before ADR-0064, stored as accepted): the visibility at the time
        // cannot be proved, so only rule 2 applies, judged from the user's own membership timeline.
        return joined_when_sent(event);
    }
    auto const& view = view_of_group(*group_id);
    if (!view.valid)
    {
        return false;
    }
    if (allows(view.visibility, view.membership, event))
    {
        return true;
    }

    // Special case: a history_visibility event is visible when the visibility BEFORE it
    // would have allowed the user to see it. The predecessor is the event it replaced.
    if (auto const* transition =
            database::find_state_transition(store_, event.room_id, history_visibility_type, "", event.event_id);
        transition != nullptr)
    {
        auto before = HistoryVisibilityValue::shared; // no earlier event: the default
        auto known = true;
        if (!transition->previous_event_id.empty())
        {
            if (find_event(transition->previous_event_id) == nullptr)
            {
                known = false;
            }
            else if (auto const value = content_string(transition->previous_event_id, "history_visibility");
                     value.has_value())
            {
                before = parse_history_visibility(*value);
            }
        }
        if (known && allows(before, view.membership, event))
        {
            return true;
        }
    }

    // Special case: the user's own m.room.member event is visible when their membership
    // BEFORE it would have allowed them to see it.
    if (auto const* transition =
            database::find_state_transition(store_, event.room_id, member_type, user_id_, event.event_id);
        transition != nullptr)
    {
        auto membership_before = std::string{};
        auto known = true;
        if (!transition->previous_event_id.empty())
        {
            if (find_event(transition->previous_event_id) == nullptr)
            {
                known = false;
            }
            else if (auto const value = content_string(transition->previous_event_id, "membership"); value.has_value())
            {
                membership_before = *value;
            }
        }
        if (known && allows(view.visibility, membership_before, event))
        {
            return true;
        }
    }
    return false;
}

auto HistoryVisibility::can_see(database::PersistentEvent const& event, EventReadBudget& reads) -> bool
{
    if (event.status == "outlier" && !reads.spend_parse(event.json.size()))
    {
        return false; // can_see parses an outlier itself (ADR-0304)
    }
    auto const lent = LentBudget{reads_, reads};
    auto const visible = can_see(event);
    if (reads.refused())
    {
        // Something the answer depends on was not read: hidden (fail closed), and what was derived without it is
        // dropped, because this filter also decides what the request's timelines show.
        forget_room_of(event);
        return false;
    }
    return visible;
}

auto HistoryVisibility::membership_of(std::string_view event_id, EventReadBudget& reads) -> std::optional<std::string>
{
    auto const lent = LentBudget{reads_, reads};
    return content_string(event_id, "membership");
}

auto HistoryVisibility::forget_room_of(database::PersistentEvent const& event) -> void
{
    if (auto const group_id = state_group_of(event.event_id); group_id.has_value())
    {
        group_views_.erase(std::string{*group_id});
    }
    join_depths_.erase(event.room_id);
    newest_join_ids_.erase(event.room_id);
    join_ancestors_.erase(event.room_id);
    departures_.erase(event.room_id);
    membership_timelines_.erase(event.room_id);
}

auto HistoryVisibility::can_see_event_id(std::string_view event_id) -> bool
{
    auto const* event = find_event(event_id);
    return event != nullptr && can_see(*event);
}

} // namespace merovingian::sync
