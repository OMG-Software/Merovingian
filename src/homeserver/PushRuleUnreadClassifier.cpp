// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PushRuleUnreadClassifier.hpp"

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/homeserver/StoredPushRules.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"
#include "merovingian/push/PushRules.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/ParsedEvent.hpp"
#include "merovingian/sync/ReadMarkers.hpp"
#include "merovingian/trust_safety/IgnoreList.hpp"

#include <algorithm>
#include <cstddef>
#include <functional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto string_field(canonicaljson::Object const& object, std::string_view key) noexcept
        -> std::string const*
    {
        auto const found = std::ranges::find_if(object, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key;
        });
        return found == object.end() ? nullptr : std::get_if<std::string>(&found->value->storage());
    }

    [[nodiscard]] auto object_field(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Object const*
    {
        auto const found = std::ranges::find_if(object, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key;
        });
        return found == object.end() ? nullptr : std::get_if<canonicaljson::Object>(&found->value->storage());
    }

    // The transition the parsed `event` is, for a row already known to be accepted and of the room asked about.
    [[nodiscard]] auto transition_of(canonicaljson::Value const& event, std::uint64_t stream_ordering,
                                     std::string_view user) -> std::optional<std::pair<std::uint64_t, bool>>
    {
        auto const* root = std::get_if<canonicaljson::Object>(&event.storage());
        auto const* type = root == nullptr ? nullptr : string_field(*root, "type");
        auto const* state_key = root == nullptr ? nullptr : string_field(*root, "state_key");
        if (type == nullptr || *type != "m.room.member" || state_key == nullptr || *state_key != user)
        {
            return std::nullopt;
        }
        auto const* content = object_field(*root, "content");
        auto const* membership = content == nullptr ? nullptr : string_field(*content, "membership");
        return std::pair{stream_ordering, membership != nullptr && *membership == "join"};
    }

    [[nodiscard]] auto names_member_event_of(std::string_view event_json, std::string_view user) noexcept -> bool
    {
        return event_json.find("m.room.member") != std::string_view::npos &&
               event_json.find(user) != std::string_view::npos;
    }

    // The join start of a room with no current member row for the user (a row store written without state), from the
    // room's newest rows, newest first, down to the first member event at or below `floor`.
    [[nodiscard]] auto join_start_of_newest_rows(database::PersistentStore const& store, std::string_view room_id,
                                                 std::string_view user, std::uint64_t floor,
                                                 sync::EventReadBudget& reads) -> std::optional<std::uint64_t>
    {
        auto transitions = std::vector<std::pair<std::uint64_t, bool>>{};
        auto const rows = store.events.room_in_stream_order(room_id);
        auto examined = std::size_t{0U};
        for (auto row = rows.end(); row != rows.begin() && examined < sync::max_unread_rows_examined;)
        {
            --row;
            ++examined;
            auto const& event = *row;
            if (event.status != "accepted")
            {
                continue;
            }
            if (!reads.spend_search(event.json.size()))
            {
                return std::nullopt;
            }
            if (!names_member_event_of(event.json, user))
            {
                continue;
            }
            auto const parsed = reads.parse(event);
            if (!parsed.has_value())
            {
                return std::nullopt;
            }
            if (auto const transition = transition_of(parsed.value(), event.stream_ordering, user);
                transition.has_value())
            {
                transitions.push_back(*transition);
                if (transition->first <= floor)
                {
                    break;
                }
            }
        }
        return join_start_from(std::move(transitions));
    }

    // `ruleset` with the ignore list `user` stored.
    [[nodiscard]] auto recipient_rules(database::PersistentStore const& store, std::string_view user,
                                       push::PushRuleset ruleset) -> PushRecipientRules
    {
        return {std::move(ruleset), trust_safety::resolve_ignored_users(store, user)};
    }

} // namespace

auto member_transition(database::PersistentEvent const& event, std::string_view room_id, std::string_view user)
    -> std::optional<std::pair<std::uint64_t, bool>>
{
    // Only accepted membership changes moved the user: a rejected or soft-failed leave did not.
    if (event.room_id != room_id || event.status != "accepted" || !names_member_event_of(event.json, user))
    {
        return std::nullopt;
    }
    auto const parsed = canonicaljson::parse_lossless(event.json);
    return parsed.error == canonicaljson::ParseError::none ? transition_of(parsed.value, event.stream_ordering, user)
                                                           : std::nullopt;
}

auto current_join_start(database::PersistentStore const& store, std::string_view room_id, std::string_view user)
    -> std::optional<std::uint64_t>
{
    auto transitions = std::vector<std::pair<std::uint64_t, bool>>{};
    for (auto const& event : store.events)
    {
        if (auto transition = member_transition(event, room_id, user); transition.has_value())
        {
            transitions.push_back(*transition);
        }
    }
    return join_start_from(std::move(transitions));
}

auto join_start_from(std::vector<std::pair<std::uint64_t, bool>> transitions) -> std::optional<std::uint64_t>
{
    std::ranges::sort(transitions);
    auto start = std::optional<std::uint64_t>{};
    for (auto const& [stream_ordering, is_join] : transitions)
    {
        if (!is_join)
        {
            start.reset();
        }
        else if (!start.has_value())
        {
            start = stream_ordering;
        }
    }
    return start;
}

PushRuleUnreadClassifier::PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user,
                                                   std::size_t max_user_rules)
    : store_{store}
    , user_{user}
    , owned_rules_{recipient_rules(store, user, load_push_ruleset(store, user, max_user_rules))}
    , rules_{*owned_rules_}
    , owned_visibility_{std::in_place, store, user}
    , visibility_{*owned_visibility_}
{
}

PushRuleUnreadClassifier::PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user,
                                                   std::size_t max_user_rules, sync::HistoryVisibility& visibility)
    : store_{store}
    , user_{user}
    , owned_rules_{recipient_rules(store, user, load_push_ruleset(store, user, max_user_rules))}
    , rules_{*owned_rules_}
    , owned_visibility_{}
    , visibility_{visibility}
{
}

auto PushRuleUnreadClassifier::visible(database::PersistentEvent const& event, sync::EventReadBudget& reads) -> bool
{
    // Ignoring Users: "the client will no longer receive events sent by that user", with the
    // exception of state events. The sender is looked up first, so only an ignored sender's event costs
    // anything here, and an event whose text has no `state_key` costs a search and no parse: an ignored
    // sender's large messages do not use up the reads of the others' (ADR-0904).
    if (rules_.get().ignored_users.contains(event.sender_user_id))
    {
        if (!reads.spend_search(event.json.size()) || event.json.find("\"state_key\"") == std::string::npos)
        {
            return false;
        }
        if (!reads.spend_parse(event.json.size()) ||
            trust_safety::is_delivery_suppressed(rules_.get().ignored_users, event.sender_user_id,
                                                 trust_safety::event_json_is_state_event(event.json)))
        {
            return false;
        }
    }
    return visibility_.get().can_see(event, reads);
}

PushRuleUnreadClassifier::PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user,
                                                   push::PushRuleset ruleset)
    : store_{store}
    , user_{user}
    , owned_rules_{recipient_rules(store, user, std::move(ruleset))}
    , rules_{*owned_rules_}
    , owned_visibility_{std::in_place, store, user}
    , visibility_{*owned_visibility_}
{
}

PushRuleUnreadClassifier::PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user,
                                                   PushRecipientRules const& rules)
    : store_{store}
    , user_{user}
    , owned_rules_{}
    , rules_{rules}
    , owned_visibility_{std::in_place, store, user}
    , visibility_{*owned_visibility_}
{
}

auto PushRuleUnreadClassifier::counted_after(std::string_view room_id, std::uint64_t floor,
                                             sync::EventReadBudget& reads) -> std::optional<std::uint64_t>
{
    // A start found for a lower floor holds for a higher one.
    if (auto const cached = join_starts_.find(room_id); cached != join_starts_.end() && cached->second.floor <= floor)
    {
        return cached->second.start;
    }
    auto const start = join_start(room_id, floor, reads);
    if (reads.refused())
    {
        // Not known, so nothing is counted: a start read from part of the user's member events could be too low.
        return std::nullopt;
    }
    join_starts_.insert_or_assign(std::string{room_id}, JoinStart{floor, start});
    return start;
}

// current_join_start's answer without a walk of the events (ADR-0617): the user's member events, from the current one
// back through their recorded predecessors, to the last that is not a join, or to the first join at or below `floor`.
// So a user who has read the room costs one small parse, however often their profile changed. At most the unread budget
// of events are read: a join older than that is older than any row a count reads.
auto PushRuleUnreadClassifier::join_start(std::string_view room_id, std::uint64_t floor, sync::EventReadBudget& reads)
    -> std::optional<std::uint64_t>
{
    auto const& store = store_.get();
    auto current = database::find_current_state_event_id(store, room_id, "m.room.member", user_);
    if (!current.has_value())
    {
        return join_start_of_newest_rows(store, room_id, user_, floor, reads);
    }
    auto start = std::optional<std::uint64_t>{};
    for (auto steps = std::size_t{0U}; current.has_value() && steps < sync::max_unread_rows_examined; ++steps)
    {
        auto const* event = visibility_.get().find_event(*current);
        if (event == nullptr)
        {
            break;
        }
        // Only accepted membership changes moved the user.
        if (event->room_id == room_id && event->status == "accepted")
        {
            auto const membership = visibility_.get().membership_of(*current, reads);
            if (reads.refused() || membership != std::optional<std::string>{"join"})
            {
                break;
            }
            start = event->stream_ordering;
            if (*start <= floor)
            {
                break;
            }
        }
        auto const* const step = database::find_state_transition(store, room_id, "m.room.member", user_, *current);
        current = step == nullptr || step->previous_event_id.empty()
                      ? std::nullopt
                      : std::optional<std::string>{step->previous_event_id};
    }
    return start;
}

auto PushRuleUnreadClassifier::table_walks() const noexcept -> std::uint64_t
{
    return table_walks_;
}

auto PushRuleUnreadClassifier::classify(std::string_view room_id, canonicaljson::Value const& event,
                                        sync::EventReadBudget& reads) -> sync::UnreadEventOutcome
{
    auto const* root = std::get_if<canonicaljson::Object>(&event.storage());
    auto const* sender = root == nullptr ? nullptr : string_field(*root, "sender");
    if (sender == nullptr)
    {
        return {};
    }
    auto* facts = room(room_id, reads);
    if (facts == nullptr)
    {
        return {};
    }
    auto const level = facts->user_levels.find(*sender);
    auto& context = facts->context;
    context.sender_power_level = level == facts->user_levels.end() ? facts->users_default_level : level->second;
    auto const result = evaluation_budget_.has_value()
                            ? push::evaluate_push_rules(rules_.get().ruleset, event, context, evaluation_budget_->get())
                            : push::evaluate_push_rules(rules_.get().ruleset, event, context);
    return {result.notify, result.notify && result.tweak_highlight};
}

auto PushRuleUnreadClassifier::use_evaluation_budget(push::PushEvaluationBudget& budget) noexcept -> void
{
    evaluation_budget_ = std::ref(budget);
}

auto PushRuleUnreadClassifier::evaluation_budget_exhausted() const noexcept -> bool
{
    return evaluation_budget_.has_value() && evaluation_budget_->get().exhausted;
}

auto PushRuleUnreadClassifier::room(std::string_view room_id, sync::EventReadBudget& reads) -> RoomFacts*
{
    if (auto const cached = rooms_.find(room_id); cached != rooms_.end())
    {
        return &cached->second;
    }
    if (!profile_display_name_.has_value())
    {
        auto const profile = database::find_profile(store_.get(), user_);
        profile_display_name_ = profile.has_value() ? profile->displayname : std::string{};
        ++table_walks_;
    }
    auto const sources = room_sources_of(room_id);
    // The same reads push_room_facts and room_member_display_name make, through the event index.
    auto& visibility = visibility_.get();
    auto const event_value = [&visibility, &reads](std::optional<std::string> const& event_id) -> canonicaljson::Value {
        auto const* event = event_id.has_value() ? visibility.find_event(*event_id) : nullptr;
        auto const parsed = event == nullptr ? sync::ParsedEvent{} : reads.parse(*event);
        return parsed.has_value() ? parsed.value() : canonicaljson::Value{};
    };
    auto version = std::optional<std::string>{};
    if (sources.create_event_id.has_value())
    {
        auto const* create = visibility.find_event(*sources.create_event_id);
        version = create == nullptr || !reads.spend_parse(create->json.size())
                      ? std::string{"1"}
                      : stored_create_room_version(create->json);
    }
    auto const push_facts =
        push_room_facts_from(event_value(sources.power_levels_event_id), version, sources.joined_members);
    auto display_name = member_display_name_from(event_value(sources.member_event_id), *profile_display_name_);
    if (reads.refused())
    {
        // Facts read in part would judge events by defaults the room replaced.
        return nullptr;
    }
    auto facts = RoomFacts{};
    facts.context = push_evaluation_context(push_facts, user_, std::move(display_name), {});
    // events::extract_user_power_level, for every user at once: that reads the whole list for each sender.
    facts.users_default_level =
        events::extract_power_level_key(push_facts.power_levels, "users_default", 0, push_facts.level_encoding);
    auto const* levels = std::get_if<canonicaljson::Object>(&push_facts.power_levels.storage());
    auto const* content = levels == nullptr ? nullptr : object_field(*levels, "content");
    auto const* users = content == nullptr ? nullptr : object_field(*content, "users");
    if (users != nullptr)
    {
        for (auto const& member : *users)
        {
            if (auto const level = events::decode_power_level(*member.value, push_facts.level_encoding);
                level.has_value())
            {
                facts.user_levels.emplace(member.key, *level);
            }
        }
    }
    return &rooms_.emplace(std::string{room_id}, std::move(facts)).first->second;
}

auto PushRuleUnreadClassifier::room_sources_of(std::string_view room_id) const -> RoomSources
{
    auto const& store = store_.get();
    auto sources = RoomSources{};
    database::for_each_room_membership_row(store, room_id, [&sources](database::PersistentMembership const& row) {
        if (row.membership == "join")
        {
            ++sources.joined_members;
        }
    });
    // The current event of each key: the state index holds one row per (room, type, state key), the row the old
    // scan found first.
    sources.power_levels_event_id = database::find_current_state_event_id(store, room_id, "m.room.power_levels", "");
    sources.create_event_id = database::find_current_state_event_id(store, room_id, "m.room.create", "");
    sources.member_event_id = database::find_current_state_event_id(store, room_id, "m.room.member", user_);
    return sources;
}

} // namespace merovingian::homeserver
