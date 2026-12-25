// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/PushRecipientRules.hpp"
#include "merovingian/homeserver/PushRoomFacts.hpp"
#include "merovingian/push/PushEvaluationBudget.hpp"
#include "merovingian/push/PushRuleset.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/UnreadEventClassifier.hpp"
#include "merovingian/sync/UnreadEventOutcome.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

// Counts an unread event by `user`'s push rules (R15, ADR-0205). Spec ("Receiving notifications"):
// "Notifications are determined by the push rules which apply to an event". The ruleset is
// loaded once, at construction (homeserver::load_push_ruleset); each room's facts, the user's
// display name in it and the start of the user's current join are computed the first time the
// room is asked about.
//
// Nothing per room walks a whole table (ADR-0207): a room's facts come from its own membership rows and the state
// index, the first time an event of it is classified, and the events those name from the event index.
//
// Every event it parses is charged to the caller's budget first (ADR-0904): the user's member events back to the start
// of the join, the state events that decide visibility, and the room's facts. An answer the budget cut short is the one
// that counts least, and is not remembered.
//
// Events from a sender the user has ignored are not counted, as they are not delivered, except
// state events (Ignoring Users, F-64); the list is read once at construction.
//
// Only events after the user's current join are counted. Earlier events are history the user
// may not be allowed to see, and a content rule counted over them would reveal whether they
// contain a word (ADR-0205).
//
// Borrows `store`, which must outlive it and not change while it is used; build one per request,
// under runtime.mutex, and do not share it between threads.
class PushRuleUnreadClassifier final : public sync::UnreadEventClassifier
{
public:
    PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user, std::size_t max_user_rules);
    // With `ruleset` already loaded for `user` (load_push_ruleset), so a caller that has it does not
    // read and validate the user's rules a second time under runtime.mutex.
    PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user, push::PushRuleset ruleset);
    // With what is already parsed for `user`, which must outlive the classifier: nothing of theirs is read again
    // (ADR-0979).
    PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user,
                             PushRecipientRules const& rules);
    // With the request's own `visibility` filter, so its indexes are built once per request; the
    // constructors above build a filter of their own.
    PushRuleUnreadClassifier(database::PersistentStore const& store, std::string_view user, std::size_t max_user_rules,
                             sync::HistoryVisibility& visibility);

    // `visibility_` may refer to this object's own `owned_visibility_`, so a copy or move would
    // leave it referring to the source. Build one in place, where it is used.
    PushRuleUnreadClassifier(PushRuleUnreadClassifier const&) = delete;
    PushRuleUnreadClassifier(PushRuleUnreadClassifier&&) = delete;
    auto operator=(PushRuleUnreadClassifier const&) -> PushRuleUnreadClassifier& = delete;
    auto operator=(PushRuleUnreadClassifier&&) -> PushRuleUnreadClassifier& = delete;
    ~PushRuleUnreadClassifier() override = default;

    [[nodiscard]] auto visible(database::PersistentEvent const& event, sync::EventReadBudget& reads) -> bool override;

    [[nodiscard]] auto counted_after(std::string_view room_id, std::uint64_t floor, sync::EventReadBudget& reads)
        -> std::optional<std::uint64_t> override;
    // The first call for a room is charged for the room's facts. They are kept, so the room's power levels cost nothing
    // for each further event, however large they are.
    [[nodiscard]] auto classify(std::string_view room_id, canonicaljson::Value const& event,
                                sync::EventReadBudget& reads) -> sync::UnreadEventOutcome override;
    // Makes every classify() draw its glob steps from `budget`, which must outlive the classifier, instead of a fresh
    // budget per event (C15). With the budget spent, an event is not counted (a glob that cannot be afforded does not
    // match), and the caller should stop (evaluation_budget_exhausted).
    auto use_evaluation_budget(push::PushEvaluationBudget& budget) noexcept -> void;
    [[nodiscard]] auto evaluation_budget_exhausted() const noexcept -> bool;

    // Whole store tables walked so far: the profiles, once (the visibility filter's own indexes are not counted). It
    // does not grow with the number of rooms asked about.
    [[nodiscard]] auto table_walks() const noexcept -> std::uint64_t;

private:
    struct RoomFacts final
    {
        // For every event of the room but for its sender's power level, which classify() sets.
        push::PushEvaluationContext context{};
        // The power levels' `users`, each read once.
        std::map<std::string, std::int64_t, std::less<>> user_levels{};
        std::int64_t users_default_level{0};
    };

    // What a room's facts are read from.
    struct RoomSources final
    {
        std::uint64_t joined_members{0U};
        std::optional<std::string> power_levels_event_id{};
        std::optional<std::string> create_event_id{};
        std::optional<std::string> member_event_id{};
    };

    // The start of the user's join of a room, as far as a caller that counts nothing at or below `floor` needs it.
    struct JoinStart final
    {
        std::uint64_t floor{0U};
        std::optional<std::uint64_t> start{};
    };

    // nullptr when `reads` refused.
    [[nodiscard]] auto room(std::string_view room_id, sync::EventReadBudget& reads) -> RoomFacts*;
    [[nodiscard]] auto join_start(std::string_view room_id, std::uint64_t floor, sync::EventReadBudget& reads)
        -> std::optional<std::uint64_t>;
    [[nodiscard]] auto room_sources_of(std::string_view room_id) const -> RoomSources;

    std::reference_wrapper<database::PersistentStore const> store_;
    std::string user_;
    // `user`'s ignore list and push rules, read once at construction, or empty when a caller lent them. Declared before
    // `rules_`, which may refer to it.
    std::optional<PushRecipientRules> owned_rules_;
    std::reference_wrapper<PushRecipientRules const> rules_;
    // The filter a caller lent, or one of this classifier's own. Declared before `visibility_`,
    // which may refer to it.
    std::optional<sync::HistoryVisibility> owned_visibility_;
    std::reference_wrapper<sync::HistoryVisibility> visibility_;
    std::map<std::string, RoomFacts, std::less<>> rooms_{};
    // Read on first use.
    std::optional<std::string> profile_display_name_{};
    std::map<std::string, JoinStart, std::less<>> join_starts_{};
    std::uint64_t table_walks_{0U};
    std::optional<std::reference_wrapper<push::PushEvaluationBudget>> evaluation_budget_{};
};

// The stream position of the event that began `user`'s current join of `room_id`: the earliest
// m.room.member join of theirs with no later non-join membership. nullopt when they are not
// joined. A profile change re-sends a join, which does not restart the span.
[[nodiscard]] auto current_join_start(database::PersistentStore const& store, std::string_view room_id,
                                      std::string_view user) -> std::optional<std::uint64_t>;

// One of `user`'s membership changes in `room_id`, as current_join_start reads it: the event's
// stream ordering and whether it is a join, for an accepted m.room.member event whose state_key is
// `user`; nullopt for any other row.
[[nodiscard]] auto member_transition(database::PersistentEvent const& event, std::string_view room_id,
                                     std::string_view user) -> std::optional<std::pair<std::uint64_t, bool>>;

// The start of the current join from a set of member_transition()s, in any order: the earliest join
// with no later non-join, or nullopt when the latest is not a join. current_join_start applies it to
// every row; the push badge to the rows its bounded pass visited.
[[nodiscard]] auto join_start_from(std::vector<std::pair<std::uint64_t, bool>> transitions)
    -> std::optional<std::uint64_t>;

} // namespace merovingian::homeserver
