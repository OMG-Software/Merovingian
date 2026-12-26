// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/RelationsPage.hpp"

#include "merovingian/database/EventTable.hpp"
#include "merovingian/database/RelationKind.hpp"
#include "merovingian/database/RowRelation.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RoomFilter.hpp"
#include "merovingian/sync/RoomPageWalk.hpp"

#include <algorithm>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace merovingian::sync
{

namespace
{

    using database::PersistentEvent;
    using EventList = std::vector<PersistentEvent const*>;

    [[nodiscard]] auto ordering_of(PersistentEvent const* event) noexcept -> std::uint64_t
    {
        return event->stream_ordering;
    }

    // The rows of `room_id` that relate to `target`, oldest first. The target is client-chosen text, so a row of
    // another room can name it as well.
    [[nodiscard]] auto children_in_room(database::PersistentStore const& store, std::string_view room_id,
                                        std::string_view target) -> EventList
    {
        using enum database::RelationKind;
        auto children = EventList{};
        for (auto const kind : {replace, thread, reference, other})
        {
            std::ignore = store.events.for_each_relation_child_newest_first(
                target, kind,
                [&](PersistentEvent const& child) {
                    if (child.room_id == room_id)
                    {
                        children.push_back(&child);
                    }
                },
                std::numeric_limits<std::size_t>::max());
        }
        std::ranges::sort(children, {}, ordering_of);
        return children;
    }

    // The tags of what a request filters by, made once for all the events it looks at.
    struct WantedTags final
    {
        std::optional<database::RelationTag> rel_type{};
        std::optional<database::RelationTag> event_type{};
    };

    [[nodiscard]] auto passes(database::PersistentStore const& store, WantedTags const& wanted,
                              PersistentEvent const& child) -> bool
    {
        auto const* const relation = store.events.relation_of(child.event_id);
        auto const matches = [](std::optional<database::RelationTag> const& asked, database::RelationTag const& held) {
            return !asked.has_value() || database::relation_tag_matches(held, *asked);
        };
        return relation != nullptr && matches(wanted.rel_type, relation->rel_type_tag) &&
               matches(wanted.event_type, relation->event_type_tag);
    }

    // The related events the filters pass, and how many levels were walked.
    struct Related final
    {
        EventList events{};
        std::int64_t depth{0};
    };

    // Level 1 is the direct relations of the event. With `recurse` each level after it is the
    // relations of the events the level before returned (never of an event the filters or the viewer's
    // history visibility left out: "Events ... whose only relation to the original given event is through a
    // non-matching intermediate event, will not be included"). The walk stops after relations_max_depth
    // levels, when it has offered relations_max_indirect_examined events beyond the first level, or when finding out
    // what the viewer may see took room_page_event_bytes; `depth` tells the levels it completed. It goes the same way
    // for each page of one listing.
    [[nodiscard]] auto related_events(database::PersistentStore const& store, HistoryVisibility& visibility,
                                      RelationsQuery const& query) -> Related
    {
        auto const wanted = WantedTags{query.rel_type.transform(database::relation_text_tag),
                                       query.event_type.transform(database::relation_text_tag)};
        auto related = Related{};
        auto reads = EventReadBudget{room_page_event_bytes};
        auto seen = std::unordered_set<std::string_view>{query.event_id};
        auto frontier = std::vector<std::string_view>{query.event_id};
        auto indirect_examined = std::size_t{0U};
        auto const levels_wanted = query.recurse ? relations_max_depth : std::int64_t{1};
        for (auto level = std::int64_t{1}; level <= levels_wanted; ++level)
        {
            auto next_frontier = std::vector<std::string_view>{};
            for (auto const target : frontier)
            {
                for (auto const* const child : children_in_room(store, query.room_id, target))
                {
                    if (level > 1)
                    {
                        ++indirect_examined;
                    }
                    if (indirect_examined > relations_max_indirect_examined)
                    {
                        return related;
                    }
                    if (!passes(store, wanted, *child))
                    {
                        continue;
                    }
                    if (auto const first_time = seen.insert(child->event_id).second; !first_time)
                    {
                        continue;
                    }
                    related.events.push_back(child);
                    // The page judges whether the viewer may see the event; only a path through it needs that now.
                    if (level == levels_wanted || store.events.relation_child_count(child->event_id) == 0U)
                    {
                        continue;
                    }
                    if (visibility.can_see(*child, reads))
                    {
                        next_frontier.push_back(child->event_id);
                    }
                    else if (reads.refused())
                    {
                        // The rest of this level is listed all the same, and nothing below it.
                        continue;
                    }
                }
            }
            if (reads.refused())
            {
                related.depth = level;
                return related;
            }
            // A level with nothing to walk from completes every level after it as well.
            related.depth = next_frontier.empty() ? levels_wanted : level;
            if (next_frontier.empty())
            {
                break;
            }
            frontier = std::move(next_frontier);
        }
        return related;
    }

    // The nearest event before `start` that the viewer may see, looked for within the budget of a page. When that ends,
    // the event it ended at stands for it: the page before starts there.
    [[nodiscard]] auto previous_before(EventList const& events, std::size_t start, HistoryVisibility& visibility,
                                       std::size_t rows) -> std::optional<std::uint64_t>
    {
        auto reads = EventReadBudget{room_page_event_bytes, rows};
        for (auto index = start; index > 0U; --index)
        {
            auto const& event = *events[index - 1U];
            if (!reads.spend_row() || visibility.can_see(event, reads) || reads.refused())
            {
                return event.stream_ordering;
            }
        }
        return std::nullopt;
    }

} // namespace

auto read_relations_page(database::PersistentStore const& store, HistoryVisibility& visibility,
                         RelationsQuery const& query) -> RelationsPage
{
    auto related = related_events(store, visibility, query);
    auto page = RelationsPage{};
    page.depth = related.depth;
    auto& events = related.events;
    std::ranges::sort(events, {}, ordering_of);
    if (!query.forward)
    {
        std::ranges::reverse(events);
    }
    auto const is_before = [&query](std::uint64_t ordering, std::uint64_t bound) {
        return query.forward ? ordering < bound : ordering > bound;
    };
    auto start = std::size_t{0U};
    while (query.from.has_value() && start < events.size() && is_before(ordering_of(events[start]), *query.from))
    {
        ++start;
    }
    page.previous = previous_before(events, start, visibility, query.rows);

    auto const filter = RoomFilter{};
    auto const nobody = std::unordered_set<std::string>{};
    auto walk = RoomPageWalk{filter, nobody, visibility, query.rows};
    for (auto index = start; index < events.size(); ++index)
    {
        auto const& event = *events[index];
        if (query.to.has_value() && is_before(*query.to, event.stream_ordering))
        {
            break;
        }
        auto const shown = walk.examine(event);
        if (!shown.has_value() || (*shown && page.events.size() == query.limit))
        {
            page.next = event.stream_ordering;
            break;
        }
        if (*shown)
        {
            page.events.push_back(&event);
        }
    }
    page.bytes_spent = walk.bytes_spent();
    return page;
}

} // namespace merovingian::sync
