// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/sync/RelationsPage.hpp"

#include "merovingian/database/EventTable.hpp"
#include "merovingian/database/RelationCursor.hpp"
#include "merovingian/database/RelationKind.hpp"
#include "merovingian/database/RowRelation.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RoomFilter.hpp"
#include "merovingian/sync/RoomPageWalk.hpp"

#include <algorithm>
#include <limits>
#include <span>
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

    // The place of an event in stream order. The events are rows of one table, so the address puts those with an equal
    // stream ordering in the order they were added, as the table does.
    [[nodiscard]] auto place_of(PersistentEvent const* event) noexcept
        -> std::pair<std::uint64_t, PersistentEvent const*>
    {
        return {event->stream_ordering, event};
    }

    // The tags of what a request filters by, made once for all the events it looks at.
    struct WantedTags final
    {
        std::optional<database::RelationTag> rel_type{};
        std::optional<database::RelationTag> event_type{};
    };

    // Whether `child`, a row that relates to an event of the walk, is one the request asks for. The event it names is
    // client-chosen text, so a row of another room can name it as well.
    [[nodiscard]] auto is_asked_for(database::PersistentStore const& store, RelationsQuery const& query,
                                    WantedTags const& wanted, PersistentEvent const& child) -> bool
    {
        if (child.room_id != query.room_id || child.event_id == query.event_id)
        {
            return false;
        }
        auto const* const relation = store.events.relation_of(child.event_id);
        auto const matches = [](std::optional<database::RelationTag> const& asked, database::RelationTag const& held) {
            return !asked.has_value() || database::relation_tag_matches(held, *asked);
        };
        return relation != nullptr && matches(wanted.rel_type, relation->rel_type_tag) &&
               matches(wanted.event_type, relation->event_type_tag);
    }

    // The rows that relate to `target`, of the one kind that can have the `rel_type` asked for.
    [[nodiscard]] auto relations_of(database::PersistentStore const& store, RelationsQuery const& query,
                                    std::string_view target, bool oldest_first, std::optional<std::uint64_t> from)
        -> database::RelationCursor
    {
        return store.events.relation_children(target, query.rel_type.transform(database::relation_kind_of),
                                              oldest_first, from);
    }

    // The events beyond the first level, oldest first, and how many levels were walked.
    struct Indirect final
    {
        EventList events{};
        std::int64_t depth{1};
    };

    // The events that relate to the direct relations of the event asked about, with `recurse`. Each level is the
    // relations of the events the level before returned (never of an event the filters or the viewer's
    // history visibility left out: "Events ... whose only relation to the original given event is through a
    // non-matching intermediate event, will not be included"). The walk goes through the oldest `rows` direct
    // relations and stops after relations_max_depth levels, when it has offered relations_max_indirect_examined events,
    // or has looked at `rows` rows for them, or when finding out what the viewer may see took room_page_event_bytes;
    // `depth` tells the levels it completed. It goes the same way for each page of one listing.
    [[nodiscard]] auto indirect_events(database::PersistentStore const& store, HistoryVisibility& visibility,
                                       RelationsQuery const& query, WantedTags const& wanted) -> Indirect
    {
        auto indirect = Indirect{};
        if (!query.recurse)
        {
            return indirect;
        }
        auto reads = EventReadBudget{room_page_event_bytes};
        auto const leads_on = [&](PersistentEvent const& event) {
            return store.events.relation_child_count(event.event_id) != 0U && visibility.can_see(event, reads);
        };
        auto frontier = std::vector<std::string_view>{};
        auto looked_at = std::size_t{0U};
        auto direct = relations_of(store, query, query.event_id, true, std::nullopt);
        auto const* child = direct.next();
        for (; child != nullptr && looked_at < query.rows && !reads.refused(); child = direct.next())
        {
            ++looked_at;
            if (is_asked_for(store, query, wanted, *child) && leads_on(*child))
            {
                frontier.push_back(child->event_id);
            }
        }
        if (reads.refused())
        {
            return indirect;
        }
        auto const saw_first_level = child == nullptr;
        auto const levels_seen = [saw_first_level](std::int64_t level) {
            return saw_first_level ? level : std::int64_t{1};
        };

        // An event relates to one other, so a walk meets it once, unless the relations form a ring.
        auto seen = std::unordered_set<std::string_view>{query.event_id};
        auto indirect_examined = std::size_t{0U};
        looked_at = 0U;
        for (auto level = std::int64_t{2}; level <= relations_max_depth && !frontier.empty(); ++level)
        {
            auto next_frontier = std::vector<std::string_view>{};
            for (auto const target : frontier)
            {
                auto children = relations_of(store, query, target, true, std::nullopt);
                while (auto const* const event = children.next())
                {
                    if (++looked_at > query.rows)
                    {
                        return indirect;
                    }
                    if (event->room_id != query.room_id)
                    {
                        continue;
                    }
                    if (++indirect_examined > relations_max_indirect_examined)
                    {
                        return indirect;
                    }
                    if (!is_asked_for(store, query, wanted, *event) || !seen.insert(event->event_id).second)
                    {
                        continue;
                    }
                    indirect.events.push_back(event);
                    // The page judges whether the viewer may see the event; only a path through it needs that now. When
                    // the reads are used up, the rest of this level is listed all the same, and nothing below it.
                    if (level < relations_max_depth && leads_on(*event))
                    {
                        next_frontier.push_back(event->event_id);
                    }
                }
            }
            indirect.depth = levels_seen(level);
            if (reads.refused())
            {
                return indirect;
            }
            frontier = std::move(next_frontier);
        }
        // A level with nothing to walk from completes every level after it as well.
        indirect.depth = levels_seen(relations_max_depth);
        return indirect;
    }

    // The rows of the direct relations and the indirect ones as one sequence in stream order, from a position on.
    class RelatedRows final
    {
    public:
        RelatedRows(database::RelationCursor const& direct, std::span<PersistentEvent const* const> indirect,
                    bool oldest_first, std::optional<std::uint64_t> from)
            : m_direct{direct}
            , m_indirect{indirect}
            , m_oldest_first{oldest_first}
            , m_next_direct{m_direct.next()}
        {
            if (from.has_value())
            {
                auto const start = std::ranges::partition_point(m_indirect, [&](PersistentEvent const* event) {
                    return oldest_first ? event->stream_ordering < *from : event->stream_ordering <= *from;
                });
                auto const before = static_cast<std::size_t>(start - m_indirect.begin());
                m_indirect = oldest_first ? m_indirect.subspan(before) : m_indirect.first(before);
            }
        }

        [[nodiscard]] auto next() -> PersistentEvent const*
        {
            if (m_indirect.empty())
            {
                return m_next_direct == nullptr ? nullptr : std::exchange(m_next_direct, m_direct.next());
            }
            auto const* const indirect = m_oldest_first ? m_indirect.front() : m_indirect.back();
            if (m_next_direct != nullptr && (place_of(m_next_direct) < place_of(indirect)) == m_oldest_first)
            {
                return std::exchange(m_next_direct, m_direct.next());
            }
            m_indirect = m_oldest_first ? m_indirect.subspan(1U) : m_indirect.first(m_indirect.size() - 1U);
            return indirect;
        }

    private:
        database::RelationCursor m_direct;
        std::span<PersistentEvent const* const> m_indirect;
        bool m_oldest_first;
        PersistentEvent const* m_next_direct;
    };

    // The nearest event before the page's `from` that the viewer may see, looked for within the budget of a page. When
    // that ends, the row it ended at stands for it: the page before starts there.
    [[nodiscard]] auto previous_before(database::PersistentStore const& store, HistoryVisibility& visibility,
                                       RelationsQuery const& query, WantedTags const& wanted, EventList const& indirect)
        -> std::optional<std::uint64_t>
    {
        auto const last = query.forward ? std::uint64_t{0U} : std::numeric_limits<std::uint64_t>::max();
        if (!query.from.has_value() || *query.from == last)
        {
            return std::nullopt;
        }
        auto const before = query.forward ? *query.from - 1U : *query.from + 1U;
        auto const oldest_first = !query.forward;
        auto rows = RelatedRows{relations_of(store, query, query.event_id, oldest_first, before), indirect,
                                oldest_first, before};
        auto reads = EventReadBudget{room_page_event_bytes, query.rows};
        while (auto const* const event = rows.next())
        {
            if (!reads.spend_row())
            {
                return event->stream_ordering;
            }
            if (is_asked_for(store, query, wanted, *event) && (visibility.can_see(*event, reads) || reads.refused()))
            {
                return event->stream_ordering;
            }
        }
        return std::nullopt;
    }

} // namespace

auto read_relations_page(database::PersistentStore const& store, HistoryVisibility& visibility,
                         RelationsQuery const& query) -> RelationsPage
{
    auto const wanted = WantedTags{query.rel_type.transform(database::relation_text_tag),
                                   query.event_type.transform(database::relation_text_tag)};
    auto indirect = indirect_events(store, visibility, query, wanted);
    std::ranges::sort(indirect.events, {}, place_of);
    auto page = RelationsPage{};
    page.depth = indirect.depth;
    page.previous = previous_before(store, visibility, query, wanted, indirect.events);

    auto const filter = RoomFilter{};
    auto const nobody = std::unordered_set<std::string>{};
    auto walk = RoomPageWalk{filter, nobody, visibility, query.rows};
    auto rows = RelatedRows{relations_of(store, query, query.event_id, query.forward, query.from), indirect.events,
                            query.forward, query.from};
    while (auto const* const event = rows.next())
    {
        auto const ordering = event->stream_ordering;
        if (query.to.has_value() && (query.forward ? ordering > *query.to : ordering < *query.to))
        {
            break;
        }
        // A row that is not asked for counts as well: anybody can relate events to this one.
        if (page.rows_examined == query.rows)
        {
            page.next = ordering;
            break;
        }
        ++page.rows_examined;
        if (!is_asked_for(store, query, wanted, *event))
        {
            continue;
        }
        auto const shown = walk.examine(*event);
        if (!shown.has_value() || (*shown && page.events.size() == query.limit))
        {
            page.next = ordering;
            break;
        }
        if (*shown)
        {
            page.events.push_back(event);
        }
    }
    page.bytes_spent = walk.bytes_spent();
    return page;
}

} // namespace merovingian::sync
