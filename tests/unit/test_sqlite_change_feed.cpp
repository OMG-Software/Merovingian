// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// ADR-0967: a reader that reads a room in several transactions asks which rows changed between two of them. It must be
// told "not known" whenever an answer could leave a change out, or it would give a room no commit left.

#include "merovingian/database/SqliteChangeFeed.hpp"
#include "merovingian/database/SqliteChangeListener.hpp"
#include "merovingian/database/SqliteChangedRow.hpp"
#include "merovingian/database/SqliteRoomTable.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <set>
#include <vector>

namespace
{

using merovingian::database::detail::SqliteChangedRow;
using merovingian::database::detail::SqliteChangeFeed;
using merovingian::database::detail::SqliteChangeListener;
using merovingian::database::detail::SqliteRoomTable;

[[nodiscard]] auto event_row(std::int64_t rowid) -> SqliteChangedRow
{
    return {SqliteRoomTable::events, rowid};
}

} // namespace

SCENARIO("A listener names the rows of every commit between two counters, once",
         "[database][sqlite-locks][change-feed][adr-0967]")
{
    GIVEN("a listener and two commits after it")
    {
        auto feed = SqliteChangeFeed{};
        auto listener = SqliteChangeListener{feed};
        feed.publish(8U, {event_row(1), event_row(2)});
        feed.publish(9U, {event_row(2), event_row(3)});

        WHEN("the rows since the counter before them are taken")
        {
            auto rows = std::set<SqliteChangedRow>{};
            auto const known = listener.take(7U, 9U, rows);

            THEN("all are given, and the same commits are not known a second time")
            {
                REQUIRE(known);
                REQUIRE(rows == std::set<SqliteChangedRow>{event_row(1), event_row(2), event_row(3)});
                REQUIRE_FALSE(listener.take(7U, 9U, rows));
            }
        }
    }

    GIVEN("a commit after which the counter begins again at zero")
    {
        auto feed = SqliteChangeFeed{};
        auto listener = SqliteChangeListener{feed};
        feed.publish(0U, {event_row(1)});

        THEN("it is found from the last counter before it")
        {
            auto rows = std::set<SqliteChangedRow>{};
            REQUIRE(listener.take(std::numeric_limits<std::uint32_t>::max(), 0U, rows));
            REQUIRE(rows == std::set<SqliteChangedRow>{event_row(1)});
        }
    }
}

SCENARIO("A listener does not claim to know a commit it was not told of",
         "[database][sqlite-locks][change-feed][security][adr-0967]")
{
    GIVEN("a listener that was told of the commits 8 and 10")
    {
        auto feed = SqliteChangeFeed{};
        auto listener = SqliteChangeListener{feed};
        feed.publish(8U, {event_row(1)});
        feed.publish(10U, {event_row(2)});

        THEN("the rows up to 10 are not known, because another process made 9")
        {
            auto rows = std::set<SqliteChangedRow>{};
            REQUIRE_FALSE(listener.take(7U, 10U, rows));
        }
        THEN("nor are they with a third commit of this process")
        {
            feed.publish(11U, {event_row(3)});
            auto rows = std::set<SqliteChangedRow>{};
            REQUIRE_FALSE(listener.take(7U, 10U, rows));
        }
    }

    GIVEN("a commit that was published and then failed")
    {
        auto feed = SqliteChangeFeed{};
        auto listener = SqliteChangeListener{feed};
        feed.publish(8U, {event_row(1)});
        feed.retract(8U);

        WHEN("no other commit takes its counter from this process")
        {
            THEN("the counter is not known, to this listener or to one that starts later")
            {
                auto later = SqliteChangeListener{feed};
                auto rows = std::set<SqliteChangedRow>{};
                REQUIRE_FALSE(listener.take(7U, 8U, rows));
                REQUIRE_FALSE(later.take(7U, 8U, rows));
                REQUIRE(rows.empty());
            }
        }

        WHEN("the next commit takes its counter")
        {
            feed.publish(8U, {event_row(2)});

            THEN("only the rows of that one are given")
            {
                auto rows = std::set<SqliteChangedRow>{};
                REQUIRE(listener.take(7U, 8U, rows));
                REQUIRE(rows == std::set<SqliteChangedRow>{event_row(2)});
            }
        }
    }

    GIVEN("a listener that holds as many rows as one may")
    {
        auto feed = SqliteChangeFeed{};
        auto listener = SqliteChangeListener{feed};
        feed.publish(8U, std::vector<SqliteChangedRow>(SqliteChangeFeed::max_rows_per_listener, event_row(1)));

        THEN("it knows them")
        {
            auto rows = std::set<SqliteChangedRow>{};
            REQUIRE(listener.take(7U, 8U, rows));
        }

        WHEN("one more row changes, and later commits are small")
        {
            feed.publish(9U, {event_row(2)});
            feed.publish(10U, {event_row(3)});

            THEN("it knows nothing any more, not even those, while a new listener does")
            {
                auto later = SqliteChangeListener{feed};
                feed.publish(11U, {event_row(4)});
                auto rows = std::set<SqliteChangedRow>{};
                REQUIRE_FALSE(listener.take(7U, 8U, rows));
                REQUIRE_FALSE(listener.take(10U, 11U, rows));
                REQUIRE(rows.empty());
                REQUIRE(later.take(10U, 11U, rows));
            }
        }
    }
}
