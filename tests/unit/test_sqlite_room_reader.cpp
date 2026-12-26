// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// GHSA-v27q-94w8-86hv, ADR-0967: main reads a room for a federation worker from SQLite, whose commits wait for every
// reader. The room is therefore read in short transactions, and what is committed between them is read again. These
// scenarios commit at each step of such a read and compare the result with a read that nothing disturbed.
#include "../support/JoiningThreads.hpp"
#include "../support/TempDirectory.hpp"
#include "merovingian/database/BoundValue.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentStoreOpenResult.hpp"
#include "merovingian/database/PreparedStatement.hpp"
#include "merovingian/database/RoomReloadSnapshot.hpp"
#include "merovingian/database/SnapshotReaderConnections.hpp"
#include "merovingian/database/SqliteChangeFeed.hpp"
#include "merovingian/database/SqliteReaderTurns.hpp"
#include "merovingian/database/SqliteRoomReader.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;

constexpr auto room_id = std::string_view{"!room:local.example"};
// More rows than one slice reads, in every table that grows with a room.
constexpr auto large = 700;
constexpr auto small = 5;

// Runs `sql` on a connection of its own, as another process would: the server learns of the commit only from the file.
[[nodiscard]] auto run_elsewhere(std::filesystem::path const& path, std::string const& sql) -> bool
{
    sqlite3* raw = nullptr;
    auto ok = sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK;
    ok = ok && sqlite3_busy_timeout(raw, 0) == SQLITE_OK;
    ok = ok && sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_close(raw);
    return ok;
}

// Holds the database's lock on a connection of its own while `read` runs on another thread, until a reader waits for
// its turn or two seconds are over. Gives the number of readers that waited.
[[nodiscard]] auto readers_waiting_during(std::filesystem::path const& path, std::function<void()> const& read)
    -> std::uint64_t
{
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK);
    auto const locked = sqlite3_exec(raw, "BEGIN EXCLUSIVE", nullptr, nullptr, nullptr) == SQLITE_OK;
    auto waiting = std::uint64_t{0U};
    {
        auto reader = merovingian::tests::JoiningThreads{};
        reader.emplace_back(read);
        auto const& turns = db::detail::SqliteChangeFeed::of(*raw).reader_turns();
        auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
        while (waiting == 0U && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
            waiting = turns.waiting();
        }
        std::ignore = sqlite3_exec(raw, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    sqlite3_close(raw);
    CHECK(locked);
    return waiting;
}

// A room with `size` rows in each table of a room snapshot, and one row of another room in some of them.
[[nodiscard]] auto room_sql(int size) -> std::string
{
    auto const rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < " +
                      std::to_string(size) + ") SELECT ";
    auto const room = std::string{"'"} + std::string{room_id} + "'";
    return "BEGIN IMMEDIATE;"
           "INSERT INTO rooms VALUES (" +
           room + ", '@a:local.example', 'false');" +                                                              //
           "INSERT INTO membership " + rows + room + ", '@u' || i || ':local.example', 'join', i FROM n;" +        //
           "INSERT INTO invites " + rows + room + ", '@i' || i || ':local.example', '@a:local.example', " +        //
           "'$i' || i, '{}', '[{\"type\":\"m.room.name\"}]', i, '' FROM n;" +                                      //
           "INSERT INTO events " + rows + "'$e' || i, " + room + ", '@a:local.example', '{\"n\":' || i || '}', " + //
           "i, i, 'accepted' FROM n;" +                                                                            //
           "INSERT INTO current_state " + rows + room + ", 'org.example.state', 'k' || i, '$e' || i FROM n;" +     //
           "INSERT INTO state_groups " + rows + "'g' || i, " + room + ", '', 0 FROM n;" +                          //
           // One group with many rows and many groups with one.
           "INSERT INTO state_group_state " + rows + "'g1', 'org.example.state', 'k' || i, '$e' || i FROM n;" + //
           "INSERT INTO state_group_state " + rows + "'g' || (i + 1), 't', '', '$e1' FROM n;" +                 //
           "INSERT INTO event_state_groups " + rows + "'$e' || i, 'g' || i FROM n;" +                           //
           "INSERT INTO forward_extremities " + rows + room + ", '$e' || i FROM n;" +                           //
           "INSERT INTO sticky_events " + rows + "'$e' || i, " + room + ", '@a:local.example', 1, 2 FROM n;" +  //
           "INSERT INTO event_edges " + rows + "'$e' || i, '$e' || (i - 1) FROM n;" +                           //
           "INSERT INTO event_auth " + rows + "'$e' || i, '$create' FROM n;" +                                  //
           "INSERT INTO event_signatures " + rows + "'$e' || i, 'local.example', 'ed25519:1', 'sig' FROM n;" +  //
           "INSERT INTO rooms VALUES ('!other:local.example', '@a:local.example', 'false');"
           "INSERT INTO events VALUES ('$other', '!other:local.example', '@a:local.example', '{}', 1, 1, 'accepted');"
           "COMMIT;";
}

struct Database final
{
    explicit Database(int size)
        : m_path{merovingian::tests::temporary_directory() /
                 ("merovingian-room-reader-" +
                  std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".sqlite3")}
    {
        std::filesystem::remove(m_path);
        auto opened = db::open_sqlite_persistent_store(m_path.string());
        REQUIRE(opened.ok);
        m_store = std::move(opened.store);
        REQUIRE(run_elsewhere(m_path, room_sql(size)));
    }
    Database(Database const&) = delete;
    auto operator=(Database const&) -> Database& = delete;
    Database(Database&&) = delete;
    auto operator=(Database&&) -> Database& = delete;
    ~Database()
    {
        std::filesystem::remove(m_path);
    }

    // One commit through the server's own write connection.
    [[nodiscard]] auto commit(std::vector<std::pair<std::string, std::vector<std::string>>> const& changes) -> bool
    {
        auto statements = std::vector<db::PreparedStatement>{};
        for (auto const& [sql, values] : changes)
        {
            auto& statement = statements.emplace_back();
            statement.name = "test_change";
            statement.sql = sql;
            for (auto const& value : values)
            {
                statement.parameters.push_back({value, false});
            }
        }
        return db::detail::persist_transaction_to_backend(m_store, statements);
    }

    [[nodiscard]] auto read(db::detail::RoomSnapshotReadHook const& after_table = {}) const
        -> std::optional<db::RoomReloadSnapshot>
    {
        return db::detail::load_room_snapshot_from_sqlite(m_path.string(), room_id, after_table);
    }

    [[nodiscard]] auto path() const -> std::filesystem::path const&
    {
        return m_path;
    }

private:
    std::filesystem::path m_path;
    db::PersistentStore m_store{};
};

// Every row of a snapshot as one line, sorted: two snapshots of one state of the room are equal.
[[nodiscard]] auto lines(db::RoomReloadSnapshot const& snapshot) -> std::vector<std::string>
{
    auto result = std::vector<std::string>{};
    auto const add = [&result](std::vector<std::string> const& parts) {
        auto line = std::string{};
        for (auto const& part : parts)
        {
            line += part + "|";
        }
        result.push_back(std::move(line));
    };
    if (snapshot.room.has_value())
    {
        add({"room", snapshot.room->room_id, snapshot.room->directory_public ? "public" : "private"});
    }
    for (auto const& row : snapshot.memberships)
    {
        add({"membership", row.user_id, row.membership, std::to_string(row.stream_ordering)});
    }
    for (auto const& row : snapshot.invites)
    {
        add({"invite", row.user_id, row.event_id, std::to_string(row.invite_state_events_json.size())});
    }
    for (auto const& row : snapshot.events)
    {
        auto line = std::vector<std::string>{"event", row.event_id, row.json, row.status};
        auto related = row.prev_event_ids;
        related.insert(related.end(), row.auth_event_ids.begin(), row.auth_event_ids.end());
        for (auto const& signature : row.signatures)
        {
            related.push_back(signature.server_name + signature.signature);
        }
        std::ranges::sort(related);
        line.insert(line.end(), related.begin(), related.end());
        add(line);
    }
    for (auto const& row : snapshot.state)
    {
        add({"state", row.event_type, row.state_key, row.event_id});
    }
    for (auto const& row : snapshot.state_groups)
    {
        add({"group", row.state_group_id, row.parent_state_group_id.value_or("")});
    }
    for (auto const& row : snapshot.state_group_state)
    {
        add({"group_state", row.state_group_id, row.event_type, row.state_key, row.event_id});
    }
    for (auto const& row : snapshot.event_state_groups)
    {
        add({"event_group", row.event_id, row.state_group_id});
    }
    for (auto const& row : snapshot.forward_extremities)
    {
        add({"extremity", row.event_id});
    }
    for (auto const& row : snapshot.sticky_events)
    {
        add({"sticky", row.event_id});
    }
    std::ranges::sort(result);
    return result;
}

// The tables after which the read of a large room has ended a slice. Its first table, `rooms`, is one row: the first
// slice still runs then, and a commit cannot come before it ends.
[[nodiscard]] auto tables_between_slices() -> std::vector<std::string>
{
    return {"membership",
            "invites",
            "events",
            "current_state",
            "state_groups",
            "state_group_state",
            "event_state_groups",
            "forward_extremities",
            "sticky_events",
            "event_edges",
            "event_auth",
            "event_signatures"};
}

// Inserts, updates and deletes in every table of a snapshot, early and late rows alike, and changes to another room.
// The deleted rows are the newest of their tables, so the inserts that follow get their rowids again.
[[nodiscard]] auto changes_everywhere() -> std::vector<std::pair<std::string, std::vector<std::string>>>
{
    auto const room = std::string{room_id};
    auto const last = std::to_string(large);
    return {
        {"UPDATE rooms SET directory_public = $2 WHERE room_id = $1",                                        {room, "true"}                                           },
        {"DELETE FROM membership WHERE room_id = $1 AND user_id = $2",                                       {room, "@u" + last + ":local.example"}                   },
        {"INSERT INTO membership VALUES ($1, $2, $3, $4)",                                                   {room, "@new:local.example", "join", "9"}                },
        {"INSERT INTO membership VALUES ($1, $2, $3, $4)",                                                   {"!other:local.example", "@x:local.example", "join", "9"}},
        {"UPDATE membership SET membership = $3 WHERE room_id = $1 AND user_id = $2",
         {room, "@u1:local.example", "leave"}                                                                                                                         },
        {"DELETE FROM invites WHERE room_id = $1 AND user_id = $2",                                          {room, "@i2:local.example"}                              },
        {"DELETE FROM events WHERE event_id = $1",                                                           {"$e" + last}                                            },
        {"INSERT INTO events VALUES ($1, $2, $3, $4, $5, $6, $7)",
         {"$new", room, "@a:local.example", "{\"new\":1}", "9", "9", "accepted"}                                                                                      },
        {"INSERT INTO events VALUES ($1, $2, $3, $4, $5, $6, $7)",
         {"$other2", "!other:local.example", "@a:local.example", "{}", "9", "9", "accepted"}                                                                          },
        {"UPDATE events SET json = $2 WHERE event_id = $1",                                                  {"$e1", "{\"redacted\":1}"}                              },
        {"INSERT INTO event_edges VALUES ($1, $2)",                                                          {"$new", "$e3"}                                          },
        {"INSERT INTO event_edges VALUES ($1, $2)",                                                          {"$other2", "$other"}                                    },
        {"INSERT INTO event_auth VALUES ($1, $2)",                                                           {"$new", "$create"}                                      },
        {"INSERT INTO event_signatures VALUES ($1, $2, $3, $4)",                                             {"$new", "local.example", "ed25519:1", "new-sig"}        },
        {"INSERT INTO event_signatures VALUES ($1, $2, $3, $4)",                                             {"$e2", "other.example", "ed25519:1", "second"}          },
        {"DELETE FROM current_state WHERE room_id = $1 AND event_type = $2 AND state_key = $3",
         {room, "org.example.state", "k" + last}                                                                                                                      },
        {"UPDATE current_state SET event_id = $4 WHERE room_id = $1 AND event_type = $2 AND state_key = $3",
         {room, "org.example.state", "k1", "$new"}                                                                                                                    },
        {"INSERT INTO state_groups VALUES ($1, $2, $3, $4)",                                                 {"g-new", room, "g1", "1"}                               },
        {"INSERT INTO state_groups VALUES ($1, $2, $3, $4)",                                                 {"g-other", "!other:local.example", "", "0"}             },
        {"INSERT INTO state_group_state VALUES ($1, $2, $3, $4)",                                            {"g-new", "org.example.state", "k1", "$new"}             },
        {"INSERT INTO state_group_state VALUES ($1, $2, $3, $4)",                                            {"g-other", "t", "", "$other"}                           },
        {"INSERT INTO event_state_groups VALUES ($1, $2)",                                                   {"$new", "g-new"}                                        },
        {"INSERT INTO event_state_groups VALUES ($1, $2)",                                                   {"$other2", "g-other"}                                   },
        {"DELETE FROM forward_extremities WHERE room_id = $1 AND event_id = $2",                             {room, "$e1"}                                            },
        {"INSERT INTO forward_extremities VALUES ($1, $2)",                                                  {room, "$new"}                                           },
        {"DELETE FROM event_edges WHERE event_id = $1",                                                      {"$e4"}                                                  },
        {"DELETE FROM event_auth WHERE event_id = $1",                                                       {"$e4"}                                                  },
        {"DELETE FROM event_signatures WHERE event_id = $1",                                                 {"$e4"}                                                  },
        {"DELETE FROM event_state_groups WHERE event_id = $1",                                               {"$e4"}                                                  },
        {"DELETE FROM state_group_state WHERE state_group_id = $1",                                          {"g4"}                                                   },
        {"DELETE FROM state_groups WHERE state_group_id = $1",                                               {"g4"}                                                   },
        {"DELETE FROM sticky_events WHERE event_id = $1",                                                    {"$e3"}                                                  },
        {"INSERT INTO sticky_events VALUES ($1, $2, $3, $4, $5)",                                            {"$new", room, "@a:local.example", "1", "2"}             },
    };
}

} // namespace

SCENARIO("Main's commits do not wait for the read of a room for a worker",
         "[database][sqlite-locks][room-reader][adr-0967]")
{
    static_assert(static_cast<std::size_t>(large) > db::detail::SqliteRoomReader::max_slice_rows);

    GIVEN("main's SQLite database with a large room")
    {
        auto database = Database{large};

        WHEN("main commits while the read is paused after one of its tables")
        {
            // The last one is the pause after the last SELECT.
            auto const paused_after = GENERATE(std::string{"events"}, std::string{"event_signatures"});
            CAPTURE(paused_after);
            auto committed = std::optional<bool>{};
            auto const snapshot = database.read([&](std::string_view table) {
                if (table == paused_after && !committed.has_value())
                {
                    committed = database.commit({
                        {"INSERT INTO account_data VALUES ($1, $2, $3, $4)", {"@a:local.example", "t", "{}", "1"}}
                    });
                }
            });

            THEN("the commit ends before the pause does, and the read gives the room")
            {
                CHECK(committed == std::optional<bool>{true});
                REQUIRE(snapshot.has_value());
                CHECK(snapshot.value_or(db::RoomReloadSnapshot{}).events.size() == static_cast<std::size_t>(large));
            }
        }
    }

    GIVEN("main's SQLite database with a room that fits in one slice")
    {
        auto database = Database{small};

        WHEN("main commits after the read's last SELECT")
        {
            auto committed = false;
            auto const snapshot = database.read([&](std::string_view table) {
                if (table == "event_signatures")
                {
                    committed = database.commit({
                        {"INSERT INTO account_data VALUES ($1, $2, $3, $4)", {"@a:local.example", "t", "{}", "1"}}
                    });
                }
            });

            THEN("the commit does not wait")
            {
                CHECK(committed);
                REQUIRE(snapshot.has_value());
                CHECK(snapshot.value_or(db::RoomReloadSnapshot{}).events.size() == static_cast<std::size_t>(small));
            }
        }
    }
}

SCENARIO("Main commits in the middle of a table that a worker's room read is reading",
         "[database][sqlite-locks][room-reader][adr-0967]")
{
    GIVEN("main's SQLite database with a room whose events take many slices, and main committing without a pause")
    {
        auto database = Database{6000};
        auto commits = std::atomic<int>{0};
        auto refused = std::atomic<int>{0};
        auto stop = std::atomic<bool>{false};

        WHEN("the room is read until a commit has fallen between the read's first and last event")
        {
            auto between = 0;
            {
                auto writer = merovingian::tests::JoiningThreads{};
                writer.emplace_back([&] {
                    while (!stop.load())
                    {
                        auto const stored = database.commit({
                            {"INSERT INTO account_data VALUES ($1, $2, $3, $4)",
                             {"@a:local.example", std::to_string(commits.load()), "{}", "1"}}
                        });
                        ++(stored ? commits : refused);
                    }
                });
                for (auto attempt = 0; attempt < 20 && between == 0; ++attempt)
                {
                    auto before = 0;
                    std::ignore = database.read([&](std::string_view table) {
                        if (table == "invites")
                        {
                            before = commits.load();
                        }
                        if (table == "events")
                        {
                            between = commits.load() - before;
                        }
                    });
                }
                stop.store(true);
            }

            THEN("the lock was not held for the whole table, and no commit was refused")
            {
                CHECK(between > 0);
                CHECK(refused.load() == 0);
            }
        }
    }
}

SCENARIO("A room read in several transactions is the room as one commit left it",
         "[database][sqlite-locks][room-reader][room-snapshot-consistency][adr-0967]")
{
    GIVEN("main's SQLite database with a large room")
    {
        auto database = Database{large};
        // The commit comes between two slices, after each table in turn.
        auto const table = GENERATE(Catch::Generators::from_range(tables_between_slices()));
        CAPTURE(table);

        WHEN("main changes rows of every table after the read has passed one of them")
        {
            auto committed = false;
            auto const before = database.read();
            auto const snapshot = database.read([&](std::string_view read) {
                if (read == table)
                {
                    committed = database.commit(changes_everywhere());
                }
            });
            auto const after = database.read();

            THEN("the read gives the changed room, with nothing of the old one")
            {
                REQUIRE(committed);
                REQUIRE(before.has_value());
                REQUIRE(snapshot.has_value());
                REQUIRE(after.has_value());
                CHECK(lines(before.value_or(db::RoomReloadSnapshot{})) !=
                      lines(after.value_or(db::RoomReloadSnapshot{})));
                CHECK(lines(snapshot.value_or(db::RoomReloadSnapshot{})) ==
                      lines(after.value_or(db::RoomReloadSnapshot{})));
            }
        }

        // This process's change feed knows nothing of such a commit, so the rows it changed cannot be read again one by
        // one.
        WHEN("another process does so once")
        {
            auto committed = 0;
            auto const snapshot = database.read([&](std::string_view read) {
                if (read == table && committed == 0)
                {
                    committed += run_elsewhere(database.path(), "UPDATE events SET json = '{\"by\":\"others\"}' WHERE "
                                                                "event_id IN ('$e1', '$e700')")
                                     ? 1
                                     : 0;
                }
            });
            auto const after = database.read();

            THEN("the read starts again and gives the changed room")
            {
                REQUIRE(committed == 1);
                REQUIRE(snapshot.has_value());
                REQUIRE(after.has_value());
                CHECK(lines(snapshot.value_or(db::RoomReloadSnapshot{})) ==
                      lines(after.value_or(db::RoomReloadSnapshot{})));
            }
        }

        // SQLite writes no page for a row that keeps its value, and gives the file no new change counter.
        WHEN("another process does so after main committed a row that keeps its value")
        {
            auto committed = 0;
            auto const snapshot = database.read([&](std::string_view read) {
                if (read == table && committed == 0)
                {
                    committed += database.commit({
                                     {"UPDATE events SET json = json WHERE event_id = $1", {"$e2"}}
                    })
                                     ? 1
                                     : 0;
                    committed += run_elsewhere(database.path(), "UPDATE events SET json = '{\"by\":\"others\"}' WHERE "
                                                                "event_id IN ('$e1', '$e700')")
                                     ? 1
                                     : 0;
                }
            });
            auto const after = database.read();

            THEN("the other process's commit is not taken for main's")
            {
                REQUIRE(committed == 2);
                REQUIRE(snapshot.has_value());
                REQUIRE(after.has_value());
                CHECK(lines(snapshot.value_or(db::RoomReloadSnapshot{})) ==
                      lines(after.value_or(db::RoomReloadSnapshot{})));
            }
        }
    }

    GIVEN("a database that another process never stops changing")
    {
        auto database = Database{large};

        WHEN("the room is read")
        {
            auto value = 0;
            auto const snapshot = database.read([&](std::string_view) {
                std::ignore = run_elsewhere(database.path(), "UPDATE events SET json = '" + std::to_string(++value) +
                                                                 "' WHERE event_id IN ('$e1', '$e700')");
            });

            THEN("the read gives up instead of giving a mixture")
            {
                CHECK_FALSE(snapshot.has_value());
                CHECK(value > 0);
            }
        }
    }
}

SCENARIO("A reader that is opened or lists the rooms gets its turn among commits too",
         "[database][sqlite-locks][room-reader][adr-0967]")
{
    GIVEN("main's SQLite database, locked by a write transaction")
    {
        auto const database = Database{small};

        WHEN("a reader is opened meanwhile")
        {
            auto opened = false;
            auto const waiting = readers_waiting_during(database.path(), [&] {
                opened = db::detail::open_sqlite_snapshot_reader(database.path().string()).has_value();
            });

            THEN("it waits for its turn, which the next commit gives it, and is opened")
            {
                CHECK(waiting == 1U);
                CHECK(opened);
            }
        }

        WHEN("an open reader lists the rooms meanwhile")
        {
            auto reader = db::detail::open_sqlite_snapshot_reader(database.path().string());
            REQUIRE(reader.has_value());
            auto rooms = std::optional<std::vector<std::string>>{};
            auto const waiting = readers_waiting_during(database.path(), [&] {
                rooms = db::detail::load_room_ids_from_sqlite_connection(*reader);
            });

            THEN("it waits for its turn too, and lists each room once")
            {
                CHECK(waiting == 1U);
                CHECK(rooms == std::vector<std::string>{"!other:local.example", std::string{room_id}});
            }
        }
    }
}

SCENARIO("A room that changes all the time is still read, each time as one commit left it",
         "[database][sqlite-locks][room-reader][room-snapshot-consistency][adr-0967]")
{
    GIVEN("main's SQLite database with a large room, and main adding an event to it without a pause")
    {
        auto database = Database{large};
        REQUIRE(database.commit({
            {"DELETE FROM forward_extremities WHERE room_id = $1", {std::string{room_id}}}
        }));
        auto stop = std::atomic<bool>{false};
        auto failed = std::atomic<int>{0};
        auto snapshots = std::vector<std::optional<db::RoomReloadSnapshot>>{};

        WHEN("the room is read eight times meanwhile")
        {
            {
                auto writer = merovingian::tests::JoiningThreads{};
                writer.emplace_back([&] {
                    auto const room = std::string{room_id};
                    for (auto number = large + 1; !stop.load(); ++number)
                    {
                        auto const id = "$e" + std::to_string(number);
                        auto const stored = database.commit({
                            {"INSERT INTO events VALUES ($1, $2, $3, $4, $5, $6, $7)",
                             {id, room, "@a:local.example", "{}", "1", std::to_string(number), "accepted"}                    },
                            {"INSERT INTO event_edges VALUES ($1, $2)",                {id, "$e" + std::to_string(number - 1)}},
                            {"INSERT INTO event_signatures VALUES ($1, $2, $3, $4)",
                             {id, "local.example", "ed25519:1", "sig"}                                                        },
                            {"UPDATE current_state SET event_id = $4 WHERE room_id = $1 AND event_type = $2 AND "
                             "state_key = $3",            {room, "org.example.state", "k1", id}  },
                            {"DELETE FROM forward_extremities WHERE room_id = $1",     {room}                                 },
                            {"INSERT INTO forward_extremities VALUES ($1, $2)",        {room, id}                             },
                        });
                        failed += stored ? 0 : 1;
                    }
                });
                for (auto round = 0; round < 8; ++round)
                {
                    snapshots.push_back(database.read());
                }
                stop.store(true);
            }

            THEN("every read gives a room in which the tip, the state and the newest event agree")
            {
                CHECK(failed.load() == 0);
                for (auto const& read : snapshots)
                {
                    REQUIRE(read.has_value());
                    auto const snapshot = read.value_or(db::RoomReloadSnapshot{});
                    auto const& newest = *std::ranges::max_element(snapshot.events, {}, [](auto const& event) {
                        return event.stream_ordering;
                    });
                    CHECK(snapshot.events.size() == newest.stream_ordering);
                    CHECK(std::ranges::all_of(snapshot.events, [](auto const& event) {
                        return event.prev_event_ids.size() == 1U && event.signatures.size() == 1U;
                    }));
                    auto const state =
                        std::ranges::find(snapshot.state, std::string_view{"k1"}, &db::PersistentStateEvent::state_key);
                    REQUIRE(state != snapshot.state.end());
                    if (newest.stream_ordering > static_cast<std::uint64_t>(large))
                    {
                        CHECK(state->event_id == newest.event_id);
                        REQUIRE(snapshot.forward_extremities.size() == 1U);
                        CHECK(snapshot.forward_extremities.front().event_id == newest.event_id);
                    }
                }
            }
        }
    }
}
