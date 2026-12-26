// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentEventAuth.hpp"
#include "merovingian/database/PersistentEventEdge.hpp"
#include "merovingian/database/PersistentEventSignature.hpp"
#include "merovingian/database/PersistentEventStateGroup.hpp"
#include "merovingian/database/PersistentForwardExtremity.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentRoom.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStateGroup.hpp"
#include "merovingian/database/PersistentStateGroupStateEntry.hpp"
#include "merovingian/database/PersistentStickyEvent.hpp"
#include "merovingian/database/RoomReloadSnapshot.hpp"
#include "merovingian/database/SqliteChangeListener.hpp"
#include "merovingian/database/SqliteChangedRow.hpp"
#include "merovingian/database/SqliteReadTransaction.hpp"
#include "merovingian/database/SqliteRoomTable.hpp"
#include "merovingian/database/SqliteStatementDeleter.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace merovingian::database::detail
{

class SqliteChangeFeed;

// Reads one room from SQLite as it was after one commit, without holding the database's read lock for longer than one
// slice (ADR-0967). In rollback-journal mode a commit waits for every reader, and a room has no size limit.
//
// A slice is one read transaction that reads at most `max_slice_rows` rows or, once it has read `max_slice_bytes`, no
// further one. A room that fits in the first slice is read in one transaction. For a larger one, commits come between
// the slices. A `SqliteChangeListener` tells which rows they changed, and those are read again. The slice that finds no
// changed row left ends the read: at that moment every row held is the row in the database.
//
// One object makes one read, on one thread.
class SqliteRoomReader final
{
public:
    static constexpr auto max_slice_rows = std::size_t{256U};
    static constexpr auto max_slice_bytes = std::size_t{1024U * 1024U};
    // Changed rows are read again in slices this many times larger, so that a busy database cannot outrun the reader.
    static constexpr auto catch_up_factor = std::size_t{4U};

    // `after_table` is a test seam: called with each table's name once its rows were read.
    SqliteRoomReader(sqlite3& connection, std::string_view room_id,
                     std::function<void(std::string_view)> const& after_table);
    ~SqliteRoomReader() = default;
    SqliteRoomReader(SqliteRoomReader const&) = delete;
    auto operator=(SqliteRoomReader const&) -> SqliteRoomReader& = delete;
    SqliteRoomReader(SqliteRoomReader&&) = delete;
    auto operator=(SqliteRoomReader&&) -> SqliteRoomReader& = delete;

    // Nullopt when a read failed, or when other processes kept changing the database. No lock is held afterwards.
    [[nodiscard]] auto read() -> std::optional<RoomReloadSnapshot>;

private:
    // Which rows a statement selects.
    enum class Page : std::uint8_t
    {
        first,
        next,
        one_row,
    };

    // The rows read so far, by rowid. Rows of a table without a room ID can belong to another room, because a changed
    // row is read by its rowid alone; `assemble` leaves those out.
    struct Rows final
    {
        std::map<std::int64_t, PersistentRoom> rooms{};
        std::map<std::int64_t, PersistentMembership> memberships{};
        // `invite_state_events_json` holds the column's text as one element until `assemble` parses it.
        std::map<std::int64_t, PersistentInvite> invites{};
        std::map<std::int64_t, PersistentEvent> events{};
        std::map<std::int64_t, PersistentStateEvent> state{};
        std::map<std::int64_t, PersistentStateGroup> state_groups{};
        std::map<std::int64_t, PersistentStateGroupStateEntry> state_group_state{};
        std::map<std::int64_t, PersistentEventStateGroup> event_state_groups{};
        std::map<std::int64_t, PersistentForwardExtremity> forward_extremities{};
        std::map<std::int64_t, PersistentStickyEvent> sticky_events{};
        std::map<std::int64_t, PersistentEventEdge> event_edges{};
        std::map<std::int64_t, PersistentEventAuth> event_auth{};
        std::map<std::int64_t, PersistentEventSignature> event_signatures{};
    };

    [[nodiscard]] auto read_once() -> bool;
    [[nodiscard]] auto read_table(SqliteRoomTable table) -> bool;
    // All rows of `table` whose key column is `key`.
    [[nodiscard]] auto read_rows_of(SqliteRoomTable table, std::string const& key) -> bool;
    // Reads the rows that commits changed since they were read, until none is left.
    [[nodiscard]] auto catch_up() -> bool;
    [[nodiscard]] auto read_changed_row(SqliteChangedRow const& changed) -> bool;

    [[nodiscard]] auto ensure_slice() -> bool;
    // Begins the transaction and takes its lock, waiting for commits that are in progress.
    [[nodiscard]] auto take_shared_lock() -> bool;
    // One try, which does not wait: an SQLite result code.
    [[nodiscard]] auto try_shared_lock() -> int;
    [[nodiscard]] auto slice_is_full() const noexcept -> bool;
    auto end_slice() -> void;

    [[nodiscard]] auto statement(SqliteRoomTable table, Page page) -> sqlite3_stmt*;
    auto store_row(SqliteRoomTable table, sqlite3_stmt& row) -> void;
    auto erase_row(SqliteRoomTable table, std::int64_t rowid) -> void;
    [[nodiscard]] auto assemble() -> RoomReloadSnapshot;

    sqlite3& m_connection;
    SqliteChangeFeed& m_feed;
    std::string m_room_id;
    std::function<void(std::string_view)> const& m_after_table;

    // Before the transaction: its end must not find a statement running.
    std::optional<SqliteReadTransaction> m_transaction{};
    SqliteStatement m_lock_statement{};
    std::map<std::pair<SqliteRoomTable, Page>, SqliteStatement> m_statements{};

    std::optional<SqliteChangeListener> m_listener{};
    // The file change counter of the newest slice: the commits up to it are in `m_changed` or were read.
    std::optional<std::uint32_t> m_counter{};
    std::set<SqliteChangedRow> m_changed{};
    // Another process changed the database during the read, so what changed is not known.
    bool m_changed_by_others{false};

    std::size_t m_slices{0U};
    std::size_t m_slice_rows{0U};
    std::size_t m_slice_bytes{0U};
    std::size_t m_slice_factor{1U};
    Rows m_rows{};
};

} // namespace merovingian::database::detail
