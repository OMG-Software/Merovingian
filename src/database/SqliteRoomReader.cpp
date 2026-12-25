// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/SqliteRoomReader.hpp"

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/SqliteChangeFeed.hpp"
#include "merovingian/database/SqliteExecution.hpp"
#include "merovingian/database/SqliteReaderTurns.hpp"
#include "merovingian/database/StickyEventRowText.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::database::detail
{
namespace
{

    // How often a read starts again because another process changed the database during it.
    constexpr auto max_attempts = 3;
    // How long one slice waits for its lock, and how often it looks.
    constexpr auto lock_wait = std::chrono::seconds{30};
    constexpr auto lock_poll = std::chrono::milliseconds{1};
    // An extended SQLite result code has the primary one in its low byte.
    constexpr auto primary_code_mask = 0xFF;

    // SQLite answers a taken lock at once while this lives, instead of waiting for it.
    class WithoutBusyTimeout final
    {
    public:
        explicit WithoutBusyTimeout(sqlite3& connection)
            : m_connection{connection}
            , m_set{sqlite3_busy_timeout(&connection, 0) == SQLITE_OK}
        {
        }
        ~WithoutBusyTimeout() noexcept
        {
            std::ignore = sqlite3_busy_timeout(&m_connection, sqlite_busy_timeout_ms);
        }
        WithoutBusyTimeout(WithoutBusyTimeout const&) = delete;
        auto operator=(WithoutBusyTimeout const&) -> WithoutBusyTimeout& = delete;
        WithoutBusyTimeout(WithoutBusyTimeout&&) = delete;
        auto operator=(WithoutBusyTimeout&&) -> WithoutBusyTimeout& = delete;

        [[nodiscard]] auto set() const noexcept -> bool
        {
            return m_set;
        }

    private:
        sqlite3& m_connection;
        bool m_set;
    };

    // Counts this reader among those that wait for the lock while this lives. One that stayed counted would hold up
    // every later write.
    class WaitingReader final
    {
    public:
        explicit WaitingReader(SqliteReaderTurns& turns)
            : m_turns{turns}
        {
            m_turns.reader_waits();
        }
        ~WaitingReader() noexcept
        {
            m_turns.reader_done_waiting();
        }
        WaitingReader(WaitingReader const&) = delete;
        auto operator=(WaitingReader const&) -> WaitingReader& = delete;
        WaitingReader(WaitingReader&&) = delete;
        auto operator=(WaitingReader&&) -> WaitingReader& = delete;

    private:
        SqliteReaderTurns& m_turns;
    };

    // How one table is read in pages. `key` selects the rows: the room, or the event or state group they belong to.
    // Pages follow `cursor`, the rest of the primary key, so that an index gives each page without reading others.
    // Without a cursor they follow the rowid, which every index ends with.
    struct TableQuery final
    {
        std::string_view key;
        std::string_view cursor;
        int cursor_columns;
        std::string_view columns;
    };

    constexpr auto queries = std::array<TableQuery, sqlite_room_table_count>{
        {
         {"room_id", "", 0, "room_id, creator_user_id, directory_public"},
         {"room_id", "user_id", 1, "room_id, user_id, membership, stream_ordering"},
         {"room_id", "user_id", 1,
             "room_id, user_id, sender_user_id, event_id, signed_event_json, invite_state_json, stream_ordering, "
             "resident_server"},
         {"room_id", "", 0, "event_id, room_id, sender_user_id, json, depth, stream_ordering, status"},
         {"room_id", "event_type, state_key", 2, "room_id, event_type, state_key, event_id"},
         {"room_id", "", 0, "state_group_id, room_id, parent_state_group_id, delta_depth"},
         {"state_group_id", "event_type, state_key", 2, "state_group_id, event_type, state_key, event_id"},
         {"event_id", "", 0, "event_id, state_group_id"},
         {"room_id", "event_id", 1, "room_id, event_id"},
         {"room_id", "", 0, "event_id, room_id, sender, received_at_ms, expires_at_ms"},
         {"event_id", "prev_event_id", 1, "event_id, prev_event_id"},
         {"event_id", "auth_event_id", 1, "event_id, auth_event_id"},
         {"event_id", "server_name, key_id", 2, "event_id, server_name, key_id, signature"},
         }
    };

    [[nodiscard]] auto query_of(SqliteRoomTable table) noexcept -> TableQuery const&
    {
        return queries[static_cast<std::size_t>(table)];
    }

    // The tables whose rows belong to an event, not directly to a room.
    constexpr auto tables_of_events = std::array{SqliteRoomTable::event_state_groups, SqliteRoomTable::event_edges,
                                                 SqliteRoomTable::event_auth, SqliteRoomTable::event_signatures};

    template <typename Row>
    [[nodiscard]] auto values_of(std::map<std::int64_t, Row>& rows) -> std::vector<Row>
    {
        auto values = std::vector<Row>{};
        values.reserve(rows.size());
        for (auto& row : rows)
        {
            values.push_back(std::move(row.second));
        }
        rows.clear();
        return values;
    }

} // namespace

SqliteRoomReader::SqliteRoomReader(sqlite3& connection, std::string_view room_id,
                                   std::function<void(std::string_view)> const& after_table)
    : m_connection{connection}
    , m_feed{SqliteChangeFeed::of(connection)}
    , m_room_id{room_id}
    , m_after_table{after_table}
{
}

auto SqliteRoomReader::read() -> std::optional<RoomReloadSnapshot>
{
    for (auto attempt = 0; attempt < max_attempts; ++attempt)
    {
        m_rows = {};
        m_changed.clear();
        m_counter.reset();
        m_changed_by_others = false;
        m_slices = 0U;
        m_slice_factor = 1U;
        // Before the first transaction, so that no commit after it is missed.
        m_listener.emplace(m_feed);
        auto const done = read_once();
        end_slice();
        m_listener.reset();
        if (done)
        {
            // Parsing and joining the rows in memory needs no lock.
            return assemble();
        }
        if (!m_changed_by_others)
        {
            break;
        }
    }
    return std::nullopt;
}

auto SqliteRoomReader::read_once() -> bool
{
    for (auto index = std::size_t{0U}; index < sqlite_room_table_count; ++index)
    {
        auto const table = static_cast<SqliteRoomTable>(index);
        if (table == SqliteRoomTable::event_edges && m_slices == 1U && m_rows.events.empty())
        {
            return true;
        }
        if (!read_table(table))
        {
            return false;
        }
        // One slice so far: the lock stays, and a small room is read in one transaction. Otherwise nothing needs it
        // between two tables.
        if (m_slices > 1U || index + 1U == sqlite_room_table_count)
        {
            end_slice();
        }
        if (m_after_table)
        {
            m_after_table(sqlite_room_table_name(table));
        }
    }
    return m_slices == 1U || catch_up();
}

auto SqliteRoomReader::read_table(SqliteRoomTable table) -> bool
{
    if (query_of(table).key == "room_id")
    {
        return read_rows_of(table, m_room_id);
    }
    auto keys = std::vector<std::string>{};
    if (table == SqliteRoomTable::state_group_state)
    {
        keys.reserve(m_rows.state_groups.size());
        for (auto const& group : m_rows.state_groups)
        {
            keys.push_back(group.second.state_group_id);
        }
    }
    else
    {
        keys.reserve(m_rows.events.size());
        for (auto const& event : m_rows.events)
        {
            keys.push_back(event.second.event_id);
        }
    }
    // A table that cannot be read fails the read even when no row of it is needed.
    if (!ensure_slice() || statement(table, Page::first) == nullptr)
    {
        return false;
    }
    for (auto const& key : keys)
    {
        if (!read_rows_of(table, key))
        {
            return false;
        }
        // A key without rows costs a search too.
        ++m_slice_rows;
        if (slice_is_full())
        {
            end_slice();
        }
    }
    return true;
}

auto SqliteRoomReader::read_rows_of(SqliteRoomTable table, std::string const& key) -> bool
{
    auto const& query = query_of(table);
    auto page = Page::first;
    auto parameters = std::vector<std::string>{key};
    auto last_rowid = std::int64_t{0};
    while (true)
    {
        if (!ensure_slice())
        {
            return false;
        }
        auto* const rows = statement(table, page);
        if (rows == nullptr || !bind_text_params(*rows, parameters) ||
            (page == Page::next && query.cursor_columns == 0 && sqlite3_bind_int64(rows, 2, last_rowid) != SQLITE_OK))
        {
            return false;
        }
        auto step = first_step(m_connection, *rows);
        for (; step == SQLITE_ROW; step = sqlite3_step(rows))
        {
            store_row(table, *rows);
            ++m_slice_rows;
            if (slice_is_full())
            {
                break;
            }
        }
        if (step == SQLITE_ROW)
        {
            // The next page starts after this row.
            last_rowid = sqlite3_column_int64(rows, 0);
            parameters.resize(1U);
            for (auto column = 1; column <= query.cursor_columns; ++column)
            {
                parameters.push_back(column_text(*rows, column));
            }
        }
        std::ignore = sqlite3_reset(rows);
        if (step != SQLITE_ROW)
        {
            return step == SQLITE_DONE;
        }
        end_slice();
        page = Page::next;
    }
}

auto SqliteRoomReader::catch_up() -> bool
{
    m_slice_factor = catch_up_factor;
    while (true)
    {
        if (!ensure_slice())
        {
            return false;
        }
        while (m_transaction.has_value() && !m_changed.empty())
        {
            auto const changed = m_changed.extract(m_changed.begin()).value();
            if (!read_changed_row(changed))
            {
                return false;
            }
            ++m_slice_rows;
            if (slice_is_full())
            {
                end_slice();
            }
        }
        if (m_transaction.has_value())
        {
            // This transaction still holds the lock, and every commit it can see was read again.
            return true;
        }
    }
}

auto SqliteRoomReader::read_changed_row(SqliteChangedRow const& changed) -> bool
{
    auto* const row = statement(changed.table, Page::one_row);
    if (row == nullptr || sqlite3_bind_int64(row, 1, changed.rowid) != SQLITE_OK)
    {
        return false;
    }
    auto const known_event = [this, &changed]() -> std::string {
        auto const event = m_rows.events.find(changed.rowid);
        return changed.table != SqliteRoomTable::events || event == m_rows.events.end() ? std::string{}
                                                                                        : event->second.event_id;
    };
    auto const before = known_event();
    auto const step = first_step(m_connection, *row);
    if (step == SQLITE_ROW)
    {
        store_row(changed.table, *row);
    }
    else if (step == SQLITE_DONE)
    {
        erase_row(changed.table, changed.rowid);
    }
    std::ignore = sqlite3_reset(row);
    if (step != SQLITE_ROW && step != SQLITE_DONE)
    {
        return false;
    }
    // An event that is new here may have rows in the other tables that were written before this read began.
    if (auto const event_id = known_event(); !event_id.empty() && event_id != before)
    {
        return std::ranges::all_of(tables_of_events, [this, &event_id](SqliteRoomTable table) {
            return read_rows_of(table, event_id);
        });
    }
    return true;
}

auto SqliteRoomReader::ensure_slice() -> bool
{
    if (m_transaction.has_value())
    {
        return true;
    }
    if (!take_shared_lock())
    {
        return false;
    }
    auto* const file = main_database_file(m_connection);
    auto const counter = file == nullptr ? std::nullopt : read_file_change_counter(*file);
    if (!counter.has_value())
    {
        end_slice();
        return false;
    }
    if (m_counter.has_value() && (!m_listener.has_value() || !m_listener->take(*m_counter, *counter, m_changed)))
    {
        m_changed_by_others = true;
        end_slice();
        return false;
    }
    m_counter = counter;
    ++m_slices;
    m_slice_rows = 0U;
    m_slice_bytes = 0U;
    return true;
}

auto SqliteRoomReader::take_shared_lock() -> bool
{
    // SQLite's own wait polls every 100 ms in the end, and commits that follow each other leave gaps far shorter than
    // that. So the waiting is done here, where the next writer lets this reader go first.
    auto const no_wait = WithoutBusyTimeout{m_connection};
    if (!no_wait.set())
    {
        return false;
    }
    auto result = try_shared_lock();
    if ((result & primary_code_mask) == SQLITE_BUSY)
    {
        auto const waiting = WaitingReader{m_feed.reader_turns()};
        auto const deadline = std::chrono::steady_clock::now() + lock_wait;
        while ((result & primary_code_mask) == SQLITE_BUSY && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(lock_poll);
            result = try_shared_lock();
        }
    }
    return result == SQLITE_ROW || result == SQLITE_DONE;
}

auto SqliteRoomReader::try_shared_lock() -> int
{
    m_transaction.emplace(m_connection);
    if (!m_transaction->active())
    {
        m_transaction.reset();
        return SQLITE_ERROR;
    }
    auto result = SQLITE_OK;
    if (m_lock_statement == nullptr)
    {
        if (auto prepared = prepare(m_connection, "SELECT 1 FROM sqlite_master LIMIT 1"); prepared.has_value())
        {
            m_lock_statement = std::move(*prepared);
        }
        else
        {
            result = sqlite3_errcode(&m_connection);
        }
    }
    if (m_lock_statement != nullptr)
    {
        result = first_step(m_connection, *m_lock_statement);
        std::ignore = sqlite3_reset(m_lock_statement.get());
    }
    if (result != SQLITE_ROW && result != SQLITE_DONE)
    {
        m_transaction.reset();
    }
    return result;
}

auto SqliteRoomReader::slice_is_full() const noexcept -> bool
{
    return m_slice_rows >= max_slice_rows * m_slice_factor || m_slice_bytes >= max_slice_bytes * m_slice_factor;
}

auto SqliteRoomReader::end_slice() -> void
{
    m_transaction.reset();
}

auto SqliteRoomReader::statement(SqliteRoomTable table, Page page) -> sqlite3_stmt*
{
    auto& prepared = m_statements[{table, page}];
    if (prepared != nullptr)
    {
        return prepared.get();
    }
    auto const& query = query_of(table);
    auto const order = query.cursor.empty() ? std::string{"rowid"} : std::string{query.cursor};
    auto sql = std::string{"SELECT rowid, "};
    if (!query.cursor.empty())
    {
        sql += order + ", ";
    }
    sql += std::string{query.columns} + " FROM " + std::string{sqlite_room_table_name(table)};
    if (page == Page::one_row)
    {
        sql += " WHERE rowid = ?1";
    }
    else
    {
        sql += " WHERE " + std::string{query.key} + " = ?1";
        if (page == Page::next)
        {
            sql += " AND (" + order + ") > (" + (query.cursor_columns == 2 ? "?2, ?3" : "?2") + ")";
        }
        sql += " ORDER BY " + order;
    }
    if (auto statement = prepare(m_connection, sql); statement.has_value())
    {
        prepared = std::move(*statement);
    }
    return prepared.get();
}

auto SqliteRoomReader::store_row(SqliteRoomTable table, sqlite3_stmt& row) -> void
{
    auto const rowid = sqlite3_column_int64(&row, 0);
    // The columns are numbered as the table's query names them, after the rowid and the cursor. Their bytes count
    // towards the size of the slice.
    auto const text = [this, &row, first = 1 + query_of(table).cursor_columns](int column) {
        auto value = column_text(row, first + column);
        m_slice_bytes += value.size();
        return value;
    };
    // A changed row was read by its rowid, so it can be another room's.
    auto const store = [this, &rowid](auto& rows, auto value) {
        if (value.room_id == m_room_id)
        {
            rows.insert_or_assign(rowid, std::move(value));
        }
        else
        {
            rows.erase(rowid);
        }
    };
    // Rows go in by rowid, so a row that is read again replaces what was read of it before. The tables that call
    // `store` name the room. The others name an event or a state group only, so a row of another room can get in there:
    // snapshot assembly leaves out what belongs to none of the room's events or groups.
    switch (table)
    {
    case SqliteRoomTable::rooms: {
        auto room = PersistentRoom{};
        room.room_id = text(0);
        room.creator_user_id = text(1);
        room.directory_public = text_is_true(text(2));
        store(m_rows.rooms, std::move(room));
        break;
    }
    case SqliteRoomTable::membership: {
        auto membership = PersistentMembership{};
        membership.room_id = text(0);
        membership.user_id = text(1);
        membership.membership = text(2);
        membership.stream_ordering = parse_u64(text(3));
        store(m_rows.memberships, std::move(membership));
        break;
    }
    case SqliteRoomTable::invites: {
        auto invite = PersistentInvite{};
        invite.room_id = text(0);
        invite.user_id = text(1);
        invite.sender_user_id = text(2);
        invite.event_id = text(3);
        invite.signed_event_json = text(4);
        invite.invite_state_events_json = {text(5)};
        invite.stream_ordering = parse_u64(text(6));
        invite.resident_server = text(7);
        store(m_rows.invites, std::move(invite));
        break;
    }
    case SqliteRoomTable::events: {
        auto event = PersistentEvent{};
        event.event_id = text(0);
        event.room_id = text(1);
        event.sender_user_id = text(2);
        event.json = text(3);
        event.depth = parse_u64(text(4));
        event.stream_ordering = parse_u64(text(5));
        event.status = text(6);
        store(m_rows.events, std::move(event));
        break;
    }
    case SqliteRoomTable::current_state: {
        auto entry = PersistentStateEvent{};
        entry.room_id = text(0);
        entry.event_type = text(1);
        entry.state_key = text(2);
        entry.event_id = text(3);
        store(m_rows.state, std::move(entry));
        break;
    }
    case SqliteRoomTable::state_groups: {
        auto group = PersistentStateGroup{};
        group.state_group_id = text(0);
        group.room_id = text(1);
        auto const parent_text = text(2);
        // An empty parent is a group that holds its whole state.
        group.parent_state_group_id = parent_text.empty() ? std::nullopt : std::optional<std::string>{parent_text};
        group.delta_depth = static_cast<std::uint32_t>(parse_u64(text(3)));
        store(m_rows.state_groups, std::move(group));
        break;
    }
    case SqliteRoomTable::state_group_state: {
        auto entry = PersistentStateGroupStateEntry{};
        entry.state_group_id = text(0);
        entry.event_type = text(1);
        entry.state_key = text(2);
        entry.event_id = text(3);
        m_rows.state_group_state.insert_or_assign(rowid, std::move(entry));
        break;
    }
    case SqliteRoomTable::event_state_groups: {
        auto mapping = PersistentEventStateGroup{};
        mapping.event_id = text(0);
        mapping.state_group_id = text(1);
        m_rows.event_state_groups.insert_or_assign(rowid, std::move(mapping));
        break;
    }
    case SqliteRoomTable::forward_extremities: {
        auto extremity = PersistentForwardExtremity{};
        extremity.room_id = text(0);
        extremity.event_id = text(1);
        store(m_rows.forward_extremities, std::move(extremity));
        break;
    }
    case SqliteRoomTable::sticky_events: {
        auto columns = std::array<std::string, sticky_event_row_columns>{};
        for (auto index = std::size_t{0U}; index < columns.size(); ++index)
        {
            columns[index] = text(static_cast<int>(index));
        }
        // Read as hydration reads them: a row that cannot be read exactly is left out, never repaired (ADR-0858).
        if (auto sticky = parse_sticky_event_row(columns); sticky.has_value())
        {
            store(m_rows.sticky_events, std::move(*sticky));
        }
        else
        {
            m_rows.sticky_events.erase(rowid);
        }
        break;
    }
    case SqliteRoomTable::event_edges: {
        auto edge = PersistentEventEdge{};
        edge.event_id = text(0);
        edge.prev_event_id = text(1);
        m_rows.event_edges.insert_or_assign(rowid, std::move(edge));
        break;
    }
    case SqliteRoomTable::event_auth: {
        auto auth = PersistentEventAuth{};
        auth.event_id = text(0);
        auth.auth_event_id = text(1);
        m_rows.event_auth.insert_or_assign(rowid, std::move(auth));
        break;
    }
    case SqliteRoomTable::event_signatures: {
        auto signature = PersistentEventSignature{};
        signature.event_id = text(0);
        signature.server_name = text(1);
        signature.key_id = text(2);
        signature.signature = text(3);
        m_rows.event_signatures.insert_or_assign(rowid, std::move(signature));
        break;
    }
    }
}

auto SqliteRoomReader::erase_row(SqliteRoomTable table, std::int64_t rowid) -> void
{
    switch (table)
    {
    case SqliteRoomTable::rooms:
        m_rows.rooms.erase(rowid);
        break;
    case SqliteRoomTable::membership:
        m_rows.memberships.erase(rowid);
        break;
    case SqliteRoomTable::invites:
        m_rows.invites.erase(rowid);
        break;
    case SqliteRoomTable::events:
        m_rows.events.erase(rowid);
        break;
    case SqliteRoomTable::current_state:
        m_rows.state.erase(rowid);
        break;
    case SqliteRoomTable::state_groups:
        m_rows.state_groups.erase(rowid);
        break;
    case SqliteRoomTable::state_group_state:
        m_rows.state_group_state.erase(rowid);
        break;
    case SqliteRoomTable::event_state_groups:
        m_rows.event_state_groups.erase(rowid);
        break;
    case SqliteRoomTable::forward_extremities:
        m_rows.forward_extremities.erase(rowid);
        break;
    case SqliteRoomTable::sticky_events:
        m_rows.sticky_events.erase(rowid);
        break;
    case SqliteRoomTable::event_edges:
        m_rows.event_edges.erase(rowid);
        break;
    case SqliteRoomTable::event_auth:
        m_rows.event_auth.erase(rowid);
        break;
    case SqliteRoomTable::event_signatures:
        m_rows.event_signatures.erase(rowid);
        break;
    }
}

auto SqliteRoomReader::assemble() -> RoomReloadSnapshot
{
    auto snapshot = RoomReloadSnapshot{};
    if (!m_rows.rooms.empty())
    {
        snapshot.room = std::move(m_rows.rooms.begin()->second);
    }
    snapshot.memberships = values_of(m_rows.memberships);
    snapshot.invites = values_of(m_rows.invites);
    for (auto& invite : snapshot.invites)
    {
        invite.invite_state_events_json = parse_invite_state_events_json(invite.invite_state_events_json.front());
    }
    snapshot.state = values_of(m_rows.state);

    auto groups = std::unordered_set<std::string>{};
    for (auto const& group : m_rows.state_groups)
    {
        groups.insert(group.second.state_group_id);
    }
    auto events = std::unordered_set<std::string>{};
    for (auto const& event : m_rows.events)
    {
        events.insert(event.second.event_id);
    }
    std::erase_if(m_rows.state_group_state, [&groups](auto const& entry) {
        return !groups.contains(entry.second.state_group_id);
    });
    std::erase_if(m_rows.event_state_groups, [&events](auto const& mapping) {
        return !events.contains(mapping.second.event_id);
    });
    snapshot.state_groups = values_of(m_rows.state_groups);
    snapshot.state_group_state = values_of(m_rows.state_group_state);
    snapshot.event_state_groups = values_of(m_rows.event_state_groups);

    snapshot.forward_extremities = values_of(m_rows.forward_extremities);
    std::ranges::sort(snapshot.forward_extremities, {}, &PersistentForwardExtremity::event_id);
    snapshot.sticky_events = values_of(m_rows.sticky_events);
    std::ranges::sort(snapshot.sticky_events, {}, &PersistentStickyEvent::event_id);
    if (m_rows.events.empty())
    {
        return snapshot;
    }

    // Rows of other rooms' events find no event here and are left out.
    auto relations = PersistentStore{};
    std::ignore = relations.events.insert_all(values_of(m_rows.events));
    relations.event_edges = values_of(m_rows.event_edges);
    relations.event_auth = values_of(m_rows.event_auth);
    relations.event_signatures = values_of(m_rows.event_signatures);
    reconstruct_event_relations(relations);
    snapshot.events = relations.events.extract();
    return snapshot;
}

} // namespace merovingian::database::detail
