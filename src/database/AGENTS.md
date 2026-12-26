# src/database/ — Database Module

Manages schema migrations and provides a dual-backend (SQLite / PostgreSQL) persistent store.

## Key files

| File | Responsibility |
|---|---|
| `PersistentStore.cpp` | Abstract store interface — all other modules use this, never the backend directly |
| `SqliteStore.cpp` | SQLite backend — used for development and single-node deployments |
| `SqliteRoomReader.cpp` | Reads one room in short transactions, as one commit left it (rule 10, ADR-0967) |
| `SqliteChangeFeed.cpp`, `SqliteChangeListener.cpp` | Which rows each commit of this process changed, by file change counter, for the room reads in progress (ADR-0967) |
| `SqliteWriterWatch.cpp` | The update, commit and rollback hooks of a read-write connection, which feed `SqliteChangeFeed`; owned by the connection's deleter. A transaction that wrote no page is not published (ADR-0967) |
| `SqliteReaderTurns.cpp` | Lets a reader that waits for the lock start before the next write transaction (ADR-0967) |
| `SqliteLockWait.cpp` | `wait_for_shared_lock`: takes a reader's lock in turn with this process's commits. Opening a reader, listing the rooms and each slice use it, never SQLite's busy handler (ADR-0967) |
| `SqliteRoomTable.cpp`, `SqliteChangedRow.hpp` | The tables of a room snapshot in read order, and a changed row's name |
| `SqliteExecution.cpp`, `SqliteReadTransaction.cpp`, `SqliteStatementDeleter.cpp` | The statement helpers and the read transaction that the SQLite files share |
| `PostgresqlStore.cpp` | PostgreSQL backend — used for production |
| `Migration.cpp` | Runs numbered SQL migrations in order; idempotent on re-run |
| `MigrationFiles.cpp` | Parses `migrations/*.sql` for `merovingian-db-migrate --migrations` and the tests; the server runs the C++ catalog |
| `Connection.cpp` | Connection lifecycle and pool management |
| `PreparedStatement.cpp` | Prepared statement wrapper; parameters are always bound, never interpolated |
| `Schema.cpp` | The schema by version: the frozen v1 arrays `core_tables` and `core_indexes` (ADR-0224: a schema change is a new numbered migration, never an edit to v1), the v2 arrays `oauth_tables` and `oauth_indexes`, `schema_definitions_added_by`/`schema_indexes_added_by`, the initial (v1) and current lists built from them, the `CREATE TABLE`/`CREATE INDEX` SQL, and `current_schema_version()` (ADR-0778) |
| `OAuthTables.cpp` | `OAuthTables`, the in-memory copy of `oauth_clients` and `oauth_sessions`: clients by ID, sessions by (user, device), a per-user index, a session count per client and the sessionless clients ordered by last use (ADR-0776, ADR-0777) |
| `DelayedEventTable.cpp` | `DelayedEventTable`, the in-memory copy of `delayed_events`: by delay ID, per user (scheduled by due time, finalised by finalised time), the due order that skips a being-sent row, by (user, device, room, type, transaction ID), by event ID, and the finalised rows by finalised time (ADR-0824). Also `delayed_event_due_ms` (a saturating sum) |
| `DelayedEventStore.cpp` | The delayed-event store functions and their caps (`max_delayed_event_id_bytes` 64, `max_delayed_event_content_bytes` 65,536, `max_delayed_event_error_bytes` 1,024, `max_delayed_event_field_bytes` 255, `max_delayed_event_delay_ms` 31 days): store, restart, cancel, record the outcome of a send, delete a user's rows, prune by age. Finalising evicts the user's oldest finalised rows in the same transaction (ADR-0824, ADR-0825) |
| `DelayedEventStatusText.cpp` | The `status` column's text for `DelayedEventStatus` and its strict parse (an unknown text makes hydration skip the row) |
| `DelayedEventRowText.cpp` | `parse_delayed_event_row`, the one strict reading of a stored row both loaders use: the three numeric columns are 1+ ASCII digits that fit 64 bits, both booleans are exactly `true` or `false`, a scheduled row's `delay_ms` is 1 to `max_delayed_event_delay_ms`, a finalised row has a non-zero `finalised_at_ms`. Anything else is skipped, never repaired or guessed |
| `LiveKitDelegationTable.cpp` | `LiveKitDelegationTable`, the in-memory copy of `livekit_delegations` (migration 004, ADR-0832): by delay ID, by (user, room, slot, member) and a count per user; the caps (`max_livekit_delegation_delay_id_bytes` 64, `max_livekit_delegation_field_bytes` 255) and `livekit_delegation_is_storable` |
| `LiveKitDelegationStore.cpp` | `store_livekit_delegation` (one transaction replaces the row of the same key and of the same delay ID), `delete_livekit_delegation`, `delete_livekit_delegations_of_user` (always runs the DELETE, so a row hydration skipped goes too) |
| `LiveKitDelegationRowText.cpp` | `parse_livekit_delegation_row`, the strict reading of a stored row both loaders use; a bad row is skipped and counted (`livekit_delegation_rows_skipped_at_load`), never repaired |
| `StickyEventTable.cpp` | `StickyEventTable`, the in-memory copy of `sticky_events` (migration 005, ADR-0854): by event ID, by room and by sender (each ordered by expiry, then event ID) and by expiry; every reader takes `now_ms` and never returns an expired row; `rows_examined`; the cap `max_sticky_event_field_bytes` 255 and `sticky_event_is_storable` |
| `AdminTotpRowText.cpp` | `parse_admin_totp_row`, the strict reading of an `admin_totp_secrets` row (migration 006, ADR-0887) both loaders use; a row it cannot read exactly is skipped and counted in `PersistentStore::admin_totp_rows_skipped_at_load` |
| `StickyEventStore.cpp` | `record_sticky_event` (one transaction inserts the row and expires the sender's oldest unexpired rows past `max_per_sender`, then the room's fair-share victims past `max_per_room`, ADR-0857; returns a `StickyEventRecordOutcome` naming the other rooms that lost a row, ADR-0862), `delete_sticky_event`, `delete_sticky_events_of_user` (always runs the DELETE) and `prune_expired_sticky_events` (also deletes orphaned `delayed_event_sticky_durations` rows) |
| `StickyEventView.cpp` | `attach_sticky_remaining` (adds `sticky_duration_remaining_ms` and `msc4354_sticky_duration_ttl_ms` to an unexpired sticky event's `unsigned`, called by `client_event_with_id`) and `sticky_clock_now_ms` (the clock the sticky readers judge against; `PersistentStore::test_sticky_clock_ms` overrides it in tests) |
| `RegistrationTokenTable.cpp` | `RegistrationTokenTable`, the in-memory copy of `registration_tokens` (migration 007, ADR-0886): rows by token ID, and a digest index by hash whose every candidate is confirmed with `crypto::constant_time_equal`; `registration_token_is_storable`, `registration_token_is_live` and the caps (`max_registration_tokens` 1024) |
| `RegistrationTokenStore.cpp` | `store_registration_token` (deletes dead rows and inserts one in one transaction, `full` at the cap, never evicts a live row), `set_registration_token_uses` and `delete_registration_token`; each takes an optional audit row committed in the same transaction |
| `RegistrationTokenRowText.cpp` | `parse_registration_token_row`, the strict reading both loaders use; a bad row is skipped and counted (`registration_token_rows_skipped_at_load`), never repaired |
| `StrictDecimal.cpp` | `parse_strict_u64`: one or more decimal digits that fit 64 bits, nothing else. Shared by the row readers of delayed events, LiveKit delegations and registration tokens |
| `FederationDestinationStore.cpp` | `forget_federation_destinations`, deletes the named destinations in one transaction (ADR-0947) |
| `StoredRowRepair.cpp` | `stored_row_repairs`: the rules (a count and a DELETE each) both backends apply at every start, before a table is read, for rows of earlier versions that do harm once loaded (ADR-0899) |
| `StickyEventRowText.cpp` | `parse_sticky_event_row` and `parse_sticky_duration_ms`, the strict readings both loaders use; a bad row is skipped and counted (`sticky_event_rows_skipped_at_load`), never repaired |
| `OAuthStore.cpp` | The OAuth 2.0 store functions and their caps (`max_oauth_client_metadata_bytes` 16 KiB, `max_oauth_scope_bytes` 2048, `max_oauth_client_id_bytes` 128): insert-or-keep clients, the once-a-day touch, delete a set of clients, sessionless clients oldest first, and the session row's prepare/remember pair |
| `EventTable.cpp` | `EventTable`, the in-memory mirror of the `events` table with its indexes by event ID, stream order, room and stream order, room and time, and relation target (ADR-0215, ADR-0300, ADR-0430, ADR-0435). `position_of` names a row and `removals()` tells whether positions still hold (ADR-0936) |
| `RedactionView.cpp` | Client-facing redaction presentation: adds `redacts` to `m.room.redaction` events and `redacted_because` under `unsigned` of redacted events (CSAZ-11) |
| `PersistentServerSigningKey.cpp` | A stored server signing-key row; wipes the secret on destruction and on overwrite |
| `PostgresqlConnection.cpp` | `PostgresqlConnection`: runs one prepared statement (binary `bytea` parameters) or a `BEGIN`/`COMMIT` transaction on its libpq connection, and judges whether an idle connection may be reused |
| `PostgresqlExecution.cpp` | Module-internal (`detail`, `PostgresqlExecution.hpp`): the libpq result helpers `PostgresqlStore.cpp` and `PostgresqlConnection.cpp` share: redacted connection errors, result status, `load_result_rows` (decodes `bytea` columns), `execute_raw_command` |
| `PostgresqlResultDeleter.cpp` | The `PQclear` deleter for `PostgresqlResultPtr` |
| `PostgresqlConnectionDeleter.cpp`, `SqliteConnectionDeleter.cpp` | The `PQfinish` and `sqlite3_close` deleters for the owning connection pointers |
| `LibraryVersions.cpp` | Reports the SQLite and libpq versions (running and build-time) for the start-up log |
| `RoomAliasTable.cpp` | `RoomAliasTable`, the in-memory mirror of `room_aliases` with indexes by alias, room and creator (ADR-0581) |
| `ForwardExtremityTable.cpp` | `ForwardExtremityTable`, a room's tips with a count per server of their sender (ADR-0602) |
| `ResolvedStateMemo.cpp` | `ResolvedStateMemo`, each room's last resolved state, bounded and in memory only (ADR-0600) |
| `StateChangeLog.cpp` | `StateChangeLog`, every change to a room's resolved current state since start-up, filed at the sync position from which a client sees it and never at or below one already served; bounded per room (1,024) and in all (65,536), in memory only, started by the main process alone (ADR-0827) |
| `StateBeforeMemo.cpp` | `StateBeforeMemo`, the group holding the state before an event by its distinct prev groups, bounded and in memory only (ADR-0694) |
| `StateGroupTable.cpp`, `StateGroupEntryTable.cpp`, `EventStateGroupTable.cpp` | The state-group tables with their hash indexes (ADR-0325); their shared rules are in `StateGroupTableSupport.hpp` |
| `RuntimeDatabaseConfig.cpp` | Exposes the live store to the rest of the server |

## Security rules — non-negotiable

1. **Never interpolate values into SQL strings.** Always use prepared statements with bound
   parameters. SQL injection is a critical vulnerability — `PreparedStatement.hpp` enforces this.
2. **Never log raw query parameters** that may contain tokens, passwords, or PII.
3. **Schema changes go in `migrations/`**, not in ad-hoc `ALTER TABLE` calls in code.
4. **Every write to a `BLOB` column sets `BoundValue::binary`.** PostgreSQL then binds the
   bytes in libpq's binary format; any other way truncates at a NUL or rejects non-UTF-8.
   Reads need nothing per column: `load_result_rows` decodes every `bytea` result column
   (`PQftype`). The columns are `media_blobs.bytes` and `server_signing_keys.secret_key`.
5. **Never retain committed statements in production.** `PersistentStore::captured_statements`
   is empty and disabled unless a test calls `enable_statement_capture`; it is bounded and drops
   the oldest entry first. A committed statement's bound parameters include password and token
   hashes, so keeping them would leave those hashes in process memory for its whole life.
6. **In-memory mirrors of append-only tables are bounded windows.** `PersistentStore::audit_log`
   holds the newest `max_in_memory_audit_events` rows; append through `append_audit_event` and
   hydrate through `remember_audit_event`, never `push_back`. The table is NOT append-only: retention deletes rows older
   than `security.audit_log_retention_days` (ADR-0489), so never order `audit_log` by `ctid` alone (PostgreSQL orders by
   `created_at_ms`, then `ctid`) and name the columns of every insert. `append_audit_event` bounds
   `actor`, `target` and `reason` to 255 bytes on a UTF-8 boundary (`observability::bounded_utf8`).

7. **Persisted writes lease a pooled connection; nothing else opens one per write.** `commit_persistent_transaction`
   goes through the store's `ConnectionPool` (at most `database.pool_size` in use on PostgreSQL, ADR-0154; exactly one
   on SQLite, ADR-0834: never give SQLite a second write connection, whose wait for the first's lock is SQLite's
   polling busy handler, which loses to back-to-back commits and refuses the write after 5 s). Hold a lease for exactly
   one transaction and never take another lease while holding one, or writers can deadlock waiting for each other.
   A PostgreSQL connection is reused only while idle with nothing to read on its socket.
   Main's reads for a federation worker (room list, room snapshots) lease a reader from `SnapshotReaderPool`, opened
   one per shard before main enters a sandbox that forbids opening files or sockets (FreeBSD Capsicum, ADR-0739). Never
   read for a worker through the path- or conninfo-taking functions, which open a connection per read.

8. **Nothing in this process opens a SQLite database file except SQLite** (ADR-0157). Closing any descriptor of a
   file releases every POSIX lock the process holds on it, so a check that opens and closes the database (for its
   owner, type, size or header, or to chmod it) silently drops another connection's write lock, and another process
   then rolls back a live transaction's journal as hot. Check by name (`fstatat` with `AT_SYMLINK_NOFOLLOW`) or read
   through SQLite's own handle (`SQLITE_FCNTL_FILE_POINTER`).

9. **Read-only SQLite reads prepare through `prepare` and step through `first_step`** (ADR-0159). A writer that
   commits between SQLite's two hot-journal checks makes a read-only connection fail with `SQLITE_READONLY_ROLLBACK`
   at once, skipping the busy handler. Those helpers, and the open-time pragmas, retry that result for up to 2 s. Do
   not hold one read transaction across a whole-store load to avoid it: main's writers wait at most 5 s for it.

10. **A read that combines several tables into one picture of a room gives them as one commit left them** (ADR-0161):
    `REPEATABLE READ READ ONLY` on PostgreSQL, `SqliteRoomReader` on SQLite. There a commit waits for every reader, so no
    read holds a transaction for a time that grows with what users store: the reader reads in slices and reads again what
    `SqliteChangeFeed` says was changed (ADR-0967). A table of the snapshot is named in `SqliteRoomTable`, keeps its
    rowid (never `WITHOUT ROWID`), and is never changed with `REPLACE` or by a `DELETE` without a `WHERE`, because SQLite
    calls no update hook for these. `reload_room` relies on it; separate
    autocommit reads let a commit between them give the worker state naming an event its snapshot lacks. The snapshot
    carries the room's state groups, their entries and its events' group mappings too: federation reads fail closed on an
    event with no group, so a new table a worker-served read depends on must be added to the snapshot and `reload_room`.
    The snapshot carries the room's forward extremities too (ADR-0733): the federation worker opens no database and
    builds its whole store from snapshots main sends (`fill_store_from_room_snapshots`). It carries the room's
    unexpired `sticky_events` rows (ADR-0858), which `apply_room_snapshot` puts in place of the room's held rows
    (`StickyEventTable::erase_room`) for the worker's federation visibility exemption.

11. **The to-device queue is bounded in rows, age and bytes, per device and per user, and read through its indexes**
    (ADR-0335, ADR-0336, ADR-0618). `index_to_device_recipients` gathers all the queues of every user a batch names through
    `to_device_user_index`; `prepare_to_device_enqueue` then evicts expired, then oldest rows (count, then bytes) from that
    recipient's queue, then the user's oldest rows across devices. The rows are shared out per sender (run-3 C12, ADR-0674): `ShareBook` (one per queue, one per user) ranks senders (a local user ID, or a remote server) by share; once another sender is queued a sender holds at most half of a bound and its next message evicts its own oldest row, and a full bound gives way by evicting the largest holder's oldest row; the incoming message is always stored. `evict_queued_row` is the only place a row leaves a batch's books. Never scan a queue for a sender's row. The byte totals are never stored: they are summed from
    the rows when the batch is prepared, so they cannot drift from them. Remove in-memory rows with `erase_to_device_rows`,
    which moves the last row into the gap, so the vector has no order; a writer calls `sync_to_device_indexes` first.
    Never scan `to_device_messages` in a request. `store_account_data` and the capped writers refuse content over
    `max_account_data_row_bytes` (ADR-0339). The capped writers and `store_account_data_within_bytes` also refuse a row
    that grows the user's rows past a byte limit; they sum the user's own rows, found by the index (ADR-0931).

12. **A client transaction record is keyed by its device, and only to-device records are pruned** (ADR-0380, ADR-0381).
    `find_client_txn_event_id` takes the device; `prune_to_device_client_txns` deletes records with `room_id` empty and
    rebuilds both position indexes, and must never touch a room-send row (`unsigned.transaction_id` is served from it).
    A key backup version is created by `create_key_backup_version` and deleted by `delete_key_backup_version` with its
    sessions in one transaction (ADR-0384): never reissue a number, and never delete a version row on its own.

13. **A stored invite is judged before it is written** (ADR-0619). `store_membership_projection`,
    `prepare_store_event_with_state` and `upsert_invite` ask `invite_is_over_store_caps` before building a statement; a new
    writer of `invites` does too. Change `invites` only through `append_invite_row`, `replace_invite_row` and
    `erase_invite_row`, and look a record up with `find_invite` or `find_invite_row`. Rows are charged by
    `local_server_name`, so whoever sets it calls `rebuild_invite_indexes`, which also puts the rows in stream order. The same three functions keep the byte ledger of remote invites
    (`remote_invite_ledger`) that the byte caps per origin, per registered domain and for all read (C04, ADR-0707). Past
    the shared ones the invite handler asks `plan_remote_invite` which invites end; never end one that holds no more than
    the newcomer will (ADR-0965). They end in the transaction of the new invite (`EndedInvites`), never in one before it.

14. **A server's signing-key rows are read through `server_signing_key_index`** (C27, ADR-0713). Ask for one server's
    rows with `snapshot_server_signing_keys_of`, never `snapshot_server_signing_keys`, which copies every cached remote
    key. `public_signing_keys_of_server` (a federation worker's key lookup, ADR-0733) reads through the index too, counted
    in `server_signing_key_rows_examined`; a new per-server reader does the same. Append only through `append_server_signing_key` (store_server_signing_key and refresh_remote_signing_keys do);
    the index is trusted only while it is in step with the row count and readers scan otherwise.

15. **A federated join writes its auth chain and member rows in one transaction each** (C03, ADR-0714):
    `store_outlier_events_batch` and `store_memberships_batch`. A new writer of many rows for one answer uses a batch,
    never `store_event_with_state` or `store_membership` in a loop, which commits once per row.
    A batch of events that write no `current_state` or membership row has `prepare_outlier_events_batch`,
    `commit_prepared_outlier_batch` (reads no store state, so the caller may release its lock around it) and
    `apply_prepared_outlier_batch`. A batch that writes those rows keeps the lock for its commit (ADR-0714).
    `PersistentStore::test_before_backend_commit` is a test seam only.

## Reloading a room (F-27, ADR-0360)

`reload_room` is `load_room_snapshot` (the database read; touches no row of the store, takes no lock) followed by
`apply_room_snapshot` (the in-memory swap). A caller that shares the store with readers calls the halves itself and takes
its exclusion only around the second: the federation worker does so through `federation_worker::StoreReadGuard`. A
change to what a reload rewrites goes in both the snapshot and the swap, and the swap must keep the state index in step
(`rebuild_state_index`).

## The state index (ADR-0344)

`PersistentStore::state` has two position indexes (`state_position_index`, `state_room_index`) behind
`find_current_state_event_id` and `for_each_room_state_row`. They are trusted only while `state_indexed_rows ==
state.size()` and the row a position names still matches. Every code path that appends to or erases from `state`
calls `note_state_row_appended` or `rebuild_state_index` (the two writers in `PersistentStore.cpp`, `reload_room`,
and both hydration paths) or, for a deletion, goes through `remove_current_state_rows` (ADR-0615); a new one must too. Do not scan `state` for one key or one room in a handler.
Both readers add the rows they look at to `state_rows_examined`; tests prove a handler's state reads with it. The writers
find the row they replace through `current_state_row`, which counts there too: never with a scan of `state`, because a
join stores one event for each member of the room.

## The state change log (ADR-0827)

`PersistentStore::state_change_log` is what `/sync`'s `state_after` reads (see `src/sync/AGENTS.md`). Every in-memory change
of `state` in the main process records into it: `apply_store_event_with_state` (at the event's stream ordering),
`apply_current_state`, `store_state` and `remove_current_state_rows` (each with the causing event's ordering, which state
resolution passes through, 0 when none), and `apply_room_snapshot` calls `forget_room`. A new writer of `state` records too,
with the value the mirror held before (not the one a statement was prepared against), or a client is told a delta that is
wrong. The log is started after hydration and repair, so start-up writes are not changes; the federation worker never starts
it. It is not thread-safe: every caller holds `runtime.mutex`.

## Repair at start-up (ADR-0957)

A pass over what is stored asks an index for each row it looks at, never scans `state` or `events` for each, and
commits its writes together: a remote user decides how many rows there are. `repair_missing_state_entries` puts back a
row only for an accepted event without a state group; one that has a group was decided on by state resolution. It runs
before the memberships are reconciled and the roster is built. When it put a row back, `finish_unfinished_events` runs
once more: a room without the row of its create event has no version, so nothing in it could be finished before.

## Per-user and per-ID indexes (ADR-0440, ADR-0441)

`account_data_user_index`, `notification_user_index` and `federation_transaction_index` follow the state index's rule:
trusted only while `*_indexed_rows` equals the vector's size and the rows a position names match, else a lookup
scans. Writers call their `ensure_*` first, so they heal; hydration calls `rebuild_account_data_index`,
`rebuild_notification_index` and `rebuild_federation_transaction_index`. Look a user's account data up with
`find_account_data_content` / `for_each_user_account_data`, never by looping `store.account_data`. `store.notifications`
has no order (rows are erased by moving the last into the gap): use `list_notifications_for_user`. One event's
notifications are written by `store_notifications` and its outbound transactions by `store_federation_transactions`,
each in one transaction with the mirror changed after the commit. Tests prove cost with `committed_transaction_count`
and the `*_rows_examined` counters, not time.

`put_account_data_row` is the one function that changes an account data row in memory: it counts the write in
`account_data_revisions`, and what is kept of a user's parsed rows is used only while `account_data_revision` is the same
(ADR-0979). Never change `store.account_data` elsewhere. Code that deletes rows must call `rebuild_account_data_index`.
## The membership index (ADR-0437)

`PersistentStore::membership_room_index` holds the positions in `memberships` of each room's rows behind
`for_each_room_membership_row`. Like the state index it is trusted only while `membership_indexed_rows ==
memberships.size()` and each position names a row of the room; otherwise a reader scans. Every code path that appends
to `memberships` calls `note_membership_row_appended` (`store_membership`, `apply_membership_projection`, the room
creation writer), every one that erases calls `rebuild_membership_index` (`delete_membership`, `apply_room_snapshot`),
and both hydration paths rebuild it after loading. A row's room never changes in place. A new writer does the same.
`membership_user_index` is the same index keyed by user (`for_each_user_membership_row`, ADR-0609), maintained at the same points and counted in `membership_rows_examined`. Read a user's rows through it, not by scanning `memberships`.
## Row position indexes for keys, users and backups (ADR-0603, ADR-0605, ADR-0606)

`RowKeyIndex` (unique key to position) and `RowGroupIndex` (rows sharing a key, as a linked list) sit beside `users`,
`memberships` (by room and user), `devices`, `device_keys`, `cross_signing_keys`, `one_time_keys`, `fallback_keys` and the
key backup tables. Same trust rule as the state index: used only while built for the vector's current row count, else a
reader scans. A writer calls its `sync_*` first and `note_appended` after a push; an erase of `one_time_keys`,
`key_backup_sessions` or rows of a key table moves the last row into the gap (`erase_row_swap`), so those vectors have no
meaningful order; `devices` and `key_backup_versions` keep order and rebuild. Hydration calls `rebuild_key_indexes`.
Read through `find_user_row`, `find_membership_row`, `has_room_membership_row`, `for_each_user_device`, `has_user_device`,
`for_each_user_device_key`, `find_device_key`, `find_key_backup_session`, `count_key_backup_sessions`, never by looping the
vector in a request. Tests prove cost with `user_rows_examined`, `membership_rows_examined`, `key_rows_examined`,
`key_backup_rows_examined` and `device_table_rows_examined`.

## Key signature indexes (ADR-0672)

`key_signatures` has four position indexes: by target user (`key_signature_target_index`), by (signer, target user, target key)
(`key_signature_key_index`), by signer (`key_signature_signer_index`) and by (target user, target key)
(`key_signature_target_key_index`). Rows are never erased, so a write is an append or an in-place update. Write through
`store_key_signature` / `store_key_signatures` (one transaction for the whole list; a stale index is rebuilt first) and read
through `for_each_signer_key_signature` and `key_signatures_for_target_key`, counted in `key_rows_examined`. A new reader
never loops the vector; hydration and a direct fill call `rebuild_key_signature_index`.

## Key backup digests (ADR-0673)

`PersistentStore::key_backup_digests` holds a `KeyBackupDigest` (session count and an order-independent sum of per-session
BLAKE2b hashes) for each (user, version). `append_backup_session`, `replace_backup_session_json` and `erase_backup_session_at`
are the only places a backup session row appears, changes or goes, and each moves the digest, healing it first when its count
differs from the version's session count; `rebuild_key_indexes` rebuilds all of them. Read the content identity through
`key_backup_content_digest` (constant time while in step, a recomputation that stores nothing otherwise); the client etag is a
hash of the version and that digest. A new writer of `key_backup_sessions` goes through those three functions. The digest
also holds the bytes of its sessions; `user_key_backup_bytes` adds those of a user's versions and reads no session
(ADR-0931). `key_backup_session_bytes` and `account_data_row_bytes` say what a row counts, for the limit, the digest and a
restart alike: names as JSON writes them, so a control character is six bytes.

## The relation index (ADR-0430)

`EventTable` lists every row with a usable `content."m.relates_to"` under its target event ID and kind: `m.replace`,
`m.thread`, `m.reference`, or `other` for every other `rel_type`, which the aggregations never read. `relation_of` gives a
row's own relation, with tags (128-bit BLAKE2b digests, never a shorter hash: senders choose the texts) of its `rel_type` and type to choose by (ADR-0990). A tag
is absent when hashing fails: compare two only with `relation_tag_matches`, never `==`, or a filter then takes every event
(`relation_child_count`, `for_each_relation_child_newest_first(target, kind, ...)`: one window per kind).
Ask `has_aggregated_children` before looking for aggregations, never the count of all kinds: anybody can react to any
event. Each list is in stream order:
`relation_children(target, kind, oldest_first, from)` starts at a position without reading what is before it; never copy a
whole list for a request. It is derived from the row JSON, so `insert`,
`insert_all`, `erase_if`, `modify` (a redaction drops the child) and `clear` keep it current and a writer that
bypasses them does not compile. Status and room are not in the key: the reader judges them. Never scan the
table to find the children of an event.

## OAuth 2.0 tables (migration 002, ADR-0776, ADR-0777)

`PersistentStore::oauth` is an `OAuthTables`: write it only through `OAuthStore.hpp` (hydration uses `insert_client` and
`insert_session`). A client row is never changed after insert except `last_used_at_ms`, which `touch_oauth_client` writes
at most once a day. `delete_oauth_clients` refuses a set holding a client with a session, so no caller can delete one
(spec: "The server MUST NOT delete client registrations that have an active session"); find candidates with
`oauth_clients_without_sessions`, which walks the sessionless clients oldest first and never the session table.
A session row is written in the caller's transaction: `prepare_oauth_session_insert` gives the statement, the caller
commits it with the device and tokens, and only then calls `remember_oauth_session`. **Every path that deletes a
`devices` row deletes its `oauth_sessions` row in the same transaction**: today that is `delete_device`, which appends
`delete_oauth_session_of_device_statement` and erases the memory row after the commit. A new device-deleting path does
the same. **Whatever replaces a device's credentials replaces its `oauth_sessions` row in the same transaction**
(ADR-0792): `store_oauth_grant` deletes the device's earlier tokens and row and inserts the new ones, and
`store_device_and_access_token` (a legacy login) deletes the row, so the device is then a legacy device. **A row never
outlives every credential of its device** (ADR-0808): `revoke_user_credentials`, `revoke_device_tokens` and
`revoke_device_credentials` delete the matching rows in the transaction that revokes the tokens, and the retention
sweep deletes a row whose device holds no access or refresh token that is neither revoked nor expired
(`oauth_sessions_without_live_credentials`, then `delete_oauth_sessions_without_live_credentials`, which judges each
again). A new path that revokes all of a device's or a user's tokens uses one of those functions, never the
single-table revokes. The grant's
`oauth.session.granted` audit row is in the same transaction (ADR-0629's pattern: `audit_insert_statement`, then
`remember_audit_event` after the commit). Neither table is read by the federation worker.

## LiveKit delegations (migration 004, ADR-0832)

`PersistentStore::livekit_delegations` is a `LiveKitDelegationTable`: write it only through `LiveKitDelegationStore.hpp`
(hydration uses `insert`), and ask it by `find`, `find_by_key` and `count_of_user`. The store functions change memory
only after `commit_persistent_transaction` returns true. The federation worker's load profile never reads the table.

## Registration tokens (migration 007, ADR-0886)

`PersistentStore::registration_tokens` is a `RegistrationTokenTable`: write it only through `RegistrationTokenStore.hpp`
(hydration uses `insert`). Look a token up by hash only with `find_by_hash`, which confirms in constant time; never
compare a stored hash with `==` or scan the rows for one. The table holds a keyed hash only: never a token, and never log
a hash. The store functions change memory only after `commit_persistent_transaction` returns true, and an audit row given
to them commits in the same transaction. A new token deletes the expired rows in its own transaction, never a used-up
one that has not expired (a registration may hold its last use, ADR-0893); at `max_registration_tokens` unexpired rows a
mint is `full` and nothing is evicted. A stored row lives at most `max_registration_token_lifetime_ms` (48 hours). The federation worker's load profile never
reads the table.

## Sticky events (migration 005, ADR-0854)

`PersistentStore::sticky_events` is a `StickyEventTable`: write it only through `StickyEventStore.hpp` (hydration uses
`insert`). It owns the rows and keeps every index right, so never loop it: ask by `find`, `unexpired_of_room`,
`unexpired_count_of_sender` and `oldest_unexpired_of_sender`, each of which takes the clock and never returns an expired
row; tests prove cost with `rows_examined`. The store functions change memory only after `commit_persistent_transaction`
returns true. `record_sticky_event` inserts and expires the sender's oldest unexpired rows and then, while the room is
over `max_per_room`, the oldest row of the server holding the most rows in the room, in ONE transaction (the new row
takes part in both orderings, so a row that is itself chosen is not stored; ADR-0857). Never evict the room's globally
oldest row instead: a flooding server would push out every other server's call memberships. It returns a
`StickyEventRecordOutcome`: `recorded`, and `other_rooms`, each room other than the row's own that lost a row to the
sender cap (the room cap only takes the row's own room's rows). The caller tells the federation worker each of those
rooms changed, or its snapshot keeps serving the removed rows (ADR-0862). An expiry at or before
`now_ms` (judged first) or an event ID already held is a successful no-op. **Every path that deactivates an account
calls `delete_sticky_events_of_user`** beside `delete_delayed_events_of_user`, and a redaction calls
`delete_sticky_event`. The prune compares the TEXT expiry as decimal text (length, then lexically), never with a cast,
which would make PostgreSQL fail the whole statement on one bad row. `delayed_event_sticky_durations` holds a scheduled
delayed event's sticky duration (`PersistentDelayedEvent::sticky_duration_ms`); **every path that finalises, deletes or
prunes a delayed event deletes the side row in the same transaction** (`cancel_delayed_event`,
`record_delayed_event_outcome`, `delete_delayed_events_of_user`; an eviction or age prune deletes finalised rows, which
have none), and the prune job also deletes side rows of missing or finalised rows. Hydration loads neither table for the
worker profile, does not load an expired row (not counted), and counts every row it cannot read exactly, and a malformed
duration, in `PersistentStore::sticky_event_rows_skipped_at_load`, logged once by `main.cpp` as
`sticky_events.rows_skipped_at_load`. The federation worker never reads either table: it holds the `sticky_events`
rows of a room only from main's room snapshot (ADR-0858), and never writes one.

## Administrator TOTP secrets (migration 006, ADR-0887)

`PersistentStore::admin_totp_secrets` maps a user ID to a `PersistentAdminTotpSecret` (the sealed secret, the last step
used and the enrolment time). Write it only through `commit_admin_totp_enrolment_with_audit` (replaces any earlier row,
with its audit row), `commit_admin_totp_step_with_audit` (refuses a step that is not later than the recorded one, and
commits it with its audit row before the caller grants authority), `commit_user_deactivation_with_audit` (deletes the
row in the deactivation's own transaction) and `delete_admin_totp_secret` (always runs the `DELETE`; account
deactivation calls it again, for a repeat deactivation). Memory changes only after the commit returns true. The federation worker's table
load profile never loads the table: keep `admin_totp_secrets` out of the worker allowlist.

## Delayed events (migration 003, ADR-0824)

`PersistentStore::delayed_events` is a `DelayedEventTable`: write it only through `DelayedEventStore.hpp` (hydration
uses `insert`). It owns the rows, shows them read-only and keeps every index right, so never loop it: ask for a row
by `find`/`find_owned` (the one place the ownership rule lives, so another user's row and a missing row are the same
answer), the next send by `earliest_due`, a user's due time by `earliest_due_ms_of_user`, idempotency by
`find_by_transaction`, a sent event by `find_sent_by_event_id`, and old rows by `finalised_before`. Tests prove cost with
`rows_examined`. The store functions change memory only after `commit_persistent_transaction` returns true, with ONE
exception: `record_delayed_event_outcome` finalises memory even when its commit fails (the event was already sent, and a
row left scheduled would be sent again on every run; the database row still reads `scheduled`, so the next start-up sends
it once more, ADR-0825). A new function that finalises a row keeps that bounded eviction in the same transaction as the
status update. The "being sent" mark is memory only and `restart` and `cancel` refuse a marked row. **Every path that
deletes a user's account removes the user's rows** with `delete_delayed_events_of_user`, which always runs its
`DELETE` (a row hydration skipped is in the database only) and then erases memory; logout and device deletion do
not (a call's delayed leave must outlive its device). Hydration counts every row it skips in
`PersistentStore::delayed_event_rows_skipped_at_load` (a duplicate delay ID, transaction key or sent event ID counts),
and `main.cpp` logs it once as `delayed_events.rows_skipped_at_load`; never log a skipped row's columns. Both loaders
read the table only when `table_load_profile_includes("delayed_events", profile)` (the worker profile skips it, counting
no row), so one backend never loads what the other withholds.
`store_delayed_event` does not enforce the per-user cap on
scheduled rows: the caller does, because it computes `Retry-After`. Never log a row's `content_json`. The federation
worker never reads the table.

## Backend selection

The backend is chosen at startup from config (`database.backend = sqlite | postgresql`).
All higher-level modules receive a `PersistentStore&` — they must not downcast to a backend type.

## Migration rules

See `migrations/AGENTS.md` for the migration file format.
Migrations run automatically at startup via `Migration.hpp`; the runner is idempotent. The whole schema is one
v1 step (ADR-0224), frozen since 1.0.0: a schema change is a new numbered migration, the first of which is 002
(the OAuth 2.0 tables, ADR-0778). Both stores refuse a ledger that names a migration this build does not have
(`schema_ledger_is_known`) before migrating or hydrating anything, and the PostgreSQL bootstrap, like every migration,
runs as `database.migration_role` when one is configured.

## Key docs

- `docs/database-persistence.md` — schema reference, store interface, migration policy

## Redaction state (CSAZ-11)

`PersistentStore::redactions` (which redaction events name which target, which are still withheld from clients, which
was applied to which target) is derived from `events` and never persisted in a table of its own: `rebuild_redaction_state`
re-derives it after hydration and the homeserver's startup reconciliation re-applies. What is durable is the redacted
JSON of the target (`replace_event_json`), so no migration. The database module does not judge redactions (it cannot
link `events`/`rooms`); `PersistentStore::redaction_observer` is how the homeserver does, after each stored event and
again when its state group is recorded (`apply_event_state_group`), since a redaction is judged on that state (ADR-0586).
Hydration writes mappings without the observer.

## State-group tables (F-07, F-15, ADR-0325)

`PersistentStore::state_groups`, `state_group_state` and `event_state_groups` are table classes, not vectors: they own their
rows, show them read-only, and keep a hash index over them. Look up with `event_state_groups.state_group_of(event_id)`,
`state_groups.find(id)` and `state_group_state.entries_of(id)` (or `find_event_state_group`, `find_state_group`,
`find_state_group_state_event_id` for one key, `read_state_group_full_state`); never loop over a whole table to find a key. Write only through `insert`, `insert_all`,
`assign`, `erase_if` and `clear`, which keep the index right; a writer that bypasses them does not compile. Hydration and
`reload_room` use `insert_all` / `erase_if`. The tables have no lock: a reader needs exclusion from writers (in main,
`runtime.mutex`), and a view or `string_view` they return is valid only until the next write.

## Room aliases (F-03, ADR-0581)

`PersistentStore::room_aliases` is a `RoomAliasTable`, not a vector: it owns the rows, shows them read-only and keeps
indexes by alias, by room and by creator. Look up with `find_room_alias` / `room_aliases.find`, list a room aliases with
`aliases_of_room`, count with `count_for_room` and `count_for_creator`; never loop the table to find one key or one room.
Write only through `insert`, `erase`, `reassign` and `clear` (hydration uses `insert`); an erase moves the last row into
the hole, so row order means nothing. The table has no lock: a reader needs exclusion from writers (`runtime.mutex`).

## Credential tables (F-08, ADR-0325, ADR-0488)

`PersistentStore::forward_extremities` is a `ForwardExtremityTable`: it owns the tips and counts them per (room, server of
the sender), so a writer cannot leave the counts wrong. A hydrating loader inserts each tip with no sender and calls
`rebuild_forward_extremity_servers` once the events are indexed (ADR-0602). `PersistentStore::resolved_state_memo` is read
under `runtime.mutex` only. Anything that changes a stored event's JSON or status calls `forget_room`, or a later resolution
reuses a result that read the old value (ADR-0600). `state_before_memo` is forgotten at the same points (ADR-0694).

`PersistentStore::access_tokens` and `refresh_tokens` are `CredentialTable<Row>` (header-only,
`include/merovingian/database/CredentialTable.hpp`), not vectors: they own their rows, show them read-only and index them
by token hash, by (user ID, device ID), by user and, for refresh tokens, by predecessor hash. The hash and predecessor
indexes are DIGEST indexes (ADR-0488): keyed on `std::hash` of the stored hash, they only narrow, and every candidate is
confirmed with `crypto::constant_time_equal` (`src/auth/AGENTS.md` rule 3). Never key a map on the hash string, never answer
from the index alone, never scan after a miss. Look up with `find`/`contains`/`has_unrevoked_*`, revoke with `revoke_hash`,
`revoke_for_user`, `revoke_for_device`, `revoke_for_user_except_device` and `revoke_with_predecessor`, add with `insert`
(hydration too) and remove with `erase` (the last row fills the hole, so order means nothing) or `erase_if` (the retention
sweep; it rebuilds the indexes). A row's hash, user, device and predecessor never change after `insert`; `revoked` flips only
through the revoke methods, and only one way. `rows_examined()` is an `ExaminedRows` counter of every row a method visited, for
tests that prove cost. `erase_for_device` removes a device's rows through the device index and
`oldest_retired_beyond` names the retired refresh rows past a count, oldest `issued_at_ms` first, never an unrevoked one
(ADR-0590); `store_device_and_access_token(..., true)` and `rotate_device_credentials` delete and insert in one transaction and
change memory only after the commit. The tables have no lock: `runtime.mutex` serialises them.

## Retained PDUs (F-18, ADR-0326)

`PersistentStore::deferred_pdu_awaits` indexes each retained PDU under the event IDs it is missing
(`find_missing_event_references`, also what ingestion backfills by). `upsert_deferred_pdu` and `remove_deferred_pdu` keep it
current; hydration calls `rebuild_deferred_pdu_awaits`. Find the rows waiting for an event with
`take_deferred_pdus_awaiting`; never search `pdu_json` for an ID.

## A room's newest `origin_server_ts` (ADR-0497)

`EventTable::room_latest_origin_server_ts(room_id)` is the greatest positive `origin_server_ts` among the room's rows of every
status (sliding sync's room `timestamp`). `insert` and `insert_all` raise it, `erase_if` and `modify` recompute the affected
rooms from their rows, `clear` and `extract` empty it, so a writer that bypasses them does not compile. Do not parse a room's
events to find it.

## PersistentStore's own mutexes (ADR-0517)

`statement_capture_mutex` and `server_signing_keys_mutex` are `core::CopyableMutex` members held by value. A copy of the
store gets fresh, unlocked mutexes, so copy a store only while no other thread is using it. The copy constructor and copy
assignment are defaulted (ADR-0523): a copy carries every member and index. Never go back to a hand-written member list;
one missed `state_transitions` and its index for months. A member that must not be copied gets its own copy semantics,
as `core::CopyableMutex` has. No production code copies a store; only tests do.


## Observer, user and presence indexes (ADR-0659)

`device_list_observer_index` (device-list changes by observer), `filter_user_index` (stored filters by user) and
`presence_user_index` (presence rows by user) follow the row-index rule above: trusted only while built for the vector's
current row count, rebuilt by their writer when found out of step and by `rebuild_key_indexes` after hydration. Read through
`for_each_observer_device_list_change`, `for_each_user_filter`, `find_filter` and `find_presence_state` (`find_mutable_presence_state`
for a change in place: never turn the const accessor's pointer back into a position), never by looping the vector in a request. `record_device_list_changes` replaces a pair's row by erasing it (the last row moves into the gap, so the
vector has no order) and appending the new one. Tests prove cost with `device_list_rows_examined`, `filter_rows_examined`
and `presence_rows_examined`.

`device_list_pair_index` (ADR-0898) finds the row a change replaces. The DELETE names the whole primary key
(`stream_id, observer_user_id, subject_user_id`): the table has no other index, so a statement that names the pair alone
reads every row.

## What an event's graph rows hold (ADR-0897)

`prev_event_ids`, `auth_event_ids` and `signatures` are text a peer chose, and only the sender's signature is verified.
Every writer of an event calls `keep_storable_event_relations` before it builds a statement: entries a row cannot hold and
repeated ones are left out, and the event is stored. Never refuse an event for them. `events.json` keeps them all.

## Harmful rows of earlier versions (ADR-0899)

`StoredRowRepair.cpp` holds the rules that each `open_*_persistent_store` applies in the main process after the
migrations and before the first table is read: it counts first and writes only when a rule matches. Add a rule there when
a writer begins to refuse something that does harm once it is loaded. A rule must never match a row a current writer
stores, measures bytes, binds its values, and logs a count only.

## One request, one transaction (ADR-0652, ADR-0901)

A handler collects the rows of its request and calls the batch function once: `store_uploaded_keys`, `claim_one_time_keys`,
`enqueue_to_device_messages`, `record_device_list_changes`, `store_receipts`, `upsert_presence_states`. Tests count commits with `committed_transaction_count`.

A batch takes its stream positions from one `SyncPositions` and commits through it. That object writes the counter in the
batch, and writes it alone when the batch is refused: a client may already hold a token at those positions, and a restart
must not give them out again (ADR-0315). Never change `next_sync_stream_id` in another way, and add a new batch function to
`tests/support/RefusedSyncBatch.hpp`. `allocate_sync_stream_id` is a commit of its own; do not call it for each row.

A receipt batch reads only the rows that it names or evicts, through `receipt_key_index` and `receipt_order_index`; never
loop over the receipts of a user, a room or the table in it (ADR-0959).

## The database's encoding (ADR-0900)

`open_postgresql_connection` refuses a database whose `server_encoding` is not `UTF8`. Open every connection through it.
