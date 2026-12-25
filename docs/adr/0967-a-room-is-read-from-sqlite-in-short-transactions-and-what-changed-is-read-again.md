# A room is read from SQLite in short transactions, and what changed meanwhile is read again

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

Main reads a whole room from the database for each reload of a federation worker, in one read transaction
([ADR-0161](0161-room-reloads-read-one-snapshot-the-whole-store-load-does-not.md)). On SQLite in rollback-journal mode a commit waits for
every reader. ADR-0161 accepted that because "a room snapshot is small". Nothing limits a room, though: a user filled a
private one with large messages, sent one small event a second, and stalled the writes of all other users for most of
the time, because client requests hold `runtime.mutex` while they commit. After 5 s a commit fails.

How does main read a room without holding a lock for a time that grows with the room, and without giving a worker a
mixture of two states?

## Decision Drivers

* The time a commit waits must not depend on the size of a room.
* A worker never gets a room that main never committed.
* A room that changes all the time must still be reloaded.
* The database stays in rollback-journal mode: the read-only connections refuse WAL
  ([ADR-0157](0157-never-open-a-sqlite-database-file-outside-sqlite.md)) and the journal mode is a durability decision
  ([ADR-0834](0834-sqlite-writes-share-one-pooled-connection.md)).
* No schema change.

## Considered Options

* Read in slices, and read again the rows that commits changed in between (chosen)
* End the transaction after the last `SELECT`
* Read in slices, and start again when the database changed
* Write-ahead logging
* Build the snapshot from main's memory

## Decision Outcome

Chosen option: the first.

* **Slices.** `SqliteRoomReader` reads at most 256 rows, or as many as make 1 MiB, in one transaction and then lets the
  lock go. Pages follow the primary key or the rowid within the room, so an index finds each page. A room that fits in
  the first slice is read in one transaction, as before.
* **What changed.** Only main writes, through connections that `SqliteWriterWatch` watches with SQLite's update, commit
  and rollback hooks. `SqliteChangeFeed` gives each reader the table and rowid of every row that a commit changes. The
  reader reads those rows again, in slices four times as large. The slice that finds none left ends the read. It holds
  the lock at that moment, so every row it has is the row in the database: the room as one commit left it.
* **No commit is missed.** A commit is named by the file change counter that the database header has after it. SQLite
  calls the commit hook while the connection holds EXCLUSIVE, so a reader that can see a commit finds it published. Each
  slice compares the counter with what was published. A transaction that wrote no page, as one that gives a row the value
  it has, leaves the counter as it is, so it is not published: the next commit of another process would get the counter
  that it announced, and be taken for main's. SQLite opens the journal before it writes the first page, which is how the
  hook tells. If a counter is unknown, another process wrote (an operator's `sqlite3`),
  and the read starts again, three times at most. Then it fails, and main serves the room itself, as after any failed
  reload.
* **Nobody starves.** A commit that waits keeps new slices out (SQLite's PENDING lock), so it waits for one slice. A
  slice that waits is let in by the next write transaction (`SqliteReaderTurns`, 50 ms at most), because a connection
  that commits back to back leaves no gap that polling finds. Opening a reader connection and listing the rooms wait
  for their turn in the same way (`wait_for_shared_lock`): on a slow disk they failed after 5 s of such commits, before
  the first slice. Reading a row by its rowid costs far less than the commit that changed it, so the reader catches up.
* **A minimum time between reloads.** `RoomReloadThread` in the worker lets a room rest for three times as long as its
  reload took, at most a minute. A reload under 50 ms needs no rest. Other rooms take their turns meanwhile, and main
  serves the resting room's reads ([ADR-0748](0748-main-serves-a-rooms-federation-reads-while-the-workers-reload-is-pending.md)).

The rule for future code: **no read of SQLite holds its transaction for a time that grows with what users store.** Every
table that a room snapshot reads must keep its rowid, and no statement may change one with `REPLACE` or delete all of
its rows: SQLite calls no update hook for these.

PostgreSQL is not changed: its readers do not block writers.

Measured on a room of 200 MB in a debug build, on a file system in memory, with a commit every 5 ms: a read takes 2.4 s,
and the slowest of 1,400 commits took 1.4 ms.

### Negative Consequences

* A room that needs more than one slice is held in maps by rowid until it is complete, which takes more memory than the
  vectors it becomes.
* While another process keeps changing the database, no room of more than one slice can be reloaded. Main serves them.
* The rest is the worker's own. A compromised worker can leave it out; it still gets one read for each change
  ([ADR-0735](0735-a-worker-may-have-main-read-a-room-only-under-a-permit-main-issued-and-only-once.md)), and that read holds up nobody.
* Main still reads a large room once for each worker shard. That costs time and memory bandwidth, not a lock.

## Pros and Cons of the Options

### End the transaction after the last `SELECT`

* Bad, because the lock is still held while the rows are read. In the report the stalled time fell from 81 % to 14 %.

### Start again when the database changed

* Bad, because any commit to any room changes it, so a large room would never be read on a busy server.

### Write-ahead logging

* Good, because readers and writers do not wait for each other, and there is nothing to read again.
* Bad, because it reverses ADR-0157 and the pinned journal mode. A read-only connection writes the shared-memory index
  there, and a main that runs in a sandbox that forbids opening files could not open it later.

### Main's memory

* Bad, because copying a room needs `runtime.mutex`, for as long as the room is large, or the same bookkeeping as here.

## Links

* Amends [ADR-0161](0161-room-reloads-read-one-snapshot-the-whole-store-load-does-not.md) (SQLite only) and
  [ADR-0623](0623-a-workers-room-reloads-are-coalesced-per-room-on-one-thread.md)
* Amends [ADR-0733](0733-the-federation-worker-opens-no-database-main-sends-it-what-it-reads.md)
* Tests: `[adr-0967]` in `tests/unit/test_sqlite_room_reader.cpp` and `tests/unit/test_room_reload_thread.cpp`
