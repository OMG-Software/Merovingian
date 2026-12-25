# Harmful stored rows are deleted by SQL at every start, before the tables are loaded

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.dispatch-destinations.records-never-removed-or-bounded`,
`resource-exhaustion.key-backup.client-chosen-id-length-not-limited` and
`injection.send-to-device.event-type-not-utf8-empties-recipient-sync`

## Context and Problem Statement

Earlier versions stored names and IDs of any length and message types that are not UTF-8. The writers now refuse them,
but a database may hold them. The start copies each table into memory, so one request's rows could end the process at
every start, and a stored to-device message kept a user's `/sync` empty. Nothing removed an old delivery record either.
How does an affected server recover without an operator who writes SQL?

## Decision Drivers

* Reading the rows is the harm, so a check while they are loaded is too late for the long ones.
* An honest row must stay.
* `merovingian-db-migrate` plans from the schema version and the files in `migrations/`.

## Considered Options

* A repair step at every start: DELETE statements after the migrations and before the tables are read
* A numbered migration with the DELETE statements
* Skip the rows while loading, as delayed events and sticky events do

## Decision Outcome

Chosen option: "A repair step at every start". `stored_row_repairs` (`StoredRowRepair.cpp`) builds the rules for both
backends. Each `open_*_persistent_store` counts the rows of every rule, and deletes those of the rules that matched in one
transaction. A database with nothing to delete is only read, so a second connection that holds SQLite's write lock does
not stop the open. The rules delete:

* `federation_transactions` and `federation_destinations` rows whose server name is over 255 bytes;
* `federation_destinations` rows of servers that never answered (`last_success_ts` is `0` or empty), with no queued
  transaction and a next retry over 24 hours past. A server that did answer keeps its row whatever its age, because the
  dispatch worker counts it as proven and bounds the number of such rows itself;
* `key_signatures`, `key_backup_sessions`, `account_data` and `room_account_data` rows with an ID or type over 255 bytes;
* on SQLite, `to_device_messages`, `account_data`, `room_account_data` and `client_txn_ids` rows whose type or
  transaction ID is not UTF-8. SQL cannot ask that, so the store registers a function. PostgreSQL refuses such text when
  it is written to a UTF8 database, and the store opens no other (ADR-0900).

A queued transaction of a real server name stays whatever its age, also when its destination has no stored record: the
server may have been stopped, and the dispatch worker ages the queue out by its own rules.

Lengths are measured in bytes. Numbers in TEXT columns are compared as decimal text, and a value that is not digits is
left alone. The log has the statement's name and the number of rows, never a value. When a statement fails the store is
not opened, because the next step would load the rows. The federation worker opens no database and runs nothing.

This decision holds only together with [ADR-0914](0914-an-id-a-client-chooses-is-at-most-255-bytes-before-it-is-stored.md),
which makes the client API refuse IDs over 255 bytes. Without it the server accepts rows that its next start deletes.

### Positive Consequences

* An affected server recovers at its first start with this version, on both backends.
* The schema version does not change, so the offline tool's plan and a downgrade are as before.

### Negative Consequences

* Every start reads these tables once more.
* On SQLite, a start that has rows to delete while another process holds the write lock is refused, with nothing
  changed. A second start, when the lock is free, works.
* A server that never answered and was left alone for a day has no record after a restart, so its backoff starts again
  from the shortest step.
* A rule here must be at least as wide as what the writers accept: a writer that begins to accept longer IDs would lose
  its rows at the next start.

## Pros and Cons of the Options

### A numbered migration

* Good, because it runs once.
* Bad, because one of the rules depends on the time, and an older version that ran for a day after a rollback could store
  the rows again with the ledger saying that they were removed.
* Bad, because the rule for UTF-8 is not SQL that a migration file can hold.

### Skip the rows while loading

* Good, because nothing is deleted.
* Bad, because the value is in memory before it can be judged, and the rows stay for ever.
