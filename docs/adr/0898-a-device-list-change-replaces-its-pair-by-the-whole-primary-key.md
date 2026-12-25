# A device-list change replaces its pair's row by the whole primary key, in the transaction of its position

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.device-list-edu.all-observer-rows-read-per-change`

## Context and Problem Statement

`device_list_changes` holds one row for each (observer, subject) pair, and a new change replaces the pair's row. The
primary key is `(stream_id, observer_user_id, subject_user_id)` and the table has no other index. The replacing DELETE
named the pair only, so the database read the whole table for each change. In memory the pair was found by reading every
row of the observer (ADR-0659), and an observer can hold a row for every remote user a peer invents. Both ran under
`runtime.mutex`, for each EDU of a peer. The stream position was a commit of its own. How is the row found?

## Considered Options

* Name the whole primary key in the DELETE, and index the pairs in memory
* A migration that adds an index on `(observer_user_id, subject_user_id)`
* A migration that adds an index on `observer_user_id`

## Decision Outcome

Chosen option: "Name the whole primary key", because the store already holds each row's `stream_id`.

* `device_list_pair_index`, a `RowGroupIndex` beside `device_list_observer_index` with the same trust rule (ADR-0603),
  gives the position of a pair's row. `record_device_list_changes` reads nothing else.
* It deletes each old row by `(stream_id, observer_user_id, subject_user_id)`. A pair that an old database holds more
  than once has a DELETE for each row.
* The position's watermark is a statement of the same transaction, as for receipts (ADR-0652): a batch is one commit. When
  the batch is refused, the watermark is written alone (`SyncPositions`, ADR-0901).

### Positive Consequences

* A change costs one row in memory and one index lookup in the database, however many rows the observer or table has.
* No migration, so no schema version and no downgrade step.

### Negative Consequences

* A DELETE by the pair alone reads the whole table again. A new statement on this table must name `stream_id`, or bring
  the index with it.
* A second index of positions is kept in memory for each row.

## Pros and Cons of the Options

### An index on the pair

* Good, because the statement does not depend on what is in memory.
* Bad, because it needs migration 008, and every write then keeps two trees.

### An index on the observer

* Bad, because an observer's rows are the rows that an attacker adds.

## Links

* Amends [ADR-0659](0659-the-per-request-walks-of-a-sync-read-device-list-changes-filters-presence-and-room-sources-through-indexes.md)
