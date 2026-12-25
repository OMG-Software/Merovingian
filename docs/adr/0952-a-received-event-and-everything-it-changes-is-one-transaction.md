# A received event and everything it changes is one transaction

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

A local event has been one transaction with its bookkeeping since
[ADR-0228](0228-an-event-this-server-places-commits-with-its-bookkeeping-in-one-transaction.md). An event received over
federation was not. `ingest_pdu_event` and the membership acceptor committed the event with its own `current_state` row,
then the state group, then the mapping, then the forward extremities, and then one transaction for every key of
`current_state` that the resolution changed. This had two consequences:

* A stop, or one failed commit, after the first of them left a stored ban that is no forward extremity. The next event
  on older history recomputed the current state from the extremities and undid the ban, for good: a delivery of the same
  ban was answered as already stored.
* One event of a member who can fork the room cost as many synchronous commits as the two forks differ in keys, under
  `runtime.mutex`, which every other room waits for.

## Considered Options

* One transaction for the event and all it changes (chosen)
* Keep the separate commits and put `recompute_current_state` alone into one
* Keep the separate commits and repair at the next event of the room

## Decision Outcome

`store_received_event` (`StateBookkeeping.cpp`) prepares, commits once and then applies: the event with its row and
membership, or the new status of an event that is stored; its state groups and mapping; the change to the forward
extremities; and every `current_state` and membership row that the resolution over the new extremities changes. The
resolution reads the store as it will be, through a view that lays the uncommitted event over it. `ingest_pdu_event`,
the membership acceptor (`send_join`, `send_leave`, `send_knock`) and the backfill store through it. One commit for the
recomputation alone would have stopped the cost but not the lost ban, and a later repair leaves a time in which the ban
is not in force.

* **When the commit fails** nothing is stored, so nothing is claimed. `/send` retains the PDU and tries again
  ([ADR-0165](0165-retain-unresolved-federation-pdus-and-retry-them.md)); when it cannot retain it either, the whole
  transaction is answered with an error and the sender repeats it. `send_*` answers 500. Before, the event counted as
  accepted. One case remains in which `/send` loses the event: the database takes writes, but the retained PDUs are at
  their limit and none may give way to this one
  ([ADR-0896](0896-retained-pdus-are-retried-in-turns-of-the-domains-that-sent-them.md)). The PDU then gets an error in
  an answer with status 200, and its sender does not send it again. A 503 is not the answer to that: an event that this
  database can never take would hold up everything its server sends, for as long as the limit is reached.
* **The lock.** [ADR-0696](0696-an-ingest-that-writes-a-current-state-row-commits-under-the-runtime-lock.md) stays: a
  commit that writes a row a local send may write as well keeps `runtime.mutex`. All others, such as that of a message,
  release it. Now that the bookkeeping is in the same commit, a local send can come between its preparation and its
  application. The room's extremities and state revision are therefore compared after the commit; when they moved, what
  was resolved is not remembered and the current state is recomputed, in a second transaction.
* `recompute_current_state` is one transaction too, whatever the number of keys.

### Negative Consequences

* A message that raced a local send in its room costs a second commit.
* A failure in any part now refuses the whole event, where before the event was kept without the part.
* An event is lost if its commit fails while the retained PDUs are at their limit, until a later event names it and its
  history is fetched.
* Removing content that was stored damaged (`complete_stored_copy`) stays a commit of its own before this one. It can be
  repeated and decides nothing.

## Links

* Amends ADR-0228: an inbound PDU no longer keeps separate commits
* Amends [ADR-0919](0919-an-outlier-is-judged-when-its-own-server-delivers-it.md): the verdict on an outlier is no
  longer a commit of its own, written last, but part of the one transaction
* Refines [ADR-0064](0064-spec-conformant-pdu-ingestion-with-delta-state-groups.md) and
  [ADR-0149](0149-membership-rows-commit-with-their-event-and-are-reconciled-at-startup.md)
* What an earlier version left behind:
  [ADR-0953](0953-an-event-without-its-bookkeeping-is-finished-at-start-and-when-it-comes-again.md)
* Tests: `tests/integration/test_received_event_bookkeeping_flow.cpp`
