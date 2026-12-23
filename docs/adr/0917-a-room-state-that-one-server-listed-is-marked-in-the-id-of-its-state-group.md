# A room state that one server listed is marked in the ID of its state group

* Status: accepted
* Date: 2026-12-22

## Context and Problem Statement

When a gap cannot be closed by fetching events, this server asks one server for the state at an event (`/state_ids`)
and places the event on that list (ADR-0069). Each event of the list is verified, but nothing verifies the list: a
server can leave an entry out or name an old one, and an honest server lists a state this server cannot check either.
The list was stored as an ordinary state group, so nothing later could tell it from a state this server computed, and
every state derived from it looked computed too. How does this server remember which states rest on one server's word?

## Decision Drivers

* The verdict on an event can come long after the list, in another process: the fact has to be on disk.
* A state computed from a listed one is no better proven than the list.
* A room that never needed a list must be stored exactly as before.
* No schema change, because the mark must not need a migration that a downgrade cannot undo.

## Considered Options

* A prefix of the state group's ID (chosen)
* A column of `state_groups`
* A set of marked group IDs in memory

## Decision Outcome

Chosen option: "a prefix of the state group's ID". A group whose state rests on a list has an ID that starts with `sa:`
(state asserted), followed by the ID it would have had (`sg:<event>` or `sb:<event>`).

* **Where the list is used.** Only where the state cannot be computed. When every `prev_event` of the event has a state
  here, the state is computed and no list is asked for or used, also for an event stored without a state.
* **Inheritance.** `StateBeforeResult::asserted` is set when any group the state was taken from is marked: one parent,
  a shared group, a remembered resolution or a fresh one. `NewEventBasis` and `EventBookkeeping` carry it for events this
  server creates. `state_group_is_asserted` also follows the chain of delta parents, because an older release that opens
  the database after a downgrade writes unmarked deltas on marked parents.
* **An ID of its own.** `prepare_state_group` reuses the parent when the state did not change. A marked state never
  reuses an unmarked group: it gets that group's one marked copy, `sa:copy:<group>`, which later events share.
* **Nothing else reads the ID.** Both databases, hydration, the worker's snapshots and the IPC frames treat it as opaque
  text. Only `StateBookkeeping.cpp` writes or tests the prefix, and nothing else may.
* **The mark has no end.** Dropping it after a time, or when a second server agrees, would let a patient server, or one
  with two names, have its list treated as computed.

### Positive Consequences

* No migration, and a room without a list has the same rows as before.
* An older release reads marked groups as ordinary ones.

### Negative Consequences

* The states taken from lists before this release are not marked, and neither is the state `/send_join` answers with,
  which is also one server's word. Marking the latter would mark every room joined through another server.
* A snapshot that an older release writes after a downgrade loses the mark.
* The marked copy of a group is a full snapshot: one for each distinct group a list happens to equal.

## Pros and Cons of the Options

### A column of `state_groups`

* Good, because it can be queried.
* Bad, because it needs a migration, a change to both stores, hydration and the worker's snapshot frame, for one bit
  that never changes after the row is written.

### A set in memory

* Bad, because a restart between the list and the next event forgets it, which is when the wrong verdict becomes
  permanent.

## Links

* Refines [ADR-0064](0064-spec-conformant-pdu-ingestion-with-delta-state-groups.md) and
  [ADR-0069](0069-spec-conformant-state-ids-fallback-via-event-auth.md)
* Corrects a consequence of [ADR-0070](0070-event-auth-outliers-carry-no-state.md)
* Used by [ADR-0918](0918-an-event-is-never-rejected-for-a-state-that-one-server-listed.md)
* Tests: `tests/unit/test_asserted_state_groups.cpp`, `tests/integration/test_peer_asserted_state_flow.cpp`
