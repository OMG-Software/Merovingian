# The repair of missing state rows asks the index and skips what has a state group

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

At every start `repair_missing_state_entries` looks for accepted state events that have no `current_state` row. For each
state event it read all state rows, so the time grew with the product of both, and one commit was made for each row put
back. A remote user who sends state into a room makes both numbers grow, and with enough of them the server does not
start in the time its supervisor allows. It also put back rows that state resolution had dropped on purpose.

## Decision Outcome

* The pass asks the `(room, type, state key)` index of
  [ADR-0344](0344-index-current-state-by-room-type-and-key-and-trust-it-only-while-in-step.md) once for each state
  event, keeps the newest event of each missing key in a hash map, and commits all rows at once.
* A key whose newest event has a state group is skipped. Such an event was placed, and the resolution of the forward
  extremities decided that it is not current
  ([ADR-0615](0615-current-state-drops-a-key-the-resolution-does-not-hold-and-keeps-a-row-from-outside-the-graph.md)).
  An accepted event without its bookkeeping is the business of
  [ADR-0953](0953-an-event-without-its-bookkeeping-is-finished-at-start-and-when-it-comes-again.md).
* It runs after the events of ADR-0953 are finished, which gives them their state groups, and before the memberships are
  reconciled with the current state and the roster is built. A ban whose row is put back so takes its user out of the
  room at that start, and not only at the next one.
* When it put a row back, the events of ADR-0953 are gone through once more. The room version comes from the row of the
  create event, so in a room without that row no event can be finished before the repair. To repair first and finish
  once would not do: the repair takes an accepted event without a state group for current state, and before the first
  pass that can be one that the resolution would not choose.
* **Rule.** No pass at start may search the state rows, or the event table, for each row or event it looks at. A new
  pass is linear in what is stored and commits its writes together.

## Links

* Amends [ADR-0083](0083-send-join-responses-are-bound-to-the-joined-room.md): of the accepted events only one without a
  state group is promoted
* Tests: `tests/unit/test_state_repair.cpp`; `[adr-0957]` in
  `tests/integration/test_received_event_bookkeeping_flow.cpp`
