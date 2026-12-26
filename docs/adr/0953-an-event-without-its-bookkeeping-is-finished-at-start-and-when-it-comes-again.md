# An event without its bookkeeping is finished at start and when it comes again

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

Before [ADR-0952](0952-a-received-event-and-everything-it-changes-is-one-transaction.md) a stop could leave an accepted
event without its state group, without the mapping to it, or without its place among the forward extremities. Databases
hold such events. A ban among them is not in force, or stops being so with the next event on older history, and no
server sends it again after it was answered. Which events are they, and what may be done with them?

## Decision Outcome

`event_is_unfinished` (`UnfinishedEvents.cpp`) names an event whose status is `accepted` and which is one of:

* **without a state group**, while all of its `prev_events` have one. Nothing stores an accepted event so: an event
  whose state is unknown is an outlier ([ADR-0070](0070-event-auth-outliers-carry-no-state.md)).
* **with a state group, no forward extremity, and citing one that is**, while no extremity descends from it. An accepted
  event takes the place of the extremities it cites, so this one did not get to it.

The second has one exception. An event on a state that a list gave retires only the extremities that the list holds (see
below), and the limits of ADR-0602 then may keep it from becoming one itself. It looks unfinished although it was
finished. So the limits are asked first: an event that they would keep out now is not unfinished. Otherwise each new
delivery, and each start, would make it an extremity past the limit.

`finish_event` gives it what is missing through `store_received_event`. It happens at two times:

* **At start**, in the full profile, before the memberships are reconciled with the current state. The events are found
  in one pass over the event table without a query for each, and finished in the order they were received. At most 1,000
  are tried in one pass; a second pass follows when the repair of
  [ADR-0957](0957-the-repair-of-missing-state-rows-asks-the-index-and-skips-what-has-a-state-group.md) put a row back.
* **When the event is delivered again**, before it is answered. A write that fails is not answered as handled. The
  `send_*` endpoints answer 503 then.

An event that has a state group and cites no current extremity is left alone. It may be unfinished, but it may also have
been kept from the extremities by a limit
([ADR-0602](0602-a-server-is-limited-to-its-own-share-of-a-rooms-forward-extremities.md)) or been retired from them
([ADR-0225](0225-a-local-event-falls-back-to-the-newest-forward-extremity-when-their-state-cannot-be-resolved.md)), and
nothing stored tells these apart. Making it an extremity would undo those decisions at each start.

### Negative Consequences

* An unfinished event of that kind stays without effect until an administrator repeats the action.
* An event finished on a state that a list gave
  ([ADR-0917](0917-a-room-state-that-one-server-listed-is-marked-in-the-id-of-its-state-group.md)) does not retire what
  it cites, since the list may lack that. While the limits have room, it can become an extremity again at a later start.
  That costs a wider resolution and changes no verdict.
* An event that is unfinished and that the limits would keep out now stays unfinished until they have room.

## Links

* Amends [ADR-0285](0285-a-pdu-already-stored-is-answered-as-handled.md): an unfinished event is finished before the
  answer
* Cost at start: [ADR-0957](0957-the-repair-of-missing-state-rows-asks-the-index-and-skips-what-has-a-state-group.md)
* Tests: `tests/integration/test_received_event_bookkeeping_flow.cpp`
