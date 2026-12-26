# An event that cannot be verified here does not stop the events after it

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

A server can sign an event with a key that it serves to others and withholds from this server. The others accept the
event and build on it. Here it is dropped, as it must be, so the state after it is never known, and every later event of
the room descends from it. A recovery asked for the state at the unverifiable event only, which places nothing. Once the
event is a state event, each `/state_ids` answer names it, and the whole list was refused for it. One member could so
keep a ban, and everything else in the room, from this server.

## Considered Options

* Ask for the state at the verifiable events above it, and leave it out of a list (chosen)
* Store the unverifiable event as `rejected` and place later events on the state before it
* Leave it to other servers of the room to vouch for the event

## Decision Outcome

* A recovery remembers the events whose signature does not verify with any key it could get
  (`BackfillBudget::unverifiable_events`), and those that name one of them in `auth_events`. A lookup that was refused
  here or ran out of the recovery's time (503, 504) says nothing about the event and is not remembered.
* **A key that may still come is waited for.** While the name of the server is in the `RecoveryKeyQueue`
  ([ADR-0941](0941-a-full-key-lookup-outside-a-recovery-has-the-remote-timeout-for-well-known-and-again-for-the-key.md))
  the event is not remembered either, and the PDU is retained as before. Otherwise the event of an honest server that is
  slow to give its key would be left out for good, since nothing asks for it again once the events above it are placed.
  After three failed retries of the PDU (`max_attempts_awaiting_key`, about four minutes) this ends: a server that is
  always slow for the one key it withholds, and quick for its others, is in the queue at every try.
* The state is asked at the lowest held PDU that builds on such an event, then at the next one, and last at the received
  PDU itself. These are the calls of
  [ADR-0760](0760-a-recovery-asks-the-origin-for-a-listed-state-event-at-most-once.md)'s recovery, inside the same
  limits; there is no call that the limits do not count.
* A list is used without such an event. Its key gets the event this server's current state holds for it, if any. An
  omission alone would let a member take the power levels or their own ban out of the state by listing a new value
  nobody here can read.
* **A list stands in for the unverifiable parents of an event only.** It is resolved together with the states after the
  `prev_events` that have one here, as the state after one more `prev_event` would be, and a key it has no event for
  gets the known one (`compute_state_before_with_list`). This holds for every event placed on a list: the received PDU,
  a held one below it, a fetched target, and an outlier that its own server delivers later. An accepted event takes the
  place of the forward extremities it cites. Placed on the list alone, an event that cites a ban and a forged event
  would retire the ban, and any member can make one: he sends a message on both and lists the state from before the ban.
* When that resolution is refused, or a `prev_event` without a state is a forward extremity, the list is not used and
  the PDU is retained as before. The list alone is used only where no `prev_event` has a state here; then the event
  cites no extremity and retires none.
* A list is still refused when the event is one of the server that gives the list. That server signs for its own events.
* The unverifiable event itself is never stored and never used.

Storing the event as rejected would keep what this server has not verified, under an ID it cannot vouch for. Taking the
word of a third server for a signature is not in the specification.

The known extremities could also stay beside the new event, as those do that a finished event cites
([ADR-0953](0953-an-event-without-its-bookkeeping-is-finished-at-start-and-when-it-comes-again.md)). That alone is not
enough: the state after the event is what later events are judged on, and it would still lack the ban. With their state
in it, keeping them adds nothing. An event that cites an extremity without replacing it would also have to be counted
against the caps of [ADR-0602](0602-a-server-is-limited-to-its-own-share-of-a-rooms-forward-extremities.md), and would
look unfinished at each start.

This relies on [ADR-0917](0917-a-room-state-that-one-server-listed-is-marked-in-the-id-of-its-state-group.md) and
[ADR-0918](0918-an-event-is-never-rejected-for-a-state-that-one-server-listed.md): the state is one server's word, is
marked as that, and no event is rejected for it. Without them a server could get an honest event rejected here by a
forged list.

### Negative Consequences

* What the unverifiable event changed is not changed here, so this server's state of that key can differ from the
  others'.
* An extremity that the new event does not cite, such as the one the unverifiable event was built on, stays beside it
  until an event cites both. An attacker can add extremities up to the limits of ADR-0602.
* Where the list and the known states have different events for a key, state resolution chooses, as between two branches
  of the room. A ban, a power-levels event, a join rule or a server ACL holds against the older value while its sender
  has the power for it. It does not always hold when its sender has lost the power since, and a join rule can lose to an
  older one whose sender had less power. A member without power can cause the same with an ordinary event on old
  history, without a list and also before this decision ([CASA gap G10](../casa-requirements.md#gaps)). Letting the
  known value always win was rejected: it would keep what a demoted moderator did on a branch of his own, against the
  demotion that only the list has.
* An event that names an unverifiable event in its own `auth_events` still cannot be judged and is not accepted.
* By answering slowly for the key, a server can still delay each later event of the room by those four minutes.
* Each gap of this kind costs the calls of one or more lists, where before it cost the calls of one that failed.

## Links

* Refines [ADR-0069](0069-spec-conformant-state-ids-fallback-via-event-auth.md), ADR-0760 and ADR-0917
* Tests: `tests/integration/test_peer_asserted_state_flow.cpp` (`[unverifiable]`, and `[rollback]` for what a list may
  not take back), `tests/unit/test_asserted_state_groups.cpp`
