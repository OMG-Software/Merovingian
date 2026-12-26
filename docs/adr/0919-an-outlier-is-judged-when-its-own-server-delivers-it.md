# An outlier is judged when its own server delivers it

* Status: accepted, amended by [ADR-0952](0952-a-received-event-and-everything-it-changes-is-one-transaction.md)
* Date: 2026-12-22

## Context and Problem Statement

An event this server fetched because another event named it is stored as an outlier: it is verified, but it is not a
forward extremity and changes no current state. ADR-0285 answers every PDU whose event is stored as handled, an outlier
too. So a server that is first to mention a ban made sure the ban never took effect here: its message made this server
fetch the ban, and the ban's own server was then told that it had been handled. When is an outlier received?

## Decision Drivers

* A genuine ban or power-level change that its own server delivers must take effect.
* A re-send of an event that has had its verdict must stay free of side effects (ADR-0285).
* An old event must not become a forward extremity because someone sends it again.

## Considered Options

* Judge an outlier when the server of its sender delivers it (chosen)
* Judge an outlier when any server delivers it
* Judge every fetched event at once and make it a forward extremity

## Decision Outcome

Chosen option: "judge an outlier when the server of its sender delivers it". The delivery runs the whole of
`ingest_pdu_event`: recovery of missing history, retention when that fails, and receipt steps 4 to 6.

* **Which events.** Status `outlier`, in a room whose state is current here (ADR-0301), and not the current state of their
  key: the state a `/send_join` answers with is stored as outliers and is in effect.
* **Who delivers.** The server of the event's sender. From any other server the answer is `already_stored`, as before.
  Both checks, `pdu_event_already_stored` before the signature is verified and `answer_for_stored_pdu`, compare the
  origin with the sender of the stored event before they read the state of the room.
* **What changes.** The event stays the same row with the same stream ordering. Its state group is recorded, it becomes a
  forward extremity unless one descends from it already, and current state is recomputed. The change is logged for
  `/sync` at a new stream ordering.
* **What counts as built on.** Only a line of events whose state was computed here. An event whose state is one server's
  list says nothing: the list can leave the delivered event out, and a banned user who builds a message on his own ban
  would keep it from taking effect. The delivered event is then one more forward extremity, and state resolution keeps
  what came later: a ban that was lifted since does not come back.
* **A stop in between.** The status is written last, in a commit of its own. An event left as an outlier by a stop is
  completed by the next delivery, unless it already is the current state of its key. Then it keeps the status `outlier`:
  it is in effect and clients are shown it, as they are the state a join was answered with. What stays different is what
  reads `accepted` events only: `/timestamp_to_event`, unread counts and sticky events pass it by.
* **Content.** A delivered copy that fails its content hash is not a delivery. An intact one replaces a stored copy that
  is only the redacted form of a damaged one, unless a redaction was applied.
* **Retained PDUs.** The retry job keeps a retained PDU whose event is an outlier that still has to be judged.

### Positive Consequences

* Mentioning an event first no longer decides whether it takes effect.

### Negative Consequences

* A message that was an outlier without a state is not shown in the timeline of `/sync` to a client that is already past
  its stream ordering. `/messages` shows it.
* An old auth event that its own server sends again costs a recovery, within the limits of ADR-0949.
* In a room whose current state cannot be resolved (ADR-0374), a delivered outlier is accepted but its state does not
  take effect until a resolution succeeds. A new state event is written to the current state at once. An outlier is not:
  without a resolution nothing would keep an old ban from replacing the later event that lifted it.
* A join, leave or knock reaches this server from the resident server that handled it, not from the user's own. As an
  outlier it stays one until the user's server delivers it.

## Pros and Cons of the Options

### Any server

* Good, because it would also judge a join, leave or knock that a resident server forwards.
* Bad, because it lets a third server choose when history is judged. The event's own server delivers all others.

### Every fetched event at once

* Bad, because history fetched for a gap would take the place of the room's newest events, and each event of a gap would
  be a forward extremity for a time.

## Links

* Refines [ADR-0285](0285-a-pdu-already-stored-is-answered-as-handled.md)
* Uses the rule of [ADR-0301](0301-held-room-state-is-current-only-while-a-local-user-is-joined.md)
* Tests: `tests/integration/test_peer_asserted_state_flow.cpp`, tag `[outlier]`
