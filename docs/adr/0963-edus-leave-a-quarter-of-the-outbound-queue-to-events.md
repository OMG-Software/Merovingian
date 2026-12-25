# Typing, receipts, presence and device lists leave a quarter of the outbound queue to events

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

One user's typing, receipts and device changes go to every server of their rooms, and the outbound queue is shared.
With one transaction for each server and request (ADR-0962) some requests still fill it. An event that then finds no
place is lost to that server until it asks for it, while a later typing notification or receipt makes good for one that
is lost.

## Decision Outcome

* A `/send` with no PDU and no to-device message is `replaceable`. Such transactions may take three quarters of the
  queue, of a destination's share, and of the share of unproven destinations. The last quarter is for events, to-device
  messages and invites.
* No waiting transaction is removed to make room for one past that part.
* A destination that has answered before and whose backoff has ended is admitted for a try past the share of unproven
  destinations (ADR-0621), with a replaceable transaction too. Only a try shows that it has recovered, and there may be
  nothing else to send it.
* `make_dispatch_queue_entry` decides it from the body, so rows that are read back after a restart count too. The body
  is parsed only when the text `m.direct_to_device` is in it: a client's own JSON may hold that text.

Rejected: a budget for each user. The worker does not know who caused a transaction, and the rows would need a column.

Rejected: evicting typing for an event. It frees more, but each eviction is a delete under the mutex, and ADR-0948 lets
nothing that was accepted for a server that answers be removed for another.

## Consequences

* A device-list update can be refused earlier than before. The next one has a gap in its `prev_id`s, or the receiver
  asks for the keys, as when the queue was full.
* To-device messages can still fill the queue. ADR-0924 bounds what one request may name.

## Links

* Refines [ADR-0177](0177-each-outbound-destination-holds-a-bounded-share-of-the-dispatch-queue.md) and ADR-0946
* Tests: `[adr-0963]` in `tests/unit/test_dispatch_batch.cpp`
