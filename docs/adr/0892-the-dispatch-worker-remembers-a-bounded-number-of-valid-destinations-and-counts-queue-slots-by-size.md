# The dispatch worker remembers a bounded number of valid destinations and counts queue slots by size

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit, `resource-exhaustion.dispatch-destinations.records-never-removed-or-bounded`

## Context and Problem Statement

The worker kept a record of each name a transaction was ever queued for, in memory and in `federation_destinations`. The
name could be any text of any length, nothing removed a record, and they were searched one by one under the worker's
mutex. A few hundred names of 1 MB ended the server, and again at each start. The queue was bounded in transactions, not
in bytes: 4096 bodies of 1 MB fitted.

## Considered Options

* Refuse invalid names, forget what is of no use, bound the rest, and count slots by size
* Remove records by age
* A separate limit in bytes beside the limit in transactions

## Decision Outcome

Chosen option: the first.

* `enqueue_batch` refuses a destination that is not a valid server name of at most 255 bytes. Replay deletes stored rows
  with such a name.
* The records are in a map by name. A destination that never answered is forgotten, in memory and in the database, with
  its last transaction. While it has one it keeps its backoff, also over a restart.
* Of the destinations that have answered and have nothing queued, `max_remembered_destinations` (16384) are kept: those
  that answered last. The check runs at replay and in the sweep that runs once a minute. It is not an operator key: a
  forgotten peer only loses its place among the proven until it answers again.
* A transaction takes one slot for each started 32 KiB of its body (`dispatch_slot_body_bytes`). All the bounds of
  ADR-0177, ADR-0621 and ADR-0720 count slots, so the default queue holds at most about 128 MiB and one destination 8
  MiB. A transaction is admitted while its holder is below the bound, so the last one may go past it by its own size.

Removal by age leaves a fast sender unbounded until the age is reached. A second limit in bytes would need a second
version of every share.

### Negative Consequences

* `outbound_queue_capacity` is now a number of slots. An event is at most 64 KiB, so most transactions still take one.
* A name that comes back after it was forgotten starts without a backoff. It then counts as never tried (ADR-0891).

## Links

* Refines [ADR-0177](0177-each-outbound-destination-holds-a-bounded-share-of-the-dispatch-queue.md)
