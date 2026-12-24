# The worker runs main's fetches on a pool no request waits in

* Status: accepted
* Date: 2026-12-22

## Context and Problem Statement

A PDU-bearing `/send` holds a thread of the federation worker's `relay_pool` while main ingests its PDU. When main
recovers missing history it sends its fetches back to that worker (`outbound_http_request`), and the worker queued them
on `relay_pool` as well. With every relay thread held by a `/send` that waited for its recovery, no fetch could start,
and each recovery ended only at its timeout: the pool waited for itself. ADR-0894 bounds the recoveries to a quarter of
the pool. Is that enough?

## Considered Options

* A pool of its own for `outbound_http_request` (chosen)
* Rely on the bound of ADR-0894
* Run the fetches on `local_pool`

## Decision Outcome

Chosen option: "a pool of its own". A thread that waits for work never belongs to the pool that must do the work.

The bound of ADR-0894 leaves relay threads free of recoveries, not free. Other relayed requests hold them too (a
`send_join`, a key lookup for a transaction's senders), `relay_threads` may be 1, and the retry job and a client's
`timestamp_to_event` send fetches that belong to no `/send`. On each of those paths a fetch could still queue behind
requests that wait for it.

`outbound_pool` has one thread for each fetch main can have in flight: the recoveries (`max_pdu_recoveries`), the retry
job's (`max_pdu_retry_recoveries`) and the client requests that fetch an event (the client-outbound cap, ADR-0079).
So a fetch never queues, and main's permit covers the whole life of the fetch: the outbound client ends it at its total
timeout, before main stops waiting for the answer.

### Positive Consequences

* A fetch starts whatever the relay pool is doing, with any `relay_threads`.

### Negative Consequences

* More threads in each worker, almost always idle. They hold a stack and nothing else until a fetch arrives.
* A new use of `outbound_http_request` in main must be bounded in main and added to the pool's size.

## Pros and Cons of the Options

### Rely on the bound of ADR-0894

* Good, because it needs no further threads.
* Bad, because it is true only for some values of `relay_threads` and only while nothing else holds the pool.

### `local_pool`

* Bad, because a slow remote server would then hold the threads that answer the worker's fast local reads, which is why
  the two pools were separated.

## Links

* Refines [ADR-0894](0894-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md)
