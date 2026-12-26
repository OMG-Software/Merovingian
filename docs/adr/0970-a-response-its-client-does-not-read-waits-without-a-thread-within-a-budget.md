# A response its client does not read waits without a thread, within a budget

* Status: accepted; amends [ADR-0077](0077-no-worker-waits-on-a-quiet-connection.md) (its dispatcher now also holds connections that wait to write) and [ADR-0937](0937-a-response-has-one-deadline-and-a-user-two-costly-answers.md) (a piece no longer waits on the thread that writes it)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), clients that do not read their responses hold all request threads

## Context and Problem Statement

A thread that wrote a response waited for the client to take it: up to 15 s for each piece of 64 KiB, and 60 s and more
for the whole (ADR-0937). The share of the workers that one client may hold (ADR-0077) bounds one address. Four
addresses held the whole request pool, and one was enough behind a trusted proxy, which has no share. The two threads
that answer long polls, and those that fetch media of other servers, wrote their responses the same way and had no share
at all. A client only had to ask for something larger than the socket holds, and not read it.

## Considered Options

1. The connection goes back to the dispatcher when the socket is full, and to a worker when there is room. What waits is
   bounded in bytes.
2. A shorter time for a response. It cuts off honest clients on slow links, and an attacker sends another request.
3. A pool of threads for writing. The attacker fills that one, and honest slow readers wait in it.
4. All network input and output on an event loop. A far larger change, TLS records included.

## Decision Outcome

Chosen option: 1.

* **No thread waits for a client to read.** Every response, an error included, is a `PendingResponse` that belongs to the
  connection. Any pool writes as much as the socket takes at once. What is left goes with the connection to
  `net::ConnectionParker`, which waits for `POLLOUT` as it waits for input. The rest is written by the main pool,
  whichever pool made the response, under the client's share of the workers.
* **The time is what it was.** The deadline of ADR-0937 runs from the first byte and includes the waiting, and a chunk of
  a streamed file has its own. The time for a client that takes nothing at all is 30 s and no longer 15 s, for it costs
  no thread now. A response that has room again and waits for a worker of its client's share has until that deadline, and
  not the 30 s of ADR-0719 for a readable connection: the client is not the one who is late, and closing would cut the
  response off.
* **What waits is bounded in bytes.** `ParkedResponseBudget` holds 512 MiB. A response counts as its bytes and 256 KiB
  for the descriptor and the kernel's buffer, so at most 2048 wait. An answer that holds a permit of ADR-0932 is counted
  there and not again. The 512 MiB come on top of the sums in ADR-0932, and take the place of what the threads held: a
  PostgreSQL download is whole in memory, and 32 of 50 MiB are 1.6 GiB.
* **A full budget takes from whoever holds the most.** The client with the most bytes loses its largest response, and is
  refused itself when it is the one that asks. A limit for each client alone would leave the total open; the total alone
  would let the first few clients keep all others out. The client is the one the rate limiter sees, so behind a trusted
  proxy each user is one. The connection that lost its place is shut down, and the parker closes it when it sees that,
  also when it waits for a worker, so its memory is free within a second. It looks once a second and asks the budget
  (`output_abandoned()`), not `poll()` alone: FreeBSD does not wake a `poll()` that asked for no event, OpenBSD reports
  a socket that this end shut down only once the peer has answered, and NetBSD never does. `response.parked_evicted` says how many responses and bytes were taken,
  at most once a minute.
* A connection with an unread response is not read from. Requests that wait behind it are answered after it.
* The server closes these connections when it stops, as all others that it holds.

### Positive Consequences

* A client that does not read costs memory and a descriptor, both bounded, and no thread of any pool.
* A slow link holds no worker between the pieces, so the same pool serves more slow clients.

### Negative Consequences

* A server that stops cuts responses that are still being read. Before, it waited for them.
* An attacker with many addresses can still take places in the budget. Each address must hold as much as an honest
  client to push one out. A client that has one large file waiting is the first to go when all others hold less.
* A client that sends its request head, or its TLS handshake, slowly still holds a worker of its share (ADR-0077).
* Answers that hold a permit still keep it until their client has read them, or for 30 s when it reads nothing. Several
  accounts together can hold that budget, as ADR-0937 says.
* The parker builds its poll set from up to 2048 more descriptors.

## Links

* [ADR-0574](0574-media-downloads-are-streamed-from-the-database-in-chunks.md): streamed files
* [ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md): permits
* [ADR-0719](0719-one-client-key-holds-a-sixteenth-of-the-parked-connection-budgets-and-a-readable-connection-waits-a-bounded-time.md): the other budgets of parked connections
* Tests: `tests/integration/test_unread_response_flow.cpp`, `tests/unit/test_pending_response.cpp`,
  `tests/unit/test_parked_response_budget.cpp`, `tests/unit/test_net_connection_parker.cpp`
