# The process parses costly documents only while it has memory for them

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, a few federated answers at once made the server allocate gigabytes.

## Context and Problem Statement

[ADR-0908](0908-a-parse-refuses-more-values-than-its-size-allows-and-gives-a-large-tree-back.md) bounds one document at
a value that admits every valid one: hundreds of megabytes of memory. Several at once still exhaust a
host. They come from joins (64 MiB), event recovery (16 MiB) and `PUT /send` (20 MiB), whose body is read before its
signature is checked, so from anybody.

How is the memory of all documents together bounded, without refusing for good what is valid, and without a hostile
holder that stops ordinary traffic?

## Decision Drivers

* A host with 4 GiB and the default settings survives a flood of documents.
* What counts is the memory a document takes. Its size says little: 2 to 1,000 bytes can stand for one value.
* A refusal here is about this server, not about the document. The sender must try again, and must not be blamed.
* Ordinary traffic never depends on what somebody else holds.

## Considered Options

1. A budget for the process, charged inside the parser with the memory a document will take.
2. A budget charged with the size of the input, at each call site that reads large answers.
3. A number of documents at once.

## Decision Outcome

Chosen option: 1, because it is right for dense and for long documents and no call site can forget it.

* The cost of a document is 3 bytes for each byte of text and 88 for each value (`parse_cost_bytes`). The text exists at
  the caller, in yyjson's copy and in the strings of the tree. A value takes 16 bytes in yyjson's document, 40 to 48 in
  the tree, and what the allocator adds to its string or list. The worst shape, an object whose keys and values are 24
  characters long, needs 82. The figures are glibc's; a unit test measures the peak of four such shapes against the
  charge.
* The set that finds repeated keys is gone before the members of an object are converted. Kept until the object was
  done, as it was first, one was alive for each level of nesting, and nested wide objects took 100 bytes a value.
* `core::ParseMemoryGate` has a budget of 896 MiB for each process: exactly the cost of a 64 MiB answer with 2^23
  values. A document that costs more than the whole budget is admitted when nothing is held, or a larger
  `join_response_max_size` would set a second limit that nobody chose.
* A document that costs 16 MiB or less needs no permit and is never refused here.
* It never waits. A parse that does not fit fails at once with `ParseError::memory_unavailable`. A thread that waited
  would keep a request thread, and its body, from everybody else.
* The permit is part of the `ParseResult`, so it lives as long as the tree. Assigning another result frees the old tree
  first and gives its permit back after that: memberwise assignment would do it the other way round.
* Text counts like values, for every caller. A version that let long text pass without a permit was measured at 1.7 GB
  for 32 threads with 16 MB each. So a frame between main and the worker of more than 5.3 MiB needs a permit too.
* `PUT /send` and every other signed federation request that is refused here gets 503. The bad-signature budget of the
  address, the trust record of the origin and the record of completed transactions stay as they were.
* The content of an EDU is parsed again when it is taken in. If the gate refuses that, the transaction gets 503 as well
  and is not recorded: with a 200 the EDU, perhaps a room key, would be lost. Main gives the worker the same answer for
  an EDU that arrives while the channel is at its in-flight cap: `memory_unavailable` means "cannot be taken now".
  The first refusal ends the work on the transaction, before the room ACL is asked: a typing EDU whose room could not be
  read must not pass as one without a room.
* A request that this server cannot sign, because its body does not fit now, is not sent, and the destination is not
  charged with a failure.
* `ParseMemoryGate::refusals_on_this_thread` lets code that sees only the outcome of many parses tell a shortage from a
  bad document.
* `extract_transaction_edus` throws instead of returning no EDUs. Main would hand the transaction to the worker with
  nothing it may relay, and the worker would answer 200 for EDUs that are lost.

What stays below 16 MiB of cost, and so never meets the gate:

| Document | Size | Values | Cost |
|---|---|---|---|
| a transaction of 50 events of 64 KiB of text and 100 EDUs | 3.3 MB | 5,000 | 10 MiB |
| 2,500 member events of 800 bytes and 47 values | 2.0 MB | 118,000 | 16 MiB |
| a `/keys/query` answer with 3,900 devices of 700 bytes and 24 values | 2.7 MB | 94,000 | 16 MiB |
| a stored event | 64 KiB | 32,000 | 2.9 MiB |
| the largest client body, as text | 1 MiB | few | 3 MiB |
| a frame between main and the worker | 5.3 MiB | few | 16 MiB |

The most these documents take, in MiB, with one worker as by default or the two that the example configuration sets
(corrected 2026-12-22: the relay threads and the second worker were missing):

| Part | One worker | Two workers |
|---|---|---|
| main: documents with a permit | 896 | 896 |
| main: 32 request threads with 16 MiB each | 512 | 512 |
| each worker: documents with a permit | 896 | 1,792 |
| each worker: 4 threads with 16 MiB each | 64 | 128 |
| each worker: 32 relay threads with 16 MiB each | 512 | 1,024 |
| together, no request in two rows | 2,368 | 3,328 |
| together, all rows | 2,880 | 4,352 |

A relay thread reads a body for a request thread of main, which waits and holds no document meanwhile, so the lower sum
leaves the relay threads out. Both hold one only for a request that main gave up waiting for. The answers to clients come
on top ([ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md) has the
whole sum, which is over 4 GiB).

A process also keeps freed memory. Since
[ADR-0911](0911-the-allocator-s-thresholds-are-fixed-so-that-threads-do-not-keep-the-memory-of-large-documents.md) that is
about 1 MiB for each arena of the allocator, of which there are up to eight for each processor: 32 MiB for each process
with four processors. Before, it was up to 1.4 GiB, and these sums did not hold for a server that had been running for a
while.

### Positive Consequences

* Any number of dense documents takes the memory of one of the largest.

### Negative Consequences

* Anybody can hold the gate for a while: each dense body of 16 MiB takes 752 MiB of the budget while it is read, checked
  and dropped, one to two seconds of a request thread. Somebody who sends them without a pause makes the joins of large
  rooms, the recovery of long gaps and other dense transactions fail most of the time. All of them are tried again.
  Ordinary transactions, joins of rooms of up to about 2,500 members, messages and `/sync` work on, since they need
  no permit. The bad-signature budget stops a sender without a valid key after a few bodies for each address.
* A join holds its permit for as long as the answer lives, while the keys of its events are fetched: up to minutes if a
  hostile resident stalls. That needs an account here. Two such joins of dense rooms cannot run at once.
* Not in the sum: the bodies themselves while they arrive, what is built from a tree, such as the copies of the state
  that a join keeps while it checks it (as much as the tree, for each copy).
* A frame of more than 5.3 MiB between main and the worker can be refused, and the request it belongs to then fails
  and has to be tried again: large transactions, and, from 4 MiB on since they travel as base64, recovery answers, the
  answers to a `send_join` and the snapshots of rooms with more than about 5,000 members.
* The channel's reader gives its permit back before the frame is handled, or one frame would need two. Others can take the
  memory in between, so the handler asks again: the worker reads a frame once (`read_worker_request`), and either side
  answers a refusal with `IpcChannel::send_failure`, so that the request fails at once and not at its timeout.
* A client body needs a permit from about 155,000 values on. No client sends one.

## Pros and Cons of the Options

### 2. Charged by size

* Bad, because a dense answer of 1 MiB takes 34 times its size and an answer of text three times. A factor that is safe
  for the first allows one large join at a time and nothing beside it.
* Bad, because the body of `PUT /send` is read in code that has nothing to do with large answers.

### 3. A number of documents

* Bad, because a number that is safe for the largest is one.

## Links

* Together with [ADR-0908](0908-a-parse-refuses-more-values-than-its-size-allows-and-gives-a-large-tree-back.md)
* The 503 follows [ADR-0398](0398-a-number-outside-canonical-json-costs-one-pdu-not-the-transaction.md): only a signature that was checked is a bad signature
