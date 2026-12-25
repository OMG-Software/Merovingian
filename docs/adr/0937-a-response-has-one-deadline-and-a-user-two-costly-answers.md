# A response has one deadline and a user two costly answers

* Status: accepted; amended by [ADR-0970](0970-a-response-its-client-does-not-read-waits-without-a-thread-within-a-budget.md) (a piece that finds no room waits with the connection, not on a thread, and for 30 s instead of 15 s)
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, M-08 (a read of a room's state has no limit in bytes)

## Context and Problem Statement

A large answer keeps its share of the budget for answers (ADR-0932, 512 MiB at that time) until it is written to the
socket. That share was three times its text, for the copies it was made of and the buffer it was sent from. Each write
had a timeout of 15 s, and a peer that took a few bytes just before it ran out started it again. One user with a backup
of 164 MB could so keep the whole budget for as long as they liked, and another's backup of 1.3 MB, or first sync, was
refused for that long.

On a TLS connection the fault was the other way round. The whole body was one write, which returns when all of it is
sent, so a peer on a link of 1 Mbit/s lost every answer over about 1.9 MB.

## Considered Options

1. One deadline for the whole response, by its size, only the body held while it is written, and a number of costly
   answers for each user.
2. A lowest speed, measured in windows.
3. A share of the budget for each user, in bytes.
4. Stream answers, so that nothing is held while a peer reads.

## Decision Outcome

Chosen option: 1.

* A response whose body is in memory must be taken within 60 s and 1 s more for each 128 KiB of it, from the first byte
  to the last (`http::response_write_allowance`). No write starts it again. That is 1 Mbit/s with a minute to spare.
* The response is written in pieces of 64 KiB, each with the timeout of 15 s that there was. A TLS peer therefore has 15
  s for each piece and not for the body. The deadline is tested before each piece, so it is passed by at most 15 s.
* The body is written from the response itself, after the head, and no longer from a copy with the head in front. A body
  of 64 KiB or less still goes out in one write with its head. An answer gives back what it holds above the size of its
  body as soon as the body exists (`keep_memory_of_body`).
* When it runs out, the connection is closed. A connection is kept for the next request only when the whole response was
  written, as before. The next response has its own deadline.
* A user may have two answers in progress that need a permit (`max_costly_answers_per_user`). The third gets the same
  429 as an answer for which there is no memory. It is a count: one honest first sync can need most of the budget, and a
  share in bytes would refuse it for ever. Two let a phone and a computer sync at the same time.
* At most one of the two may cost more than 64 MiB (`max_large_answers_per_user`): two backups at the limit, read
  slowly, would leave nothing for others. An answer over 256 MiB has a budget apart from the others' besides (ADR-0932).

Streaming is the better answer to a slow reader, and is left for a change of its own, because every path writes a body
from one string with its length in front.

### Measured

The real server, before and after. One user reads the answer with a backup of 190,000 sessions, 164 MB, at 150 kB/s:

| Meanwhile, for others | before | after |
|---|---|---|
| a backup of 1.3 MB, every 10 s | 429 each time | 200 each time |
| the first `/sync` with 7.5 MB of account data | 429 | 200 |
| memory the server holds | 898 MiB | 685 MiB |

The same backup grew the server by 456 MiB when it was read at full speed before, and by 357 MiB after.

### Negative Consequences

* A peer below 1 Mbit/s loses a large answer. At 0.5 Mbit/s that is one of more than about 7 MB.
* A user with many devices that all start afresh at once has to try some of them again.
* Several accounts together can still hold the shared budget, each for as long as the deadline of its answers: five with
  bodies of 80 MB are enough.
* One slow reader of a large answer can keep other large answers out until the deadline. Reading a backup room by room,
  or one key at a time, needs little memory and is not refused.

## Links

* Refines [ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md)
* [ADR-0936](0936-an-answer-chooses-its-events-under-the-mutex-and-writes-them-without-it.md)
