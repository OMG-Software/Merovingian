# Answers with a user's stored data are copied as text and share a budget of memory

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.account-data.rows-without-a-byte-total` (M-03) and
`resource-exhaustion.key-backup.session-count-cap-without-byte-total` (M-22)

## Context and Problem Statement

`/sync`, sliding sync, `/initialSync` and the three `GET /room_keys/keys` requests parsed every stored row of the user
into one tree and wrote the tree, all with `runtime.mutex` held. A tree takes up to 40 times its text. With a backup of
256 MiB of ordinary sessions the memory of the server grew by 1.9 GiB for one answer and every other user waited 7 s.

[ADR-0931](0931-one-user-stores-a-limited-number-of-bytes-of-account-data-and-of-key-backups.md) bounds what one user
stores. How is the cost of the answers bounded, for one and for many at once?

## Decision Drivers

* Nobody else should wait while one user's data is written.
* The bytes of the answers stay as they are, and a damaged row costs no more than itself.
* Many large answers at once must not exhaust the host, and one alone must always be possible.

## Considered Options

1. Copy the text under the mutex, make the JSON without it, and count the memory of large answers against a budget of
   the process.
2. Stream the answer from the store.
3. Limit the number of large answers at once.
4. Send the stored text as it is, without reading it.

## Decision Outcome

Chosen option: 1.

* Under `runtime.mutex` a handler only asks for memory and copies text. It then lets the mutex go and makes the JSON.
* The rows are stored as the client sent them and answered in canonical form, so each one is parsed, but only one tree
  exists at a time. The answer holds the text (`SerializedJson`, ADR-0909).
* A row that is not JSON is answered as `{}` in a list of account data and as `null` in a backup. The serialiser's error
  is checked, and an answer that cannot be written is a 500, never a 200 without a body.
* `core::ParseMemoryGate` (ADR-0910) has a second instance for answers, `for_answers()`, with a budget of 384 MiB. An
  answer costs three times its text and 384 bytes for each row, for the copy, the JSON made of it and the body. The IDs
  and types in it are counted as the JSON writes them: a control character is one byte in the store and six in the
  answer. An answer that costs 2 MiB or less needs no permit.
* An answer that does not fit is refused with `429 M_LIMIT_EXCEEDED`, `retry_after_ms` and `Retry-After`, before the
  request has changed anything, so the client can send it again.
* An answer that costs more than 256 MiB, as one with a backup of more than about 80 MiB does, never asks that budget.
  It has a third gate, `for_large_answers()`, with 512 MiB, and is admitted there whatever it costs when no other holds
  a permit of it. In the shared budget anybody who reads an answer of 2 MiB slowly would keep it out, and it would keep
  out all others.
* The permit belongs to the response (`LocalHttpResponse::memory`). It shrinks to the size of the body as soon as
  nothing else of the answer is left, and lives until the answer has been written to the socket.
* A sync asks for its memory before it changes the user's presence, so a refused one tells nobody that the user is
  online (ADR-0876).

The second gate is apart from the parser's. Otherwise dense documents from other servers could keep users from their
backups, and the answers could stop the server from joining a room.

Each part at its worst at the same time, in MiB, with the parts of ADR-0910, the default limits, and one worker as by
default or the two that the example configuration sets:

| Part | One worker | Two workers |
|---|---|---|
| main: documents with a permit | 896 | 896 |
| main: 32 request threads with documents of 16 MiB | 512 | 512 |
| main: answers that share the budget | 384 | 384 |
| main: one large answer, 500,000 sessions with 272 MiB | 999 | 999 |
| main: 32 request and 128 sync threads with answers of 2 MiB | 320 | 320 |
| each worker: documents with a permit | 896 | 1,792 |
| each worker: 4 threads with documents of 16 MiB | 64 | 128 |
| each worker: 32 relay threads with documents of 16 MiB | 512 | 1,024 |
| each process: free memory the allocator keeps, with four processors | 64 | 96 |
| together, no request in two rows | 4,135 | 5,127 |
| together, all rows | 4,647 | 6,151 |

* A relay thread reads the body of a `PUT /send` or a `PUT /send_join` for a request thread of main, which waits for it
  and holds no document meanwhile. So these threads stand in place of main's 32, and the lower sum leaves their row out.
  Both can hold one only for a request that main gave up waiting for while the worker still reads it.
* The allocator keeps about 1 MiB for each of up to eight arenas for each processor
  ([ADR-0911](0911-the-allocator-s-thresholds-are-fixed-so-that-threads-do-not-keep-the-memory-of-large-documents.md)).
* 272 MiB are the limit of ADR-0931 and the sixteenth that better copies of held sessions may take.

**These sums are over 4 GiB**, with two workers in any case, and the rows of the store and the database come on top.
Each budget bounds one kind of flood by itself. They do not promise that a host with 4 GiB survives all kinds at once.
The operator of such a host should set `federation.worker.shards=1` and lower `max_key_backup_bytes_per_user`, of which
each MiB less is about 3.7 MiB less here. The sums count permits, which are more than the memory: the large answer below
was charged 869 MiB and grew the server by 791 MiB.

Because the limit of ADR-0931 counts IDs as the JSON writes them, no answer with a backup has more text than the limit.
When it counted them as stored, 500,000 sessions with IDs of control characters, 126 MiB in the store, were an answer of
768 MB.

### Measured

The real server with one account, all limits at their defaults, before and after:

| Request | Peak memory, before | after | Wait of another user, before | after |
|---|---|---|---|---|
| all keys, 306,278 sessions, 256 MiB | 430 to 2,354 MiB | 432 to 1,223 MiB | 7.0 s | 0.3 s |
| the same again | 3,521 MiB | 1,264 MiB | 5.3 s | 0.2 s |
| `/sync` with 8 MiB of account data | 300 MiB more | 32 MiB more | 0.7 s | none |
| all keys, 4,081 sessions of dense JSON, 64 MiB | 90 to 2,876 MiB | 91 to 223 MiB | 4.6 s | none |
| the same again | 5,510 MiB | 254 MiB | 4.2 s | none |

The first answer grew the server by 791 MiB, and its permit counts 869 MiB. The host ran other work, so the times are
rough. These figures are from before the body was sent without a copy
([ADR-0937](0937-a-response-has-one-deadline-and-a-user-two-costly-answers.md)).

### Positive Consequences

* The time under the mutex is the time to copy text.
* The memory of an answer no longer depends on the shape of the JSON.

### Negative Consequences

* A client that reads its answer slowly keeps the size of the body from others, for as long as the deadline of a
  response allows (ADR-0937). An answer that shares the budget keeps it from the others that do.
* A client that reads a large answer slowly can keep other large answers out until its deadline, for a backup at the
  limit up to 35 minutes. Such a user can restore all the same: the answers with the keys of one room and with one key
  are small.
* Two users who fetch backups of 60 MB at the same instant do not fit together, and the second gets a 429 it did not get
  when the budget was 512 MiB: in 10 of 10 rounds. The first one's share shrinks as soon as its body exists. A client
  that asked again every 20 ms had its whole answer 1.1 to 1.5 s after its first request, so the retry after the 2 s
  that `Retry-After` names succeeds.
* Only account data and backup sessions are counted. The events of a `/sync` answer have their own limits.
* The copies of a large backup are many small strings, which glibc would keep. `ParseMemory` gives them back to the
  system after the answer is made, on every thread since ADR-0911. That takes some tenths of a second for the largest
  backup, without the mutex. With both, a server that answered 24 times with a backup of 68 MB was at 132 MiB after
  the third answer and after the last.

## Pros and Cons of the Options

### 2. Stream the answer

* Good, because the memory would not grow with the answer.
* Bad, because the server writes a response from one string with its length in front, on every path.

### 3. A number of answers

* Bad, because a number that is safe for backups of 256 MiB is one, and one `/sync` would then wait for another.

### 4. Send the text as it is

* Good, because nothing is parsed.
* Bad, because clients would get other bytes than before, and a damaged row would spoil the whole answer.

## Links

* Uses [ADR-0909](0909-a-response-may-carry-serialised-json-that-no-signature-accepts.md) and
  [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md)
* Refined by [ADR-0936](0936-an-answer-chooses-its-events-under-the-mutex-and-writes-them-without-it.md), which counts the events of a room
  too, and [ADR-0937](0937-a-response-has-one-deadline-and-a-user-two-costly-answers.md), which ends the slow reader above
