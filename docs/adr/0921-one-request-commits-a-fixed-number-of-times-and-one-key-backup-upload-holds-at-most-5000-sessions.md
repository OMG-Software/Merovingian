# One request commits a fixed number of times, and one key backup upload holds at most 5000 sessions

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.key-upload.commit-per-row-under-runtime-mutex` (M-06)

## Context and Problem Statement

[ADR-0901](0901-the-rows-of-one-key-upload-key-claim-or-send-to-device-request-are-one-transaction.md) gave the store
functions that write all rows of a request in one transaction. The handlers of `POST /keys/upload`, `POST /keys/claim`
and a peer's key claim did not call them yet. `PUT /room_keys/keys/{roomId}` committed once for each session, and an
EDU for the servers of a room once for each server. One key backup upload of 586 kB made 65,537 commits with
`runtime.mutex` held and stopped a PostgreSQL server for 52 s. One transaction for the same rows still held the lock
for 1.0 to 1.5 s. What bounds the time that one request holds the lock?

## Considered Options

* One transaction for each request, and a limit of 5,000 sessions for one key backup upload
* One transaction for each request, with no limit of its own for the sessions
* Several transactions for a large upload, with the lock released between them

## Decision Outcome

Chosen option: the first.

* A handler collects its rows and claims, judges the whole request, and calls one store function. A malformed entry at
  the end of a key claim refuses it before any one-time key is used up, also when a peer sends it.
* The EDUs of one request go to the dispatch worker through one `OutboundEduBatch`, which calls `enqueue_batch` for at
  most 512 at a time. Each holds its own copy of the EDU, so a user with many devices in rooms with many servers would
  otherwise build tens of thousands of copies before the queue could refuse them.
* One `PUT /room_keys/keys` or `PUT /room_keys/keys/{roomId}` holds at most 5,000 sessions over all its rooms
  (`max_key_backup_sessions_per_upload`). A larger one is 413 `M_TOO_LARGE` and stores nothing.

### Why 5,000

Clients send 100 to 200 sessions at a time. A real session is over 500 bytes, so the body limit of 1 MiB holds about
2,000 of them. No honest upload comes near the limit; it stops bodies of very small sessions. 5,000 sessions of 2
bytes in one upload, measured on the development sandbox with other builds running:

| Database | Commits | Time of the request | Longest wait of another user |
|---|---|---|---|
| in memory | 2 | 41 ms | 29 ms |
| SQLite on disk | 2 | 80 ms | 65 ms |
| PostgreSQL 16, `fsync=off` | 2 | 247 ms | 232 ms |

With `fsync` on, PostgreSQL adds the time of two disk writes.

Several transactions would let a part of an upload stay while the client is told that it failed, and would need the
version and the limits judged again after each release of the lock.

### Positive Consequences

* The number of commits of these requests does not depend on their bodies.
* A failed backup upload stores none of its sessions, as the upload of several rooms did already.

### Negative Consequences

* A client that uploads more than 5,000 very small sessions at once must split the upload. The error says so.
* `POST /delete_devices` still makes a few commits for each device. A user holds few, and one transaction for them needs
  a store function that does not exist yet.

## Links

* Follows [ADR-0901](0901-the-rows-of-one-key-upload-key-claim-or-send-to-device-request-are-one-transaction.md)
* Follows [ADR-0441](0441-an-events-outbound-transactions-are-queued-in-one-commit.md)
* Beside the limit for each user of [ADR-0606](0606-key-backup-sessions-are-indexed-and-capped-per-user-net-of-replaced-rows.md)
