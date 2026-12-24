# One user stores a limited number of bytes of account data and of key backups

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.account-data.rows-without-a-byte-total` (M-03) and
`resource-exhaustion.key-backup.session-count-cap-without-byte-total` (M-22)

## Context and Problem Statement

The number of rows had a limit and the size of one row had a limit, but not the two together. One user could store 1,000
global rows of 256 KiB, 250 MiB, and as much again in each room, and 500,000 backup sessions of 16 KiB, 8 GiB. The store
keeps every row in memory, on both backends, so a few users could exhaust the server.

How many bytes may a user store, what counts, and what happens to a user who already has more?

## Decision Drivers

* A refused key backup can cost a user the keys of their messages. An honest client must not meet the limit.
* A client uploads the same session again when it gets a better copy. At the limit too, it must be able to.
* A user above a new limit must not lose anything.
* The check runs under `runtime.mutex`, so it must not read other users' rows, nor all sessions of a backup.

## Considered Options

1. A limit in bytes for each user and each kind of data, which refuses only growth.
2. Smaller limits for the number of rows and the size of a row.
3. Evict the oldest rows.
4. One limit for everything a user stores.

## Decision Outcome

Chosen option: 1.

* `server.client_api.max_account_data_bytes_per_user`: 8 MiB, from 1 MiB to 128 MiB. A row counts its room ID, its type
  and its content. Global rows, the rows of every room, tags and push rules count together.
* `server.client_api.max_key_backup_bytes_per_user`: 256 MiB, from 1 MiB to 1 GiB. A session counts its room ID, its
  session ID and its JSON. All versions of the backup count together, as in ADR-0606.
* An ID or a type counts as JSON writes it (`canonicaljson::json_string_bytes`): a control character is one byte in the store
  and six in every answer, and it is the answer that the limit has to bound. The IDs of real clients are ASCII without such
  characters, so for them nothing differs.
* Neither can be zero or without a limit. A change needs a restart, as for the other limits of a user.
* Over either is `400 M_TOO_LARGE`, and nothing of the request is stored. A user above a limit reads, deletes and makes
  smaller, and is refused only growth.
* An upload that only replaces sessions the backup holds may pass the limit by a sixteenth. A better copy of a session
  can be some bytes longer, for example when another client made it. No request passes that second mark, so a client
  gains nothing by replacing the same session again and again.
* The server logs `key_backup.upload_refused` as a warning, once for each refused upload, with the user and the bytes they
  hold and with nothing of the upload. The operator can then raise the limit.
* The bytes of a backup version are part of its digest (ADR-0673), which every writer already moves and every start
  rebuilds. A user's total is the sum over the versions, at most 100. The bytes of account data are summed in the pass
  over the user's own rows that already counts the types. Neither total is stored, so neither can drift from the rows.

### How many sessions 256 MiB hold

A session of the shape that the specification gives for `m.megolm_backup.v1.curve25519-aes-sha2` takes 903 bytes: 816 of
JSON, a room ID of 44 (room version 12, the longest in common use) and a session ID of 43. A test builds one and uploads
it. So 256 MiB hold 297,000 sessions. 128 MiB would hold 149,000, which is too close to backups that exist: ADR-0606 speaks
of six figures. The 500,000 sessions of `max_key_backup_sessions_per_user` need 431 MiB, so for real sessions the
bytes are now the limit that is met first.

The size was derived from the specification and not measured on uploads of real clients. A key that was forwarded, with a
chain of keys, takes about 62 bytes more for each link.

### Positive Consequences

* One user takes at most about 300 MiB of memory with these rows. It was 8 GiB and more.

### Negative Consequences

* 256 MiB for one user is a lot on a small host with open registration. The operator can lower it.
* A user with more than about 297,000 sessions cannot back up new keys until the operator raises the limit or the user
  deletes an old backup version. The specification has no field that tells the client why, only the error.
* A request with new sessions and better copies of held ones is refused whole at the limit. A client that sends the same
  mixed batch again and again does not get its better copies stored either.
* A row of `m.fully_read` is never refused. It is about 100 bytes for each room. Nor is the row of `m.direct` that
  `createRoom` writes for a direct chat: it grows by the invited users and one room ID.

## Pros and Cons of the Options

### 2. Smaller limits for rows

* Bad, because a limit for each row that bounds the product to a sensible total refuses real rows: 8 MiB over 1,000 types
  is 8 KiB, and a list of direct chats can be larger.

### 3. Evict the oldest rows

* Bad, because a deleted key makes messages unreadable for good, in silence.

### 4. One limit for everything

* Bad, because a large key backup would then stop the user from changing a push rule.

## Links

* Refines [ADR-0173](0173-cap-global-account-data-types-per-user.md),
  [ADR-0197](0197-room-account-data-needs-a-membership-and-is-capped-per-room.md) and
  [ADR-0606](0606-key-backup-sessions-are-indexed-and-capped-per-user-net-of-replaced-rows.md)
* Uses the digest of
  [ADR-0673](0673-a-key-backup-etag-comes-from-an-incremental-content-digest-and-a-session-has-a-size-limit.md)
* The answers with these rows are bounded by
  [ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md)
