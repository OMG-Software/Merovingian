# The rows of one key upload, key claim or send-to-device request are one transaction

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, `resource-exhaustion.key-upload.commit-per-row-under-runtime-mutex`

## Context and Problem Statement

`POST /keys/upload` committed once for each key, `POST /keys/claim` once for each claimed key, and `PUT /sendToDevice`
once for each receiving device, for the stream position. A commit waits for the disk, and `runtime.mutex` is held
meanwhile, so one request of a permitted size stopped every other request for the time of hundreds of commits. ADR-0652
solved this for receipts. How do these requests write?

## Considered Options

* One store function for each request, which writes all its rows and the stream watermark in one transaction
* Release `runtime.mutex` around each commit
* Lower the limits of a request

## Decision Outcome

Chosen option: "One store function for each request".

* `store_uploaded_keys` takes the one-time and the fallback keys of an upload. Of two fallback keys of one algorithm the
  later is kept, as when they were stored one after the other. `store_one_time_key` and `store_fallback_key` call it.
* `claim_one_time_keys` takes every claim of a request and never gives two of them the same key. When the commit fails
  it gives none: a key handed out while its row stays could be handed out again. It says so with an empty optional, and
  the request is answered with an error: an answer with the fallback keys would say that no one-time key is left.
  `claim_one_time_key` calls it.
* Every batch that needs sync positions takes them from a `SyncPositions` object and commits through it: both
  `enqueue_to_device_messages` functions, `store_receipts` and `record_device_list_changes`. It writes the counter in the
  batch. When the batch is refused, or an exception ends it, its destructor writes the counter in a commit of its own. The
  counter in memory has moved by then and a sync token may hold it, so with the counter only in the refused batch a
  restart gave the positions out again (ADR-0315). A failure of that second write is logged and healed as ADR-0540 says.
* A handler collects the rows of its request and calls the function once. It does not loop over a function that commits.

### Positive Consequences

* The time under the lock no longer grows with the number of rows times the time of a commit.
* A request is stored as a whole or not at all, so a client's retry meets a state it knows.

### Negative Consequences

* A refused batch costs one more commit.
* A key that the database refuses now refuses the upload it is in, where the keys before it used to stay.

## Links

* Follows [ADR-0652](0652-a-receipt-edu-commits-in-one-transaction-and-remote-rows-are-evicted-from-an-ordered-index.md)
