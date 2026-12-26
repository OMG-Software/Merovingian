# A presence EDU or idle pass is one commit, and a repeated state is none

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

`accept_inbound_presence` stored each entry of an `m.presence` EDU by itself: one commit for its stream position and one
for its row. An EDU of 100 entries made 200 synchronous commits with `runtime.mutex` held, also when all of them named
one user or repeated what was stored, and a transaction may carry 100 EDUs. The idle sweep did the same for each of up
to 100 accounts.

## Decision Outcome

* `record_presence_batch` stores the rows of one EDU or one idle pass with `database::upsert_presence_states`: the
  positions and the rows are one commit. Application services are told after it.
* An EDU gives one row for each user at most, with the last state it names for them.
* An entry with the stored state, status and `currently_active` is no change, unless its last activity is a minute or
  more from the stored one. The newer activity is kept in memory only, as for a local user's message, so `/presence`
  still answers with it. No row, no stream position and no `/sync` wake-up: `accept_inbound_presence` wakes the waiting
  requests itself, and only when it stored a row.
* The minute is counted from the activity in the stored row (`PersistentPresence::stored_active_at_ms`), not from the one
  that memory holds. Otherwise a server that reports every 30 seconds would never cause a row.
* When an entry speaks for a user of another server the EDU is refused, and the entries before it are kept, as before.
* **Rule.** Code with more than one presence row calls `record_presence_batch`, never `record_presence` in a loop.

Rejected: charging an EDU by its entries. It limits how often the cost is paid, but honest servers send full lists.

## Consequences

* A last activity known in memory only is lost by a restart, which then shows one that is older.
* A minute is the step in which clients show a last activity, so no client shows something else.

## Links

* Same shape as [ADR-0652](0652-a-receipt-edu-commits-in-one-transaction-and-remote-rows-are-evicted-from-an-ordered-index.md)
* Tests: `tests/integration/test_presence_commit_flow.cpp`, `tests/unit/test_request_key_batches.cpp`
