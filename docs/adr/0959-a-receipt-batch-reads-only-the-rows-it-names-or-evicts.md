# A receipt batch reads only the rows it names or evicts

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

[ADR-0652](0652-a-receipt-edu-commits-in-one-transaction-and-remote-rows-are-evicted-from-an-ordered-index.md) made an
`m.receipt` EDU one commit, but its plan copied every row of each (room, user) it named, erased them all and appended
them again. A user may hold 256 threaded receipts in a room, so an EDU of 21 kB with 256 users moved 65,536 rows and
rebuilt their index entries with `runtime.mutex` held, for 256 new receipts.

## Decision Outcome

* `receipt_key_index` finds a row by (room, type, user, thread), and `ReceiptOrderIndex` holds the rows a limit evicts,
  oldest first: the remote ones, and each (room, user)'s threaded ones. Both follow the trust rule of
  [ADR-0603](0603-key-and-edu-lookups-go-through-position-indexes-and-an-edu-is-read-only-so-far.md).
* `ReceiptBatchPlan` records which held rows are replaced, which go and which are new. It reads a row only when the
  batch names it or evicts it. After the commit a replaced row stays in its place in the vector.
* What is evicted, and in which order, is as before: a user's own oldest threaded receipt past 256, then the oldest
  remote receipts past the table's limit, never a local user's.
* **Rule.** No step of a receipt batch may loop over the rows of a user, a room or the table.

Rejected: a lower limit of threaded receipts. It makes the constant smaller, and loses the unread state of honest users.

## Links

* Amends ADR-0652: its plan for each group and its `receipt_remote_by_stream` set are replaced
* Tests: `tests/integration/test_receipt_edu_commit_flow.cpp`, `tests/unit/test_receipt_index.cpp`
