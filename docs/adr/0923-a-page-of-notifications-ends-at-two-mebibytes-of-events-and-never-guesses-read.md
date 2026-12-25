# A page of notifications ends at two mebibytes of events and never guesses `read`

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, the finding on `GET /notifications` (M-07)

## Context and Problem Statement

A page of `GET /notifications` held up to 1,000 events, whatever their size. The sender of an event chooses its size,
up to 64 KiB, and a parsed event takes many times that in memory until the answer is written. So one page could take
more than 2 GiB. [ADR-0904](0904-the-unread-reads-of-one-request-share-one-byte-budget.md) gave the parse for the
`read` flag a budget of its own of 1 MiB. Past it the flag was `false`, also for an event the user had read. How large
is a page, and what does it say when its budget ends?

## Considered Options

* One byte budget for the events and the flags of a page, which ends the page
* A smaller limit of rows
* A byte budget for the events, and `read: false` where the flag is not known

## Decision Outcome

Chosen option: the first.

* A page may parse 2 MiB of event JSON (`max_notifications_page_event_bytes`): each event in the answer, and what its
  `read` flag needs, which is the event again and up to three parents that place it in its thread. The budget is one
  `sync::EventReadBudget`, so a parent of many events is paid for once.
* The page ends before the first notification that the budget cannot pay for or whose flag it cannot settle.
  `next_token` names that notification, and the next page starts with a new budget. So paging returns each notification
  once, in order, and an event is never listed as unread because the events before it were large.
* The first notification of a page is always returned, so a page is never empty while there is more. It fits: an event
  and its three parents are at most 256 KiB, and the event counts twice.
* The read markers of the page's rooms keep their own budget (ADR-0904), of rows and of bytes. When rooms earlier on the
  page used up either (`EventReadBudget::cut_by_request`), the page ends before a notification that the incomplete
  markers of a room would decide. A room that reached its own limit does not end the page: a new page would read no
  further.
* `limit=0` returns one notification. An empty page with a `next_token` sent a client round for ever.

A thousand ordinary messages of about 1 KB still fit on one page when the user has no threaded receipts in their room.
A smaller limit of rows would make pages short for everyone and still allow 64 KiB for each row.

### Positive Consequences

* The memory and the time of a page do not depend on what other users send.

### Negative Consequences

* A page can hold fewer notifications than `limit`. The specification calls `limit` a limit, and `next_token` says that
  there are more.
* The markers of one room have their own limit (ADR-0617). An event that lies before that limit is still
  `read: false` when only the user's own later message shows it as read.

## Links

* Refines [ADR-0904](0904-the-unread-reads-of-one-request-share-one-byte-budget.md)
* Same shape as [ADR-0724](0724-a-filtered-directory-request-parses-a-bounded-number-of-bytes.md)
