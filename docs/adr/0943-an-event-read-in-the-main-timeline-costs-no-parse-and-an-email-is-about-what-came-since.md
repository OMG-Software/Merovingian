# An event read in the main timeline costs no parse, and an email is about what came since its first notification

* Status: accepted
* Date: 2026-12-24

Technical Story: review of the fixes for the high-severity audit findings

## Context and Problem Statement

ADR-0904 gives the unread reads of one request, and one email digest, a budget of bytes. Two of its effects were wrong
for a client that sends its receipts with `thread_id: main`:

* Such a room has no unthreaded marker, so its events are not below the floor of the walk. Each was parsed, although the
  user had read it. More than 24 such rooms used up the pool, and a later room with an unread message showed 0.
* The walk of the push badge goes back through the events of the whole server until every room is settled. It ends at
  10,000 rows with a count of 0 that is only a lower bound. So the user got an email about unread messages after they
  had read them all.

## Considered Options

* Search the text of an event that the `main` marker covers for a relation, and remember what an email is about
* Treat a receipt for `main` as an unthreaded one
* Drop every email with a count of 0, as before ADR-0904

## Decision Outcome

Chosen option: "search the text, and remember what an email is about".

* `sync::read_in_main_timeline` is asked before an event is judged. An event at or below the user's position in `main`,
  whose text has no `"m.relates_to"`, belongs to the main timeline and is read. This costs a search, a sixteenth of a
  parse. An event with a relation is parsed as before.
* `push::EmailDigestQueue` keeps the stream ordering of the first notification of each email that is due.
  `PushBadgeCount::counted_above` says how far down a capped walk got. A capped count of 0 ends an email when the walk
  got below the first notification. Older events were no reason for this email.
* A count of 0 that ended above the first notification still sends the email, without a number. So a sender cannot
  suppress an email with large events that notify nobody (ADR-0904).

### Positive Consequences

* A count is still never higher than the true one, because an event is only skipped when it is read.

### Negative Consequences

* A user who has read everything can still get an email when the budget ends before the first notification, for example
  after more than 10,000 newer events on the server.
* The events of such a room still cost their rows, up to 1,000 for each of the two walks, because an older one can be an
  unread message of a thread. From about 38 rooms with that many events on, a later room of the same request counts only
  its newest 160 events (ADR-0904). The rows keep their limit, because all of it is time under `runtime.mutex`.
* A thousand read events of 64 KiB still cost 4 MiB of the pool, so their room can use its whole share.

## Pros and Cons of the Options

### Treat a receipt for `main` as an unthreaded one

* Bad, because it would mark the messages of threads as read. The specification keeps the two apart.

### Drop every email with a count of 0

* Bad, because about 35 large events would again hide an unread message.

## Links

* Refines [ADR-0904](0904-the-unread-reads-of-one-request-share-one-byte-budget.md) and
  [ADR-0219](0219-email-pushers-mail-only-the-accounts-own-addresses-an-unread-count-in-a-delayed-digest.md)
