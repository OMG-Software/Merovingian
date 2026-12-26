# A push notification that finds no slot waits, and the senders take turns

* Status: accepted; supersedes the drop of [ADR-0028](0028-drop-push-deliveries-at-the-concurrency-cap.md), amends [ADR-0140](0140-isolate-push-delivery-capacity-per-recipient.md) and [ADR-0634](0634-a-share-of-the-push-delivery-budget-is-kept-for-gateways-that-answer-and-a-host-carries-an-eighth.md) (what follows a refusal), and [ADR-0206](0206-retry-failed-push-notifications-from-a-bounded-in-memory-queue.md) and [ADR-0410](0410-bound-the-push-retry-thread-by-time-and-take-retries-in-turn.md) (who loses a place in the retry queue, and whose turn it is)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), one account makes other users lose most of their push notifications

## Context and Problem Statement

A message makes one push batch for each member of its room who has a pusher. A gateway host carries at most an eighth of
the delivery slots (ADR-0634), 32 by default. A batch that found no slot was dropped. Those rules were made when users
chose their gateways. Since [ADR-0889](0889-push-gateways-are-limited-to-an-operator-allowlist.md) the operator
does, and by default all users are on one host. One message in a room of 39 then reached 32 members, and a user who sent
three messages a second to such a room made others lose most of their notifications. How do the users share the slots?

## Decision Drivers

* A notification is not lost because the gateway is busy for a moment.
* A few users cannot hold all of the capacity of a shared gateway, nor of whatever a notification waits in.
* The limits that keep a gateway that hangs from holding every slot stay as they are.

## Considered Options

1. A line in memory for the batches that find no slot, in which the senders take turns.
2. The refused batches go to the retry queue. It has 1,024 places and one thread, and one sender fills it.
3. A share of the slots for each sender. A sender in a large room still loses the notifications over the share.
4. A share for each recipient. The attack has one batch for each of many recipients.

## Decision Outcome

Chosen option: 1.

* `push::PushWaitingLine` holds the batches that `PushBatchAdmission`, the limit for a recipient or the whole budget
  refuse. The limits themselves do not change.
* A delivery task that has sent its batch gives its slot back and takes the next batch that may go, under one hold of
  `push_schedule_mutex_`. What stops a waiting batch is always a batch that is being sent, so none is left behind.
* The senders take turns, and the batches of one sender go in order. A local user is a sender. A remote server is one
  sender, because it can make any number of users.
* The line holds 64 MiB, and a batch counts for at least 8 KiB, so at most 8,192 batches. When it is full, the sender
  with the most in it loses their newest batch. When that is the one who adds, the new batch is dropped. A sender with
  little waiting always finds a place.
* The retry queue has the same rule for its 1,024 places and for the 32 of a recipient. `take_due` gives the next turn
  to the retry whose recipient and sender have had the fewest turns between them.
* A batch that has waited is sent only if its pusher is still registered and the account active, as for a retry.
* ADR-0634 rejected a queue because a batch in it holds memory and a place behind slow gateways. The line now has a
  limit, and a batch for a slow gateway does not stand in the way of others: the walk passes over it.

* What a pusher may hold is limited, because every delivery that waits, in the line, in a task or for a retry, has a copy.
  The members of its `data` other than `url` and `format` have 4 KiB together (`push::max_pusher_extra_data_bytes`), and
  each of its other texts 2 KiB. `POST /pushers/set` refuses more with 400. A client registers about 100 bytes there. A
  pusher that an earlier version stored with more still gets its notifications, without the extra data, and
  `push.pusher_data.too_large` is logged.

### Positive Consequences

* A message reaches every member of a large room, and one sender's flood delays another's notification by about the time
  of one request to the gateway.

### Negative Consequences

* Many accounts that send at the same time still delay the others: each account is one sender.
* The users of one remote server share one turn and one place in a full line. A user there who sends much delays, and at
  worst loses, the notifications for messages of the others on that server. The other way round, a server could make
  users until it had every turn.
* A message to more than 8,192 members with a pusher loses the notifications over that number, when nothing else waits.
* The line is in memory. A restart forgets it, as it forgets the retries.
* A notification can arrive late. Its unread count is the one from when the event was stored.
