# The parsed push rules of a recipient are kept, and one event has a budget for all recipients

* Status: accepted; amends [ADR-0440](0440-push-recipients-read-their-own-rows-and-share-one-notification-commit.md) (its rejected cache) and [ADR-0343](0343-push-glob-matching-spends-a-bounded-budget-per-event.md) (the budget of one evaluation)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), a room with many members who stored much makes each message slow for everybody

## Context and Problem Statement

For each message, `build_pending_push_deliveries` parsed the push rules and the ignore list of every local member of the
room, and matched their rules, with `runtime.mutex` held. A member may store 256 KB in each of the two, and may spend
2^21 matcher steps, so the cost of one message was that times the number of members. ADR-0440 shared what is the same
for all recipients and rejected a cache of the rules, because a rule that is out of date gives a wrong notification.
What limits the cost of one message, and how can kept rules never be out of date?

## Decision Drivers

* One event has a fixed cost under the lock for what is over ordinary use, however many members there are.
* Nobody loses a notification without a trace because of what other members stored.
* No route, sweep or loader has to remember to tell the cache something.

## Considered Options

1. A cache whose entries carry the revision of the user's account data, and a budget for each event.
2. A cache that each writer clears. This is what ADR-0440 rejected: one writer that forgets gives wrong notifications.
3. Only a cache. The first message after a restart, or after the members changed their rules, costs what it did.
4. Only a budget. Every message then spends it, and the same members never have their own rules applied.
5. Lower size limits for the two rows. It breaks accounts that are over the new limit.

## Decision Outcome

Chosen option: 1.

* `AccountDataRevisions` counts the writes of each user's global account data. `put_account_data_row` is the only
  function that changes a row in memory, and it counts. Loading the rows (`rebuild_account_data_index`) starts a new
  number that no store in the process had before, so nothing kept from other rows matches.
* `account_data_revision` gives no revision while the index is out of step with the rows, which is what a row
  that was added past the writers causes. Without a revision nothing is kept or used.
* `PushRecipientRulesCache` compares the revision each time. It holds 128 MiB by an estimate of the memory that the
  parsed rules take, and the entry used longest ago makes room.
* `PushFanoutBudget` belongs to one event. Each recipient has a share of their own, and the rest comes from a pool:

  | What | Own share | Pool |
  |---|---|---|
  | Push rules and ignore list to parse | 16 KiB | 512 KiB |
  | Member event, for the name in the room | 4 KiB | 256 KiB |
  | Matcher steps | 2^16 | 2^23 |

  A recipient takes from the pool only what goes beyond the own share.

  One evaluation still has at most 2^21 steps (ADR-0343).
* A recipient whose rules the pool cannot pay for is judged by the server's default rules, and
  `push.recipient_rules.not_read` is logged. If the text of their ignore list names the sender, the event does not
  notify them. Later events read those that are missing, so a room of such members settles after some messages.
* A recipient whose padded member event is not read is known by the name in their profile.
* The recipient that goes first changes with each event, as for the unread counts.

### Positive Consequences

* A message to members who changed nothing parses none of their rows. That includes the count of unread messages for a
  pusher, which uses the same parsed rules and ignore list.

### Negative Consequences

* Members who keep changing large rows are judged by the default rules for some messages. They can be notified of
  something that they had muted.
* When others have spent the pool, a recipient with many keywords can miss a keyword in a long message, which then
  notifies as an ordinary one. `push.glob_budget.exhausted` is logged.
* The own shares still add up with the number of members: 2^16 steps for each is the most, for a message of 4 KiB.
* Up to 128 MiB of memory.
* Account data rows are never deleted now. Code that comes to delete them must call `rebuild_account_data_index`.
