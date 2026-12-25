# A queued invite has its own retry state and never holds back a server's transactions

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit, `federation.outbound-queue.failing-invite-holds-back-all-traffic-to-one-server`

## Context and Problem Statement

The outbound queue holds two kinds of request: `PUT /send/{txnId}` and the `PUT /invite` that
[ADR-0293](0293-offer-a-remote-invite-to-the-invitees-server-before-storing-it.md) falls back to. The
worker treated both alike. An invite the other server kept refusing was retried up to 32 times, only a destination's
oldest transaction could go (ADR-0354), and each failure opened the destination's circuit. One invite, which any local
user can send, so held back every message, ban and receipt for that server for about 2.2 hours.

## Decision Drivers

* A server that takes `/send` must not wait long for an invite it does not take.
* Invites to servers that do not answer must not take more than the share of ADR-0621.
* An invite must never be delivered after the event that withdrew it: the invitee would see an invite that is no longer
  true.
* One request at a time for each destination (ADR-0354, and the spec's rule for `/send`).

## Considered Options

* Let transactions pass a waiting invite, and drop an invite when a transaction withdraws it
* A second lane for invites, with its own request in flight
* Keep the order, and give up on an invite after a few tries
* Ask the runtime before each try whether the invite is still wanted

## Decision Outcome

Chosen option: the first. It meets all four drivers with one queue.

* A 4xx other than 408 and 429 ends an invite at once, as it ends the direct offer (ADR-0293).
* An invite that fails otherwise waits by its own backoff. Its failures do not touch the destination's failure count or
  circuit. A quick success does count as an answer of the destination.
* A `/send` does not wait for an invite that is in backoff. An invite waits for every older `/send`.
* One request is in flight for each destination, whichever kind it is.
* Before a `/send` goes, the older queued invites for the same room and user as one of its `m.room.member` events with a
  membership other than `invite` are deleted, the database row first. If the database refuses, the `/send` waits 2 s and
  the deletion is tried again. As nothing else is in flight to that destination, a withdrawn invite cannot be delivered
  after its withdrawal, also not after a restart.
* The order is that of the stamp `enqueue_batch` gives (`origin_server_ts`), which now always increases. The queue is
  kept in this order when a transaction is retried, replayed or gets its place later, because a database gives the rows
  back in another one.
* An invite also leaves the queue when its withdrawal does without being delivered: refused at `enqueue_batch`, not
  stored, cut to a share, pushed out, or too old. An invite whose retry state or deletion the database refuses stays
  queued, so that its withdrawal still finds it.
* The transactions of one batch carry one event, and its sender can hold `runtime.mutex`. So an entry takes over what
  was read of the one before it when both are a `/send` with an equal body (2026-12-24).
* A body is read once in its life in the queue and not under the worker's mutex: `make_dispatch_queue_entry` keeps with
  the transaction the memberships that an invite asks for and that a `/send` ends. Each destination's record lists its
  waiting invites by room and user, so a withdrawal looks them up. One call that drops transactions walks the queue once
  for all of them. To read the bodies again each time took 15 s under the mutex for 255 transactions and 256 invites of
  27 KB, and `runtime.mutex` waits for it.
* Every invite counts against the share of the destinations that are not proven
  ([ADR-0946](0946-only-destinations-that-answered-last-time-may-use-all-of-the-dispatch-queue.md)), and invites leave
  after 24 hours like the transactions of a failing destination.

### Negative Consequences

* A `/send` can still wait for one attempt of an invite, up to about 40 s for each of the invite's backoff periods.
* An invite in backoff delays the later invites to the same server.
* An invite that is outdated by an event from the invitee's own server is still retried, as before. So is one whose
  withdrawal is refused or cut while an attempt of the invite is running.
* Only the PDUs of a `/send` are read for withdrawals. The body of every `/send` is now parsed once when it is queued or
  replayed, also when no invite waits.

## Pros and Cons of the Options

### A second lane for invites

* Bad, because two requests to one destination could run at the same time, so an invite could arrive after its
  withdrawal, and one slow server could hold two threads.
* Bad, because a failed invite that counts for no share lets invites to dead servers fill the queue.

### Keep the order, and give up after a few tries

* Bad, because the server's transactions still wait for the length of those tries, and an invite to a server that is
  down for a minute is lost.

### Ask the runtime before each try

* Bad, because the answer needs `runtime.mutex`, which is taken before the worker's own mutex elsewhere and is held
  while the worker is joined: a deadlock.

## Links

* Refines [ADR-0354](0354-federation-delivery-gives-each-destination-at-most-one-thread.md) and
  [ADR-0293](0293-offer-a-remote-invite-to-the-invitees-server-before-storing-it.md)
