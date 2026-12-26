# Main does nothing for a relayed event without a live verified request of its origin

* Status: accepted
* Date: 2026-12-26

## Context and Problem Statement

A federation worker relays the events it receives to main (`pdu_ingest`, `membership_ingest`, `invite_ingest`). Main
checks the event's signature again ([ADR-0071](0071-main-re-verifies-pdus-relayed-by-the-federation-worker.md)), and judges an administrator's
policy rule and the room's server ACL for the frame's `origin`
([ADR-0358](0358-main-applies-the-admin-federation-policy-to-every-verified-request.md),
[ADR-0359](0359-main-judges-relayed-events-against-its-own-server-acl.md)). Only the worker says what that `origin` is.
Since [ADR-0966](0966-key-lookups-that-a-server-causes-are-counted-for-its-domain.md) main knows whether it verified a
request of that server, but it used the answer to count key lookups only. A worker that was taken over could name an
allowed server as the origin of an event that a denied one sent.

## Decision Outcome

* The handlers that `WorkerPool` calls ask `verified_relay_origin` first. Without a request that main verified for that
  origin, and that is still open on the channel the frame came over, they do nothing: no key lookup, no write. The EDU,
  key claim and query relays do the same already
  ([ADR-0395](0395-bind-worker-edu-relays-to-the-edus-of-the-verified-body-by-digest.md),
  [ADR-0595](0595-bind-worker-key-claim-and-query-relays-to-the-verified-request-by-digest.md)).
* The answer is one the sender tries again after: `main_overloaded` for an event of a transaction, 503 for a membership
  or an invite. An honest worker gets there too, when its request has run out of time while it was served. A refusal
  for good would lose the event.
* The overloads that take the verified origin as text are a seam for tests of what comes after this check. Production
  code calls only the ones that take the channel.

Rejected: an answer of 403, as for an origin that a rule denies. The event may be genuine, and its sender would not send
it again.

Rejected: one permit for each event, as an EDU has. An event carries a signature, which main checks, so what a worker
could add is only an event that is genuine, said to come from a server that is asking at that moment.

## Links

* Amends [ADR-0966](0966-key-lookups-that-a-server-causes-are-counted-for-its-domain.md): no relayed event is without a
  name any more
* Tests: `[adr-0991]` in `tests/integration/test_worker_relay_signature_flow.cpp`
