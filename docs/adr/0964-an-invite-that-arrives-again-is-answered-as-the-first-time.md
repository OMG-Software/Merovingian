# An invite that arrives again is answered as the first time

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

The invite handler stores the event of an invite to a room this server does not hold. The store refuses an event it
already has, so the same request sent again got 500, always. A sender repeats an invite when the first answer was lost
or came after its own timeout, and takes a 500 for a passing fault. Since
[ADR-0945](0945-a-queued-invite-has-its-own-retry-state-and-never-holds-back-a-servers-transactions.md) a Merovingian
sender does not hold back other traffic for it, but it still tries 32 times, and other or older servers may wait.

## Decision Outcome

The handler asks what became of the invite's event before it asks the invite limits, and after every check that can
refuse the user (server, `m.invite_permission_config`, room state, ban).

* The event is stored and the user was invited by it, or has a later membership: 200 with the event signed again, which
  gives the same bytes. Nothing is written. An invite the user rejected so stays rejected.
* The event is stored as part of a room's history, but the user has neither a membership nor an invite: the invite is
  recorded without storing the event again.
* Another event has that ID: 400. The sender must not try again. This cannot happen today, and is kept as a second line
  of defence. Versions 1 and 2, where the sender chooses the ID, are not supported
  ([ADR-0076](0076-room-versions-1-and-2-are-not-supported.md)). In every other version the ID is the hash of the event,
  and both ways to the handler refuse one that is not (`handle_invite`, `handle_invite_ingest_request`).

The event that is signed again is the one of the request. The hash covers all that a signature covers, and the content
hash with it, so the same ID gives the same bytes. The stored copy need not be read for it.

Rejected: answering 200 for every stored event. An invite that was known only from a room's history would be reported
as delivered and never shown to the user.

Rejected: making the store accept the duplicate. The projection would then turn a rejected invite into a pending one.

### Negative Consequences

* A user who rejected an invite without a leave event, because the inviter's server gave none, and then forgot the room
  has no record of it. The same invite can then appear again, as a new one from that server could.

* An invite that ended here to make room for another ([ADR-0965](0965-the-domain-that-holds-the-most-invites-makes-room-for-one-that-holds-little.md))
  and then arrives again is answered 200 too, and stays ended. Its row is the same as that of an invite the user
  rejected without a leave event, so to store it again would bring rejected invites back. The inviter can send a new one.

## Links

* Refines [ADR-0285](0285-a-pdu-already-stored-is-answered-as-handled.md)
* Tests: `[adr-0964]` in `tests/integration/test_repeated_invite_flow.cpp`; the sender's half is
  `tests/unit/test_dispatch_invites.cpp`; that an ID stands for one event is in
  `tests/conformance/test_federation_membership_receipt_conformance.cpp` (a direct request) and
  `tests/integration/test_worker_relay_signature_flow.cpp` (a worker's)
