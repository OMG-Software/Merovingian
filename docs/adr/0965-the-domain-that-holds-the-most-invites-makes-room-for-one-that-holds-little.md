# The domain that holds the most invites makes room for one that holds little

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

The stored invites of all other servers share 256 MiB
([ADR-0707](0707-remote-invites-are-bounded-in-bytes-per-sending-server-and-in-all.md)), and one server name may hold a
quarter of it. At the total, whoever came next was refused and the holders kept everything. Five names under one domain,
which cost nothing, so stopped the invites of every other server to every user, and stored invites never expire. The
user could not end one either while the inviter's server gave no answer to `make_leave`.

## Decision Drivers

* A server that holds little gets an invite stored, however much others hold.
* More names under one domain must not help an attacker.
* Nobody can push out others for ever by coming again.
* An invite that ends here must leave no row, and its user must be told.
* No new dependency (a public suffix list), and no walk of all invites under `runtime.mutex`.

## Considered Options

* The largest holder's oldest invites end, counted by registered domain
* A part of the total is kept for servers that hold little
* Invites expire

## Decision Outcome

Chosen option: the first, with the registered domain of
[ADR-0946](0946-only-destinations-that-answered-last-time-may-use-all-of-the-dispatch-queue.md)
(`core::destination_domain`) and the rule of
[ADR-0948](0948-a-destination-without-a-place-in-the-dispatch-queue-gets-one-from-whoever-holds-the-most.md).

* The servers of one domain hold at most 64 MiB between them (`max_remote_invite_bytes_per_domain`), as one server does.
  The share of one user's allowance (an eighth, ADR-0619) is one domain's too.
* When only the shared bytes are used up, `plan_remote_invite` takes from the domain that holds the most, there from the
  server that holds the most, its oldest invite. **It gives only while it holds more than the newcomer will.** So a
  holder past its share is still refused, two cannot push each other out in turn, and keeping a newcomer out takes as
  many registered domains as the total has places of the newcomer's size: about 26,000 for an invite of 10 kB.
* When the domain is full, only that domain gives, by the same rule between its servers.
* If not enough may be given, nothing is, and the answer is 403 as before. The limits of the invited user and of the
  sending server never make room.
* The invites that make room end in the transaction that stores the new one (`EndedInvites`), so none ends for an invite
  that is not stored.
* An invite that ends is a `leave` row, as one that is rejected without a leave event, so `/sync` reports the room under
  `rooms.leave`. If this server is in the room and the room's state says that the user is invited, by this invite or by
  another, only the stored copy goes: the user is still invited, and only an event could change that.
* An invite without a stored copy is shown and judged from the room's state: `/sync` and sliding sync take its stripped
  state from there, and withhold it when the user ignores the inviter. Rejecting it is an event in the room, also when
  the stored copy is of a second invite that the room does not have yet.
* "Oldest" is by the stream position of the invite, also after a restart: the database gives rows in no such order.
* The ledger keeps servers and domains in the order of what they hold, so a plan reads only invites that it may end.

A pending invite also ends without its server's help:

* A rejection ends the stored invite here when the inviter's server cannot be reached, fails, or does not take the leave.
  A leave event that was authored is kept ([ADR-0294](0294-the-leave-that-rejects-a-remote-invite-is-kept-as-an-outlier.md)).
* When that server answers with a template that is refused, the rejection is still 502, as F-13 has it, but the next one
  of the same invite does not ask again and ends it. A later invite to the room is asked about anew: its server may have
  recovered, and one that sends a new invite after each try gains no more than one that does so after each rejection.
* A server that is in the room composes the rejection itself. It does not ask the server in the room's ID.
* A deactivated account cannot be invited (404, as for an unknown user), and its pending invites end with it.

ADR-0619 rejected eviction because a remote server could push out a user's real invites by sending more. With this rule
it can only do so to a domain that holds more than it does itself.

### Negative Consequences

* While attackers with many domains fill the total, the largest honest domain loses invites, oldest first, once each of
  theirs holds as much. The user sees the invite end. With 256 MiB and an honest domain of 5 MiB that takes 51 domains.
* Servers under one domain (a host's customers, a dynamic DNS provider) share 64 MiB. A customer that holds as much as
  each of the attacker's names there is refused.
* The inviter's server does not learn of a rejection that ended here only, and may show the user as invited. Nor does it
  learn that an invite made room for another: the same invite sent again is answered 200 and stays ended
  ([ADR-0964](0964-an-invite-that-arrives-again-is-answered-as-the-first-time.md)).

## Pros and Cons of the Options

### A part of the total is kept for servers that hold little

* Good, because nobody's invite ends.
* Bad, because the kept part fills too: 64 domains with 1 MiB each hold 64 MiB for ever, as invites do not expire.

### Invites expire

* Bad, because the specification names no expiry (ADR-0707), and the total can be filled again within a minute.

## Links

* Amends [ADR-0619](0619-stored-invites-are-limited-per-local-user-and-per-origin.md) and
  [ADR-0707](0707-remote-invites-are-bounded-in-bytes-per-sending-server-and-in-all.md)
* Tests: `[adr-0965]` in `tests/unit/test_remote_invite_shares.cpp` and
  `tests/integration/test_remote_invite_shares_flow.cpp`
