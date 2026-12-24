# A destination without a place in the dispatch queue gets one from whoever holds the most

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit, `resource-exhaustion.send-to-device.unbounded-remote-destinations`, second review

## Context and Problem Statement

[ADR-0946](0946-only-destinations-that-answered-last-time-may-use-all-of-the-dispatch-queue.md) bounds what the
destinations that are not proven, and those of one domain, may hold of the outbound queue. A bound alone refuses whoever
comes last. An attacker who fills a share first so keeps the others out: a server under a host's or a dynamic DNS
provider's domain, where anybody can have names, and a new server when 200 domains hold the share. Who gives up a place
for a destination that has none?

## Decision Drivers

* A destination without a place gets one while somebody holds more than it asks for.
* Nobody can push out others for ever by coming with new names or new domains.
* What was accepted for a server that answers stays accepted.
* A domain pays for its own names, not the others.
* The queue is walked once for a batch, under the worker's mutex and `runtime.mutex`.

## Considered Options

* The largest holder gives its newest, in the destination's own domain first
* Refuse, as before
* The names that failed give way, and nobody else
* A list of public suffixes or of known hosts, whose names count as domains of their own

## Decision Outcome

Chosen option: the first. It applies only to a destination that holds no slot. `make_room_locked` frees one transaction
after the other until the destination fits, so a batch takes what its newcomers need and no more.

* **Within its domain a newcomer takes as many slots as it needs, and then the bound of the domain does not refuse it**,
  because the domain does not grow. The bound is what is free of the share, and each slot given up raises it by one, so
  a domain far above its bound would have to give about half of what it holds to come below it. A first version did
  that: one invented name under the domain of a failing server deleted 129 of its 256 transactions, room keys included.
* **A name that never answered takes only from names of its domain that never answered.** Anybody can invent names under
  the domain of any server, without the owner's help, and each would take one more transaction of a server that is down.
  Without this rule one request with 128 names took 128.

* **A `/send` accepted for a proven destination is never given to another destination.** Anybody can invent names under
  a server's domain, also under one with a single server, so a rule that let the domain's proven transactions go deleted
  76 to 114 of 150 transactions of a server that answers for 300 invented names, none of which was accepted. An invite
  is not covered: it counts as not proven, whoever it goes to (ADR-0945).
* When a domain is at its bound, only that domain gives: first a transaction to a name that never answered and has
  failed, then one that is not proven.
* When the queue or the share of the unproven is full, a transaction to a name that never answered and has failed gives
  way, of any domain. If there is none, a proven destination takes from the largest holder among the unproven.
* If there is none and the destination is not proven, but its domain holds nothing, the largest domain gives, one that
  answered before included: else a few failing servers could keep every new one out. **The
  invariant: it gives only while it holds more slots than the newcomer will take.** So no domain loses its only slot,
  the share does not grow, and two domains cannot push each other out in turn. It comes from the larger of the two
  groups of ADR-0946, names that answered before and names that never did, so that the smaller keeps its part.
* Else the destination's own domain gives, as above.
* "The largest holder" is always: the larger group, its largest domain, the largest destination there, its newest
  transaction. What is in flight counts as held but cannot be given. Of destinations that hold the same, first one that
  is not proven gives, then the one that answered longest ago. Of domains that hold the same, the one whose transaction
  has waited longest gives.
* If all that may be given is not enough, nothing is: nobody loses a place for a newcomer that gets none.
* `DispatchEvictionPlan` reads the queue once for a batch, and counts what the batch itself is given: else the larger
  group would give beyond the half that is its part, because the new names of the batch were not seen. If the database refuses to delete the rows, the queue keeps
  them, and the newcomers that were to get their places are refused.

ADR-0621 rejected eviction because of its cost under `runtime.mutex`. With one walk for a batch that reason is gone.

### Positive Consequences

* Names of 200 domains hold 252 slots of a share of 256: 52 servers of other domains get a place one after the other,
  and the 53rd is refused, when each domain has one. Before, all were refused.
* A server in a flooded domain gets a place as soon as one there is held for a name that does not answer. Before, it was
  refused for hours.

### Negative Consequences

* While names that answered before hold all a domain has, a server there that never answered is refused, until one of
  them leaves the queue, at the latest after `max_failing_transaction_age_ms`. This concerns the customers of a host
  under one domain, and the addresses of one network. The caller is told of a refusal, but not of a deletion, and nothing
  brings a deleted to-device message back.
* Names in a shared domain that did answer once can still take the places of a failing server there, one for each name.
  That needs an attacker with a server in the same domain; names under a domain of one's own cannot be used so.
* An accepted transaction can be dropped before its first try, also that of an honest server never contacted before:
  until it has answered, nothing tells it from the attacker's names in the same domain, and its place is a draw. The
  numbers are in ADR-0946.
* While names that answer hold all places a domain or the queue has, a server without a place is refused, also a proven
  one, until one of them fails. With 200 domains whose names answer now and then, a proven server was refused 61 of 720
  times (59 in the reviewer's run, 6 with the rule that let proven transactions go), and its first delivery came after
  48 min. This is the price of the first rule: a refused transaction is reported to the caller, a deleted one is lost
  silently.
* An attacker with as many domains as the share has slots, 2048 by default, still keeps a new server out until his names
  have failed.
* The deletion and the new rows are two commits. If the second fails, what made room is lost and the newcomer is
  refused.
* A new transaction of more than 32 KiB asks for more than one slot, so it finds a domain that gives less often.

## Pros and Cons of the Options

### The names that failed give way, and nobody else

* Bad, because names that answer now and then never fail for the queue, and names that stall for 40 s fail slowly.

### A list of public suffixes or of known hosts

* Good, because the customers of a host would no longer share.
* Bad, because the list is a dependency that has to be kept up to date, and each name under such a suffix is free, so an
  attacker gets as many domains as he wants.

## Links

* Refines [ADR-0946](0946-only-destinations-that-answered-last-time-may-use-all-of-the-dispatch-queue.md) and
  [ADR-0621](0621-failing-destinations-share-half-the-dispatch-queue-and-their-transactions-age-out.md)
