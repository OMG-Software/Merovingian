# Only destinations that answered last time may use all of the dispatch queue

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit, `resource-exhaustion.send-to-device.unbounded-remote-destinations`

## Context and Problem Statement

[ADR-0621](0621-failing-destinations-share-half-the-dispatch-queue-and-their-transactions-age-out.md) keeps half of the
outbound queue from destinations that are failing. A name nobody had tried yet counted as live. Requests can name
thousands of invented servers, and their transactions took all 4096 slots and, at up to 40 s for each attempt, every
delivery thread. ADR-0621 expected this to last for one attempt each; with 4 threads that is hours.

Shares alone do not end it. With a strict order of the classes and the oldest first in each, 27 names that stall keep
one of them always due, and everybody after them waits for as long as the attacker likes. A name also becomes "live"
with one quick answer, and one wildcard DNS record gives any number of names.

## Decision Drivers

* No class of transactions and no destination may wait without a limit that the attacker can move at will.
* What an attacker has without cost (names, one quick answer) must not buy queue slots or turns.
* Ordinary load must not become slower: hundreds of servers, a few of them dead.
* One request at a time for each destination, and its transactions in order (ADR-0354).

## Considered Options

* Shares and turns by registered domain, and turns for every class
* The same turns without domains: the oldest and the most recently successful destination in turn
* Shares only, with a strict order of the classes
* A shorter time limit for an attempt while others wait
* A limit on what one request may add
* The public suffix list, to find the registered domain

## Decision Outcome

Chosen option: the first. A destination is *proven* when it has answered before and its last attempt did not fail. Its
*domain* is the registered domain of its name (`destination_domain`): one wildcard record has one domain, however many
names. Bare IP addresses count by network, /24 for IPv4 and /48 for IPv6: an invented address is as free as an invented
name, but real servers have addresses too.

The registered domain is the last two labels of the name, or three under a suffix in the table `registry_suffixes`.
It has exact pairs such as `co.uk`, and only those certain to be given out by the country's registry. The label alone
does not tell: `gob` is such a level in Mexico, but `gob.li` can be somebody's registration, whose owner would have a
domain for each name. Under a suffix that is not in the table all owners share one domain. That is the safe side: they
wait for each other while others fill the queue, but nobody gets more than one part.

**The queue**

* Destinations that are not proven, and all invites (ADR-0945), hold at most `effective_max_pending_failing` slots
  between them. The rule is the same at `enqueue_batch`, at replay and at promotion from the replay list.
* A domain may hold as many slots as are still free, of the queue and of that share: one domain gets at most half, two a
  third each. Its minimum is an eighth of one destination's share (32 slots by default, never below 16).
* The exception of ADR-0621 for a destination past its backoff is narrower: it must have answered before and have no
  `/send` queued. Otherwise its queued transaction is the try it is due.
* When the share is exceeded it is divided first between the destinations that have answered before and those that never
  have, then among the domains, then among the destinations of each; the newest transactions go.
* A destination that holds no place can get one from another:
  [ADR-0948](0948-a-destination-without-a-place-in-the-dispatch-queue-gets-one-from-whoever-holds-the-most.md).
* A new `/send` does not pass an older one of its destination that still waits on the replay list. It gives its place to
  the oldest one and waits in its stead, so that no more transactions wait than before.
* A destination's `/send` transactions and its invites are each counted against its own share (ADR-0177).

**The turns**

* The classes go in the order proven, answered before, never tried, never answered, slow (ADR-0720). A class that has
  waited 60 s for a turn goes first, the longest wait before the others.
* In a class the domain that has waited longest goes first. Once a transaction of the class has waited 60 s, it takes
  turns with the destination that answered most recently (for names that never answered: the newest transaction).
* With 4 or more delivery threads, a quarter of them is kept for proven destinations. While proven destinations wait,
  the other classes get their turns on a quarter of the threads, and at least one.

### Measured

A simulation of the worker with its default limits (4 threads, 4096 slots) and attempts that stall for 40 s. Waits are
from `enqueue` to delivery, "before" is the first version of this decision, with shares only.

| Case | 1.1.3 | Before | Now |
|---|---|---|---|
| 4096 names that answered once; a proven server, one transaction a minute for 8 h | never | never | median 20 s, longest 40 s, 1 of 480 refused |
| 27 names that answered before; a new server | 32 min, then up to 77 min | never in 12 h | up to 80 s |
| 2100 invented names every 6 h; a new server, one transaction every 10 min | 31 h | 10.5 h | the second transaction, at 10 min |
| 475 servers that answer and 25 dead ones, one event a minute: median / 95 % / longest | 30 / 960 / 1542 s | 18 / 33 / 121 to 151 s | 18 / 33 / 152 to 190 s |

### Positive Consequences

* Requests to servers that never answer cannot fill the queue, however many a user sends: after sixteen with 256
  invented servers each they hold at most 2048 of the 4096 slots, or 64 MiB of bodies (ADR-0947). The other half stays
  for the servers that answer, and a new server gets a place and its turn after at most 8 attempts. The unit case
  "Sixteen requests to servers that never answer leave the queue to the others" proves it.

### Negative Consequences

* The remaining worst case needs many registered domains. The names of each answer and stall in turn, 256 more
  transactions come every 10 s for 12 h, and a proven server and a new one get one transaction a minute and one every 10
  minutes:

  | Domains | Proven server: median / longest wait | New server |
  |---|---|---|
  | 1 | 20 s / 40 s | none refused, longest wait 160 s |
  | 20 | 20 s / 320 s | none refused, longest wait 160 s |
  | 200 | 21 s / 48 min, 61 of 720 refused | first delivery after 23 min, 22 of 95 refused, 3 not delivered |

  With shares only, 83 % of the proven server's transactions were refused and the others waited 2.2 h (median); the new
  server got nothing in 12 h. In 1.1.3 all but 3 and 4 were refused. Neither depended on the number of domains.

  In general a proven server's turn comes after at most two attempts for each domain that waits, so the wait grows with
  the number of domains an attacker pays for, not with the number of names.
* A server that shares its domain with the attacker's names shares their turns and their part of the queue. This
  concerns a host that gives each customer a name under its own domain, and addresses of one network, while others wait.
  In six runs with random arrivals names under one domain fill its part for an hour before the server gets its first
  transaction, then one about every 10 minutes for 11 h. In the run with regular arrivals both start together, for 12 h.
  The times count from the server's first transaction:

  | Server | Arrivals | Refused | First delivery after | Accepted, but pushed out |
  |---|---|---|---|---|
  | answered before; the names stall | random | 3 to 7 of 63 to 66 | 1 to 40 min | 0 |
  | answered before; the names answer now and then | random | 3 to 8 of 63 to 66 | 1 to 40 min | 0 |
  | never contacted | random | 0 of 63 to 66 | 1 to 155 min | 0 to 15 |
  | answered before; the names stall | regular | 1 of 72 | 11 min | 0 |
  | answered before; the names answer now and then | regular | 4 of 72 | 46 min | 0 |
  | never contacted | regular | 0 of 72 | 12 min | 1 |

  An address in the attacker's network gives the same numbers as a name in his domain. While a rule of
  [ADR-0948](0948-a-destination-without-a-place-in-the-dispatch-queue-gets-one-from-whoever-holds-the-most.md) let proven
  transactions go, the first delivery to a server that had answered before came after up to 184 min with random
  arrivals, with 17 accepted transactions lost before it. The review measured it independently, counted from the start
  of the attack: 244 min with random and 571 with regular arrivals before the correction, 100 at worst after it. The
  hour before the server's first transaction is in its random figures, so they are the 184 and 40 min above.

  Until the first delivery nothing tells a server never contacted from the attacker's names, so its place is a draw.
  After it a server waits about 40 s at most, or 147 s when the names answer now and then, but in one run 319 s. Without
  ADR-0948 it was refused 41 to 51 times and got its first delivery after 5.5 to 6 h.

  Measured before ADR-0948 got its rule that a name that never answered takes only from names that never answered. So
  the rows "never contacted" hold for an attacker's names that never answered either; against names that answered once
  and then fail, such a server is refused while they hold all the domain has.
* Ordinary load: the slowest 0.1 % of the deliveries, in the minutes after many servers die at once, wait up to about a
  quarter longer than with shares only. There are two causes. A class that has waited 60 s goes first, so the retries of
  the failing servers take a thread from those that answer. And in a class that has waited 60 s every second turn goes
  to the most recent, so some of the oldest wait one turn more. Both are what ends the starvation, so this is accepted.
* Owners of names under a suffix that is not in the table, such as `com.es`, share one part with each other.
* The first transaction to a server never contacted before can be refused, pushed out, or dropped once it has failed,
  while others use up the share. The server recovers missed events as in ADR-0177. A to-device message has no such way
  back: its client tries again when it is refused, but one that was accepted and then removed is lost silently.
* With fewer than 4 delivery threads there is no kept thread, and a turn can take one stalled attempt longer.
* Choosing the next transaction reads the whole queue each time, under the worker's mutex.

## Pros and Cons of the Options

### The same turns without domains

* Good, because it needs no notion of a domain.
* Bad, because a name that answers quickly once is the most recently successful, and can then stall. Names that do this
  in turn always go before a server that answers once a minute, and the oldest-first half of the turns waits for all of
  them.

### A shorter time limit for an attempt while others wait

* Bad, because it gains a factor of two at most (discovery has its own 10 s), and it fails honest servers that need
  longer than usual at the very moment the server is under load.

### The public suffix list

* Good, because it knows every suffix, so owners under a rare one would not share.
* Bad, because it is a dependency that must be updated all the time, which is the owner's decision. An old copy errs in
  both directions.
* Bad, because it also has the domains of hosts whose customers get names for nothing, so an attacker would get a domain
  for each.

### A limit on what one request may add

* Needed as well, but an attacker can send many requests.

## Links

* Refined by
  [ADR-0948](0948-a-destination-without-a-place-in-the-dispatch-queue-gets-one-from-whoever-holds-the-most.md)
* Refines [ADR-0621](0621-failing-destinations-share-half-the-dispatch-queue-and-their-transactions-age-out.md) and
  [ADR-0720](0720-destinations-that-deliver-slowly-hold-a-bounded-share-of-the-outbound-queue-and-go-after-the-others.md)
