# A full key lookup outside a recovery has the remote timeout for .well-known and again for the key

* Status: accepted
* Date: 2026-12-24

Technical Story: 22 December 2026 security audit. Corrects and refines
[ADR-0949](0949-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md).

## Context and Problem Statement

A recovery of missing history waits three seconds for a key. What it could not wait for is looked up outside it, from
`RecoveryKeyQueue`: with ten seconds first, and if those are not enough, once with much more. ADR-0949 gave that full
lookup one `security.federation.remote_timeout` (60 s) for all its steps, and `.well-known` a third of it. Before,
each step had `remote_timeout`. Two kinds of server need that much:

* One that delegates and is slow to serve `.well-known`. Without the answer it is looked for at its own name, where
  nobody has its key.
* One that drops the packets to port 443 and is slow to serve its key. All the time `.well-known` waits is lost.

No division of one `remote_timeout` serves both. Placed events of 10, measured with the default:

| Server | A third for `.well-known` | All but ten seconds |
|---|---|---|
| `.well-known` after 8 s, 25 s | 0, 0 | 10, 10 |
| Port 443 dropped, key after 11 s, 14 s, 25 s, 35 s | 10, 10, 8, 8 | 0, 0, 0, 0 |

## Considered Options

* `remote_timeout` for `.well-known`, and again for the key
* One `remote_timeout`, of which `.well-known` has a third, or all but ten seconds
* All but ten seconds for `.well-known`, and more time for the key only if that ran out

## Decision Outcome

Chosen option: `remote_timeout` for each, which is what any lookup outside a recovery has. `.well-known` always has
half of the time of a lookup from the queue. A recovery keeps its three seconds, two of them for `.well-known`.

* **The full lookup waits for `.well-known` exactly as long as other lookups do.** Whoever takes the place it leaves in
  the discovery cache would have found no other. With 50 s it left a place that a join used, although the join itself
  would have waited 60 s and found the right one. The member was then missing from the room.
* **No key at a place that was found without `.well-known` is not remembered as a failure**, also when that place came
  from the discovery cache and the answer came at once (`ServerDiscoveryResult::well_known_ran_out`). The brief lookup
  left such a place in the cache. The next one found no key there within milliseconds, and that was remembered as the
  word of the server, so the full lookup was refused.
* **A lookup from the queue does not take such a place from the cache** unless `.well-known` was waited for as long as
  it would wait itself (`DiscoveryCachePolicy::own_well_known_wait`). All other callers take ten seconds for enough.

### Positive Consequences

* A server that any other lookup finds is found from the queue as well.

### Negative Consequences

* A server that answers on neither port holds one of the two threads for full lookups for two `remote_timeout`s, and
  can delay a server stop by as much (119 s measured, 166 s before ADR-0949). The systemd and OpenRC services allow 300 s
  for a stop, so a `remote_timeout` above 150 s can exceed that. The BSD scripts set no limit.
* An honest server that needs a full lookup waits longer behind such servers. The turns of ADR-0949 still limit that to
  the lookups that run. Measured with an honest server that drops port 443 and needs 14 s for its key, all 10 events were
  placed, at worst after 948 s beside 8 hostile domains and 1,969 s beside 24. With one `remote_timeout` in all it was 464 s
  and 532 s, and before ADR-0949 only 4 and none of the 10 were placed.
* A hostile server that drops port 443 and never has the key can be asked again for the same key ID. That costs what
  new key IDs cost already, and the limits of ADR-0949 hold.

## Pros and Cons of the Options

### One remote timeout, divided

* Good, because a silent server holds a thread for half as long.
* Bad, because each division loses the events of one kind of server, as the table shows.

### More time for the key only if .well-known ran out

* Good, because a silent server holds a thread for 90 s and not 120 s.
* Bad, because the place it leaves in the cache was found with less patience than a join has.
* Bad, because it needs a rule of its own for a time that no other lookup has.
