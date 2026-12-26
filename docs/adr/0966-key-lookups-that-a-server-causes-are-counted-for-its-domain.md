# Key lookups that a server causes are counted for its domain

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

Main verifies again what a federation worker relays, and verifies the events of a history it fetches. When it lacks the
signer's key, it looks the key up, with an empty source, because no address is known there
([ADR-0134](0134-share-key-admission-with-main-worker-relay-verification.md),
[ADR-0135](0135-preserve-key-admission-denial-through-backfill-recovery.md)). So one bucket of
`security.federation.key_resolution_per_ip_rate` (30 in 60 s) served every server. One server that delivered events with
invented key IDs used it up in each window. Every transaction, join and invite of any other server that needed an
unknown key was then refused with 503, again on each repetition.

[ADR-0949](0949-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md) divided the bucket between
domains for recoveries only, and only while two of them ask.

## Decision Drivers

* What one server causes must not use up what another needs.
* Names under one domain are free, so a server name alone is no key.
* A worker is not trusted to say who caused a lookup.
* The total of these lookups stays bounded, whatever the number of domains.
* The recovery rule of ADR-0949 was measured with one total for recoveries, and stays as it is.

## Considered Options

* A larger total, of which each domain gets a quarter of what is left (chosen)
* A bucket for each domain
* The half rule of ADR-0949 for relayed events too
* The client address of the verified request as the source

## Decision Outcome

Chosen option: the first.

* **Who caused it.** `resolve_verification_key_caused_by` takes the server that caused the lookup. For a relayed frame
  that is `verified_relay_origin`: the origin of the request that main itself verified and that this worker channel is
  serving, found by the frame's `parent_request_id`. The `origin` a frame claims is used only when it is that one, and a
  frame without such a request is refused
  ([ADR-0991](0991-main-does-nothing-for-a-relayed-event-without-a-live-verified-request-of-its-origin.md)). For a
  fetched event it is the server that gave it.
* **What it is counted under.** The registered domain (`RecoveryKeyServers::domain_of`); all IP addresses together are
  one.
* **How much.** One domain has at most the budget of one source, as before. All such lookups together have eight times
  that, and a domain is refused once it holds a quarter of what is left. So the first domain gets 30 and the later ones
  less each, and whoever comes next finds something.
* **Recoveries** keep a total of their own, the size of one budget, with the rule of ADR-0949. Relayed events and
  recoveries no longer take from each other.
* **Slots.** The lookups that servers cause hold at most half of `key_resolution_max_in_flight`, and one domain a quarter
  of what is left of that half. Otherwise a few slow key servers would hold them all.
* **A refused lookup is made later.** Its name goes to `RecoveryKeyQueue`, under the domain that caused it. The queue
  takes turns between those domains and has its own bounds (ADR-0949). So the event is accepted when its sender repeats
  it, even while the budget is used up. A lookup without a named server is not queued.

For the lookups that servers cause and for the queue, main can so make 300 network lookups in 60 s with the default,
where it was 60: 240 for relayed events and 30 for recoveries, which shared 30 before, and 30 for the queue, which has a
source of its own, as before. That is not a limit on all of main's lookups. Those for a client's address and for a join
are counted apart, as they were. The limit of one source is not raised, and a worker's own budget, which faces
unauthenticated requests, is unchanged.

### Positive Consequences

* One domain, with any number of names, cannot make main refuse another server's events.

### Negative Consequences

* About two dozen registered domains together can use up the total in each window. New lookups of others are then refused
  and wait for their turn in the queue.
* Under a suffix that `core::destination_domain` does not know, and for all servers named by an address, one server can
  use up the part of its neighbours.
* The queue holds one entry for each server name. A name that an attacker had queued first waits for the attacker's turn.
* A worker's own budget and slots are still shared by whoever asks from one address.

## Pros and Cons of the Options

### A bucket for each domain

* Bad, because N domains cause N times the lookups.

### The half rule of ADR-0949 for relayed events too

* Good, because the total for relayed events and recoveries stays 30.
* Bad, because two domains then use up everything for all others.

### The client address of the verified request as the source

* Bad, because an IPv6 network holds many addresses, and behind a proxy that hides them everyone has the same one.
  Main has authenticated the server name at this point, which costs more to change.

## Links

* Amends [ADR-0134](0134-share-key-admission-with-main-worker-relay-verification.md) and
  [ADR-0135](0135-preserve-key-admission-denial-through-backfill-recovery.md): the bucket is no longer shared evenly
* Refines [ADR-0030](0030-key-the-pre-auth-key-resolution-budget-on-source-address.md) and
  [ADR-0949](0949-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md)
* Tests: `[adr-0966]` in `tests/unit/test_key_lookup_shares.cpp` and
  `tests/integration/test_worker_relay_signature_flow.cpp`; `[fed10-worker-http]` in
  `tests/integration/test_federation_worker_flow.cpp`
