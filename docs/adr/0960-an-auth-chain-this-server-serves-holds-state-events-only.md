# An auth chain this server serves holds state events only

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

`/event_auth` and the `auth_chain` of `/state` are not filtered by history visibility, because auth events are state
events and the receiver needs them whole (ADR-0282). The walk followed `auth_events` of any stored event, a rejected
one included. A server could send an event that names hidden messages in its `auth_events`. It was rejected and kept,
and `/event_auth` for it answered with the messages in full.

## Decision Outcome

* `/event_auth` for a rejected event is `404 M_NOT_FOUND`. What it names is only its sender's word.
* A served chain neither holds nor follows a rejected event, or one without a `state_key`, whatever names it.
  `append_auth_chain` is the one writer of events into a served chain, for `/event_auth` and `/state`.
* Outliers and soft-failed events stay in: they passed the check of their own auth events, and a chain without them is
  not complete.
* The first walk counts and sums without a parse, so a request that must wait for memory is refused before one
  (ADR-0935). The second, with the permit, reads each event's `state_key`.
* `/state_ids` answers with IDs, so it leaves out rejected events only.

Rejected: the visibility filter on chains. It redacts, and a redacted state event may lack what the receiver judges by.

Rejected: only refusing the rejected event. A row that an older version accepted could still name a message.

## Consequences

* A peer that asks for the chain of an event this server rejected learns no more than for an event it does not hold.

## Links

* Refines [ADR-0284](0284-an-auth-chain-longer-than-the-bound-is-refused.md)
* Tests: `[adr-0960]` in `tests/integration/test_pdu_ingestion_auth_checks_flow.cpp`
