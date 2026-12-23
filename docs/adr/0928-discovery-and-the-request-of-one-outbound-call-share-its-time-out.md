# Discovery and the request of one outbound call share its time-out

* Status: accepted
* Date: 2026-12-22

Technical Story: 22 December 2026 security audit, follow-up to finding M-12

## Context and Problem Statement

`perform_outbound_call` resolves the destination (`.well-known`, SRV, addresses) and then sends one request. A call without a
deadline of its caller gave each of the two the full `timeout_seconds`, so it could take twice the limit its caller had
chosen: a PDU recovery twice `backfill.timeout`, a `make_leave` or a `send_leave` twice `remote_timeout`. A call with a
deadline and a time-out of 0 sent a request with a total time-out of 0, which libcurl reads as no limit.

## Considered Options

* Give every call a deadline: the caller's, or else `timeout_seconds` from its start
* Change each caller to pass `BoundedOutboundLimits`
* Halve the time-out between the two steps

## Decision Outcome

Chosen option: a deadline for every call, made in `perform_outbound_call`, because no caller can then forget it. The request
gets the smaller of `timeout_seconds` and what is left. A caller that sets a deadline and no time-out is limited by the
deadline. Only a call with neither keeps the defaults of `OutboundCall`.

Discovery gets half of that, but at least one second. A call without any limit gives it `dispatch_discovery_timeout_seconds`
(10 s, ADR-0354). A server whose web host drops packets on port 443 but which answers on 8448 is a working server: the well-known
fetch must end while there is time left to ask it. With the whole time-out for discovery such a server was never sent a
request.

A fixed upper limit besides the half was rejected. Discovery runs with `runtime.mutex` released, and what a caller holds
meanwhile (a request thread, an outbound slot, the claim on a membership exchange, the place of a PDU recovery) it holds for the
whole call, whose end does not depend on how the time is divided. A limit of 10 s would only lose delegated servers whose
well-known answer takes longer, in calls that have the time.

A new outbound call passes a `timeout_seconds` or a deadline that covers discovery, and does not add time for it.

### Negative Consequences

* A well-known answer that takes longer than discovery's share counts as no answer, so a delegated server is then looked for
  at its own name. An answer after 6 s in a call of 10 s is lost, and one after 1.2 s in a call of 3 s, where the share is one
  second; both were heard when discovery had the whole time. Waiting for them would mean to leave a server whose well-known host
  never answers without a request, and the two cannot be told apart while discovery waits.
* A `make_join` candidate whose well-known host never answers keeps its worker for half of the race before it is asked on 8448.
  If as many such candidates as `join_parallelism` come first, the next one may be asked late or not at all.
* A request to a server whose discovery is slow has less time than before. The discovery cache makes that the first call
  only.
* The system resolver takes no time-out. A DNS lookup that hangs can still go past the deadline by the resolver's own
  limit; the request after it is then not sent.
