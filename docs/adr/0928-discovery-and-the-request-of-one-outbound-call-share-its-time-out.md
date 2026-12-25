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

A server that was found although its well-known request ran out of time is kept in the discovery cache with the seconds
that request had (`CachedServerDiscovery::discover_until`). The entry serves a call that would give the request no more
than that, where more than `dispatch_discovery_timeout_seconds` counts as those 10 s. A call that has more asks again,
and its result replaces the entry. Of two lookups at once the one that waited longer, or needed no wait, is kept. A
failure that can be due to the lack of time is not kept, and a remembered failure gives way to a server that was found.

An answer proves the place. When a request to such a destination gets a JSON object with a 2xx status over a TLS
connection whose certificate was verified, whoever answers there holds the server's name and speaks for it, whatever its
well-known file would have said. The entry then serves every call (`CachedServerDiscovery::confirm`), for no longer than
before. The body is not parsed for this; it has to begin with `{`, as every answer to `make_join`, `send_join` and
`/state_ids` does, so the page of a web server that has one for every path proves nothing. Only an answer over main's
own client counts: what the federation worker reports is no proof that the server said it
([ADR-0349](0349-an-outbound-answer-main-does-not-verify-comes-over-mains-own-connection.md)). So a `make_join` that had
little time spares `send_join` and the lookup of the server's key a second wait. A limit of 10 s for the discovery of
`send_join` would do so too, but would lose a delegated server that answers slowly.

Two simpler rules were rejected. Kept for everybody, a hurried result sends every call, event delivery included, to the
wrong place for the lifetime of the entry when the server delegates and only answers slowly. Not kept at all, a server
that drops packets on port 443 costs each request of a PDU recovery half of the time that is left: a gap closed by
`/state_ids` with four missing events was not filled within 22 minutes. With this rule it takes 3 s, as one with twelve
missing parents does.

A new outbound call passes a `timeout_seconds` or a deadline that covers discovery, and does not add time for it.

### Negative Consequences

* A well-known answer that takes longer than discovery's share counts as no answer, so a delegated server is then looked for
  at its own name. An answer after 6 s in a call of 10 s is lost, and one after 1.2 s in a call of 3 s, where the share is one
  second; both were heard when discovery had the whole time. Waiting for them would mean to leave a server whose well-known host
  never answers without a request, and the two cannot be told apart while discovery waits.
* A `make_join` candidate whose well-known host never answers keeps its worker for half of the race before it is asked on 8448.
  If as many such candidates as `join_parallelism` come first, the next one may be asked late or not at all.
* A request to a server whose discovery is slow has less time than before. The discovery cache makes that the first call
  only, if that call gave the well-known request as many seconds as the next one would, or 10, or was answered over
  main's own connection. The fetches of a PDU recovery that go through the worker (`/get_missing_events`, `/event`,
  `/event_auth`) confirm nothing. A recovery that begins with 20 s or more waits long enough to serve all; after one
  that began with less, the next one may wait once more.
* A host that answers federation requests on the federation port with 200 and a JSON object, delegates elsewhere and has
  a slow well-known file passes as proof. Its entry is then wrong for every call, event delivery included, until it
  expires, 60 s after its discovery began.
* The system resolver takes no time-out. A DNS lookup that hangs can still go past the deadline by the resolver's own
  limit; the request after it is then not sent.
