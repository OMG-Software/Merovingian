# Text in a client request target is UTF-8, and sync leaves out what it cannot serialise

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit, `PUT /sendToDevice/%FF/{txnId}` made every later sync of the recipient an empty body

## Context and Problem Statement

A handler percent-decodes a path component and stores it: an event type, a state key, a tag, a to-device type. The decoded
bytes can be anything but NUL, which the dispatcher refuses. The canonical serialiser refuses text that is not UTF-8, and
`json_serialize` answers that with an empty string. So one user could store a to-device type of the byte 0xFF for another, and
every `GET /sync` of that device was `200` with an empty body: it had no `next_batch`, so the message was never acknowledged and
the device got nothing more. Where is such text refused, and what does sync do with a row that is stored already?

## Considered Options

* One check of the whole target in `dispatch_client_server_request`, beside the NUL check
* A check in each handler
* Replace the bad bytes with U+FFFD when decoding
* Leave the request alone and make only the serialiser's callers robust

## Decision Outcome

Chosen option: "One check of the whole target in the dispatcher", and sync is made robust as well, for rows that are stored.

* `undecodable_target_reason` refuses, with `400 M_INVALID_PARAM` and before any handler runs, a path that does not decode to
  UTF-8. Every client, media and admin request goes through it, and `FederationProxy::handle` makes the same check of a
  federation path before it shards, answers or forwards the request. `/`, `&` and `=` are ASCII, so judging the whole path or
  query judges each component.
* The query is held to the same rule for paths under `/_matrix/`. The server's own pages under `/_merovingian/` are not: they
  read their parameters strictly and answer with a page, not a JSON error. A NUL in a query is still allowed, as before.
* The dispatcher rewrites some requests (`/join/{roomIdOrAlias}`, `/send`, `/state`, `/redact`, and the two events `/upgrade`
  sends to the old room) into a target the local router decodes again. The room ID is percent-encoded there, so `%25FF`
  cannot become the byte 0xFF, or name another room, at the second decoding.
* `GET /sync` serialises its answer with `json_serialize_checked`. When that fails, it leaves out each entry of an `events` list
  that cannot be serialised, logs `sync.response.events_omitted` with the user and the number, never the content, and
  serialises again; if that fails too it is `500 M_UNKNOWN`. It never answers `200` with an empty body. The answer carries
  `next_batch`, so the omitted to-device message is acknowledged and deleted. Sliding sync leaves out a to-device message that
  is not JSON instead of serving `{}`.
* A stored transaction ID that is not UTF-8 is not given back in `unsigned.transaction_id`. The sender gets the event without
  it; with it, `/sync` left the event out and `GET /rooms/{roomId}/event/{eventId}` was a 500.

### Rejected: a check in each handler

There are dozens of routes, and the next one would forget it. That is how this happened: only some handlers checked.

### Rejected: replace the bad bytes

Two different requests would then name the same thing, and the client would not learn that its request was wrong.

### Rejected: only make the callers robust

The bad row would still be stored, and sent to other servers.

### Negative Consequences

* A client that sends Latin-1 in a path or query is refused. The specification requires UTF-8.
* The healing pass copies the answer. It runs only for a device with such a row, and once, since the row is then acknowledged.

## Links

* The local router's own entry points (`handle_local_http_request`, `handle_federation_http_request`), which serve federation
  when no worker process does, need the same check.
