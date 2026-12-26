# Debug Logging

Merovingian emits structured diagnostic log summaries through the existing
`SingleLog` logger. Console output defaults to `info`; pass `--debug` to
`merovingian-server` to show debug diagnostics on the console. Pass
`--log-file <path>` to write trace/debug diagnostics to a file. The file is
opened without following a symlink, made `0600`, and truncated at start-up; a
path that is not a regular file the server owns is refused (ADR-0146).

Example:

```sh
merovingian-server --debug --log-file /var/log/merovingian/debug.log --config /etc/merovingian/merovingian.conf
```

This starts the server with console debug output and a durable diagnostic log
file for join-failure triage. Low-severity log batches now flush every 1 second
or every 100 messages, whichever comes first, so a quiet debug session does not
wait indefinitely for a severity bump or a large burst of traffic.

## Push overload diagnostics

`push.delivery.dropped` is a warning, not debug-only. `scope=waiting_line` means that
the line of batches waiting for a delivery slot was full (ADR-0978); `scope=allocation`,
`scope=admission` and `scope=delivery` report resource, launch and task failures. The
number lost is in `batches` or `deliveries`. The record excludes recipient identities, gateway URLs and pusher
credentials. Logging failure does not fail the already-persisted event.

Retries of failed notifications (ADR-0206) log `push.delivery.retry_scheduled` and
`push.delivery.retry_abandoned` at debug, and `push.delivery.retry_dropped` (queue full),
`push.delivery.retry_displaced` (queue full, and a retry of the sender with the most was dropped) and
`push.delivery.gave_up` (last retry failed) at warning. Each carries `recipient`;
`retry_abandoned` carries `reason`, and the others `attempts`. `push.delivery.circuit_open` is a
warning with `gateway_host` and `recipient`, logged when a delivery or retry skips a gateway whose
circuit is open. `push.delivery.gateway_not_allowed` (warning, `gateway_host` and `recipient`) is logged
when a stored pusher's gateway host is not on `server.push.allowed_gateway_hosts`; nothing is sent and the
notification is not retried (ADR-0889). `push.delivery.slow_gateway` (warning, `gateway_host` and `elapsed_ms`) is logged
when a gateway answered after more than half the total timeout and was counted against its circuit
(ADR-0409), and `push.delivery.deferred` (warning, `recipient`) when a recipient batch ran past its
deadline and queued a pusher unattempted. `account.deactivated.pusher_removal_failed` (warning,
`user_id`) is logged when a pusher of a deactivated account could not be deleted.

## Repeated remote failures logged once (1.0.3)

Two remote failures are logged at warning when they happen and at debug when this
server declines to repeat them:

- Backfill: `federation.backfill.snapshot_event_fetch_failed` (module `rooms`) and the
  `backfill_state_ids_snapshot: a listed event could not be fetched` warning are
  written once per event and recovery. A later state snapshot in the same recovery
  that lists the same event ends before fetching any of its events and logs the debug line
  `a listed event was already not supplied in this recovery` (ADR-0760). The
  deferred retry runs a new recovery, which asks, and warns, again.
- Remote profile lookups: `profile.proxy` with `http_status=0` is a warning when a
  server gives no answer. For the next 60 s, lookups for that server's users are
  answered 502 without a call and log the debug line `event=profile.proxy ...
  reason=gave no answer recently` (ADR-0761).

## Room creation failures

`room.create.failed` (module `rooms`) is an error, not debug-only. It is
written once whenever `create_room` answers a 5xx, for `createRoom`, `/upgrade`
and the local router alike, with `actor`, `room_id` (empty if the failure came
before the room ID was derived), `status` and `reason`. A refusal the client
caused (401, 400, 403) stays a debug-level `room.create.rejected`. Before 0.12.27 a failed creation was logged
only at debug, so a 500 left nothing in a default log. `room.create.room_id_taken`
(debug) records each timestamp `create_room` stepped past because its room v12 ID
already existed (ADR-0156).

## Leave, join and local event failures (0.12.48)

These are warnings, not debug-only, so a 500 from a membership change or a
local send leaves its cause in a default log. All are module `rooms`, except
`room.leave.failed`, which is `client_server`.

- `room.leave.failed`: `POST /rooms/{roomId}/leave` answered a 5xx. Fields
  `actor`, `room_id`, `status`, `reason`. A refusal the client caused (401,
  403, 404) stays a debug-level `room.leave.rejected`.
- `room.join.failed`: a federated join's join event and its state seeding
  could not be stored after `send_join` (500), with `actor`, `room_id`,
  `status`, `step` (as for `event.store.failed`) and `reason`. Nothing of the
  join was written (ADR-0228).
- `event.prev_events.fallback`: the state across a room's forward extremities
  could not be resolved, so the new local event cites only the newest one whose
  state can be read on its own (not necessarily the newest overall) and retires
  the rest (ADR-0225). Fields `room_id`, `extremities` (how many),
  `prev_event` (the one cited), `retired` (how many), `state_before`
  (`current_state`: the event's state before is the room's current state, ADR-0373;
  `prev_event`: a room with no current state) and `reason`.
- `state.current.refused`: the room's forward extremities could not be resolved, so
  current state was left as it was plus each accepted event's own row (ADR-0375).
  Fields `room_id` and `reason`. Logged by `recompute_current_state` and
  `store_event_with_bookkeeping`; the inbound PDU path adds a line naming the event.
- `event.bookkeeping.finished`, `event.bookkeeping.unfinished`: at start, an accepted
  event that an earlier version stored without its state or its place in the room's
  history was completed, or could not be (ADR-0953). Fields `room_id` and `event_id`.
- `event.prev_events.unresolvable`: no forward extremity has a readable state;
  the local event is refused. Fields `room_id`, `extremities`, `reason`.
- `event.store.failed`: `store_local_event` refused a local event, and wrote
  none of it (ADR-0228). `step` is `state_before`, `event`, `state_group`,
  `current_state` or `commit` (the transaction holding all of them was
  refused); with `room_id`, `event_id` and `reason`.
- `event.persist.failed`: `persist_composed_event` failed outside
  `store_local_event` (no room version policy, a member event with no
  membership, or the roster and device-list update after it), with `room_id`,
  `event_id` and `reason`.

## Sliding Sync response diagnostics (0.10.41)

Starting the server with --debug additionally enables the
client_server event=sliding_sync.debug_response record. This record is
unavailable on a normal startup, even if configuration raises the
client_server module's log level.

It records only diagnostic metadata: whether the client used a connection ID
(and its byte length), the requested and returned positions, request list and
subscription counts, per-connection cursors, list-operation count, enabled
extension names, and room counts. The byte count of the response follows in
`sliding_sync.debug_response_body`. It never records the
connection ID itself, request bodies, access tokens, event content, or
encryption material.

## Relayed-PDU lock wait (0.12.60)

At debug level the `worker_pool` module logs `event=relay.runtime_lock_acquired wait_ms=<n>` when
main takes `runtime.mutex` to read the room version of a PDU a federation worker relayed
(`pdu_ingest`, `membership_ingest`, `invite_ingest`). `wait_ms` is how long the relay queued behind
whatever held the lock (a join, a send, a sync), which is part of a delivery's latency that no other
line shows.

## Media scan and sync watermark diagnostics

The `media_service` module logs `media.scan_infected` (warning, with `actor`, `subject`, `verdict` and
`signature`) and `media.scan_failed` (error, with `reason`) when the clamd scan of an upload finds malware
or cannot give a clean verdict. Both also append a moderation audit row. The `signature` field is always
rendered `<redacted>` (the logger treats the key as sensitive); the signature name is in the audit row's `reason`.

The `persistent_store` module logs `sync_stream.watermark_persist_failed` (error, with `watermark`) when
the sync stream high-water mark could not be written. The id is still issued (ADR-0540), and the next
write that succeeds covers it; only a restart before any write succeeds can reissue it.

## TURN credential diagnostics (1.1.3)

`GET /_matrix/client/v3/voip/turnServer` logs under the `turn` module, never `client_server` (ADR-0871), so
`log_modules.turn` sets its level alone. `turn.credentials_issued` is an info line (`user_id`, `credential`, which is
`shared_secret` or `static`, `ttl_seconds` and `uri_count`) and needs no `--debug`; `turn.credentials_unavailable` is an
error line (`user_id` and a fixed `reason`) when the shared secret file cannot be read. `turn.not_configured` (`user_id`)
is a debug line for a request answered `{}`: it is written only with `log_modules.turn=debug`, and reaches the console
only with `--debug` as well. No line carries the username, the password or the shared secret. A request refused for its
access token never reaches the handler and is logged under `client_server` as `request.auth.rejected`.

## Per-module level overrides (0.5.0)

`--debug` lowers the **console sink** threshold to `debug`. It does not change
the module default, which stays `info`, so a module logs at `debug` or `trace`
only when `log_modules.<name>` (or `log_modules.*`) says so, and the line then
reaches the console only with `--debug` and the log file always (its threshold
is `trace`). Set `log_modules.<name>=<level>` keys in `merovingian.conf` to
raise one module; `docs/log-filtering.md` has the recipe and the list of
recognised module names.

The `outbound_client` module logs `request.success`, `request.error` and
`request.redirect_rejected` at debug. Their `url` field is the scheme, host,
port and path of the request, never its query (ADR-0418): a query can carry an
identity server's `client_secret`, or text a user chose.

The `client_server` module's request lines (`request.received`, `request.route_not_found`, `request.auth.*`) keep a
target's query, with marked parameters redacted, except under `/_merovingian/oauth2` and `/_merovingian/account`, whose
query is never written, even at debug (ADR-0786).

## Join Failure Diagnostics

For failed room joins, enable debug/file logging and inspect events with these
logger names:

- `http_server`: request parsing, body limits, dispatch start, response status,
  TLS handshake failures, and listener accept failures.
- `client_server`: Matrix client-server route dispatch, access-token acceptance
  or rejection, `/rooms/{roomId}/join`, and `/join/{roomIdOrAlias}` rewrite
  outcomes. Room identifiers in join diagnostics are decoded from Matrix URL
  path components before lookup, so `%3A` appears as `:` in the room ID.
- `local_router`: internal local route dispatch into room, media, admin, and
  federation handlers.
- `auth`: login and access-token lookup decisions without exposing token values.
- `rooms`: room creation, join membership writes, event composition, signing,
  event authorization, and persistence outcomes.
- `event_auth`: Matrix event-auth rule rejection step and reason.
- `persistent_store`: membership, room-membership, and event/state persistence
  acceptance or rejection.
- `federation`: inbound federation policy/signature/transaction decisions and
  outbound membership transaction composition.

## Redaction Boundary

Diagnostic summaries preserve route, actor, room, status, and reason fields, but
the formatter redacts fields whose names indicate secrets or payloads:

- Authorization headers, access tokens, refresh tokens, sessions, passwords, and
  secrets.
- Signatures and signing material.
- Request bodies, event content, content JSON, media bytes, and E2EE key payload
  maps.
- Query-string values with sensitive token-like names, such as
  `access_token=<redacted>`.

Local HTTP router diagnostics now also include `request_id`, `trace_id`, and
`span_id` fields. These are safe correlation identifiers only: they exist so an
operator can join an admin scrape or audit query to the log lines that handled
it, and they must not be repurposed to carry user payloads or secret material.

Every diagnostic field value is also length-capped: a value whose escaped form
exceeds 2048 bytes is cut on a character boundary and followed by
`...[truncated N bytes]`, so a client-supplied identifier cannot inflate a log
line (see `docs/observability-audit.md`).

Do not add raw request bodies, Matrix event `content`, media bytes, passwords, or
token values to diagnostic fields. Prefer metadata such as `body_bytes`,
`event_type`, `room_id`, `event_id`, `status`, and failure `reason`.
