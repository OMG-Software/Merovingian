# Observability and audit

This capability note describes runtime-wired observability and audit behavior.

All diagnostic logging entry points apply the configured module/default
threshold before the console and file sink thresholds. `--debug` enables
debug-level console output but does not override `log_modules.*=info` or an
explicit module level. See [log filtering](log-filtering.md).

Each client rate-limit rejection emits one `rate_limit.exceeded` warning,
including the cap and effective IP. Both `rate_limit.exceeded` and
`request.rejected` policy audit records are retained; the second record no
longer emits a duplicate HTTP 429 diagnostic. Filtering warnings does not
suppress either audit record or change the rate-limit response.

Unauthenticated federation version discovery is served locally without an
X-Matrix authorization warning. Remote-media connection and HTTP failure
warnings still report failed remote operations; they are not suppressed by
an `info` threshold.

## Included now

Startup logs every library each process runs (0.12.45, ADR-0222), at `INFO`, as plain text with no
structured fields: `Library <name> <version> (static)` or `Library <name> <version> (dynamic,
<shared object path>; built against <version>)` from the server, `Thumbnail worker library …` for
libpng and libjpeg-turbo (or `Thumbnail worker libraries not reported: <reason>`, at warning when
thumbnailing is enabled) and `Federation worker library …` from the federation worker. The lines
carry library names, versions and loader paths only. The thumbnail worker's report reaches the
server with every byte outside printable ASCII replaced by `?`, so it cannot add a log line.

A SQLite write that fails logs `transaction.failed` under the `sqlite_store` logger at warning
severity (0.12.63). `stage` is `open` or `open_pragma` (no writer connection could be opened, e.g.
descriptor exhaustion; no SQLite message is available then), `begin` (the write lock could not be
taken, e.g. `database is locked` after the 5 s busy timeout), `statement` or `commit`. `statement` names the prepared
statement, and `sqlite_code` / `sqlite_error` are SQLite's extended code and message. SQLite's
messages name tables and columns ("UNIQUE constraint failed: rooms.room_id"), never values, and
the bound parameters are never logged. A federated join refused with 500 because its `send_join`
state was not stored whole logs `room.join.rejected` with `verified_state`, `recorded_state` and
`recorded_create`, and each state entry the writer could neither store nor find already stored
logs `room.join.state_entry_dropped` with its `event_id` (both under `rooms`, at warning).

Push overload emits `push.delivery.dropped` at warning severity. Its `scope` is
`waiting_line` when the line of waiting batches was full (ADR-0978), `allocation` or
`admission` for resource/launch failures, and `delivery` for a batch that failed with an
exception. `batches`, or `deliveries` before they are batched, counts what was lost. A
full retry queue that makes room for another sender logs `push.delivery.retry_displaced`
(warning, with `for_recipient`). No other recipient identity, gateway URL or pusher credential is logged.
`push.pusher_data.too_large` (warning, with `user_id` and `bytes`) means that a pusher stored
by an earlier version holds more extra data than the gateway is sent (ADR-0978).

Two events of `http_server`, both warnings, tell that responses which clients do not read fill
their 512 MiB (ADR-0970): `response.parked_budget_full` (`bytes`) for a response that found no
place, and `response.parked_evicted` (`responses`, `bytes`) for what was taken from the clients
with the most waiting, at most one line a minute with the sum since the last.

`password_reset.mail_paced` (debug, `user_id`) means that a reset mail was not sent because the
address had its share (ADR-0973). Whoever asked is answered as usual, so only the log tells.
`password_reset.mail_failed` (warning, `detail`) means that the send of a reset mail ended without
success: `detail` is libcurl's error or the reason the send was refused or, when the send threw, the
type of the exception and never its message. The line for a send that threw is best effort: when writing it
fails too, such as for want of memory, there is no line. None of these lines holds the address or the code.
Logging itself is best-effort on this already-persisted-event path.

Push retries (R14, ADR-0206) log under the `rooms` logger, never with a gateway URL or pushkey:
`push.delivery.retry_scheduled` (debug) when a failed notification is queued for another attempt,
`push.delivery.retry_abandoned` (debug) when a retry's pusher was removed, and at warning severity
`push.delivery.retry_dropped` when the retry queue (or the recipient's share of it) is full and
`push.delivery.gave_up` after the last retry. Each carries `recipient` (the user ID);
`retry_abandoned` carries `reason`, and the other three `attempts` (attempts made so far).
`push.delivery.circuit_open` (warning) carries `gateway_host` and `recipient` when a delivery or
retry is skipped because the gateway's circuit is open; the skipped notification is retried.
`push.delivery.gateway_not_allowed` (warning, `gateway_host` and `recipient`) marks a delivery to a stored
pusher whose gateway host is not on `server.push.allowed_gateway_hosts`, logged when the delivery is left out of its
batch or reaches `attempt_push_delivery`; nothing is sent and it is not retried
(CASA 7.1.2, ADR-0889).
`push.delivery.slow_gateway` (warning, `gateway_host` and `elapsed_ms`) marks an answer slower than
half the total timeout, counted against the circuit (ADR-0409); `push.delivery.deferred` (warning,
`recipient`) marks a pusher a batch queued unattempted after its deadline;
`account.deactivated.pusher_removal_failed` (warning, `user_id`) a pusher of a deactivated account that
could not be deleted (ADR-0411); `account.deactivated.delayed_events_removal_failed` (warning, `user_id`) the
delayed events of a deactivated account that could not be deleted (ADR-0824).

Email pushers (ADR-0219, ADR-0220) log under the `rooms` logger with `recipient` (the user ID),
never the email address, the relay URL or credentials: `push.email.sent` (debug, with `unread`);
`push.email.failed` (warning, with `result` and, from libcurl, `detail`) when an email could not be
built or sent; `push.email.abandoned` (warning, with `attempts`) after the last retry;
`push.email.pusher_removed` (info, with `reason`) when a pusher is deleted because its address is
no longer the user's 3PID; and `push.email.dropped` (warning, with `reason`) when the email queue
is full.


- Admin health summaries through `/_merovingian/admin/health`.
- Admin metrics summaries through `/_merovingian/admin/metrics`.
- Admin audit summaries through `/_merovingian/admin/audit` (with
  `?category=` and `?event_type=` query-string filters). The answer is
  `application/json` (ADR-0416): an object with `audit_events` (the retained row
  count), `evicted` (once older rows have left the window), `filter_category` and
  `filter_event_type` (when given) and `entries`, an array holding one object per
  matching row with `category`, `event_type`, `actor`, `target` and `reason`. The
  fields are JSON strings, so a value such as a failed login's claimed user ID can
  never read as another entry.
- Structured log redaction helpers. `contains_sensitive_marker` (used by
  `sanitize_query`/`sanitized_http_target` to redact query-string values)
  recognizes the bare key `token` as sensitive, in addition to
  `access_token`/`refresh_token`/`session_token` — needed because
  `GET /_matrix/client/v1/register/m.login.registration_token/validity`
  passes the plaintext registration token as `?token=`.
- `sanitized_http_target` drops the whole query, `?` included, of a target whose path is `/_merovingian/oauth2` or
  `/_merovingian/account`, alone or followed by `/` (ADR-0786): the OAuth pages and endpoints carry `state`, `code`,
  `login_hint` and pending authorisation identifiers under names no marker covers. Every request-target log site
  (`request.received`, `request.rejected`, `request.route_not_found`, `request.auth.*`, `rate_limit.exceeded` and the
  transport's lines) goes through it; audit rows already drop every query (`sanitized_audit_target`).
- Stable request-correlation fields (`request_id`, `trace_id`, `span_id`) for
  local HTTP router diagnostics.
- Health, metric, and hardening snapshot helpers.
- Prometheus text exposition for `GET /_merovingian/admin/metrics`.
- Durable audit rows for runtime startup, authentication, session, device, key
  API, room, media, and trust-and-safety actions. Federation audit events are
  *not* part of this durable set — see "Federation audit events are not
  durable" below.
- Durable admin action rows for moderation and trust-and-safety review actions.
- An administrator's account action and its audit row (`account.locked`, `account.suspended`, `auth.account_deactivated`)
  commit in one transaction (ADR-0629): the row exists exactly when the change does, and a store that cannot insert the
  row refuses the action with 500.
- An administrator's policy-rule change (`PUT`/`DELETE` `/admin/safety/policy_rules/...` and the review action on both
  surfaces), its `admin_actions` row and its `trust_safety.*` audit row commit in one transaction (C49, ADR-0687,
  `commit_policy_rule_with_audit`): a rule is in force exactly when both rows exist, and no audit row is written for a
  rule that was not stored. The in-memory window is updated only after the commit (`remember_local_audit`).
- Account-moderation audit rows: `account.locked` and `account.suspended`
  (admin category) are appended when an admin locks/unlocks or
  suspends/unsuspends a user via `/_matrix/client/v1/admin/lock/{userId}` or
  `/_matrix/client/v1/admin/suspend/{userId}`, keyed by admin actor, target
  user, and a `locked`/`unlocked`/`suspended`/`unsuspended` reason code.
- Request-path account-state audit rows: `request.user_locked` and
  `request.user_suspended` (auth category) are appended when an authenticated
  request is rejected because the caller is locked (`M_USER_LOCKED`) or
  suspended (`M_USER_SUSPENDED`), keyed by actor, target path, and reason.
- `auth.password_changed` (auth category) records a password change and notes
  when `logout_devices: true` revoked the user's other device tokens/sessions.
- `auth.sso.login_token.issued` and `auth.sso.login_token.redeemed` (auth
  category) record the two ends of the SSO `m.login.token` lifecycle
  (Matrix v1.19 CS API §"Client login via SSO"): the former when
  `homeserver::complete_sso_login` mints a short-lived login token, the
  latter when `POST /login` successfully consumes it via
  `homeserver::redeem_login_token`. Neither the raw login token nor the
  resulting access token is logged. `sso.redirect.rejected` (warning
  severity, via `log_diagnostic`) fires when
  `GET /login/sso/redirect[/{idpId}]` rejects a `redirectUrl` that is not
  covered by `server.sso.redirect_url_allowlist` — see `docs/threat-model.md`
  ("Open redirect and login-token exfiltration via SSO redirectUrl").
- `presence.set` (debug, logger `client_server`) records a `PUT /presence/{userId}/status`
  (fields `actor`, `presence`; never the status message). `presence.set.limited` (debug, logger
  `client_server`) records one refused with 429 because the account's presence changed less than
  5 s before (`cause` `window`) or the presence tracker had no room for the account (`cause`
  `tracker_full`) (fields `actor`, `presence`, `cause`, `retry_after_ms`; ADR-0876). `presence.sync.set` (debug,
  logger `client_server`) records a `/sync` that changed the caller's state (fields `actor`,
  `presence`). `presence.change.limited` (debug, logger `presence`) records a `/sync` change dropped
  for either reason (fields `actor`, `device_id`, `presence`, `cause`, `retry_after_ms`), and a `/sync` asking for
  `unavailable` while another device of the account holds it online and the account is not already `unavailable`
  (`cause` `device_online`, no `retry_after_ms`; ADR-0875).
  `presence.tracker.full` (warning, logger `presence`) fires when the presence tracker refused a change because it
  had no room (`cause` `tracker_full` above) or evicted an account to make room, at most once a minute, with the
  number of each since the last warning (fields `refused`, `evicted`, `accounts`, `limit`; never a user ID; ADR-0875,
  ADR-0876).
  `presence.inbound.refused` (warning, logger `presence`) fires when an inbound `m.presence` EDU
  has entries with a `presence` outside the enumeration or a `status_msg` that is not a string or
  is over 1024 bytes (fields `origin`, `refused`). `presence.inbound.truncated` (warning, logger
  `presence`) fires when an EDU names more than 100 entries and the rest are not looked at
  (fields `origin`, `entries`, `limit`). `presence.outbound.refused` (warning, logger
  `client_server`) fires once for a presence change, or for a pass of the idle sweep, when the dispatch queue refuses
  its EDUs for some destinations (fields `actor`, `refused`: how many). `presence.inbound.store_failed` (logger
  `presence`) fires when the rows of an inbound EDU could not be stored. None logs a status message.
- `transaction.deferred` (warning, logger `federation`) fires with `status` 429 when a server has used up its to-device
  deliveries for this minute and is told to send the transaction again (ADR-0961); fields `origin`, `transaction_id`,
  `reason`.
- `key_backup.upload_refused` (warning, logger `client_server`; fields `user_id`, `reason`, `held_bytes`) fires once
  for each key backup upload refused for a per-user cap. It holds nothing of the upload (ADR-0931).
- `sync.response.events_omitted` fires when `/sync` leaves out stored rows it cannot serialise; it logs the user ID and
  the count, never what the rows hold (ADR-0913).
- `store.rows_repaired` fires at start for each repair statement that deletes rows, with its name and the number of
  rows (ADR-0899).
- `federation.edu.direct_to_device.store_incomplete` (warning severity, via
  `log_diagnostic`) fires whenever an inbound `m.direct_to_device` EDU targets
  one or more devices but fewer messages persist to `to_device_messages` than
  were targeted (malformed per-device field, store rejection, or backend write
  failure). Fields: `origin`, `targeted`, `stored` — never the message content
  or ciphertext. Previously this failure mode was silent: the sink always
  returned `EduDispositionStatus::accepted` regardless of what actually
  persisted, so a lost megolm room-key share left no trace anywhere in the
  logs (issue #464).
- `key_query.remote_key_query.entries_dropped` and
  `key_query.remote_key_query.rejected` (warning severity, via
  `log_diagnostic`, 0.12.10) fire when the client `/keys/query` federation
  proxy discards part or all of a remote `/user/keys/query` response:
  entries for users the server was not asked about, devices whose `user_id` or
  `device_id` does not match their position, or cross-signing keys with the
  wrong `user_id` or `usage`. Fields: `origin` and `dropped` (a count) —
  never the key material. A peer that keeps tripping this is either broken or
  trying to inject E2EE identities for users it does not own.
- `federation_proxy.authorization_unparsed` (warning severity, via
  `log_diagnostic`) fires when an inbound federation request's `Authorization`
  header cannot be parsed as X-Matrix credentials, which the proxy answers with
  `502 malformed federation authorization`. Fields: `target` (sanitized),
  `header_bytes`, `scheme_ok`. The header value itself is never logged — it
  carries the peer's reusable origin/key/signature credential. Previously this
  rejection produced no log line at all, so a peer whose PDUs were being dropped
  was indistinguishable from one that never called.
- Server signing-key lifecycle diagnostics. `signing_key.window_refreshed`
  (info) fires when the published `valid_until_ts` of the active key is rolled
  forward; `signing_key.window_refresh_failed` (warning) fires when that write
  does not persist, meaning peers keep re-fetching against the stale window;
  `signing_key.provider_rebuilt` (info) fires when the runtime signing provider
  is rebuilt because it did not hold the preferred key; and
  `dispatch.signing_identity_refreshed` (info) fires from
  `rotate_server_signing_key` when the federation dispatch worker is handed the
  rotated key. `signing_key.loaded` is debug, not
  info: it runs on every request path that needs the signing identity. Fields
  carry `server_name`, `key_id`, `public_key`, and `valid_until_ts` — never
  secret material (`secret_size` is a length only).
- `federation.acl_rejected` (warning severity, via `audit_federation`) fires
  when an inbound federation request, PDU, or room-local EDU is denied by the
  room's `m.room.server_acl` (MSC4436). Diagnostic companions `pdu.acl_rejected`
  and `edu.acl_rejected` carry `origin`, `room_id`, `event_id`/`edu_type`, and
  `reason` so operators can trace why a server was blocked without exposing
  key material. Like every `audit_federation` event, this row lives only in
  the in-memory federation audit ring — see below.

## Federation audit events are not durable

`federation.key_resolution_overloaded` records a core inbound transaction whose
sender/authorising-key lookup was locally deferred. Its actor is the authenticated
origin, its target is the request route, and its reason is a fixed admission
message, not key/signature material. It denotes retryable 503 without transaction
acceptance, not a relay trust failure; genuine failures in the same transaction
retain their separate accounting. This event uses the same bounded in-memory
ring, not durable audit storage. See
[ADR-0133](adr/0133-preserve-local-key-admission-denial-separately-from-remote-failure.md).

`federation.pdu_deferred` records an inbound PDU that `ingest_pdu_event` could not yet
place and kept for a retry (R03, [ADR-0165](adr/0165-retain-unresolved-federation-pdus-and-retry-them.md));
its actor is the origin, its target the request route and its reason the ingestion
reason. It sits in the same bounded in-memory ring as the other `federation.*` events, as
does `federation.pdu_missing_prev_state`, which now means the PDU was *not* kept and the
sender was told so in the `/send` response. The `transaction.accepted` diagnostic carries
`pdu_deferred` beside `pdu_missing_prev`.

`federation.pdu_deferral_expired` records a retained PDU the retry job gave up on: 10
retries did not place it, it was kept for over 24 hours, or its stored text no longer
parsed as the event it was kept for. Unlike the other `federation.*` events it is written
through `append_local_audit()` (policy category) by the retry job, so it reaches the
persistent `audit_log` and `GET /_merovingian/admin/audit`. Its actor is the origin, its
target the event ID and its reason which limit was hit. Expiry also logs a warning with
the room ID and attempt count.

`audit_federation()` (`src/federation/InboundRequest.cpp`) appends every
`federation.*` audit event — `federation.accepted`, `federation.rejected`,
`federation.rate_limited` (also emitted when a source address exhausts its bad-X-Matrix-signature budget, ADR-0081), `federation.duplicate`,
`federation.membership_rejected`, `federation.pdu_rejected`,
`federation.acl_rejected`, and the rest of that family — to
`FederationRuntimeState::audit_events`, a bounded in-memory list. It never
calls `database::append_audit_event`. This is a different code path from
`append_local_audit()` (`src/homeserver/LocalServices.cpp`), which is what
auth, room, media, and trust-and-safety call sites use, and which does write
through to the persistent `audit_log` table.

The practical consequences:

- Federation audit events are lost on process restart.
- `GET /_merovingian/admin/audit` reads only `runtime.database.persistent_store.audit_log`
  (see `admin_audit_summary` in `src/homeserver/HomeserverRuntime.cpp`), so it never
  returns `federation.*` events regardless of `?category=` or `?event_type=`.
- The "audit category" column for `federation.*` rows still follows the same
  `observability::AuditCategory` enum (always `policy` — `audit_federation`
  hard-codes `AuditCategory::policy`), but that category applies to an
  in-memory row, not a database one.

## Failure routing (0.5.0)

Failure call sites use diagnostic/audit helpers that append an audit row
at severity `warning` or above independently of the diagnostic threshold.
The companion `request.rejected` audit row for HTTP 429 is appended directly
to avoid a duplicate warning. This is not the full catalogue of audit events —
it is only the failures that are audit-routed *instead of* also emitting a
duplicate diagnostic warning for the same event. See "Other durably persisted
event families" below for the rest of what `append_local_audit` records.

| Call site | Logger | Audit category | Audit event type |
|-----------|--------|----------------|------------------|
| Rate-limit 429 | `rate_limit` | `policy` | `rate_limit.exceeded` |
| Login rejected | `auth` | `auth` | `login.rejected` |
| Login refused by the failed-login throttle | `auth` | `auth` | `login.throttled` |
| Access-token rejected | `auth` | `auth` | `access_token.rejected` |
| Client-server request rejected | `client_server` | `policy` | `request.rejected` |
| Locked-user request rejected | `auth` | `auth` | `request.user_locked` |
| Suspended-user request rejected | `auth` | `auth` | `request.user_suspended` |
| Registration policy denied | `auth` | `policy` | `registration_policy.denied` |
| Federation ACL rejected | `federation` | `policy` | `federation.acl_rejected` |
| Administrator TOTP secret enrolled (`--enrol-admin-totp`) | `admin_mfa` | `auth` | `admin.totp_enrolled` |
| Administrator step-up granted | `admin_mfa` | `auth` | `admin.mfa_verified` |
| Administrator step-up code refused (wrong or used) | `admin_mfa` | `auth` | `admin.mfa_failed` |

`rate_limit.exceeded`, `access_token.rejected`, `request.rejected`,
`login.rejected` and `login.throttled` are rate-capped per kind (10 durable rows
per 60 seconds, the rest counted): see "Audit volume bounds" below.

### Other durably persisted event families

Everything above goes through `log_diagnostic_audit`, which only routes
`warning`-or-above diagnostics to the audit log. Most durable audit rows are
appended directly via `append_local_audit` (`src/homeserver/LocalServices.cpp`)
from success and failure paths alike, independent of diagnostic severity.
Grepping for `append_local_audit` call sites finds these event-name families:

- `auth.*` (`src/auth/AGENTS.md`-covered flows, via `src/homeserver/AuthService.cpp`):
  `auth.user_registered`, `auth.login`, `auth.refresh`, `auth.refresh.issue`,
  `auth.refresh.rejected`, `auth.logout`, `auth.logout_all`,
  `auth.account_deactivated`, `auth.password_changed`,
  `auth.openid.request_token`, `auth.sso.login_token.issued`,
  `auth.sso.login_token.redeemed`, `auth.login_token.issued`,
  `auth.login_token.redeemed` (tokens from `POST /login/get_token`, and from the OAuth hand-off, issued with reason `hand_off`),
  `auth.refresh.reuse_detected`, `auth.refresh.predecessor_revoke`,
  `auth.password_reset`.
- `device.*` (`src/homeserver/AuthService.cpp`, `src/homeserver/ClientServerRuntime.cpp`):
  `device.deleted`, `device.updated`.
- `account.locked` / `account.suspended` (`src/homeserver/ClientServerRuntime.cpp`,
  admin category) — see "Account-moderation audit rows" above.
- `room.*` (`src/homeserver/RoomService.cpp`, admin category): `room.created`,
  `room.joined`, `room.joined_remote`, `room.left`, `room.left_remote`,
  `room.invited`, `room.third_party_invited`, `room.banned`, `room.kicked`,
  `room.unbanned`, `room.forgotten`, `room.knocked`, `room.event_sent`.
- `media.*` (`src/homeserver/MediaService.cpp`, moderation category):
  `media.upload_rejected`, `media.upload_quarantined`, `media.upload_accepted`,
  `media.quarantined`, `media.released`, `media.removed`,
  `media.remote_fetch_accepted`, `media.remote_fetch_rejected`, `media.scan_infected` and `media.scan_failed` (a clamd scan, ADR-0565; the target is the media ID, `upload`, or `origin/media_id`, the reason the signature name or failure), `media.create_reserved`
  (`POST /_matrix/media/v1/create`, ADR-0212), `media.preview_image_stored` and
  `media.preview_image_quarantined` (a URL preview's `og:image`, ADR-0213).
- `trust_safety.policy_rule.*` (`src/homeserver/ClientServerRuntime.cpp`, policy
  category): `trust_safety.policy_rule.upsert`, `trust_safety.policy_rule.delete`,
  plus the dynamic event types trust-and-safety policy matches emit via
  `append_policy_audit`.
- `runtime.started` (`src/homeserver/HomeserverRuntime.cpp`, admin category).
- `appservice.outbox.full` (`src/homeserver/AppserviceDelivery.cpp`, policy category, written through
  `log_diagnostic_audit` at warning level): an event was not queued for an appservice because its queue
  is at `appservice.max_queued_events`. Actor and target are the appservice `id`; the reason carries the
  cap and the number of events refused so far. Emitted for the first refusal and every thousandth after it,
  so a bridge stuck at its cap does not write a row per event; the exact count is the metric above.

The `access_token.rejected` row carries a `reason` that distinguishes the
failure mode: `missing token` (the request carried no access token),
`token hashing failed` (a token was presented but no hash of it could be
computed, which points at the token key), `session not found`, `user not found`,
and — for an expired-but-not-revoked token (#275) — `token expired`. A request
to a path the server does not implement never reaches the token check: it is
answered `404 M_UNRECOGNIZED` first (ADR-0230), so it writes no
`access_token.rejected` row. The
expired reason is emitted only when a session matching the token hash exists,
is not revoked, but is past its `expires_at`, so operators can tell a stale
TTL from a genuinely unknown token.

The audit row is keyed by the same actor / target / reason that
appears in the structured log line, so an operator can pivot from
`stderr` to `audit_log` without re-parsing. The log side and the
audit row are emitted from the same call site to keep them in lockstep.

**Audit sink installation on worker threads (issue #420):** the active
`LocalDatabase*` the sink writes through is a `thread_local`
(`homeserver/LocalServices.cpp`), installed by `LocalDatabaseScope` only on
the thread that constructs `HomeserverRuntime` (main). Every call site above
that routes through the sink-based `observability::log_diagnostic_audit`
overload (rather than the explicit-database overload) previously silently
no-op'd when it ran on an HTTP `ThreadPool` worker thread — in practice this
meant `registration_policy.denied` was never recorded in production, since
`/register` is dispatched on a pool worker. `net::ThreadPool` gained an
`on_thread_start` hook; `main.cpp`'s `serve_until_shutdown` passes a callback
that installs the audit database on every worker thread in both the main
and sync HTTP pools before they start dequeuing work.

### Operator recipe

The operator routes are served only on the admin listener (`listeners.admin.bind`, `127.0.0.1:8010` by default), and
need an administrator's access token whose session stepped up with a TOTP code through `POST /_merovingian/admin/mfa`
(ADR-0887; see the user manual's "Admin API").

```sh
# Step the token up first, with the current code from the administrator's authenticator.
# The same token then holds the step-up for 15 minutes.
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"code":"123456"}' 'http://127.0.0.1:8010/_merovingian/admin/mfa'

# All rate-limit hits in the last 24h, by category
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  'http://127.0.0.1:8010/_merovingian/admin/audit?category=policy&event_type=rate_limit.exceeded'

# All login rejections for a specific user (filter by event_type only)
curl -H "Authorization: Bearer $ADMIN_TOKEN" 'http://127.0.0.1:8010/_merovingian/admin/audit?event_type=login.rejected'

# All audit rows
curl -H "Authorization: Bearer $ADMIN_TOKEN" 'http://127.0.0.1:8010/_merovingian/admin/audit'
```

A malformed `category=` value returns 400 with a clear
`unknown audit category: <name>` error rather than silently dropping
the request. Unknown `event_type=` values are treated as a no-match
filter; the response is empty (still 200).

## Audit volume bounds (AUTH-1, ADR-0080)

Five audit events are triggered by requests from clients that have proved
nothing: `access_token.rejected` (unknown, invalid or expired bearer token),
`rate_limit.exceeded` and `request.rejected` (413, 429 and 503 outcomes decided
before routing), `login.rejected` (a password login that failed) and
`login.throttled` (one refused by the failed-login throttle). The last two were
at first left ungated on the reasoning that the per-IP limit bounds them, which
a flood from many addresses defeats. They must not give such a client control over durable writes
or memory, so the audit-append layer bounds the volume.

- **Rate-capped rejection rows.** `append_local_audit` passes these five kinds
  through `observability::AuditRateGate`. At most **10 durable rows per event kind
  per 60-second window** are written; further events in the window are only
  counted. The first row written for that kind after the window carries
  ` suppressed=<n>` appended to its `reason` (for example
  `session not found suppressed=4990`), so an investigator sees that events were
  dropped and how many. The count is reported once, and only when the kind occurs
  again; it is not persisted separately. Every other audit event (successful
  logins, admin actions, room and media moderation, authenticated security
  events) is written on every occurrence and is never gated. The diagnostic log
  line the call site emits is unchanged, so a suppressed event still leaves one
  log line and no audit work.
- **Bounded in-memory windows.** `LocalDatabase::audit_events` and
  `PersistentStore::audit_log` hold the most recent `max_in_memory_audit_events`
  (1 024) rows and drop the oldest first. The `audit_log` table holds every row
  younger than `security.audit_log_retention_days` (see "Retention" below).
  `PersistentStore::audit_log_evicted` counts rows that have left the window, and
  `audit_events_appended_total` reports `size + evicted` so it stays monotonic.
  Startup hydration keeps the newest rows in insertion order on both backends:
  SQLite streams `ORDER BY rowid` through the window; PostgreSQL fetches the newest
  `max_in_memory_audit_events` rows (`ORDER BY ctid DESC LIMIT`) and replays them
  oldest first. `audit_log` has no key, so PostgreSQL orders by `created_at_ms` and,
  within one millisecond, by `ctid` (retention deletes rows, so `ctid` alone is no
  longer insertion order).
- **Retention (ADR-0489).** `security.audit_log_retention_days` (default 365; `0`
  keeps every row; otherwise 30..3650, refused at parse time otherwise) ages
  `audit_log` rows by their `created_at_ms`. The hourly `retention-sweep` job deletes
  rows older than that in transactions of at most 500 rows, taking `runtime.mutex`
  for one batch at a time and at most 20 batches per sweep, and records each purge as
  an `audit.retention.purged` row (written after the deletion) giving the cutoff, the
  period and the batch count. A row stamped `0` is never deleted. The in-memory
  `LocalDatabase::audit_events` window carries no timestamp and can show rows older
  than the period until they leave the window.
- **`GET /_merovingian/admin/audit` shows the window.** It lists the retained
  rows in `entries`, with `audit_events` set to the retained count and `evicted`
  set to `<n>` once older rows have left the window. Query the `audit_log`
  table for older history.
- **The safety-report listing does not use the window.**
  `/_matrix/client/v3/admin/safety/reports` calls
  `database::load_audit_events_by_type_prefix(store, "trust_safety.", 1000)`, which
  reads the `audit_log` table (SQLite or PostgreSQL) newest first with the prefix as
  a bound parameter compared literally (no LIKE), and lists the newest 1 000 rows
  oldest first. A store with no database backend, or a failed read (logged as
  `audit.query_failed`), answers from the window instead. Unauthenticated traffic
  that fills the window therefore cannot hide an earlier abuse report.
- **Bounded field length.** `actor`, `target` and `reason` are cut to
  `database::max_audit_field_bytes` (255) bytes at `database::append_audit_event`
  and `append_local_audit`, on a UTF-8 character boundary (`observability::bounded_utf8`). The federation
  in-memory audit ring bounds its actor (the unauthenticated X-Matrix origin) the same way in `audit_federation`, and the
  `origin` field of the inbound federation diagnostics is cut to 255 bytes (F-11).
  Invalid UTF-8 bytes and ASCII control characters (including NUL and newline) are
  replaced by U+FFFD, so a value can neither split a multi-byte character, forge a
  log line, nor put a NUL in a text column. Diagnostic field values passed to
  `log_diagnostic_audit` are cut to the same length before they are logged.
  A login `user` or `device_id` of up to the 64 KiB body cap is therefore recorded
  as at most 255 bytes; login semantics are unchanged.
- **A failed login records only well-formed identifiers (F-62, ADR-0416).** The
  actor and target of `login.rejected` and `login.throttled` are the claimed user
  ID and device ID only when they pass `auth::user_id_is_valid` and
  `auth::device_id_is_valid`; otherwise the row holds `(invalid user id)` or
  `(invalid device id)`. The 403 the client receives is the same either way, and
  the diagnostic log line keeps the claimed text as one field value. Whatever a
  row holds, the admin view quotes it as a JSON string, so this narrows what an
  unauthenticated caller can write; it is not what keeps the view unambiguous.
- **Path-only audit targets (OPS-2, ADR-0136).** `sanitized_audit_target` discards
  the entire query string before logging or storing an audit target, including
  unknown and percent-encoded parameter names. `append_local_audit` and
  `remember_local_audit` use the same bounded value for debug output and their
  respective storage paths; construction, INSERT statement generation and
  summaries enforce it too. Query-free identifiers remain unchanged. Existing
  database rows, backups and historical logs are not scrubbed by this change.
  Do not put credentials in paths, actors or reasons: this is a query-removal
  boundary, not detection of arbitrary secret text.

Diagnostic capture tests must preserve the actual console threshold and whether
a module override existed, rather than copying the effective default into a new
override. The logger exposes exact threshold and optional module-policy exchanges
for scoped restoration. Audit-output fixtures assert synchronous writers, configure
levels before redirecting the console buffer, and restore on normal or exceptional
scope exit. Capture fixtures also require exclusive access to `std::cout` and logger
configuration: the absence of asynchronous writers does not exclude concurrent
synchronous callers.

## Security posture

Runtime metrics and audit summaries are bounded operational summaries. They
report counts, event types, actors, targets, and reason codes, but do not expose
plaintext passwords, bearer tokens, key payloads, media bytes, or event content.

**Redaction has one boundary, and the legacy macros go through it.** The `LOG_*`
macros passed a caller-built `std::string` straight to `SingleLog`, so a call
site could bypass redaction simply by not using `StructuredLogField`. Every
named `SingleLog` method now routes its composed line through
`redact_log_message`, which applies the same sensitivity rule
`log_field_is_sensitive` applies to structured fields, rewriting a sensitive
`key=value` token to `key=<redacted>`. The `LOGF_*` macros and the
`string_format` helper they were built on — a runtime `std::string` forwarded
as a `printf` format argument, CWE-134 — had no call site in `src/` and were
deleted outright rather than deprecated.

**One log record is one physical line (AUTH-9).** A logged value such as a
login `identifier.user` or `device_id` is client-controlled. `SingleLog`
escapes the module name and message of every line it writes, console and file
alike, through `escape_log_controls` before appending the record's own `\n`:

| Input | Written as |
| --- | --- |
| line feed, carriage return, tab | `\n`, `\r`, `\t` |
| any other C0 control (U+0000–U+001F) and DEL | `\xHH` (lowercase hex), e.g. `\x1b` |
| a UTF-8 encoded C1 control (U+0080–U+009F) | `\u00HH`, e.g. `\u009b` |
| every other byte, including the rest of UTF-8 | unchanged |

A value therefore cannot forge an extra log record or send a terminal control
sequence to an operator's console. Backslash is not escaped, so a value that
literally contains the two characters `\n` is indistinguishable in the log from
an escaped line feed; the record boundary is still unforgeable. Redaction runs
on the escaped line and treats every whitespace character as a token boundary,
so a sensitive field at the end of a line keeps the record terminator.

**Structured field values are length-capped (AUTH-9).** A client can also put a
very long value into a logged field, which would inflate every line that
mentions it. Every structured field value is rendered by
`render_log_field_value` (`src/observability/Observability.cpp`), the single
function `diagnostic_message` (the `log_diagnostic*` family, and so every
console and file line built from fields) and `structured_log_summary` use. It
redacts first (`redact_log_value`), then caps (`cap_log_field_value`), so a
truncated value can never reveal part of a secret and a redacted value (the
fixed text `<redacted>`) is already under the cap.

- **Cap:** `max_log_field_value_bytes` = 2048. The cap bounds the bytes that
  reach the log, that is the value **after** control-character escaping: the
  cap is measured in escaped width (a `\n` counts 2, a `\x1b` counts 4, a
  `\u009b` counts 6), so a value full of control characters cannot expand past
  it. Escaping itself still happens once, at the sink, on the whole line.
- **Boundary:** the cut never splits a multi-byte UTF-8 character or an escape
  sequence; a unit that does not fit is dropped whole. A value that fits (exactly
  2048 escaped bytes) is emitted unchanged; one byte more is truncated.
- **Marker:** `...[truncated N bytes]`, appended directly after the kept prefix,
  where `N` is the number of bytes of the original value that were dropped
  (decimal, no separators). It is plain ASCII with nothing for the escaper to
  change, so a capped value is at most 2048 bytes plus about 40 bytes of marker.
  Example: a 1 MiB value of `a` is logged as 2048 `a` followed by
  `...[truncated 1046528 bytes]`.
- **Not capped:** field keys, event names, and module names (developer chosen,
  never client text), and the plain `LOG_*` message strings that do not go
  through `StructuredLogField`. Audit database rows are separate bound
  parameters, already cut to 255 bytes by `append_local_audit`.
- There is no JSON or other structured output sink: the console and the log
  file are the only destinations of a log record, and both receive the line
  composed by `SingleLog::make_log_line`.

The event signer no longer logs the canonical signing payload or the signed
event JSON. It emits each one's byte count and SHA-256 digest instead, which is
still enough to compare byte-for-byte with a federation peer when triaging a
`BadSignatureError`.

**Dropped work is counted and announced once.** Two paths deliberately shed load
rather than block, and both used to do it silently:

- The bounded console and file log queues discard entries once they reach
  `max_log_queue_size`. They now keep a drop counter
  (`console_dropped_message_count()`, `file_dropped_message_count()`) and emit
  one warning per drop *episode* — a contiguous run of drops — not one per
  dropped message, which would make the flood worse. That warning is written
  straight to stderr, bypassing the queue it is reporting as full.
- `local_audit_sink` no-ops while the thread-local `LocalDatabase` is unset or
  closed. It now warns once per episode so an operator can see that durable
  audit persistence, not just one event, was lost.

The audit sink pointer itself is a `std::atomic` function pointer. It is written
during thread startup and read from arbitrary threads, and a plain pointer gave
those no happens-before edge. It stays lock-free, so the read path on every
warning-or-above diagnostic is a single atomic load.

`AuditLogEvent` no longer carries an `append_only` flag. It was initialised to
`true` and consulted by nothing — `audit_log_insert_statement()` only ever emits
INSERT — so it asserted a guarantee the code did not enforce. Real enforcement
is a database trigger rejecting UPDATE and DELETE on `audit_log`, which belongs
in a migration; until that exists, the honest statement is the one above.

The opt-in client_server event=sliding_sync.debug_response diagnostic, with its byte count in
`sliding_sync.debug_response_body`, is
available only when the process starts with --debug; it is not an audit event
and is never persisted. Its connection identifier data is limited to presence
and byte length, and it contains no request bodies, tokens, event content, or
encryption material.

## Sliding sync position refusals (ADR-0862, ADR-0866)

A sliding sync request whose `pos` is refused with `400 M_UNKNOWN_POS` logs `sliding_sync.unknown_pos` under the
`client_server` module at debug level, with `actor` and `device_id`, and one of two field sets, never the `pos` as sent:

- `reason` `not issued`: the `pos` does not unbind for this user and device (another user's or device's, altered, or
  sent before the binding existed) or does not read as a position. The binding's hash and the text sent are not logged.
- `requested_pos`, `event_watermark` and `sync_watermark`: an unbound position from another stream epoch, or ahead of
  the server's streams. The connection's state is dropped and the client starts again.

Neither is an audit event: a client sends a stale `pos` after every upgrade and restore, so it is not persisted.

## OAuth 2.0 client registration diagnostics (ADR-0779, ADR-0780)

`POST /_merovingian/oauth2/register` logs under the `oauth` module with the fields `client_id`, `application_type`
and `client_host` (the host of `client_uri`) only, never the request body or any other metadata value:
`oauth.client.registered` (info, a new row), `oauth.client.registered_again` (debug, a held client),
`oauth.client.evicted` (info, idle clients removed at the cap, with `clients` and `limit` in place of the client fields), `oauth.client.cap_reached` (warning, a
503), and `oauth.client.store_failed` and `oauth.client.touch_failed` (warning). A stored row that no longer
validates is logged as `oauth.client.stored_metadata_refused` (warning, `client_id` only) each time it is read.
A registration whose client ID key cannot be derived from the master key file (unreadable, insecure or invalid, or no
locked memory left) is logged as `oauth.client.id_key_unavailable` (error, no fields) and answered 500 `server_error`;
the key is derived per registration and never cached (ADR-0779, amended).
Registration writes no audit row: it is unauthenticated, grants nothing, and is bounded by the `auth_sensitive` rate
limit, whose 429s are audited as `rate_limit.exceeded`.

## OAuth 2.0 authorisation diagnostics and audit (ADR-0787, ADR-0788)

`GET` and `POST /_merovingian/oauth2/authorize` log under the `oauth` module: `oauth.authorization.started` (debug,
`client_id` and `application_type`), `oauth.authorization.refused` (debug, `error` and, once the client is known,
`client_id`; a refused form post's origin is `error=forbidden_origin`), and `oauth.authorization.granted` and
`oauth.authorization.denied` (info, `client_id`, `user_id`, `device_id`). Never the query, the `state`, the code
challenge, the code, the cookie, the pending identifier or a password. `oauth.authorization.granted` is also a durable
audit row (category `auth`, actor the user, target the client ID, reason the device ID), as a successful `auth.login`
is; `oauth.authorization.denied` is audited the same way only when a user had signed in, since a denial before the
password is anyone's to send. `oauth.authorization.credentials_changed` (info, `client_id` and `user_id`) records an
`approve` refused because the account's password changed since the sign-in (ADR-0807); the stamp itself is never
logged.

The legacy login hand-off (ADR-0802) logs under the same module: `oauth.hand_off.started` (debug, no field),
`oauth.hand_off.refused` (debug for a refused `redirectUrl` or a store refusal, no field; info with `user_id` when the
account fails `account_sign_in_gate` or the login token store is full), `oauth.hand_off.granted` and
`oauth.hand_off.cancelled` (info, `user_id` once signed in). Never the `redirectUrl`, the login token, the cookie or
the pending identifier. A granted hand-off writes the durable `auth.login_token.issued` row (actor the user, reason
`hand_off`); its redemption is `auth.login_token.redeemed`, as for a get_token token.

## OAuth 2.0 token and revocation diagnostics and audit (ADR-0791 to ADR-0795)

`POST /_merovingian/oauth2/token` logs under the `oauth` module: `oauth.token.refused` (debug, `grant_type`, `error`
and, once read, `client_id`), `oauth.session.granted` (info, `user_id`, `device_id`, `client_id`) and
`oauth.session.persistence_failed` (warning, the same fields). A replayed authorization code is logged
`oauth.code.replayed` (warning, `client_id`, `user_id`, `device_id` and `session_ended`). `POST /_merovingian/oauth2/revoke` logs
`oauth.revocation.refused` (debug, `error`) and `oauth.revocation.accepted` (info, `user_id`, `device_id` and, for an
OAuth session, `client_id`). Never a code, a code verifier, an access or refresh token, or the request body.

Durable audit rows (category `auth`, actor the user): `oauth.session.granted` (target the client ID, reason the device
ID), written in the grant's own transaction; `oauth.session.revoked` and `oauth.code.replayed` (target the device ID,
reason `revoked`), written when the session ends, as `auth.logout` is. A refresh grant writes the `auth.refresh` rows of the legacy
refresh.

## OAuth 2.0 device authorization grant diagnostics and audit (ADR-0804 to ADR-0806)

`POST /_merovingian/oauth2/device` logs under the `oauth` module: `oauth.device.started` (info, `client_id`) and
`oauth.device.refused` (debug, `error` and, once read, `client_id`). The link page logs `oauth.device.throttled`
(warning, `client_key`: the client address key the rate limiter uses) once, when an address reaches five wrong codes;
the wrong codes themselves are not logged. A user's answer is `oauth.device.approved` or `oauth.device.denied` (info,
`client_id`, `user_id`, `device_id`), and each is also a durable audit row (category `auth`, actor the user, target the
client ID, reason the device ID). The device code grant logs as the other grants: `oauth.token.refused` (debug,
`grant_type` `urn:ietf:params:oauth:grant-type:device_code`, `error`, `client_id`), except `authorization_pending`,
which a polling device answers every few seconds and is not logged, then `oauth.session.granted` with its audit row.
Never the device code, the user code, the cookie, the pending identifier or the query.

## OAuth 2.0 account page diagnostics and audit (ADR-0796 to ADR-0798)

`/_merovingian/account` logs under the `oauth` module, with `user_id` only: `account.page.signed_in`,
`account.page.signed_out`, `account.page.device_deleted`, `account.page.password_changed`, `account.page.deactivated`
and `account.page.cross_signing_reset_approved` (info), and `account.page.forbidden_origin` (debug, no field). Never a
password, the session cookie, a form token or the query.

Durable audit rows (category `auth`): `cross_signing.reset_approved` (actor and target the user, reason `account
page`) when the user approves a cross-signing reset, and `cross_signing.reset_used` (actor and target the user, reason
`m.oauth`) when an OAuth session's replacing upload is stored with it. The page's actions write the rows of the client
API functions they call: `device.deleted` for a device sign-out, `auth.password_changed` (reason `changed on the account
page; revoked all devices`) and `auth.account_deactivated` (reason `deactivated on the account page`).

## Exceptions at the client-server dispatch boundary (ADR-0803)

An exception a client-server handler lets escape is answered `500 M_UNKNOWN` by `handle_client_server_request` and
logged once under `client_server` at error level as `request.exception`, with `method`, `route` (the normalised route
template, no ID and no query) and `type` (the exception's mangled type name, `unknown` where the ABI cannot name it).
The exception's message is never logged: it can quote request data. A `std::overflow_error` from the sync stream
counter keeps its own answer and is not logged this way.

## Administrator second factor diagnostics (G3, [ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md))

The step-up route, the enrolment command and the scrape token log under the `admin_mfa` module, with `user_id` only:
`admin.totp.enrolled`, `admin.totp.enrolment_failed`, `admin.mfa.verified`, `admin.mfa.failed` and
`admin.mfa.secret_unavailable`, and at start-up `admin.scrape_token.unreadable` and `admin.scrape_token.malformed`.
The three audit rows above are durable. `admin.totp_enrolled` and `admin.mfa_verified` are written in the same
transaction as the state they record (the enrolment, and the used step); `admin.mfa_failed` changes no state and is
appended on its own. They are not rate-capped: only an administrator's own token can reach the step-up
route, and the per-account throttle (5 wrong codes in 15 minutes) bounds `admin.mfa_failed`. Neither a log line nor an
audit row holds a code, a secret, the otpauth URI or a token.

## Delayed event diagnostics (ADR-0823 to ADR-0826)

The delayed-events handlers and the `delayed-events` job log under the `delayed_events` module, each with the fields
`delay_id`, `user_id`, `room_id` and `event_type`, never the content and never the state key (a call membership's state
key holds a device ID): `delayed_event.scheduled` (info, with `delay_ms`), `delayed_event.restarted` (info),
`delayed_event.cancelled` (info), `delayed_event.sent` (info, with `event_id`), `delayed_event.failed` (warning, with
`status` and `errcode`; error, with `status` and the exception's `type`, when the job's send threw),
`delayed_event.prune_failed` (warning, no row fields: the age prune's commit failed and the rows stay for the next
run) and `delayed_event.finalise_commit_failed` (error, with `outcome`, `commit_failed`, `refused` or `exception`: the
event was sent but its row could not be recorded, so it is sent again after a restart).

The process entry point, not the `delayed_events` module, writes one start-up warning beginning
`delayed_events.rows_skipped_at_load:` when the loader skipped rows, with the count only: the loader skips a row it
cannot read and never repairs it (ADR-0824).

## TURN credential diagnostics (ADR-0871)

`GET /_matrix/client/v3/voip/turnServer` logs under the `turn` module, never `client_server`, each line with
`user_id`: `turn.credentials_issued` (info, with `credential` (`static` or `shared_secret`), `ttl_seconds` and
`uri_count`), `turn.credentials_unavailable` (error, with `reason`: the shared secret file is unreadable or empty, and
the request is answered 500) and `turn.not_configured` (debug: no TURN URI is configured and the answer is `{}`). The
username, the password and the shared secret are never logged. The password is the secret; the username is withheld
because static credentials are one configured pair shared by every user, and so that no line ever holds credential
text. With a shared secret the username can be rebuilt from `user_id`, `ttl_seconds` and the line's timestamp, which is
accepted: without the password it grants nothing (ADR-0871).

## Secret file loads (CASA 6.7.1, ADR-0888)

Every read of a secret file goes through `platform::read_secure_secret_file` or `read_secure_secret_line`, which log
`secret_file.loaded` under the `secret_files` module on success, with three fields: `name`, the configuration key or flag
that names the file (for example `appservice.registration_files` or `--bootstrap-admin-password-file`); `path`, the
file's path; and `change`. `change` is `new` for the first read of that path under that name in the process and
`changed` when the file's identity (device, inode, size, modification and change times) differs from the last read
under that name and path: both at info. Two keys that name one file (two listeners sharing a TLS key) each log their
own `new`. It is
`unchanged` otherwise, at debug, because the SMTP password, the TURN secret and the LiveKit secret are read per use. The
process remembers at most 256 name and path pairs; past that the oldest is forgotten and its next read logs at info
again. A load that cannot be logged, because memory ran out while recording it, is refused like any other allocation
failure in the reader. The content
of the file is never logged, and neither is a value derived from it. A refused read logs no `secret_file.loaded` line;
the feature that needed the file reports the refusal (for example
`master_key.load_failed` or `start.appservice_registration_rejected`). These lines are diagnostics, not durable audit
rows: they go to the console and the log file, never to `audit_log`.

## Registration token diagnostics and audit (ADR-0886)

Registration tokens are minted by an administrator and kept in the database. The token file and its diagnostic
`registration.token_file_unusable` were removed in 1.1.3. A configuration that still names the file logs
`registration.token_file_ignored` at CRITICAL, with the path, on every start; the file is never read (ADR-0891). A
token that is unknown, expired, used up or revoked makes `POST /register` answer `403 M_FORBIDDEN` ("registration
token rejected"), the same for each reason.

| Event | Kind | Fields | When |
|---|---|---|---|
| `admin.registration_token.minted` | durable audit row (`admin` category) | actor: the administrator; target: the token ID; reason: `expires_ms=<ms> uses_allowed=<n>` | An administrator mints a token. Written in the same transaction as the token. |
| `admin.registration_token.revoked` | durable audit row (`admin` category) | actor: the administrator; target: the token ID | An administrator revokes a token. Written in the same transaction as the deletion. |
| `registration.token_use_not_recorded` | `auth` log, warning | `token_id` | The commit that counts a use failed; the registration is refused. |
| `registration.token_lapsed_during_hash` | `auth` log, warning | `token_id` | The token was revoked or expired while the new account's password was hashed; no account is created and the use is given back. |
| `registration.token_use_not_released` | `auth` log, warning | `token_id` | A registration failed after it took a use, and the commit that gives the use back failed; the use stays counted. |

The token ID is public (16 hex digits, returned by the list route). The token and its keyed hash are never in a log
line, an audit row or a list answer.

## Outbound client request diagnostics (F-76, ADR-0418)

`http::OutboundClient::perform` logs one debug line per request under the `outbound_client` module:
`request.success` (`url`, `method`, `http_status`), `request.redirect_rejected` (the same fields; a
3xx is refused, not followed) and `request.error` (`url`, `method`, `error`). A request that fails
before any I/O logs `request.failed` with `error` and `detail` only. `url` is the scheme, host, port
and path of the parsed URL (`loggable_url`) and never the query: the logger redacts by field name, and
a query can carry an identity server's `client_secret` and `sid`, a user's preview URL or a pusher's
gateway URL. Userinfo cannot appear, because the URL parser refuses it. The module logs at debug only
when `log_modules.outbound_client` (or `log_modules.*`) says so, and `--debug` alone does not.

## Scrape/export contract

`GET /_merovingian/admin/metrics` is the stable scrape endpoint for operators.
It returns `200 OK` with `Content-Type: text/plain; version=0.0.4; charset=utf-8`
and two correlation headers:

- `X-Merovingian-Request-Id: req-...`
- `Traceparent: 00-<trace_id>-<span_id>-01`

The body uses Prometheus text exposition with stable `# HELP` and `# TYPE`
metadata ahead of each metric family. Core families currently exported are:

- `merovingian_server_identity{server_name="..."} 1`
- `merovingian_runtime_started`
- `merovingian_database_schema_version`
- `users_total`
- `sessions_total`
- `rooms_total`
- `events_total`
- `audit_events_appended_total`
- `admin_actions_total`
- `merovingian_health_status{component="...",status="ok|degraded|failed"}`
- `merovingian_federation_outbound_rejected_total`: outbound federation transactions refused
  because the dispatch queue, the destination's share of it, or the failing destinations' share was full (ADR-0177,
  ADR-0621)
- `merovingian_federation_outbound_pending`: outbound federation transactions waiting to be sent
- `merovingian_appservice_outbox_queued{appservice_id="..."}` (gauge: events queued for the appservice),
  `merovingian_appservice_outbox_dropped_total{appservice_id="..."}` (counter: events refused because the
  queue was at `appservice.max_queued_events`, ADR-0191) and
  `merovingian_appservice_ephemeral_dropped_total{appservice_id="..."}` (counter: ephemeral items dropped
  because the in-memory queue was full, ADR-0190), one series per registered appservice. A non-zero dropped
  counter means a bridge has been unreachable long enough to lose data and is worth alerting on.
- all `media_*` repository counters and gauges already tracked by the runtime

Metric names and label keys are ASCII-safe, payload-free operator fields. New
families must carry a `# HELP` line, a `# TYPE` line, and must not encode secret
material in either names or label values.

## Trace correlation contract

Structured diagnostics for local HTTP router request handling now carry these
fields in the log line itself:

- `request_id=req-...`
- `trace_id=<32 lowercase hex chars>`
- `span_id=<16 lowercase hex chars>`

The contract is intentionally narrow: the correlation identifiers exist to join
an operator's scrape or admin query to the structured request diagnostics that
served it. They are not a distributed tracing system and are not yet persisted
into the durable audit rows.

## Deliberately not included

- Distributed tracing beyond the local request-correlation contract above.
- Operator dashboards.
- Export policy for production audit archives (retention is `security.audit_log_retention_days`, ADR-0489).
