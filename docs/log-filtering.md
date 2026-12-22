# Operator log filtering

Configured log levels control which diagnostic messages can reach either
output sink. This applies to structured diagnostics, direct `SingleLog`
calls, and the `LOG_*`/`LOGF_*` macros. Audit persistence is independent
of diagnostic filtering.

## `--debug` and the default level

`--debug` lowers the **console sink** threshold to `debug`. It does not
override `log_modules` or change the module default, which is `info`.
A message must meet both its module threshold and its output sink threshold.
An explicit module setting overrides the wildcard default for that module.
`info` suppresses `trace` and `debug`, while retaining `info` and higher
severities, including warnings and errors. `off` suppresses all diagnostic
messages from the selected module.

To suppress debug messages even in a `--debug` run, set:

```conf
# Applies to every module without an explicit override
log_modules.*=info
```

## Silencing a noisy module

`http_server` is the loudest module in steady state — every request
gets a `request.received` line. To silence it while keeping `auth`
verbose:

```conf
log_modules.http_server=info
log_modules.auth=debug
```

Restart the server. The bootstrap runs once at `start_client_server`.

## Bumping a quiet module

To see why a specific 5xx is happening, raise a single module:

```conf
log_modules.client_server=debug
log_modules.rate_limit=debug
```

## Audit-routed failure lines

The following failure events are persisted to `audit_log` independently of
diagnostic filtering — they are audit-routed instead of also emitting a
duplicate diagnostic warning for the same event, not the full catalogue of
durable audit events. See [Observability and audit](observability-audit.md)
("Failure routing" and "Other durably persisted event families") for the
complete picture, including the many success/failure event families
(`auth.*`, `room.*`, `media.*`, etc.) that are always persisted regardless of
severity.

| Logger | Audit event type | Audit category |
|--------|------------------|----------------|
| `rate_limit` | `rate_limit.exceeded` | `policy` |
| `auth` | `login.rejected` | `auth` |
| `auth` | `access_token.rejected` | `auth` |
| `client_server` | `request.rejected` | `policy` |
| `auth` | `request.user_locked` | `auth` |
| `auth` | `request.user_suspended` | `auth` |
| `auth` | `registration_policy.denied` | `policy` |
| `federation` | `federation.acl_rejected` | `policy` (in-memory only — see below) |

Federation audit events (`federation.*`, including `federation.acl_rejected`)
are the one exception: `audit_federation()` appends them only to an in-memory
ring (`FederationRuntimeState::audit_events`), never to `audit_log`, so they do
not survive a restart and are not returned by
`GET /_merovingian/admin/audit`. See
[Observability and audit](observability-audit.md#federation-audit-events-are-not-durable).

For a client HTTP 429, `rate_limit.exceeded` emits the warning with the
effective IP and cap details. The additional `request.rejected` audit record
is retained without a second diagnostic warning. Other request rejections
still emit their own warning. Rate-limit enforcement and retry responses
are unaffected by this diagnostic deduplication.

## Reading the audit log

```sh
# All rate-limit hits
curl 'http://127.0.0.1:8008/_merovingian/admin/audit?category=policy&event_type=rate_limit.exceeded'

# All login rejections (no category filter)
curl 'http://127.0.0.1:8008/_merovingian/admin/audit?event_type=login.rejected'

# All policy events
curl 'http://127.0.0.1:8008/_merovingian/admin/audit?category=policy'
```

The answer is a JSON object: `audit_events`, `evicted`, the filters given, and `entries`,
an array with one object per matching row (ADR-0416).

A malformed `category=` value returns 400 with
`unknown audit category: <name>` so typos fail loud.

## Module names

The `log_modules.<name>` keys accept any string — the bootstrap
forwards the name to `SingleLog::set_module_log_level(name, level)`
without a registry. The example configurations (`config/merovingian.conf.example` and
`config/merovingian.conf.bsd.example`) list every module a structured logger call names (not the function names the
legacy `LOG_*` macros log under, see below); keep both in step when a module is
added or removed. `tests/tooling/test_example_config.py` scans `src/` and `include/` for the modules the logger calls
name and fails when either example lists a different set, or when a call names its module through anything but a
literal or a string constant in the same file (one the file gives no other value). The one exception is a string parameter that forwards its caller's module
(`module`, `mod`, `logger`, declared as a parameter in that file or copied from one there), and `__func__`, which the legacy macros pass (see below): the scan skips them, and a
function name is not listed in the examples. A level method (`info`, `warning`, ...) is read only on
`SingleLog::instance()` or a reference named `log` or `logger` (ADR-0872).

The table below describes the common modules, the first argument to `observability::log_diagnostic` and
`log_diagnostic_audit` in `src/` (`rate_limit` is used only with `log_diagnostic_audit`). It is not complete and no test
checks it: the complete list is the one in the example configurations, which the tooling test keeps in step with the
sources.

| Module | What it logs |
|--------|--------------|
| `http_server` | Per-request line and per-request reject |
| `client_server` | Client-server request lifecycle |
| `auth` | Login, session, and access-token decisions |
| `rate_limit` | 429s and engine denials |
| `runtime` | Runtime startup, listener ready, database ready |
| `local_router` | Local HTTP router (audit, health, federation) |
| `federation` | Inbound federation policy/signature/transaction decisions |
| `dispatch_worker` | Federation PDU/EDU dispatch |
| `migration` | Database migration progress |
| `rooms` | Room creation, membership writes, event composition and persistence |
| `event_auth` | Matrix event-auth rule rejection step and reason |
| `persistent_store` | Membership, room-membership, and event/state persistence outcomes |
| `outbound_client` | Outbound HTTP requests: success, failure, error, rejected redirect |
| `worker_pool` | Relay of federation worker requests into main (runtime lock wait) |
| `presence` | Presence service decisions |
| `federation_proxy` | Main-side proxying of federation requests: policy denials, worker bypass, room-sync fallback |
| `media_service` | Media create, download and remote fetch decisions, URL previews and the clamd scan |
| `media_repository` | Local media repository upload, download and admin quarantine, release and removal |
| `media_security` | MIME and quarantine rejections, thumbnail decoder rejections, remote fetch rejections |
| `key_query` | Key query and one-time-key claim, local and remote, accepted or rejected |
| `secret_files` | Each secret-file load: `secret_file.loaded` with `name`, `path` and `change`, at info when new or changed and debug when unchanged (ADR-0888) |
| `server_discovery` | Federation server discovery: well-known, SRV and direct, and rejections |
| `sync_notifier` | Sync stream publish, change wake-up and long-poll timeout |
| `stream_token_epoch` | The database's sync token epoch: created at first start, replaced by `--after-restore`, or refused |
| `tls` | TLS context set-up and handshake accept or reject |
| `admin_mfa` | The administrator second factor (ADR-0887): an enrolment (`admin.totp.enrolled`, `admin.totp.enrolment_failed`), a step-up granted or refused (`admin.mfa.verified`, `admin.mfa.failed`, `admin.mfa.secret_unavailable`, with `user_id` only), and an unreadable or malformed scrape token at start-up (`admin.scrape_token.unreadable`, `admin.scrape_token.malformed`). The audit rows are `admin.totp_enrolled`, `admin.mfa_verified` and `admin.mfa_failed`. Never a code, a secret, an otpauth URI or a token |
| `oauth` | OAuth 2.0 client registration, eviction at the cap, and stored metadata that no longer validates |
| `turn` | `GET /voip/turnServer` (ADR-0871): `turn.credentials_issued` (info, with `credential` `static` or `shared_secret`, `ttl_seconds` and `uri_count`), `turn.credentials_unavailable` (error: the shared secret file is unreadable or empty) and `turn.not_configured` (debug: the answer was `{}`). Each names the user; never the username, the password or the shared secret |
| `delayed_events` | Delayed events: scheduled, restarted, cancelled, sent, failed, a failed outcome write and a failed prune; never event content or a state key. The count of rows skipped at load is a start-up warning from the process entry point, not this module |
| `livekit` | The built-in LiveKit token service: a token issued or refused, to a local user, to another server's user, or relayed from another server; a failed `CreateRoom` call and an unreadable API secret; a delegated delayed leave stored, refused, dropped, sent or failing to restart or send (`livekit.delegation.*`); a refused webhook (`livekit.webhook.refused`, warning, with the reason only) and one that prompted a check (`livekit.webhook.prompted`). Each names the user and room (and the server, for federation); never the token, the API secret, the device or member ID, the slot or the delay ID |

Unrecognised module names are accepted and the level is recorded —
there is no error. Restart the server to apply.

Legacy `LOG_*`/`LOGF_*` macros use the calling function name as their logger
name (for example, `handle` for the WorkerPool reply diagnostic). They obey
that name's explicit setting, or `log_modules.*` when none exists.
Structured diagnostics use the named modules in the table above.
