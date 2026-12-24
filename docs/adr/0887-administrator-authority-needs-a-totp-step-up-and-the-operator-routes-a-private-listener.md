# Administrator authority needs a TOTP step-up, and the operator routes a private listener

* Status: accepted; amended by [ADR-0890](0890-the-administrator-totp-uses-hmac-sha512.md) (2026-12-22)
* Deciders: project owner
* Date: 2026-12-21

Technical Story: gap G3 in [CASA requirements](../casa-requirements.md#gaps) (CASA v2.1.1 3.3.1, ASVS 4.0.3 4.3.1).

## Context and Problem Statement

CASA 3.3.1 requires multi-factor authentication on administrative interfaces. Before this decision an
administrator was any user with the `admin` flag who presented an ordinary access token: `/_merovingian/admin/*` and
the Matrix admin routes (`/_matrix/client/v1/admin/lock|suspend/{userId}`, `/_matrix/client/v3/admin/whois/{userId}`,
`/_matrix/client/v3/admin/safety/*`) were served on the client listener, and the server-administrator powers inside
ordinary routes (aliases, directory visibility, redaction of another local user's event) needed nothing more.
`observability::admin_surface_is_safe` described a loopback-only operator surface, but nothing called it. A stolen
administrator token, or a stolen password, was enough for full administrator authority from anywhere the client API
was reachable.

How should administrator authority need a second factor, and where should the operator surface be served?

## Decision Drivers

* CASA 3.3.1 asks for multi-factor authentication; a network restriction alone is not a second factor.
* The Matrix specification puts its own admin endpoints on the client API, and clients expect them there.
* Matrix has no way for a client to send a second factor on an ordinary request.
* Prometheus must still be able to scrape metrics unattended.
* The project's own rules: no new use of SHA-1 (ADR-0480), secrets encrypted at rest under the master key, no
  switch that loosens a control ([the CASA minimum](../casa-requirements.md#the-casa-minimum)).

## Considered Options

* (a) A second factor (TOTP) for administrator authority, the routes left where they are.
* (b) The operator routes only on a separate loopback or private listener, `admin_surface_is_safe` enforced, no second
  factor.
* (c) Both: a TOTP second factor for all administrator authority, and the operator routes only on a private listener.

For the second factor's delivery:

* A per-request header carrying the current code.
* A session step-up: the administrator proves a code once and that one access token holds administrator authority for
  a short, fixed time.

For unattended metrics:

* A separate scrape token that can read only the metrics and health routes.
* Read-only routes exempt from the second factor.
* No exception.

## Decision Outcome

Chosen option: "(c) both", with a session step-up and a separate scrape token, chosen by the owner on 2026-12-21.

1. **Every use of administrator authority needs a live step-up.** `require_admin` and `authenticated_admin_user`
   (`src/homeserver/AuthService.cpp`), the only two gates (`src/homeserver/AGENTS.md`), refuse a token that has not
   stepped up, and both refuse a locked or suspended administrator even while a step-up is live.
   `require_admin_identity` is the old check without the step-up, and only the step-up route calls it.
   The redaction power reaches `send_event_as_user` as a flag computed by `authenticated_admin_user`, not by reading
   `LocalUser::admin`. A delayed event never carries administrator authority: it is sent later, when no step-up is
   live.
2. **The step-up is `POST /_merovingian/admin/mfa`** with `{"code": "<6 digits>"}`. A correct code marks that one
   access token, by the stored hash read once at the start of the request, as stepped up for 15 minutes (`admin_step_up_lifetime`, fixed: no config key).
   Another session of the same administrator, a refreshed token or a new login with the same device ID holds nothing.
   Five refused codes for one account in 15 minutes refuse every further attempt until the window ends (429), before
   any code is checked. The step-up table is in memory only, bounded, and is lost at restart (re-verify).
3. **TOTP is RFC 6238 with HMAC-SHA256**, a 32-byte random secret, 6 digits and a 30-second step; the steps before and
   after the current one are accepted. A code is accepted only for a step later than the last accepted one, and that
   step is committed to the database before the step-up is granted, so a code cannot be replayed, not even after a
   restart. HMAC-SHA1 is the RFC's default, but ADR-0480 forbids a new use of SHA-1; most authenticator applications
   read `algorithm=SHA256` from the enrolment URI. Amended by
   [ADR-0890](0890-the-administrator-totp-uses-hmac-sha512.md): HMAC-SHA512 replaces HMAC-SHA256.
4. **The secret is stored encrypted** in `admin_totp_secrets` (migration 006), with a secret-box key derived from the
   master key under its own label and never cached. Without a master key there is no enrolment and no step-up: the
   administrator routes then fail closed.
5. **Enrolment is an operator command** run with the server stopped:
   `merovingian-server --enrol-admin-totp <localpart> --admin-totp-uri-file <path>`. It writes the `otpauth://` URI to
   a new owner-only (`0400`) file that must not exist, records an audit row, and exits without serving. The file is
   created first, and the URI is written, synced and closed before the new secret is committed, so a refused path or
   a failed write leaves the earlier secret in place. Running it again, with a new `--admin-totp-uri-file` path,
   replaces the secret; the old URI file is the old secret, so the operator deletes it. No route enrols a second
   factor: a route that could would let a stolen token enrol one.
6. **The operator routes are served only on `listeners.admin`** (on by default, `127.0.0.1:8010`). The client
   listener answers them `404`, and the admin listener answers every other path `404`. Config validation enforces
   `admin_surface_is_safe`: the bind is a loopback address, or a private address (RFC 1918 or IPv6 ULA) with TLS;
   never a wildcard, a public address or a host name. Its address and port must not be one another listener binds,
   compared as addresses (`[::1]` and `[0:0:0:0:0:0:0:1]` are one), and a listener on a wildcard or a host name on
   the same port is a conflict too. The admin listener answers `OPTIONS` with the same `404` as any other method the
   route table does not declare: it serves no browser, so it answers no CORS preflight. No answer it gives carries
   a CORS header (`Access-Control-*`, or the `Vary: Origin` that goes with one), whatever `server.cors.*` allows:
   `handle_client_server_request` removes them from every admin-listener answer, served, refused or a 500, in the
   one place every answer passes, because the handlers and error paths add them where they answer.
7. **The Matrix admin routes stay on the client listener**, as the specification expects, and need the same step-up.
   An administrator who uses them from a client steps up first on the admin listener with the same access token.
8. **Prometheus reads metrics with a scrape token** (`listeners.admin.metrics_token_file`, empty by default). It is
   accepted only for `GET /_merovingian/admin/metrics`, `/media/metrics` and `/health`, which are reachable only on the
   admin listener. It is not a user and cannot act. It is held in memory as a hash and compared in constant time.

### Positive Consequences

* A stolen administrator token or password no longer gives administrator authority: the second factor is also needed.
* The operator surface is not reachable from the public client listener or through the reverse proxy.
* `admin_surface_is_safe` is enforced, not just tested.

### Negative Consequences

* Operators must enrol a TOTP secret for each administrator, and step up every 15 minutes while working.
* Scripts that called `/_merovingian/admin/*` on port 8008 must move to the admin listener (8010 by default).
* An administrator who wants to use the Matrix admin routes from a remote client must reach the admin listener to step
  up (over SSH, a VPN or a private network).
* `m.account_moderation` appears in `/capabilities` only while the caller's token is stepped up.
* An administrator's delayed redaction of another user's event needs the room's `redact` level when it is sent.
* The admin listener is cleartext on loopback by default, with no reverse proxy in front of it. That is a second
  exception to CASA 4.1.1's "a cleartext listener only on loopback behind a declared reverse proxy", approved by the
  owner: loopback traffic never leaves the host, as in the reverse-proxy case, and any other bind needs TLS and a
  private address. Requiring TLS on loopback too was rejected: the listener could then not be on by default, and an
  upgrade would leave the operator API unreachable until certificates were configured.

## Pros and Cons of the Options

### (a) TOTP only

* Good, because it meets 3.3.1 directly.
* Bad, because the operator surface stays reachable from wherever the client API is, so a second-factor bypass bug
  would be exploitable from the internet.

### (b) Private listener only

* Good, because it is small and needs no new secret.
* Bad, because it is not multi-factor authentication: 3.3.1 would remain a gap or an accepted exception.
* Bad, because the Matrix admin routes and the administrator powers inside ordinary routes stay on the public client
  listener with a single factor.

### (c) Both

* Good, because it meets 3.3.1 and adds defence in depth.
* Bad, because it is the most work and the most operator effort.

### Per-request header

* Good, because the server holds no step-up state.
* Bad, because no Matrix client can send it, so the specification's admin routes could never be used.

### Read-only routes exempt from the second factor

* Bad, because an administrator token alone would still read administrative data: a documented exception to 3.3.1.

### No exception for metrics

* Bad, because unattended scraping becomes impossible without putting the TOTP secret on the scraper host.

## Links

* Closes gap G3 of [CASA requirements](../casa-requirements.md#gaps)
* Builds on [ADR-0504](0504-the-operator-route-table-is-the-only-list-of-operator-routes.md), [ADR-0611](0611-an-administrator-route-refuses-an-application-service-asserting-a-user.md),
  [ADR-0480](0480-turn-credentials-come-from-a-coturn-shared-secret-file-through-an-openssl-hmac-sha1.md)
* Constrained by [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
