# Authentication and identity foundation

This capability note describes the authentication and identity policy boundary
used before full Matrix Client-Server login, registration, and device APIs are
production-gated.

## Included now

- Matrix-shaped user ID validation.
- Server-name validation for local identity handling.
- Device ID validation.
- Password policy shape for future local-password authentication.
- Account state model for active, locked, and suspended users.
- Login policy decisions that fail closed for invalid, locked, or password-disabled accounts; suspended accounts MAY still log in per spec v1.19 §"Account suspension" (the new session is itself suspended and enforced by the request-path gate).
- Access-token record shape bound to user and device identity.
- Token hash persistence validation.
- Token expiry and revocation policy decisions.
- Constant-time string comparison helper for token-hash checks.
- Token redaction helper for safe logs.
- Runtime-wired server-blind E2EE key API route shapes for device keys,
  one-time keys, fallback keys, cross-signing, signatures, and room-key backup
  routes.
- Durable E2EE storage for device keys, one-time keys, fallback keys,
  cross-signing keys, signatures, backup versions, and backup sessions.
- `/keys/query` returns persisted device keys, and `/keys/claim` consumes
  one-time keys before reusing fallback keys.
- Redacted key payload summaries in runtime records and audit events.
- `POST /register` always uses user-interactive auth. Token-gated registration
  offers the single stage `m.login.registration_token`. Open registration
  (`require_token=false`, valid only with
  `security.registration.allow_open_registration=true`, ADR-0232) offers the
  single stage `m.login.dummy`, and a request with no `auth` gets 401 in both modes.
- A password a person chooses (registration, the bootstrap administrator,
  `POST /account/password`) must meet `security.password_policy` (ADR-0236):
  by default at least 12 bytes with a lower-case and an upper-case ASCII letter,
  an ASCII digit and an ASCII symbol. A refusal is `400 M_WEAK_PASSWORD`, the
  error code the spec gives weak passwords. A weaker policy is logged at
  CRITICAL on every start. Appservice users' generated credentials are exempt.
- Client-server registration, password login, refresh-token rotation, logout,
  global logout, whoami, device listing, single-device fetch, device update,
  and device delete routes use runtime token validation.
- `POST /refresh` does not require access-token authentication — spec: "this
  endpoint does not require authentication via an access token. Authentication
  is provided via the refresh token." `client_auth_endpoint_requires_access_token`
  excludes `login`, `register_account`, and `refresh_token`.
- Account 3PID email and MSISDN flows are implemented only through a trusted
  identity server (AUTH-5). This server cannot send email or SMS, so it cannot
  validate an address itself and never claims to: the four `requestToken`
  endpoints (`/account/3pid/{email,msisdn}/requestToken`,
  `/register/{email,msisdn}/requestToken`) answer `400
  M_THREEPID_MEDIUM_NOT_SUPPORTED` and create no session unless both `id_server`
  (operator-trusted) and `id_access_token` are supplied, in which case the
  request is delegated to that identity server and a `RegistrationValidationSession`
  keyed by the IS-issued `sid` is stored. That session starts **unvalidated**.
  `POST /account/3pid/add`, `POST /account/3pid/bind` and the deprecated
  `POST /account/3pid` ask the identity server whether the session was validated
  (`getValidated3pid`) and refuse `400 M_SESSION_NOT_VALIDATED` unless it reports
  the same medium and address; see "3PID ownership is proven by the identity
  server" below. `POST /account/3pid/add` also enforces password UIA, and the
  bind/list/unbind/delete endpoints maintain per-account 3PID records including
  `added_at` / `validated_at` metadata plus, for IS-bound 3PIDs, the stored
  `client_secret` and `sid` (part of the v1 schema) needed to drive a mode-2 remote
  unbind.
- Access-token hashes are durable and hydrate back into runtime sessions after
  restart, with their expiry (before 0.12.13 hydration dropped `expires_at`,
  so every access token was valid forever after a restart).
- **Refresh rotation follows the spec (0.12.13, ADR-0074).** `POST /refresh`
  does not revoke the presented refresh token: "The old refresh token remains
  valid until the new access token or refresh token is used, at which point
  the old refresh token is revoked", so a client whose response was lost can
  retry. The new access and refresh tokens record the refresh token they
  replaced (`predecessor_refresh_hash` / `predecessor_hash`, part of the v1 schema);
  the first successful use of either revokes it (`authenticated_user` for the
  access token, `refresh_local_session` for the refresh token). A retry with
  the same token supersedes the unused earlier pair. Presenting a refresh
  token that has been invalidated — by a completed rotation, logout, or a
  password change — revokes the device's whole session (spec SHOULD) and
  writes an `auth.refresh.reuse_detected` audit row.
- **A login on a device the user already holds replaces its credentials (F-08, ADR-0590).** The device's earlier access and
  refresh rows are deleted, with its sessions, in the transaction that inserts the new access row, so the earlier access
  token is `401 M_UNKNOWN_TOKEN` (spec, `POST /login` `device_id`). Deleted rather than revoked: a presented revoked
  refresh row is reuse (ADR-0074) and would end the replacing login. A refresh deletes the device's earlier access rows and
  sessions in its own transaction and keeps at most 32 retired refresh rows per device (oldest `issued_at_ms` first, never
  an unrevoked row); a retired token older than that is a plain 401, the session survives and no
  `auth.refresh.reuse_detected` row is written. A user's credential rows are bounded by `device_count_limit` times these
  per-device bounds.
- A refresh whose device is missing from the runtime's in-memory device list (after a restart) lists it again under the
  display name its device row holds, never its device ID; `POST /refresh` and the OAuth 2.0 refresh grant share
  `stored_device_display_name` for it (1.1.0).
- Refresh-token hashes are persisted, rotated, and revoked on single-device
  logout, global logout, device deletion, or password change with
  `logout_devices: true` (spec default) without storing plaintext token
  material; the caller's own device is preserved.
  **Single-device `POST /logout` revokes the device's refresh token as well
  as its access token (fixed 0.12.7).** Before that fix, logout revoked only
  the access token and flipped the in-memory session, leaving the refresh
  token usable — `refresh_local_session` admits any refresh row that is
  merely unrevoked, so the client that had just logged out, or anyone holding
  a stolen refresh token, could immediately mint a fresh access token and
  logout was cosmetic. `logout_all`, device deletion, and password change
  already revoked refresh tokens; single-device logout was the one path that
  did not.
  **Device deletion and single-device logout are retryable (F-67, ADR-0407).**
  `delete_local_device` revokes the device's access and refresh tokens,
  verifies that against the store, marks the sessions revoked, answers 404 if
  there was no device row, and only then deletes the row (500 if that fails).
  A failure leaves the device present, a retry converges, and a repeat for a
  device that is already gone still revokes any token an earlier failure
  stranded. `logout_local_user` marks the session revoked only after its
  persists succeed.
  **Password change with `logout_devices: true` revokes every other device
  directly, rather than revoking everything and restoring one (fixed
  0.12.7).** The prior sequence — revoke every token for the user, then
  `UPDATE access_tokens SET revoked = false WHERE user_id AND device_id` for
  the caller's own device — could not distinguish a token it had just revoked
  from one revoked days earlier by a logout, an admin action, or a previous
  password change, so it resurrected all of them. A password change is
  precisely the action a user takes after discovering a compromise, so this
  handed the attacker's revoked token back. `database::revoke_tokens_for_
  user_except_device` replaces the revoke-then-restore pair: the caller's
  device is never revoked in the first place, so there is nothing to
  reinstate. See [ADR-0052](adr/0052-revocation-of-credentials-is-one-way.md)
  and `docs/database-persistence.md` — **a credential that has ever been
  revoked must never authenticate again**, and no store function may clear a
  `revoked` flag to make that true.
- Account lock/suspend admin endpoints `GET/PUT /_matrix/client/v1/admin/lock/{userId}`
  and `/_matrix/client/v1/admin/suspend/{userId}` (admin-gated, anti-enumeration,
  locality and self/other-admin guards) set the persisted and in-memory account
  state. The request path enforces spec semantics without revoking sessions: a
  locked account gets `401 M_USER_LOCKED` with `soft_logout: true` on all
  endpoints except `/logout` and `/logout/all`; a suspended account gets
  `403 M_USER_SUSPENDED` on actions outside the spec allowlist. Locked takes
  precedence over suspended, here, at every sign-in, on the account page and for
  delayed events: all read the state from one function (`account_state_of`).
- Login failures for unknown users, wrong passwords, and locked accounts
  collapse to the same external `invalid login` result while still recording
  the internal rejection reason in audit logs.
- Newly issued access and refresh tokens require the current master-key-derived
  `token-hash:v4:` keyed digest. A missing, unreadable, insecure, invalid or
  unlockable master key, including failure to allocate a locked copy of a cached
  key, makes issuance return HTTP 503 without adding a session or refresh row.
  New issuance never falls back to unkeyed v2 or legacy v3. Legacy v2 validation
  and the existing master-key-derived v3 validation format remain separate;
  accepted legacy access tokens may still be upgraded to v4.
  **Breaking (v0.10.9):** pre-#322 `token-hash:v3:` hashes used the Ed25519 signing
  seed and cannot validate under the later, domain-separated master-derived v3
  key. Those sessions must re-login. The 0.12.26 storage hardening does not
  change any of the existing derivation labels, BLAKE2b inputs or persisted
  digest formats; see [ADR-0128](adr/0128-lock-derived-key-storage-without-changing-persisted-derivations.md).
- The v3 and v4 HMAC keys are derived together and cached
  (`token_hmac_keys`, `src/homeserver/AuthService.cpp`). Cache identity includes
  path, device, inode, size, modification/change timestamps (with nanoseconds),
  mode and owner; an insecure or missing file cannot reuse a cache entry.
  Every returned copy has its own locked allocation. Allocation failure
  returns no keys rather than throwing through credential issuance.
- Tokens are never logged, not even in part: the logger renders a field flagged
  sensitive (or matched by `log_field_is_sensitive`) as `<redacted>`, so no
  length, prefix or size class of a token reaches a log. The former
  `redacted_token_for_log()` helper, which disclosed a coarse size bucket
  (issue #437), had no caller and was removed.
- Client-server auth/device/key actions append durable audit rows without
  logging plaintext credentials, bearer tokens, or key payloads.
- `GET /_matrix/client/v1/auth_metadata` (and its MSC2965 unstable path) returns the OAuth 2.0 server metadata while `server.oauth.enabled` is true, and `404 M_UNRECOGNIZED` while it is off. `oauth::server_metadata` builds the document and every address in it comes from `oauth::OAuthBaseUrl`: the issuer is `server.public_baseurl` with one trailing slash and the endpoints sit under `/_merovingian/oauth2/` (ADR-0773). The endpoint is unauthenticated, carries CORS headers and stays in the generic rate-limit tier (ADR-0775). The registration, authorization, token and revocation endpoints are served (see "OAuth 2.0 client registration", "OAuth 2.0 authorisation pages" and "OAuth 2.0 token and revocation endpoints" below); the account pages are served (see "OAuth 2.0 account pages" below); the device authorization grant is served when `server.oauth.device_grant_enabled` is also true (see "OAuth 2.0 device authorization grant" below). The former `server.oidc.*` keys are refused at start-up.
- **Application Service API identity (Matrix v1.19, `merovingian::appservice`).** Registration
  files (`appservice.registration_files`, parsed as JSON) build an in-memory
  `AppserviceRegistry` at startup in the main process only (the federation worker
  loads none, ADR-0296); `as_token`/`hs_token` are held in a mlocked
  `core::SecretBuffer` and only ever compared via
  `crypto::constant_time_equal_variable_length`. A client-server request
  bearing a registered `as_token` (as `Authorization: Bearer` or the `access_token`
  query parameter, ADR-0295) authenticates as the appservice's own
  `sender_localpart` user by default, or as the user named by `?user_id=`
  when that user falls within one of the appservice's `users` namespaces
  (`403` otherwise); `?device_id=` must name a device already known to
  belong to the asserted user (`400 M_UNKNOWN_DEVICE` otherwise; the device
  list is read under `runtime.mutex`, which this prologue takes for that read
  alone, F-66). This
  masquerade is resolved exactly once, at the top of
  `handle_client_server_request_impl`, by substituting `req.access_token`
  with an internal token (`appservice::encode_masquerade_token`,
  `appservice/MasqueradeToken.hpp`) that `authenticated_user`/
  `authenticated_session`/`authenticated_admin_user` in `AuthService.cpp`
  recognise and re-validate — never a real DB-backed session row, and never
  sent or logged. A raw client-presented token already in that internal
  shape is rejected before any auth logic runs, so the format cannot be
  forged from outside the process. `require_admin` and
  `authenticated_admin_user` refuse a masquerade token whatever user it
  asserts: an application service never holds an administrator's authority
  (ADR-0611). `POST /register` and `POST /login` accept
  `type: m.login.application_service` (bearer-authenticated with `as_token`,
  restricted to the appservice's own namespace): registration is
  passwordless and bypasses UIA entirely per spec, and login mints an
  ordinary session with no password check, sharing the existing
  token-issuance path (`complete_login`) with `m.login.password`. An
  appservice's `exclusive` namespace blocks registration/alias creation by
  anyone else (`M_EXCLUSIVE`) — enforced in the registration and
  `PUT /directory/room/{roomAlias}` / `POST /createRoom` handlers. The same
  rule binds **other appservices**: `/register` with
  `m.login.application_service` into another service's exclusive users
  namespace is `400 M_EXCLUSIVE` (the `/register` response table's status),
  `/login` with that type is `403 M_EXCLUSIVE`, and asserting such a user via
  `?user_id=` is `403 M_EXCLUSIVE` (AUTH-7). Identity assertion also requires
  the asserted user to be registered and not deactivated — otherwise `403
  M_FORBIDDEN` (AUTH-12); a service creates its virtual users with
  `/register` first, and its own `sender_localpart` user is created at
  startup, so acting as the sender always works. Assertion does not apply to
  Account Management (AUTH-8): every `/account/*` endpoint except
  `GET /account/whoami` (password change and its `requestToken` calls,
  `deactivate`, and the whole 3PID family) answers `403 M_FORBIDDEN` to an
  `as_token` request, with or without `?user_id=`
  (`appservice::is_account_management_endpoint`, checked in
  `handle_client_server_request_impl` under the request lock). Outbound
  delivery to appservices is wired: `appservice::AppserviceClient`
  (`src/appservice/AppserviceClient.cpp`) implements `send_transaction`
  (`PUT /_matrix/app/v1/transactions/{txnId}`), `query_user`, `query_room_alias`,
  and the `/thirdparty/*` queries. Delivery is a durable queue (ADR-0163):
  `enqueue_appservice_delivery` (`src/homeserver/AppserviceDelivery.cpp`)
  writes one `appservice_outbox` row per namespace-interested appservice at
  event time and makes no network call; one dedicated thread
  (`drain_appservice_queues`, run by a `PeriodicJob` started in `main.cpp`)
  sends them oldest first, one event per transaction, tracked by the
  per-appservice persisted cursor. A transaction that fails is retried under
  the same `txn_id` with the same event, with exponential back-off (1 s
  doubling to 5 min), before anything newer is sent, even when no further room
  traffic arrives. `query_user`/`query_room_alias` are invoked from
  `src/homeserver/ClientServerRuntime.cpp` when a lookup misses local state.
- Unit coverage for identity validation, account lock/suspension behavior, password policy, token activity, and log redaction.
- Registration tokens that expire (CASA 1.1.2, ADR-0886). A server administrator mints each token
  with `POST /_merovingian/admin/registration_tokens` on the admin listener, after a second-factor
  step-up (ADR-0887) (`mint_registration_token` in `src/homeserver/RegistrationTokens.cpp`): 32 random bytes, returned once as 43 characters of
  URL-safe base64, inside the spec's opaque-identifier grammar. Every token has an expiry: 24 hours
  by default, from one minute to at most 48 hours, and no setting removes or widens the cap. A token
  may carry a use limit (`uses_allowed`, 0 for none, at most 100 000). The `token_hash` column of
  the `registration_tokens` table (migration 007) keeps only the output of
  `auth::hash_registration_token`: the prefix `registration-token-digest:v1:` and the 64 hex digits of
  a keyed BLAKE2b hash under the v4 token key with its own domain label, never the token. A slow hash is not needed: the server makes
  the 256-bit token, so it cannot be guessed offline. Lookup uses a digest index and confirms each
  candidate with `crypto::constant_time_equal`. `GET /_merovingian/admin/registration_tokens` lists
  tokens without the token or hash; `DELETE …/{tokenId}` revokes one. Mint and revoke each commit a
  durable audit row with the change.
- A registration takes one use of its token before the account is created
  (`claim_registration_token_use`, under `runtime.mutex`, committed before `make_user` releases the
  lock to hash the password), so two concurrent registrations cannot spend one last use twice. A
  registration that then fails gives the use back (`release_registration_token_use`). Once the
  password is hashed and the lock is held again, `make_user` asks
  `registration_token_use_still_holds` before the account commits: a token revoked or expired while
  the password was hashed creates no account, and the use is given back. A mint in that window deletes only expired
  tokens, so it never takes away the row a registration holds (ADR-0893). An unknown,
  expired, used-up or revoked token is the same `403 M_FORBIDDEN`. The
  `GET /_matrix/client/v1/register/m.login.registration_token/validity` endpoint
  (`registration_token_is_valid`) answers whether a token would register an account now and spends
  no use. The retired `security.registration.token_file` key is accepted but ignored: its file is never read, and
  `start_runtime` logs `registration.token_file_ignored` at CRITICAL on every start (ADR-0891).
- `POST /register` without `username` gets a generated localpart, as the spec requires: 16
  lowercase hex characters from the CSPRNG, redrawn if reserved, already registered or inside an
  application service's namespace, then checked like a chosen name (0.12.38, conformance audit R12,
  ADR-0198). An empty `username` is still `400 M_INVALID_USERNAME`, and
  `m.login.application_service` registration still requires one.
- The in-memory session table (`LocalDatabase::sessions`, `homeserver::SessionTable`) is looked up through an
  index of token-hash digests, so an authenticated request does not scan every session; each candidate is still
  confirmed with the constant-time hash comparison. Revoked sessions, and access tokens expired for seven days,
  are erased by the hourly `retention-sweep` job along with their `access_tokens` rows; expired refresh tokens
  are deleted too, and so is a revoked refresh token whose device no longer exists. A revoked refresh token of a
  live device is kept so reuse is still detected, up to 32 per device (ADR-0488, ADR-0590).
- Server-side access and refresh token expiry is enforced. `PersistentAccessToken`,
  `PersistentRefreshToken`, and `LocalSession` carry an `expires_at` field set at issuance from
  configurable `security.access_token_lifetime_ms` (default 1h) and
  `security.refresh_token_lifetime_ms` (default 30d); `0` disables expiry for that kind.
  Configuration parsing and typed validation report field-specific findings for
  negative values and values above the project maxima: 2,592,000,000 ms (30 days)
  for access and 31,536,000,000 ms (365 days) for refresh. Zero and defaults retain
  their meanings; signed parsing preserves the exact configured value, including
  a representable value rejected by policy. Stored expiry values, refresh
  predecessor links and historical token digests remain unchanged. The upper-bound
  regression reproduced 20 failed rejection checks with 126 passing controls;
  focused upper-bound GREEN passes 146 assertions / 1 case and related normal
  configuration units pass 991 / 177, with 61 sources stable during execution.
  Independent source review passed without findings; parent checks bind the
  reviewed production, regression and registration to executed GREEN. Fresh full
  acceptance passed 56 targets with all return codes zero, no failures/timeouts
  and 170 stable files including all 61 focused sources. Parent independently
  inspected fresh archived JSON/text and current reviewed-source bindings before
  accepting the bounded upper-admission slice. Only status docs changed afterward.
  [ADR-0141](adr/0141-bound-configured-token-lifetimes-without-coercion.md) records
  these project limits, not Matrix maxima. Checked timestamp arithmetic, direct
  typed runtime snapshot/reload admission and broader persisted-expiry hydration
  remain separate OPS-4 requirements.
  `find_session` and the refresh-token lookup reject expired tokens (failing closed toward
  re-login/refresh) even when the session is not revoked. For refresh-enabled `/login`
  and `/refresh`, a positive configured access lifetime is advertised as `expires_in_ms`;
  zero omits this optional field, whose absence means no expiry in Matrix v1.19.
  Actual SQLite/public-dispatcher conformance covers both responses, finite-lifetime
  controls, usable issued tokens and legacy non-refresh login. Bounded independent
  source review passed without findings. Current-source conformance again passed
  223 / 1 and related auth 243 / 4; the fresh 56-target full checkpoint also accepts
  this bounded response repair. Registration-response expiry is not covered.
  Legacy/no-expiry rows (`expires_at` empty /
  `nullopt`) remain valid.
- Token-hash lookups route through constant-time comparison (`crypto::constant_time_equal` /
  `auth::constant_time_equal`, backed by `sodium_memcmp`) on every fixed-length hash match —
  the access/refresh store lookups and the in-memory session match — not just the canonical
  policy helper.
- Device-list stream tokens and cross-device key update semantics: `build_device_list_arrays()`
  populates `/sync`'s `device_lists.changed`/`left` from `store.device_list_changes` filtered
  by `since_sync_stream_id` — through `sync::collect_device_list_delta()`, which reports each
  subject user once however many change rows the range covers, since both fields name users
  rather than change events — and `broadcast_device_list_updates()` emits `m.device_list_update`
  EDUs on cross-signing/key changes. Inbound `m.device_list_update` and `m.signing_key_update`
  EDUs record a change only for local users who share a joined room with the subject, one row
  per (observer, subject), written as one batch (audit FED-7). A remote user's join or leave
  learned over federation (`send_join`, `send_leave`, a PDU in a `/send` transaction) records
  `changed` or `left` for the local members the same way a local membership change does:
  every path that learns a membership goes through `apply_membership_to_roster`
  (`RoomService.hpp`), which updates the roster and writes one batch of rows. A user who joins
  a room over federation is also listed in their own `changed`, which the spec permits ("a
  server may add Alice to `changed` when Alice and Bob share a new room"). `PUT
  /devices/{deviceId}` sends an `m.device_list_update` for the renamed device to every server
  that shares a room with the user, and the EDU and every published copy of the device's keys
  carry its current display name (`unsigned.device_display_name`), not the name it had when the
  keys were uploaded; a device given no name has none (the field is omitted, ADR-0472), and `initial_device_display_name` is persisted with the device. Deleting a device deletes the to-device rows addressed to it in the same transaction (ADR-0471). A deleted or logged-out device is announced the same way
  (`announce_deleted_devices()`): `DELETE /devices/{deviceId}`, `POST /delete_devices`,
  `POST /logout` and `POST /logout/all` each send one `m.device_list_update` per removed device and
  server, with `deleted: true`, no keys, a `stream_id` of its own from the sync counter, and the
  previous EDU of the call in `prev_id`. The servers are read before the removal and the EDUs are
  only enqueued. Account deactivation deletes no device, so it announces none.
  Per-algorithm `device_one_time_keys_count` is wired into
  `/sync` as well. A `device_lists.changed` self-notification is recorded at two trigger points
  so a user's own devices discover each other without relying on room co-membership: on
  `POST /_matrix/client/v3/keys/upload` (key upload) and on `POST /_matrix/client/v3/login`
  when a genuinely new device is created. The login trigger ensures a freshly-logged-in
  device's initial `/sync` lists its own user in `device_lists.changed`, prompting it to
  `/keys/query` and fetch the user's *existing* devices' keys before any
  `m.key.verification.request` can arrive — closing the cross-device verification gap where
  the new device otherwise dropped the request for lack of the sender's device keys.
- Cross-signing across federation (0.12.10). A client shows a device as verified when it is
  signed by its owner's self-signing key, and a user as verified when the viewer's own
  user-signing key has signed that user's master key. Every link in that chain now crosses
  servers:
  - **Signatures are merged in one place.** `federation/KeySignatures.hpp` merges the
    signatures uploaded through `POST /keys/signatures/upload` into a published key. Every
    path that serves keys uses it: client `/keys/query`, federation `/user/keys/query` and
    `/user/devices/{userId}`, and the `keys` of outbound `m.device_list_update`.
  - **Visibility (ADR-0060).** An upload by the key's owner is visible to everyone. Any other
    upload — a user-signing signature over someone else's master key — is visible only to the
    user who made it, and to no remote server. From each upload only the uploader's own signer
    entry is merged, so nobody can publish a signature under another user's name.
  - **Key IDs follow the spec's upload form.** A device key is addressed by its device ID; a
    cross-signing key by its unpadded base64 public key, with no `ed25519:` prefix
    (`cross_signing_key_id()`). Signatures on master keys used to be looked up with the prefix
    and were never found.
  - **A device ID is never a cross-signing key ID.** `POST /login` (every path that creates a
    device: password, `m.login.token`, appservice login, registration) answers `403 M_FORBIDDEN` for
    a `device_id` equal to a key ID of the account's stored master, self-signing or user-signing key
    (`device_id_names_cross_signing_key()`), and `POST /keys/device_signing/upload` answers `403`,
    storing nothing, for a key whose ID is the ID of one of the uploader's devices. A generated device
    ID is 32 hex characters, a key ID 43 base64 characters, so a generated ID cannot collide.
  - **Devices and their names are capped (F-05, ADR-0582).** A user holds at most `device_count_limit` (200)
    devices: `complete_login` and `login_local_user_by_id` refuse a NEW device ID past it with `403 M_FORBIDDEN`
    (the same shape as the cross-signing refusal) before any device or session row is written, counting the user's
    devices in the pass that looks for the device. A login with a device ID the user already holds is always allowed.
    Nothing is evicted. A device display name (`initial_device_display_name` on `POST /login` and `POST /register`,
    `display_name` on `PUT /devices/{deviceId}`) is at most `device_display_name_byte_limit` (256) bytes, counted in
    bytes not code points; over it the request is `400 M_TOO_LARGE`, nothing is stored and the name is not truncated.
  - **A cross-signing upload is validated whole and stored in one transaction.**
    `POST /keys/device_signing/upload` refuses, before any write, a key that is not an object, whose
    `user_id` is not the uploader (`403`), whose `usage` lacks its slot's usage, or whose `keys` is not
    exactly one `ed25519:<key>` property whose value is that same key and decodes to 32 bytes (`400
    M_BAD_JSON`; another algorithm cannot be verified, so it is refused). A self-signing or user-signing key
    must be signed by the accompanying master key, or by the held (most recently uploaded) master key when
    the request has none: no usable master key is `400 M_MISSING_PARAM`, a missing or wrong signature
    `400 M_INVALID_SIGNATURE`, checked over the key's canonical JSON without `signatures` and `unsigned`
    (ADR-0421). All keys are judged before the first write, which is one transaction
    (`database::store_cross_signing_keys`).
  - **Remote users' keys are proxied, not cached (ADR-0061).** `/keys/query` for a remote user
    calls the user's server's `/user/keys/query` and returns its `device_keys`, `master_keys`
    and `self_signing_keys`. `accept_remote_key_query_response()` keeps only the users that
    were asked about, and only keys that describe the user they are filed under; everything
    else is dropped and logged as `remote_key_query.entries_dropped`. The requester's own
    user-signing signature over the remote master key is then merged back in, since it was
    uploaded here and never reached the remote server.
  - **`m.signing_key_update`, both ways.** Uploading a master or self-signing key sends the EDU,
    carrying those two keys with the owner's signatures, to every server the user shares a room
    with. An upload of only the private user-signing key sends nothing. An inbound EDU whose
    `user_id` belongs to the sending server puts that user in local users'
    `device_lists.changed`, the same as `m.device_list_update`, so clients re-query them.
- Key-backup retrieval and deletion: `handle_key_api_route()` implements
  `get_key_backup_version`, `get_key_backup_version_by_id`, `get_room_key_backup`
  (session/room/batch), `get_room_key_backup_batch`, `delete_room_key_backup`,
  `delete_room_key_backup_room`, and `delete_room_key_backup_batch`, all reading/writing real
  session rows from `persistent_store.key_backup_sessions`.

## Federation worker request identity

For worker-relayed EDUs, encrypted IPC authenticates the worker, not the remote
federation origin. Main retains an owned copy of its signature-verified origin
on the exact channel's pending request. After taking the runtime lock, EDU
admission requires that parent to remain live, non-ready and nonexpired on a
running, healthy channel, with exact origin equality. Ordinary requests carry
no such authority. A parent ID is a routing reference, not a capability or proof
that an EDU belonged to the signed request body. Already admitted operations
may finish after parent completion; no persisted identity or derivation changes.
Normal focused regressions and the legitimate separate-worker control pass;
independent review and fresh combined acceptance remain pending. Main and worker
must restart together. See
[ADR-0142](adr/0142-bind-worker-edu-relays-to-live-main-verified-requests.md).

## Identity server client (3PID invites)

A dedicated `identity` module (`include/merovingian/identity/IdentityServerClient.hpp`,
`src/identity/IdentityServerClient.cpp`) owns the outbound Identity Service API client.
`IdentityServerClient` exposes `store_invite`, `lookup`, `bind`, `unbind`, and
`requestToken` methods plus pure helpers (`parse_identity_server_url`,
`build_*_body`, `parse_store_invite_response`, `parse_lookup_response`). It talks
to a remote identity server over `http::OutboundClient` combined with
`federation::CachedServerDiscovery`, and is SSRF-safe: resolved addresses are
pinned and private/loopback ranges are rejected via `deny_ip_ranges`.

The homeserver is a **client** of the identity server, not a federation peer:
authentication uses a bearer `id_access_token` supplied by the calling client,
never `X-Matrix`. See spec v1.19 Identity Service API.

`POST /_matrix/client/v3/rooms/{roomId}/invite` with `id_server`/`medium`/
`address`/`id_access_token` now delegates token and key generation to the IS via
`store-invite` and builds the `m.room.third_party_invite` event from the
IS-issued token (used as the `state_key`) plus the IS's ephemeral public key
(top-level `public_key`/`key_validity_url`) and the full `public_keys` array.
Per spec v1.19 client-server-api §"Third-party invites" and the
`SignedThirdPartyInvite` shape, the token MUST be issued by the identity server
at `/store-invite`: the join-side `third_party_signed` signature is verified
against the IS's key, so the previous local-only token minting was
non-conformant. The HS fails closed with `403 M_FORBIDDEN` when the supplied
`id_server` is not listed in `server.identity_server.trusted_servers`, and
returns `502` on transport error or a malformed IS response.

The `server.identity_server.*` config block (`trusted_servers`,
`allowed_bind_domains`, `connect_timeout_seconds`,
`total_timeout_seconds`) is read at start-up; every key in it, including the
trust set, is classified restart-required. 3PID bindings are persisted in the `account_threepids` table
(part of the v1 schema); IS-bound bindings additionally store the `client_secret`
and `sid` needed for a remote unbind.

`allowed_bind_domains` (ADR-0498) limits which email addresses this server will tell an identity server about. When
non-empty, an email address whose domain (the text after its last `@`, compared ignoring letter case, no subdomain
matching) is not listed is refused with `403 M_THREEPID_DENIED` before any identity server is contacted. It is applied to
the email `requestToken` calls that are delegated to an identity server (`/register/email/requestToken`,
`/account/3pid/email/requestToken`), to `/account/3pid/bind` and `/account/3pid` (after the session is confirmed and
before the bind call), and to a 3PID room invite (`POST /rooms/{roomId}/invite` with `id_server`). msisdn has no domain, so
the list does not restrict it; an empty list restricts nothing. There is no `default_server` key: an omitted
`id_server` means this server handles the verification itself, and an identity server cannot be asked without the
client's own `id_access_token`.

### bind / unbind / requestToken IS delegation (v0.11.10)

The `bind`, `unbind`, and `requestToken` handlers now drive the remote IS when a
trusted `id_server` is supplied, not just persist locally:

- **`requestToken`** (`/account/3pid/email/requestToken`,
  `/account/3pid/msisdn/requestToken`, and the register/email, register/msisdn
  variants) — when both `id_server` and `id_access_token` are present and
  `id_server` is trusted, the HS resolves the trusted base URL, calls
  `IdentityServerClient::request_email_token` / `request_msisdn_token`, and on
  a 200 with an IS-issued `sid` stores a `RegistrationValidationSession` keyed by
  that `sid` (purpose `register` / `account-3pid`). The IS is the validation
  authority: it contacts the user by email/SMS and (optionally) redirects via
  `next_link`, so Merovingian has no client-facing `submitToken`. Absent
  `id_server` / `id_access_token` the request is refused `400
  M_THREEPID_MEDIUM_NOT_SUPPORTED` (before AUTH-5 it minted a local session
  that was already marked validated and sent nothing). Fail closed with `502` on
  transport error or a malformed IS response; `403` when `id_server` is not
  trusted; `400 M_BAD_JSON` when only one of the pair is supplied. The client's
  `send_attempt` is forwarded in the IS request body (R09; the IS "will only send
  an email if the send_attempt is a number greater than the most recent one which
  it has seen"), and an `id_access_token` that is not printable ASCII without
  spaces of at most 4096 bytes is `400 M_INVALID_PARAM` on this, the `bind`, the
  deprecated `/account/3pid` and the 3PID invite routes, before any IS call
  (`identity::id_access_token_is_valid`, sp02, ADR-0180): it becomes the
  `Authorization` header of the IS call.

- **`bind`** (`/account/3pid/bind`, plus the deprecated `/account/3pid`) - after
  the identity server has confirmed the session validated (below) and the
  `id_server` is trusted, the HS calls `IdentityServerClient::bind` with the
  runtime mutex released for the network call, then persists `bound=true`,
  `id_server`, `client_secret`, and `sid`. A bind that names an `id_server` this
  server does not trust is refused `400 M_SERVER_NOT_TRUSTED`; before AUTH-5 it
  was recorded locally as bound although no identity server had been asked.
  `/account/3pid/add` adds the 3PID to the account without an identity-server
  bind, but needs the same confirmation.

- **A bind is not an account address (F-02, ADR-0584).** `/bind` takes only an
  access token, so its row has `added_at_ms` zero and grants nothing: it is not
  listed by `GET /account/3pid`, cannot reset the password or receive email
  pushes, and does not count as in use, so another user may bind the same
  address. Only `/account/3pid/add`, after the password step, puts an address on
  the account. Unbinding a bound-only address deletes its row.

- **3PID ownership is proven by the identity server (AUTH-5).**
  `confirm_validation_session` (`ClientServerRuntime.cpp`) is the single gate for
  `/account/3pid/add`, `/account/3pid/bind` and `/account/3pid`. It calls
  `IdentityServerClient::get_validated_3pid`
  (`GET /_matrix/identity/v2/3pid/getValidated3pid?sid=&client_secret=`, bearer
  `id_access_token`) against the trusted identity server stored with the session,
  with `runtime.mutex` released, and only marks the session validated (and
  records the IS-reported `validated_at`) when the answer is a 200 whose
  `medium` equals the session's and whose `address` matches the session's
  (emails case-insensitively, MSISDNs by their digits). Everything else refuses
  and binds nothing: IS 400/404 -> `400 M_SESSION_NOT_VALIDATED`; a different
  address or medium -> `400 M_SESSION_NOT_VALIDATED`; a transport failure or
  non-200 -> `502 M_UNREACHABLE`; a 200 that does not parse -> `502
  M_UNRECOGNIZED`. The session is looked up again once the lock is re-taken
  (it may have expired or been consumed meanwhile). A validated 3PID is added
  or bound, and the session is then erased, so a sid cannot be replayed. The
  session holds the identity server's base URL and the caller's
  `id_access_token` in memory only, for the session's lifetime (the 15-minute
  validation TTL, or until it is consumed); the token is overwritten when the
  session is dropped and is never persisted or logged. A MSISDN the identity
  server reports in a different numeral form than the client sent (for example
  with the country code expanded) does not match and is refused; that fails
  closed rather than guessing.

  The registration flow has no identity stage: `/register` advertises only
  `m.login.registration_token`, so the `register/*/requestToken` sessions are
  recorded unvalidated and nothing consumes them.

- **`unbind`** (`/account/3pid/delete`, `/account/3pid`) — the client sends no
  secret (spec-correct), so the HS recovers `client_secret` + `sid` from the
  stored binding and calls `IdentityServerClient::unbind` with an empty
  `id_access_token`. Per the IS API v2 this is **unbind auth mode 2**
  (`client_secret` + `sid`, no bearer) — `build_unbind_body` carries no
  `Authorization` header. Transport failure fails closed with `502`: silently
  removing the local binding while the IS still holds it would orphan the
  IS-side binding (the local `client_secret`/`sid` would be gone, making a retry
  impossible). A non-2xx IS response other than a recognised "no-support" shape
  also surfaces `502` so the user may retry; `id_server_unbind_result` reports
  `"success"` on 200 and `"no-support"` when the IS declines, removing the local
  record either way per spec (an operator trust-set change must not strand the
  3PID). When the stored binding has no `client_secret`/`sid`, the handler falls
  back to the existing local-only `threepid_unbind_result` logic.

All three flows reach the IS through the `test_forced_identity_resolution`
discovery seam (see `docs/http-transport.md`), which is empty in production —
production traffic resolves via the SSRF-safe `CachedServerDiscovery` path.

## OpenID tokens

`POST /_matrix/client/v3/user/{userId}/openid/request_token` (Matrix v1.19
CS API §OpenID) mints a narrow, short-lived bearer credential whose *only*
valid use is `GET /_matrix/federation/v1/openid/userinfo` (SS API §OpenID),
which a third-party service calls to learn the caller's Matrix user ID. This
is a fundamentally different trust level from an ordinary access token — an
access token authenticates the full client-server API; an OpenID token must
authenticate nothing beyond "who is this user" to one federation endpoint —
so it has its own, deliberately separate, lifecycle:

- **Separate table.** OpenID tokens live in `openid_tokens`
  (part of the v1 schema), never
  `access_tokens`. See `docs/database-persistence.md` for the schema.
- **Separate mint path.** `homeserver::request_openid_token`
  (`src/homeserver/AuthService.cpp`) is the only function that writes to
  `openid_tokens`. It reuses the same keyed-hash machinery
  (`issue_token_hash`, preferring the master-key-derived v4 HMAC, falling
  back to v3/v2) access tokens use — sharing a well-reviewed hash function
  is not the same as sharing a trust boundary, and reusing it avoids a
  second, less-reviewed hashing path.
- **Separate lookup path.** `homeserver::federation_openid_userinfo` is the
  only function that reads `openid_tokens`. The ordinary client-server auth
  gate (`authenticated_user`, which backs every `Authorization: Bearer`
  check) only ever consults `access_tokens`/`database.sessions` and never
  looks at `openid_tokens`. Symmetrically, `federation_openid_userinfo`
  never consults `access_tokens`/`sessions`. Neither lookup path can
  accidentally accept the other token kind, because neither path ever reads
  the other table — the separation is structural, not a runtime check that
  could be bypassed or forgotten at a new call site.
- **Always finite expiry.** One hour from mint, hardcoded (not
  operator-configurable, unlike `access_token_lifetime_ms`): a longer-lived
  OpenID token still cannot reach the client-server surface, so the usual
  "shorten this to reduce blast radius" tradeoff for access tokens does not
  apply the same way here.
- **Fail-closed, indistinguishable rejection.** `GET /openid/userinfo`
  returns the identical `401 M_UNKNOWN_TOKEN` / "Access token unknown or
  expired" body whether the presented token was never issued or has expired
  — matching the spec's own error shape — so a caller cannot use the
  response to distinguish the two cases.
- **Unauthenticated redeem endpoint.** Per spec, `GET /openid/userinfo`
  requires no X-Matrix request signature and is not rate-limited: the caller
  may be any third-party service, not necessarily a homeserver. It is
  therefore dispatched outside the federation module's signed-request path
  entirely (`src/homeserver/LocalHttpRouter.cpp`,
  `federation_openid_userinfo_response`), alongside the same-shaped bypass
  for `GET /_matrix/key/v2/server`.
- **Retention and cap (C37, ADR-0681, ADR-0682).** `openid_tokens` is indexed by token hash and by user, so
  `GET /openid/userinfo` costs one lookup however many tokens exist. `store_openid_token` writes the mint, one
  statement deleting every expired row (all users) and the deletes of the user's oldest live rows beyond
  `max_openid_tokens_per_user` (32) in one transaction.
  See `docs/database-persistence.md`.
- **Password reset mail (C17, ADR-0685, ADR-0973).** One mail per address per 60 seconds and ten per day, across every
  session and caller: after four, one each 3.5 hours, and at most three for one client. The codes are kept with the address
  (`PasswordResetAddress`), so every session of it is judged against each code of the last 15 minutes, a used code is
  gone for all of them, and no session can void one. A full pool drops the oldest open session and refuses nobody: the
  `sid` carries a MAC, so a dropped session is made again when it comes back.
- **Revocation (F-77, ADR-0408).** `database::revoke_openid_tokens_for_user`
  deletes a user's rows from the table and the in-memory list.
  `deactivate_local_user`, `logout_all_local_user` and
  `change_local_user_password` with `logout_devices` call it and answer 500 if
  it fails. `federation_openid_userinfo` also returns nothing for a user that
  is missing or deactivated. Single-device logout and device deletion leave
  OpenID tokens alone: a token is not tied to a device.

See `docs/threat-model.md` ("OpenID token confusion") for the
privilege-escalation risk this separation exists to prevent.

## SSO login

Matrix v1.19 CS API §"Client login via SSO" describes a six-step flow: a
client discovers `m.login.sso` via `GET /login`, sends the user's browser to
`GET /login/sso/redirect[/{idpId}]`, the homeserver redirects to an external
SSO system, that system authenticates the user and hands control back to the
homeserver, the homeserver mints a short-lived login token and redirects the
browser to the client's `redirectUrl` with `?loginToken=...`, and finally the
client exchanges that token for an access token via `POST /login` with
`type: m.login.token`.

Merovingian implements every homeserver-side piece of that flow **except**
the external SSO protocol itself (CAS/SAML/OIDC) — integrating a specific
external protocol is left to the operator's own SSO gateway, configured via
`server.sso.authorization_url`. What is implemented and enforced:

- **Config surface** (`config::SsoConfig`, `server.sso.*`): `enabled`
  (default `false`), `authorization_url` (the external SSO system's HTTPS
  entry point), `identity_providers` (a list of `{id, name, icon?, brand?}`
  — the spec's `IdP` shape, parsed from `server.sso.identity_providers.
  <idpId>.<name|icon|brand>` keys, `<idpId>` itself carrying the id), and
  `redirect_url_allowlist` (HTTPS URL prefixes a client's `redirectUrl` is
  validated against). Parse-time validation (`config::validate_config`)
  fails closed: `enabled = true` with an empty `authorization_url` or an
  empty `redirect_url_allowlist` is rejected outright, as is a duplicate or
  empty identity-provider `id`, an empty `name`, or a non-`mxc://` `icon`.
- **`GET /login` flow advertisement**: `m.login.sso` (with an
  `identity_providers` array when any are configured) is advertised only
  when `homeserver::sso_is_configured` holds — the same fail-closed
  condition the redirect endpoints check, shared through one function so
  the two paths cannot drift apart into "advertised but half-served" or
  vice versa.
- **`GET /login/sso/redirect[/{idpId}]`** (`homeserver::sso_redirect_target`):
  validates `redirectUrl` against `redirect_url_allowlist` (see
  `docs/threat-model.md`, "Open redirect and login-token exfiltration via
  SSO redirectUrl" — this is the control that keeps the endpoint from being
  an open redirect), validates `idpId` against the configured
  `identity_providers` when present (`404 M_NOT_FOUND` for an unrecognised
  IdP, per spec), and on success responds `302` with `Location` set to
  `authorization_url` carrying `idp`/`action`/`redirectUrl` query
  parameters through to the operator's external SSO system.
- **Completing the round trip** (`homeserver::complete_sso_login`): the
  integration point an operator's external SSO adapter calls once it has
  authenticated the user and mapped them to a local Matrix user id (spec
  steps 1-2 of "Handling the callback from the Authentication server" —
  identity mapping and, where applicable, JIT registration — are the
  adapter's responsibility, not Merovingian's, since they are inherently
  specific to the external protocol in use). It re-validates `redirectUrl`
  against the allowlist (never trust a value handed across an integration
  boundary a second time without re-checking it), mints a login token via
  the same `issue_token_hash` machinery access tokens use, persists it to
  the dedicated `login_tokens` table (never `access_tokens` — see
  "OpenID tokens" above for why that separation matters, and
  `docs/database-persistence.md` for the schema) with a fixed ~30-second
  expiry (spec: "SHOULD be limited to around five seconds" — Merovingian
  uses a slightly larger fixed window to tolerate real-world redirect
  latency without weakening the single-use guarantee that actually bounds
  the exposure), and returns `redirectUrl` with any pre-existing
  `loginToken` query parameters stripped (per spec step 4) and the new one
  appended.
- **`POST /login` with `type: m.login.token`**
  (`homeserver::redeem_login_token`): first tries a token minted by
  `POST /login/get_token` (see "Login tokens from `get_token`" below, held
  in memory and only when `security.login_token.enabled` is true), then
  consults the `login_tokens` table, which holds the SSO-minted tokens.
  The table lookup is deliberately independent of `authenticated_user`/`find_session`,
  mirroring `federation_openid_userinfo`'s structural separation from the
  access-token store — and consumes the token atomically
  (`database::consume_login_token`) so it cannot be redeemed twice. On
  success, session issuance (device-id validation, the account
  lock/suspend gate, access-token minting and persistence) is shared with
  password login via `homeserver::login_local_user_by_id`, the second half
  of `login_local_user` factored out so both callers get the exact same
  account-state enforcement — SSO login cannot bypass a locked or
  suspended account's gate just because it skipped the password check.
  Unknown, expired, and already-used tokens are indistinguishable to the
  caller (`403 M_FORBIDDEN`), matching how password login already
  collapses "unknown user" and "bad password" into the same external
  result.

## Login tokens from `get_token`

`POST /_matrix/client/v1/login/get_token` (Matrix v1.19 CS API §"POST
/login/get_token"; CS8, [ADR-0548](adr/0548-login-tokens-are-opt-in-single-use-and-held-in-memory.md))
lets a signed-in user mint a token that logs another device in as them. A
login token hands over a full session, so the feature is off unless
`security.login_token.enabled` is `true` (`config::LoginTokenSecurityConfig`,
default `false`).

- **Off**: the endpoint answers `404 M_UNRECOGNIZED` for every method,
  `GET /login` offers no `m.login.token` flow for it, and the
  `m.get_login_token` capability reports `enabled: false`.
- **On**: `GET /login` adds `{"type": "m.login.token", "get_login_token":
  true}` to its flows, and the capability reports `enabled: true`. This is
  separate from the `m.login.sso` flow, which is advertised only when SSO is
  configured.
- **UIA on every call**: the request must carry `auth` with
  `type: m.login.password` and the account password. A UIA session id carries
  no authority, so a password proved on an earlier call or an earlier session
  grants nothing. The session that carried a correct password is spent. A wrong
  or missing password is a `401` with a new UIA challenge.
- **Token**: 256 bits from libsodium, returned once as `login_token` with
  `expires_in_ms` (120000, the spec's recommended two minutes). It is single
  use: the first `POST /login` attempt that names it spends it.
- **Storage**: `homeserver::LoginTokenStore` holds only a BLAKE2b-256 hash, in
  memory. There is no database table, so a restart drops every unredeemed
  token. Redemption compares against every held hash in constant time.
- **Caps**: at most 4 live tokens per user and 1024 on the server
  (`ClientApiLimits`). Over either cap the call is `429 M_LIMIT_EXCEEDED` with
  `retry_after_ms`. The store never evicts a live token to make room, so a
  flood of requests cannot displace tokens other users are about to redeem.
  The endpoint is also rate limited to 4 requests per 60 seconds per user.
- **Audit**: `auth.login_token.issued` when a token is minted and
  `auth.login_token.redeemed` when one is redeemed (category `auth`).

## Admin whois

`GET /_matrix/client/v3/admin/whois/{userId}` (Matrix v1.19 CS API §"GET
/admin/whois/{userId}"; CS8) lets a server admin look up any local user, and
any other user only themselves. The refusal (`403 M_FORBIDDEN`) comes before
any lookup, so a non-admin learns nothing about other accounts. A user that is
not local is `400 M_INVALID_PARAM`; an unknown or deactivated one is
`404 M_NOT_FOUND`. The response lists the user's devices, each with one
session whose `connections` array is empty: the server records no source
address, user agent or last-seen time, and this endpoint does not start
recording them. Like every use of administrator authority, it needs the caller's access token to have stepped up
([administrator second factor](#administrator-second-factor)); without it the answer is `403 M_FORBIDDEN`.

## Administrator second factor

CASA 3.3.1 (G3, [ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md)). An account with the `admin` flag holds server-administrator authority
only while its access token holds a live step-up. `require_admin` and `authenticated_admin_user`
(`src/homeserver/AuthService.cpp`) are the only two gates and both refuse a token with no step-up (403 `admin second
factor required`, `AdminAuthResult::Denial::second_factor_required`). `require_admin_identity` is the identity-only
check, used by the step-up route alone. All three refuse a locked or suspended account, even while its step-up is
live, and locking or suspending the account ends its step-ups (`set_local_user_moderation`), so lifting the lock needs
a fresh code. The Matrix routes that need it are lock, suspend, whois and the safety
routes, and the powers inside ordinary routes (aliases, directory visibility, redacting another local user's event).
An asserted identity (an application service) never holds it, and a delayed event never carries it.

- **Step-up.** `POST /_merovingian/admin/mfa` with `{"code":"123456"}`, on the admin listener only, answers
  `200 {"expires_in_ms":900000}`. The step-up belongs to that one access token (by its stored hash) for a fixed
  15 minutes. Another session, a refreshed token and a new login hold none. The table is in memory, holds at most 256
  entries and is lost at restart.
- **Throttle.** Five refused codes for one account in 15 minutes answer 429 with `Retry-After` before any code is
  judged, so the right code is refused too until the window ends.
- **Code.** RFC 6238 TOTP, HMAC-SHA512 (ADR-0890), 6 digits, 30-second step, one step either side accepted. The step
  is committed to the database before authority is granted, so a code is used once, also across a restart. The step-up
  reads the session once, before it judges the code, so a code is never spent on a session that cannot then be granted.
- **Enrolment.** `merovingian-server --enrol-admin-totp <localpart> --admin-totp-uri-file <path>` with the server
  stopped. It creates a new `0400` file first (a path that exists or is a symbolic link is refused and changes nothing),
  writes and syncs the `otpauth://` URI to it, and only then commits the new secret, so a failed write changes
  nothing; then it exits. Running it again, with a new `--admin-totp-uri-file` path, replaces the secret and ends
  the account's step-ups; delete the old URI file, which holds the old secret. There is no enrolment route. Without a
  master key there is no enrolment and no step-up.
  Deactivating the account deletes its secret, in the same transaction as the deactivation.
- **Audit.** `admin.totp_enrolled`, `admin.mfa_verified`, `admin.mfa_failed` (see `docs/observability-audit.md`).

## Account deactivation

`POST /_matrix/client/v3/account/deactivate` (Matrix v1.19 CS API §"Account
deactivation") is implemented. Previously this endpoint had no handler at
all — the path appeared only as a literal in the suspended-user allowlist —
so a user whose credentials were compromised had no way to close their own
account; only an admin-initiated lock or suspend existed, and both of those
are reversible where deactivation is not.

- **UIA**, exactly as `POST /account/password`: the request must carry a
  completed `m.login.password` auth stage proving current knowledge of the
  password. A missing, incomplete, or wrong-credential `auth` block returns
  the `401` UIA challenge, never `403`.
- **`homeserver::deactivate_local_user`** (`src/homeserver/AuthService.cpp`)
  marks the account permanently deactivated, revokes every access and
  refresh token for the user — including the caller's own, unlike a
  password change, since there is no session left worth preserving — and
  overwrites the password hash with the literal `!deactivated`, a value
  `auth::password_matches` can never match, so a credential leak predating
  deactivation cannot be replayed even if a future change were to soften the
  login gate.
- **Every pusher goes too** (ADR-0411). `deactivate_local_user` deletes all of the account's
  pushers, forgets their email-digest entries and drops their queued retries: nobody can sign in
  to remove one, and a pusher registered by a compromised session would keep receiving the
  account's room messages. Push delivery and the retry job also refuse a deactivated recipient,
  so a pusher that survived sends nothing. Logout and device deletion are unchanged (ADR-0264).
- **The `users` row is retained**, not deleted: `deactivated` is a
  column of `users` (part of the v1 schema — see `docs/database-persistence.md`), not a row
  removal, so registration's existing duplicate-`user_id` check keeps
  rejecting a re-registration of the same localpart.
- **The access-token gate checks it too (ADR-0626).** `authenticated_user` and `authenticated_session` answer a token whose
  user is `deactivated` as unknown (401 `M_UNKNOWN_TOKEN`), so `require_admin`, `authenticated_admin_user` and every
  route behind them refuse it as well, even when revoking the account's credentials failed and the sessions are still
  live. An administrator completes a half-finished deactivation by repeating it.
- **The flag and its audit row commit together (ADR-0629).** `auth.account_deactivated` is written in the transaction that
  sets `deactivated`, before the credentials are revoked, and only when the flag is first set; a repeat adds no row.
- **Both login gates check it first.** `complete_login`'s shared tail and
  the token-login path in `login_local_user_by_id` (`src/homeserver/
  AuthService.cpp`) each reject `user.deactivated` with `403` "account
  deactivated" before evaluating the reversible `locked`/`suspended`
  states — deactivation outranks them because it is permanent where they
  are not.
- **3PIDs are unbound from their identity servers.**
  `unbind_threepid_for_deactivation` (`src/homeserver/ClientServerRuntime.cpp`)
  walks every bound 3PID the account holds and drives IS unbind auth mode 2
  with the stored `id_server` + `client_secret` + `sid` (stored in the v1 schema),
  through the same `resolve_trusted_identity_base_url` SSRF gate as
  `POST /account/3pid/unbind`. The local binding is cleared either way.
- **`id_server_unbind_result`**, required in the `200` response body, is
  `"success"` only when every identifier was unbound — and when there were
  none to unbind — and `"no-support"` when any could not be: no identity
  server recorded against the binding, operator trust withdrawn for the one
  that holds it, or the identity server unreachable or refusing.
- **A failed unbind does not fail the deactivation.** This is the opposite
  disposition to `POST /account/3pid/unbind`, which fails closed and keeps
  the local binding so the user can retry. Deactivation is irreversible and
  leaves no owner to retry with, so it completes and reports `no-support`
  rather than stranding the account half-closed. The spec models a partial
  unbind as a `200` carrying `no-support`, not as a failed deactivation.
- **Irreversible by design**: there is no reactivate endpoint.

**Not yet done**, tracked in `docs/todos/capability-gaps.md`: the request
body's `erase` parameter is parsed as part of the JSON body but never
inspected, so it has no effect either way — the spec's erasure behaviour is
a SHOULD, not a MUST, so this is not a conformance violation, but a client
that explicitly asks for erasure gets the same silent no-op as a client that
does not. The account's rooms are also not left on its behalf.

## Argon2id admission

Argon2id is memory-hard, so one request can pin a core and tens of MiB for tens of milliseconds. Every
place a client request reaches it shares one concurrency budget, `HomeserverRuntime::argon2id_admission`
(`auth::Argon2idAdmission`), and none of them holds `runtime.mutex` while it hashes:

| Call site | Admission | Re-validated after the lock is re-taken |
|---|---|---|
| `/login` (`login_local_user`) | slot, else 429 | user still exists and stored hash unchanged |
| Ordinary and appservice registration (`make_user`) | slot, else 429 | username still free, else the duplicate-username error |
| `POST /account/password` (`change_local_user_password`) | slot, else 429 | account exists, stored hash unchanged since the request started, access token still valid; otherwise refused with 403 and nothing written |
| UIA password check (`verify_local_user_password`) | slot, else 429 | account exists, stored hash unchanged, access token still valid; otherwise not verified |

Hashing uses `crypto_pwhash_str` with libsodium's `crypto_pwhash_OPSLIMIT_INTERACTIVE` and
`crypto_pwhash_MEMLIMIT_INTERACTIVE` (about 27 ms and 64 MiB per hash), set in `src/auth/Password.cpp` and not
configurable. The unit, conformance and integration test binaries link a wrapper that first refuses any other cost
and then hashes at the minimum cost; the production library is unchanged and `tests/password_cost/` proves the
production cost ([ADR-0510](adr/0510-the-test-binaries-hash-passwords-at-minimum-cost.md)).

A refusal for lack of a slot is `429 M_LIMIT_EXCEEDED` carrying `retry_after_ms`, answered before any hash
work. It changes nothing and is not a failed attempt: it counts toward neither the login throttle nor the
UIA throttle. A stale result (the password changed while it was being verified) is also not counted as a
wrong guess, since the guess may well have been right for the hash it was checked against. Registration
checks the username before taking a slot, so a request that cannot succeed never costs a hash.

## Failed-login throttle

`/login` is throttled per source IP by the runtime rate limiter, but that
limiter's per-user tier keys on the *authenticated* user, who does not exist
before a login succeeds (see `docs/http-transport.md` "Rate-limit policy").
Guesses against one account spread across many source IPs would therefore
accumulate against nothing. `login_local_user`
(`src/homeserver/AuthService.cpp`) counts failed password logins against the
*claimed* user ID, whether or not that user exists, so the throttle cannot be
used to probe which accounts are real.

### What is counted, and what is refused

Failures are counted twice, in two bounded tables on the runtime:

| Counter | Keyed on | Default limit | Refuses |
|---|---|---|---|
| per source | (account, client source) | 5 failures in 15 minutes | password logins for that account **from that source only** |
| per account ceiling | account | 50 failures in 15 minutes | password logins for that account **from every source** |

The client source is the same key the HTTP rate limiter uses
(`rate_limit_client_key`): it honours `server.trusted_proxies` and groups IPv6
clients by `server.http.ipv6_client_prefix_length`. Behind a reverse proxy that
is not listed in `server.trusted_proxies` every client shares the proxy's
address, so the per-source counter degrades to a per-account counter: configure
`trusted_proxies`.

Consequences, which are the point of the design:

- A stranger who fails five logins as `@alice` locks `@alice` out from the
  stranger's address, not from her own. Alice, logging in from another address,
  is not affected.
- Guessing spread over many addresses stops at the per-account ceiling. Past it,
  every password login for that account is refused, the account owner's
  included, until the window ends. This is the standard account-lockout
  trade-off, now reachable only by an attacker who can make 50 failed logins
  inside one window rather than 5.
- A refused login is `429 M_LIMIT_EXCEEDED` carrying `retry_after_ms`. It is
  refused before the password is checked, so a refused attempt neither counts
  nor spends Argon2id time, and a correct password during a lockout is still
  refused.
- A refusal that comes from load shedding (the Argon2id admission limit) is not
  a failed login and is not counted.

A window opens at a key's first failure. When the count reaches the limit the
window restarts at that failure, so the key stays refused for one full window
from the failure that tripped it. A key whose window has elapsed forgets its
failures. **A successful login clears only the per-source counter for the source
it came from.** It does not clear the per-account ceiling: otherwise an attacker
could spend 49 guesses, wait for the owner to log in, and start again.

All three numbers are configuration. The reload plan classifies them as reloadable, but
no live reload path is wired, so a change takes effect on restart:
`security.login_throttle.max_failures_per_source` (default 5, 1 to 1000),
`security.login_throttle.max_failures_per_account` (default 50, 1 to 100000, not
below the per-source limit) and `security.login_throttle.window` (default
`15m`, `1s` to `1440m`). See `docs/user-manual.md`.

### Bounded memory (AUTH-10)

Each table (`auth::FailureWindowTable`, `include/merovingian/auth/FailureWindowTable.hpp`)
holds at most 100 000 entries. A key is a fixed-size BLAKE2b-256 digest of the
counter kind and its parts, so a user ID chosen to be 60 KiB costs the same 32
bytes as a short one, and the account is length-prefixed so two different
(account, source) pairs cannot hash alike. Entries sit in a list ordered by the
time their window opened, which is also the order they expire in, so expiry pops
the front: each failure and each check is amortised O(1), never a scan of the
table. When a table is full, a new key evicts the oldest entry. The cap bounds
memory against a flood of distinct claimed user IDs; it means a flood of more
than 100 000 distinct IDs inside one window can push an earlier counter out
early, which the per-IP HTTP rate limit (20 requests a minute at the auth
tier) makes expensive. The tables are guarded by `HomeserverRuntime::mutex`.

### User-interactive auth is separate

`verify_local_user_password` (`src/homeserver/AuthService.cpp`) is the password
stage of every UI-Auth (UIA) flow: password change, account deactivation,
adding a 3PID, cross-signing key upload, and single/bulk device deletion. It is
reached only with a valid access token, so it has its own counter, keyed on
(account, device) with the same per-source limit and window. Two properties:

- Unauthenticated login failures never touch it. A stranger failing logins as
  `@alice` cannot stop her changing her password, deactivating, or deleting a
  device from a session she is already signed in on. (Sharing the counter, as
  an earlier version did, allowed exactly that.)
- UIA failures never feed the login counters. A stolen access token still has a
  bounded password-guessing budget through UIA (the fifth failed check on that
  device refuses the sixth with `429 M_LIMIT_EXCEEDED` and `Retry-After`), but
  spending it does not lock the owner out of logging in.

A correct password clears the device's UIA counter.

Single-device management selects the device ID from the HTTP path before `?`;
unrelated query text cannot become part of that identity. Password-UIA DELETE
retains the same authorization requirement and revokes the selected device's
sessions while preserving other devices. Real SQLite regressions exercise
public device login, the missing-proof challenge, successful deletion and
reopened device/session state.

### Audit

A refused login writes `login.throttled`, a failed one `login.rejected`. Both
can be triggered by anyone, so both pass through `observability::AuditRateGate`
(10 durable rows per kind per 60 seconds; the rest are counted and reported as
`suppressed=<n>` on the next row, and the diagnostic log line is still written
for every attempt). See `docs/observability-audit.md`.

## Security posture

The core auth policy module deliberately stays free of cryptographic password
hashing, token generation, and random number generation. The local homeserver
runtime now performs those operations through the reviewed LibSodium-backed
boundary rather than storing plaintext credentials or bearer tokens.

The boundary establishes these guarantees:

- Plaintext tokens are not a persistable representation.
- Token logging emits only redacted metadata.
- Revoked and expired tokens fail closed. Server-side token expiry is enforced on
  both access and refresh tokens via the configurable lifetimes above, distinct from
  revocation: an expired-but-not-revoked session is rejected with audit reason
  `token expired`.
- Revocation is one-way: a credential that has ever been revoked never
  authenticates again, and no database function may clear a `revoked` flag
  once set. See [ADR-0052](adr/0052-revocation-of-credentials-is-one-way.md).
- Locked accounts cannot pass the login policy gate; suspended accounts may
  still log in, and their new session is itself suspended and gated by the
  request-path `M_USER_SUSPENDED` check.
- The suspension allowlist matches on the **action segment** — the path segment
  immediately after the room ID — never as a substring of the whole path. The
  gate sees the raw undecoded target, and several room endpoints end in a
  segment the client chooses (`{txnId}` on `send`, `{stateKey}` on `state`), so
  a substring test let a suspended user name their transaction `redact` and send
  arbitrary messages. Anything added to this gate must be anchored to a segment
  the client cannot choose.
- The allowlist does not go beyond the actions the spec's permitted list names.
  Where the spec names specific endpoints, they are listed exactly rather than
  admitted by a related-looking prefix: the key endpoints a suspended account
  may use are `POST /keys/query`, `POST /keys/device_signing/upload`,
  `POST /keys/signatures/upload` and the `/room_keys/` backup subtree — not the
  whole `/keys` prefix, which also covers key upload and one-time-key claiming
  (participation, not verification).
- `PUT /rooms/{roomId}/redact/{eventId}/{txnId}` is implemented and admitted by
  the suspension allowlist. The endpoint checks the target event's sender and
  room, and rejects a suspended user attempting to redact someone else's event,
  or their own through another room, with `403 M_USER_SUSPENDED`. `join_room`
  refuses a suspended user as well, whatever path led to it. It composes an `m.room.redaction` through the local
  event path and records the transaction ID for idempotent retries. The
  request-level suspension gate alone cannot enforce target ownership; that
  check belongs in the endpoint.
- Token *rotation* is gated as well as token issue. `POST /refresh`
  authenticates with a refresh token, so it never reaches the request-path
  moderation gate — `refresh_local_session` therefore carries the locked-account
  check itself and answers `401 M_USER_LOCKED` with `soft_logout: true`. A
  suspended account may still refresh, deliberately: see
  [ADR-0058](adr/0058-a-suspended-account-may-still-refresh-its-access-token.md).
- A refresh token must name a device that still exists in the persistent store.
  A token that outlives its device row is refused rather than honoured; the
  runtime device map is a cache and is never repopulated from a refresh alone.
- Password login can be disabled per account.
- Device IDs reject whitespace/control-shaped values, and also `:`, `/`, `?` and
  `#`. A device ID is a component of other identifiers — key IDs are
  `<algorithm>:<device_id>`, and the ID is a path segment in
  `/devices/{deviceId}` — so those characters make the composed identifier
  ambiguous or unaddressable.
- UIAA challenges carry a random per-attempt session id, scoped to the endpoint
  that issued it, held in memory and TTL-pruned. A client-supplied
  `auth.session` is honoured only if this server issued it for that endpoint.
  Omitting it is the single-shot flow, which the spec permits: the client
  passes a session back only "if one is provided". An `m.login.dummy` request
  with no `session` therefore completes open registration in one request, as
  Complement's own blueprints do; a `session` this server did not issue is
  answered with the 401 challenge. See
  [ADR-0057](adr/0057-uiaa-sessions-are-in-memory-and-single-stage.md) and
  [ADR-0276](adr/0276-dummy-registration-needs-a-server-issued-session.md).
  The pool is shared (`max_uia_sessions`), so a session belongs to its owner (the authenticated user, or for
  `POST /register` the client address key) and is valid only for that owner. An owner holds at most 16; a further
  challenge replaces that owner's oldest. A full pool answers a new challenge `429 M_LIMIT_EXCEEDED` and never evicts
  another owner's live session (C45, [ADR-0683](adr/0683-uia-sessions-belong-to-an-owner-and-a-full-pool-refuses-instead-of-evicting.md)).
- A UIA stage that fails (a wrong account password on `POST /account/password`,
  `POST /account/deactivate`, `POST /account/3pid/add`, `DELETE /devices/{deviceId}`,
  `POST /delete_devices` and `POST /keys/device_signing/upload`) answers `401`
  with the challenge (`flows`, `params`, `session`) plus `errcode: M_FORBIDDEN`
  and `error`. A request that makes no attempt (no `auth`, or no password in it)
  gets the bare challenge. `uia_failure_body` in `ClientServerRuntime.cpp` adds the two
  fields; a new UIA endpoint uses it for a failed attempt.
- `POST /register` checks `username` before it starts UIA: `M_INVALID_USERNAME`,
  `M_USER_IN_USE` (taken, reserved, or an appservice sender) and `M_EXCLUSIVE`
  are `400` whatever `auth` holds ("Homeservers MUST perform the relevant checks
  and return these codes before performing User-Interactive Authentication").
  The checks run again after authentication. An omitted username is generated
  after UIA, so there is nothing to check before it.
- `POST /logout` deletes the device the token belongs to, and `POST /logout/all`
  every device of the user, as well as revoking the tokens (spec: "The device
  associated with the access token is also deleted"). A request that needs a
  token and has none is `401 M_MISSING_TOKEN`, a token the server does not
  recognise `M_UNKNOWN_TOKEN`, on logout as on every endpoint.
- Key API runtime records store route metadata and redacted payload summaries,
  not uploaded key material.
- Persisted key material is represented as server-blind sensitive JSON payloads
  and is not logged through prepared-statement summaries.
- Registration tokens are kept only as a keyed hash in the database, expire
  within 48 hours and may carry a use limit (ADR-0886). The token is shown once,
  in the mint answer; no log line, audit row or list answer holds it.
- OpenID tokens (`POST /user/{userId}/openid/request_token`) are hashed and
  persisted in a table structurally disjoint from `access_tokens`, with
  disjoint mint and lookup paths, so they can never authenticate an ordinary
  client-server request — see "OpenID tokens" above.

## Deliberately not included

These remain deferred:

- Full Matrix UI-auth fallback flows and account recovery endpoints.
- An HTTP admin bootstrap endpoint (the CLI flags `--bootstrap-admin-localpart` /
  `--bootstrap-admin-password-file` in `src/main.cpp`, backed by
  `homeserver::bootstrap_admin_user` in `src/homeserver/AuthService.cpp`,
  cover the bootstrap need at process start-up).

## Profile updates

Changing a display name or avatar updates the stored profile, sends updated
membership events to joined rooms, and refreshes presence. If any room update or
the presence write fails, the profile endpoint returns HTTP 500 `M_UNKNOWN` rather
than claiming the full update succeeded. The profile and some rooms may already
be updated. Retrying the same PUT repairs pending updates, skipping rooms whose
membership already carries the current profile; it does not duplicate their joins.
There is no automatic background retry queue for these failures.

Every `m.room.member` join this server signs for a local user carries only that
user's own profile. On a federated join the resident server's `make_join`
template supplies the membership, but any `displayname` or `avatar_url` it
contains is dropped before the local profile is added, so an unset local field
is left out rather than taking the resident server's value.

## OAuth 2.0 building blocks (`oauth`)

The built-in OAuth 2.0 API ([ADR-0812](adr/0812-the-oauth-2-0-api-is-built-into-the-homeserver.md), plan in
`todos/oauth-2-0-api.md`) is served in part (the sections below). The `oauth` module holds its pure parts, with no state, I/O or logging
([ADR-0768](adr/0768-the-oauth-module-is-pure-and-carries-the-wire-error-beside-core-error.md)); a refusal is an
`OAuthRefusal`, the wire `error` code beside a `core::Error` with fixed text. Rules: `src/oauth/AGENTS.md`.

- **PKCE** (`Pkce.hpp`): `S256` only; a canonical 43-character challenge, a verifier of 43 to 128 unreserved
  characters, compared in constant time.
- **Scope** (`ScopeParser.hpp`): `urn:matrix:client:api:*` and exactly one `urn:matrix:client:device:<id>` with an
  ID of 10 to 255 unreserved characters; unknown tokens dropped; 2048 bytes and 32 tokens at most
  ([ADR-0769](adr/0769-an-oauth-scope-needs-the-api-token-and-exactly-one-device-token-of-ten-or-more-unreserved-characters.md)).
- **Addresses** (`ParsedUri.hpp`, `ClientUri.hpp`, `RedirectUriRules.hpp`): a strict reader of our own, 2048 bytes,
  no fragment, userinfo or `%` in a host; redirect URIs validated per `application_type` at registration and matched
  byte for byte, a native loopback URI with any port
  ([ADR-0770](adr/0770-oauth-addresses-are-read-by-a-strict-reader-of-our-own-and-matched-byte-for-byte.md)).
- **Client metadata** (`ClientMetadata.hpp`): the RFC 7591 registration rules, public clients only, a canonical
  JSON form for the client ID of phase 4
  ([ADR-0771](adr/0771-oauth-client-metadata-rules-and-its-canonical-form.md)).
- **Pages** (`Page.hpp`, `PageHeaders.hpp`): one renderer whose parts take only escaped or compile-time text, and the
  headers every page carries
  ([ADR-0772](adr/0772-page-text-is-escaped-by-type-and-the-page-policy-names-only-a-validated-redirect-origin.md)).

## OAuth 2.0 storage (migration 002)

1.1.0 adds two tables (ADR-0776, ADR-0777, ADR-0778); nothing serves them yet, and the token tables are unchanged.

- `oauth_clients`: one row per registered client, its canonical metadata (at most 16 KiB), when it was registered
  and when it was last used. A client row is kept as first written; `last_used_at_ms` is written at most once a day.
  The hourly `retention-sweep` deletes a client with no session that has not been used for 30 days, at most 500 per
  transaction. A client with a session is never deleted.
- `oauth_sessions`: one row per OAuth device, keyed by (user ID, device ID), naming its client and granted scope (at
  most 2048 bytes). A device is an OAuth device exactly when it has a row. The row is written in the transaction that
  writes the device and its tokens (phase 6), and deleted in the transaction that deletes the device, which covers
  `POST /logout`, `POST /logout/all`, `DELETE /devices/{deviceId}` and `POST /delete_devices`. It is also deleted with
  the tokens wherever every token of its device is revoked and the device kept: a password change with
  `logout_devices`, a reset or account-page change, deactivation and refresh-token reuse. The hourly sweep deletes the
  row of a device that holds no live access or refresh token, before it judges the clients, so a client whose sessions
  all ended is idle and can be evicted or aged out (ADR-0808).

Neither table is read by the federation worker.

## OAuth 2.0 client registration

`POST /_merovingian/oauth2/register` (spec "Client registration", RFC 7591) is served while `server.oauth.enabled` is
true, without authentication, by `register_oauth_client` (`homeserver/OAuthClientRegistration.cpp`) under
`runtime.mutex`, with no network call:

- The body must be `application/json` (a `charset=utf-8` parameter is allowed), at most 16 KiB, and valid JSON;
  otherwise `400 invalid_client_metadata`. `oauth::ClientMetadata::validate` judges it; a refusal is a 400 with its
  code (`invalid_redirect_uri` or `invalid_client_metadata`).
- The client ID is a keyed BLAKE2b hash of the canonical metadata, under a key derived from the master key with its
  own label, as 43 URL-safe base64 characters (ADR-0779). The same metadata in any key order, with repeated list
  entries or ignored members, is the same client: a repeat finds its row and only touches its last use.
- The answer is `201` with `client_id`, `client_id_issued_at` (seconds, the row's first registration) and every
  registered value of `ClientMetadata::to_json()`, with `Cache-Control: no-store`. Locale-tagged values and
  `logo_uri` are not registered and not echoed.
- At most 10000 clients are held (`ClientApiLimits::max_oauth_clients`). At the cap a new client evicts up to 8
  least-recently-used clients that have no session and no pending authorisation; if that is not enough it is
  `503 temporarily_unavailable` and nothing is stored (ADR-0780). A client with a session is never deleted.
- Errors are `{"error", "error_description"}` from `oauth_error_response` (ADR-0781).
- `find_registered_oauth_client` reads a client back for later phases: unknown, unparsable or no longer valid metadata
  is "no client"; a row that fails validation is logged without its content.

## OAuth 2.0 authorisation building blocks (phase 5a)

Phase 5a adds what the authorisation pages of phase 5b call; no route serves them yet.

- **Pending authorisations** (`PendingAuthorisationStore`, ADR-0782): a validated authorization request kept in memory
  for 10 minutes under a fresh 32-byte identifier, returned once, of which only the hash is kept. It is found only with
  the identifier and the browser token, compared in constant time; a wrong token answers as an unknown identifier. At
  most 8192, and 16 per client address key; at a cap expired entries are purged, then the request is refused. Live
  entries are never evicted. The authenticated user is recorded on it, and it is consumed once.
- **Authorization codes** (`AuthorizationCodeStore`): 32 random bytes, kept as a hash, valid 60 seconds, bound to the
  client, redirect URI, PKCE challenge, user, device and scope. At most 8192, never evicted. Redemption answers fresh
  (with the grant), replayed (with the user and device, until the code's own expiry) or unknown.
- **The retention sweep and the registration cap** keep a client that holds a live pending authorisation or an
  unredeemed code (`oauth_client_has_pending_authorisation`, O(1)); the idle-client walk examines at most
  `max_idle_client_rows_examined` rows.
- **Password verification** (`verify_password_login`, ADR-0783) is the password check of `POST /login`, unchanged and
  shared: the failed-login throttle, the Argon2id admission slot, the dummy hash for an unknown user, the verification
  with `runtime.mutex` released and the re-validation, then the account-state gate (deactivated; locked; a suspended
  account may log in, as on `/login`). It creates no device and no token. Its outcomes are what `/login` tells apart:
  verified, invalid login, throttled (429 with a delay), busy (429 with a delay) and deactivated.
- **Account creation** (`create_local_account`, ADR-0783) makes `POST /register`'s username checks and every
  registration gate, with the caller's client key given to the registration policy, and creates no device, token or
  session. `POST /register` calls it with `127.0.0.1`, the address its policy has always been judged for. The
  registration token is checked and counted as for `POST /register` (ADR-0886): a successful account creation spends
  one use, and a refused one gives it back.
- **Form posts** are accepted only from this server's origin (`oauth::form_post_origin_is_accepted`, ADR-0784), the
  pages send `Referrer-Policy: same-origin`, and the query of an OAuth request is never logged (ADR-0786).

## OAuth 2.0 authorisation pages (phase 5b)

`GET` and `POST /_merovingian/oauth2/authorize` (spec "Authorisation code grant", RFC 6749 section 4.1) are served
while `server.oauth.enabled` is true, before the authentication gate, by `handle_oauth_authorize`
(`homeserver/OAuthAuthorization.cpp`). The pages are pure functions in `oauth/AuthorizationPages.cpp`, and the redirect
address is built by `oauth::authorization_redirect_address`, which percent-encodes every value except the unreserved
characters.

- **The request (`GET`).** An unreadable query, a missing or unregistered `client_id`, or a `redirect_uri` that
  `match_redirect_uri` does not find among the client's is a `400` page: nothing is sent to an address that was not
  validated. After that every refusal is a `302` to the requested redirect URI with `error`, a fixed
  `error_description` and `state`, in the query or the fragment as `response_mode` says (the query when it is absent
  or invalid). In order: a `state` over 2048 bytes (`invalid_request`, without the state); `response_type` absent
  (`invalid_request`) or not `code` (`unsupported_response_type`); a client not registered for `authorization_code`
  (`unauthorized_client`); `response_mode` other than `query` or `fragment`; PKCE other than `S256` with a valid
  challenge (`invalid_request`); a scope `parse_scope` refuses (`invalid_scope`); `prompt=none` (`login_required`,
  since every authorisation asks for the password, ADR-0787) or a `prompt` other than `consent`, `login`,
  `select_account` or `create` (`invalid_request`). `response_mode=query` is accepted for an `https` redirect URI
  (ADR-0789). A `login_hint` of `mxid:` and a user ID of this server, or a bare valid localpart, prefills the username.
- **The browser binding (ADR-0788).** The request is kept as a pending authorisation bound to the cookie
  `__Host-mv-oauth` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=600`), whose value is 64 hex digits
  from `make_oauth_secret`; a browser that already carries a well-formed value keeps it. The pending identifier is the
  hidden `pending` field of every form, and works only with that cookie. At most 16 pending authorisations per client
  address (`rate_limit_client_key`) and 8192 in all; past that the request is a `503` page.
- **The pages (`POST`).** A form post is refused with a `403` page unless `Origin` is this server's origin and
  `Sec-Fetch-Site`, when sent, is `same-origin`; with a `400` page unless it is `application/x-www-form-urlencoded`;
  and with the `400` "Sign-in expired" page, with no redirect, unless the `pending` field and the cookie name a live
  entry. A header sent twice counts as absent. `login` runs `verify_password_login` (the throttle of `POST /login`
  is shared: failures from one address count against both), `register` runs `create_local_account` when
  `security.registration.enabled` (the registration token is asked for only when required), and both lead to the
  consent page, which names the client, its `client_uri` host, where the browser goes next, the account and the
  device ID, says the application gets full access, links the client's policy and terms, and warns when the device
  already exists. A wrong password or unknown user is one `401` message; throttled is `429` and busy `503`, both with
  `Retry-After`. `approve` spends the entry, judges the account again (`account_sign_in_gate`) and redirects (`303`)
  with `code` and `state`; `deny` redirects with `access_denied`. A refused code store is `temporarily_unavailable`.
- **What it leaves.** An approval leaves one authorization code (60 s) and nothing else: no device, token or
  `oauth_sessions` row; the token endpoint creates those. No browser session is kept: every authorisation asks for
  the password (ADR-0787).
- **A password change ends a sign-in in progress (ADR-0807).** Signing in records the user's credential stamp
  (`user_credential_stamp`: `oauth_secret_hash` of the stored password hash) on the entry; it travels with the code
  and the device authorisation's approval. `approve` (every kind: the code, the device sign-in, the hand-off) and the
  token endpoint's code and device-code grants compare it in constant time after `account_sign_in_gate`. Any password
  change, reset or deactivation since makes it differ: the expired page on a page, `invalid_grant` at the token
  endpoint, and the entry or code is spent. Logged `oauth.authorization.credentials_changed` (client and user only).

## OAuth 2.0 token and revocation endpoints (phases 6 and 7)

`POST /_merovingian/oauth2/token` (`handle_oauth_token`, `homeserver/OAuthTokenEndpoint.cpp`) and
`POST /_merovingian/oauth2/revoke` (`handle_oauth_revoke`, `homeserver/OAuthRevocation.cpp`) are served while
`server.oauth.enabled` is true (404 `M_UNRECOGNIZED` otherwise), before the authentication gate, in the
`auth_sensitive` rate tier. The body is `application/x-www-form-urlencoded` (a `charset=utf-8` parameter is accepted),
read with `core::FormFields`; anything else is 400 `invalid_request`. Every answer is an OAuth JSON answer with
`Cache-Control: no-store` and the usual CORS headers. Only public clients exist: `Authorization: Basic` is 401
`invalid_client` with `WWW-Authenticate: Basic`, and a `client_secret` field 400 `invalid_client` (ADR-0791).

- **Authorization code grant.** In order: `client_id`, `code`, `redirect_uri` and `code_verifier` present; the client
  registered (`invalid_client`) for `authorization_code` (`unauthorized_client`); the verifier well formed
  (`invalid_request`, the code is not spent); the code redeemed (unknown: `invalid_grant`); the client ID, the redirect
  URI byte for byte and the PKCE `S256` verifier matched (`invalid_grant`, the code is spent); then
  `account_sign_in_gate`, the credential stamp of the sign-in (ADR-0807) and the login's device checks
  (`invalid_grant`). `grant_oauth_session` (`AuthService.cpp`)
  shares `admit_device_login` and `mint_login_token` with `login_local_user_by_id`, and `database::store_oauth_grant`
  writes the device (named after the client's `client_name` when it is new and fits the 256-byte cap), the deletion of
  the device's earlier tokens and OAuth row, both new tokens, the `oauth_sessions` row and the `oauth.session.granted`
  audit row (actor the user, target the client, reason the device) in ONE transaction (ADR-0792). The device then joins
  the runtime's device list as after `POST /login`. The answer is 200
  `{access_token, token_type: "Bearer", expires_in, refresh_token, scope}`.
- **Access token lifetime.** Always finite: `security.access_token_lifetime_ms`, or one hour when it is 0
  (`oauth::access_token_lifetime_ms`, ADR-0791). The refresh token takes `refresh_token_lifetime_ms`.
- **A replayed code** is `invalid_grant` and ends the session that code produced, if the device's `oauth_sessions` row
  is still that one (its client and its process-unique `created_at_ms`, recorded on the code); a later grant on the same
  device is left alone (ADR-0792). Logged `oauth.code.replayed` at warning level and audited when a session ended.
- **Refresh token grant.** `refresh_token` and `client_id`, the client registered for `refresh_token`, then
  `refresh_local_session` with the client ID: the token's device must hold an `oauth_sessions` row for that client,
  checked before anything is rotated. The legacy `POST /refresh` refuses a token whose device holds a row, as an unknown
  token (ADR-0793). A refusal is 400 `invalid_grant`, a storage failure 500 `server_error`. `scope` is ignored.
- **Legacy login on an OAuth device.** `POST /login` on a device that holds an `oauth_sessions` row deletes the row in
  the login's own transaction: the device becomes a legacy session.
- **Revocation.** `token` is required (`invalid_request`); `token_type_hint` and `client_id` are ignored. The token is
  looked up as a live access token or an unrevoked, unexpired refresh token (`revocable_session_of_token`). Not found:
  200 with an empty body. Found, OAuth or legacy: `end_device_session_and_announce` ends the session as `POST /logout`
  does (every token of the device revoked, the device and its `oauth_sessions` row deleted, the deletion announced),
  audited `oauth.session.revoked`, then 200 with an empty body. There is no 401 case (ADR-0795).
- **User-Interactive Authentication.** An OAuth session holds no password the client can be asked for. Every endpoint
  that asks for UIA with an access token (`POST /login/get_token`, `POST /account/password`, `POST /account/deactivate`,
  `POST /account/3pid/add`, `DELETE /devices/{deviceId}`, `POST /delete_devices`) answers it 403 `M_FORBIDDEN` naming
  the account page (`oauth_session_uia_refusal`); an application service is exempt. `POST /keys/device_signing/upload`
  needs no UIA for any session when no master key is held or when every key sent matches the held one, nor for an
  application service (spec v1.11 and v1.17; ADR-0794). A change of held keys from an OAuth session is the `m.oauth`
  stage (see "OAuth 2.0 account pages").
- **Logging.** Under `oauth`: `oauth.token.refused` (debug: grant type, error, client ID), `oauth.session.granted`,
  `oauth.session.persistence_failed`, `oauth.refresh.refused`, `oauth.code.replayed`, `oauth.revocation.refused` and
  `oauth.revocation.accepted`, with `user_id`, `device_id` and `client_id` only. Never a code, a verifier or a token.

## OAuth 2.0 account pages (phase 8)

`GET` and `POST /_merovingian/account` (`handle_account_page`, `AccountPage.cpp`) are the account management web UI
the spec's "Account management" names: `account_management_uri` and all six `org.matrix.*` actions in the metadata.
`404 M_UNRECOGNIZED` while `server.oauth.enabled` is false; another method is 405.

- **Session (ADR-0796).** `AccountSessionStore` (`HomeserverRuntime::account_sessions`), in memory: 15 minutes from
  sign-in, never extended, under `oauth_secret_hash` of a 32-byte secret sent as `__Host-mv-account` (`Secure`,
  `HttpOnly`, `SameSite=Strict`, `Max-Age=900`). 4096 sessions, 4 per user (a fifth sign-in ends the user's oldest; at
  the total cap a sign-in is 503). Each signed-in form carries a form token, BLAKE2b of a label and the secret,
  compared in constant time. A session whose user no longer passes `account_sign_in_gate` ends at once.
- **Sign-in.** `verify_password_login` with `rate_limit_client_key`, so it shares the `POST /login` throttle; a 429
  carries `Retry-After`. A sign-in always issues a fresh session and ends the one the old cookie named, then answers 303
  to the page asked for. `action` (one of the six) and `device_id` (only for the two device actions, only a valid
  device ID) are carried through the form in hidden fields; anything else is ignored.
- **Form posts.** Refused 403 unless `form_post_origin_is_accepted` accepts `Origin` and `Sec-Fetch-Site`, before the
  body is read; then `application/x-www-form-urlencoded`, then the cookie's live session and its form token.
- **Devices.** Read through the user's device index; a device ID the user does not hold, unknown or another user's,
  is the same 404 page. Signing out a device is `delete_device_and_announce`, the core of `DELETE /devices/{deviceId}`
  (ADR-0798).
- **Password change (ADR-0798).** The current password is checked with `verify_password_login`, the new one twice.
  `change_password_on_account_page` shares the email reset's core, `replace_password_without_device`: every access,
  refresh and OpenID token and every pusher of the account goes, devices stay; the page also erases the user's login
  tokens. Audited `auth.password_changed`. Only an active account can change its password here: a suspended one is refused, as
  in the client API, also when the suspension comes while the current password is checked.
- **Deactivation.** The password again, then `deactivate_user_account` and `finish_account_deactivation`, the core of
  `POST /account/deactivate`.
- **Ending page access.** `end_account_page_access` ends every account-page session of the user and withdraws any
  cross-signing reset approval; `change_local_user_password`, the reset, the page change and `deactivate_user_account`
  call it.
- **Cross-signing reset (ADR-0797, ADR-0799).** The reset page records `CrossSigningResetApprovals::approve` (10
  minutes, one per user) and audits `cross_signing.reset_approved`. A replacing upload from an OAuth session is
  answered 401 with two flows, `m.oauth` and its pre-standard name `org.matrix.cross_signing_reset`, each with the URL
  `<account page>?action=org.matrix.cross_signing_reset` in `params`, and a UIA session of purpose
  `cross_signing_reset`: the session the request named if it is live, else the user's newest live one, else a new one,
  so a client that polls holds one session. With a live approval, a retry with no `auth`, an `auth` without `session`,
  or one naming that session, with `type` absent or either stage name, takes the approval; it goes back unless the keys
  are stored, and a stored upload audits `cross_signing.reset_used`. A `session` this server did not issue for this,
  and a password stage, get the challenge; a password from an OAuth session is never checked; a legacy session keeps
  `m.login.password` and never touches an approval.
- **The device that asked (ADR-0809).** The challenge URL also carries `&device_id=` with the requesting device (the
  spec lets a Matrix-specific action take it). When that names one of the signed-in user's own OAuth devices, the reset
  page names the device and its client and its form carries the ID: the approval is bound, and only that device's
  upload takes it (another device's poll gets the challenge and leaves it). Any other `device_id` is ignored and never
  shown; the page then says that any application signed in through this server's sign-in page can use the permission,
  and the approval is unbound as before. A posted `device_id` that is no longer one of the user's OAuth devices is a
  400 page with nothing approved.
- **Logging.** Under `oauth`, `account.page.*` events with `user_id` only. Never a password, a cookie, a form token or
  the query (`sanitized_http_target` drops it, ADR-0786).

## The legacy API beside OAuth 2.0 (phase 9)

- **Switch (ADR-0813, ADR-0801).** `server.oauth.legacy_api_enabled=false` stops the legacy API listing logins and
  issuing users new sessions. `legacy_auth_refusal` (`LegacyAuthPolicy.cpp`) is the one decision, asked by `GET /login`,
  `POST /login`, `POST /register`, both SSO redirects and `POST /login/get_token`: `GET /login`, a user's login, the SSO
  redirects and `get_token` answer `404 M_UNRECOGNIZED`; `m.login.application_service` on `POST /login`, and an
  application service's registration without `"inhibit_login": true`, answer `400 M_APPSERVICE_LOGIN_UNSUPPORTED`; a
  user's registration answers `403 M_FORBIDDEN`, before User-Interactive Authentication. `m.get_login_token` reports
  `enabled: false`. With the key true (the default) no answer changes.
- **What carries on.** Sessions already issued, `/refresh`, `/logout`, `/logout/all`, User-Interactive Authentication
  and every authenticated endpoint; the username availability and registration-token validity checks, the email and
  phone token requests, and password reset by email, none of which issues a session.
- **Hand-off (P10, ADR-0802).** With both APIs on (`legacy_login_hand_off_enabled`), `GET /login` adds `m.login.sso`
  with `oauth_aware_preferred: true` (and `m.login.token` if get_token did not), and both SSO redirects call
  `handle_login_hand_off` (`OAuthAuthorization.cpp`). `redirectUrl` must pass `oauth::hand_off_redirect_target`
  (`https`; `http` on a loopback host; a private-use scheme with no authority; the allowlist when set), else a 400 page. A
  `PendingAuthorisation` of kind `login_token_hand_off` is started by the same `start_sign_in` as `/authorize`, and its
  forms post there: the shared cookie, Origin check, pending cap, login throttle and account creation. After the
  password a confirmation page (`page_headers(target)`) names the account and the destination (its host and port, or
  the private-use scheme). `approve` re-reads the
  address, runs `account_sign_in_gate` and the credential stamp check (ADR-0807), mints 32 random bytes into `LoginTokenStore` for
  `hand_off_login_token_lifetime_ms` (30 s, under the get_token caps), audits `auth.login_token.issued` with reason
  `hand_off`, and answers 303 to `oauth::hand_off_return_address` (old `loginToken` parameters removed). `deny` answers
  a page. `POST /login` `m.login.token` redeems from that store when get_token or the hand-off is on.
  `complete_sso_login` is not used: it needs `server.sso.*`, which cannot be set with OAuth on.

## OAuth 2.0 device authorization grant (phase 10)

Served only while `server.oauth.enabled` and `server.oauth.device_grant_enabled` are both true; otherwise the routes are
`404 M_UNRECOGNIZED` and the token endpoint answers the grant `unsupported_grant_type` (P11, ADR-0804 to ADR-0806).

- **Device endpoint.** `POST /_merovingian/oauth2/device` (`handle_oauth_device_authorization`,
  `OAuthDeviceAuthorization.cpp`) takes the form body the token endpoint takes: a registered client (`invalid_client`)
  listing `urn:ietf:params:oauth:grant-type:device_code` (`unauthorized_client`) and the spec scope (`parse_scope`).
  It answers `device_code` (32 random bytes), `user_code` shown as `XXXX-XXXX`, `verification_uri`
  (`/_merovingian/oauth2/link`), `verification_uri_complete` (the same with `?user_code=`), `expires_in` 600 and
  `interval` 5. A full store is `503 temporarily_unavailable`.
- **Store (ADR-0805).** `DeviceAuthorisationStore` (`HomeserverRuntime::oauth_device_authorisations`), in memory, under
  the hash of the device code, with an index by the hash of the user code; 4096 entries, 8 per client address key,
  never evicting a live one. A live entry keeps its client from the retention sweep and the registration cap
  (`oauth_client_has_pending_authorisation`). User codes are eight of `BCDFGHJKLMNPQRSTVWXZ`, drawn by rejection
  sampling and unique among live entries; `oauth::normalise_user_code` reads them in any case with `-`, space, `.` and
  `_` skipped, and refuses anything else.
- **Link page.** `GET /_merovingian/oauth2/link` sets the `__Host-mv-oauth` cookie and prefills a `user_code` that reads
  as one; it looks nothing up. The form post is checked for its origin, then the cookie (without one: the form again
  with a cookie, not counted), then `UserCodeAttemptThrottle`: five wrong codes from an address in ten minutes block it
  until the ten minutes end (429, no lookup). A wrong, expired or answered code is one 400 page. A right one starts a
  `PendingAuthorisation` of kind `device_authorization` on the login page through the same `start_sign_in` as
  `/authorize`; its forms post there, with the same Origin check, cookie, pending cap and login throttle.
- **One browser (ADR-0806).** Typing the right code attaches the browser to the entry for two minutes, renewed when its
  user signs in. Another browser is answered 409 with `Retry-After` until the lease lapses, and then takes over: the
  earlier browser's sign-in ends with the "Device sign-in ended" page. Only the browser holding the latest attachment
  can answer.
- **Consent.** A device sign-in never offers or accepts registration (403). After the password the consent page warns
  first that a different device is being signed in and to deny a code someone else sent, then shows the code, the
  client's name and `client_uri` host, the account and the device ID, the full-access statement and the replacement
  notice. `approve` spends the pending entry, judges the account again (`account_sign_in_gate`; a refused account
  releases the device entry), records the answer and shows "return to your other device"; `deny` records a denial.
  Nothing is redirected; the device learns the answer by polling.
- **Token grant.** `grant_type=urn:ietf:params:oauth:grant-type:device_code` with `device_code` and `client_id`: the
  client checks of the device endpoint, then the store: `expired_token` (unknown, expired or already redeemed),
  `invalid_grant` (another client's code), `access_denied`, `slow_down` (sooner than the interval since the last poll;
  the interval grows by five seconds for good), `authorization_pending`. An approved code is redeemed once:
  `account_sign_in_gate` again, the credential stamp of the approval (`invalid_grant` after a password change,
  ADR-0807), then `grant_oauth_session` and the same answer as the code grant.

## Next starting points

1. Preserve the reviewed libsodium boundary for random token generation and password hashing as auth flows expand.
2. Extend conformance fixtures beyond the beta auth/device/key happy paths into
   UI auth, interactive auth, and negative-device-list cases.

`/keys/upload` validates that every one-time and fallback key carries a signature by the
device's own Ed25519 identity key, rejecting unverifiable keys with `400 M_INVALID_SIGNATURE`.
This prevents stale device rows from leaving behind signed keys that no peer can verify at
`/keys/claim` time, which would block the Olm session for the whole room's Megolm distribution.
