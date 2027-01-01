# Threat Model

## Initial attacker categories

- Malicious local users
- Malicious federated homeservers
- Remote resource exhaustion attackers
- Database exfiltration attackers
- Media upload attackers
- Malicious reverse proxies
- Supply-chain attackers
- Compromised administrators
- Malicious or compromised local process (e.g. a compromised federation worker)

## High-risk surfaces

- Federation transaction parsing
- Federation room-scoped reads (`state`, `state_ids`, `event`, `backfill`, `get_missing_events`)
- Per-room server ACL enforcement (`m.room.server_acl`)
- Canonical JSON
- Event authorization
- State resolution
- Device and key APIs
- E2EE /keys/upload signature validation (verifies one-time and fallback key signatures against the device's own identity key, rejecting unverifiable keys with 400 M_INVALID_SIGNATURE)
- E2EE /keys/upload storage caps: one-time keys per device and fallback-key algorithms per device (`max_fallback_keys_per_device`, GHSA-3p9g-gpvx-2cx9, ADR-0594), refused whole with 400 M_TOO_LARGE before anything is stored
- Token handling
- The OAuth 2.0 API (1.1.0): the server's own HTML pages, unauthenticated client registration, the authorization,
  token, revocation and device endpoints, and the account pages (see "OAuth 2.0 API" below)
- The operator surface (`/_merovingian/admin/*`): one route table (`observability::admin_routes()`) that the dispatcher, the router and the rate limiter all read (ADR-0504); administrators can lock, suspend and permanently deactivate accounts (`confirm` required, ADR-0506); there is no route that stops the process (ADR-0505); it is served only on its own loopback or private listener, and every use of administrator authority needs a TOTP step-up of the session (ADR-0887)
- Server signing-key persistence
- Media handling
- Image decoding (thumbnail generation; isolated in a sandboxed worker)
- Outbound requests (SSRF via federation discovery and remote media fetch)
- URL previews (`preview_url`: the server fetches a URL any authenticated user names; off by default)
- Application Service API (outbound transaction delivery, deliberately not
  SSRF-filtered; namespace matching; masquerading)
- Identity Service client (outbound `store-invite`/`bind`/`unbind`/`requestToken`)
- Push gateway delivery (outbound, client-supplied URL, limited to an operator allowlist of gateway hosts)
- The built-in LiveKit token service (1.1.3): the LiveKit API secret, tokens handed to clients, the `CreateRoom` and
  `GetParticipant` calls to the operator's LiveKit, the federation `rtc/livekit/get_token` route in both directions, the
  delegated delayed leave and the LiveKit webhook (see below)
- A LiveKit SFU the Linux packages set up on the same host (1.1.3): its own account, its service unit, the shared
  secret's two files and the setup helper that writes them (see below)
- Email pushers (outbound SMTP to an operator-configured relay; a client-supplied recipient address)
- Federation worker IPC channel (local process boundary)
- MSC4186 sliding-sync connection state (client-chosen `conn_id`)
- Config parsing
- Database migrations

## Trust boundaries

Each attacker class reaches the server through a specific boundary. The gate at
that boundary must run, fail-closed, before any state is touched.

```mermaid
flowchart TB
    localuser["Malicious local user"]
    peer["Malicious federated server"]
    proxy["Malicious reverse proxy"]
    uploader["Media upload attacker"]
    localproc["Malicious local process<br/>(on same host)"]

    subgraph trusted["Trusted: validated server state"]
        state[("Persistent store + runtime state")]
    end

    clientgate["Client edge gate<br/>token auth · rate limit · bounded parse"]
    fedgate["Federation edge gate<br/>X-Matrix sig · PDU hash+sig · auth rules"]
    headergate["Header/transport validation<br/>no test-only auth on prod listener"]
    mediagate["Media decode boundary<br/>sandboxed worker · decode-bomb guard"]
    ipcgate["IPC channel gate<br/>master-key-authenticated KX · AEAD frames · verified identity only · no secrets in transit"]

    localuser --> clientgate --> state
    peer --> fedgate --> state
    proxy --> headergate --> clientgate
    uploader --> mediagate --> state
    localproc --> ipcgate --> state
```

| Attacker | Primary surface | Key mitigation |
|---|---|---|
| Malicious local user | Client-server API | Access-token auth, login-enumeration-resistant errors, rate limits, bounded parsers |
| Malicious federated server | Federation transactions | X-Matrix verification, per-PDU content-hash + sender-domain Ed25519 checks, auth rules before persist, EDU origin-ownership checks, and per-room `m.room.server_acl` enforcement on protected endpoints and inbound PDUs/EDUs |
| Remote exhaustion attacker | Listeners, queues, parsers | Bounded queues, rate limiting, resource limits, circuit breakers, connection dispatcher: no worker waits on an idle or unreadable connection or on a client that does not read its response (ADR-0970), per-client worker share, minimum body rate, per-connection request and lifetime caps (ADR-0077) |
| Media upload attacker | Image decoding | Out-of-process seccomp/rlimit-sandboxed worker, pixel-count decode-bomb guard, MIME sniffing, quarantine |
| Malicious reverse proxy | Header/transport trust | Production listener rejects test-only credential encodings; response header validation; public listeners require TLS and cannot declare a local reverse proxy, while loopback cleartext requires an explicit `reverse_proxy=true` declaration |
| Malicious local process | IPC channel sniffing | Master-key-authenticated `crypto_kx` handshake (#318) + AEAD encryption; no filesystem socket path; signing key never loaded in worker and never forwarded over IPC (#317), and the worker holds no signing capability at all — no `sign_request` frame, a refusing provider (ADR-0078); main verifies inbound X-Matrix signatures and forwards only the verified peer identity — the raw peer `access_token`/`Authorization` never crosses IPC (#323) |
| Malicious federated server | Federation worker IPC channel | Frames are valid UTF-8 by construction and request bytes cross losslessly (ADR-0321); a frame whose payload does not parse fails one request, not the channel (ADR-0322); identifiers are grammar-checked before they are looked up or relayed; the supervisor replaces a worker whose main-side channel died (ADR-0323) (F-35, F-09, F-08) |
| DB exfiltration attacker | Persistence | Prepared statements only, runtime/migration role separation, audit redaction; at-rest encryption for the server signing secret when a master key is configured; Argon2id hashing for registration tokens |
| Supply-chain attacker | Dependencies, release | Vendored/pinned subprojects, secret scanning, SBOM; signing/provenance tracked in production milestone |
| Compromised administrator | Admin surface | Audited admin actions; a stolen administrator token or password alone holds no administrator authority, which needs a TOTP step-up of that session (ADR-0887); the operator routes are reachable only on the admin listener; richer admin authZ tracked as a gap |

## Mitigations applied

- **MED-4, local thumbnail revalidation in progress:** moderation could complete
  while an unlocked decoder was running, yet its finished PNG was returned from
  an earlier admission. Local thumbnail requests now retain owned media/storage
  identity and recheck the source record after decoding, before publication or
  served accounting. Quarantined/removed records fail closed even when another
  available record shares the same blob; database-read identity is not borrowed
  from a mutable repository record. The real SQLite/socket/worker-gate regression
  reproduces quarantine and removal leaks while concurrent `/versions` and admin
  controls pass. Normal GREEN, independent review and fresh combined verification
  are pending. Remote-source identity, output caching, per-user decode limits and
  strict trust-policy revocation are outside this slice; MED-4 remains partial.
  See proposed ADR-0145.

- **MED-7, bounded admission repair:** an authenticated remote homeserver could
  retrieve otherwise available local media despite a persisted media-policy
  denial. The federation provider now applies the existing media decision before
  repository resolution or blob reads, refusing with no bytes/content type and
  no successful multipart envelope. A genuine signed-request SQLite regression
  reproduced the bypass, checks durable admin denial plus an unaffected control,
  and verifies recovery after rule deletion. Configured-unavailable media-hook
  behavior is also covered directly at the provider, independently of the
  federation-wide hook. Independent review passes; the fresh normal full suite
  completes 56 OK, all return codes zero, with 1,026 frozen files unchanged.
  Live policy-server HTTP responses and policy-change-during-I/O revocation are
  outside the demonstrated boundary. This is not whole-audit or release
  acceptance. See ADR-0144.

Specific issues found and fixed, in the order they landed. Each entry names the
threat it closes; the controls above are the standing defences these reinforce.

- **Unsolicited unknown-room event retention (FED-11, 0.12.16):** valid
  signatures no longer authorize unlimited rejected-event storage for rooms
  with no current local join/invite/knock interest. Admission occurs before
  stream allocation, history fetches and persistence. Active outbound joins
  use bounded transient room queues, dropped on failure and drained only
  after verified state and local membership commit (ADR-0089). Solicited
  bootstrap/backfill paths remain explicit rather than privileges claimed by
  incoming event content. Focused regression and lifecycle tests pass;
  combined full-suite verification is pending.

- **A secret file readable by local users while it was made (security audit run-1).** The manual wrote the PostgreSQL
  URI, with its password, before it restricted the file, so a local user who watched the directory could open it in
  between. Its recipes now create each secret file owner-only and empty first, and a test runs them (ADR-0972).
  **Residual risk:** an operator who used the old recipe has to change the password.
- **Database credentials absent at startup (DB-3, 0.12.16):** PostgreSQL is
  the production default, so silently replacing an unavailable connection with
  an in-memory store could acknowledge security-sensitive state that disappears
  on restart. PostgreSQL startup now fails when the URI file cannot be read or
  is empty. Tests select a separate programmatic in-memory backend explicitly;
  the config parser still accepts only PostgreSQL and SQLite.

- **Production federation-listener auth confusion:** the production federation
  listener previously accepted a pipe-delimited fixture token format in
  addition to real `X-Matrix` authorization headers. A request path that is
  reachable from production traffic must not share test-only credential
  encodings. Fixed by accepting only `Authorization: X-Matrix ...` on
  `handle_federation_http_request()`.

- **Login enumeration and unkeyed token-hash leakage:** unknown users and bad
  passwords returned distinct external login errors, and bearer tokens were
  stored as unkeyed `token-hash:v2` digests. Fixed by always performing a
  password-verification step, collapsing external failures to `invalid login`,
  and issuing keyed `token-hash:v3` digests while retaining v2 lookup
  compatibility for existing persisted rows.

- **Registration validation-session memory growth:** repeated
  `/register/*/requestToken` calls could allocate unbounded validation-session
  entries. Fixed by pruning stale sessions and enforcing per-remote/global
  caps before allocating a new session.

- **Inbound EDU spoofing and parser ambiguity:** receipt, presence, and
  device-list EDUs were interpreted with ad hoc string scanning, allowing
  mismatched origin/user ownership checks to be skipped and spec-shaped receipt
  `event_ids` arrays to be misread. Fixed by parsing canonical JSON objects and
  rejecting `user_id`s whose server name does not match the sending origin.

- **Response-header injection through runtime metadata:** response headers were
  appended without shared validation. Fixed by validating header names/values
  before storing or formatting them and by emitting `X-Content-Type-Options:
  nosniff` on every response.

- **Relayed PDU signature bypass (C1):** `authorize_federation_pdu` previously skipped
  Ed25519 verification for PDUs whose sender domain differed from the transport origin
  (i.e., relayed PDUs). A malicious relay could persist events attributed to any user on
  any server. Fixed by resolving the sender domain's signing key via `remote_key_resolver`
  before authorizing; fail-closed when the resolver is wired but cannot produce a key.

- **Relayed sender-key resolution amplification (FED-10):** an authenticated
  relay could trigger discovery/key resolution for many event sender domains
  without origin bootstrap's admission controls or failure cache. Core inbound
  network-capable sender lookups share the source budget, runtime in-flight cap and server/key
  negative cache, including parallel and authorization fallback paths. Cache-only
  verification reads remain available when outbound resources are exhausted.
  A fresh key is not proof that discovery is cached: unknown-origin full resolution
  is still admitted, while known-peer key rotation reuses established discovery
  state. Cached paths never release another request's reservation. Resolver/permit
  lifetimes are exception-safe. Scope and rejected alternatives are recorded in
  [ADR-0132](adr/0132-separate-cached-verification-keys-from-budgeted-discovery.md).

  Local admission denial is kept separate from remote failure: core inbound
  sender/authorising-key overload returns retryable 503 without changing relay
  trust or accepted-transaction dedup. Genuine failures retain their penalties,
  including in mixed transactions. See [ADR-0133](adr/0133-preserve-local-key-admission-denial-separately-from-remote-failure.md).
  Main IPC PDU/membership/invite re-verification now shares the admitted key-only
  helper. Cache misses use main's common unknown-source quota, not an address
  asserted by the worker, and local denial defers before mutation. Real encrypted
  in-process IPC regressions exercise all three paths, quota/capacity denial,
  unchanged-relay retry, cache identity/validity and bounded negative caching.
  See [ADR-0134](adr/0134-share-key-admission-with-main-worker-relay-verification.md).
  Independent source-only review approved the main boundary. Backfilled-event,
  snapshot and auth-chain verification now also uses the admitted helper and
  common unknown-source bucket; local denial stops subsequent recovery calls
  and preserves the PDU overload result instead of ordinary missing state.
  Its real TLS/SQLite regression was RED (13 failed checks) then GREEN; the
  extension passed fresh full-suite verification and independent source-only
  review. Additional sticky-denial/partial-progress tests and end-to-end worker
  socket-HTTP overload coverage remain before whole-finding closure. See
  [ADR-0135](adr/0135-preserve-key-admission-denial-through-backfill-recovery.md).

- **Malformed-first-PDU worker bypass (FED-9):** the EDU-only `/send` shortcut
  inferred no persistent events from a missing first-PDU room ID. With workers
  enabled, a malformed first PDU followed by real PDUs could therefore enter
  main's request handler. Classification now requires an explicitly empty PDU
  array to bypass; malformed first-PDU transactions retain the empty shard key,
  skip the proxy's room-sync fallback and dispatch through worker shard zero.
  Main's JSON-envelope parsing and other existing fallback paths are unchanged.
  See [ADR-0131](adr/0131-keep-malformed-first-pdu-transactions-inside-worker-shard-zero.md).

- **Thumbnail worker descriptor leak + privilege-escalation surface:** the parent forked the
  image decoder with `pipe()` (descriptor leak) and did not close other inherited descriptors
  or set `PR_SET_NO_NEW_PRIVS` before `execv()`. A compromised worker could access unrelated
  parent sockets/files or escalate via a setuid helper. Fixed by creating pipes with `O_CLOEXEC`,
  sweeping all non-stdio descriptors in the child, and setting no-new-privs before exec.

- **Missing event-auth before persist (C2):** The production `pdu_sink` persisted inbound
  PDUs without calling `authorize_event_against_auth_events`. A federated peer could
  persist events that violate the room's power-level and membership rules. Fixed by running
  full event-authorization against the room's current resolved state before persistence.

- **Server signing secret stored plaintext at rest:** the Ed25519 server signing
  secret seed was persisted as a base64 plaintext value in the database, so a DB
  exfiltration attacker could forge federation signatures and impersonate the
  server. Fixed by encrypting the seed with `secret_box` under a domain-separated
  XSalsa20-Poly1305 key derived from `security.secrets.master_key_file`. The
  transparent plaintext fallback that remained for deployments without a master
  key was itself a hole — an attacker who could exfiltrate the database of an
  unconfigured server got the signing key regardless — and was removed in 0.12.5:
  both first generation and rotation now fail closed, and the server refuses to
  start without a usable master key. Legacy plaintext rows are still read so
  existing deployments keep federating until they rotate.

- **SSO `redirectUrl` allowlist matched by unbounded prefix:** the allowlist
  check was a bare `starts_with()` with no origin or path boundary, so an
  operator entry naming a bare origin (`https://client.example.com`) also
  matched `https://client.example.com.evil.test/callback`. An attacker who
  registered such a domain received a freshly minted `m.login.token` — the
  exact open-redirect-plus-token-exfiltration the allowlist exists to prevent.
  Fixed in 0.12.5: the character following the matched prefix must be a URL
  delimiter (`/`, `?`, `#`) or end-of-string.

- **Federation media served with a hardcoded `Content-Disposition: inline`:**
  the federation multipart body told the receiving homeserver's clients to
  render every content type inline, including types the local download path
  refuses to serve inline, so the inline-safe allow-list did not apply to
  anything reached over federation. Fixed in 0.12.5: both paths share
  `media::content_type_is_inline_safe()` and fail closed to `attachment`.

- **Master key usable from swappable memory:** `load_master_key_material()`
  tolerated a failed `sodium_mlock()` and returned the root secret in ordinary
  pageable memory after a one-time warning, so `RLIMIT_MEMLOCK` exhaustion
  silently downgraded every key derived from it (access-token HMAC, signing-secret
  box, IPC auth) and exposed them to swap and core dumps. Fixed in 0.12.5: an
  unlockable master key is refused outright. The remedy is a deployment change —
  raise `RLIMIT_MEMLOCK` for the service, or grant `CAP_IPC_LOCK`.

- **Registration token stored and compared as plaintext:** the shared
  registration token was loaded from config and compared with `sodium_memcmp`,
  leaving the token in long-term process memory and exposing a timing side-channel.
  Fixed by hashing the token with Argon2id (`crypto_pwhash_str`) and verifying
  with `crypto_pwhash_str_verify`; only the hash is retained, and the plaintext
  token is zeroised after hashing.

- **Untrusted image decoding in-process:** generating thumbnails requires
  decoding attacker-supplied PNG/JPEG bytes, and the C image parsers
  (libpng/libjpeg-turbo) are a historic memory-corruption surface. Decoding now
  happens in a short-lived, sandboxed `merovingian-thumbnail-worker` child
  process that — before reading any input — clamps its address space, CPU time,
  output size, and descriptor count via `setrlimit`, sets
  `PR_SET_NO_NEW_PRIVS`, disables core dumps, and installs the seccomp-bpf
  filter. The worker holds no secrets, sockets, or filesystem access beyond its
  stdio pipes, so a decoder exploit is contained. The parent enforces a
  wall-clock timeout, input/output size caps, and a pixel-count decode-bomb
  guard, and SIGKILLs a worker that overruns. Crop intermediates also obey the
  existing effective pixel budget (MED-8), checked in 64-bit arithmetic before
  narrowing or allocation; a thin source cannot amplify a small final target
  into an unbounded fill buffer. Expected refusal uses an empty size-error frame,
  while unexpected C++ exceptions use an internal-error frame prepared after
  hardening and before input. This is a per-buffer bound, not an aggregate
  memory/concurrency or general thumbnail-conformance claim. The ISO-5 boundary additionally
  prevents environment and diagnostic inheritance: both exec paths use only a
  fixed PATH, and fd 2 points to a pre-opened `/dev/null` sink. Main checks the
  full PNG signature and initial IHDR dimensions against the worker's report,
  rejecting malformed/mismatched output with 502 and no media payload. It does
  not decode or validate image data in-process. See `media/Thumbnailer.hpp` and
  [media-repository.md](media-repository.md).

- **Variable-length secret comparison leaking length (#8):** comparing a config
  secret with a fixed-size function such as `sodium_memcmp` up to the shorter
  length branches on the secret's size before comparing bytes. Fixed by adding a
  domain-separated `crypto_generichash` path that produces fixed-size digests for
  both inputs and compares those digests with `sodium_memcmp`, hiding length
  differences.

- **Runtime hardening controls not applied in-process (#9):** the startup
  hardening self-check documented `core dump policy`, `no_new_privs`, and
  `capability bounding` as alpha exceptions without enforcing them. On Linux the
  server now clamps `RLIMIT_CORE` to zero, sets `PR_SET_NO_NEW_PRIVS`, and drops
  the capability bounding set before serving traffic; the self-check reports the
  resulting status instead of a placeholder.

- **Runtime hardening could be turned off from the environment (CASA 6.2.1, gap G6):**
  `merovingian-server` and `start_runtime()` skipped the whole runtime hardening plan
  when `MEROVINGIAN_TEST_DISABLE_HARDENING` was set, so anyone who could set the
  service's environment could run it unsandboxed. Fixed by ADR-0884: no production
  source reads an opt-out, only a test executable can leave its own process
  unhardened, and the packaged-binary gate boots the server with the variable set.

- **Signing secret material in ordinary process memory (#10):** the Ed25519 server
  signing secret was kept in a plain `std::vector` while loaded for signing and
  token-key derivation, leaving it exposed to swap and core dumps and copying it
  into regular containers. Fixed by storing the secret in `core::SecretBuffer`,
  which uses libsodium `mlock` and zeroises the buffer on destruction or move.

- **Seccomp filter architecture guard was x86_64-only (#11):** the seccomp-bpf
  architecture check hard-coded `AUDIT_ARCH_X86_64`, so an aarch64 build would
  either mismatch the filter or silently accept a wrong constant. Fixed by
  selecting `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64` at compile time and
  returning `SECCOMP_RET_KILL_PROCESS` on any unsupported architecture.

- **RELRO/BIND_NOW not explicit in linker flags (#12):** the build and packaging
  scripts relied on toolchain defaults for partial RELRO and lazy binding,
  leaving GOT/PLT writable at runtime. `-Wl,-z,relro` and `-Wl,-z,now` are now
  passed explicitly in `meson.build` and every packaging script, and the startup
  ELF probe verifies `PT_GNU_RELRO` and `DT_BIND_NOW`.

- **Relayed-PDU fail-open with no sender-domain key (#270):** the prior (C1)
  mitigation only fail-closed when `remote_key_resolver` was wired but returned
  no key. On a receive-only/locked-down deployment where the resolver is never
  wired (because `LocalHttpRouter.cpp` gates wiring on `outbound && discovery`),
  `authorize_federation_pdu` fell through to accept the PDU with no cryptographic
  check, so a known peer could forge events attributed to another server. Fixed
  by returning `403 "sender domain signing key unavailable"` whenever the
  sender-domain key is missing or mismatched, and removing the test-only
  two-arg overload that passed `std::nullopt` so no path can exercise fail-open.

- **Account lock/suspend did not gate already-issued tokens (#271):** suspending
  or locking a user had no effect on access tokens already issued, so a
  moderated user retained full API access until token expiry. Fixed per spec
  v1.19 by gating the request path rather than revoking sessions: locked
  accounts get `M_USER_LOCKED` (`soft_logout:true`) on all endpoints except
  `/logout` and `/logout/all`, and suspended accounts get `M_USER_SUSPENDED`
  on actions outside the spec allowlist. New admin endpoints
  `/_matrix/client/v1/admin/lock/{userId}` and `/_matrix/client/v1/admin/suspend/{userId}`
  set the state with anti-enumeration ordering (admin auth before any target
  lookup), locality, and self/other-admin guards. No proactive token revocation,
  conforming to spec.

- **A room ID that looks like a path changed the action (security audit run-1).** The dispatcher put a decoded room ID
  into the target of a second, internal request. A suspended user could join rooms through the redaction endpoint, and
  a room of another server, named after a room of the victim, sent the victim's messages and state there. Every value
  in such a target is percent-encoded, and the join refuses a suspended user itself.

- **A suspension took the lock off the ways to sign in (security audit run-1).** With both flags set, `/login`, OAuth
  sign-in, the token grant and the account page read the account as suspended, and a suspended account may sign in. The
  owner of a locked account could so make new sessions and change the password. One function now gives the state, the
  lock first, and the account page changes a password only for an active account.

- **Password change left other devices' tokens valid (#272):** `POST /account/password`
  ignored `logout_devices` (spec default `true`), so a token stolen from another
  device stayed valid after the victim changed their password. Fixed by reading
  `logout_devices` (default `true`) and revoking every other device's
  access/refresh tokens and in-memory sessions while preserving the caller's
  device; device records are retained.

- **Power-levels sender self-elevation (#273):** the elevation guard in
  `events/Authorization.cpp` exempted the sender (`if (user_entry.key != *sender)`),
  letting a moderator raise their own power above their current level in a single
  event and seize admin. Fixed by removing the exemption so spec rule 9.9 applies
  to the sender's own entry.

- **Power-levels removal/demotion of a superior user unchecked (#274):** the
  users-map loop iterated only the incoming `content.users`, so omitting a
  superior user was never checked (they silently fell to `users_default`), and
  the demotion guard used `>` instead of spec's `>=`. Fixed by iterating the
  union of old and new `users` keys and rejecting any change or removal of a
  user at or above the sender's power (spec rule 9.8), excluding the sender's
  own entry from the demotion check.

- **Registration-token validity endpoint compared plaintext (#266):**
  `GET /_matrix/client/v1/register/m.login.registration_token/validity` compared
  the configured registration token as plaintext, bypassing the Argon2id
  hashed-token comparator already used by `/register` and leaving token
  material on the request path. Fixed by loading the hashed token via
  `load_hashed_registration_token` and verifying the candidate with
  `registration_token_matches` (`crypto_pwhash_str_verify`); only the hash is
  consulted.

- **Media SSRF filter diverged from the federation single source of truth
  (#267):** `media::address_is_private_or_loopback` was a weak string-prefix
  duplicate of the robust `inet_pton`-based
  `federation::ip_address_is_private_or_loopback`, so remote-media fetch
  blocking could drift from the federation path. Fixed by delegating the media
  helper to the federation helper, eliminating the duplicate SSRF filter and
  its divergent edge cases.

- **Token-hash lookups compared with `==` (#268):** five fixed-length token-hash
  comparisons (access/refresh store lookups and the in-memory session match)
  used `==`, a timing side-channel on secret bytes. Fixed by routing every
  fixed-length hash match through `crypto::constant_time_equal` /
  `auth::constant_time_equal` (`sodium_memcmp`), per the crypto-boundary rule.

- **`172.` string fallback over- and under-blocked private ranges (#269):** the
  string-prefix fallback's `172.` clause (`address[4] >= '1' && address[4] <= '3'`)
  over-blocked public `172.1`–`172.3` and under-blocked the rest of `172.16/12`.
  Fixed by removing the clause; the `172.16/12` range is handled correctly by
  the `inet_pton` numeric path, and the remaining hostname prefixes stay for
  fail-safe handling of non-IP inputs.

- **Access/refresh tokens never expired server-side (#275):** tokens remained
  valid indefinitely despite the advertised 1-hour TTL, so a leaked token was
  usable forever and the advertised lifetime was unenforced. Fixed by adding an
  `expires_at` field to `PersistentAccessToken`, `PersistentRefreshToken`, and
  `LocalSession`, set at issuance from configurable
  `security.access_token_lifetime_ms` (default 1h) and
  `security.refresh_token_lifetime_ms` (default 30d); `find_session` and the
  refresh-token lookup reject expired tokens (audit reason `token expired`),
  forcing re-login/refresh. The advertised `expires_in_ms` now reads from the
  configured access-token lifetime so advertised == enforced.
  **Regressed across restarts until 0.12.13:** `hydrate_local_database`
  rebuilt each session without its `expires_at`, and `find_session` reads only
  the session, so after any restart every access token was valid forever
  again. Hydration now copies every field (test `[session_restart]`).

- **Stolen refresh token used alongside the legitimate client (0.12.13,
  audit item 6, ADR-0074):** rotation revoked the presented refresh token at
  once — which also broke the spec's guarantee that a client whose response
  was lost can retry — and nothing noticed an invalidated token being
  presented again. Now the old token stays valid until the new pair is first
  used, and presenting a refresh token that has been invalidated revokes the
  device's whole session (the spec's SHOULD), so whichever party presents a
  retired token ends the session for both and forces re-authentication.

- **`SecretBuffer` wipe was elidable and moves left residue (#276):** the
  destructor used `std::ranges::fill(m_buffer, 0U)`, a dead store the compiler
  can elide, and default moves did not wipe, so signing-key residue was not
  reliably cleared and could survive in moved-from objects. Fixed by
  `sodium_mlock`-ing on construction and `sodium_munlock`-ing (which zeroises
  and unpins, an optimisation barrier) on destruction, with custom move-ctor /
  move-assign that transfer the mlock to the destination and wipe the source.

- **Federation work starving client threads (out-of-process worker, v0.10.1):**
  joining a large room via federation saturated the main thread pool with PDU
  verification, state resolution, and membership work, making all connected
  clients unresponsive. The attack surface is the IPC channel between the main
  process and the new `merovingian-fed-worker` child. Mitigations: (a) the
  channel uses a **master-key-authenticated** `crypto_kx` key exchange (#318):
  both processes derive the same IPC auth key from the operator master-key file
  and MAC each other's ephemeral public keys before deriving session keys, so a
  local process that reaches the inherited fd without the master key cannot
  complete the handshake; frames are then `crypto_secretstream_xchacha20poly1305`
  AEAD-encrypted so a process that can read the socket pair sees only ciphertext;
  (b) the main process verifies the inbound X-Matrix signature itself and
  forwards only the verified peer identity (`origin`/`key_id`/`sig_verified`) —
  the raw peer `access_token` and `Authorization`/`X-Matrix` headers are stripped
  and never cross IPC (#323), so a compromised worker cannot harvest or replay
  peer homeserver credentials; (c) the channel uses an `AF_UNIX` socket pair
  inherited at spawn with `SOCK_CLOEXEC` and no filesystem path, removing the
  impersonation surface; (d) PDU writes to the persistent store remain
  exclusively in the main process so stream-ordering integrity is preserved.
  **Residual worker-trust model after #318/#319/#323:** the worker is trusted to
  act on the verified identity main forwards (it cannot forge peer credentials,
  and the worker holds no signing capability at all, per #317 and ADR-0078), but the outbound
  `Authorization` header the worker places on its own outbound HTTP requests is
  still pre-signed in main and carried across IPC — it is our own request-bound
  X-Matrix signature (bound to the method/url/body/destination of the exact
  request), not a reusable peer credential, so it carries no harvest/replay value.
  Relocating outbound signing into the worker is deliberately not done: the
  worker never signs (ADR-0078), so the pre-signed value crossing IPC is the
  design, not a gap to close by giving the worker a signing provider.

  **What main believes of a remote server's answer (F-43, 0.12.70,
  [ADR-0349](adr/0349-an-outbound-answer-main-does-not-verify-comes-over-mains-own-connection.md)).**
  The residual above covers requests and relayed PDUs; it did not cover the
  worker's *replies* to the outbound calls main hands it. Until 0.12.70 a
  compromised worker could answer any of them as any remote server, and main
  acted on `ok`, the status, the body and `error_detail` as given: forged
  device, cross-signing and one-time keys returned to clients, forged alias,
  public-room and profile answers (and the room `POST /join/{alias}` joined),
  a forged `make_leave` 403 that ended an invite, and forged `send_leave`,
  `send_knock` and `send_join` outcomes. Signed objects were never affected:
  main's key resolver and `DispatchWorker` use main's own `OutboundClient`.
  The trust model is now explicit, one row per caller in ADR-0349 and pinned by
  `tests/tooling/test_outbound_answer_trust.py`:
  * An answer main uses without a signature check on the *whole* of it (keys,
    alias, profile, publicRooms, `make_*`, `send_*`, invites, `state_ids`,
    `hierarchy`, `timestamp_to_event`) rests on the TLS peer main itself
    authenticated: the call goes over main's own pinned, TLS-verified client.
    A call that uses part of an answer unverified is unverified.
  * An answer main verifies by signature (the four backfill fetches: each PDU is
    verified before it is stored) may still be carried by the worker. It can
    withhold such an answer or replay what a server signed, as before.
  * Whatever stays on the tunnel is size- and shape-checked on arrival: a
    status outside 100 to 599 or a body over the request's cap is a failure,
    and `error_detail` is cut to 256 printable bytes.
  Accepted cost: main parses more remote responses itself (the libcurl and JSON
  code it already runs for key fetches, remote media and push gateways), in the
  unsandboxed process; the worker cannot be trusted with the answers that
  matter, and the largest bodies (backfill) stay in the worker. Out of scope
  and still open: inbound `fed_response` frames reach remote peers from the
  worker unchanged, so a compromised worker can still lie to other servers about
  this server's users.

  **The worker reads public signing-key rows main cached after it started
  (A6, 0.12.60).** The worker's mirror of `server_signing_keys` is a start-up
  snapshot, so it used to fetch again a key main had already verified. Its
  resolver now re-reads that one server's rows (`server_name`, `key_id`,
  `public_key`, `valid_until_ts`, never `secret_key`) from the database before it
  fetches. No new capability: the worker already holds these columns for every
  server cached at start-up, its PostgreSQL role is granted exactly them, a row
  carries main's seven-day cap, and main still re-verifies every relayed PDU with
  its own resolver (ADR-0071), so a forged row in a database the worker can only
  read could not get an event past main. A compromised worker gains nothing it
  could not already read.

  **Main re-verifies the signature of every PDU a worker relays (#450,
  resolved in 0.12.13, ADR-0071).** Until 0.12.13 main trusted the worker's
  signature check: a compromised worker, or a future bug that relayed before
  verifying, could have made main persist events impersonating any sender the
  room's state authorised. Now `homeserver/WorkerPool.cpp`'s
  `handle_pdu_ingest_request`, `handle_membership_ingest_request` and
  `handle_invite_ingest_request` each verify the signature of the sender's
  server (`federation::authorize_federation_pdu`, the check the worker runs)
  with a key main resolves through its own `remote_key_resolver`, before any
  runtime lock is taken. The `/send` and membership envelopes are rebuilt from
  the verified event rather than from the worker's separately framed fields,
  and a frame whose event ID disagrees with the signed event is refused. The
  worker's PostgreSQL role cannot write the key cache (ADR-0062), so a key
  main uses is one main fetched or cached itself. Residual: the frame's
  transport `origin` is still the worker's claim; it only chooses where main
  backfills from, and everything fetched there is verified again.

- **Signing capability in the federation worker (v0.10.2, corrected
  by the security audit 2026-09-29 finding CRY-1 fix, ADR-0078):** in Phase 1
  the worker loaded the server signing secret from the database, so a
  compromised worker could forge federation signatures. Phase 2 (v0.10.2)
  removed the secret from the worker but replaced it with a `sign_request` /
  `sign_response` IPC pair that main answered by signing arbitrary bytes with
  any held key, under the global runtime lock. That did **not** prevent
  forgery: a compromised worker could still mint valid signatures as this
  server (PDUs from any local user, X-Matrix requests, key-server responses),
  deliver them to any peer over its own outbound network access, and hold
  main's lock while doing so. The earlier text presented the split as the fix;
  it fixed key exfiltration only. Since that fix the worker has no signing
  capability at all: the `sign_request` frame, `IpcEd25519Provider` and
  `RuntimeStartOptions::signing_override` are removed, the worker's runtime
  installs `crypto::RefusingEd25519Provider` (every sign and verify request
  fails closed), and main answers any `sign_request` frame with an error and no
  signature without taking `runtime.mutex` (logged, channel kept, see ADR-0078).
  The worker had no production need for a signature: outbound X-Matrix
  requests and invites are signed in main, and `/_matrix/key/v2/server` is
  served by main. Residual: the worker can still relay our own already-signed
  outbound requests that main hands it (see above), and a compromised worker
  can still send `sign_request` frames, which are refused inline and logged.

- **Operator master key reachable from the federation worker (0.12.13 audit,
  finding N1; part 1 of 3, this entry updated as later parts land):** the
  worker never held the Matrix signing secret directly (see the entry above),
  but it opened the same operator master-key file main does — to derive the
  IPC channel's own auth key — and kept that path in its config for the rest
  of its lifetime. A compromised worker could therefore read the master key
  file itself and re-derive every key the master key protects: the
  signing-secret secret-box key (`crypto::signing_secret_box_key`, which
  decrypts `server_signing_keys.secret_key` at rest) and the access-token HMAC
  keys (`crypto::derive_token_hmac_key[_v3]`), even though no worker code path
  actually reaches the client-server or `GET /_matrix/key/v2/server` handlers
  that use them today (`FederationProxy::handle` always serves
  `/_matrix/key/v2/server` and `/_matrix/federation/v1/openid/userinfo` on
  main, and the worker starts with signing disabled, so
  `ensure_runtime_server_signing_key` is not called during its start-up) — the exposure
  was the *ability* to derive these keys from a file the worker had open, not
  a reachable code path that used it. Part 1 (this entry) removes the file
  access at the code level: `homeserver::WorkerSupervisor::spawn_and_connect`
  derives the IPC auth key once (in `WorkerPool`'s constructor) and hands the
  worker only those 32 derived bytes over a second inherited pipe fd
  (`--ipc-key-fd`); `federation_worker::read_ipc_auth_key` reads exactly that
  many bytes, requires EOF, and `federation_worker::clear_master_key_file`
  empties `security.secrets.master_key_file` in the worker's own in-memory
  config copy before `homeserver::start_runtime()` runs, so no code path in
  the worker — today's or a future one — can open the file even by accident.
  See [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md).

  **Part 2, PostgreSQL: closed, then superseded in 1.0.1.** A PostgreSQL-backed
  worker connected with a *separate, least-privilege login* (the retired
  `federation.worker.database_uri_file`, provisioned by a since-deleted
  `provision-federation-worker-role.sql`), handed over a third inherited pipe
  fd the same way the IPC auth key is — the worker never opened that file
  itself. `SET ROLE`-based separation was
  rejected: a session holding the login role that granted a restricted role
  can always `RESET ROLE` back to it, so only a distinct login credential
  closes this. The provisioned role has no `SELECT` on `server_signing_keys`
  (or the other tables `database::table_load_profile_includes` excludes), so
  a compromised worker with this role cannot read the encrypted `secret_key`
  ciphertext at all, closing the residual gap the part-1 entry above
  recorded. Independently, `database::TableLoadProfile::federation_worker`
  (`RuntimeStartOptions::database_load_profile`, always set by
  `WorkerEventLoop::run()`) means the worker never pulls that ciphertext —
  or the other excluded tables' credential material — into its own process
  memory even when running in the explicit, `CRITICAL`-logged
  `allow_shared_database_credentials=true` opt-out mode. See
  `docs/database-persistence.md`, "Federation worker database access",
  for the table list.

  **SQLite: not applicable, unchanged.** A single shared SQLite file offers
  no role boundary to separate — the worker keeps opening the same file
  there. Part 1's file-access removal is that backend's only protection for
  the master key specifically; the load profile above still reduces (but,
  for SQLite, does not eliminate — the file itself remains fully readable by
  the worker process) how much credential material sits resident in the
  worker's memory. Since 0.12.26 (ISO-4) the worker can no longer *change*
  main's SQLite system of record: it opens the file `SQLITE_OPEN_READONLY`,
  refuses a WAL-mode file (whose shared-memory index a read-only connection
  would still write), and its Landlock grant on the database directory is
  read-only, so even a raw writable `open()` fails.

  **Superseded in 1.0.1 (C44, ADR-0733, ADR-0736):** the worker opens no
  database on either backend, holds no database login, and gets no Landlock
  grant on the database directory; main sends it the rows it reads over the
  IPC channel. The two configuration keys and the `--db-uri-fd` argument
  that delivered the worker's login are retired and refused. The two
  paragraphs above describe the arrangement this replaced.

  **Part 3, Linux Landlock: closed.** The worker now restricts its own
  filesystem access with `platform::apply_worker_landlock()`
  (`landlock_create_ruleset`/`landlock_add_rule`/`landlock_restrict_self`),
  called from `federation_worker::main()` before the worker seccomp filter
  and before the event loop opens the database or handles any inbound
  request. The ruleset grants only the SQLite database directory (read-only,
  required, when `database.backend=sqlite`) and a fixed set of best-effort,
  read-only or read-execute OS-integration paths (CA trust store candidates,
  resolver configuration, NSS/dynamic-linker library directories, timezone
  data) — never the master key file, either database URI file, or TLS
  private keys. A worker compromised through a memory-safety bug — as
  opposed to one abusing a code path that intentionally reads a file — can no
  longer open any of those directly off disk, closing the gap the entry above
  used to record as residual. When the running kernel has no Landlock
  support (older than Linux 5.13, or disabled at boot), the worker refuses to
  start unless `federation.worker.allow_without_landlock=true` is set, which
  logs CRITICAL on every start — mirroring ADR-0041's fail-closed seccomp
  policy; any other Landlock failure is always fatal regardless of that
  opt-out. See
  [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md),
  part 3, for the allowlist derivation and the `strace` evidence it is based
  on.

- **Worker sandbox did not cover threads that existed before it was applied (ISO-1,
  2026-09-29 security audit, closed):** seccomp and Landlock attach to the calling
  thread only, and the logger's two writer threads were started by the worker's first log
  line, before either was installed. A compromised worker thread could aim a signal handler
  at one of them (`rt_sigaction` and `tgkill` are allowed) and run with the main process's
  filter (`execve`, `open`, `connect` allowed) and no Landlock ruleset, reading the master
  key or the database credentials. The logger now starts no thread until after hardening,
  every seccomp filter is installed with `SECCOMP_FILTER_FLAG_TSYNC`, and the self-check
  reads every task's status instead of only the thread-group leader. See
  [ADR-0082](adr/0082-no-thread-may-start-before-process-hardening-seccomp-is-installed-with-tsync.md).
  Residual: a thread that exists before hardening is confined by seccomp (TSYNC) but not by
  Landlock, which has no thread-sync flag on older kernels; the ordering rule is what
  prevents it.
- **A compromised worker could stop or starve the main process (ISO-2,
  2026-09-29 security audit, closed):** the worker filter allowed `kill`,
  `tkill`, `setrlimit` and `prlimit64` with no argument checks, and the worker runs
  under main's uid, so `kill(getppid(), SIGSTOP)` froze main without a crash (no
  `Restart=on-failure`) and `prlimit64` could lower main's limits. Those syscalls are
  gone from the worker filter, `tgkill` is allowed only for the worker's own thread
  group, and Landlock ABI 6 kernels also scope signals. Residual: the worker shares
  main's uid, so the seccomp argument check is the only barrier on kernels before
  Landlock ABI 6. See
  [ADR-0112](adr/0112-restrict-worker-signals-and-resource-limits.md).
- **A compromised worker could type into the terminal that started the server (run-3 audit NV-1,
  closed in 1.0.1):** the worker inherited main's stdin and session, and its profile allowed
  `TIOCSTI`. Started from a shell, on a kernel that still honours legacy `TIOCSTI`, a taken-over
  worker could queue a command the shell ran when the server stopped. The worker now starts in a
  session of its own with `/dev/null` for stdin, the decoder's child calls `setsid()`, and both
  profiles kill `TIOCSTI` and `TIOCLINUX`. Residual: stdout and stderr may still be that terminal,
  and the commands that change its settings stay allowed; they cannot run anything. See
  [ADR-0731](adr/0731-a-spawned-worker-gets-no-terminal-and-no-sandbox-profile-allows-tiocsti.md).
- **A compromised worker could stop every write in main by holding a read lock (run-3 audit C44,
  closed in 1.0.1):** on SQLite the worker opened main's database file read-only, and read-only stops
  writes, not locks: an open read transaction, or a bare `fcntl(F_RDLCK)` on the lock bytes, made every
  COMMIT in main wait its 5 s busy timeout and fail while the worker's channel stayed healthy. On
  PostgreSQL its SELECT-only login could exhaust connections, hold main's migration advisory lock, and
  pin the xmin horizon with a transaction left open. The worker now opens no database on either
  backend: its configuration copy names none, it is handed no login and gets no Landlock grant
  (ADR-0736), and main sends it each room
  it reads over the IPC channel, read in a transaction main closes before the first page is sent, and
  only under a permit main issued. Residual: the worker still reads every room main lists, and a
  crash-looping worker makes main read every room once per restart, bounded by the supervisor's
  back-off. See
  [ADR-0733](adr/0733-the-federation-worker-opens-no-database-main-sends-it-what-it-reads.md),
  [ADR-0735](adr/0735-a-worker-may-have-main-read-a-room-only-under-a-permit-main-issued-and-only-once.md) and
  [ADR-0736](adr/0736-the-retired-worker-database-keys-are-refused-at-parse.md).
- **A compromised worker could open any socket family (ISO-8,
  2026-09-29 security audit, closed):** `socket()` and `socketpair()` were
  unrestricted, exposing kernel interfaces such as `AF_ALG` and `AF_PACKET`. The worker
  filter now admits `AF_UNIX`, `AF_INET` and `AF_INET6`, answers `AF_NETLINK` with
  `EAFNOSUPPORT` (glibc's address-sorting probe falls back) and kills on anything else;
  the systemd unit restricts the same families for the whole service. Residual: Landlock
  does not govern `connect()` to a pathname `AF_UNIX` socket, so the worker can reach any
  local socket its uid may open; a PostgreSQL role using `peer` authentication would
  accept it. See
  [ADR-0147](adr/0147-filter-worker-socket-families-and-restrict-systemd-address-families.md).
- **A compromised worker could exhaust main's memory through IPC (CRY-2,
  2026-09-29 security audit, closed):** main's reader thread queued every
  request frame for the dispatch thread without limit, ahead of the in-flight cap
  of ADR-0065. The queue is now capped by frames and bytes; a worker past either
  has its channel closed and is replaced. See
  [ADR-0111](adr/0111-bound-the-ipc-dispatch-queue.md).
- **SIGPIPE terminated the server (HTTP-5, closed):** OpenSSL's socket BIO writes without
  `MSG_NOSIGNAL`, so a TLS client that reset its connection after the handshake killed the
  process on the 408 write. Every executable now ignores SIGPIPE first thing in `main()`.

- **Single worker as a chokepoint (v0.10.3, mitigated in v0.10.4):**
  Phase 1 used one federation worker for every room. A CPU-heavy room could
  still delay federation traffic for all other rooms because that single process
  had to process every inbound PDU. Phase 3 shards rooms across N independent
  `merovingian-fed-worker` processes using `fnv1a_32(room_id) % shards`;
  non-room requests route to shard 0. A crash or resource exhaustion in one
  shard only affects the rooms owned by that shard. As of v0.10.4 the
  out-of-process worker is mandatory and there is no `fallback_in_process`
  option; startup fails closed if the worker pool cannot be created. This does
  not move every federation operation out of main: request verification,
  designated local routes, EDU-only sends, completed retries and failed room
  snapshot reloads have explicit main-process paths in `FederationProxy`.
  The `WorkerSupervisor` restarts crashed workers automatically
  with exponential back-off.

- **Unbounded client-supplied `via` list drove unbounded thread spawning and
  unbounded join latency (v0.10.11):** `POST /join`'s `via`/`server_name` query
  parameters are attacker/client-controlled and were passed straight through to
  the parallel make_join race (v0.10.10) with no upper bound. Every candidate
  was spawned as an OS thread immediately via `std::launch::async` — only
  throttled to *run* by `join_parallelism`, not to *spawn* — so a client (or a
  room whose federation state legitimately spans dozens of servers) could
  make the server spin up one thread per via entry on every join attempt. The
  same unbounded candidate count meant the race had no upper bound on wall-clock
  time either: with `join_parallelism` concurrent slots and up to `join_timeout`
  per candidate, total race time scaled with candidate count and could run for
  many minutes — long after the calling client's own HTTP request (and any
  reverse proxy in front) had already timed out, so the client observed a
  generic fetch failure while the server kept working unseen. Fixed by two
  independent bounds: `security.federation.join_max_candidates` (default `20`)
  truncates the ordered candidate list to the first N entries *before* any
  `std::async` task is spawned, capping upfront thread creation regardless of
  `via` list size; `security.federation.join_race_deadline` (default `45s`)
  bounds the *entire* race's wall-clock time independent of the per-candidate
  `join_timeout`, so `join_room` always returns a definitive response within a
  bounded window. Candidates still in flight when either bound is hit are
  parked in the existing `orphan_futures_` background-drain queue, unchanged
  from the losing-candidate path.

- **`send_join` state and auth_chain events were persisted with no signature
  verification (v0.10.11):** `join_room`'s ingestion of a `send_join`
  response's `state` and `auth_chain` arrays parsed each event and wrote it
  straight to the persistent event graph, trusting the resident server's
  response wholesale — no Ed25519 signature check, no remote signing-key
  fetch, in direct violation of `src/federation/AGENTS.md` rule 2 ("Verify
  every inbound PDU's signature... Unverified events must be silently
  dropped"). A resident server (or an attacker able to act as one, e.g. via
  DNS/BGP hijack of a room's resident server) could inject arbitrary
  membership or state events into a joining server's view of the room with no
  cryptographic check. Fixed by `filter_verified_send_join_events`: distinct
  `(sender_domain, key_id)` pairs across both arrays are resolved via the
  existing `remote_key_resolver`/key-cache infrastructure (bounded
  concurrency, `security.federation.join_state_key_parallelism`, default
  `100`), and each event's signature is verified against its resolved key
  before being handed to `ingest_send_join_state` / the auth_chain persistence
  loop. Fail-closed: an event whose key cannot be resolved or whose signature
  does not verify is silently dropped, not persisted, and does not fail the
  join. As first shipped, this fix left two holes, closed in FED-1 below.

- **`send_join` response events were not bound to the joined room, and
  own-domain events skipped the signature check (FED-1, security audit
  2026-09-29, critical):** the 0.10.11 fix above kept every event whose sender
  was on our own server without any signature check, and nothing compared an
  event's `room_id` with the room being joined. `ingest_send_join_state`
  stored each event under its own `room_id` and wrote it to that room's
  `current_state`, and the auth-chain loop did the same for auth-chain events.
  A local user who controlled a remote server could join a room there and have
  its `send_join` response carry an unsigned `m.room.power_levels` for any
  room hosted here, naming a local sender — and become that room's admin, or
  forge memberships through the background member fill. Fixed (ADR-0083):
  `filter_send_join_events_for_room` drops every `state` and `auth_chain`
  entry that does not belong to the joined room before any key resolution, on
  both the synchronous and the background path (for v12, the `m.room.create`
  event belongs only when its derived room ID is the joined room), and
  `ingest_send_join_state` repeats the check at the writer. Own-domain events
  are verified against this server's own signing keys — the current key and
  every retired key it still holds, never fetched over the network — and are
  dropped when the key ID is not one we hold or the signature fails. Those
  key rows cannot be replaced from outside: the remote-key resolver never
  fetches or caches keys for our own server name (a relayed PDU can name our
  domain as its sender), and `store_server_signing_key` refuses a secretless
  write that would change the public key of a secret-holding row.
  Auth-chain events are stored as outliers with no `current_state` row, and
  the start-up `repair_missing_state_entries` pass only promotes `accepted`
  events, so an outlier cannot become current state after a restart either.

  What this guarantees, and what it does not: a `send_join` response can only
  write the state of the room being joined, and only with events whose
  signatures verify. It does not make the resident server honest about that
  room. The `state` array is not run through the authorisation rules, so a
  resident server can still hand us a self-consistent but false view of its
  own room — for example, omit a ban or supply an earlier, validly signed
  power-levels event as current. Such a view is confined to the joined room;
  events that reach us later go through normal PDU ingestion, which
  authorises them and resolves state against it as usual.

- **Fast join / partial-state trade-off (v0.10.11, withdrawn in 0.12.59):**
  from 0.10.11 `join_room` verified and persisted only the room-level part of
  the `send_join` `state` array (create, power levels, join rules, our own
  membership) before returning, and left every other member's
  `m.room.member` event to a background task. Its premise, that "critical
  auth-relevant state is never deferred", was false: the auth rules refuse an
  event whose sender is not joined in the state before it, and the join
  event's after-state group, built from the room-level part only, never
  learned of the deferred members. Every event a resident member sent after
  we joined was refused as "sender is not joined to the room" (Complement
  triage F1). Since 0.12.59 (ADR-0241) the whole array is verified, with the
  mutex released and the same bounded key-resolution parallelism
  (`join_state_key_parallelism`), and persisted before the join returns; the
  join's state group holds every member, and there is no partial-state
  window. The cost is a slower first join to a room that spans many servers.
  A member event whose signature cannot be checked is still dropped, not
  stored, so that member's later events are refused until state from a later
  event brings them back: the server fails closed.

- **Remote media fetch fabricated a scanner-clean verdict for federated content
  (2026-07 audit):** `fetch_remote_media_live()` unconditionally set
  `scanner_clean=true` on every response fetched from a remote origin server,
  bypassing the AV-scanner gate for attacker-controlled federated media
  whenever `security.media.remote_fetch_enabled` is on. Fixed by reporting
  `scanner_clean=false` (a verdict exists only when a local ClamAV daemon is
  configured, since 0.12.81, ADR-0565; without `clamd_socket_path` there is still
  none, as for local uploads — see `media-repository.md`) and introducing
  `MediaAcceptancePolicy` (`allow` / `allow-after-scan` / `quarantine` /
  `deny`), configured independently for local uploads
  (`security.media.local_upload_policy`, default `allow-after-scan`, preserving
  prior behaviour) and remote fetches
  (`security.media.remote_fetch_media_policy`, default `quarantine`, since
  federated content has no accountable local uploader, and without a configured
  ClamAV daemon no scan occurs). Without ClamAV the two sources differ: a remote
  fetch has `scanner_clean=false`, so `allow-after-scan` quarantines it, while a
  local upload gets only the EICAR test-signature check and keeps its clean
  result, so an ordinary local upload passes `allow-after-scan` with no general
  antivirus scan. `decoder_marked_safe` is deliberately left `true` for remote
  content: `unsafe_decoders_disabled` has no config knob today, so flipping it
  would hard-reject every remote fetch in every deployment rather than fail
  safely — still a follow-up (the scanner itself landed in 0.12.81).
- **Remote media download URL omitted the server-name path segment
  (2026-07 audit):** the outbound federation media fetch built
  `/_matrix/media/v3/download/{mediaId}` instead of the spec-required
  `/_matrix/media/v3/download/{serverName}/{mediaId}`
  (server-server-api.md#get_matrixmediav3downloadservernamemediaid), and
  neither segment was percent-encoded. Fixed by `remote_media_download_url()`
  building the correct two-segment path with both `origin_server` and
  `media_id` passed through `core::percent_encode_path_component()`, so a
  reserved character in either cannot be misread as an extra path segment or a
  different route on the resolved host.
- **Trusted-proxy X-Forwarded-For accepted unvalidated pseudo-IP values
  (2026-07 audit):** the client-server rate limiter used the leftmost
  non-empty `X-Forwarded-For` value verbatim as the rate-limit key whenever
  the direct peer was a configured trusted proxy, with no check that it was a
  syntactically valid IP address. An attacker able to reach a trusted proxy
  (or a proxy that fails to overwrite an inbound header) could rotate through
  malformed strings to mint a fresh bucket per request, defeating brute-force
  protection on `/login`, `/register`, and every other rate-limited endpoint.
  Fixed by validating the candidate with the new
  `federation::ip_address_is_valid()` (strict `inet_pton`-based IPv4/IPv6
  literal check) before trusting it; a missing or malformed value falls back
  to the direct peer address instead.
- **A client choosing its own rate-limit bucket through X-Forwarded-For
  (0.12.13 audit item 4, ADR-0073):** the limiter still used the *leftmost*
  entry, which the client controls whenever a trusted proxy appends to the
  header rather than overwriting it, so a client could prefix a fresh valid
  address to each request and never be limited. It now walks the list from
  the right past trusted proxies, and reads every header line as one list.
  In the same change IPv6 clients are grouped by
  `server.http.ipv6_client_prefix_length` (default /64), since one site is
  handed a whole /64 and could otherwise rotate addresses within it.
- **Admin media routes accepted unsanitized media IDs from the raw path
  suffix (2026-07 audit):** the `/_merovingian/admin/media/{quarantine,
  release,remove}` routes passed the raw path suffix directly as the media
  ID, unlike the download/thumbnail routes (`local_media_download_parts()`),
  which strip query strings and reject embedded slashes. A request like
  `.../remove/<id>?reason=x` treated the query string as part of the media
  ID, so no record matched it and the intended object was silently left
  untouched instead of acted on. Fixed by `admin_media_id_from_suffix()`,
  which strips any query string and rejects an empty ID, an embedded `/`, a
  `..` traversal sequence, or an embedded space before the ID reaches the
  admin action.
- **Self-leave authorized regardless of current membership — ban evasion
  (2026-07 audit):** `authorize_event_against_auth_events` allowed a
  self-leave (`membership: "leave"`, sender matches state_key)
  unconditionally, with a comment noting "unless banned in some room
  versions" that was never implemented. A banned user could send a
  self-leave event to flip their own membership from `ban` to `leave`, then
  knock or rejoin under normal join rules. Fixed by requiring the sender's
  current membership be `invite`, `join`, or `knock` before a self-leave is
  authorized, per the room v10-v12 authorization rules.
- **Unrecognized `membership` value silently treated as `leave` (2026-07
  audit):** `parse_membership_state` fell through to `MembershipState::leave`
  for any string outside the five defined values, contrary to the spec's
  "Otherwise, the membership is unknown. Reject." Combined with the
  self-leave bug above, a malformed `membership` value could be admitted
  into room state under the guise of a "leave". Fixed by rejecting an
  unrecognized `membership` value on the event under authorization, while
  internal lookups of already-accepted prior state still fall back to
  `leave` (the safe "not a member" default).
- **Federation PDUs verified against an expired signing key (2026-07
  audit):** `RemoteKeyCache.cpp`'s resolver deliberately falls back to a
  stale cached key when a live refresh fails, so callers can distinguish
  "known but unreachable" from "never seen" — but `authorize_federation_pdu`
  never checked the returned key's `valid_until_ts` before using it to
  verify a PDU's Ed25519 signature. If a remote server's key was rotated
  after a compromise and the old server became unreachable, an attacker
  holding the old private key could keep forging PDU signatures
  indefinitely. Fixed by rejecting PDUs verified against a key whose
  `valid_until_ts` has passed as of the request's `now_ts`. **Superseded in
  0.12.13 by [ADR-0075](adr/0075-event-signing-key-validity-is-judged-at-origin-server-ts.md):**
  that check compared with the current time, which the spec does not ask for
  (it rejected valid historical events, and v1-v4 events on a field the spec
  says MUST be ignored), and backfill skipped it. From room v5 a key must now
  be valid at the event's own `origin_server_ts`, and a fetched key is cached
  for at most 7 days (`min(valid_until_ts, fetched_at + 7 days)`, rooms/v5.md).
  **Residual:** `origin_server_ts` is chosen by the sender, so someone holding
  an old private key can still sign events backdated to within that key's
  capped validity while its server is unreachable. The spec accepts this;
  such events still have to pass the auth rules against the state before
  them and against current state.
- **Media content-sniffing was a no-op, defeating the declared/actual MIME
  mismatch quarantine (2026-07 audit):** `ClientServerRuntime.cpp` built the
  internal upload pipe body by copying the client-declared `Content-Type`
  into both the "declared" and "sniffed" MIME fields, so
  `evaluate_media_upload`'s mismatch check always compared a value to
  itself. An attacker could upload arbitrary content (e.g. HTML with an
  embedded `<script>`) while declaring an allow-listed type such as
  `image/png`. Fixed by adding `media::sniff_mime_type()` (magic-byte
  detection plus a printable-ASCII heuristic for `text/plain`) and sniffing
  the real bytes for both local uploads (`ClientServerRuntime.cpp`) and federated
  media fetches (`LocalMediaRepository.cpp`'s `fetch_remote_media`).
- **Unsanitized `Content-Type` header allowed field injection into the
  internal media pipe protocol (2026-07 audit):** the internal
  `declared_mime|sniffed_mime|scanner_clean|bytes` format relies on `|` as a
  field delimiter, but `http::header_value_is_valid()` permits `|` in header
  values. A client-controlled `Content-Type` containing `|` could shift the
  parsed field boundaries and forge the `scanner_clean` flag and leading
  body bytes seen downstream. Fixed by rejecting a media upload whose
  `Content-Type` contains `|` with `400 M_BAD_REQUEST` before the pipe body
  is constructed.
- **Registration token leaked into structured logs via an unredacted `token`
  query parameter (2026-07 audit):** `contains_sensitive_marker` recognized
  `access_token`/`refresh_token`/`session_token` but never the bare key
  `token`, and `GET /_matrix/client/v1/register/m.login.registration_token/
  validity?token=<secret>` passes the plaintext registration token under
  exactly that key. Every request target is logged via
  `sanitized_http_target`, so the raw secret reached structured logs in
  cleartext. Fixed by adding `token` to the exact-match redaction list.
  That earlier fix did not protect durable audit targets (OPS-2): rejection
  paths still passed raw request targets to the shared audit sink. Audit
  targets now retain only the bounded path/identifier, never a query string,
  across durable/in-memory storage and `audit.append` debug output (ADR-0136).
  Actual rate-limit and unavailable-runtime requests are covered with SQLite
  reopen and debug-output regressions. Historical rows and logs are not
  retroactively scrubbed; arbitrary credentials embedded in paths or other
  audit fields remain forbidden.
- **`/refresh` gated behind an access token it does not need (2026-07
  audit):** `client_auth_endpoint_requires_access_token` excluded only
  `login` and `register_account`, so a request to refresh an *expired*
  access token — the case the endpoint exists to handle — could be rejected
  before the refresh token in the body was ever inspected, contrary to spec
  ("this endpoint does not require authentication via an access token").
  Fixed by excluding `refresh_token` from the access-token requirement.
- **Accepted client sockets leaked into forked worker subprocesses (2026-07
  audit):** `HttpServer.cpp`'s plain-HTTP and TLS accept loops used
  `::accept()` instead of `accept4(..., SOCK_CLOEXEC)`, unlike every other
  fd-creation site in the codebase. Because federation workers and the
  thumbnail worker are spawned via `posix_spawn`/`fork()` while client
  connections (including long-poll `/sync`) remain open, an accepted socket
  without `FD_CLOEXEC` was inherited by every subsequently spawned worker
  for as long as the connection stayed open. Fixed by using
  `accept4(..., SOCK_CLOEXEC)` in both accept loops.
- **Canonical JSON serializer had no float guard on the signing/hashing path
  (2026-07 audit):** `serialize_canonical()` used `std::to_string(double)`
  for float formatting — fixed to 6 fractional digits, not shortest
  round-trip — so a small magnitude like `1e-7` silently corrupted to
  `"0.0"`. Unreachable from event signing today because every signing
  caller parses with `parse_lossless()`, which rejects floats at the parse
  boundary, but the serializer itself had no independent guard. Fixed by
  splitting into `serialize_canonical()` (floats still permitted, now via a
  portable shortest-round-tripping conversion, for ordinary never-signed
  responses like `m.tag` order) and `serialize_canonical_strict()`
  (rejects any float with `CanonicalJsonError::float_not_allowed`), with
  `EventSigner.cpp`, `EventId.cpp`, and `Signable.cpp` switched to the
  strict entry point.
- **Master key material and its derived keys held in unwiped, unmlocked
  memory (2026-07 audit):** `load_master_key_material()` — the root secret
  every derived key (secret-box, access-token HMAC, IPC auth) comes from —
  was read into a plain `std::vector` and an unwiped stack buffer, neither
  zeroised nor `mlock`ed, leaving it recoverable from a core dump, an
  unrelated arbitrary-read bug, or a swapped page. The three 32-byte derived
  keys (`SecretBoxKey`, `TokenHmacKey`, `IpcAuthKey`) wrapped their bytes in
  a bare `std::array` with no destructor. The original fix read roots into
  `core::SecretBuffer` and wiped derived arrays; the September audit identified
  that shared heap pages could still be unlocked by a neighbouring allocation's
  destruction. The 0.12.26 fix (CRY-4) uses isolated sodium allocations for roots
  and every derived-key/cached-key copy, with kernel lock checks in Linux tests.
  Cached-key copy failures return no key instead of throwing or downgrading
  token issuance (CRY-6). The access-token keys are cached once per master key
  file and shared by every request (`crypto::cached_token_hmac_keys`), so an
  authenticated request no longer makes fresh locked copies that could exhaust
  `RLIMIT_MEMLOCK` under load, and a moved-from key cannot be copied into a
  valid all-zero key. Root files require at least 32 bytes and reject all-zero
  material (CRY-3), without silently changing persisted derivations (ADR-0128).
  Validation-session lookup and consumption use the variable-length
  constant-time helper (CRY-5). Descriptor-bound text secret readers validate
  mode, ownership and type and refuse symlinked final components (ISO-7). The TLS
  private key is read the same way and handed to OpenSSL from memory, and every
  master-key derived-key cache takes the file identity and the key material from
  one descriptor (`crypto::open_master_key_file`), so a cached key is always the
  one derived from the file its identity describes. `src/homeserver/RoomService.cpp`'s duplicate root loader remains
  removed in favor of the single `src/crypto/` implementation.

- **Outbound identity-server `store-invite` SSRF and trust-bypass surface
  (v0.11.9):** inviting a user by a 3PID requires the homeserver to call a
  remote Identity Service API `store-invite` endpoint, introducing a new
  outbound attack surface: a client-controlled `id_server` could direct the
  homeserver to an arbitrary or internal host (SSRF), an untrusted IS could
  be used to mint unverifiable invites, and federation signing-key material
  could be exposed to the IS. Mitigations, all fail-closed: (1) **SSRF** —
  every IS outbound call resolves through `federation::CachedServerDiscovery`
  (`ServerDiscoveryNetwork::lookup_addresses`) with the resolved addresses
  pinned and `deny_ip_ranges` adding operator-configured IPv4/IPv6 literal/CIDR
  blocks (including public ranges) to the mandatory built-in private/loopback blocks
  (`127.0.0.1`, RFC1918, etc.); there is no ad-hoc DNS lookup on the
  client-supplied host. (2) **Trust gate** — the `id_server` must be listed
  in `server.identity_server.trusted_servers` or the invite fails closed with
  `403`, so a client cannot direct the HS to an arbitrary or internal host
  under an untrusted IS identity. (3) **Auth model** — the HS acts as a
  client of the IS and authenticates with a bearer `id_access_token`, not an
  `X-Matrix` federation signature, so no server signing-key material is
  exposed to the IS. (4) **Fail-closed transport** — an IS transport error,
  non-200 response, or malformed body returns `502` to the caller with no
  local-only fallback that would mint an invite the HS cannot later verify.
  (5) **No lock held across network I/O** — IS network calls are made
  outside `runtime.mutex` per the codebase convention, so a slow or hostile
  IS cannot block other runtime work.

- **3PID ownership claimed without proof (AUTH-5):** before AUTH-5
  `requestToken` without an identity server created a validation session that
  was already marked validated and sent nothing, so any authenticated user could
  bind an email address or phone number they did not own, and the real owner
  was then refused `M_THREEPID_IN_USE`. Mitigation: ownership is proven only by
  a trusted identity server. Sessions start unvalidated and `/account/3pid/add`,
  `/bind` and `/account/3pid` ask the identity server (`getValidated3pid`)
  whether the same medium and address were validated; without a trusted
  identity server `requestToken` is refused `M_THREEPID_MEDIUM_NOT_SUPPORTED`.
  Residual: the session keeps the caller's identity-server access token in
  memory for at most the 15-minute session TTL (overwritten when the session
  is dropped, never persisted or logged); a trusted identity server that lies
  about validation can still vouch for an address, which is what trusting it
  means.

- **IS-delegated `bind`/`unbind`/`requestToken` and stored `client_secret`/`sid`
  (v0.11.10):** delegating `bind`, `unbind`, and `requestToken` to a remote IS
  extends the v0.11.9 outbound surface, and unbind auth mode 2 requires the HS
  to persist the IS-issued `client_secret` + `sid` so it can replay them in a
  later unbind body. New risks and mitigations, all fail-closed: (1) **DB
  compromise widens 3PID control** — an attacker who reads `account_threepids`
  gains the `client_secret` + `sid` for every IS-bound 3PID and can call the IS
  `/3pid/unbind` directly, detaching 3PIDs for affected users without the user's
  password. Mitigation: the columns are populated **only** for IS-bound 3PIDs
  (local-only bindings stay empty), they sit behind the same DB-role gating as
  the rest of the account store (the `merovingian_runtime` role reads/writes
  them; the migration role does not), and an incident response rotates/revokes
  affected IS sessions the same way access-token hashes are rotated on a DB
  leak — there is no plaintext token material here, only IS re-unbind secrets.
  (2) **Orphaned IS-side bindings on premature local removal** — silently
  deleting the local record after a transport failure would drop the stored
  `client_secret`/`sid`, making a retry impossible while the IS still holds the
  binding. Mitigation: unbind fails closed with `502` on transport error and on
  unrecognised non-2xx IS responses, so the local record — and its
  `client_secret`/`sid` — survives until the IS confirms or the user retries.
  (3) **Trust-set change stranding** — an operator removing an IS from
  `trusted_servers` must not strand a 3PID the user can no longer unbind.
  Mitigation: when the stored `id_server` is no longer trusted, unbind reports
  `id_server_unbind_result="no-support"` and still removes the local record,
  so the user is never stuck by an operator trust change. (4) **SSRF / trust
  / auth-model / fail-closed transport / no-lock-across-I/O** — the same five
  v0.11.9 controls apply unchanged: all three handlers resolve via
  `CachedServerDiscovery` with `deny_ip_ranges`, gate on `trusted_servers`,
  authenticate with a bearer `id_access_token` (except the unauthenticated
  mode-2 unbind body), fail closed with `502`/`403`, and release
  `runtime.mutex` for the network call.
  **(v0.12.9)** `client_secret` and `sid` are additionally bound as *sensitive*
  prepared-statement values, so they never reach a query trace or diagnostic
  log — closing the leak path that did not require a DB read at all.
  **(F-76, ADR-0418)** The outbound client's own debug lines (`request.success`,
  `request.error`, `request.redirect_rejected`) log the request URL without its
  query, which is where `getValidated3pid` carries them; before, `url` held the
  whole URL. They
  remain plaintext at rest: that is the residual risk this entry documents, and
  removing it means either encrypting the column or moving to homeserver-signed
  unbind (auth mode 1), both of which are schema/protocol changes rather than a
  binding fix.

- **Outbound email for email pushers (0.12.44, ADR-0219, ADR-0220):** the
  relay is the operator's (`server.email.smtp_url`), but the recipient comes
  from a client's `pushkey`. Threats and mitigations: (1) **open relay** — an
  account naming a stranger's address. `POST /pushers/set` accepts only an
  email 3PID the account already holds, and the email job checks again before
  each send, deleting a pusher whose address has left the account; a
  deactivated account is never mailed. (2) **SMTP command and header
  injection** — every address and the server name are checked
  (`email::is_safe_mailbox_address`) and refused, never repaired, before they
  reach libcurl or a header. (3) **disclosure** — an email carries only the
  unread count and the server name, never room, sender or message content.
  (4) **cleartext interception and STARTTLS stripping** — `smtp://` requires
  STARTTLS (`CURLUSESSL_ALL`), verification is on, TLS 1.3 minimum in code
  (`CURL_SSLVERSION_TLSv1_3`, ADR-0880, ADR-0882); cleartext
  is allowed only to a loopback IP literal by explicit `require_tls=false`, and
  never with credentials. (5) **credential exposure** — the SMTP password is in
  an owner-only secret file read for each send; it never enters the config
  file, logs, or the federation worker, whose config copy has `server.email`
  cleared; and the worker's Landlock secret-path guard
  (`worker_landlock_secret_paths`) refuses to start the worker if a rule, such
  as the SQLite database directory grant, would cover the password file. (6) **flooding** — one delayed, throttled digest per pusher, a
  bounded in-memory queue, and the per-user pusher cap. Residual: libcurl's
  copy of the password is freed but not wiped; a relay with a private CA is
  not supported (system trust store only).

- **Outbound Push Gateway `notify` SSRF surface (v0.11.11, routed):** a
  pusher's gateway URL (`data.url` on `POST /_matrix/client/v3/pushers/set`)
  is supplied entirely by the registering client.
  `merovingian::push::PushGatewayClient::notify()`
  is therefore treated as hostile input from construction and fails closed the
  same way the identity-server and federation outbound paths do: (0) **Operator
  allowlist (CASA 7.1.2, ADR-0889)** — the Push Gateway API gives a gateway no
  way to show that it wants this server's notifications, so the URL's host must
  be one of `server.push.allowed_gateway_hosts` (default `matrix.org`; exact,
  case-folded host names, no port, no subdomain or parent-domain match).
  `POST /pushers/set` refuses any other host with `400 M_INVALID_PARAM`, and
  delivery checks again before batch admission, before the circuit breaker and
  in `notify()` before the in-flight limiter or any lookup, so a pusher stored
  before its host left the list never holds a delivery slot and is never
  resolved, sent to, retried or counted against a circuit
  (`push.delivery.gateway_not_allowed`). An entry may not be an IP address.
  The list comes before the SSRF filter and never replaces it. Residual: the
  control trusts the operator's list, not the gateway. A user still chooses the
  pushkey, and a listed gateway such as matrix.org's routes it to whatever
  device holds it. A user who registers someone else's pushkey sends that
  device their own notifications (spam, and their own notification content
  reaching that device); this is how Matrix push works and is not something the
  homeserver can check. A notification carries the sender's room and event IDs,
  and the event content unless the pusher asks for `event_id_only`, to a host
  the operator chose. (1) **SSRF**
  — the gateway host is resolved through `federation::CachedServerDiscovery`
  (`ServerDiscoveryNetwork::lookup_addresses`), which applies the operator's
  `deny_ip_ranges` (private/loopback ranges rejected) before returning pinned
  addresses; the client never performs its own DNS lookup and never hands the
  transport a client-supplied address directly — `http::OutboundClient` binds
  the connection to the pinned address via `CURLOPT_RESOLVE`. (2) **URL shape
  gate** — the gateway URL is independently re-validated as `https://` with a
  path of exactly `/_matrix/push/v1/notify` before any resolution is
  attempted (mirroring the registration-time check in `ClientServerRuntime.cpp`'s
  `matrix_pusher_url_is_valid`), so this module does not rely solely on
  upstream validation holding. (3) **Config gate, disabled by default,
  enforced at both call sites** — `notify()` checks `config::PushConfig::enabled`
  before doing anything else, and `RoomService.cpp`'s
  `build_pending_push_deliveries()` re-checks the same flag before reading a
  single pusher row or building a gateway-bound `PendingPushDelivery` (rule
  evaluation and `GET /_matrix/client/v3/notifications` history recording now
  run unconditionally, ahead of this check — see the "Notification history"
  entry below — but that is a local, in-process read/write with no network
  reach; the gate that decides whether a byte can leave the process is
  unchanged), so a deployment that has not opted into gateway delivery still
  pays no DNS lookup, connection, or outbound byte per sent event. (4) **No
  lock held
  across network I/O** — like the identity and federation clients,
  `PushGatewayClient` holds no lock of its own, and the routing that calls it
  (`PushDispatch.cpp` and `PushRetry.cpp`'s `attempt_push_delivery`) never holds
  `runtime.mutex` while it runs: gateway calls happen entirely on a detached
  `std::async` task parked in `HomeserverRuntime::orphan_futures_` (the same
  mechanism `join_room`'s background member-fill task uses — see
  `architecture.md`), so a slow or unreachable gateway cannot block or fail
  the client-server request that triggered the notification. (5) **Rejection
  handling stays narrow** — a `rejected` pushkey deletes exactly the one
  `(user_id, app_id, pushkey)` row that pusher call targeted (one HTTP
  request is sent per pusher, never a bundled multi-device request), so a
  malicious or buggy gateway response cannot cause deletion of a pusher it
  was never asked to notify. `runtime.mutex` is re-acquired only for the
  duration of that single `delete_pusher` call, mirroring the identity-client
  pattern of dropping the lock for the network round trip and re-acquiring it
  only to persist the outcome.

- **Notification history storage (v0.11.11, routed):** `GET
  /_matrix/client/v3/notifications` needs history to serve, so
  `build_pending_push_deliveries()` records one `PersistentNotification` row
  (`database::store_notification`) per local recipient whose push rule
  evaluation resolves `notify: true` — deliberately unconditional on
  `push.enabled` and on the recipient having any pusher at all (the endpoint
  returns events the user "has been, or would have been, notified about";
  a user with push turned off must still see this history). This is a
  same-server, in-memory-plus-local-database write triggered by an event the
  requesting user was already authorized to see (the recipient is already a
  room member or the invite target) — it opens no new network path and adds
  no new trust boundary. Two properties bound its own resource cost: (1)
  **per-user retention** — `store_notification` prunes the oldest rows for
  that `user_id` beyond `server.client_api.max_notifications_retained_per_user`
  (default 1,000; finite range 1..100,000) after every insert, so the table cannot grow
  without bound under sustained message volume, mirroring the fix applied to
  `orphan_futures_` below; (2) **ignore-list suppression applies first** — a
  notification is recorded only after the same
  `trust_safety::is_delivery_suppressed` check the gateway path uses, so an
  event from a sender the recipient has ignored is invisible to
  `GET /notifications` exactly as it is to Push Gateway delivery, not a
  separate code path that could drift out of sync.

- **Push delivery background tasks were unbounded (v0.11.11, fixed):**
  `dispatch_push_deliveries` parked one `std::async` future in
  `HomeserverRuntime::orphan_futures_` per qualifying event and never reaped
  a completed one, unlike `join_room`'s make_join race, which already reaps
  before parking (see `architecture.md`). With `push.enabled = true`, this
  was an unbounded memory leak proportional to message volume (one
  `orphan_futures_` entry per event, forever) and unbounded thread creation
  — a busy room, or a client sending many events in a burst, drove one OS
  thread per event with no ceiling. Fixed by two changes shared with the
  join-race path via a single helper: `reap_completed_futures()` removes
  every already-finished future from `orphan_futures_` (via a non-blocking
  `wait_for(0s)`, never `.get()`/`.wait()` on a still-running one) before a
  new one is parked, and a dedicated counter,
  `HomeserverRuntime::push_delivery_in_flight_` (a `std::atomic<std::size_t>`,
  tracked separately from the shared vector's total size so a large join
  race cannot starve push delivery or vice versa — see the deadlock note
  below for why it is atomic rather than mutex-guarded), is
  checked against a validated configurable cap, `server.push.max_in_flight_deliveries` (256 by default,
  `PushDispatch.cpp`) before a task is spawned. At capacity the delivery is
  never spawned and never blocked on: it waits in a bounded line, and only a
  full line drops it, with a warning (ADR-0978). A
  missed push is recoverable (the client still sees the event on its next
  `/sync`), an exhausted thread pool is not. This is the same "bound all
  resources, fail closed toward availability" trade-off as the `via`-list
  bound above. OUT-3 additionally splits each event into independently admitted
  recipient batches. One recipient is capped at `G > 1 ? min(8, G - 1) : 1`
  running batches, preserving the global bound while leaving parallel headroom
  when `G > 1`. A move-only guard releases both atomic counters on completion
  or unwind, and future parking storage is reserved before launch. `G=1` retains
  serial dropping; multiple recipients may still fill the process budget.
  The real TLS starvation regression and related push cases pass; independent
  source review passed with no security or logic findings. Fresh full acceptance
  passed 56 targets with all return codes zero, no failures/timeouts and 170
  unchanged files including the reviewed sources. Gateway circuits, registration
  quotas and general fairness are not supplied by this bounded repair.
  See [ADR-0140](adr/0140-isolate-push-delivery-capacity-per-recipient.md).

- **Closing a shared push gateway for everyone (PR #509 review, 0.12.26):**
  the OUT-3 gateway circuit is keyed by host, and one host (Sygnal for a
  popular app) serves many users. Counting 5xx answers let one user register a
  pusher with bad data on that host and open its circuit for every user for the
  whole cooldown. Only a failure to reach the host (DNS, connection, TLS,
  timeout) counts now; the key is the case-folded `host:port`, so spellings of
  one host cannot dodge each other's circuit; and a `rejected` list removes only
  the pushers whose pushkeys it names. See
  [ADR-0151](adr/0151-cap-pusher-registration-and-break-the-circuit-to-failing-gateways.md).

- **Sync pool exhaustion by one account (audit HTTP-4, 0.12.16):**
  v3 and sliding sync share transport admission: four live waits per account,
  two per device, and at most 32 globally. Smaller pools reduce those limits.
  Queued work holds a slot until response or disconnect, and failed pool
  submission returns 429 rather than blocking the main request pool. The
  120-second timeout ceiling also saturates oversized decimal inputs safely.
  See [ADR-0091](adr/0091-bound-sync-waits-with-admission.md).

- **Forged room creator identity (audit EVT-7, 0.12.16):**
  Room versions through v10 use create `content.creator`; v11 and later use
  the create sender and ignore a legacy creator field. Bootstrap membership
  must reference the create event as its sole predecessor. Creator power
  cannot substitute for joined membership on ordinary events.

- **Media privacy and removal across restart (audit MED-1/MED-3, 0.12.16):**
  Hydration preserves the persisted legacy-access flag; records default to
  private. Re-uploads revive one storage identity rather than duplicating it,
  and removal writes cleared bytes to the durable tombstone. These controls
  prevent restart from exposing private uploads or losing moderation state.

- **Remote quarantine bypass (audit MED-2, 0.12.16):**
  Held remote records cannot be served or passed to thumbnail processing.
  Their download result contains no bytes and returns 451; only admitted
  200 results can be converted to payload responses. Unexpected internal
  success statuses return a fixed error rather than serializing their body.

- **Lost worker supervision after a failed restart (audit ISO-3, 0.12.16):**
  Supervisors wait only on their own positive child PID and keep retrying
  failed spawns. Restart delay remains exponential until 30 seconds of
  sustained child and IPC health, with interruptible waits during shutdown.
  See [ADR-0096](adr/0096-retry-worker-spawn-failures-with-owned-child-waits.md).

- **Membership transitions never reached push delivery (v0.11.11, fixed):**
  delivery previously fired only from `send_event()` (`/send` and `/state`
  PUTs); the membership-mutating endpoints (invite/join/leave/kick/ban, and
  the 3PID invite) each go through their own dedicated functions in
  `RoomService.cpp` and never called `build_pending_push_deliveries()` /
  `dispatch_push_deliveries()` at all. The concrete consequence: the default,
  enabled-by-default rule `.m.rule.invite_for_me` — whose entire purpose is
  to notify a user they were invited — could never fire, since nothing ever
  evaluated push rules for a membership event. Fixed by routing every
  membership transition through the same pipeline
  (`dispatch_membership_push_notification()`, called from
  `persist_membership_transition` — the shared helper behind invite/ban/
  kick/leave/knock — and from `join_room` and `invite_user_by_threepid`
  directly). The one correctness subtlety: `build_pending_push_deliveries()`
  only evaluates rules for `LocalRoom::members`, i.e. *joined* members, but
  an invitee is by definition not yet joined
  (`apply_runtime_membership` only adds to `members` on `"join"`), so an
  invite target was invisible to the old membership-only loop even where the
  loop *was* reachable. `build_pending_push_deliveries()` now accepts an
  `extra_recipients` span for exactly this case; entries equal to the sender
  or already a joined member are silently absorbed, so every call site can
  pass the membership target unconditionally. This is a same-server-only,
  in-memory routing change — it does not alter the SSRF/URL/config gates
  above, all of which still apply per delivery.

- **The in-flight counter above deadlocked runtime shutdown (v0.11.11,
  fixed):** `push_delivery_in_flight_` was originally a plain `std::size_t`,
  and the background task decremented it as its *final action* while holding
  `orphan_futures_mutex_`. `HomeserverRuntime::~HomeserverRuntime()` (and the
  integration test helper `wait_for_background_tasks()`) held that same
  mutex for their entire drain, including the blocking `future.wait()` calls
  on every parked future. A destructor that already held the mutex could
  never see the task finish, because the task could never acquire the mutex
  it needed to finish first — deadlock. Push delivery is disabled by default
  so no running deployment was exposed, but any deployment that enables it
  would hang indefinitely on shutdown with a delivery still in flight. Fixed
  two ways: `push_delivery_in_flight_` is now a `std::atomic<std::size_t>`,
  so the background task's decrement never takes `orphan_futures_mutex_` at
  all (the check-and-increment is under `push_schedule_mutex_` since
  ADR-0978, which nothing holds across a wait); and both waiters now hold `orphan_futures_mutex_` only long
  enough to move the parked futures out of `orphan_futures_`, waiting on the
  moved-out copies with the mutex released. This also means a runtime
  shutdown no longer blocks a concurrent `dispatch_push_deliveries` call
  trying to reap or park a future while the drain is in progress. Every
  other site that parks or reaps `orphan_futures_` (the make_join race in
  `RoomService.cpp`'s `join_room`) was audited and does not wait on a
  future while holding the mutex — this failure mode was unique to the two
  fixed call sites.

- **`m.ignored_user_list` was storable but never enforced (v0.11.11, fixed):**
  a client could set the account-data key (account data is generic storage)
  but the server never filtered anything by it — every /sync, /messages,
  /context, sliding sync, and push-notification response ignored it
  entirely, so a user who ignored an abuser kept receiving that abuser's
  messages, invites, and push notifications regardless. This is a
  safety-relevant gap for a homeserver whose stated design goal is user
  safety: the *only* client-facing control a harassed user has short of
  leaving a room or blocking at the OS/network level did nothing. Fixed by
  `merovingian::trust_safety::ignore_list` — a single shared predicate
  (`is_delivery_suppressed`) called from every delivery surface: `GET /sync`
  (timeline, invite list, ephemeral typing/receipts), MSC4186 sliding sync
  (timeline, required_state, receipts/typing extensions),
  `GET /messages`, `GET /context/{eventId}`, and
  `build_pending_push_deliveries()` (message and membership/invite push).
  Scope, deliberately narrow per spec: this is a **delivery-side filter
  only** — it does not touch event persistence, authorization, state
  resolution, or federation acceptance (an ignored user's events are still
  fully valid room state, exactly as the spec requires: "Servers must still
  send state events sent by ignored users to clients"), it does not hide
  history already delivered to the client, and it does not stop the ignored
  user from continuing to send into a shared room — see
  `docs/trust-safety.md` "What ignoring a user does NOT protect against" for
  the full boundary. A malformed or absent `m.ignored_user_list` fails safe
  to "nothing ignored" (`parse_ignored_user_list` never throws and treats
  any parse failure as an empty set) rather than either erroring or
  over-suppressing.

- **Federated events never reached push delivery (v0.11.11, fixed):** the
  fixes above wired delivery into `send_event()` (locally composed events)
  and every membership-mutating path, but an event accepted over federation
  persists through a different function, `ingest_pdu_event()`, called from
  the `runtime.federation.pdu_sink` callback — which only ever published the
  sync token and never called `build_pending_push_deliveries()`/
  `dispatch_push_deliveries()`. The practical consequence: a message from a
  remote room member, the ordinary case for any room with federated
  membership, produced no `/notifications` history row and no Push Gateway
  request for a local recipient — push notifications silently did not work
  for federated rooms at all. Fixed with `deliver_federation_push_
  notifications()` (`RoomService.cpp`), called from the `pdu_sink` lambda
  (`LocalHttpRouter.cpp`'s `wire_federation_callbacks_impl`) immediately
  after a PDU is accepted. This lambda is the single convergence point for
  every accepted PDU regardless of origin — both the direct main-process
  federation path (`InboundRequest.cpp` calling `runtime.pdu_sink`
  synchronously) and the worker-relayed path (`WorkerPool.cpp`'s
  `pdu_ingest` IPC handler calling the same `runtime_.federation.pdu_sink`
  on main) — so wiring the call in exactly one place cannot result in a PDU
  being delivered twice. Reuses `build_pending_push_deliveries`/
  `dispatch_push_deliveries` unchanged rather than a second delivery
  implementation that could drift from the local one; carries the same
  `push.enabled` gate, the same off-request-path `std::async` dispatch, and
  the same configurable push-delivery cap as the local path.

- **Unbounded pushers per recipient (v0.11.11 delivery cap; registration cap added later, fixed):**
  `POST /pushers/set` once had no per-user limit on distinct `(app_id, pushkey)`
  pairs. Every notify-worthy event copied a recipient's *entire* pusher list
  (`database::list_pushers_for_user`) and processed it sequentially inside a
  single `dispatch_push_deliveries` background task, up to
  `server.push.total_timeout_seconds` (default 30s) per pusher. An
  authenticated user (any account can call `POST /pushers/set` repeatedly)
  registering, say, 500 pushers could keep one delivery task occupied for tens
  of minutes to hours, and, since every later message to that user repeats the
  cost, many in-flight slots over time, degrading push delivery for every other
  user on a shared server. Two bounds now apply. Delivery: v0.11.11 capped how
  many of a recipient's pushers are contacted per event (then a constant of 10);
  the cap is now `server.push.max_pushers_per_delivery`, default 25 (0.12.18).
  The rest are skipped and logged at `WARN` (`push.pushers.truncated`, mirroring
  the task-level `push.delivery.dropped` log), not dropped silently. Registration:
  `server.push.max_pushers_per_user`, default 20 (ADR-0151), makes
  `POST /pushers/set` refuse a new `(app_id, pushkey)` beyond the cap, so a
  user's pushers normally all fit under the delivery cap. The task-level bound
  was a constant of 128 and is now `server.push.max_in_flight_deliveries`,
  default 256. Notification-history recording (`GET /notifications`) is
  unaffected by the delivery cap: it happens once per `(user, event)` before
  the pusher list is read. All three budgets remain finite; raising them
  increases outbound work and concurrent resource use.

- **OpenID token confusion (identified and mitigated during implementation,
  v0.11.11):** `POST /_matrix/client/v3/user/{userId}/openid/request_token`
  (Matrix v1.19 CS API §OpenID) mints a bearer credential meant for exactly
  one purpose — proving identity to a third party via the federation `GET
  /_matrix/federation/v1/openid/userinfo` endpoint. The risk: reusing the
  existing access-token machinery carelessly (the same table, the same
  lookup function, the same hash-and-compare path used for
  `Authorization: Bearer`) would mint something that also authenticates the
  full client-server API — handing every third-party service a user logs
  into via OpenID a privilege-escalation path into that user's account. This
  is a token-confusion vulnerability class, not a hypothetical: the two
  token kinds are byte-for-byte indistinguishable opaque strings, so nothing
  short of a structural separation prevents one being presented as the
  other. Mitigated by keeping OpenID tokens in a table (`openid_tokens`,
  part of the v1 schema) and a lookup path
  (`homeserver::federation_openid_userinfo`) fully disjoint from
  `access_tokens` and `authenticated_user` — see `docs/auth-identity.md`
  ("OpenID tokens") for the full design and `docs/database-persistence.md`
  for the schema. The two directions are conformance- and unit-tested
  explicitly: an OpenID token presented to `authenticated_user` (the gate
  behind every ordinary `Authorization: Bearer` check) is rejected, and an
  ordinary access token presented to `federation_openid_userinfo` is
  rejected — both fail exactly as if the token had never been issued, so a
  probing caller cannot even learn that token-kind confusion was attempted.
  A secondary, smaller risk in the same feature: the redeem endpoint is
  spec-mandated to require no authentication at all (it must be reachable by
  arbitrary third parties, not just other homeservers), so it must never be
  routed through the federation module's X-Matrix signature-required
  dispatch path — doing so by accident would either wrongly reject every
  legitimate caller or, worse, create an incentive to weaken that path's
  authentication requirement generally. Mitigated by dispatching it
  entirely outside `federation::handle_inbound_federation_request`, in the
  same homeserver-router bypass used for `GET /_matrix/key/v2/server`.
  A minted token does not outlive its account (F-77, ADR-0408): deactivation,
  logout everywhere and a password change that logs out other devices delete
  the user's `openid_tokens` rows, and `federation_openid_userinfo` refuses a
  missing or deactivated user.

- **Open redirect and login-token exfiltration via SSO `redirectUrl`
  (identified and mitigated during implementation, v0.12.1):** `GET
  /_matrix/client/v3/login/sso/redirect[/{idpId}]` (Matrix v1.19 CS API
  §"Client login via SSO") takes an attacker-controlled `redirectUrl` query
  parameter directly from an unauthenticated request and, after a
  successful SSO round trip, sends the user's browser there carrying a
  freshly minted `loginToken` — a credential a client can redeem for a full
  access token. The spec's own security-considerations section documents
  the exact attack: a link like
  `.../login/sso/redirect?redirectUrl=https://evil.example.com` tricks a
  victim into having their login token delivered to an attacker-controlled
  site. Mitigated by validating `redirectUrl` against an
  operator-configured HTTPS prefix allowlist
  (`server.sso.redirect_url_allowlist`, `config::SsoConfig`) before ever
  building a redirect — both at the initial `/login/sso/redirect` request
  (`homeserver::sso_redirect_target`) and again at
  `homeserver::complete_sso_login`, since the latter is called from a
  separate integration boundary (the operator's external SSO adapter) and
  must not trust a redirect target handed to it a second time without
  re-checking. An empty or non-matching `redirectUrl` is rejected with `400
  M_INVALID_PARAM` rather than falling back to any default destination.
  Config-parse validation additionally fails closed: `server.sso.enabled =
  true` with an empty allowlist (or missing `authorization_url`) is
  rejected outright at startup rather than shipping a half-configured SSO
  flow that advertises `m.login.sso` while every redirect 400s. See
  `docs/auth-identity.md` ("SSO login") for the full design and the
  dedicated `[security]`-tagged test that proves an off-allowlist
  `redirectUrl` is rejected.

- **A remote server injecting E2EE identities for users it does not own.**
  The `/keys/query` federation proxy (0.12.10) now passes a remote server's
  `master_keys` and `self_signing_keys` to the client, and a client treats a
  master key it is shown as that user's cross-signing identity. A malicious
  server answering a query for its own user could also answer for
  `@alice:good.example`, and the client would take the injected master key
  and devices as Alice's. Mitigated in
  `federation::accept_remote_key_query_response()`: only users the server was
  asked about (all of them its own) are kept, and within those only keys that
  describe the user they are filed under — a device whose `user_id` and
  `device_id` match its position, a cross-signing key whose `user_id` matches
  and whose `usage` names its role. The same rule had never been applied to
  `device_keys` either: before 0.12.10 any user ID in the response was passed
  through. Covered by `[federation][keys][query][remote][security]` unit tests
  and the `[cross-signing]` integration flow.

- **Leaking who has verified whom.** A user-signing signature over another
  user's master key records that the signer verified them. Before 0.12.10
  every uploaded signature was merged into the key for every requester, and a
  user could also upload an entry under someone else's name. Now an upload is
  visible only to its uploader unless the uploader owns the key, and only the
  uploader's own signer entry is ever merged (ADR-0060).

- **Self-inflicted denial of service through the global runtime lock.**
  `HomeserverRuntime::mutex` serialises every client-server request and every
  inbound federation transaction. Any blocking outbound call made while holding
  it lets a single remote server — one it takes no privilege to operate, and no
  more effort than accepting a TCP connection and never answering — halt the
  entire homeserver for the length of that call's timeout. Two paths were
  reachable this way by an unauthenticated remote: a `/keys/query` naming a user
  on the attacker's server, and any media reference pointing at it. Mitigated by
  releasing the mutex for the duration of every outbound network call
  (`homeserver::RuntimeLockRelease`) so a stalled peer costs one request rather than
  the process, and covered by a regression test that holds a real TLS peer open
  and asserts unrelated requests still complete. A third instance of the same
  bug (0.12.1): `resolve_policy_server_hook`'s call to `trust_safety.policy_server_url`
  was fixed for inbound federation (#415) but still ran under the lock from
  `register_local_user`, `create_room`, and the media download/thumbnail
  policy check — an operator who enables `trust_safety.enabled` inherits a
  policy server as a remote dependency that, if slow or unreachable, freezes
  registration, room creation, and media reads for every other user, not just
  the caller who tripped it. Closed the same way, and covered by the same
  style of regression test using the injectable `trust_safety_policy_server`
  hook to stand in for a stalled policy server (no outbound TLS pinning
  mechanism exists for this particular call, unlike the federation path).
  That regression test also surfaced a second, independent bug, and the same
  bug shape then reached production a further two times. `create_room`,
  `leave_room`, and `invite_user_by_threepid` each self-lock `runtime.mutex` so
  they stay callable outside a request handler; calling one from a handler that
  already held the lock silently double-locked it, so a release of a single
  level left the mutex effectively held for the whole of the "unlocked" network
  call. `create_room` was fixed in 0.12.1, `leave_room` in 0.12.3 (found by
  review, having been documented as closed when it was not), and
  `invite_user_by_threepid` in 0.12.6 (found by a regression test written for
  issue #487 before any code changed). Each is reachable by an ordinary
  authenticated client: create a room, leave a room, or invite an email address
  through an identity server the operator trusts.
  0.12.6 removes the class rather than the third instance.
  `runtime.mutex` is now a `homeserver::RuntimeMutex`, a recursive mutex that
  records its owning thread, and the single release primitive
  `homeserver::RuntimeLockRelease` drains every level the calling thread holds
  and restores exactly that many on exit, including when the guarded call
  throws. No hand-written release of the runtime mutex remains in `include/` or
  `src/`, and `scripts/reject-unsafe.sh` rejects new ones. See
  `docs/http-transport.md`, "One release primitive, and why it drains every
  level".
  Load/soak evidence for the remaining critical section is tracked in
  `docs/todos/production-milestone.md`, "Global runtime lock".

- **Idle-connection thread holding through HTTP keep-alive parking.** With
  HTTP/1.1 persistent connections (RFC 9112 §9.3) a client that has received
  its response can leave the connection open and simply never send the next
  request. Until the 2026-09-29 audit (HTTP-1) a parked connection held a
  main-pool worker thread for its whole idle window, and the parked-connection
  cap (`server.http.keep_alive_max_connections`, default 8 at that time; now 256) equalled the pool
  size, so this text's earlier claim that the cap stopped "a single client
  [from converting] open sockets into held worker threads beyond the
  operator's budget" was wrong: eight sockets sending one request every
  idle − 1 seconds held every worker indefinitely. Now (ADR-0077) no worker
  ever waits on a quiet connection: the connection dispatcher holds every
  parked connection (and every new one before its first byte) on one
  `poll(2)` thread and hands it to a worker only once it is readable. The idle
  window (`server.http.keep_alive_idle_seconds`, default 15 s) and the
  parked-connection cap still apply, but they bound open descriptors and
  memory, not workers. Once bytes arrive the head and body limits apply to
  that request as before.

- **One client holding every worker (2026-09-29 audit HTTP-1 and HTTP-8,
  ADR-0077).** Besides keep-alive parking, a single client could hold the
  whole main pool by opening connections and sending nothing (5 s each), by
  dribbling request heads (30 s each), by dribbling a TLS ClientHello, or by
  trickling request bodies one byte every 4.9 s under a 5 s inter-byte gap
  (about 94 s per POST, and nearly an hour for an upload declaring the 50 MiB
  maximum, which the transport accepted before authentication). Mitigations,
  which compose:
  - the dispatcher above, so idle and not-yet-readable connections cost no
    worker;
  - a per-client worker share: at most `max(1, server.http.request_threads /
    4)` connections from one client address (IPv6 grouped by
    `server.http.ipv6_client_prefix_length`) are held by workers at once; a
    readable connection over the share waits in the dispatcher, out of the
    poll set, until one of that client's workers is released;
  - a continuous minimum body rate: once 10 s have passed since the body read
    started, the body must have delivered at least 16 KiB/s × (elapsed − 10 s)
    or the server answers 408 and closes;
  - a media upload is read under `security.media.max_upload_size` only when
    its request head authenticates; otherwise the server answers 401
    `M_MISSING_TOKEN`/`M_UNKNOWN_TOKEN` before reading the body and closes;
  - HTTP-8: a connection is closed (`Connection: close`) after 1 000 requests
    or one hour, so a kept-alive connection cannot be held indefinitely;
  - `server.http.request_threads` (default 32, range 4..256) sizes the pool.
  **Residual:** a client can still hold its own share of workers for the head
  deadline (30 s) or at the minimum body rate; many distinct addresses can
  still share out the whole pool (the share bounds one address, not a
  distributed attack); and connections from a `server.trusted_proxies`
  address are exempt from the per-client share — the reverse proxy must
  enforce per-client fairness itself. The TLS handshake still runs on a
  worker, bounded by the 15 s handshake timeout and the per-client share.

- **One host filling the global connection budget (0.12.13 audit item 1,
  ADR-0072).** Admission was bounded only by the global queue depth and the
  global parked keep-alive cap, and the per-IP rate limiter runs only once a
  request is parsed, so one host could open connections just under the
  slow-request thresholds and lock every other client out. Both accept loops
  now admit a connection only while its client key (IPv6 grouped by
  `server.http.ipv6_client_prefix_length`, default /64) holds fewer than
  `server.http.max_connections_per_ip` (default 256) connections, and close a
  refused socket before reading a byte or starting a TLS handshake. The slot
  is RAII and released on every path that closes the connection.
  **Residual:** addresses in `server.trusted_proxies` are exempt, so behind a
  reverse proxy the per-client connection limit is the proxy's job; and many
  distinct hosts can still share out the global budget — the cap bounds one
  host's share of *connections*, not a distributed flood. It never bounded one
  host's share of *worker threads*: the cap (64) was eight times the pool.
  That is the per-client worker share of ADR-0077 (see the bullet above).

- **Unauthenticated audit flood (2026-09-29 audit AUTH-1, ADR-0080).** A request
  with an unknown bearer token, one the rate limiter refused, or one refused
  before routing each wrote a durable `audit_log` row (one synchronous commit on
  SQLite) under the runtime mutex and grew two uncapped in-memory containers, so
  a client with no credential chose the server's write rate and memory growth.
  Mitigation: `access_token.rejected`, `rate_limit.exceeded` and
  `request.rejected` pass through `observability::AuditRateGate` — at most 10
  durable rows per kind per 60 seconds, further events counted and reported as
  `suppressed=<n>` on the kind's next row; `LocalDatabase::audit_events` and
  `PersistentStore::audit_log` keep only the newest 1 024 rows; actor, target and
  reason are cut to 255 bytes on a UTF-8 boundary with invalid bytes and control
  characters replaced. `login.rejected` and `login.throttled` are gated the
  same way. **Residual:** the `audit_log` table is trimmed only past
  `security.audit_log_retention_days` (default 365, ADR-0489), so a distributed
  flood of ungated kinds still grows it for that long. Rejected requests beyond a
  window's allowance keep their diagnostic log line but no audit row.

- **Committed statements and their parameters retained in memory (2026-09-29
  audit AUTH-11).** `commit_persistent_transaction` appended every committed
  `PreparedStatement`, bound parameters included, to a vector nothing trimmed, so
  password hashes and token hashes stayed resident for the life of the process
  and memory grew with every write. Mitigation: the store keeps no committed
  statement unless a test calls `enable_statement_capture`, which is bounded
  (`max_statement_capture_capacity`) and drops the oldest first.

- **Outbound Application Service API transaction delivery is deliberately
  NOT SSRF-filtered the way federation/push/identity outbound calls are
  (v0.12.1, routed).** `appservice::AppserviceClient` (`src/appservice/
  AppserviceClient.cpp`) sends `PUT /_matrix/app/v1/transactions/{txnId}`
  to an appservice's `url`, resolved via `.upstream().lookup_addresses()`
  directly — bypassing `CachedServerDiscovery`'s `deny_ip_ranges`
  private/loopback rejection — and with `OutboundRequest::allow_cleartext_http
  = true`, permitting plain `http://`. This is a deliberate, narrow
  departure from the pattern the identity-server and push-gateway clients
  use, justified by a difference in trust, not a relaxation of it: an
  appservice's `url` comes from a registration FILE the operator placed on
  disk (`appservice.registration_files`) — the same trust level as
  `federation.worker.binary` or `security.trust_safety.policy_server_url`,
  neither of which goes through SSRF-safe discovery either — never from a
  client request, a federation peer, or any other network-reachable input.
  The Application Service API's own canonical registration example, and
  most real-world bridges, run as a plain-HTTP process on `127.0.0.1`,
  which the ordinary https-only/private-range-rejecting path would make
  entirely unreachable. `hs_token` (sent as `Authorization: Bearer`) is
  never placed in the URL or logged. Its cleartext exposure is bounded
  (ADR-0515): `http://` is accepted only to a loopback IP literal
  (127.0.0.0/8, `::1`) or an exact host named in
  `appservice.allow_cleartext_hosts`, checked at registration load and again
  before each call; a URL with userinfo or a query is refused. A listed host
  must be a local backend, on the same machine or a private container network
  the operator controls, and each listed host is logged at CRITICAL on every
  start (ADR-0881); the server cannot verify that limit from a host name, so
  the log line is the control. A bridge on another machine needs `https://`,
  which takes the TLS 1.3 floor. If this trust boundary is ever
  weakened — e.g. registration files become editable by a lower-privilege
  process, or a future feature lets a namespace owner influence `url` — this
  exemption must be revisited alongside it.

- **A readable or swapped application-service registration file (CASA 6.7.1, gap G7, ADR-0888).** A
  registration file holds `as_token`, which lets its holder act as any user in the appservice's namespaces, and
  `hs_token`. It was read with `std::ifstream` and no owner, mode or symlink check, so a group- or world-readable
  copy handed both tokens to any local account, and a symlink let whoever controlled the link choose the file.
  Mitigated: the file is read through the secret-file reader (`O_NOFOLLOW`, a regular file owned by the service
  user with mode `0400`, a size bound, locked memory), and `--check-config` and start refuse an insecure one with
  exit 79. Each load is logged by name and path. This also keeps the trust boundary above: a lower-privilege
  process cannot edit a file only the service account may read and no one may write.

- **Unbounded appservice queues, ephemeral fan-out under the lock, and appservice-chosen directory
  listings (conformance wave 3, ADR-0190 to ADR-0192).** The outbox of a bridge that never returned grew
  without bound; it is now capped per appservice (`appservice.max_queued_events`), with the refusal
  counted, logged and audited. Ephemeral data for appservices is in memory, bounded, coalesced, and its
  per-update namespace matching is budgeted. The appservice ping runs under the client-outbound budget
  (ADR-0079) with `runtime.mutex` released, and only the appservice named in the path may ping it. An
  appservice may list a room in a network directory only if it declares the protocol and has an
  interest in the room, so it cannot publish an arbitrary private room's metadata. The client-server
  routes that forward an `id_access_token` refuse one an identity-server header could not carry
  (`identity::id_access_token_is_valid`, `400 M_INVALID_PARAM`), in addition to the outbound client's
  header check (ADR-0180).

- **Power-level escalation from moderator to room owner (0.12.4):**
  authorization rule 9 was implemented only for `content.users`. The scalar keys
  (`users_default`, `events_default`, `state_default`, `ban`, `redact`, `kick`,
  `invite`) and the `events`/`notifications` maps were unbounded, so any sender
  meeting the *old* `state_default` could set `users_default` above their own
  level and take the room, or set `ban`/`kick` to zero and hand those powers to
  everyone. Separately, `extract_power_level_key` fell back to `content.events`
  when a top-level scalar key was absent, letting the same values be smuggled in
  under an event-type name. Fixed by implementing rules 9.1-9.3 and 9.5-9.7 in
  full and removing the `content.events` fallback.

- **Room-ID squatting across homeserver domains (0.12.4):** `m.room.create`
  authorization rule 1 was unimplemented in every sub-rule, so a federating
  server could mint a room whose ID claimed another homeserver's domain, and a
  create event could carry `prev_events` or an unrecognised `room_version`.
  Fixed by enforcing rule 1 per room version, including v12's inverted
  requirement that a create event carry no `room_id` at all.

- **Unauthorized local events through a fail-open authorization guard (0.12.4):**
  the client-originated event path wrapped its authorization call in three nested
  guards with no else branch, so a parse failure, an unrecognised room version,
  or a room whose `m.room.create` was absent from local state composed the event
  with no authorization at all. The denial existed as rule 2 but was never
  reached. Fixed by making every path out of that block fail closed.

- **State written under another user's identity (0.12.4):** authorization rule 8
  was absent, so any member holding `state_default` could write a state event
  whose `state_key` was another user's MXID — which clients routinely read as
  authored by that user. Fixed by enforcing the rule for every state event type
  other than `m.room.member`, which returns from its own branch first.

- **Unauthenticated CPU exhaustion via wide JSON objects (0.12.4):** duplicate-key
  detection was O(n^2) in both the canonical-JSON parser and serializer, bounded
  only by the 1 MiB body cap — roughly 1.1e10 string comparisons for a body of
  ~150,000 unique keys, reachable on `/login` and `/register`. Fixed with
  hash-set membership checks plus an explicit object member-count cap.

- **Distributed password guessing against a single account (0.12.4):** `/login`
  was throttled per source IP only; the limiter's per-user tier keys on the
  authenticated user, who pre-login is nobody. Guesses spread across many source
  IPs accumulated nowhere. Fixed by counting failures against the claimed user ID
  — existent or not, so the throttle cannot probe which accounts are real.
  Revised (2026-09-29 audit AUTH-2, AUTH-10): failures are counted per (account,
  client source) with a higher per-account ceiling, so a stranger can lock an
  account out only from their own address, or from everywhere only by making 50
  failed logins in the window; user-interactive-auth password checks use their
  own per-(account, device) counter that login failures never touch; and the
  counters are bounded (100 000 entries, fixed-size keys, time-ordered expiry).
  See `docs/auth-identity.md` "Failed-login throttle".

- **Root secret in swappable memory, silently (0.12.4):** the master key file was
  read twice per authenticated request, each read `mlock`-ing a fresh 4 KiB
  buffer. Under concurrency this could exhaust `RLIMIT_MEMLOCK`, after which
  `SecretBuffer` fell back to unpinned memory for the key every derived key comes
  from — and nothing consulted `is_locked()`, so nothing said so. Fixed by
  deriving the token HMAC keys once and caching them against the file's identity,
  and by warning once per process when `mlock` fails.

- **Stored XSS through served media (0.12.4):** client-facing download and
  thumbnail responses set no `Content-Security-Policy`, no
  `Cross-Origin-Resource-Policy` and no `Content-Disposition`, leaving a browser
  fetching media directly with no layered defence against rendering it inline.
  Fixed by setting all three, with `inline` reserved for the spec's allowlisted
  content types.

- **Unbounded sliding-sync connection state (0.12.4):**
  `sliding_sync_connections` is keyed on a client-chosen `conn_id` and was erased
  only on the `M_UNKNOWN_POS` path, so any authenticated client could grow it
  until the process was OOM-killed. A one-hour idle eviction was *documented* on
  the `last_used` field and never implemented — the field was written on every
  request and read nowhere. Fixed with that eviction plus a per-user/device cap.

- **No self-service account closure (0.12.4):** `POST /account/deactivate` had no
  handler, so a user whose credentials were compromised could not close their own
  account; only a reversible admin lock existed. Implemented with UIA, permanent
  deactivation, full token revocation, and retention of the users row so the
  localpart is never reissued.

- **A defence-in-depth control that existed only in tests (0.12.4):** the
  X-Matrix/TLS peer cross-check read `tls_peer_server_name`, which production
  code never assigned — only four conformance tests did. The branch could not
  fire, while its comment and those passing tests asserted a control that was not
  running. Removed, with the reasoning recorded where it stood: inbound
  federation TLS is one-way, so no peer name exists to compare.

- **Unauthenticated outbound amplification via remote-key resolution (0.12.4):**
  `resolve_inbound_remote` calls the remote-key resolver before
  `check_inbound_request_signature`, because verifying a signature requires the
  key being resolved — the ordering is inherent and cannot be reversed. Under
  the shipped `default_policy=allow`, an unauthenticated sender could therefore
  name any origin in an `X-Matrix` header and make this server perform
  `.well-known` + SRV + DNS discovery and an outbound
  `GET /_matrix/key/v2/server` against a host of their choosing: load here, and
  a reflection vector at the named third party. `CachedServerDiscovery` did not
  help, being keyed on the very field the attacker varies. Fixed with three
  budgets keyed on source IP — a per-IP resolution rate, a process-wide
  in-flight cap that rejects rather than queues, and a negative cache for failed
  resolutions — with both pre-authentication containers capped and FIFO-evicted.
  `default_policy=deny` with an `allowed_servers` list already closed this
  independently, since the policy check runs before resolution.

- **Forged-but-signed federation membership events (0.12.7):** `send_join`,
  `send_leave`, and `send_knock` verified an inbound PDU's Ed25519 signature,
  content hash, and sender/origin consistency, then persisted the event and
  membership row after checking only that the room existed — never running
  `authorize_event_against_auth_events`, the same gate the ordinary `/send`
  transaction path already applied. Signature verification establishes who
  signed an event; it never establishes whether they are permitted to make
  the transition, so any remote server holding a valid signing key for
  *any* domain could join a user into an invite-only room, or move a
  membership it had no power level to move, simply by presenting a correctly
  signed PDU. Fixed by running the identical authorization gate in the
  membership acceptor before anything reaches the store.
- **DNS-driven substitution of a server's TLS identity via SRV delegation
  (0.12.7):** `ServerDiscoveryResult` had no field distinguishing "where the
  packets go" from "whose certificate must be presented", so every outbound
  URL — including `/_matrix/key/v2/server`, the root of trust for every
  signature a server makes — was built from the SRV target rather than the
  original hostname the spec requires the certificate to name. SRV records
  are unsigned DNS, so anyone able to forge a DNS response could redirect a
  homeserver to a host presenting a certificate for a name it legitimately
  controls, and be trusted as the origin server. Fixed by adding
  `ServerDiscoveryResult::tls_server_name` to carry the certificate identity
  separately from `pinned_addresses`/`resolved_host`, and by making
  `resolve_destination` take the certificate host as a required parameter
  rather than deriving it.
- **Unauthorized room-state disclosure (0.12.7):**
  `GET /rooms/{roomId}/state/{eventType}/{stateKey}` checked only that the
  room existed and returned the state event's content to any authenticated
  user, unlike its two sibling handlers in the same file, which both perform
  a proper membership check. A non-member could read any named piece of
  current room state, including state written after they left or without
  ever having joined; the endpoint's 403 text was also returned for a room
  that did not exist, at all, giving a non-member no way to distinguish the
  two. Fixed so a joined member reads current state, a user who has left
  reads the state as it stood at their leave point, and everyone else —
  including a banned user, a never-joined user, and a nonexistent room —
  receives an identical 403.
- **Refresh tokens outliving logout (0.12.7):** single-device `POST /logout`
  revoked the access token and flipped the in-memory session but never
  touched the refresh token, and `refresh_local_session` admits any refresh
  row that is merely unrevoked — so the client that had just logged out, or
  anyone holding a stolen refresh token, could immediately mint a fresh
  access token. `logout_all`, device deletion, and password change already
  revoked refresh tokens; single-device logout was the one path that made
  logout cosmetic. Fixed by revoking the device's refresh token alongside its
  access token on single-device logout.
- **Resurrection of revoked credentials via password change (0.12.7):** with
  `logout_devices` (the default), password change revoked every token for
  the user and then restored the caller's own device with an unfiltered
  `UPDATE access_tokens SET revoked = false WHERE user_id AND device_id` —
  a statement that cannot distinguish a token it revoked microseconds
  earlier from one revoked days earlier by a logout, an admin action, or a
  previous password change, and so un-revoked all of them. A password change
  is precisely the action a user takes after discovering a compromise, so
  this handed the attacker's revoked token back. Fixed by replacing the
  revoke-then-restore pair with `revoke_tokens_for_user_except_device`,
  which never touches the caller's device, and by removing
  `restore_tokens_for_device` outright so no store function can clear a
  `revoked` flag. See
  [ADR-0052](adr/0052-revocation-of-credentials-is-one-way.md).
- **Worker-thread exhaustion via slow request bodies and partial TLS records
  (0.12.7, two findings fixed together):** request-head reads enforced both
  an overall deadline and an inter-byte cap, but request-**body** reads
  enforced neither — only a fresh 15-second poll per 4096-byte chunk, so a
  client dribbling a declared `Content-Length` could hold a worker thread for
  roughly `(bytes / chunk) x 15s`, unbounded in practice. Separately, TLS
  sockets were restored to blocking mode after the handshake and
  `TlsConnection::read` called `SSL_read_ex` on them directly; the HTTP
  layer's `poll(POLLIN)` proves TCP bytes arrived, never that a complete TLS
  record did, so a peer sending one byte of a record made the socket
  readable, entered `SSL_read_ex`, and blocked in the kernel indefinitely —
  past the poll deadline, past the head deadline, past the new body
  deadline, outside every timeout the server believed it was enforcing. The
  body deadline is inert on TLS listeners without the second fix, which is
  why they shipped together. Fixed by adding a total body-read deadline
  scaled to the declared length at a 16 KiB/s floor, and by keeping TLS
  sockets non-blocking for the life of the connection with one shared
  `pump()` driving `WANT_READ`/`WANT_WRITE` against a deadline for both
  reads and writes. See
  [ADR-0054](adr/0054-tls-sockets-stay-non-blocking-for-the-life-of-the-connection.md).
  The body deadline was later replaced by a continuous minimum body rate
  (2026-09-29 audit HTTP-1, ADR-0077): with the old deadline and a 5 s
  inter-byte gap, one byte every 4.9 s still held a worker for most of an hour
  on a large upload.
- **Unconfined decoder on the primary production platform (0.12.7):** the
  thumbnail worker exists so a libpng/libjpeg-turbo memory-safety bug is
  contained rather than fatal, and OpenBSD (`pledge("stdio")`) and FreeBSD
  (`cap_enter()`) grant it no filesystem, socket, or process-creation access
  — but on Linux it installed `apply_seccomp_filter()`, the general *server*
  allowlist, which permits `socket`, `connect`, `sendto`, `openat`,
  `unlinkat`, `execve`, and `clone`. On the primary production platform the
  decoder was therefore effectively unconfined despite the file's own
  comment claiming a decoder exploit had "nothing to reach for". Reaching
  for the existing stricter `apply_worker_seccomp_filter()` would have
  looked like a fix while changing almost nothing: it was built for the
  federation worker and still permits sockets, `openat`, and `clone`. Fixed
  with a third, decoder-specific profile,
  `platform::apply_decoder_seccomp_filter()`, matching the `pledge("stdio")`
  boundary on all three platforms, with a regression test asserting it is
  strictly tighter than the worker profile on sockets, `openat`, and
  `clone`. See
  [ADR-0053](adr/0053-the-thumbnail-decoder-gets-its-own-syscall-profile.md).

### September 2026 audit closures (v0.12.9)

A full-surface audit produced 33 confirmed findings, all fixed in 0.12.9. The
threats they represent, and the mitigations now in place:

- **Account locking was defeatable through token rotation.** `POST /refresh`
  authenticates with a refresh token and so never reached the access-token
  moderation gate; a locked account could mint fresh access tokens indefinitely.
  Mitigation: `refresh_local_session` carries the locked-account check itself.
  Suspended accounts are deliberately still served — see ADR-0058.
- **A refresh token could resurrect a deleted device.** Mitigation: refresh
  requires the device row to still exist in the persistent store.
- **One client's failed TLS connection ended other clients' connections (security audit run-1).** The error it left in
  the thread's OpenSSL queue was read as the failure of the next connection that had to wait, so a client without an
  account could break others' uploads and downloads on a direct TLS listener. Mitigation: the queue is emptied before
  every call (ADR-0971).
- **Strangers could stop every password reset by email (security audit run-1).** Sessions for addresses that nobody holds
  filled the one pool, six wrong codes deleted a mailed code, and one client spent an address's ten mails of a day in ten
  minutes. Mitigation: resets have a pool that refuses nobody, a code is kept with its address and not with a session, its
  wrong guesses are capped for each client and in all, and the mails are paced (ADR-0973). A mail
  that never left the server takes no place, but one whose send threw does, as the relay may have it (ADR-0996). A
  locked account gets neither a mail nor a new password. The answers
  still do not tell whether an address has an account. Residual: with two or more client addresses a stranger can make
  the owner of one address wait up to 4 hours for the next mail, and with 512 can use up the guesses at one code. With
  1024, and a token for a trusted identity server, strangers can still fill the pool for registration or for
  third-party addresses.
- **A slow-reading client could exhaust the worker pool over plain HTTP.**
  Accepted sockets were blocking on `send`. Mitigation: `SOCK_NONBLOCK` at
  `accept4`, and every send path waits for writability against a deadline —
  extending ADR-0054's rule from TLS to plaintext.
- **Clients that do not read their responses held every thread (security audit run-1).** The wait above was on the
  thread, 15 s for each piece. Four addresses, or one behind a trusted proxy, held the request pool; two requests held
  the threads for long-polls or for remote media, which have no share for each client. Mitigation: no thread waits for
  a client to read. The response waits with its connection, for 30 s without progress, in a budget of 512 MiB that
  takes from the client that holds the most (ADR-0970). Residual: many addresses, each with as much unread as an honest
  client, can push a slow honest reader out, and a request head or TLS handshake sent slowly still holds a worker of
  its client's share (ADR-0077).
- **A remote file came back after an administrator had blocked it (security audit run-1).** The quarantine or removal was
  stored with the cached copy and ended with it, after a day at the latest, and another spelling of the server name was
  never blocked. Mitigation: the decision is a policy rule for the canonical server name and the media ID, asked before the
  cache and before any fetch (ADR-0974). The canonical name covers every spelling that leads to the same server: case, a
  dot at the end, the default port, leading zeros and the forms of an address (ADR-0982). Residual: the origin can offer
  the same bytes under a new media ID or under another server name.
- **One account could fill the server's memory with sliding sync state (security audit run-1).** The budgets counted the
  list definitions, not the windows, the rooms sent or the names of subscriptions, and signing out freed nothing.
  Mitigation: all of it is counted, a user keeps at most 128 MiB and all users 1 GiB, the connections unused for the
  longest time go first, and a removed device's connections go with it (ADR-0975). Residual: eight or more accounts can
  reach the total, and then the connections of the users who keep the most start again with a full response.
- **A request for the public room list parsed megabytes under the runtime lock (security audit run-1).** Each entry is made
  from eight state events that a user can pad, and only filters and searches had a budget. Mitigation: a page is made from
  at most 4 MiB of state and ends with a `next_batch` before a room that does not fit (ADR-0976). The bytes did not bound
  events of many small members, and each request parsed again. What was read of a room is now kept until its state
  changes, a request parses at most 131,072 JSON values for a filter and as many for its page, and an address may send
  120 requests a minute (ADR-0981). Residual: a user who publishes many rooms with texts of 60 KB makes each search read
  4 MiB, about 4 ms, and another server may send 3,000 a minute; more than about 50,000 published rooms empty the cache.
- **A federation peer could flood forged PDUs without penalty.** Per-PDU trust
  failures were zeroed at transaction completion, so the backoff and circuit
  breaker never fired. Mitigation: the consecutive-failure count survives any
  transaction in which a PDU failed a trust check; only a clean transaction
  resets it, and only a transaction writes the count (a successful read, a
  `send_join` or an invite never resets it, and a worker's synthetic remote is
  never written back: F-59, ADR-0347). Room-ACL denials are excluded, being local
  policy rather than peer misbehaviour. These failures follow a verified
  signature; the resulting backoff decays after 5 quiet minutes (see the FED-4
  entry below).
- **A third server could put an honest relay into backoff (F-22).** A resident
  server relays the PDUs of the servers that join its rooms, and whether such a
  PDU verifies here depends on its author's keys, which the author controls. Three
  PDUs whose author served a key to the relay but an error or another key to this
  server were charged to the relay, which was then refused for five minutes per
  worker shard. Mitigation: a failed PDU is charged to the transport peer only
  when its sender domain is the X-Matrix origin (or cannot be read); a relayed
  third-party PDU is dropped with its per-PDU error and costs the relay nothing
  (ADR-0346, superseding the relayed-PDU part of ADR-0081 and the failed-lookup
  penalty of ADR-0133). A transaction in which any PDU failed verification does
  not reset the count either. Residual risk: a peer can name a third server as the
  sender of its own forged PDUs and so avoid the charge; the per-origin
  transaction and PDU rate limits and the key-resolution budgets bound that
  stream.
- **Forged X-Matrix requests locked a real peer out of federation until restart
  (FED-4).** The H-04 fix charged a failed signature to the *claimed*
  origin's `consecutive_failures`. The origin in an `X-Matrix` header is
  unauthenticated until the signature verifies, so three forged packets naming a
  peer tripped `remote_trust_policy` (which runs before the signature check) for
  every genuine request from it, and nothing ever reset the count. Mitigation: a
  failed signature is never charged to the claimed origin (ADR-0081). It is
  counted per source address (`bad_signature_per_ip_rate`, 30 per 60 s; excess is
  answered 429 `M_LIMIT_EXCEEDED` for that address only, before any signature
  work; capped, FIFO-evicted, pre-authentication container). The per-origin
  `consecutive_failures` is now written only by failures that follow a verified
  signature (malformed or oversize transactions, and PDUs the peer itself
  authored that fail verification; a relayed third-party PDU is not charged to
  the relay, ADR-0346), and the resulting backoff lapses after `remote_backoff_decay_window` (5 minutes of
  quiet) instead of persisting until restart. Residual risk: an attacker
  sharing a source address with a real peer (CGNAT, or a reverse proxy with
  `trusted_proxies` unset) throttles that address, not the named origin.
- **Debug logs retained full event content.** The event signer logged the
  canonical signing payload and the signed event JSON under field names the
  redactor did not recognise, and the legacy `LOG_*` macros bypassed the
  redaction boundary entirely. Mitigation: digests instead of payloads, and every
  `SingleLog` method routes through `redact_log_message`.
- **Restricted-room state diverged across federation.** V2 state resolution
  omitted `authorising_user_member`, so valid restricted joins failed auth.
  Mitigation: the auth-event map is populated from resolved state.
- **State resolution could diverge from conformant servers by ignoring the
  auth difference.** `resolve_state_v2` only ever considered power events
  literally present in the two conflicted state groups, never the spec's full
  conflicted set (conflicted state set + auth difference), so a power-level
  change reachable only through a conflicted event's `auth_events` chain (e.g.
  authorising a later ban) was invisible and its effect silently dropped.
  Room v12 additionally needed the conflicted state subgraph and an empty
  starting map for the iterative auth checks — support for those was missing
  entirely. Mitigation (0.12.13): `resolve_state_v2` computes the auth
  difference (and, for v12, the conflicted state subgraph) via a bounded,
  fail-closed auth-chain walk (`StateResolutionRequest::event_lookup`,
  `events::max_auth_chain_walk_events`); a missing or unreachable ancestor, or
  an over-budget walk, resolves to `rejected_state_conflict` rather than a
  partial result. See `docs/event-engine.md` and ADR-0063.
- **Reverse topological power ordering could be manipulated by an event's own
  content.** `power_level_from_event` read an `m.room.power_levels`
  candidate's sender power from that SAME event's own new content — a
  self-elevating power_levels event (granting its own sender a level it does
  not actually hold) ranked itself by the claimed level, not its real one —
  and read every other candidate's power from a shared "unconflicted" state
  map that need not match the candidate's own `auth_events` ancestor.
  Mitigation (0.12.13): power is now read from the `m.room.power_levels` (and,
  for v12, `m.room.create`) event in the CANDIDATE'S OWN `auth_events`
  (`find_auth_ancestor_context`, reusing `events::effective_sender_power` so
  the ordering agrees with the auth rules on every default), fetched through
  the same fail-closed `AuthChainEventSource` and cap as the auth difference;
  an unresolvable `auth_events` entry fails the sort closed (ADR-0063) rather
  than guessing a default. `mainline_order` was audited against the same
  defect class and found not to have it. See `docs/event-engine.md`.
- **State resolution could be ordered by the wrong power level.** The resolver
  read power levels integer-only while the auth path parsed room-v1-9 string
  values, letting a lower-power sender's event win. Mitigation: the resolver
  honours the room version policy, matching the auth path.
- **The rate limiter was itself HashDoS-able.** Bucket tables keyed by
  attacker-influenceable strings used `std::hash`. Mitigation: keyed BLAKE2b
  under a per-process random key.
- **Recorded TLS traffic was retrospectively decryptable.** The cipher list
  permitted plain-RSA key exchange. Mitigation: ephemeral AEAD suites only.
- **Rotating a registration token had no effect until restart.** Mitigation: the
  Argon2id hash is cached against the token file's version, not its path.
- **Concurrent server starts could strand the schema.** Mitigation: a
  `pg_advisory_lock` across the PostgreSQL plan, and ledger-checked idempotence
  inside each SQLite step — see ADR-0059.
- **Binary media could be silently corrupted on PostgreSQL.** Parameters were
  sent as null-terminated C strings, truncating at an embedded NUL. Mitigation:
  binary parameters are bound in libpq's binary format, and every `bytea`
  result column is decoded on read.
- **A PostgreSQL server could not read back its own signing key after a
  restart (0.12.14 audit, DB-1).** Only `media_blobs.bytes` was decoded on
  read, so `server_signing_keys.secret_key` came back as `bytea` hex text, the
  key failed to load, and the server could not sign anything until the row was
  repaired by hand. Mitigation: the decode is generic over every `bytea` result
  column (`PQftype`), and a value that cannot be decoded fails the query rather
  than reading as an empty secret.
- Smaller closures: an exported federation verifier that honoured a caller-set
  "already verified" bool; a v1 invite defaulting to room version 12 for
  signature and hash; a well-known discovery overload that resolved every host
  to a documentation IP, bypassing DNS and the SSRF checks; an unclamped
  backfill `limit`; Ed25519 secret material reaching libsodium unvalidated;
  guessable shared UIAA session ids; device IDs containing the key-ID separator;
  and transport-layer errors reaching browsers as opaque CORS failures.

### Federation reads not limited to servers in the room (v0.12.15, audit FED-2)

Threat: any federating server that knew a room ID could call `GET /state/{roomId}`,
`/state_ids`, `/event/{eventId}`, `/backfill` or `POST /get_missing_events` and receive the
room's state, member list and history, including private and encrypted rooms (ciphertext
and metadata). The providers took no origin and the server ACL was the only gate.
`/state` and `/state_ids` also fell back to the current state for an unknown `event_id`, and
`get_missing_events` ignored `earliest_events` and `latest_events` and returned every event
of the room above `min_depth`, scanned in full under the runtime lock.

Mitigation:
- Every room-scoped read now takes the X-Matrix-authenticated origin and answers
  `403 M_FORBIDDEN` with no room data unless the origin has a joined user in the room's
  current state or the room's current `m.room.history_visibility` is `world_readable`
  (`federation::origin_may_read_room`, `src/federation/EventQuery.cpp`). The gate runs
  where the data is served: the worker room snapshot for `state`, `state_ids`, `backfill`
  and `get_missing_events`, and main for `/event` (the worker relays the origin over IPC
  and main resolves the event's own room). An unknown room answers 403 so its existence is
  not disclosed; an unknown event answers 404, a known event in a room the origin cannot
  read answers 403. `/event` additionally applies the room's server ACL.
- `/state` and `/state_ids` answer 404 for an `event_id` that is unknown or not in the room.
- `get_missing_events` is the spec's breadth-first walk of `prev_events` from
  `latest_events`, skipping `earliest_events`, `min_depth` and other rooms, capped at 20
  events (default 10), at most 100 `latest_events` and 512 lookups.

Residual: the event store has no index, so each lookup is linear in the events held by the
process; the gate and the walk are bounded in the number of lookups but not O(1) each. The
worker's snapshot is refreshed per room by `room_sync`, so a membership change is seen with
that delay (a newly joined server may get 403 briefly; a server that just left may read
until the refresh).

### PDU ingestion resolved state diverging by delivery order (v0.12.13, ADR-0064 phase B1)

- **Room state could diverge from the rest of the federation depending on
  the order PDUs happened to arrive in, and a peer that controls delivery
  order could choose the outcome.** `ingest_pdu_event` authorised each
  inbound PDU against current state only and wrote its state straight into
  `current_state`; `resolve_state_v2` (see above) was correct but never ran
  on this path, so two concurrent, individually valid state events resolved
  as whichever committed last — a same-room-stripe race, not a spec
  resolution. Mitigation (phase B1): `current_state` is now a cache of
  `resolve_state_v2` run over the room's forward extremities, recomputed
  after every accepted event (`merovingian::homeserver::state_bookkeeping`,
  see `docs/event-engine.md` and `docs/database-persistence.md`). A
  `prev_event` whose state we do not have recorded fails the PDU closed
  (`missing_prev_state`) rather than guessing from current state, which
  would have reintroduced the same order-dependence through a different
  door.
- **Phase B1 completion (same branch, follow-up commits): every local and
  inbound-accepted event path, not just `ingest_pdu_event`.** A locally
  created event previously got no after-state group or forward-extremity
  update at all — a real federation regression versus pre-ADR-0064
  behavior: the next inbound PDU naming it as a `prev_event` failed closed
  with `missing_prev_state` and was dropped, and every inbound event in a
  room joined after upgrading was lost the same way, because the join event
  itself had no state group. Mitigation: `homeserver::store_local_event`
  (the choke point `persist_composed_event`/`send_event` now goes through,
  guarded by a source-tree test —
  `tests/unit/test_store_event_choke_point.cpp` — that fails the build if a
  new call site bypasses it), the same treatment for
  `LocalHttpRouter.cpp`'s `membership_acceptor` (inbound
  send_join/send_leave/send_knock acceptance), and federated-join snapshot
  seeding in `join_room`. See `docs/database-persistence.md`, "Phase B1 of
  spec-conformant PDU ingestion", for the full call-site list.
- **Residual scope, unchanged by phase B1:** the receipt-order checks
  themselves (auth against the state *before* the event vs. against current
  state, soft-failure) are unaffected — `ingest_pdu_event` still authorises
  only against current state, exactly as before; that is phase B2.

### A local state write inside a federated state event's commit window (run-3 C41, ADR-0696)

- **Memory and the database could hold different current-state rows.** `ingest_pdu_event` released `runtime.mutex`
  for every PDU's commit; a local state send, which takes `runtime.mutex` but no room stripe, could prepare the same
  `current_state` or membership row from the old memory, commit after the federated event and apply before it. The
  running server then authorised with one event and the database, and so a restart, with the other. **Mitigation:** a
  PDU commit that writes a `current_state` or membership row keeps `runtime.mutex`, so every writer of those rows is
  serialised from prepare to apply; a message's commit still releases it. Test: `[commit_window]`. **Residual risk:**
  other rooms wait for one backend transaction per accepted federated state event, as they already did for local ones.

### PDU ban-evasion accepted into client timelines (v0.12.13, ADR-0064 phase B2)

- **A banned (or otherwise power-restricted) user could keep messages
  reaching client timelines by having their server send events referencing
  DAG history from before the ban, and there was no way to tell this from a
  legitimately delayed event.** Before phase B2, `ingest_pdu_event`
  authorised every inbound PDU against current state only; a PDU whose
  `prev_events` pointed at a pre-ban tip passed that single check exactly
  the same as a normal event and was accepted outright — same effect as if
  the ban had never happened, for any message the banned user's server
  chose to backdate this way. The spec is explicit that such an event
  cannot simply be rejected (indistinguishable from a legitimately delayed
  one) but also must not reach clients. Mitigation: `ingest_pdu_event` now
  runs three checks in order — auth against the PDU's own `auth_events`,
  auth against the state before the event, auth against current state — and
  only the last is a soft failure rather than a rejection. A ban-evading PDU
  passes the first two (the state it references genuinely predates the ban)
  but fails the third (the room's actual resolved state has the sender
  banned), so it is stored — participating in state resolution, so a later
  event cannot use it to escape detection a second time — but never becomes
  a forward extremity and is excluded from every client-facing timeline
  (`/sync`, sliding sync, `/messages`, `/context`, `/event/{eventId}`,
  search — see `docs/event-engine.md`, "Phase B2"). See
  `tests/integration/test_pdu_ingestion_auth_checks_flow.cpp`, "Ban evasion" scenario.
- **Residual risk, unchanged by phase B2:** a soft-failed *state* event can
  still be admitted into `current_state` if state resolution later favors it
  — this is spec-mandated (resolution, not delivery-order tricks, decides
  state), and is exactly what state-res v2's power/mainline ordering exists
  to make deterministic and unexploitable; see "PDU ingestion resolved
  state diverging by delivery order" above.
- **Membership-acceptor path:** `send_join`/`send_leave`/`send_knock`
  acceptance runs the same three-way check in the membership acceptor
  (`src/homeserver/LocalHttpRouter.cpp`). Since 0.12.36 (R06) a content-hash
  mismatch there, and on `/invite`, is redacted and processed further rather
  than refused; see "What a remote server can get accepted or signed:
  conformance audit wave 2 (0.12.36)" below and `src/federation/AGENTS.md`.
  Since 0.12.85 (F-10, F-12, ADR-0591) the acceptor refuses a room with no local
  member before storing anything, and an event that auth rejects or soft-fails is
  refused `403` and not stored, so a banned or departed user's server is given no
  room state and a stranger's requests leave no rows.

### Gaps in room history leaving inbound PDUs unapplied (v0.12.13, ADR-0064 phase C)

- **A legitimate PDU whose `prev_events` or `auth_events` were not yet known to
  this server was held as `missing_prev_state` indefinitely, even when the
  sending server could have supplied the missing events.** Before phase C,
  `ingest_pdu_event` failed closed at the first unknown reference and never
  repaired the gap automatically. That was safe, but it partitioned the server
  from rooms whose history arrived out of order or via a different peer.
- **Mitigation:** the same path now attempts a bounded backfill from the PDU's
  origin. It tries `POST /_matrix/federation/v1/get_missing_events/{roomId}`
  (up to 20 events) and then `GET /_matrix/federation/v1/event/{eventId}` for
  individual missing references, with a hard cap of 5 outbound calls per PDU.
  Each returned event is verified independently — content hash, signature,
  `auth_events` selection, and auth against its own `auth_events` — before it
  is stored as an outlier with a recorded after-state group. An
  `/event/{eventId}` answer must be the requested event (its computed ID must
  match; 0.12.13), so an origin cannot use the fetch to plant an unrelated,
  validly signed event. Events that fail
  any check are dropped; if the cap is reached or references remain missing,
  the original PDU still returns `missing_prev_state` and is not applied, so
  unverified data never authorises a PDU.
- **An event that only this server cannot verify (ADR-0956):** a member's server could withhold the key of one event
  from this server alone, and every later event of the room, a ban included, then failed for want of the state after it.
  The state is now asked at the verifiable events above it, and a list of state is used without an event that does not
  verify here, whose key keeps the value held here. The list stands in for the unverifiable parents of an event only: it
  is resolved with the states after the parents known here, and what it leaves out keeps the known value. Otherwise a
  member of power 0 could forge an event in another server's name, send a message on it and on a ban, list the state
  from before the ban, and so undo the ban or a demotion, since the message takes the place of the ban among the room's
  extremities. Test: `[rollback]` in `tests/integration/test_peer_asserted_state_flow.cpp`. **Residual risk:** a server
  that answers slowly for the key can delay each later event by about four minutes; what that event changed is not
  changed here; a later event that names it in its `auth_events` is still not accepted; an extremity that the new event
  does not cite stays beside it until an event cites both, and the most a server can add of those is its share of the
  room's extremities (ADR-0602); where list and known state differ on a key, state resolution chooses, so a list can do
  what an ordinary event on old history can (CASA gap G10).
- **`/state_ids` fallback (ADR-0069, ADR-0070):** when those fetches cannot
  close the gap, the origin is asked for the state at the missing event. Every
  named event is verified before use, and the snapshot is refused if it names
  an event from another room, an event that fails against its own `auth_events`, a non-state event or a
  duplicate `(type, state_key)`. A snapshot state event with no local
  state-before is verified through `/event_auth` against its own `auth_events`
  only.
- **Threat considered and closed (ADR-0070):** as first implemented, such an
  event was given an after-state of its own `auth_events` plus itself. A later
  PDU naming it as a `prev_event` was then authorised against a thin state the
  origin chose, rather than the room's state before it, leaving only the
  current-state check and state resolution to stop, for example, a banned
  user's event. Such an event now carries no state group, so a PDU building on
  it must first obtain a verified state at it, or is held as
  `missing_prev_state`. Test: `[event_auth_outlier]` in
  `tests/integration/test_pdu_ingestion_backfill_flow.cpp`.
- **A list is one server's word (ADR-0917, ADR-0918):** verifying its events proves that they exist, not that the list
  is complete or current. No list is used when the state can be computed from the events already here. A state that
  rests on a list is marked on disk, with everything derived from it; an event it denies is never `rejected`, and takes
  effect only when the state this server holds, with the newer facts of the event's own auth chain, allows it.
  **Residual risk:** the list still takes part in the resolution of the current state, so what it leaves out (members,
  encryption, history visibility, server ACL) can be lost from it, and the members concerned are then soft failed until
  their membership is current again. A former moderator can keep a ban from taking effect with a forged list (CASA gap
  G12). In room version 12 a backdated event of theirs, listed beside the true current state, can also become current
  itself: it can lift a ban, ban a member or replace the server ACL, but not change the power levels. In versions 10 and
  11 it does not take effect. States taken from lists by earlier releases, and the state of a `send_join` answer, are not marked.
- **A demotion can undo an earlier kick or ban (CASA gap G10):** state resolution applies events in reverse topological
  power ordering. The demotion or removal of a moderator, sent with more power, can be applied before a kick or ban that
  the moderator made, which then fails authorisation. A remote server with a joined user of power 0 can cause this; it
  needs no forged list. In a public room (versions 10 to 12), and in an invite-only room of version 12, the removed user
  then counts as joined again and can read new messages and send, also after a restart. In invite-only rooms of versions
  10 and 11 the user gets no access. A server ACL or other setting that such a moderator made goes back to the older
  value in the same way, and so does a join rule that a sender with more power put in the place of a moderator's, since
  the event of the lesser sender is applied last. A kick or ban by a sender who keeps the power holds. **Residual risk
  (open):** a new kick or ban by an administrator repairs it. Closing the gap departs from the specified state
  resolution or needs another check, and is not decided.
- **A join keeps the room's protection or is refused (ADR-0942):** an event of a `send_join` answer is dropped when its
  signature cannot be checked, for example because its sender's server is down, and with it what rests on that event. When
  the room's encryption, its server ACL or its history visibility is among these, the join is refused with 502 and nothing
  of the answer is stored. Earlier releases
  answered 200 and stored the room without the setting: clients sent plain text, and servers that the ACL denies were
  accepted. The keys of these settings are asked for with those the join depends on, so other settings cannot use up
  their time. **Residual risk:** a resident that lies can leave such a setting out of its answer; a room joined by an
  earlier release stays without it until all users of this server leave and one joins again; while a server that the setting rests on is
  down, the room cannot be joined from here. That can be the server of a member of power 0 who once invited the member who
  made the setting, so such a member can keep this server's users from joining by taking it down; and other servers show the refused user as joined until the user
  joins or is removed.
- **First mention (ADR-0919):** an event fetched because another event names it is an outlier, and is judged when the
  server of its sender delivers it. No other server can have it judged.
- **Residual risk, unchanged by phase C:** the membership-acceptor path
  (`send_join`/`send_leave`/`send_knock`) does not backfill missing
  references yet; a membership PDU with a gap still fails closed as
  `missing_prev_state`. The `/get_missing_events` response is trusted only after
  every returned event passes its own checks, but a malicious origin can still
  omit events it is entitled to omit; state resolution against other forks is
  the same residual risk every conformant server accepts.
- **Retained unresolved PDUs (R03, ADR-0165, ADR-0896):** a PDU still unresolved after phase C is kept in
  `deferred_pdus` and retried instead of being lost. A row is written only by `ingest_pdu_event`, after the sender's
  signature was verified and for a room this server has current interest in, so a hostile peer cannot plant an unsigned
  or uninvited event; a retry re-enters ingestion and gets every check again (hash, `auth_events`, state before, current
  state), so retention confers nothing. The table holds at most 500 PDUs of one room, 2,000 in all and 32 MiB of JSON,
  and a row expires after 24 hours or 10 retries. At a limit the domain that holds most gives way to one that holds
  less. A domain's only PDU gives way to none but a server that is known to answer, and what such a domain holds counts
  an eighth. The job runs four retries at once, in turns of the sending domains, and pauses only the server that did not
  answer. The server of an event's own sender takes over a PDU that another server sent first. Waking the retained PDUs
  of a room after each stored PDU is a lookup in an in-memory index of the events each row is missing (F-18, ADR-0326),
  so the lock-held cost does not grow with the bytes a peer retains. **Residual risk:** 500 domains with one PDU each
  fill a room, and 2,000 the table. A server that is not known to answer is then refused a further PDU with an error
  until a row is placed or dropped. No accepted PDU is lost to this.
- **Recoveries of missing PDU history (ADR-0949, ADR-0950):** a recovery holds a thread for up to
  `security.federation.backfill.timeout`. A quarter of `federation.worker.relay_threads`, at most 8, run at once for
  requests and 4 for the retry job, one per registered domain; all servers named by an address share one place. Domains
  that have not answered lately hold at most half of the places. The PDUs of one transaction share one
  `backfill.timeout`, and nothing waits for a place: the PDU is retained. The time a worker reports as used can only
  shorten it. The worker runs the fetches on a pool that no request waits in. **Residual risk:** the first gap of a
  server not asked before can wait for the turns of unknown domains (measured: up to 85 s with 100 silent domains).
  A silent server delays the others of its domain, and a server stop waits for the recoveries that run.
- **Key servers that do not answer, met during a recovery (ADR-0949):** a lookup takes at most 3 s. A server that timed
  out is not asked again for 1 minute, doubling to 1 hour. The names of one domain that have never given a key cost all
  recoveries at most 15 s lately. A lookup that a recovery may not wait for is made outside it, by four threads, from a
  bounded queue that takes turns between domains; the wait is not held against the server that delivered the event.
  While another delivering domain asks too, in the same window or the one directly before it, one uses at most half of
  the `key_resolution_*` budget that all recoveries share; alone it may use all of it. **Residual risk:** two or more
  hostile domains can still use up that budget. While they do, a recovery does not place an event whose key is not
  stored; gaps that need no new key are still filled. One hostile domain that is alone can have the first try of an
  honest server refused, as before this limit. In a measurement all such events were placed in the end, the slowest
  after 506 s.
- **Key lookups that a relayed or fetched event causes (ADR-0966):** they count for the registered domain of the server
  that main verified as the request's origin, not for one shared source. One domain has at most
  `key_resolution_per_ip_rate`, all together eight times that and half of the slots, and each gets a quarter of what is
  left. A refused key is looked up later, in the turn of its domain. Recoveries have a separate total. A relayed event
  whose frame names no live request that main verified for its origin is refused before any lookup, so a compromised
  worker cannot choose the server whose policy rule and room ACL are applied (ADR-0991). **Residual risk:**
  about two dozen registered domains can use up the total; lookups of others then wait for their turn. Servers named by
  an address share one part.

### Worker EDU origin substitution (audit FED-12; review/combined pending)

A real-signature/encrypted-IPC/SQLite regression demonstrates that a worker could
substitute B's origin under A's live request and persist a fresh EDU after its
parent completed. The main-side repair requires the actual receiving channel,
a live non-ready/nonexpired main-owned verified parent and exact origin match,
checked after any runtime-lock wait and before the existing sink. Pending locks
never cover a sink callback. Admission, not full persistence, is the linearization
point; already admitted work may finish after completion/stop.

Worker propagation and legitimate-fixture migration are implemented. Normal
post-format origin checks pass 109 assertions / 1 case and supplemental lifecycle
checks 49 / 2. Related IPC, worker, sync and proxy suites pass, including the
actual socket-HTTP/separate-worker mixed PDU/EDU control (262 / 1). Independent
review and fresh combined acceptance remain pending. Ordinary requests cannot
authorize relays, and no unchecked compatibility handler is retained. Same-origin
active context selection and signed-body content substitution remain residual risks:
a parent ID is not a capability and this change does not prove signed-content
membership. No whole-finding or release acceptance is claimed. See proposed
[ADR-0142](adr/0142-bind-worker-edu-relays-to-live-main-verified-requests.md).

### Federation EDU identity, invite authorisation and device-list fan-out (audit FED-3, FED-5, FED-7)

- **`m.direct_to_device` sender not bound to the sending server (FED-3).** The EDU's
  `sender` was stored as given, targets were not checked to be local, and `message_id` was
  never read. Any peer could deliver verification requests and key requests that appeared to
  come from any user on any server, and invented targets grew the to-device queue without
  bound. Mitigation: the sink requires `server_name(sender) == origin` (otherwise the whole
  EDU is dropped and logged; the transaction still succeeds), queues only for existing local
  active users, drops an EDU whose `message_id` is missing or over 32 codepoints, de-duplicates
  on `(origin, sender, message_id)` in `federation::EduIdempotenceWindow` (65 536 entries, 24 hours,
  oldest evicted first; an ID is recorded only after the EDU's messages have committed in one
  transaction, so a failed store can be resent), and stops at 1 000 (user, device) deliveries
  per EDU. **Residual
  risk:** the window is in memory only, so a replay that straddles a restart is delivered
  again, and a replay older than 24 hours or evicted by 65 536 newer messages from any origin
  is too; persisting it would need a migration and buys little for a best-effort EDU. The
  origin in an `edu_ingest` frame remains worker-claimed, but the FED-12 repair
  above correlates it with a live main-owned verified request before sink admission,
  and since 0.12.71 (F-74, ADR-0395) main also requires the relayed EDU to be one the
  verified `/send` body carried, by a digest of its canonical `(edu_type, content)`
  pair, consumed once per occurrence. A compromised worker can no longer inject an
  EDU as another server's users; it can still replay or reorder, within one live
  request, EDUs that server really sent. ADR-0071 covers PDU re-verification.
- **A compromised federation worker could claim any one-time key and read any device list, keys or profile
  (GHSA-3p5v-vrg8-f545).** The worker's database role is denied `one_time_keys`, `devices`, `device_keys` and
  `profiles`, but main ran its `otk_claim_ingest`, `device_keys_query_ingest`, `user_devices_ingest` and
  `profile_query_ingest` frames as sent, so a worker under an attacker's control could drain every local device's
  one-time keys (each claim deletes them, breaking Olm session setup for those devices until clients upload more) and
  read any local user's devices, keys and profile with no remote request behind it. Mitigation (0.12.88, ADR-0595): a
  verified request of one of these routes carries one permit, a digest of the relay kind and the argument main read
  from it, and main admits a relay only by consuming an equal unused permit on the live parent the frame names. **Residual
  risk:** a compromised worker can still relay the claim or query a remote server really sent, once, and answer that
  server as it likes; it cannot widen the claim to other users or repeat it.
- **Inbound `/invite` overwrote a ban with a forged invite (FED-5).** `invite_handler` ran no
  room authorisation rules: it rewrote the target's membership row from `ban` to `invite` and
  stored the remote event as the target's current `m.room.member` state, so local composition
  then allowed a banned user to join an invite-only room. Mitigation: for a room whose create
  event we hold, the invite is authorised against the room's current state first (sender
  joined and permitted to invite, target not banned or joined; 403 `M_FORBIDDEN` on failure),
  a `ban` row is never replaced on this path, and for such a room neither the event nor any
  state row is written (spec: the invite is delivered again by a federation transaction,
  whose path does the full PDU checks). The URL `{eventId}` must equal the event's
  reference-hash ID (400 `M_INVALID_PARAM`), as the worker relay already required. An invite
  for a room we hold no state for keeps the stripped-state behaviour, since nothing can be
  checked. **Residual risk:** until the transaction copy arrives, a local user invited to an
  invite-only room we host cannot join it from this server (their join is authorised against
  state that lacks the invite); that is the spec's ordering, not a regression.
- **Device-list and signing-key EDUs wrote one row per local user, per EDU (FED-7).** Each
  EDU recorded a change for every local user (not only those sharing a room with the subject),
  with no de-duplication or pruning, one synchronous commit per row under the runtime mutex.
  Mitigation: a change is recorded only for local active users who share a joined room with
  the subject; nothing is written if none does. All rows for one EDU are written as one
  batch (one stream position, a watermark write and one row transaction), and `device_list_changes` holds at most one
  row per (observer, subject): a repeat replaces the earlier row at the newest stream
  position, which is what `/sync` needs because it reports only the latest change per
  subject. The table is thereby bounded by observers x subjects that share a room, so no
  age-based pruning is needed and no sync token can lose a change. No migration was needed.
  **Residual risk:** the per-origin EDU rate limit is not weighted by fan-out, and the write
  still happens under the runtime mutex (now once per EDU rather than once per user).

### Sliding sync served rooms by name; private receipts reached every member (audit CSAZ-1, CSAZ-4)

- **Sliding sync trusted every room ID the client named.** A `room_subscriptions` key
  was served without a membership check (name, members, all matching state and up to an
  unclamped number of timeline events), and the `receipts` and `typing` extensions
  returned whatever rooms the client listed. The only secret protecting a room was its
  ID, and IDs below room version 12 are sequential. Each subscription also scanned the
  whole event store, so one request was a CPU amplifier.
- **Mitigation:** `sync::room_access_for` classifies the caller's current membership. A
  subscription is served in full only for `join`; `invite` yields `invite_state` only (an
  ignored inviter's invite is omitted); every other membership omits the room. The
  extensions drop rooms the caller has not joined. `timeline_limit` is clamped to 100, and
  more than 256 subscriptions or 256 `required_state` pairs on a list or subscription is a
  400 `M_INVALID_PARAM`. `world_readable` is deliberately not treated as permission to
  subscribe. Tests: `[csaz-1]` in `tests/integration/test_sliding_sync_flow.cpp` and
  `tests/unit/test_sliding_sync.cpp`.
- **`m.read.private` and `m.fully_read` were delivered as ordinary receipts.** Both
  `/sync` and sliding sync indexed every stored receipt of a room by type and user, so
  every member saw a user's private read position (spec: "Servers MUST NOT send the
  `m.read.private` receipt to any other user than the one which originally sent it").
  `m.fully_read` was stored as a receipt too, and `POST .../receipt/m.fully_read/...` also
  federated it.
- **Mitigation:** one shared predicate, `sync::receipt_visible_to`, gates both surfaces:
  `m.read` is public, `m.read.private` is visible only to its sender, `m.fully_read` never
  appears under `m.receipt`, and an unknown type is withheld. `m.fully_read` is now stored
  as the owner's `m.fully_read` room account data, delivered through `/sync` and the
  sliding sync `account_data` extension. Only `m.read` is federated, and an inbound
  `m.receipt` EDU keeps only `m.read` entries. Tests: `[csaz-4]` in
  `tests/conformance/test_receipt_conformance.cpp`,
  `tests/integration/test_receipt_federation_flow.cpp` and
  `tests/integration/test_sliding_sync_flow.cpp`.
- **Residual risk:** the `receipts`/`typing` extension `rooms` lists are not themselves
  length-capped, so a request can still name many rooms; each is one membership lookup.
  An invited user's `invite_state` is the invite's stored stripped state (see audit
  CSAZ-7 for what that state contains).

### History visibility was never enforced; state reads admitted any membership row (audit CSAZ-2, CSAZ-3)

- **`m.room.history_visibility` was read only for `/publicRooms`, the initialSync peek
  and the space hierarchy.** In a room set to `joined` or `invited`, a newcomer read the
  entire earlier history through `/messages`, `/context`, `/event`, `/search`, `/relations`,
  `/threads`, `/sync` and sliding sync; the owner's setting had no effect. Only the default,
  `shared`, behaved.
- **`initialSync`, `/members` and `/state/{type}/{key}` admitted any membership row.** An
  invite, a knock (anyone can create one in a knock room), a declined invite, a ban and a
  leave all passed, and the answer was the room's *current* state, roster and newest
  messages, indefinitely: a banned or departed user kept reading. `/members` also ignored
  `at`.
- **Mitigation:** one filter, `sync::HistoryVisibility`, applies the spec's five rules to the
  state recorded at each event (ADR-0064 state groups; ADR-0084), with the two
  before-or-after special cases (`m.room.history_visibility` events and the user's own
  `m.room.member` events). It is built once per request, caches per state group, and fails
  closed: an event with no recorded state, a broken group chain, or a rejected or soft-failed
  status is not visible. Every client read path that returns room events goes through it:
  `/messages` (the page skips hidden events and its token still advances), `/context` (target
  404, `events_before`/`events_after` filtered, `state` pinned to the last returned event),
  `/event` (404), `/search` and its per-result context, `/relations`, `/threads`, `/sync`
  timelines (including the initial join snapshot), the sliding sync timeline and the
  `initialSync` chunk. One predicate, `sync::room_read_access_for`, gates state reads: `current`
  for a joined user, `as_of` (the state recorded at the event that ended their join) for a user
  who left or was banned, `none` for a knock, an invite, a declined invite or a forgotten room.
  It drives `initialSync`, `/members` (which now honours `at`, capped at a departed user's
  leave), `/joined_members` (joined only), `/state` and `/state/{type}/{key}`. A user with no
  read access may peek (`/messages`, `/event`, `/context`, `initialSync`) only when the room's
  current visibility is `world_readable`. Tests: `[csaz-2]` and `[csaz-3]` in
  `tests/conformance/test_history_visibility_conformance.cpp`,
  `tests/unit/test_sync_history_visibility.cpp` and
  `tests/integration/test_sliding_sync_flow.cpp`.
- **Residual risk:** history stored before state groups existed has no recorded state, so
  its visibility at the time cannot be proved: it is visible only to users who were joined when
  it was sent (rule 2 from their own membership timeline, undeterminable means denied; an outlier
  fetched as history with no state group is denied, ADR-0415), and
  `shared` or `world_readable` history from that period is not shown to later joiners or
  peekers until state is recorded for it. The unread counts
  (`notification_count`, `highlight_count`, the `by_notification_count` room ordering and the push
  badge) count only events that pass the same `sync::HistoryVisibility::can_see` filter
  (`unread.visible()`, the badge's `classifier.visible()`), and since 0.12.40 only events after the
  start of the user's current join (ADR-0205), so they no longer reveal how many messages preceded
  it. What remains is that a user who left and rejoined is not counted the events they could see
  before leaving. `/notifications` rows are
  returned as recorded: they were created for a user who was joined at delivery, and are not
  re-filtered. `/messages` examines at most `server.client_api.max_messages_events_examined`
  (default 10,000) events and 2 MiB of their JSON per
  page, read in place from where its token stands (ADR-0977). The per-request indexes (events, state groups) are O(store)
  to build, in line with the store's existing linear scans.

### Unauthenticated proxying pinned request workers; the remote-fetch opt-in was not enforced (audit HTTP-2, OUT-7)

- **HTTP-2: `publicRooms?server=`, a remote-alias directory lookup and remote media fetches
  held a main-pool thread for the whole outbound round trip.** The spec lets a client call
  them without authentication, and they ran server discovery and a federation request
  synchronously with a 60 s `remote_timeout` (a federation-worker round trip waited up to 10 s
  longer). Releasing the runtime mutex frees the mutex, not the thread, so a peer that
  accepted a connection and never answered pinned all 8 request-pool threads at about 8
  requests a minute and stalled every client and inbound federation request. It also made the
  server send signed requests on the attacker's schedule.
- **OUT-7: `security.media.remote_fetch_enabled=false` (the default) did not stop remote media
  fetches.** The flag was checked only in `media::fetch_remote_media`, after discovery, the
  federation request (up to `max_upload_size` bytes, 120 s) and the legacy fallback had already
  run, and the result was then discarded. On the default configuration any unauthenticated
  caller could make the server connect to an arbitrary server and download up to about 50 MiB,
  which also made OUT-1 and OUT-2 reachable on the default configuration.
- **Mitigation (ADR-0079):**
  - OUT-7: the flag, and the `allow_remote=false` query parameter the spec defines on the
    download and thumbnail routes, are checked at the top of every remote media route (legacy
    `/_matrix/media/v3/` and authenticated `/_matrix/client/v1/media/`, download and
    thumbnail, including the federation-media fallback) before any discovery or outbound
    call. The answer is `404 M_NOT_FOUND`.
  - HTTP-2: every client-triggered outbound call (the routes above plus remote media when
    enabled) takes a slot in `http::InFlightBudget` before it leaves: 16 in flight overall (half
    the request pool of 32) and 3 per client address by default (`server.http.client_outbound_max_per_client`,
    ADR-0751; keyed by `rate_limit_client_key`, so `trusted_proxies` applies).
    Over either cap the answer is `429 M_LIMIT_EXCEEDED` with `retry_after_ms` 1000, at once. The
    total deadline, discovery included, is 10 s for directory lookups and 30 s for media, and
    the federation-worker round trip may exceed it by at most 2 s. The slot is an RAII object
    taken before the runtime lock is released and dropped on every exit path. Discovery and the request
    of one outbound call share its time-out, and discovery gets half of it (ADR-0928). Tests:
    `[http-2]` and `[out-7]` in `tests/integration/test_client_outbound_proxy_flow.cpp`,
    `tests/unit/test_http_in_flight_budget.cpp`, `tests/unit/test_client_outbound_proxy.cpp`.
  - ADR-0121: remote media no longer runs on the main pool at all. A cache miss is handed to a
    dedicated media fetch pool (16 workers), admitted by its own budget (64 running or queued, 8
    per client, `429` over either, at once), so a peer that never answers can occupy that pool
    but no main-pool worker. Concurrent requests for one remote file share one fetch. Tests:
    `[media-fetch-pool]` in `tests/integration/test_remote_media_fetch_pool_flow.cpp` and
    `tests/unit/test_remote_media_fetch.cpp`.
  - F-17 (ADR-0350): `POST /keys/query`, `POST /keys/claim` and `POST /join/{#remoteAlias}` were the
    exceptions: each called remote servers one after another with the full 60 s `remote_timeout`, no slot
    and no cap on the number of servers, so one body naming many stalling servers held a main-pool thread
    for their summed timeouts. A key request now takes one slot for all its remote calls, draws them from
    one 30 s deadline and asks at most 16 distinct servers; the rest are reported in `failures` and the
    local part of the answer is still returned. A join by remote alias takes a slot (`429` when none is
    free) and runs under the 10 s directory deadline. Tests: `[f-17]` in
    `tests/integration/test_client_outbound_proxy_flow.cpp`.
  - ADR-0927: a remote join, knock, leave or invite rejection takes a slot of the same budget and lasts longer. A join
    holds it until its last call has ended, at most `join_race_deadline` plus two times `join_timeout` (405 s by
    default) and one key fetch that is already running; a knock at most `join_race_deadline` (45 s) and one such fetch;
    a leave two calls of at most `remote_timeout` each. These also take a slot by account, with the per-client number,
    so an account that comes from many addresses gets no more of them than from one; an application service is limited
    for each user it acts for. A leave or a rejection that is refused there takes one of a separate reserve: an eighth
    of the request threads, at least one, and one for each account. The caps of the three budgets a slow peer can fill
    (client outbound, leave reserve, policy server) add up to seven eighths of the request threads; with fewer than
    seven threads they add up to all of them.
  - ADR-0927, ADR-0929: the keys a join depends on are asked for first, then those of the room's other settings, and
    the whole exchange ends at one deadline. PDUs that arrive during the join share one `backfill.timeout`; what is left is
    retained for the retry job, and so is what this server had no room to take in. Slow servers in the part a join depends on can use up its time, and the join is then
    refused. The resident chooses that part, and could as well refuse; a member can do the same to the users that member
    invites, while the room stays open to everyone else. A user who may set state with an empty state key can delay
    other settings, but not the encryption, the server ACL and the history visibility (ADR-0942). A user who may make
    one of these three, or who invited such a user, can stop joins from here with a server that gives no key.
- **Residual risk:** an attacker holding every slot of the global cap (half the pool) costs the
  pool that half for up to 10 s for a directory lookup, 30 s for media and about 7 minutes for a remote join at a time.
  With the default numbers that needs several accounts and several addresses; while it lasts, other clients' remote
  joins and lookups are answered `429`, and leaves go on in their reserve, which as many accounts as it has slots can
  fill with stalled leaves for about a minute at a time. A stalled join of one user keeps others on this server out of
  that room for as long. One address holds up to the
  per-client cap, 3 by default (ADR-0751), so filling a global cap of 16 takes 6 addresses
  rather than 16; an operator who sets the per-client cap equal to the global cap lets one
  address fill it. A botnet can keep the slots busy and lock legitimate remote lookups out
  with 429; the other half of the pool stays available to everything that does not leave
  this server. Threads are still
  blocked while a call is in flight: the fix bounds how many, and a separate pool or an
  asynchronous proxy path was rejected for now. Outbound calls to operator-configured
  destinations that an unauthenticated client can trigger (identity-server `requestToken`)
  are not under the budget; the appservice `query_user` and `query_room_alias` hooks of
  `GET /profile` and `GET /directory/room` are, one slot per request (ADR-0417). DNS lookups
  inside server discovery are bounded by the resolver, not by the deadline. Clients behind a
  shared address that is not a configured trusted proxy share that address's per-client slots
  (3 by default).

### Outbound destination agreement (OUT-1, OUT-2)

Malformed Matrix server authorities are rejected before discovery. Media
redirects and the outbound transport share libcurl's URL parser and preserve
encoded paths and queries. Userinfo, fragments, encoded authority bytes and
IPv6 zone identifiers are refused. Every newly opened socket must match one
approved numeric IP address and the parsed destination port. Environment
proxies and connection reuse are disabled because they could bypass that
request's peer check (ADR-0097). Parent real-TLS regressions cover IPv6,
multiple pins and requests refused before connection. This does not replace
the discovery layer's private-address policy or TLS hostname verification.

### State-resolution completeness and work bounds (EVT-5, EVT-9)

Missing power-level ancestors no longer silently truncate mainline ordering:
the shared event source loads them, and missing, malformed or cyclic ancestry
rejects resolution. For room v12, the conflicted auth subgraph is built once
and bounded by distinct vertices, with cycle checks and reverse reachability
instead of repeated path enumeration (ADR-0095). A legal shared DAG therefore
does not exhaust the budget merely by having many paths. Over-budget graphs
still fail closed and require operational handling of the rejected resolution.

### Redactions accepted but never applied (audit CSAZ-11)

Threat: content a moderator redacted stayed readable, because an `m.room.redaction` was relayed and never applied
(`/event`, `/messages`, `/sync` and federation kept serving the original), and a redaction from a sender with no
authority could be shown to clients as if it had applied (clients apply a redaction they are sent). Mitigation: a
redaction is judged by the room version's "Handling redactions" rule using the power levels among its own
`auth_events` (so every server decides alike), applied by overwriting the target's stored JSON with the redacted
form (the original is deleted, not kept aside), and withheld from clients, push and sync wake-ups until it applies.
One that does not apply stays withheld; one whose target is unknown waits. A redaction of the room's
`m.room.create` event is never applied, so a moderator cannot make the server forget the room version. Residual risk:
the verdict is made once, so a redaction that applied stays applied if the sender later loses power (as the spec has
it: events are not un-redacted), and redacting a redaction event in room versions before 11 strips its `redacts`, so
the target no longer shows `unsigned.redacted_because` after the next restart.

### A remote server sending many sticky events (MSC4354, ADR-0854, ADR-0856)

Threat: a remote server fills the `sticky_events` table, and the push to every server that joins, with sticky events, or
sets a far-future `origin_server_ts` so its events stay sticky for longer than intended. Mitigation: sticky detection
runs in the main process only, after an event is accepted and stored as a timeline event (a rejected, soft-failed,
outlier or backfilled event, and any state event, gets no row), so the federation worker cannot make an event sticky.
The expiry is `min(received, origin_server_ts) + min(duration, one hour)` and the received time is this server's clock
at acceptance, so a timestamp in the future never extends a stay and nothing stays sticky for more than an hour. A
sender holds at most `server.sticky_events.max_per_sender` unexpired rows, a remote sender included (its oldest
expires), and a room at most `server.sticky_events.max_per_room`: one more expires the oldest row of the server holding
the most in the room, so a server that registers many users to flood a room displaces only its own rows and every other
server keeps a fair share (ADR-0857), which also bounds a classic `/sync` section (ADR-0858). The prune job deletes
expired rows every minute. This server pushes only its own users' events to a joining server, never another server's, so
a remote server cannot use it to amplify. Residual risk: a server that is not blocked can still fill a room up to the
room cap while no other server holds rows there, for an hour; the outbound queue is in memory and bounded, so a sticky
event it refuses is not sent again until that destination joins again (ADR-0856, known gaps).

Threat: MSC4354 lifts history visibility from unexpired sticky events, so a user or server that joins can read sticky
events sent before the join under `joined` or `invited` visibility. Mitigation: the exemption is in the two filters only
(`HistoryVisibility`, `ServerEventFilter`), for an `accepted` event with an unexpired row of its own room and a user or
origin joined to that room now; a user who left, a rejected or soft-failed event and an expired row are judged by the
rules as before, and a withheld redaction stays withheld (ADR-0858), the `/sync` and sliding sync sticky sections
included (ADR-0862). A row the sender cap expires in another room is a change to that room, so the worker's snapshot of
it drops the row and the worker stops exempting the event (ADR-0862). Residual risk: content a sender marks sticky is
readable by later joiners for up to an hour, as the proposal intends; a client should not mark private content sticky.

### Moderation through the state API, oversized local events, and ungated room administration (audit CSAZ-6, CSAZ-9, CSAZ-12)

Threats: a ban or kick sent as `PUT /state/m.room.member` changed room state but not the membership projections, so
the banned user stayed listed as joined and could rejoin (CSAZ-6); a client could make this server sign an event over
the spec's size limits, which every other server rejects (CSAZ-9); any member could publish a room in the directory,
any user could take any alias on this server for a room they had joined (`#admin:<server>` included), a power-level-0
member could upgrade a room, creating a replacement that names the old room as its predecessor, and anyone could file
reports about any room or event as unbounded audit rows (CSAZ-12). Mitigations: every locally composed `m.room.member`
event that becomes current state is projected in one place (ADR-0126); `compose_signed_event` refuses events over
65536 signed bytes or with a `type` or `state_key` over 255 bytes (`413 M_TOO_LARGE`); directory visibility and alias
creation need the power to send `m.room.canonical_alias` (or a server administrator), aliases must be well formed and
on this server's domain, alias deletion needs the creator, that power, or an administrator (ADR-0127); `/upgrade`
needs the power to send `m.room.tombstone` before anything is created; a report needs a joined reporter and an event
in the room that the reporter can see, and a repeat report adds no row. Residual risk: a createRoom whose content fits
the limits alone but not once signed is refused after the room is stored, leaving the room created with its initial
state up to the refused event; report de-duplication covers only the rows the admin listing reads
(`server.client_api.max_safety_report_rows`).

### Operator-opened private networks and open registration (0.12.57, ADR-0231, ADR-0232)

New surface: two settings, both off by default, let an external test harness such as Complement run against the
release build. `security.federation.allow_private_ip_ranges` lets federation reach named RFC 1918 or ULA networks,
and `security.registration.allow_open_registration` acknowledges registration without a token. Threats: a production
server configured with either. The first lets a remote server name, or a well-known delegation, steer federation
requests to internal hosts in the named ranges. The second lets anyone create accounts. Mitigations: an allowed range
must be a CIDR wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`, so loopback, link-local
(cloud metadata), CGNAT, multicast and reserved space can never be opened. The matcher re-checks every range, so a
list that bypassed validation cannot open them either. The allowance applies only to federation discovery, key fetch,
the inbound origin check and remote media. URL preview, media redirects, push gateways and identity servers, which
fetch URLs a client chooses, keep the full block. Open registration still answers a request without `auth` with a 401
`m.login.dummy` challenge. Both settings are logged at CRITICAL on every start. Residual risk: an operator who sets
either on a public server gets exactly what it says. The names and log lines are the only guard against that.

### A configurable password policy (0.12.58, ADR-0236)

New surface: `security.password_policy.min_length` and `require_character_classes` set the rule for passwords a
person chooses, so Complement can register its users. Threat: an operator weakens it on a public server and users
choose guessable passwords. Mitigations: the defaults are the rule enforced before (12 bytes, four character
classes); an empty password never passes and validation refuses a zero minimum; a weaker policy is logged at
CRITICAL on every start and needs a restart, so a reload cannot loosen it unannounced; the failed-login throttle
(AUTH-2) still bounds guessing. Residual risk: a deliberately weakened policy is the operator's choice.

### Every TLS connection takes the TLS 1.3 floor (CASA G4, ADR-0880 to ADR-0882)

Threat: the shared outbound client (federation, push, identity, application services, LiveKit, URL previews) set no
TLS version, so it took whatever libcurl and OpenSSL allowed; the listener and SMTP accepted TLS 1.2; PostgreSQL took
libpq's TLS 1.2 default, or a lower floor from the connection string or `PGSSLMINPROTOCOLVERSION`. A peer or a path
attacker could then hold a connection to an older protocol. Mitigations: the listener, the outbound client and SMTP
pin TLS 1.3 in code and stop the connection if the pin fails; every PostgreSQL connection is opened with
`ssl_min_protocol_version=TLSv1.3`, and a connection string that sets another floor or ceiling is refused; tests
prove each floor against a TLS 1.2-only peer. No setting lowers it. Residual risk: a peer, relay, gateway or database
that offers only TLS 1.2 can no longer be reached, by design; TLS 1.3's suites follow the TLS library's defaults; and
the application-service cleartext hosts stay for local backends, limited by documentation and a CRITICAL log line,
not a check (ADR-0881).

### A registration token that never expired (1.1.3, CASA 1.1.2 and G1, ADR-0886)

- **Threat:** the one registration token in `security.registration.token_file`, written by the packages at install
  time, never expired and had no use limit. Anyone who once saw it (a leaked message, a backup, a former operator)
  could register accounts for as long as registration stayed on. CASA 1.1.2 requires an activation code to expire
  within 48 hours.
- **Mitigation:** an administrator mints each token through `POST /_merovingian/admin/registration_tokens`. Every token
  expires (24 hours by default, 48 hours at most, with no setting that removes the cap) and may carry a use limit. A use
  is counted in the database before the account is created, so concurrent registrations cannot overspend a token, and
  the token is judged again under the lock just before the account commits, so a revoke or the expiry during the
  password hash wins. The
  database keeps only a keyed hash; minting and revoking are audited in the same transaction. The token file key is
  ignored and its file never read, so the old token registers no one; the key is logged at CRITICAL on every start
  (ADR-0891), and the packages write no token.
- **Residual risk:** an administrator who holds a live second-factor step-up on the admin listener can mint tokens
  (ADR-0887). A token is a bearer secret for its lifetime: send it over a private channel and use a use limit.

## Security principles

- Fail closed.
- Bound all resources.
- Treat all external input as hostile.
- Preserve Matrix server-blind E2EE.
- Separate privileges where practical.
- Prefer simple auditable code.

### Security audit follow-up (0.12.17)

Presence disclosure is restricted to current joined peers. Invite, departed, banned and unrelated users do not receive another user's presence. Required presence enum/type checks and a 1024 UTF-8 byte status limit precede stream allocation. Directory POST authentication precedes any remote discovery; publication persists independently of join rules. Media moderation refuses failed transactions before changing flags, bytes or audit projections. The PostgreSQL large-room query ceiling is removed; generic failed worker reload handling is still outstanding.

### Configurable operational budgets (0.12.18)

Normal client/federation admission, cache sizes, recovery, push and application-service budgets can be tuned within validated finite ranges. Increasing them trades memory, threads and remote-call work for headroom; no user-count capacity is implied. Larger state-ID lists still use shared per-PDU total calls/deadline, and signature/hash/authorization checks remain mandatory. Requests admitted by HTTP must fit the derived IPC request budget even when the join-response cap is smaller. Both processes derive the same frame ceiling at startup.

Fixed authentication, cryptographic, parser/decoder and sandbox boundaries remain in place. An ordinary PDU whose
missing history cannot be recovered is retained and retried within fixed limits (ADR-0165, ADR-0896). See [operator
budgets](user-manual.md#operational-budgets) and
[ADR-0109](adr/0109-configure-operational-budgets-with-shared-recovery-bounds.md).

### A peer could reset a local user's unread state (0.12.30)

Read receipts are now durable rows (`receipts` table, ADR-0169) and are the only record of
where a local user has read up to. The inbound federation receipt cap
(`max_inbound_receipt_entries`) used to evict the oldest receipt of any user, so a peer
flooding a large room it is a member of could remove local users' receipts and mark rooms
unread for them. At the cap it now evicts only the oldest receipt of a remote user; a local
user's receipt is never evicted. Inbound `data.thread_id` must be a non-empty string or the
EDU is rejected. Residual risk: the membership check is still the bound on remote receipts, and
local users' receipts are bounded by rooms, members, receipt types and threads rather than by a
fixed number.

### Forged restricted joins via relay or backfill; one sliding-sync request could stall the server (0.12.31)

Security audit run-1 (2026-10-20) found two HIGH issues, both fixed in 0.12.31.

- **A restricted join's authorising-server signature was only checked on `/send` and
  `send_join`.** The auth rules see only that the signature is present. Main's re-verification
  of PDUs relayed by the federation worker, and backfill / missing-history ingestion, verified
  the sender's signature but not the authorising server's. In a restricted room the gap was
  latent, because those paths' auth maps never carry the authorising user's membership and so
  refuse every non-invited restricted join first. That separate bug is not fixed here, and
  fixing it before this one would have let a compromised worker, or any remote server
  answering a history fetch, get a join stored that no resident server authorised. In other
  rooms a join carrying a forged authorising signature was accepted, against rule 4.2.1.
  **Mitigation:** every path that admits a remote PDU calls
  `federation::verify_join_authorising_server_signature` after the sender check and refuses
  the event unless it accepts. A local key-resolution overload is retryable, never a verdict
  (ADR-0171). Residual risk: a future ingestion path that skips the helper reopens the gap.
  `src/federation/AGENTS.md` rule 2 states the requirement.
- **Sliding-sync sorting rescanned the store on every comparison.** `by_recency` and `by_name`
  were computed inside the `std::stable_sort` comparator while the runtime lock was held, and
  lists, sort keys and `bump_event_types` were uncapped. One authenticated request could hold
  the lock for minutes. **Mitigation:** every sort key is computed once per room before the
  sort, and requests over 32 lists, 3 sort keys or 64 `bump_event_types` per list are refused
  with 400 `M_INVALID_PARAM` (ADR-0172). Residual risk: `by_recency` and `by_name` cost one
  pass over the store per list, but `by_notification_count` (one walk per room), the
  joined-room enumeration and the list filters still do per-room store work under the lock, so
  a list's cost still grows with the user's joined-room count; the 32-list cap bounds how often
  a request repeats it. The audit's other runtime-lock findings (extension rooms arrays, push
  glob matching, account-data scans) are not addressed by this change.

### What a remote server can get accepted or signed: conformance audit wave 2 (0.12.36)

The 2026-10-17 conformance audit's federation findings changed what this server accepts from
other servers. Each change, and its bound:

- **Sender signatures under every listed key ID (R05, ADR-0183).** A PDU's sender signature
  is checked against every `ed25519:` key ID listed for the sender's server, not only the
  first: unknown and expired keys are skipped, every other signature must verify, and one
  must. A relay can list extra key IDs (the `signatures` object is unsigned), so an event
  listing more than four for its sender's server is refused before any lookup, and each
  candidate goes through the admitted, rate-limited, failure-cached lookup. Residual risk: an
  event can cost up to four lookups for its sender's server where it cost one. A relay that
  adds an invalid signature under a published key gets the event dropped, which it could do
  anyway by not forwarding it; a dropped event is not recorded, so a genuine copy arriving
  another way is still accepted.
- **Hash mismatches are redacted, not refused (R06).** `send_join`, `send_leave`, `send_knock`
  and `/invite` (v1 and v2) now accept a validly signed event whose content hash does not
  match, and keep, authorise, sign and return only its redacted copy. A sender can therefore
  get a stripped copy of its own event stored, which it could always do by sending the
  redacted form; nothing it adds outside the signed, redacted form survives.
- **This server co-signs restricted joins (R04, ADR-0184, ADR-0185).** A `send_join` naming
  one of our users as `join_authorised_via_users_server` is no longer refused for lacking our
  signature; the acceptor adds it, but only when `decide_restricted_join` finds, in our own
  current state, that the joining user meets an allow condition and the named user is joined
  with invite power. Otherwise it refuses without storing or signing. The decision reads at
  most 32 conditions and validates one only while this server is joined to the room it
  names, so state kept after leaving cannot authorise anyone. Before signing, the acceptor
  drops every signature the joining server filed under our name. A local client cannot name an
  authoriser itself: every locally composed join naming a local authoriser passes the same
  decision. Residual risk: the decision is only
  as current as our view of the allowed rooms; a user who left an allowed room in a fork we
  have not seen can still be authorised, which the spec accepts ("the conditions are only
  checked/evaluated during the join process").

### Request-sized work under the runtime lock (0.12.33)

Security audit run-1 (2026-10-20) found five MEDIUM issues of one kind: work done while
`runtime.mutex` is held, sized by input a client, a sender or a remote server controls. While
the lock is held no other client request or federation callback that needs runtime state can
run, so each was a way for one party to slow the whole server (CWE-407).

- **Sliding-sync extension rooms.** The `receipts` and `typing` `rooms` arrays were uncapped,
  and each room cost a scan of every membership row. **Mitigation:** each array is capped at
  `room_subscriptions` and de-duplicated, and rooms are classified through one membership index
  per request (ADR-0174).
- **Push glob matching.** `event_match` allocated per character, and `content.body` matching
  was quadratic in the body, for every local recipient of every event. **Mitigation:** linear
  matchers with no per-character allocation, checked against the old implementation
  (ADR-0175). Residual risk: user push rules are evaluated server-side since 0.12.40; see
  "Conformance audit wave 5" below.
- **Global account data.** One user could add types without bound, growing the rows every
  account-data read scans. **Mitigation:** a configurable per-user cap on global types,
  `400 M_TOO_LARGE` beyond it (ADR-0173). Residual risk: the scans are still linear in the
  total row count; they are bounded, not indexed.
- **Unbounded devices and device names (run-4 F-05).** A user could hold any number of devices, each with a name of
  any length, and one device-list announcement scanned the device tables once per device under `runtime.mutex`
  (about 5 s at 2,000 devices, repeatable at 120 a minute). **Mitigation:** a new device past 200 per user is
  `403 M_FORBIDDEN`, a name over 256 bytes is `400 M_TOO_LARGE`, and an announcement builds one display-name lookup
  and one key index for all the devices (ADR-0582). Residual risk: an account can still hold 200 devices; the
  announcement is now linear in them.
- **Appservice namespace regexes.** Each match compiled the regex again, for every member of
  every room an event reached. **Mitigation:** `appservice::Namespace` compiles once when it is
  built.
- **Federation media multipart.** The delimiter search was O(body × boundary) on a body and
  boundary a remote server chooses. **Mitigation:** boundaries over 70 characters are refused
  (RFC 2046) and the search is linear (ADR-0176).

### Unbounded room aliases held the runtime lock (0.12.83, audit run 4 F-03, ADR-0581)

One account could create an unlimited number of room aliases through `PUT /directory/room/{roomAlias}` or
`POST /createRoom`, and every alias lookup, `GET /rooms/{roomId}/aliases` and the per-event appservice alias list scanned
the whole unindexed table under `runtime.mutex`, so each such request could block every other request for hundreds of
milliseconds (CWE-770, CWE-407). Aliases are now held in an indexed `RoomAliasTable`, and a new alias past
`max_room_aliases_per_user` or `max_room_aliases_per_room` is refused with `400 M_TOO_LARGE` before it is written. An
application service is exempt from the per-user cap (bridges own many aliases) but not the per-room cap, so a bridge cannot
make a single room listing unbounded either; a room upgrade moves at most one room of aliases and is not capped.

### Run-1 low findings (0.12.34)

Security audit run-1 (2026-10-20) found six LOW issues, all fixed in 0.12.34.

- **Header injection toward identity servers.** A client's `id_access_token` became an outbound
  header unfiltered. **Mitigation:** the outbound client refuses invalid header names and values
  before any I/O (ADR-0180).
- **Ported server names.** Splitting user IDs on the last `:` addressed members on `host:port` to
  the port, so they silently missed every event. **Mitigation:** first-`:` splitting everywhere.
- **Outbound queue starvation.** One dead or hostile peer could fill the shared outbound queue.
  **Mitigation:** each destination holds a bounded share; refusals are counted and logged
  (ADR-0177). Destinations that never answered, or whose last attempt failed, and all invites hold at most half of it
  between them (ADR-0621, ADR-0946), and their transactions leave after 24 hours. Destinations that answer slowly but
  inside the limit hold at most half of it between them and go after the others (ADR-0720). Places and turns are shared
  by registered domain, and by network for IP addresses, so invented names count as one owner; a server without a place
  gets one from whoever holds the most, and what was accepted for a server that answers is not removed for another. Nor
  is what waits for a failing server removed for names under its domain that never answered (ADR-0946, ADR-0948). The queue counts places of 32 KiB, about 128 MiB of bodies by default, refuses invalid server
  names and remembers at most 16,384 idle servers (ADR-0947). One `PUT /sendToDevice` names at most 256 servers that
  share no room with its sender (ADR-0924). **Residual risk:** while others use up the shared half, a transaction to a
  server never contacted before, or whose last attempt failed, can be refused or wait. An owner of many registered
  domains can still delay others, by tens of minutes with some hundreds of domains, as can one who fills the domain or
  network of another server with names (ADR-0946). A to-device message that was accepted and then removed is lost.
- **One user filling the shared outbound queue.** Typing, receipts, presence and device changes were one transaction for
  each server, device and request, also when they changed nothing, so other users' events found no place and were lost.
  **Mitigation:** the EDUs of a request or of a job's pass share one transaction for each server, what changes nothing
  is not sent, and repeated typing is sent every 10 seconds (ADR-0962). Such transactions may take three quarters of the
  queue and of each share of it; the rest is for events and to-device messages (ADR-0963). **Residual risk:** real
  changes still take a place each, bounded by the request limits, and to-device messages can still fill the queue.
- **Push delivery slots held by gateways the pushers' owners chose.** Gateways answering just inside the prompt
  threshold held the reserved quarter of the delivery budget. **Mitigation:** only an answer within an eighth of the
  timeout proves a host, a slower one revokes the proof, and the reserve limits a host to a quarter of its usual share
  (ADR-0721). Residual risk: many host keys answering promptly some of the time can still take the reserve; the
  pusher caps per user bound the keys.
- **Push delivery slots held by one sender's messages.** All users share the slots of the operator's gateway, and a
  message makes a batch for each member of its room. A batch that found no slot was lost, so one user who wrote to a
  large room made others lose most of their notifications. **Mitigation:** the batch waits, and the senders take turns;
  a full line, or a full retry queue, takes a place from the sender with the most in it (ADR-0978). The data that a
  client stores with a pusher, which each waiting notification holds, is limited to 4 KiB. **Residual risk:** the users of
  one remote server are one sender, so one of them can delay or displace the notifications of the others there;
  many accounts that send at once delay the others, because each has its own turn; a gateway that is slower than all
  notifications together still makes some of them late, and then lost.
- **The members of a room could make each message slow for everybody (ADR-0979).** Each message parsed the push rules and
  ignore list of every local member again, up to 512 KB for each, and gave each member 2^21 matcher steps, all under the
  runtime lock. The parsed rows are now kept until the user's account data changes, and one event has a budget over all its
  recipients: what a member needs beyond an ordinary share comes from a pool. **Residual risk:** the own shares still add
  up with the number of members; members who change large rows all the time are judged by the default rules for some
  messages, which is logged; the kept rules take up to 128 MiB. Tests: `[adr-0979]`.
- **Remote media owner forgery.** A local account named `remote-media` escaped local media quotas.
  **Mitigation:** cache membership is recorded per record and the name is reserved (ADR-0178).
- **Room version divergence.** A resident server could seat a local user in a room whose create
  event omits `room_version`, which components then judged under different rule sets.
  **Mitigation:** one accessor, and the join must match the create event (ADR-0179).
- **Unadmitted third-party lookups.** `/thirdparty/*` held request threads with no proxy slot.
  **Mitigation:** each takes an ADR-0079 slot (ADR-0181). Residual risk: a request can still take up
  to the sum of the appservices' timeouts.

### Conformance audit wave 5 (0.12.40)

- **Client-chosen push rules evaluated under the runtime lock.** The Push Rules API (R19) lets a
  client store rules the server evaluates for every event the user receives. **Mitigation:** a
  per-user rule cap (`server.client_api.max_push_rules_per_user`, default 200), per-rule bounds,
  re-validation of the stored rules on read, and 405 on setting `m.push_rules` as account data
  (ADR-0204). Residual risk: evaluation is linear in rules times event size, with a factor the
  operator sets.
- **Unread counts as a content oracle.** Once the user's own rules decide unread counts (R15), a
  keyword rule counted over messages from before the user joined would reveal whether history the
  user may not see contains a word. **Mitigation:** every counted event, in the unread counts and
  the push badge, passes `sync::HistoryVisibility::can_see` (`unread.visible()`,
  `classifier.visible()`), the filter the timeline uses (ADR-0205). The filter, not the join
  boundary, excludes an event backfilled from before the join, which is ordered after it. Counts
  also start at the user's current join, so they do not reveal how many messages preceded it.
- **Push retries as a memory or thread sink.** Retrying failed notifications (R14) keeps them, with
  their event content, until they are sent. **Mitigation:** a bounded in-memory queue (1024
  notifications, 32 per recipient) that drops rather than blocks, eight retries at most, one job
  thread that sends them one at a time, and no `runtime.mutex` across the network call
  (ADR-0206). A run of that thread stops starting attempts after 30 s, takes retries one
  recipient at a time in turn and waits at most 10 s for a gateway, so one account's slow gateway
  cannot hold it for a whole batch (ADR-0410). A gateway that answers just inside the timeout
  counts against its circuit, a recipient batch queues the pushers it has not reached after
  twice the timeout, and requests in flight per gateway host and per resolved address are capped
  (ADR-0409). Residual risk: a recipient's failing gateway can fill that recipient's share, and
  several recipients with slow gateways on several addresses can still collectively fill the
  delivery budget for the batch deadline.

### Media: header injection, asynchronous uploads and URL previews (0.12.41)

- **Upload filename in `Content-Disposition` (R17).** A client-chosen `filename` is now served
  back in a response header. **Mitigation:** a filename with control characters, path separators,
  invalid UTF-8 or more than 255 bytes is refused at upload (`400 M_INVALID_PARAM`); a remote
  server's filename or a `{fileName}` path segment that fails the same check is left out; the header is
  written in RFC 6266 form (quoted ASCII or `filename*=utf-8''`) (ADR-0211).
- **Asynchronous uploads.** `POST /_matrix/media/v1/create` lets a client create durable rows,
  and a download of a reserved ID may wait. **Mitigation:** reservations are capped per user and
  server-wide (`429 M_LIMIT_EXCEEDED`), expire, and are rate limited; waits are bounded by
  `pending_upload_max_wait_ms`, run on the media fetch pool under its admission caps, and never
  hold `runtime.mutex`; federation answers `504` at once (ADR-0212).
- **URL previews (SSRF).** `preview_url` makes the server fetch an arbitrary URL, follow its
  redirects and fetch the image it names: loopback services, cloud metadata (169.254.169.254),
  RFC 1918, CGNAT, IPv6 ULA and link-local hosts are all targets, by literal address, by a name
  that resolves to one, by redirect, or by DNS rebinding between check and connect.
  **Mitigation:** off by default (`security.media.url_preview_enabled`); http/https only, strict
  URL parsing; every hop resolved and refused if any address is private, loopback, link-local,
  CGNAT, NAT64, multicast, reserved or in `security.federation.deny_ip_ranges` (IPv4 and IPv6),
  then pinned to the checked addresses; redirects followed by our gate (at most 5), never by the
  HTTP client; one deadline (at most 30 s) and byte caps on page and image; the same `502` for
  every failure to fetch the target, so the endpoint is not an oracle (answers given before any
  fetch, such as `404` while disabled or `429` from admission, say nothing about the target);
  per-user rate limit and the media fetch pool's
  admission caps; failures cached. Fetched HTML is only scanned by a bounded, non-recursive
  `og:*`/`<title>` extractor that runs nothing; the image goes through the upload pipeline (MIME
  policy, quarantine, size cap, the requester's quota) (ADR-0213, ADR-0214). **Residual risk:**
  with previews enabled the server makes requests to public hosts on users' behalf, revealing its
  address to them and letting a user point it at any public service within the caps; `http`
  previews can be altered in transit (the content is treated as hostile either way).

### Policy and ACL decisions are main's; the worker's store is a stale snapshot (0.12.70, F-21, F-24, F-27, F-42)

Four ways a remote server that an admin or a room had denied could keep federating, or an enabled policy control did
nothing, all from trusting the worker's view or the hook's transport.

- **Admin federation policy rules not enforced on worker-routed requests (F-21, ADR-0358).** The rule was read in the
  process that handled the request. A worker's store held no rules on PostgreSQL and a start-up snapshot on SQLite (since 1.0.1 none on either), so
  a denied or quarantined origin was served and its PDUs accepted. Mitigated: `FederationProxy::handle` judges the
  verified origin in main before any branch (403 `M_FORBIDDEN`), the policy server is asked there once, and the main-side
  relay handlers judge the local rule again for requests in flight when a rule is added. The origin in a
  `pdu_ingest`, `membership_ingest` or `invite_ingest` frame is the worker's claim; a compromised worker can name an allowed
  origin, but not change what the signed event says (below).
- **A /send routed to a shard with a stale snapshot passed the room ACL (F-24, ADR-0359).** The shard is chosen by the
  first PDU's room ID, which the sender picks; until 1.0.2 only the owning shard learned of later state (every shard
  reloads every changed room since, ADR-0758, and a shard's copy still lags main's until its reload lands). A denied server with a joined
  user picked a shard whose snapshot lacked the ACL, and main's relay handler did not check. Mitigated: main reads the room's
  current `m.room.server_acl` for the transport origin and for the verified sender's server on every relayed PDU,
  membership event and invite; a refused PDU is reported with an `error` entry (`PduIngestionStatus::rejected_acl`). Residual:
  room-scoped reads (`/state`, `/backfill`, ...) still use the serving shard's snapshot for the ACL, refreshed best-effort
  by `room_sync`; they return nothing a joined member of a denied server could not already fetch, and are bounded by
  the origin-in-room gate.
- **Remote servers chose how much whole-room work this server did (release-gate audit).** A worker re-read a room for every
  accepted PDU, now merged per room (ADR-0623). Every `send_join`, resent or refused for size, walked the room's state and
  auth chain under `runtime.mutex`, now cached per room and state (ADR-0624). Residual risk: an accepted join still
  builds once, and a delivered answer is still copied under the lock, up to `join_response_max_size`.
- **A large room stopped every write on SQLite while main read it for a worker (GHSA-v27q-94w8-86hv, ADR-0967).** The read
  held one transaction for the whole room, and in rollback-journal mode a commit waits for it. Mitigated: the read lets
  the lock go after at most 256 rows or about 1 MiB, and reads again what was committed meanwhile, in slices of up to
  1,024 rows or about 4 MiB, so a worker still gets the room as one commit left it. The worker lets a room rest for three times as long as its reload took. Residual risk:
  while another process keeps writing to the database file, a large room is not reloaded and main serves it. A large
  room still costs time and memory for each reload.
- **A client's federated join, knock or leave held a request thread with no limit (release-gate audit).** Each now holds a
  client-outbound slot (ADR-0622).
- **Unlocked reads of the worker's store against `reload_room` (F-27, ADR-0360).** A data race on vectors and hash maps,
  and a window in which a room had no ACL (`room_server_acl_allows` answers true) while its rows were rewritten. Mitigated:
  the worker's store readers hold a shared lock for their own call, a reload takes the exclusive lock only for the
  in-memory swap, and the database read happens before it. Residual: the swap still walks whole tables; readers wait
  for that. The `StoreReadGuard` concurrency scenario is the ThreadSanitizer target.
- **The policy server was never contacted (F-42, ADR-0361).** The hook set no pinned addresses, so the transport
  refused every call: fail-closed deployments refused every guarded workflow, `policy_server_allow_without_result=true`
  deployments never asked the server. Mitigated: the operator-configured host is resolved in the hook, without the
  SSRF deny-list (the operator, not a peer, chose it), and calls are admitted through a bounded budget (a quarter of the
  request pool, half of that per surface), because each now holds a request thread for the round trip, some before
  authentication. Over the budget is "no usable decision", so the configured fail-open or fail-closed setting decides.
  The same lengthened lock-release window let two pre-v12 `createRoom` calls take the same `!room<N>` ID (ADR-0362);
  the ID is now reserved across the hook. Residual: `getaddrinfo` takes as long as the system resolver does; the budget
  bounds how many threads are in it.

### Presence (0.12.60)

- **Presence read without sharing a room.** `GET /presence/{userId}/status` answers 403
  `M_FORBIDDEN` for any user the caller shares no joined room with, whether or not that user
  exists, so it neither discloses presence nor lets a caller enumerate accounts. `/sync` names only
  users in a joined room, and a user who started sharing a room since the token is sent their
  peer's presence once.
- **Presence rows for users nobody here knows.** An inbound `m.presence` EDU is stored only for a
  user of the sending origin who shares a joined room with a user of this server, so a hostile
  server cannot make this one keep rows (in memory and in `presence_state`) for invented users.
  Its first 100 entries are looked at, `presence` must be in the enumeration and `status_msg` at
  most 1024 bytes. The EDU is one commit however many entries it has, and none when it repeats what is stored
  (ADR-0958). **Residual risk:** an origin can still set the presence of its own users who
  do share a room with ours, and nothing expires a remote user's presence if their server stops
  reporting it.
- **Presence off.** `presence.enabled=false` stores and sends nothing, so an operator who does not
  want to publish presence to the federation need not.
- **One account flooding the federation queue with presence.** Each change of a local user's
  presence queues an `m.presence` EDU for every server in their rooms. Two clients of one account
  fighting over `set_presence` changed it many times a second and filled the dispatch queue, so
  every other federation send was refused. A device that synced online holds the account online
  for 5 minutes (ADR-0875), a classic `/sync` no longer wakes for its own presence (ADR-0873), and
  an account's presence changes at most once every 5 s, the first change kept (ADR-0876). The
  tracker behind both is bounded and fails closed when full. **Residual risk:** one change every
  5 s per account still costs an EDU per remote server; many accounts at once are bounded only by
  the dispatch queue's own shares. A profile change stores the user's presence row again (so local
  syncs and appservices see the new name or avatar) but sends no `m.presence` EDU and is not
  limited: its federation cost is its `m.room.member` events, bounded by the profile propagation
  (ADR-0353).

### Remote space hierarchy answers (0.12.60)

- **A remote server forging or leaking rooms through a space.** The client hierarchy now asks the
  `via` servers of a space's links for child rooms this server holds no state for. Their answer is
  untrusted (ADR-0260): only the room asked about is accepted, only children the space's own
  `children_state` names are taken from `children`, only spec fields are copied with their types
  checked, local state wins over the remote answer, and each room is shown only if the requesting
  user may see it by the summary's own `join_rule`, `world_readable` and `allowed_room_ids`. A
  remote server can still describe its own rooms falsely (a private room claimed public); the user
  then sees that summary, the same exposure as any remote room preview.
- **A client using the hierarchy to make this server call out.** The walk holds one ADR-0079
  client-outbound slot and one 10 s deadline, makes at most 16 calls and asks at most 3 servers per
  room; a refused slot answers 429. `via` names are validated and this server is never asked. An answer may be at most
  2 MiB, and is parsed with the runtime lock released (ADR-0902).
- **One hierarchy request reading an unlimited number of bytes.** A space may link to many large events, and a
  restricted room's join rule may name one room many times. **Mitigation:** one budget of 1 MiB for a request, charged
  before each parse; no parsed event is kept; a join rule is judged by its first 32 entries, as a join is, and each
  named room is read once (ADR-0902). A page ends at its limit, at the budget or at the calls it may make, and its
  token names a place in the space tree. **Residual risk:** a request may still hold the runtime lock for the parse of
  about 1 MiB; it also counts JSON values, 131,072 for a request, and what it reads of a room is kept for the next one, as
  for a room summary, which needs no account (ADR-0981). A federation answer has no pages, so the largest links of a
  space with more than 1 MiB of links are missing from it with no sign. The page token is not signed: every space it
  names is judged for the user, and it never holds the ID of a link that was not read. Tests: `[byte-budget]`,
  `[allow-list]`, `[pagination]`.
- **Our hierarchy disclosing restricted rooms to other servers.** `GET /_matrix/federation/v1/hierarchy`
  serves a restricted room only to an authenticated origin with a user joined to one of its
  allowed rooms; other known children are listed only by ID in `inaccessible_children`.
  **Residual risk:** an origin that has any user in an allowed room sees the restricted room's
  summary, as the join rule intends.

### Room summary over federation (0.12.81, G13, ADR-0556)

- **A caller making this server contact servers it chose.** `GET /_matrix/client/v1/room_summary/{roomIdOrAlias}?via=`
  now asks up to 3 of the `via` servers, through federation `GET /hierarchy/{roomId}`, for a room this server holds no
  state for. The walk holds one client-outbound slot and one deadline; with no free slot it answers 429 at once, with or
  without a token. A `via` that is not a server name is `400 M_INVALID_PARAM`, and this server's own name is never asked.
- **A remote server forging a summary.** Local state always wins. A remote answer is shown only according to its own
  `join_rule`, `world_readable` and `allowed_room_ids`. **Residual risk:** a caller, even an unauthenticated one, can make
  this server contact up to 3 servers of its choosing per call, bounded by the outbound slot; and a remote server can
  describe its own room falsely, as for the hierarchy above.

### A resident server's timestamp on our joins; workers that could not verify new servers (0.12.59)

- **Resident-chosen template format (audit run 4 F-13).** A `make_join`, `make_leave` or `make_knock` template was
  checked for its identity fields only before this server signed it as the user's own event, so a hostile resident could
  have an oversized event, more than 20 `prev_events`, a non-array `prev_events` or no `depth` signed and stored in the
  user's name, bounded only by the 16 MiB response default. **Mitigation:** the completed event goes through
  `pdu_format_violation` before it is hashed (502, nothing signed, sent or stored), and the three calls cap the response
  at four times the event limit. **Residual risk:** the `hashes` and `signatures` added afterwards are not counted in the
  64 KiB check. Test: `[f13]` in `tests/integration/test_invite_federation_flow.cpp`.
- **Resident-chosen timestamps on our membership events.** When we joined or left a remote room we
  signed the `make_join`/`make_leave` template's `origin_server_ts` and `origin` as the resident server
  sent them. From room version 5 other servers judge our signing key's validity at the event's own
  timestamp (ADR-0075), so a resident could date our user's join outside our key's validity, making
  it unverifiable elsewhere, or backdate it. **Mitigation:** the joining server sets its own
  `origin` and timestamp and drops any `event_id`, as the spec's "Joining Rooms" prose says
  (`claim_membership_event_template`).
- **Workers refusing servers they had not cached.** A federation worker cannot write the key cache
  (read-only SQLite, `SELECT`-only PostgreSQL role), and the resolver read keys back after writing
  them, so a worker refused every server it had not cached at start-up. This was an availability
  failure, not a security one: nothing was accepted unverified. **Mitigation:** the resolver returns
  the key it fetched and self-verified, trusted for at most seven days, without widening the
  worker's database rights (ADR-0238).

### Recovering a PDU whose history is missing, from peers that serve only the spec's endpoints (0.12.60, A8)

- **Gap recovery depended on `/event_auth`, which a peer need not serve.** The `/state_ids` fallback
  fetched the snapshot's state events first and, for one whose own `prev_events` were unknown, asked
  `GET /event_auth`. A peer that answers 404 there (Complement's test servers, and any server that
  does not implement it) left the PDU unplaced for good. **Mitigation:** every event a snapshot names
  is fetched with `GET /event/{eventId}`, the auth chain first, all of them before any is stored. An
  event whose state-before is unknown is judged against its own `auth_events` only and stored as an
  outlier with no state group, the checks and the status ADR-0069 and ADR-0070 already gave an
  `/event_auth` entry (signature, content hash, auth selection and auth rules are unchanged).
  `/event_auth` runs only when that event's own auth events are not stored either.
- **The state was asked about the wrong event, and `/get_missing_events` named the wrong ones.** The
  request put the PDU's `prev_events` in `latest_events` and the events this server was missing in
  `earliest_events`, the reverse of the spec, so an origin skipped exactly what was wanted; and the
  snapshot was requested at a `prev_event` that had already been fetched. **Mitigation:** `latest_events`
  is the PDU itself and `earliest_events` is at most ten of this room's forward extremities; the state
  is asked at the nearest `prev_event` nothing fetched can supply. A fetched PDU that cannot be placed is
  held in memory for the one recovery (bounded by `max_missing_events` plus the general call cap, never
  persisted) and verified again from scratch when it is placed.
- **A backfilled event with a rejected auth event was dropped, not rejected.** An outlier naming a
  rejected `power_levels` event stayed unstored, so every event referencing it stayed unplaced and the
  room stopped accepting that sender's later events. **Mitigation:** as for a PDU received directly,
  such an event is stored `rejected` (after-state equal to its state-before, never state, never a forward
  extremity), per the spec's "Rejection". An auth event that cannot be found at all remains a gap and the
  event is still dropped. **Residual risk:** an origin can make this server store rejected rows for events
  it has signed; each is bounded by the same per-PDU call budgets, and none can take part in state.
- **Residual risk:** a snapshot of N unknown events costs N `/event` calls, bounded by
  `max_snapshot_outbound_calls` (256 by default); a larger gap is left unplaced. Tests: `[a8_*]` in
  `tests/integration/test_pdu_ingestion_backfill_flow.cpp`.
- **One signed PDU could stop a room's local events (audit run-2 F-01).** A rejected PDU at depth 2^53-1 raised the
  depth of every later local event past what canonical JSON carries, so composition failed, across restarts.
  **Mitigation:** depth comes from the event's own `prev_events` and stays at the limit (ADR-0314). Tests:
  `tests/conformance/test_event_depth_conformance.cpp`.
- **A non-state event in `auth_events` could stop state resolution (audit run-2 F-05).** A remote member could name
  one where selection expects room state; the auth-chain walk then failed for any conflict reaching it.
  **Mitigation:** such an entry is a disallowed selection and the naming event is rejected. Related: a fallback event no longer
  replaces current state with one fork (F-40, below).
- **A resident member could undo a ban through the ADR-0225 fallback (audit run-2 F-40).** When state resolution across a
  room's forward extremities failed (the state budget, or 20 forks in a room of 6554 state events), the next local event
  cited the newest tip and retired the rest, and its state before was that one fork's. A fork that predated a ban held the
  banned user's old join, which was written over the ban in current state and again by the next accepted PDU, so the
  banned user's next event was accepted. **Mitigation:** the fallback event's state before is the room's current state,
  so its state group and every later single-extremity recompute keep the revocation (ADR-0373). Tests: `[f40]`.
  `/state` and `/state_ids` at a fallback event answer that recorded state too. **Residual risk:** the state recorded for
  a fallback event can differ from what a peer derives from its `prev_events` alone, and a peer can reject the event
  (step 5 of the receipt checks) when the sender's standing exists only on a retired tip, so that peer's users never see
  it; current state is itself last-accepted-writer-wins while a recomputation is refused (next entry).
- **A refused recomputation of current state looked like success, and a message flood could force it (audit run-2
  F-49).** `recompute_current_state` returned true when the forward extremities could not be resolved; with more than
  `max_state_groups` tips (a member citing one old event from many messages) a state event resolution would have
  reverted, such as a demoted moderator's, stayed current. **Mitigation:** extremities that share a state group resolve as
  one, so message floods cost one state; an accepted event with no `state_key` is not made a tip once the room holds
  `max_state_groups` of them (ADR-0374); a refusal is a distinct status, logged at warning level, and callers handle it
  (ADR-0375). One server holds at most `max_state_tips_per_server` tips unless an event cites a current tip (ADR-0602), senders
  without power hold at most `max_unprivileged_state_tips` between them however many server names they run, while a
  power holder is exempt from that cap and bounded only by its own server's (ADR-0695), and
  a PDU that leaves the distinct state groups unchanged reuses the last result (ADR-0600). Tests: `[f49]`, `[tip_cap]`,
  `[state_memo]`, `[unprivileged_tip_cap]`. **Residual risk:** senders who hold power are bounded only per server
  name, so in a room an attacker controls, its moderators on many names can still approach `max_state_groups` distinct state tips; while senders without
  power fill the joint cap, an honest member's state event citing no current tip is stored but not a tip; and more than that or a room whose state exceeds `max_total_state_events` still refuses; current state is then
  the cache plus each accepted event's own row, and a state event resolution would revert can stay current until the tips
  are back within budget. Freezing current state instead would drop a ban, so it is not done.
- **A `/sync` token could rewrite the server-wide stream counter (audit run-2 F-03).** Raising it to 2^64-1 made it wrap,
  and other users' to-device messages were deleted undelivered. **Mitigation:** no client input moves the counter, a
  token ahead of the streams is an initial sync, and the allocator refuses to wrap (ADR-0315).
- **A database restore made old sync tokens look current (issue 550).** A client offline from a restore until the
  counter passed its token presented a position the server issued again, and the to-device rows numbered at or below
  it (room keys) were deleted as acknowledged. **Mitigation:** sync tokens, sliding sync `pos` and the `to_device`
  extension's position carry the database's random stream token epoch; `merovingian-server --after-restore` replaces
  it, and a token from another epoch acknowledges nothing (ADR-0592). **Residual risk:** a restore that skips
  `--after-restore` keeps the gap until the step is run. Tests: `[restore]`.
- **Reads that scaled with a room or space a user controls held the runtime lock (audit run-2 F-10, F-32, F-33, F-39).**
  `/members` probed a vector once per member, `/hierarchy` scanned all state three times per child and walked the whole
  tree for every page, `/threads` parsed every event on the server and looked roots up linearly, and one long message
  multiplied body length, pattern length and rule count in push matching. **Mitigation:** a state index and a set
  (ADR-0344); a page-bounded walk of at most 4096 rooms and a 10000-event, per-room, hash-keyed thread scan
  (ADR-0345), which now parses no event to find the threads (ADR-0990); a 2^21-step budget per recipient and event
  over the first 4096 bytes of the body (ADR-0343); globs on other keys draw from the same budget and refuse a
  wildcard match on a value over 4096 bytes (ADR-0607).
  **Residual risk:** past those bounds a very large space or busy room is answered from its first rooms or newest
  events, and `/members` still walks the server-wide `memberships` vector once. A hierarchy request is also bounded
  in bytes (ADR-0902, see below). Tests: `[f10]`, `[f32]`, `[f33]`,
  `[f39]`.
- **A join could be committed and sent on, then its answer lost; an oversized answer pinned threads (audit run-2 F-23).**
  The resident stored and fanned out a `send_join` before it built the answer, and the answer (the room's state and auth
  closure, each state event twice) was unbounded, so about 700 padded joins from one federating server pushed it past the
  worker channel's frame cap. The frame was dropped with a log line, the waiter held a relay thread for 60 s and a main
  worker for up to 130 s, the joining server got 503 for a join that was already stored and sent to the room's other
  servers, and its retry got 500. **Mitigation:** the answer is planned from IDs and sizes after the join is judged and
  before it is stored, and one that cannot fit `join_response_max_size` as a body or the frame cap (events counted at
  twice their size) is refused 503 with nothing stored or sent on; `omit_members` gives honest servers a reduced answer;
  a re-sent join is answered again from current state, so a lost answer cannot cost the joining server a ban the first
  answer held (ADR-0372); and a response over the cap releases its requester at once (ADR-0366, ADR-0368).
  **Residual risk:** a room whose state is above about half the frame cap needs `omit_members` from the joining server,
  which a server that never sends it (this one) cannot join until the operator raises `join_response_max_size`. The
  joiner's hold on the resident's thread for the duration of the planning pass is bounded by the room's state, not by the
  answer. Tests: `tests/integration/test_send_join_answer_flow.cpp` `[f23]`, `tests/conformance/test_send_join_omit_members_conformance.cpp`.
- **`make_join` cost followed the size of the server (audit run-2 F-19).** The template's auth events and the restricted-join
  decision, run for every make_join by any authenticated federating server, passed over every room's state rows and every
  stored event under the runtime lock. **Mitigation:** they read by key through the state index and by room through the
  event table (ADR-0367, ADR-0344), and the template's `prev_events` are the room's stored tips, at most 20 (ADR-0318).
  **Residual risk:** the room existence check and the forward-extremity lookup are still one pass each over flat vectors
  that grow with the number of rooms. Tests: `[f19]`.
- **One request could hold the runtime lock for work a user or remote server chose (audit run-2 F-02, F-04).**
  **Mitigation:** `createRoom` caps its entries (ADR-0316), and device and key changes write one batch for local
  observers (ADR-0317).
- **A search term and a long text could cost text x term under the runtime lock (audit run-2 F-28, F-29, F-34).**
  `POST /publicRooms`, `POST /search` and `POST /user_directory/search` searched a room name or topic (up to 64 KiB),
  a message body (up to 64 KiB) or a display name (up to the body cap) with `std::search` / `find` for a term the
  caller sized. **Mitigation:** one linear-time matcher, at most two steps per byte of text, and a term over 1024
  bytes refused `400 M_TOO_LARGE` (ADR-0330). **Residual risk:** a request still costs the bytes of text it searches.
  A display name is no longer unbounded (audit run-2 F-63, ADR-0406, 0.12.71): a profile whose serialised
  `{avatar_url, displayname}` plus extended fields reaches 64 KiB is refused `400 M_PROFILE_TOO_LARGE`, so a directory
  search reads at most that much per profile.
- **`POST /search` filter lists, context and the user directory's account scan multiplied client-chosen sizes (audit
  run-2 F-30, F-31, F-50).** **Mitigation:** the filter and `keys` lists are resolved to hash sets and a bit mask once
  per request (ADR-0332), result context is built only when `event_context` is sent and from one pass over the events
  (ADR-0333), and the directory reads the accounts once and returns at most 100 users (ADR-0334).
- **Stored per-user data grew by count but not by size, and one request could cost queue x devices squared (audit
  run-2 F-12, F-13, F-14, F-37).** A room's `m.tag` row, a to-device queue, and uploaded keys were bounded by rows
  or not at all, so one row could be as large as a request body and a `*` send walked the shared queue per message.
  **Mitigation:** account-data rows are capped at 256 KiB and a room holds at most 100 tags of 1 KiB (ADR-0339); the
  to-device queue is bounded in bytes per message and per recipient, a batch is prepared in one pass and one request
  names at most 1,000 local devices (ADR-0335, ADR-0336); uploaded keys have a shape and a size (ADR-0338).
  **Residual risk:** the number of devices a user may create is not capped, so total bytes per user are bounded per
  device, not per account.
- **A remote server could blank a client's key claim (audit run-2 F-36).** **Mitigation:** the answer is kept only
  for the users and devices asked of that server and a response that cannot be serialised is a 500 (ADR-0337).
- **The state at an event was picked by sender-chosen depth and cost the whole room history (audit run-2 F-25, F-26).**
  Federation `/state` and `/state_ids`, and the `state` of a client `/context`, walked every ancestor of the event and
  kept the greatest `(depth, event_id)` per state key, with no status filter: a remote member's rejected state event with
  a huge depth became the room's name, membership or power levels in the answer and displaced the true event, and each
  request parsed one JSON document per ancestor on the worker's small `local_pool`, with the auth chain collected
  without a bound. **Mitigation:** the answer is the state this server recorded for the event (ADR-0363): a rejected
  event is never in it, a soft-failed one is where resolution admitted it, an event with no recorded state or a broken
  chain is a 404 (or an empty `/context` `state`), and a merge of several `prev_events` is resolved under a lowered
  auth-walk budget (ADR-0365). A request costs one state-group chain and the state returned, never the room's history.
  The auth chain of `/state` and `/state_ids` is bounded at 65536 events and refused with 502 `M_TOO_LARGE`, never cut
  (ADR-0364). An answer that carries events (`/state`, `/event_auth`) holds at most 64 MiB of stored JSON. The sum is
  taken before one of these events is parsed, each event's tree is freed before the next is parsed, and all such answers
  share the parser's budget with the documents that other servers send, never the one for this server's users
  (ADR-0935). The state before an event with several `prev_events` is read as recorded (ADR-0936). Only when it was not
  recorded is it resolved, with leave from the same budget for the trees, else 503. **Residual risk:** a request still
  costs the size of the room's state in CPU time; there is no per-origin concurrency share on `local_pool` reads. Tests:
  `[state-at-event]`.
- **Hidden messages through an auth chain.** Auth chains are served without the visibility filter, and `/event_auth`
  followed the `auth_events` of a rejected event, which its sender chooses. So a server that may read the room now got
  the messages that it named there, in full. **Mitigation:** a rejected event has no chain to serve, and a served chain
  neither holds nor follows a rejected event or one without a `state_key` (ADR-0960). Tests: `[adr-0960]`.

### What a joining server takes from a resident's answer (0.12.70, F-45, F-44)

- **A resident could store any content it liked in the joining server's copy of a room (F-45, ADR-0369).** A signature and
  an event ID cover only the redacted form, so an event with content changed after signing passed every check that ran,
  and a later genuine copy was answered `already_stored`. The answer now passes the receipt checks: a hash mismatch is
  redacted, and an event the auth rules refuse, or that names one the answer lacks, is dropped. **Residual risk:** a
  resident can still omit events or offer an older event for a state slot, since individually valid events do not prove
  current state. An event whose sender's key cannot be fetched now takes its dependents with it, so a join into a room
  with a long-dead administrator can lose state or be refused. Tests: `[f45]`.
- **A creator could have an event judged by version 12's rules in an older room (F-44, ADR-0370).** PDUs parked during a
  join were verified under a guess of version 12 and replayed unchanged. The drain now verifies each afresh under the
  version the stored create declares, and ingestion refuses an envelope naming any other. **Residual risk:** a PDU in
  flight when the join commits is refused and needs the ordinary gap fill. Tests: `[f44]`.

### Ban evasion through an event fetched to fill a gap (0.12.70, F-16)

- **A banned user's message could be delivered by having it fetched (F-16, ADR-0371).** Fetched events stopped at the check
  against the state before them, and read paths withhold by status. A fetched event that fails against current state is now
  `soft_failed`, keeping its state group, and an outlier gaining a state group gets the same check. **Residual risk:** an event
  with no known state-before gets no such check; it has no state group, so read paths do not show it, but one that gains a
  group later is checked only then. Honest history from a sender who can no longer send is withheld too, as in `/send`. Tests:
  `[f16]`.

### A profile change fanning out under the runtime lock (0.12.70, F-11)

- **One user could hold the runtime lock for as long as they had rooms (F-11, ADR-0353).** The join sent to each room on a
  profile change ran under one hold, one database commit per room, and alternating two names repeated it. A request now sends
  to at most `profile_propagation_sends_per_request` rooms and the `profile-propagation` job takes the lock per room for the
  rest. The queue holds a user ID and a position, never a token. **Residual risk:** attackers alternating names can keep the
  job busy and delay other users' changes; rooms queued at a restart wait for the next change; the
  number of rooms a user may join stays uncapped, as the spec sets no limit. Tests: `[f11]`.
- **Changes repeated without a limit still delayed every request (run-1 M-54, ADR-0980).** A request's 16 rooms were 67 commits
  in one hold, and each change had them again. A request now sends to 4 rooms, a user has two changes sent at once in 5 s and
  any other when the 5 s end, and the job leaves the lock free for four times as long as it held it. **Residual risk:** each
  account has its own two changes, so many accounts together still add up. Tests: `[adr-0980]`.

### A slow peer holding outbound federation (0.12.70, F-20)

- **One peer could delay every other peer's delivery by hours (F-20, ADR-0354).** All delivery ran on one thread, attempts took
  up to 90 s, and a slow `2xx` counted as healthy. Delivery now uses a small pool with one transaction in flight per destination,
  shorter deadlines, a backoff for slow successes, and a circuit check before discovery. **Residual risk:** an attacker with many
  server names joined to active rooms can occupy several threads, about 40 s per name per backoff period; an honest peer slower
  than 10 s is throttled until it answers quickly. Tests: `[f20]`.
- **A refused invite held back a server's other traffic (ADR-0945).** A queued invite now has its own retry state, so
  a server's transactions wait for one attempt of it at most (up to about 40 s), and it is never sent after the event
  that withdraws it.
- **A repeated invite was answered 500 for ever.** The sender took it for a passing fault and repeated it 32 times, and an
  older sender held back all its traffic to this server meanwhile. **Mitigation:** an invite whose event is stored is
  answered 200 and changes nothing, after the checks that can refuse the user and before the limits; an ID that belongs to
  another event is a 400 (ADR-0964). Tests: `[adr-0964]`.

### An excluded server reached through another server, and one signature covering many event IDs (0.12.71, F-72, F-69, F-57, F-56, F-83)

- **An excluded server's events through a third party (F-72, ADR-0390).** `denied_servers`, `allowed_servers` and the admin
  rules judged the request's origin, so any allowed server could carry an excluded server's events, and this server
  contacted the excluded server for its keys. They now also judge the sender's server on every ingest path, before any
  key lookup. **Residual risk:** the key resolver gate reads the lists only, so a server excluded by an admin rule alone
  is stopped at the ingest paths, not at the resolver. The lists are exact strings, so a server under a second name, such
  as with an explicit port, is not matched.
- **Traffic to an excluded server (F-69, ADR-0391).** Outbound paths are gated at their chokepoints, and queued rows are
  dropped on replay. **Residual risk:** admin rules do not gate outbound traffic, because delivery threads must not wait on
  `runtime.mutex`.
- **One signature, many event IDs (F-57, ADR-0397).** The signing payload left out a top-level `event_id` while the reference
  hash kept it, so a relay could mint new IDs for a genuine event. The payload now follows the spec, and a v3+ PDU carrying
  the field is refused.
- **Format limits on one path only (F-56, ADR-0399).** Events taken from backfill, fetches and `send_join` answers were not
  held to the size and reference caps. One check now covers them. **Residual risk:** identifier grammar is not checked in
  that function.
- **One number sinking a transaction (F-83, ADR-0398).** A float in one PDU failed the whole `/send` as a bad signature, so
  a peer could lose a batch and be charged against its budget. Authentication now reads the numbers as received; only a
  signature that was checked and failed is charged. **Residual risk:** events in room versions 3 to 5 holding such a number
  stay unsupported, a recorded deviation from the spec.

### Third-party invites over federation, and discovery redirects (ADR-0483, ADR-0484, ADR-0485)

- **An unauthenticated request can make this server send signed requests to destinations the caller chose
  (`PUT /_matrix/federation/v1/3pid/onbind`).** The spec says the endpoint needs no authentication (an identity server
  calls it). A request that names a real local user (`mxid`) and lists invites whose `sender` is a user of another server
  makes this server send a signed `PUT exchange_third_party_invite` to the sender's server, so the destination is chosen by
  the caller. Bounds: at most `max_third_party_bind_invites` (32) invites are read per request (the rest are counted and
  logged), one ADR-0079 outbound slot per request keyed by the caller's address (429 when spent), one 30 second deadline
  shared by all of them, discovery through the usual deny-list and private-range rules, and the operator's server policy
  applied to the outbound call. An unknown, deactivated or foreign `mxid` is answered like a known one and does nothing, so
  the endpoint is no account oracle. **Residual risk:** a caller can still cause up to 32 signed requests per allowed
  request to servers of its choosing, within the per-address share of the outbound budget; there is no operator allowlist
  of identity servers, and no per-address request rate limit beyond the generic HTTP layer.
- **A replayed identity-server `signed` object (ADR-0485).** The object never expires. `exchange_third_party_invite` runs
  only for the invited user's own server (X-Matrix origin equals the server of `state_key`), refuses a user already joined
  or banned, and takes the display name from the room's own event. The signature is checked by the authorisation rules
  against the keys of the room's `m.room.third_party_invite`; `key_validity_url` is never fetched, so a room member cannot
  point this server at a URL through it. **Residual risk:** a user who left can be invited again by a still-valid object.
- **Well-known redirects (ADR-0483).** A delegation document may now be reached through up to four redirects. Each hop is
  https only, re-resolved and checked against the deny-list and private-range rule, pinned to the checked addresses, and
  bounded by one shared deadline; a loop ends the chain. **Residual risk:** a remote operator can still make this server
  fetch from up to five hosts of its choosing per discovery, all public by the same address rules.

### Login tokens, ClamAV scanning, parked long-polls and device-list cache (0.12.81, ADR-0548, ADR-0565, ADR-0569, ADR-0560)

- **Minting a login token for another device (CS8, ADR-0548).** `POST /_matrix/client/v1/login/get_token` is off unless
  `security.login_token.enabled` is set. Every call asks for the account password through user-interactive auth. A token is
  single use, lasts 2 minutes and is held in memory only, so a restart discards every token. A user may hold 4 tokens and the
  server 1024, and each user may make 4 requests a minute. **Residual risk:** someone who has phished the password and holds a
  session can mint a token and sign in on another device.
- **Malicious media admitted after a scan (G15, ADR-0565, ADR-0566).** With `security.media.clamd_socket_path` set, media
  whose policy is `allow-after-scan` is sent to a local clamd with `zINSTREAM` over an AF_UNIX socket, with `runtime.mutex`
  released. Only `stream: OK` clears it. An infected file, an error, a timeout, an unreachable socket, no free scan slot
  or a file over `clamd_max_scan_size` keeps it quarantined, and infected or failed scans are logged and audited
  (`media.scan_infected`, `media.scan_failed`). The server refuses to start on FreeBSD and OpenBSD with the socket set,
  because the sandbox there forbids connecting to it. **Residual risk:** clamd is a trust dependency, and a compromised one
  can clear malicious media. An attacker who uploads can occupy the `clamd_max_concurrent` slots (default 4) and delay
  admission of other media. A scan of end-to-end encrypted ciphertext says nothing about the plaintext.
- **Parked sync long-polls holding threads (P15a, ADR-0569, ADR-0570).** A `/sync` or sliding-sync wait with nothing to
  return parks in the sync notifier's registry and gives up its sync-pool thread; a publish for the user or the deadline
  resumes it. `server.http.sync_max_in_flight` (default 512, range 1..16384) bounds parked, queued and running waits
  together. At shutdown, parked polls are closed rather than answered. **Residual risk:** a parked wait keeps its socket, so
  the limit is file descriptors; the systemd unit allows 65536.
- **A remote server controlling the device list of its users (G14, ADR-0560, ADR-0561).** The list of a remote user who
  shares a joined room with a local user is fetched with federation `GET /user/devices/{userId}` and kept in memory, updated
  by `m.device_list_update` EDUs in `stream_id` order. The cache holds at most 10,000 users, 512 devices and 1 MiB per user,
  and 64 MiB in all; one `/keys/query` fills at most 4 lists, within its one slot and deadline. An update naming an unknown
  `prev_id`, an unreadable update or an `m.signing_key_update` makes the next query fetch the list again. **Residual risk:**
  a remote server controls its own users' lists, within those bounds; a missed EDU leaves a list stale until the next
  refetch trigger.

### Invites, whois, operator limits and the federation room directory (0.12.75, 0.12.76, 0.12.81)

- **Invite harassment (SS7, ADR-0552).** A local user whose `m.invite_permission_config` has `default_action: "block"` is
  refused every invite with `403 M_INVITE_BLOCKED` and nothing stored. Federation invites are decided on main before
  anything is signed. Invites already stored are withheld from `/sync` and sliding sync while the block lasts.
- **Looking up another user's devices (CS8).** `GET /_matrix/client/v3/admin/whois/{userId}` lets a server admin look up
  any local user and anyone else only themselves. It returns devices only; the server records no connection data.
- **Operator limits (0.12.76).** `security.audit_log_retention_days` (default 365, 0 keeps every row) and an hourly
  `retention-sweep` delete old audit rows and unusable tokens in batches of at most 500 (ADR-0488, ADR-0489). A locked or
  suspended administrator is refused by every admin route. `server.identity_server.allowed_bind_domains` is enforced with
  `M_THREEPID_DENIED` (ADR-0498). `PUT /admin/safety/policy_rules/{scope}/{entity}` refuses a scope nothing reads
  (ADR-0500).
- **Reading the published room directory over federation (0.12.75, ADR-0460, ADR-0461).** `GET` and `POST
  /_matrix/federation/v1/publicRooms` need X-Matrix authentication and count against the per-origin request cap. Only
  published rooms are listed. A page holds at most 1 MiB of rooms (ADR-0981). A worker relays the request to main and answers 503
  rather than an empty directory if main gives no listing.
- **A banned user reading past their leave in a lazy-loaded `state` (0.12.76, ADR-0450).** A left room's `state` never
  reads past the event that ended the user's join, on every read path including the current-event fallback.

### Another room's state, a bind used as a recovery address, shared history and stale redaction power (0.12.83, audit run 4)

- **A PDU borrowing another room's state (F-01, ADR-0583).** A `prev_event` of another room gave a PDU that room's state
  to be judged by. Every path that takes a PDU refuses it, and `compute_state_before` refuses a foreign event or group.
- **A stolen access token resetting the password (F-02, ADR-0584).** `/bind` needs no password, yet it wrote the row the
  password reset trusted. A bind now grants nothing here.
- **A stranger reading `shared` history (F-04, ADR-0585).** A room that became `world_readable` opened its earlier
  history to any server. `shared` now needs a user of that server joined now or in the state at the event.
- **A demoted moderator redacting (F-06, ADR-0586).** A redaction could cite the power levels from before the demotion.
  It is now judged on recorded state.
- **Residual risk:** servers can reach different verdicts on one redaction, depending on when each sees a demotion. A
  redaction sent before a demotion and first judged after it stays withheld.

### A release signed from any ref (0.12.92, ADR-0614)

The GPG key was a repository secret, so a workflow on any pushed branch or tag could read it, and `release.yml` published
any commit whose version matched the tag. The key is now a secret of the `release` environment, read by one job, and a tag
must name a commit on `main`. Someone who can push to `main` is outside this control; the `main` ruleset covers them.

### An application service asserting an administrator (0.12.92, ADR-0611)

A registration whose `users` namespace covered a server administrator gave its `as_token` every administrator route.
`require_admin` and `authenticated_admin_user` now refuse a masquerade token outright. The server-administrator override
for redactions is judged by user ID and is not covered; the service could send as that user anyway.

### A long identifier against a namespace regex (0.12.92, ADR-0613)

`std::regex` recurses on its input, and two unauthenticated routes gave it a path segment of any length, so one request
could end the process. The matcher now refuses anything over 255 bytes, the spec's limit for an identifier.

### A forged join for a room's creator (0.12.92, ADR-0612)

The spec's bootstrap clause allows a join for the creator before it looks at the sender. A remote server could use that to
rejoin a creator who had left. `events::join_names_another_user` refuses such an event on every receipt path. The auth rule
stays as written, since state resolution re-runs it.

### State from a losing fork (0.12.92, ADR-0615)

Current state was only ever overwritten, so a key that one fork set and the resolution dropped kept taking effect: a member
stayed joined, a server ACL stayed applied. `recompute_current_state` now removes such keys and corrects the membership
rows and the roster with them. Nothing is removed when the room has no tips or its resolution is refused.

### A received event without its effect (1.1.3, ADR-0952, ADR-0953)

A received event, its state group, its place among the forward extremities and the current state were separate
commits. A stop or a failed commit in between left a stored ban that the next message on older history undid for good,
since the same ban was then answered as already stored. They are one transaction now, a failed one is tried again, and
an accepted event that an earlier version left without its bookkeeping is completed at start and when it is delivered
again. **Residual risk:** one that has a state group and cites no current extremity cannot be told from one kept back
on purpose, and is left as it is. An event whose commit fails while the retained PDUs are at their limit is lost.

### Work that grows with the state of a room (1.1.3, ADR-0952, ADR-0957)

One event of a member who forked a room made one synchronous commit for each state key the forks differ in, with every
other room waiting; it is one commit now. The start-up repair compared each state event with each state row, so a
remote member could make a restart outlast its time limit; it asks an index and commits once.

### 0.12.71 audit follow-up

- **A remote `unsigned` shown as this server's own (F-70, ADR-0402).** Every path that stores a received PDU removes
  `unsigned` first; clients see only what this server computes.
- **A server ACL with no `allow` entry (F-71).** It now denies every server; open federation needs `"allow":["*"]`.
- **A second device's message dropped as a retransmission (F-52, ADR-0380).** The transaction ID is scoped to the device.
- **A thumbnail decoder on a platform with no sandbox (F-78, ADR-0419).** It refuses to run, so NetBSD decodes nothing.
- **A deactivated account's pushers (F-80, ADR-0411).** Deactivation deletes them, and delivery skips a deactivated recipient.
- **A device ID equal to a cross-signing key ID (F-85).** Login answers `403 M_FORBIDDEN` for one, and
  `POST /keys/device_signing/upload` refuses a key whose ID is one of the uploader's device IDs.

## Release-gate audit: sync, to-device and stored invites (ADR-0616 to ADR-0620)

- **A remote server's history cost every `/sync` of a joined user.** The timeline, unread counts and read markers read a
  room's whole history under `runtime.mutex`. **Mitigation:** they read the newest rows only, with a fixed budget.
- **Large events and replies to them made unread counts expensive.** A sender chooses the size of an event, of the
  parents that place it in a thread and of the state that decides who sees it. **Mitigation:** the unread reads of one
  request share a budget of bytes and rows (512 KiB for a room, up to 12 MiB for all, and 4 KiB kept back for each
  room), and the push badges of one event or profile change share 2 MiB; each parse is charged before it is made, and a
  count that stopped above the first notification of an email never suppresses it (ADR-0904, ADR-0943). **Residual
  risk:** past the budget counts are lower than the true ones, so a sender of many large events can lower a victim's
  badge or counts. Each request has a budget of its own, so only the rate limits bound the total.
- **One user's to-device rows cost every user's send and sync, and one user's queues had no joint bound.**
  **Mitigation:** standing indexes by recipient and user, and per-user limits that evict the oldest row first.
- **A remote server could store unbounded invites for a local user.** **Mitigation:** limits per user and per origin,
  enforced by every writer before the write, answered 403 `M_FORBIDDEN`. Invites from local users are not counted, so a
  remote server cannot starve them.
- **A few server names could use up the room for all invites of other servers.** At the total, whoever came next was
  refused, for ever: invites do not expire, and a rejection needed the inviter's server. **Mitigation:** servers are
  counted by registered domain, and past the total the domain that holds the most gives its oldest invites to one that
  will hold less; the user is told of each in `/sync`. A rejection always ends the invite, the second one when the
  server's template was refused, and a deactivated account cannot be invited (ADR-0965). **Residual risk:** an attacker
  with dozens of registered domains can end the oldest invites of a domain that holds more than each of his; servers
  under one domain share its part. Tests: `[adr-0965]`.
- **A resident chose how much a knock stored and how many signatures it cost.** **Mitigation:** the answer is bounded in
  bytes and the list in count and entry size before any signature check.

## Request cost, client-chosen text and stored data (ADR-0897 to ADR-0932)

- **Text that is not UTF-8 in a request target.** A local user could store a value that cannot be serialised, and so
  stop every sync of another user's device. **Mitigation:** the dispatcher refuses such a target before any handler
  reads it, and `/sync` leaves out a stored row that it cannot serialise (ADR-0913). Federation served with or without a
  worker process refuses such a path too.
- **Short documents under long IDs.** Size limits counted the documents, not the IDs that each row repeats.
  **Mitigation:** an ID a client chooses is at most 255 bytes before it is stored (ADR-0914), a media ID named in a
  download included (ADR-0940). A to-device type or sender and a receipt `thread_id` from a peer are checked before
  they reach a database batch.
- **Repeated names in a key query** give one document for each distinct device (ADR-0912). **The directory answer of a
  hostile server** for a join by alias is read up to 1 MiB, without the runtime lock, and only as many server names are
  kept as a join may try (ADR-0915).
- **Stored data of an earlier version** may hold values that a peer or a user chose without a limit. They are deleted
  by SQL before a table is loaded, and the server does not start when that fails (ADR-0899). A peer's signature and
  reference entries that a row cannot hold are left out of the rows (ADR-0897). The PostgreSQL encoding is a trust
  assumption that is now checked: UTF8 only (ADR-0900).
- **Commits under the runtime lock.** A user or a peer chose how many database commits one request made.
  **Mitigation:** key uploads, key claims, key backup uploads and the EDUs of a request are batches, and one key backup
  upload holds at most 5,000 sessions (ADR-0901, ADR-0921). A device-list change costs one row (ADR-0898). An
  `m.presence` EDU and a pass of the idle sweep are one commit (ADR-0958), and an `m.receipt` EDU reads only the
  receipts that it names or evicts, not all that its users hold (ADR-0959).
  **Residual risk:** the number of device-list rows for each observer is not bounded.
- **To-device deliveries not charged to their sender.** One message to `*` is up to 1000 rows and counted as one
  request or EDU. **Mitigation:** a local user, or a remote server as a whole, may ask for about 12,000 deliveries to
  local devices a minute; past that the request or transaction is answered 429 and can be repeated as it is (ADR-0961).
  **Residual risk:** one user of a remote server can delay that server's transactions to this one.
- **Search context and notification pages.** The walks around search results had no limit, and the senders of events
  chose the size of a page of notifications. **Mitigation:** one budget of rows and bytes for the contexts of a search,
  16 MiB for its scan and at most 16 inner-wildcard patterns in a filter (ADR-0922); a page of notifications ends at
  2 MiB of event JSON and never guesses `read` (ADR-0923). The state of `include_state` is part of what the answer asks
  memory for, together with the results. **Residual risk:** bundled aggregations are not limited by it before they are
  made.
- **A search for events in a room of large events.** `/messages`, `/context`, `/initialSync` and the timelines of both
  syncs limited the rows they look at, and the senders chose how large a row is: one request could parse 640 MB with the
  runtime lock held. **Mitigation:** a page, or a side of `/context`, is chosen within 2 MiB of event JSON, and the timelines of a sync within
  512 KiB for a room and 12 MiB for the request. The page ends early, and its token goes on from there (ADR-0977).
  **Residual risk:** a filter that nothing passes still costs about 40 ms for each request, up to the request limit of
  the account; the bundled aggregations of the returned events are not limited by it. `/relations` and `/threads` find
  their events in an index, and a page of them ends at the same 2 MiB. Their visibility checks and `prev_batch` have
  budgets of their own, so to choose the events of a page and read them for the answer takes at most 6 MiB and 4 MiB.
  That is not all that such a request parses: the bundled aggregations come on top. For each returned event they read up
  to 64 edits, each of up to 64 KiB, the latest reply of its thread, and what the visibility checks need (ADR-0430,
  ADR-0990).
- **One remote document as gigabytes of memory.** The JSON parser limited bytes, depth and object members, but not the
  number of values. **Mitigation:** a document with more values than its size allows is refused (ADR-0908), and the
  documents that take more than 16 MiB of memory share 896 MiB in each process (ADR-0910); `PUT /send` is read before
  its signature is checked, so this covers senders nobody has authenticated. The server and the federation worker give
  freed memory back (ADR-0911), and never with `runtime.mutex` held, because that can take long (ADR-0944). **Residual
  risk:** whoever sends dense bodies without a pause makes other costly documents, such as joins of large rooms, fail
  and be tried again; ordinary traffic is not affected. Dense events can still make a room too large to join before it
  reaches `join_response_max_size`.
- **Spliced text in responses.** A response may carry finished JSON as text. It is made only from the server's own
  serialiser or from text a parse has accepted, and every canonical and signing path refuses it (ADR-0909).
- **What one user stores.** Account data and key backups were limited in rows and in the size of a row, not in their
  product. **Mitigation:** each has a total in bytes for a user (ADR-0931). **Residual risk:** the store keeps these
  rows in memory, so many accounts still add up, and registration is the limit on their number. One-time keys, key
  signatures and backup version documents have no byte total for a user.
- **Answers with stored data.** They were trees of up to 40 times the text, built under the runtime lock.
  **Mitigation:** the lock is held while text is copied; large answers share 384 MiB, and one answer too large for that
  has a budget of 512 MiB (ADR-0932). One that finds no memory is answered 429. **Residual risk:** an account that reads
  a large answer slowly keeps its share until the response's deadline (ADR-0937), and others with large answers can get
  429 for that long. All these budgets together can pass 4 GiB (ADR-0932).
- **Reading a room's state (ADR-0936, ADR-0937).** Every reader of a room's events parsed all of them into trees with
  the runtime lock held, and a sync that began at a merge of branches resolved their whole states. **Mitigation:** a
  reader takes the state as recorded and chooses references under the lock, asks once for memory from the budget that
  all answers share, and writes one event at a time without the lock. No limit is set on the state a room may hold:
  honest rooms have more than the attack needs, and a write limit could be filled to shut out the moderators. A response
  has one deadline for its body, 60 s and 1 s for each 128 KiB, and a user has at most two answers in progress that need
  a permit, at most one of them over 64 MiB (ADR-0937). **Residual risk:** choosing events and making those of timelines
  still takes CPU time under the lock: in a measurement a page of about 12 MB made another user wait about 0.6 s. An
  event that merges branches still has the state before it calculated once when it is stored, under the lock and without
  a budget: 1.2 s and 1.3 GiB for 200 state events of 55 KB with two branches. Several accounts can fill the budget with
  answers they read slowly, each until the deadline.

## OAuth 2.0 API (1.1.0, ADR-0766 to ADR-0817)

With `server.oauth.enabled` the server is its own OAuth 2.0 authorisation server (ADR-0812): it serves HTML pages a
browser renders, registers clients without authentication, and issues sessions from them. Each entry gives the threat,
the mitigation as built, and the risk the ADRs accept. The rules that keep these mitigations in place are in
`src/homeserver/AGENTS.md` ("OAuth 2.0 API") and `src/oauth/AGENTS.md`; the reviewer's checks are in
[the security review checklist](security-review-checklist.md#oauth-20-api).

### The server's own pages

- **Script injection through client metadata or a query parameter.** Every page (authorisation, registration,
  consent, device link, account pages, error pages) is fixed HTML built by one renderer, `oauth::Page`, with no
  JavaScript (ADR-0815). Text reaches it only as `HtmlText`, escaped at run time, or as a compile-time literal, so
  unescaped text does not compile; escaping refuses empty text, invalid UTF-8, text over 4096 bytes and control and
  bidirectional formatting characters, and a detail value is wrapped in `<bdi>` (ADR-0772). A link is written only for
  an `https` URL `ParsedUri::read` accepts. No member initialiser holds page text, because clang 18 would check it only
  at run time (ADR-0800). Every page carries `Content-Security-Policy: default-src 'none'; style-src 'sha256-…';
  base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, the hash computed from the one style block (ADR-0772).
  A client's logo is never fetched or shown (ADR-0815, ADR-0771). **Residual risk:** a client name in a script that
  needs a bidirectional mark is refused at registration (ADR-0771).
- **Clickjacking.** `frame-ancestors 'none'` and `X-Frame-Options: DENY` on every page (ADR-0772).
- **Content sniffing and caching.** The boundary adds `X-Content-Type-Options: nosniff` to every answer, a page
  included; a page is `text/html; charset=utf-8` with `Cache-Control: no-store` and is marked
  `LocalHttpResponse::page`, so it gets no CORS header and another origin cannot read it (ADR-0772, ADR-0785).
- **A redirect blocked or widened by `form-action`.** A page whose form post is answered by a redirect to the client
  adds the matched redirect target's origin, or its private-use scheme, to `form-action`; nothing else adds a source,
  and `https:` alone, `data:` or `javascript:` can never be added (ADR-0772). A native loopback target on `[::1]` adds
  `http:`, because a browser ignores a bracketed host in a source (ADR-0811). **Residual risk:** on that one page
  `form-action` allows a redirect to any `http:` origin; its only form posts to `'self'` and the redirect is the matched
  loopback URI (ADR-0811).
- **An exception escaping a page handler.** The dispatch boundary catches it, logs `request.exception` with the method,
  the normalised route and the exception's type, never `what()`, and answers a request `request_serves_page` names with
  a fixed HTML error page under the pages' headers (ADR-0803, ADR-0810); every other route gets `500 M_UNKNOWN`.
  **Residual risk:** `request_serves_page` restates the page routes, so a new page route must be added there (ADR-0810).

### Cross-site request forgery on the form posts

- **Login forgery and consent forged from another site.** Every form post is refused with 403, before its body is read,
  unless `Origin` equals this server's origin byte for byte and `Sec-Fetch-Site`, when sent, is `same-origin`
  (`oauth::form_post_origin_is_accepted`, ADR-0784). The pages send `Referrer-Policy: same-origin` (and the same
  `<meta name="referrer">`), not `no-referrer`, because under `no-referrer` some browsers send `Origin: null` on a
  same-origin post, which would force the check to accept `null` (ADR-0784). A navigation to another origin, the
  client's redirect included, carries no `Referer`; the redirects to the client also send `no-referrer` (ADR-0790).
- **The authorisation pages' cookie.** `__Host-mv-oauth` (`Secure`, `HttpOnly`, `Path=/`, no `Domain`, `SameSite=Lax`,
  10 minutes) binds a pending authorisation to its browser; `Lax` because the client opens the page with a top-level
  navigation from another site, which `Strict` would strip. A pending authorisation is found only with the form's
  `pending` field and the cookie together; the store keeps the cookie value only as a hash and compares it in constant
  time, and a header sent twice counts as absent (ADR-0788). It never stands for an account: no browser session is kept
  and every authorisation asks for the password (ADR-0787). **Residual risk:** all pending authorisations of one browser
  share the cookie, so its value and one pending identifier together are enough; a browser that strips `Origin` or
  refuses cookies cannot sign in (ADR-0784, ADR-0788).
- **The account pages' session.** `__Host-mv-account` (`Secure`, `HttpOnly`, `SameSite=Strict`, 15 minutes fixed,
  never extended) under the hash of a 32-byte secret, at most 4 per user and 4096 in all. Every signed-in form carries a
  form token derived from the secret, which is not the cookie value, compared in constant time; a post is checked in
  order: origin, content type, form, live session and `account_sign_in_gate`, form token (ADR-0796). `Strict`, unlike
  the authorisation cookie, because nothing reaches these pages from another site with a reason to carry the session; a
  client's deep link opens the sign-in form first (ADR-0796).

### Open redirect and authorization code theft

- **Sending the browser, with a code or an error, to an address of the attacker's choice.** Nothing is redirected
  before the client and its redirect URI are validated; a failure of either is a 400 page, and the page policy names
  only a validated redirect origin (ADR-0770, ADR-0772). Every address is read by the strict `ParsedUri` reader (no
  fragment, no userinfo, nothing decoded or normalised) and a redirect URI is matched byte for byte against a registered
  one, except a native loopback URI's port (ADR-0770).
- **A stolen or intercepted code.** PKCE `S256` only, compared in constant time (ADR-0768). A code is 32 random bytes
  kept only as a hash, lives 60 seconds, is bound to client, redirect URI, challenge, user, device and scope, and is
  single use (ADR-0782). A replayed code is `invalid_grant` and ends the session its first redemption produced, and
  only that one, matched on client and `created_at_ms` (ADR-0792). **Residual risk:** a replay after a restart or after
  the code expired is an unknown code and ends nothing (ADR-0792). With `response_mode=query` and an https redirect the
  code reaches the server behind the redirect URI and its logs; PKCE and the 60-second life keep it from being redeemed
  by anyone else (ADR-0789).

### Client impersonation

- **A malicious client posing as a trusted one.** Registration is open and every client is public
  (`token_endpoint_auth_method` `none`), so a client is identified only by what it registered (ADR-0771). `client_uri`
  must be `https` on a DNS name of two or more labels (no IP literal, no `localhost`, no last label that a browser reads
  as a number); a web redirect URI must be on that host or a subdomain and a private-use scheme must be the reversed
  host (ADR-0770); `client_name` is 1 to 128 bytes with no control, bidirectional or invisible character, so two names
  cannot look alike (ADR-0771). The consent page names the client, the host of its `client_uri`, where the browser goes
  next, the device ID and that the whole account is granted. **Residual risk:** nothing proves that a client is who its
  name says; the `client_uri` host is the only thing a user can check.
- **The client ID.** A keyed BLAKE2b hash of the canonical accepted metadata, with a key derived from the master key
  (ADR-0779), so a repeat registration is the same client and the table does not grow per login. **Residual risk:** two
  installs with identical metadata share an ID, which gives neither anything over the other; replacing the master key
  orphans every client, and clients register again (ADR-0779).

### The device authorization grant as a phishing tool

- **An attacker starts a device sign-in and sends the victim the link or code.** The grant is off unless
  `server.oauth.device_grant_enabled` is set (ADR-0804). The consent page's first item is a warning that a different
  device, not this browser, is being signed in, and to deny if someone sent the code; a device sign-in never creates an
  account (ADR-0806). One browser at a time answers a code, under a two-minute lease; another browser gets 409
  (ADR-0806).
- **Guessing a user code.** A user code is 8 characters from a 20-letter alphabet (about 34.5 bits), so its strength is
  the throttle: five wrong codes per client address key in ten minutes, a code that does not read and an unknown code
  being the same 400 page and both counted, and a blocked address never reaching a lookup (ADR-0805). **Residual
  risk:** the warning cannot stop a user who approves anyway (ADR-0806); behind a shared address five wrong codes from
  anyone block everyone there for ten minutes; the throttle fails closed at its cap of 8192 windows, so a flood of
  distinct addresses delays every address's first code (ADR-0805).

### The legacy SSO hand-off

- **A login token sent to an address of the attacker's choice.** With both APIs on, the SSO redirect starts the
  built-in sign-in, then always shows a confirmation page naming the account and the destination (its host and port, or
  the scheme of an application on the device), even for an allowlisted address (ADR-0802). The destination is `https`,
  loopback `http` or a private-use scheme with no authority, and must also match
  `server.oauth.hand_off_redirect_allowlist` when it is set: an https origin or a bare scheme, never a prefix
  (ADR-0774); it is read again at every step. The login token is 32 random bytes in `LoginTokenStore`, single use, 30
  seconds (ADR-0802). **Residual risk:** 30 seconds is longer than the spec's suggested five, chosen so a native
  application has time to be switched to; with no allowlist set, a user who confirms an unfamiliar destination sends it
  a token (ADR-0802).

### Resource exhaustion

- **Unauthenticated stores.** Pending authorisations (8192 in all, 16 per client address key, 10 minutes) and codes
  (8192, 60 seconds) are in memory, hashed, and never evict a live entry; a full store refuses (ADR-0782). Device
  authorisations: 4096 in all, 8 per address, 10 minutes; the wrong-code throttle holds 8192 windows (ADR-0805).
  Account-page sessions: 4096 in all, 4 per user, the user's own oldest replaced (ADR-0796). Cross-signing reset
  approvals: one per user, 4096 users (ADR-0797). Hand-off login tokens are bounded by `LoginTokenStore`'s caps
  (ADR-0548, ADR-0802).
- **Client registrations.** At most 10000 clients; at the cap a registration evicts idle clients least recently used
  first, never one with a session or a pending authorisation, else 503 with nothing stored (ADR-0780). A client's last
  use is written at most once a day, and the retention sweep deletes a client with no session unused for 30 days
  (ADR-0777). Every OAuth endpoint but `auth_metadata` takes the `auth_sensitive` rate limit (ADR-0775).
- **Accepted limits.** An attacker with a few hundred IPv6 /64 networks (a client address key groups IPv6 by
  `server.http.ipv6_client_prefix_length`, default /64) can fill the 8192 pending authorisations 16 at a time and keep
  OAuth sign-in answering 503 for as long as they keep the store full (ADR-0782). The wrong-code throttle fails closed
  at its cap rather than open (ADR-0805). A flood of registrations can evict a legitimate client between its
  registration and its authorisation; it registers again (ADR-0780). A restart loses every pending authorisation, code,
  device sign-in, account-page session and reset approval (ADR-0782, ADR-0796, ADR-0797, ADR-0805).

### Credential and session lifecycle

- **A sign-in that outlives a password change.** A sign-in carries the credential stamp of its password check (a hash
  of the stored password hash, never logged); the approval, the code grant and the device code grant compare it, so a
  password change, reset or deactivation ends a sign-in in progress, an unredeemed code and an unpolled device approval
  (ADR-0807). Every password change, reset and deactivation also ends the user's account-page sessions and withdraws a
  reset approval (ADR-0798). **Residual risk:** a sign-in started just before the user changed their own password must
  be started again (ADR-0807).
- **A stale OAuth session row.** An `oauth_sessions` row is deleted in the transaction that revokes its device's last
  credential (password change, reset, deactivation, refresh-token reuse), and the retention sweep deletes a row whose
  device holds no live token, so its client can be evicted (ADR-0808). A grant writes the device, its tokens, the row
  and the audit row in one transaction (ADR-0792).
- **Mixing the two APIs.** `POST /refresh` refuses an OAuth device's refresh token and the token endpoint refuses a
  legacy one, before the token is spent (ADR-0793). An OAuth access token always expires (ADR-0791). Revocation ends a
  session as `/logout` does (ADR-0795).
- **User-interactive authentication from an OAuth session.** Every UIA endpoint refuses an OAuth session with 403
  before the body is read; an application service is never refused (ADR-0794). The one exception is a replacing
  cross-signing upload, which offers the `m.oauth` stage: the user approves the reset on the account page (one approval,
  10 minutes, spent only by an upload that is stored), and a password stage from an OAuth session is never checked
  (ADR-0797). A polling retry reuses the user's live UIA session, so polling costs no session per request (ADR-0799).
  When the challenge names one of the user's OAuth devices the approval is bound to it and only that device's upload can
  take it (ADR-0809). **Residual risk:** an approval given on the unbound page can be spent by any of the user's OAuth
  sessions within its 10 minutes (ADR-0797, ADR-0799, ADR-0809); a token holder can upload the first cross-signing keys
  of an account that has none, as the spec allows (ADR-0794).

### What is logged

- The query of any `/_merovingian/oauth2/*` or `/_merovingian/account*` request is never logged (`sanitized_http_target`
  drops it, ADR-0786), so a `state`, code or login hint cannot reach the log. Handlers log `client_id`, `grant_type`,
  `application_type`, `error`, `user_id` and `device_id`, never a code, verifier, token, password, cookie, form token
  or body. A refused token or device request logs `client_id` only once it names a registered client, since before then
  it is text of the caller's choosing. Granted authorisations, denials after a sign-in and granted sessions are durable
  audit rows (ADR-0790, ADR-0792). **Residual risk:** an operator cannot see which parameters an OAuth request carried
  (ADR-0786).

### Open: not yet exercised in a browser or a real client

None of the above has been exercised in a real browser or with a real client. The test suite drives the handlers
directly, so these are unverified: the browser's handling of the `__Host-` cookies and their `SameSite` values, whether
Chromium's `form-action` lets the 303 after a form post through to the client, IPv6 loopback redirects, and a client's
deep links to the account pages. Milestone A in [the OAuth 2.0 plan](todos/oauth-2-0-api.md) (Element X on iOS and
Android against a server built from this branch) closes this item.

### MatrixRTC transport discovery (1.1.1, ADR-0822)

New surface: `server.rtc.livekit.service_url` is advertised in an unauthenticated document, the `org.matrix.msc4143.rtc_foci`
member of `/.well-known/matrix/client`, and by two routes, `GET /_matrix/client/v1/rtc/transports` and its MSC4143
unstable path, which need an access token and are rate limited like any client route. Disclosed: an address the
operator chose for their MatrixRTC authorisation service, public by design because clients must be told where it is.
Threats: an attacker steering clients to a service of their choosing, or injecting into the document. Mitigations: the
value comes only from the operator's configuration file, never from a request; it is refused at parse time unless it
is an absolute `https` URL with a host, no userinfo, query or fragment, no whitespace and a path that does not end in `/`;
every body is built with the JSON serializer, never by concatenating the URL into a string; and the server never
fetches the URL, so it adds no outbound request and no SSRF path. Residual risk: an operator who points it at a service
they do not control hands that service the OpenID tokens clients send it.

### Delayed events (1.1.2, ADR-0823 to ADR-0826)

New surface: nine routes (schedule, restart, cancel, send and look up, on the v1.20, `org.matrix.msc4140` and query
forms), which need an access token; a table, `delayed_events`, of client-supplied event content held before it is
sent; a background thread in the main process, the `delayed-events` job, that sends events with no request, a stored,
deferred, server-initiated action; and four configuration keys, `server.delayed_events.*`. Threats and mitigations:
(a) acting after losing the right to (left the room, power level lowered, account suspended, locked or deactivated): the
event is authorised against the room state at send time through the ordinary send path, the job re-checks the account,
and deactivation deletes the user's rows in the database always, so a skipped row does not outlive its account; the loader skips a row it cannot read (non-decimal numbers, unknown status or boolean text, a delay outside 1 to the maximum, a duplicate sent event ID) and never guesses, so a tampered or corrupt row cannot make an event go out early; (b) reading or driving another user's delayed event: the ID is 128 random bits,
an identifier and never a credential, every use is authenticated, the lookup is by (user, ID), and an unknown and a
foreign ID get an identical `404 M_NOT_FOUND`; (c) exhausting storage or memory: a per-user cap on scheduled events
(the new one is refused, nothing is evicted), the 65,536-byte content limit, bounded retention of finalised rows
(`max_finalised_per_user` and 7 days) and `max_delay_ms`; (d) exhausting the runtime lock or the room with a burst of
due events: each run sends at most one due event, in its own lock hold, and while more are due it paces 5 ms with the lock free, so a backlog cannot starve requests; the scheduling and management rate limits and a per-user
send-time rate limit; (e) write load from restarts: each restart is one small write, bounded by the per-user management
rate limit; (f) an event sent early or twice: never early by construction, since the deadline is compared under the lock
at send time, and at least once by decision, so a crash between the send and its record sends it once more after
restart; (g) a request that carries the delay parameter being sent at once: the delayed branch is taken first and never
falls through, including when the feature is disabled, and the other routes that send from the caller's body refuse the parameter with `400 M_INVALID_PARAM`, so no route sends at once a request that asked for a delay; (h) an application service: it manages a delayed event only by
masquerading as a user in its namespace, as on every other route; (i) confidentiality: the content of a not-yet-sent or
cancelled event is in the database and in memory for up to the retention period, and neither it nor the state key is
ever logged; (j) the federation worker: it never reads the table and sends nothing. Residual risk: a duplicate event
after a crash in the window between the send and its record, or when a `send` request throws after the event was stored (it has no catch, the event stays scheduled and can be sent again later); a wall clock stepped forwards brings deadlines forward by
the step; a suspended account's delayed events fail rather than send, so the server does not end a suspended
participant's call membership; the feature is on by default.

### The built-in LiveKit token service (1.1.3, ADR-0828 to ADR-0833)

New surface: a long-lived secret, `server.rtc.livekit.api_secret_file`, whose holder can mint any token for the
operator's LiveKit, including administrative ones; two client routes that hand out tokens; an outbound call to
LiveKit's room service; a federation route, served for other servers and called on other servers; a client route that
hands this server a user's delayed leave and a job that restarts or sends it on what LiveKit says; and an
unauthenticated webhook route for LiveKit. Threats and mitigations:

(a) The secret leaking. It is a path to an owner-only (`0400`) file, checked at start-up, read into a
`core::SecretBuffer` for each signature and wiped after, never held for the life of the process, never logged and
never in a response. Signing is in `src/crypto/` through typed functions only (ADR-0828): the participant grant cannot
express `roomCreate`, `roomAdmin` or `hidden`; one other signer grants `roomCreate` alone, and the last `roomAdmin` over
one named room alone, for `GetParticipant`. The federation
worker never reads the configuration or the secret, and its Landlock secret-path guard (`worker_landlock_secret_paths`)
refuses to start the worker if a rule, such as the SQLite database directory grant, would cover the secret file.

(b) A token for someone who should not have one. A token goes only to a caller this server authenticated (access token,
account gate) and finds joined by its own current room state, never by the request: a user not joined, and a room that
does not exist, get the same 403. A federated request is judged by main, for the origin main verified, and needs the
user to be of that origin and joined by this server's state, and the room's server ACL to allow the origin (the room is
named in the body, so the route-level ACL check does not cover it, and an ACL leaves a denied server's users joined); the
four refusals are one 403, so a server learns nothing about a room it has no member in (ADR-0831). A relay goes only to a
server the room's ACL allows.

(c) More rights than a call needs. A local user's token joins one room and may publish and subscribe; another
server's user's token may only subscribe. Lifetime is 60 to 3600 seconds. The room name and identity are MSC4195's
hashes, so the SFU does not learn Matrix IDs.

(d) SSRF and outbound abuse. The `url` in a request is only compared, byte for byte, with the configured SFU and never
fetched. `CreateRoom` goes only to `server.rtc.livekit.api_url`, which is `https` or loopback `http`, with a token of
its own lasting 60 seconds, one ADR-0079 outbound slot, one deadline of at most 10 seconds, a 16 KiB answer cap and the
runtime lock released for the call only (ADR-0830). A relay to another server goes only to one this server's roster
shows in the room, signed, under the same slot and deadline, with an 8 KiB answer cap; only a well-formed `jwt` is
passed on, and that server's error text never is.

(e) Cost and flooding. The client routes are limited to 60 a minute per user and share the client outbound budget.
The federation route is limited per origin by `security.federation.per_origin_request_rate` and costs a secret read and
a signature, with no network call: a request from another server never makes this server call LiveKit.

(f) The worker forging a request. The inbound route reaches main only through the ADR-0595 relay: a permit over the
body, bound to the request main authenticated, used once, with the origin checked against the pending request's.

(g) A delegation acting on someone else's event. The delayed event must be the caller's own (looked up by owner, so
another user's ID is the same 400 as an unknown one), scheduled, in the named room, and the caller joined to it by this
server's state; it is bound to that delay ID, room, slot and member and is dropped when the event stops being
scheduled, the user leaves or the service is turned off. The job acts only through `manage_delayed_event`, so a send is
authorised against the room when it happens, as the user's own send would be. At most 20 per user, 30 requests a
minute, and a delay of at least 5 minutes (ADR-0832).

(h) LiveKit's answers ending a membership early. Only a `not_found` or `DISCONNECTED` answer for a participant seen
connected, or never seen after 2 minutes, sends the leave; anything else (no answer, a timeout, another error) changes
nothing and leaves the event to its own timer, and a restart needs a "connected" answer to the call just made. A
LiveKit that is down or lies about a participant being present can only delay a leave by as long as it keeps saying so
(the client's own leave and the user's own actions still work); one that lies about a participant being gone ends
that membership early, which the operator's own SFU could do anyway. `GetParticipant` goes only to `api_url`, from
the job's thread, at most 16 per run, 10 seconds each, with the runtime lock released, and its token can act on one
room for one minute: LiveKit has no narrower grant for it (ADR-0830).

(i) A forged or replayed webhook. `POST /_merovingian/livekit/webhook` takes no access token, so it is authenticated as
LiveKit authenticates it: one `Authorization` header, an HS256 JWT checked in constant time under the API secret with
the issuer equal to the API key (constant time), `nbf` and `exp` current within 60 seconds, and a `sha256` claim equal
to the body's hash, so the body is the one LiveKit signed; the body is at most 64 KiB, and the route is 404 with the
service off (ADR-0833). Even an authentic webhook is only a prompt: it is read only for a recorded delegation created
before the event, only if `createdAt` is within 5 minutes and its `id` is not one of the last 1024 seen, and then it
only brings that delegation's next check forward. It never sends or restarts an event, so a forged or replayed webhook
can at most cost one `GetParticipant` call. Each unauthenticated request costs a secret file read and an HMAC, limited
by the default per-address rate.

Residual risk: a token stays usable for its lifetime after the user leaves the room, and a participant already
connected stays in the call until LiveKit removes them (this server does not call `RemoveParticipant`); anyone who can
read the secret file can mint any LiveKit token, and could forge webhooks (which only prompt checks); a delegated leave
depends on LiveKit's view of the call, so a LiveKit that keeps reporting a vanished participant keeps their membership
alive; the relay, the inbound route, the delegation job and the webhook have been tested only against this server and
a local stand-in for LiveKit, never another implementation or a real LiveKit.

### A LiveKit SFU on the same host (1.1.3, ADR-0860)

New surface: the Linux packages set up an operator-installed `livekit-server` beside the server. It is a third-party
process on the same host that takes WebRTC media from anyone holding a token, and holds the same API secret as this
server. Threats and mitigations:

(a) A compromised SFU reading the homeserver's secrets. It runs as its own `merovingian-livekit` account, never
`merovingian`, under a systemd unit with no capabilities, `ProtectSystem=strict`, `ProtectHome=true` and
`PrivateDevices=true`; the OpenRC script gives it only the account. Every file the homeserver keeps is owner-only for
`merovingian`: the SQLite database is mode `0600` in the `0750` `/var/lib/merovingian`, and the signing key, master key
and every secret file are mode `0400`. So the SFU can read none of them. It can read only its own key file, which holds
the LiveKit secret it already has.

(b) The shared secret leaking while it is created. `merovingian-livekit-setup` reads it from `/dev/urandom` under
`umask 077`, checks that it got all 32 bytes, writes it only to temporary files in the configuration directory, never
puts it on a command line (where `ps` would show it) and never prints it. It moves each file into place with `ln`, which
never replaces an existing file, so a file an attacker or the operator created first is never overwritten. Run against
an existing pair, it refuses either file unless it is a regular file of the right owner with mode `0400`.

(c) Room creation by token holders. The sample configuration turns off `room.auto_create`, so a token can join only a
room this server created with `CreateRoom` (ADR-0830). Without that, a token for a room LiveKit has already closed
would recreate it.

(d) The room-service API exposed to the network. The sample binds port 7880 to `127.0.0.1`. Clients reach signalling
through the operator's TLS proxy, and this server calls `CreateRoom` and `GetParticipant` over loopback `http`, which
`server.rtc.livekit.api_url` allows only for `127.0.0.1` and `[::1]`.

Residual risk: the media ports (TCP 7881, UDP 50000–60000) are open to the internet and served by code this project
does not build or review; the packages trust whatever binary is at `/usr/local/bin/livekit-server`, which the
operator installs and updates; a compromised SFU holds the API secret, so it can mint any LiveKit token and forge
webhooks (which only prompt checks, above); the unit has been checked only against itself, not run against a real
`livekit-server` in CI.

### Administrator second factor and the admin listener (1.1.3, ADR-0887, CASA 3.3.1)

Before this change an administrator's ordinary access token, on the public client listener, held every
administrator power. A token leaked from a client, a log or a proxy, or a guessed password, was enough.

- **A stolen token or password.** Administrator authority (`require_admin`, `authenticated_admin_user`) needs a live
  step-up of the very session that acts: `POST /_merovingian/admin/mfa` with a TOTP code. The step-up is keyed by the
  session's token hash, so another device of the same user, a new login on the same device ID, or the token after a
  restart has none. It lasts 15 minutes, fixed. **Residual risk:** an attacker who holds the token while its step-up is
  live acts as the administrator until it ends; nothing binds the step-up to a client address.
- **Guessing codes.** Six digits, three steps accepted, so one guess in about 333,000 succeeds. Five wrong codes in
  15 minutes per account answer 429 before any code is judged (even a right one), so an attacker gets at most about
  480 guesses a day per account, and every wrong code is a durable `admin.mfa_failed` audit row. The throttle table is
  bounded (`auth::FailureWindowTable`).
- **Replaying a code.** Each step is used once: the step is committed to the database before authority is granted, so
  a code seen on the wire, or used in a race, is refused, also across a restart. A write that fails grants nothing.
- **Reading the secret.** The TOTP secret is stored only sealed (secretbox) under a key derived from the master key
  with its own label, never cached; the database alone does not reveal it, and the federation worker never loads the
  table. The otpauth URI goes only to a new mode-0400 file named by the operator, never to a log. **Residual risk:**
  whoever holds the master key and the database can derive every code; the secret lives in the authenticator too.
- **Weak or missing enrolment.** Enrolment is an offline operator command; there is no route that enrols, so a stolen
  administrator token cannot enrol a factor of the attacker's own. An administrator without a secret cannot step up.
- **Reaching the operator routes.** They are served only on `listeners.admin`, which config validation holds to
  `admin_surface_is_safe`: cleartext only on `127.0.0.1` or `::1`, TLS on any other private address, never a public,
  wildcard, link-local or named bind, never another listener's bind. Each listener answers the other's paths 404.
- **The scrape token.** A long-lived bearer secret for unattended metrics. It is no user, reads only health and
  metrics, only on the admin listener, is compared as a keyed hash in constant time, and must be an owner-only file.
  **Residual risk:** a leaked scrape token reveals the metrics, which include row counts and health.
- **What is not covered.** Matrix clients cannot send a code on the spec admin routes; an administrator steps up on
  the admin listener first, so those routes need local or private-network access to the admin listener as well as the
  client API. WebAuthn and recovery codes do not exist; a lost authenticator is replaced by enrolling again offline.
