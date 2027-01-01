# Security coding rules

This is the single authoritative, explained reference for every security-relevant coding
rule enforced across Merovingian. It supersedes `security/coding-rules.md`, which is now a
pointer to this file.

Each module's `AGENTS.md` file carries its own terse copy of the rules that apply to that
module — those stay in place as the fast-reference instructions an agent reads while working
in that directory. This document exists because that means the *reasoning* behind a rule is
scattered across ~25 files with no single place to read it end to end. Every entry below
states the rule, **why** it exists (the concrete vulnerability class or failure mode it
prevents), and the source `AGENTS.md` file so the two stay traceable to each other.

If you add, change, or remove a security-relevant rule in any `AGENTS.md` file, update the
matching entry here in the same change (see `docs/AGENTS.md`'s trigger table).

## How to read this document

- **Rule** — the constraint itself, usually copied near-verbatim from the source file.
- **Why** — the concrete failure mode or vulnerability class it closes off. Where the source
  `AGENTS.md` names a CWE, it's kept here too.
- **Source** — the guidance file that owns this rule day to day. Project-wide
  coding rules live in `docs/coding-rules.md`, which the root `AGENTS.md` requires.

Rules are grouped by theme first (memory safety, secrets, cryptography, ...) since most
vulnerabilities cut across module boundaries; a per-module index follows at the end for
quickly finding everything a given `AGENTS.md` file contributed.

## Memory safety and resource ownership

- **Secret files must be owner-read-only (`0400`), not merely owner-only.**
  `platform::is_secure_secret_file()` rejects group and other access, execute bits, and
  owner-write. Applies to `security.secrets.master_key_file`, `database.uri_file`
  and every listener `tls_private_key_file`; a file
  failing the check aborts startup.
  Why: the service account is also the account a compromised worker process runs as. A
  writable master key lets an attacker who reaches code execution substitute a key of their
  own and then decrypt or re-sign at will, which turns a contained compromise into a
  federation identity takeover (CWE-732 Incorrect Permission Assignment for Critical
  Resource). The file is never written after provisioning, so `0400` costs nothing.
  Source: 0.12.5 security audit, finding 22; `docs/hardening.md`.

- **Outside `src/crypto/`, `src/events/`, `src/auth/` and `src/core/SecretBuffer.cpp`, erase
  secret bytes with `core::secure_zero()` — never by calling `sodium_memzero` directly, and
  never by relying on a container's destructor.**
  Prefer `core::SecretBuffer` wherever the owning type can be move-only; `secure_zero` is for
  the cases where it cannot, such as a database row that has to stay copyable. A `std::string`
  that held a secret is erased with the `secure_zero(std::string&)` overload, not a local wipe
  helper of the module's own (ADR-0513).
  Why: the crypto boundary exists so libsodium use stays auditable in four directories rather
  than the whole tree, and `scripts/reject-unsafe.sh` enforces it. A plain `clear()` or a
  destructor leaves the bytes in freed heap memory (CWE-226 Sensitive Information in Resource
  Not Removed Before Reuse), and a compiler is free to elide a hand-written zeroing loop
  entirely (CWE-14 Compiler Removal of Code to Clear Buffers).
  Source: 0.12.5 security audit, finding 17; `src/core/AGENTS.md`.

- **Release a request guard with `homeserver::RuntimeLockRelease`, not a manual
  `guard.unlock(); f(); guard.lock();` triple.** A manual release needs a
  `// LOCK_RELEASE: reviewed — <reason>` annotation or `scripts/reject-unsafe.sh` rejects it
  (since 0.12.6 the gate matches `->unlock()` as well as `.unlock()`).
  Why: the RAII scope restores the guard on the exceptional path as well as the normal one,
  so a throwing outbound call cannot leave the locking invariant broken (CWE-667 Improper
  Locking) — and because `runtime.mutex` is recursive, it releases every level the calling
  thread holds rather than the single level a hand-written `unlock()` drops. A release that
  leaves an outer level held keeps the mutex locked for the whole of the "released" call;
  that shipped three times (`create_room` 0.12.1, `leave_room` 0.12.3,
  `invite_user_by_threepid` 0.12.6), each time reachable by an unprivileged client.
  RAII is non-negotiable in this codebase; the annotation exists so the handful of
  legitimate exceptions — releasing before `notify_one`, for instance — are visible to a
  reviewer rather than indistinguishable from a regression. Releasing before calling a
  self-locking function is no longer one of them: the callee's own scope handles it.
  Source: 0.12.5 security audit, finding 14; issue #487;
  `include/merovingian/homeserver/RequestLockScope.hpp`.

- **RAII is non-negotiable.**
  Why: resources (file descriptors, locks, `SecretBuffer`s, mutex guards) must be released
  even when an exception unwinds through the function. A resource that only gets freed on
  the happy path leaks under error conditions — for file descriptors this is exploitable as
  resource-exhaustion DoS; for secret buffers it means key material never gets zeroised.
  (CWE-401 Missing Release of Memory, CWE-459 Incomplete Cleanup.)
  Source: `docs/coding-rules.md`, `security/coding-rules.md`.

- **No raw owning pointers — use smart pointers; prefer references over pointers.**
  Prefer values and containers before dynamic ownership. Unavoidable C API pointers
  must stay inside RAII wrappers; expose values, references, views, or owning handles
  to callers (ADR-0463).
  Why: manual pointer lifetime tracking is the direct cause of use-after-free and
  double-free bugs, and a raw pointer can silently be null where a reference statically
  cannot. (CWE-401 Missing Release of Memory, CWE-416 Use After Free, CWE-476 NULL Pointer
  Dereference.)
  Source: `docs/coding-rules.md`, `security/coding-rules.md`.

- **No naked `new`/`delete`, no manual `malloc`/`free`/`calloc`/`realloc` in project code.**
  A C API wrapper is not an exemption from this rule.
  Why: manual allocation pairing is exactly the pattern that produces double-free and
  use-after-free bugs; smart pointers and containers make the pairing automatic and
  exception-safe. Enforced mechanically by `scripts/reject-unsafe.sh` as a pre-commit gate —
  if it blocks a change, fix the code, do not add an exception to the script. (CWE-415
  Double Free, CWE-416 Use After Free, CWE-401 Missing Release of Memory.)
  Source: `docs/coding-rules.md`, `scripts/AGENTS.md`, `security/AGENTS.md`, `security/coding-rules.md`.

- **`std::shared_ptr` requires justification** (an explicit `// SHARED_PTR: reviewed — <reason>`
  comment on the same line as each declaration or creation of shared ownership).
  The verifying comment must identify the owners, explain why unique ownership is
  insufficient, and state how lifetime and reference-cycle risks were checked.
  The marker alone is insufficient. `reject-unsafe.sh` checks `std::shared_ptr`
  text for the marker; it cannot verify the rationale and does not detect every
  inferred shared pointer creation.
  Why: shared ownership obscures who is responsible for lifetime and invites reference
  cycles or unexpectedly-extended lifetimes of secret-bearing objects. It does not
  make the pointed-to object thread-safe. Requiring a reviewed, visible justification
  keeps shared ownership rare and auditable rather than a default.
  Source: `security/coding-rules.md`.

- **`FileDescriptor` (or `core::FileDescriptor`) must be used for all raw OS file descriptors
  — never store a bare `int` fd outside RAII scope.**
  Why: an fd that isn't RAII-owned can be leaked (resource exhaustion) or double-closed
  (which on some platforms silently closes an unrelated fd that was reused for a new
  resource, a classic fd-confusion bug).
  Source: `src/core/AGENTS.md`.

- **All sockets must be opened with `O_CLOEXEC` / `SOCK_CLOEXEC`. File descriptors must not
  leak across `fork()`/`exec()`.**
  Why: Merovingian spawns worker subprocesses (the federation worker via `posix_spawn`, the
  thumbnail worker via `fork()`) while client connections and other sockets may still be
  open. A socket without the close-on-exec flag is inherited by the child, handing a
  compromised or buggy worker process an unaudited handle onto connections it should never
  see — this was a real, fixed vulnerability (accepted client sockets in `HttpServer.cpp`
  were missing `SOCK_CLOEXEC` until the fix landed; see `docs/threat-model.md`).
  Source: `src/net/AGENTS.md`.

- **A spawned worker never holds a terminal, and no sandbox profile allows `TIOCSTI` or `TIOCLINUX`.**
  Why: a server started from a shell would otherwise hand the worker that shell's terminal, and a taken-over worker
  could queue keystrokes the shell runs when the server stops, outside every sandbox. The federation worker starts in
  a session of its own with `/dev/null` for stdin, the decoder's child calls `setsid()`, and both seccomp profiles kill
  the two commands, so neither layer depends on the kernel's `legacy_tiocsti` setting (ADR-0731).
  Source: `src/platform/AGENTS.md`, `src/federation_worker/AGENTS.md`.

- **No unchecked narrowing conversions.**
  Why: an implicit narrowing conversion (e.g. `size_t` → `int`) can silently truncate a
  value an attacker controls (a length, a count, an offset), turning a bounds check upstream
  into a bypass downstream. (CWE-197 Numeric Truncation Error.)
  Source: `security/coding-rules.md`.

- **Ownership policy: prefer values; prefer references for required access; use
  `std::span`/`std::string_view` for bounded non-owning access; keep unavoidable C API
  pointers inside RAII wrappers.** A view does not extend its owner's lifetime.
  Do not retain a view, reference, or iterator across destruction or invalidation.
  Why: this is the concrete decision order that keeps the "no raw owning pointers" rule
  achievable in practice. A non-owning view type (`span`, `string_view`) states that the
  callee does not own the storage; it does not prevent a dangling view. The caller must
  keep the storage alive and valid. Confining C API pointers keeps ownership transfer
  and cleanup in one auditable place (ADR-0463).
  Source: `security/coding-rules.md`.

## Secrets and logging

- **`SecretBuffer` must be used for any bytes that must not survive past their scope:
  tokens, private key material, passwords in transit.** It zeroes memory (`sodium_memzero`)
  on destruction even under exceptions, and `mlock`s the backing memory so it cannot be
  swapped to disk.
  Why: without this, secret bytes remain in freed heap memory until reallocated and
  overwritten — recoverable from a core dump, an unrelated arbitrary-read bug, or (without
  `mlock`) a swapped page. This is why the master-key loader and the crypto module's derived
  keys (`SecretBoxKey`, `TokenHmacKey`, `IpcAuthKey`) all wrap their bytes this way or
  zeroise on destruction — see `docs/crypto-boundary.md`.
  Source: `src/core/AGENTS.md`, `src/crypto/AGENTS.md`, `src/auth/AGENTS.md`.

- **Never log key material, tokens, passwords, or full request bodies.** Wrap sensitive
  data in `SecretBuffer`; truncate to a safe prefix (e.g. first 8 characters of a token) if
  identity is needed in logs; log `user_id`/`device_id`, not the token, for request traces.
  Why: log files are frequently retained far longer than a live secret's intended lifetime,
  shipped to third-party aggregators, or accessible to a wider set of operators than the
  production secret store — logging a secret is equivalent to leaking it. (CWE-532 Insertion
  of Sensitive Information into Log File.) A concrete instance of this rule being violated
  and fixed: the registration-token validity endpoint's `token` query parameter wasn't on the
  sensitive-marker redaction list and was logged in cleartext (see `docs/threat-model.md`).
  Source: `src/crypto/AGENTS.md`, `src/auth/AGENTS.md`, `src/observability/AGENTS.md`,
  `security/coding-rules.md`.

- **`GET /voip/turnServer` never logs the TURN username, the password or the shared secret,
  at any level.** No field of its lines carries credential text. It logs through
  `log_turn_diagnostic` under the `turn` module: `user_id` on every line, `credential`,
  `ttl_seconds` and `uri_count` on `turn.credentials_issued`, and a fixed `reason` on
  `turn.credentials_unavailable`.
  Why: the password is the secret, and the shared secret would let a log reader mint
  credentials for any user (CWE-532). The username is withheld too because with static
  credentials it is a configured value nothing else reveals, shared by every user, and one
  of the two halves of a credential the whole server relays with. One rule for both kinds
  keeps every line free of credential text, so a log is safe to paste into an issue. With
  a shared secret the username (`<expiry>:<user_id>`) can be rebuilt from `user_id`,
  `ttl_seconds` and the line's timestamp, and is useless without the password; that is
  accepted, and is no reason to log it.
  Source: `src/homeserver/AGENTS.md`;
  [ADR-0871](adr/0871-turn-credential-requests-log-under-their-own-turn-module.md),
  [ADR-0480](adr/0480-turn-credentials-come-from-a-coturn-shared-secret-file-through-an-openssl-hmac-sha1.md).

- **Write log records only through `SingleLog`, and never remove the control-character
  escaping in `SingleLog::make_log_line`.** Every line is passed through
  `escape_log_controls`, so `\n`, `\r`, other C0 controls, DEL and UTF-8 C1 controls in a
  logged value appear as printable escapes and the record's own `\n` is its only line break.
  Do not write log data to `std::cout`/`std::cerr` directly, and do not pre-escape a value
  yourself (it would be escaped twice). Render structured field values with
  `render_log_field_value`, which redacts and then caps each value at 2048 emitted bytes
  (`...[truncated N bytes]`); never emit a client-controlled value uncapped.
  Why: logged values such as a login `identifier.user` or `device_id` are client-controlled;
  an unescaped newline forges a whole extra log record that downstream parsers and operators
  trust, and an escape sequence reaches the operator's terminal (CWE-117 Improper Output
  Neutralization for Logs). AUTH-9 in the 2026-09-29 security audit.
  Source: `src/observability/AGENTS.md`.

- **Never read config values directly from environment or disk inside other modules — all
  config access goes through `RuntimeConfigSnapshot.hpp`. Log the effective config at startup
  excluding secrets; never log TLS private key paths or secret values.**
  Why: centralizing config access means validation happens exactly once, in one reviewed
  place, instead of every call site re-implementing (and potentially getting wrong) parsing
  and bounds checks; logging startup config is valuable for diagnosing misconfiguration but
  must not become a secret-disclosure channel.
  Source: `src/config/AGENTS.md`.

- **Every new log call added to a security-sensitive path must be reviewed in
  `docs/observability-audit.md`.**
  Why: this is the process control that's supposed to catch a new accidental secret-logging
  call before it merges, rather than relying on someone noticing after the fact.
  Source: `src/observability/AGENTS.md`.

- **Security-relevant events must be emitted as structured audit log entries, not plain log
  lines**: login success/failure (with remote IP), token invalidation, rate-limit exceeded,
  federation request authenticated/rejected, media quarantine triggered.
  Why: an audit trail is what makes incident detection and after-the-fact investigation
  possible at all — a plain debug log line that happens to mention a security event is not
  reliably queryable or retained the way a structured audit row is.
  Source: `src/observability/AGENTS.md`.

- **Log lines must be structured and bounded; logging must not allocate unbounded
  attacker-controlled memory; logging paths must not bypass redaction requirements.**
  Why: a log call that formats an unbounded, attacker-influenced string (e.g. echoing a
  request body without a length cap) is itself a memory-exhaustion vector, and a log path
  that constructs its own output instead of going through the shared redaction helpers is a
  path where a future secret-logging bug is one missed `if` away.
  Source: `security/coding-rules.md`.

- **An audit event an unauthenticated client can trigger on every request must not write one
  durable row per request, and client-supplied audit text is bounded.**
  `access_token.rejected`, `rate_limit.exceeded` and `request.rejected` are admitted through
  `AuditRateGate` (10 rows per kind per 60 s; the rest counted and reported as `suppressed=<n>`
  on the next row); `actor`, `target` and `reason` are cut to 255 bytes on a UTF-8 boundary with
  invalid bytes and control characters replaced.
  Why: a durable, synchronous audit write per junk request under the runtime mutex hands a
  client with no credential control over the server's write rate, memory and table growth
  (CWE-400, CWE-770), and an unbounded or malformed attacker-supplied string in an audit row
  or log line is a memory-exhaustion and log-forging vector (CWE-117).
  Source: [ADR-0080](adr/0080-rate-cap-audit-rows-for-unauthenticated-rejections.md);
  `src/observability/AGENTS.md`.

## Cryptography

- **Never call libsodium functions directly from outside the permitted crypto boundary**
  (`src/crypto/`, `src/events/`, `src/auth/`, and `src/core/SecretBuffer.cpp`).
  Do not bypass the `Ed25519Provider` interface by calling libsodium directly, even inside
  those modules except where the module's own rules explicitly require it (e.g. `src/auth/`
  for password hashing, `src/core/SecretBuffer.cpp` for `mlock`/`munlock`).
  Why: confining crypto primitive usage to reviewed modules means every use of a primitive
  has been checked for correct parameter order, correct buffer sizing, and correct error
  handling — the kind of mistake that turns a sound algorithm into a broken protocol. It
  also means the whole codebase has exactly one place to update when a primitive's API or
  security guidance changes.
  Source: `src/crypto/AGENTS.md`, `src/auth/AGENTS.md`, `src/core/AGENTS.md`.

- **Always use constant-time comparison for secrets.** Call `constant_time_equal()` from
  `crypto/ConstantTime.hpp`; never use `==`, `memcmp`, or `std::equal` on secret bytes —
  this includes access tokens, password hashes, and any other comparison against
  attacker-influenced input where the *comparison itself* is security-relevant.
  Why: an early-exit comparison (`==`/`memcmp` both are, in practice, on every common
  standard library implementation) leaks how many leading bytes matched via response timing,
  letting an attacker recover a secret byte-by-byte through repeated requests. Variable-length
  inputs additionally need domain-separated hashing before the constant-time compare, so the
  comparison doesn't leak the secret's *length* through an early size check.
  Source: `src/crypto/AGENTS.md`, `src/auth/AGENTS.md`.

- **A secret is checked and read through one descriptor; a derived-key cache takes the master
  key's identity and bytes from one open (`crypto::open_master_key_file`).**
  Why: checking a path and then opening it again, or taking a cache identity from one open and
  the key material from another, lets a file swapped in between be used: the TLS private key
  was loaded by path after its startup check, and a cache could hold a key derived from a
  different file than its identity described (audit ISO-7).
  Source: `src/crypto/AGENTS.md`.

- **Fail closed. If the signing key is unavailable, signing must fail — never fall back to
  an unsigned output or a weaker operation.**
  Why: a silent downgrade to unsigned data breaks the integrity guarantee every downstream
  consumer (federation peers, event authorization, state resolution) assumes holds — it's
  effectively is a signature-forgery bypass introduced by your own server rather than an
  attacker.
  Source: `src/crypto/AGENTS.md`.

- **Validate external key material and signatures before use** — call
  `ed25519_public_key_shape_is_valid()` / `ed25519_signature_shape_is_valid()` on anything
  received from a remote server; validate key IDs with `ed25519_key_id_is_valid()` (must
  start with `ed25519:`, printable non-space ASCII only).
  Why: passing attacker-controlled bytes of the wrong size or shape straight into a crypto
  primitive risks an out-of-bounds read/write inside the (typically C) crypto library, or at
  minimum an inconsistent/exploitable error path; malformed key IDs are a parsing-differential
  and injection vector if later embedded unescaped into other formats.
  Source: `src/crypto/AGENTS.md`.

- **Never sign or hash a string that was not produced by the canonical JSON serializer.**
  Any other JSON library, or ad-hoc string building, can produce non-canonical output that
  changes the hash of semantically identical content. Strip `signatures` and `unsigned`
  *before* serializing (via `Signable.hpp`), not after.
  Why: Matrix event IDs, content hashes, and signatures are only meaningful if every party
  computes byte-identical canonical JSON for the same logical event — a non-canonical
  serializer breaks that equivalence, which is both a correctness bug and, if exploitable,
  a signature-malleability issue (the same logical content hashing to two different values
  depending on serializer quirks).
  Source: `src/canonicaljson/AGENTS.md`, `src/events/AGENTS.md`.

- **The canonical JSON serializer must reject floats on the signing/hashing path.**
  `serialize_canonical_strict()` (used by `EventSigner.cpp`, `EventId.cpp`,
  `Signable.cpp`) fails closed with `CanonicalJsonError::float_not_allowed` on a `Value` tree
  containing any double, rather than serializing one.
  Why: the Matrix canonical JSON spec forbids floats in signed/hashed data — integers only,
  within the JS-safe range. The general-purpose `serialize_canonical()` still accepts floats
  because it also serves ordinary, never-signed responses (e.g. `m.tag` `order`); without a
  dedicated strict entry point, a float-formatting bug in the shared serializer could
  silently corrupt a value that then gets hashed and signed as if it were correct (a
  fixed, real bug: `std::to_string(1e-7)` — fixed 6 fractional digits, not shortest
  round-trip — collapsed to `"0.0"` after trailing-zero stripping).
  Source: `src/canonicaljson/AGENTS.md`, `docs/canonical-json.md`.

- **The parser rejects duplicate object keys.**
  Why: JSON parsers disagree on which duplicate key wins (first vs. last), which is a
  well-known parser-differential attack vector — two implementations validating and then
  acting on "the same" JSON document can end up looking at different data if it contains a
  duplicate key.
  Source: `src/canonicaljson/AGENTS.md`.

- **Always hash tokens before storing** (`crypto_generichash(token)`); **tokens come from
  `crypto/Random.hpp`**; **tokens are never stored or logged in plaintext.**
  Why: storing a raw token means a database read (backup leak, SQL injection, insider access)
  directly yields a usable credential; storing only a hash means the same breach yields
  nothing usable without also breaking the hash. Tokens must additionally have adequate
  entropy at generation time (CSPRNG, not a weak/predictable source) or the hash-of-secret
  protection is moot.
  Source: `src/auth/AGENTS.md`.

- **Argon2id for password hashing** (`crypto_pwhash` with `OPSLIMIT_INTERACTIVE` /
  `MEMLIMIT_INTERACTIVE`); **never SHA or bcrypt for passwords.**
  Why: SHA is fast by design (bad for password hashing — trivially brute-forced with GPUs/
  ASICs); Argon2id is memory-hard, deliberately expensive to parallelize on custom hardware,
  and is the current best-practice choice for password storage.
  Source: `src/auth/AGENTS.md`.

- **The administrator TOTP uses HMAC-SHA512, never SHA-1, and its secret is sealed under a derived key** (ADR-0887,
  ADR-0890, ADR-0480). `totp_code` and `verify_totp_code` (`Totp.cpp`) use libsodium's HMAC-SHA512, 6 digits, a
  30-second step and a window of one step either side; a step is accepted only after the last used one; codes are
  compared in constant time. The secret is a 32-byte random value in a `SecretBuffer`, stored sealed
  (`totp-secretbox:v1:`) under a key derived from the master key with the label `merovingian:admin-totp-secretbox:1`,
  derived per call and never cached.
  Why: ADR-0480 forbids a new use of SHA-1; a cached key would take a locked page for the life of the process.
  Source: `src/crypto/AGENTS.md`.

## Authentication and authorization

- **What an account may do is read with `account_state_for_user`, never from its `locked` and `suspended` flags.** Both
  may be set at once, and the lock is the stronger one. `account_state_of` in `AuthService.cpp` is the one place that
  orders them; `account_state_refusal`, the request gate and delayed events use it.
  Why: the sign-in gate had an order of its own with the suspension last, so a suspension took the lock off every way to
  sign in, and a locked user could change the password on the account page (CWE-863; security audit run-1).
  Source: `src/auth/AGENTS.md`.

- **A value goes into an internal or outbound request target only through `core::percent_encode_path_component`.** The
  local router decodes the target again and finds the action by its last segment. This holds for a room ID that was
  checked before: in room versions 1 to 11 another server chose it, and it may hold `/`, `?` and `%`.
  Why: a decoded room ID in the target made another action, or another room, run than the one that was authorised
  (CWE-436; security audit run-1). `tests/integration/test_room_target_encoding_flow.cpp` holds the invariant.
  Source: `src/homeserver/AGENTS.md`.

- **A budget counts everything that is kept.** Memory that a client makes the server keep is measured where it is stored,
  with every copy of it, and has a limit for the user and one in total. It goes when the device is signed out.
  Why: the budget of a sliding sync connection counted 256 KiB while it kept more than 30 MiB (CWE-770; security audit
  run-1). ADR-0975.
  Source: `src/sync/AGENTS.md`.

- **A budget for parsing counts JSON values, and not only bytes.** 64 KiB of small members take about 15 times as long
  to parse as one string of that size. What a request without an account makes the server parse is kept, so that a
  repeated request is cheap, and is checked against the state it was read from.
  Charge with `parse_cost_of`, and read the state that a room shows through `PublicRoomSummaryCache`: the directory, the
  room summary and the space hierarchy do.
  Why: a byte budget left the public room list open to requests that held the runtime lock (CWE-407, CWE-770; security
  audit run-1). ADR-0981.
  Source: `src/homeserver/AGENTS.md`.

- **What a stranger can use up is never what the owner of an account needs.** A pool, a code or a mail budget that
  anonymous requests can reach is paced, has a share for each client, and is not refused to the next one when it is full.
  Where the answers must not tell whether an account exists, no limit that a caller can see depends on the account.
  Why: anonymous password-reset requests filled the session pool, voided the mailed codes and spent the day's mails
  (CWE-770, CWE-645; security audit run-1). ADR-0973.
  Source: `src/homeserver/AGENTS.md`.

- **A password-reset mail whose send throws counts towards the limits of its address.** An exception does not prove that
  the relay was never offered the message. Only an outcome that says `message_offered == false` may set `never_left`.
  Why: a mail that the relay delivered would not count, and an address could be sent more mails than its limit allows
  (CWE-770). ADR-0996.
  Source: `src/homeserver/AGENTS.md`.

- **A gate that reads the path of a request is not the only check.** The service that acts refuses too: `join_room`
  refuses a locked and a suspended user, and a suspended user's redaction names an event of their own in the room of
  the request. A password reset has no session, so no gate sees it: `password_may_be_reset` is asked before the mail
  and before the write. Why: the suspension gate lets the redaction endpoint through, and that endpoint could be made
  to join a room. Source: `src/homeserver/AGENTS.md`.

- **Always check the UIAA stage list from config before accepting an auth attempt.**
  Why: skipping a configured interactive-auth stage is a straightforward authentication
  bypass — the whole point of UIAA is that every configured stage must be satisfied before
  the sensitive action it protects (e.g. account deletion) is allowed.
  Source: `src/auth/AGENTS.md`.

- **`POST /refresh` must not require access-token authentication.**
  Why: per spec, `/refresh` authenticates via the refresh token in the request body, not an
  access token — and its entire purpose is recovering from an *expired* access token.
  Gating it behind a valid access token makes the endpoint unusable in the exact situation
  it exists for (a fixed, real bug — see `docs/threat-model.md`).
  Source: `src/auth/AGENTS.md`, `docs/auth-identity.md`.

- **Validate all user IDs against the identifier grammar before accepting registration.**
  Why: an unvalidated identifier can smuggle characters that break downstream parsing
  assumptions elsewhere in the codebase or in federation partners (injection/spoofing risk),
  or collide with a differently-encoded form of an existing user ID.
  Source: `src/auth/AGENTS.md`.

- **Authorization rules are room-version-aware — always pass the correct
  `RoomVersionPolicy`; never assume one room version's rules apply to another.**
  Why: authorization rules genuinely differ between room versions (e.g. restricted joins,
  redaction rule changes); applying the wrong version's rules can accept an event that
  should have been rejected under the room's actual rules, or vice versa.
  Source: `src/events/AGENTS.md`, `src/rooms/AGENTS.md`.

- **Authorization must be checked before persisting any locally-created event, and before
  accepting any inbound federation PDU.**
  Why: this is the single gate that keeps a room's membership and power-level state
  consistent with the rules every participating server is supposed to enforce; skipping it
  for even one code path lets an unauthorized event (privilege escalation, unauthorized
  membership change) into the room's permanent history.
  Source: `src/events/AGENTS.md`, `src/federation/AGENTS.md`.

- **Self-leave is only authorized when the sender's current membership is `invite`, `join`,
  or `knock`.** An unrecognized `membership` value on an event must be rejected outright,
  not defaulted to any known transition.
  Why: without the current-membership precondition, a *banned* user's self-leave event
  would be authorized, flipping their membership from `ban` straight to `leave` — from which
  they can rejoin or knock normally. This was a real, fixed ban-evasion bypass (see
  `docs/threat-model.md`); defaulting an unrecognized membership value to `leave` compounded
  it by admitting garbage membership content under the guise of a valid transition.
  Source: `src/events/AGENTS.md`.

- **Never construct an event ID manually — always use `EventId.hpp`.** Event ID format is
  room-version-dependent (legacy `$localpart:server` for v1–v2, which this server does not support
  (ADR-0076); reference-hash-derived for v3+).
  Why: a hand-constructed event ID that doesn't match the room version's actual derivation
  algorithm breaks the integrity link between an event's ID and its content — federation
  partners computing the ID correctly will disagree with yours, and (for v3+) an ID that
  isn't the actual reference hash defeats the purpose of using a hash as the ID at all.
  Source: `src/events/AGENTS.md`.

- **Never inline state resolution logic — always delegate to `StateResolution.hpp`'s v2
  algorithm implementation.**
  Why: state resolution is what keeps divergent copies of room state (e.g. after a network
  partition) converging to the same answer on every server; a divergent or partial
  reimplementation could let one server accept a different "winning" state than its peers,
  opening a state-forking attack.
  Source: `src/events/AGENTS.md`.

- **Never trim event fields manually for redaction — always use `Redaction.hpp`'s
  room-version-specific algorithm.**
  Why: the redaction algorithm determines exactly which fields survive a redaction and is
  itself part of what gets hashed and verified; a manual/incorrect redaction can either
  leave sensitive content un-redacted or break the reference-hash verification that depends
  on the redacted form being exactly reproducible.
  Source: `src/events/AGENTS.md`.

- **`EncryptionPolicy.hpp` is consulted before accepting a plaintext `m.room.message` event
  in a room with `m.room.encryption` state.**
  Why: this is the enforcement point that keeps an encrypted room actually encrypted — a
  path that skips this check would let a plaintext message slip into a room whose members
  and clients all assume every message is end-to-end encrypted.
  Source: `src/rooms/AGENTS.md`.

- **`RoomVersionPolicy` is the single authoritative source of which rules apply to a given
  room — obtain one before evaluating authorization, running state resolution, constructing
  event IDs, or applying redaction. Do not hard-code version-specific logic elsewhere.**
  Why: scattering version-specific `if (room_version == ...)` checks throughout the codebase
  is how a version-specific security rule silently stops being applied when the surrounding
  code changes — a single authoritative policy object is easy to audit and hard to
  accidentally bypass.
  Source: `src/rooms/AGENTS.md`.

- **A client action that is, or advertises, a state event is refused up front unless the user
  may send that state event (`homeserver::may_send_state_event`); joining the room is not
  enough.**
  Why: `/upgrade`, directory visibility and room aliases used to check membership only, so a
  power-level-0 member could create a replacement room, publish a room against its
  moderators' wishes, or take any alias on the server (audit CSAZ-12, ADR-0127).
  Source: `src/homeserver/AGENTS.md`.

- **A locally created `m.room.member` event is projected into the membership tables only by
  `persist_composed_event`, and the row follows current state.**
  Why: when each endpoint projected for itself, a ban sent through the state API changed room
  state but left the user listed as joined, able to rejoin (audit CSAZ-6, ADR-0126).
  Source: `src/homeserver/AGENTS.md`.

- **A `memberships` row and its invite change commit in the same transaction as the member
  event and its `current_state` row (`database::MembershipProjection`), never after it; startup
  reconciles the rows from current state before building the roster.**
  Why: written separately, a fault between the two left a durable ban with a row still saying
  `join`, and hydration made the banned user a member again on every restart (audit DB-4,
  ADR-0149).
  Source: `src/homeserver/AGENTS.md`.

- **Split a user ID, room ID or room alias on its FIRST `:`, through
  `auth::user_id_server_name` / `auth::identifier_server_name`; never `rfind(':')`.**
  Why: no localpart contains `:`, while a server name may (`host:port`). Splitting on the last
  `:` addressed members on ported servers to the port, so they never received events (security
  audit run-1).
  Source: `src/auth/AGENTS.md`.

- **Every use of server-administrator authority needs a live TOTP step-up** (G3, CASA 3.3.1, ADR-0887).
  Every use of `LocalUser::admin` goes through `authenticated_admin_user` or `require_admin`, and both refuse
  (`Denial::second_factor_required`, 403) a token that has not stepped up in the last 15 minutes. Only
  `require_admin_identity`, called by `POST /_merovingian/admin/mfa` alone, skips the step-up. The redaction override
  reaches `send_event_as_user` as `sender_holds_admin_authority`, computed by `authenticated_admin_user`; a delayed
  event never holds it.
  Why: a stolen administrator token or password must not be enough for administrator authority.
  Source: `src/homeserver/AGENTS.md`.

- **The step-up is judged in constant time, throttled before the code is judged, and used once.** The step-up table
  is in memory, bounded (256) and keyed by the session's stored token hash; it scans every entry. Five wrong codes per
  account in 15 minutes answer 429 before any code is checked. A step is committed to the database before authority is
  granted, so a code cannot be replayed, also across a restart. No route enrols a second factor: enrolment is the
  `--enrol-admin-totp` command with the server stopped, and it writes the otpauth URI to a new `0400` file
  (`O_CREAT|O_EXCL|O_NOFOLLOW`).
  Why: a guessable 6-digit code survives only if guesses are capped; a route that could enrol a factor would let a
  stolen token enrol one.
  Source: `src/homeserver/AGENTS.md`.

- **The operator routes are served only on `listeners.admin`, and its bind is validated by
  `observability::admin_surface_is_safe`.** Loopback without TLS; loopback or private (RFC 1918, IPv6 ULA) with TLS;
  never a wildcard, a public address or a host name. The client listener answers `/_merovingian/admin/*` with 404, and
  the admin listener answers every other path with 404. No config key, option or environment variable relaxes the
  bind rule, and `listeners.admin.*` needs a restart. A scrape token (`metrics_token_file`, owner-only, hashed at
  start) is accepted only for `GET` `health`, `metrics` and `media/metrics`.
  Why: the operator surface must not be reachable from the public client API or the reverse proxy.
  Source: `src/config/AGENTS.md`, `src/homeserver/AGENTS.md`, `src/observability/AGENTS.md`, `src/net/AGENTS.md`.

- **Never let `server.turn.ttl_seconds` exceed 86400 (`max_turn_credential_ttl_seconds`), and
  never raise that cap.** `validate()` refuses a larger value in every TURN mode, and with no
  TURN server set.
  Why: a shared-secret TURN credential is a stateless HMAC the server cannot revoke, so its
  lifetime is the only limit on a leaked one. CASA v2.1.1 requirement 2.2.3 (ASVS 3.3.2)
  requires such a token to expire within 24 hours of being issued
  ([CASA requirements](casa-requirements.md)).
  Source: `src/config/AGENTS.md`.

## Federation (the highest-risk surface — all input comes from untrusted remote servers)

- **Authenticate every inbound request with X-Matrix auth before touching any body data.**
  Reject with `401` if the header is absent, malformed, or the signature is invalid.
  Why: processing a request body before verifying who sent it means unauthenticated,
  attacker-controlled bytes reach parsing/business logic before any trust decision has been
  made — the header check must be the very first gate, not a check performed alongside or
  after body processing.
  Source: `src/federation/AGENTS.md`.

- **Never charge a failed X-Matrix signature to the origin the request names.**
  Why: until the signature verifies, the claimed origin is whatever the sender wrote.
  Incrementing that origin's `consecutive_failures` (the original H-04 design) let three
  unauthenticated packets trip `remote_trust_policy` for a real peer and, because only an
  accepted request reset the count, lock it out until restart (FED-4). A bad signature is
  charged to the source network address instead (429 `M_LIMIT_EXCEEDED` beyond the
  budget), and the origin-level backoff is written only after a verified signature and
  decays after a 5-minute quiet period. See ADR-0081.
  Source: `src/federation/AGENTS.md`, `docs/adr/0081-failed-inbound-signatures-are-never-charged-to-the-claimed-origin.md`.

- **Charge a peer's trust record only for what the peer is responsible for, and only from a transaction.**
  Why: a PDU the peer merely relays from a third server verifies or not according to that
  server's keys, so charging it let the third server put an honest relay into the
  five-minute backoff (F-22). Charge a failed PDU only when its sender domain is the
  X-Matrix origin or cannot be read, and let a transaction in which any PDU failed
  verification leave the count alone. A non-transaction answer (a read, `send_join`,
  an invite) never writes the record, so a worker's synthetic remote cannot overwrite it
  and a peer cannot clear its own backoff with a read (F-59). See ADR-0346 and ADR-0347.
  Source: `src/federation/AGENTS.md`.

- **Verify every inbound PDU's signature against the sending server's published key before
  it enters the event graph. Unverified events must be silently dropped, not persisted.**
  Why: without this, any peer (or a relay forwarding on another server's behalf) could
  inject events attributed to a user or server it doesn't control — this was a real, fixed
  vulnerability (`authorize_federation_pdu` originally skipped verification for relayed
  PDUs; see `docs/threat-model.md`, entries C1 and #270).
  There is no exception for an event whose sender is on our own server: verify it against
  this server's own signing keys (current and retired, never fetched over the network) and
  drop it if the key is not one we hold. Events in a `send_join` response must also belong
  to the room being joined; drop any other entry before verifying or storing it.
  Why: the `send_join` path once kept own-domain events unchecked and stored each event
  under its own `room_id`, so a local user's remote server could rewrite the power levels
  of any local room (FED-1, ADR-0083).
  Source: `src/federation/AGENTS.md`.

- **Every path that admits a remote PDU also verifies a restricted join's authorising-server
  signature, with `federation::verify_join_authorising_server_signature`, after the sender
  check.** An `m.room.member` event carrying `join_authorised_via_users_server` must be validly
  signed by that user's server (rooms/v10.md rule 4.2.1); the auth rules only see that the
  signature is present. `/send` and `send_join` do it through the resolver overload of
  `authorize_federation_pdu`, worker relay, backfill and `filter_verified_send_join_events` (the
  state a resident returns when this server joins) call it directly. Any one valid signature
  from the authorising server satisfies the rule, so each listed key is tried, up to
  `max_authorising_signature_keys`: the signatures object is not itself signed, so a relaying
  server can add key IDs.
  Why: until 0.12.31 only `/send` and `send_join` checked it, so a compromised worker, or any
  remote server answering a history fetch, could get a forged restricted join stored
  (CWE-347 Improper Verification of Cryptographic Signature; security audit run-1, ADR-0171).
  Source: `src/federation/AGENTS.md`.
- **An outbound federation call whose answer main does not verify by signature goes over main's own
  `OutboundClient`, never the federation worker's tunnel.** Every caller of `perform_outbound_call` and its
  wrappers names an `OutboundAnswerTrust`; only `signature_verified` (every use of a success body is a
  signature check on the whole of it, and a failure only means "no data") may use the worker. A status main acts
  on, a template it keeps, or a choice among signed objects makes the call `unverified`.
  Why: the worker is the process most exposed to hostile traffic, and until 0.12.70 it could answer any
  outbound call as any remote server (forged keys, aliases, leave and knock outcomes; CWE-345 Insufficient
  Verification of Data Authenticity; security audit run-2 F-43, ADR-0349).
  Source: `src/homeserver/AGENTS.md`.
- **A client request that calls several remote servers takes one ADR-0079 slot, draws every call from one
  `OutboundDeadline`, and asks a bounded number of servers.** `/keys/query` and `/keys/claim` report the
  servers they did not ask in `failures`, never a request-wide 429 after one-time keys were consumed.
  Why: each remote call holds a main-pool thread; unbounded serial calls pinned the pool (CWE-400
  Uncontrolled Resource Consumption; security audit run-2 F-17, ADR-0350).
  Source: `src/homeserver/AGENTS.md`.

- **Check a sender's signature against every key ID it lists, never only the first, and
  bound the candidates.** Use `federation::authorize_federation_pdu_sender` or
  `verify_server_signatures_on_event`; candidates come from `signature_key_ids_for_server`:
  `ed25519:` IDs only, no repeats, each through the caller's admitted lookup, and an event
  listing more than `max_signature_keys_per_server` (4) is refused before any lookup. Unknown
  keys and keys expired before `origin_server_ts` are skipped; any other signature that does
  not verify refuses the event, and at least one must verify.
  Why: a first-match loop refused genuine events signed with a rotated key and let a relay
  make any event fail by listing a junk ID first; "any one verifies" accepts an event carrying
  an invalid signature by a published key, which the spec drops; an unbounded list lets one
  event force unbounded key fetches (CWE-347 Improper Verification of Cryptographic Signature;
  CWE-400 Uncontrolled Resource Consumption for the bound; conformance audit R05, ADR-0183).
  Source: `src/federation/AGENTS.md`.

- **This server co-signs a restricted join only after `homeserver::decide_restricted_join`
  authorises it, and every locally composed join naming a local authoriser passes the same
  decision.** The only exemption from the authorising-signature check is a `send_join` naming
  this server's user (`PduSignatureChecks::authorised_here`), because the acceptor signs it,
  after dropping every signature the joining server filed under this server's name. An allow
  condition is verifiable only while this server is joined to the room it names.
  Why: the auth rules check only that the named user is joined with invite power and that its
  server signed; whether the joining user met an allow condition is checked by nobody else, so
  signing without the decision lets anyone into a restricted room (CWE-863 Incorrect
  Authorization; conformance audit R04, ADR-0185).
  A local user's join that no local user can authorise goes to another resident only on the
  `unable_to_grant` verdict, and what is stored is this server's own join with the resident's
  signatures merged in, only after the resident's event ID, this server's signature and the
  authorising server's signature are checked (ADR-0287, ADR-0302). The same holds for an
  invite's answer from the invitee's server: its signature is verified and merged into this
  server's event, and an unsigned or different event is a refusal (ADR-0302).
  Source: `src/federation/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **Never refuse a received event for a content-hash mismatch; redact it and continue.**
  Only a signature failure refuses (spec "Checks performed on receipt of a PDU", steps 2 and
  3). Everything after the check (authorisation, our signature, what is stored and returned)
  uses the redacted copy.
  Why: the direct membership endpoints refused a mismatch before the acceptor could redact it.
  Content the hash does not cover is unauthenticated, so only the redacted copy may be used
  (CWE-345 Insufficient Verification of Data Authenticity; conformance audit R06).
  Source: `src/federation/AGENTS.md`.

- **Fetch remote server keys via `RemoteKeyCache.hpp` — never trust a key the remote
  server supplies inline. The cache fetches from `/_matrix/key/v2/server` and trusts a key for
  at most 7 days after the fetch. From room v5 an event's signing key must be valid at the
  event's own `origin_server_ts`, not the current time; v1-v4 ignore `valid_until_ts`
  (ADR-0075).**
  A key past its `valid_until_ts` must not be used to authenticate a *new* PDU or request —
  the cache's stale-key fallback exists only so callers can distinguish "known but
  unreachable" from "never seen," not to authenticate new traffic.
  Why: trusting an inline key means an attacker who can inject any HTTP response can hand
  you a key of their own choosing and self-sign forged events; enforcing TTL prevents an
  indefinitely-lived compromised key from continuing to authenticate traffic after its
  owner rotated away from it (a real, fixed gap — see `docs/threat-model.md`).
  Source: `src/federation/AGENTS.md`.

- **Reject soft-failed events — do not forward or act on events that fail auth but are kept
  around for state-resolution purposes.**
  Why: soft-failed events are retained only because the state-resolution algorithm needs
  them for bookkeeping; treating them as acted-upon (forwarded to clients, used to authorize
  further events) would mean an event that explicitly failed the room's authorization rules
  still has a real effect.
  Source: `src/federation/AGENTS.md`.

- **Main re-verifies every PDU a federation worker relays, with its own key resolver,
  before the runtime lock is taken, and builds the envelope from the verified event rather
  than the worker's framed fields.** A new worker-to-main relay that carries a PDU must do
  the same (`handle_pdu_ingest_request` in `src/homeserver/WorkerPool.cpp` is the pattern).
  Why: the worker is the process most exposed to hostile input. Until 0.12.13 main trusted
  its signature check, so a compromised worker could inject events impersonating any
  sender the room authorised (ADR-0071, `docs/threat-model.md` #450).
  Source: `src/homeserver/AGENTS.md`.

- **Main decides the admin's federation policy and the room's server ACL for everything a worker relays or
  receives.** `FederationProxy::handle` judges the verified origin's policy rule (and the policy server) before it forwards;
  the `pdu_ingest`, `membership_ingest`, `invite_ingest` and `edu_ingest` handlers judge the rule again, and the first three
  read the room's current `m.room.server_acl` from main's store for the transport origin and the verified sender's server.
  A new relay does the same.
  Why: a worker's store holds no policy rules (since 1.0.1 on either backend, ADR-0733), and a room's ACL only
  after a shard's `room_sync` reload lands (every shard reloads every changed room since 1.0.2, ADR-0758); `/send` is routed by a room ID the sender chooses. Until 0.12.70 a denied
  origin or server kept federating (F-21, F-24; ADR-0358, ADR-0359).
  Source: `src/federation/AGENTS.md`, `src/federation_worker/AGENTS.md`.

- **The worker reads its store only through the `StoreReadGuard`, and never waits on another process under it.** Store-reading
  providers are wrapped in the shared lock before any provider that relays is installed; a reload asks main for the room with
  no lock and takes the exclusive lock only for the in-memory swap; anything borrowed from a table (state-group views, state
  indexes) is copied before the lock is released.
  Why: the tables have no lock and a reload rewrites a room table by table, so an unguarded reader raced the writer and could
  see a room with no ACL (F-27, ADR-0360).
  Source: `src/federation_worker/AGENTS.md`, `src/database/AGENTS.md`.

- **An inbound event's tip status is asked of `homeserver::event_may_become_forward_extremity`. Its limits are per
  sender's server, and per room for senders without power: a sender who may ban or change the power levels is exempt
  from the per-room cap, which other servers can fill.** An event that cites a current tip is never refused. An accepted event that is not a tip writes no
  `current_state` row or membership.
  Why: a limit an attacker can fill must not keep out a moderator's ban or demotion, and one operator runs as many
  server names as it likes (ADR-0374, ADR-0602, ADR-0695).
- **The federation worker opens no database, on either backend; every row it reads comes from main over its IPC channel,
  and main reads a room for it only under a permit main issued on that channel, once.** The worker's configuration copy
  is switched to the memory backend with every database location cleared before its Landlock rules are built and before
  its runtime starts. Main reads on its snapshot pool, never under `runtime.mutex`, and every read transaction has
  ended before the first page is sent: one on PostgreSQL, short ones on SQLite (next rule). Never give the worker a
  database path, URI, descriptor, credential or Landlock grant, and never add a worker read that does not come through main; the 1.0.0 keys that configured a
  worker login are refused at parse (ADR-0736).
  Why: read-only stops writes, not locks: a SHARED lock the worker held on main's SQLite file made every write in main
  wait its busy timeout and fail, and its PostgreSQL login could exhaust connections, hold advisory locks and pin the
  xmin horizon (run-3 C44; ADR-0733, ADR-0735, ADR-0736).
  Source: `src/federation_worker/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **No read of SQLite holds its transaction for a time that grows with what users store.** A room is read by
  `SqliteRoomReader` in slices of a bounded size, and what commits changed meanwhile is read again, so the result is the
  room as one commit left it. Every table of a room snapshot keeps its rowid, no statement changes one with `REPLACE` or
  deletes all of its rows, and every writing connection has a `SqliteWriterWatch`.
  Why: in rollback-journal mode a commit waits for every reader, and main commits under `runtime.mutex`, so one large
  room stopped every user's requests (GHSA-v27q-94w8-86hv, CWE-400; ADR-0967).
  Source: `src/database/AGENTS.md`.

- **A received event and everything it changes is one transaction, and a failed commit is never answered as handled.**
  Store it through `store_received_event`. Whoever makes an event a tip later (`event_is_unfinished`) asks the limits of
  the room's tips first.
  Why: a stop between two commits undid a ban for good, since its repetition was answered as already stored (ADR-0952,
  ADR-0953).
  Source: `src/homeserver/AGENTS.md`.

- **A state that one server listed is added to what is known here and never replaces it.** Place an event on it only
  through `compute_state_before_with_list`. An event that cannot be verified here stops neither the event after it nor
  the list that names it, but its key takes the value held here.
  Why: a list can leave out a ban or the power levels, and an unverifiable event could keep out every later one
  (ADR-0956).
  Source: `src/homeserver/AGENTS.md`.

- **An invite of another server ends for a newcomer only if its domain holds more than the newcomer's will.** Ask
  `database::plan_remote_invite`, which counts by registered domain and takes the oldest first; `end_remote_invites` is
  the one place that ends them, and the user is told in `/sync`. The limits of the invited user and of the sending
  server never make room. Whether a user is invited to a room this server is in is what the room's state says, not
  whether a copy of the invite is stored: judge (`m.ignored_user_list`, rejection) and show it from there.
  Why: a few free names filled the total and stopped every other server's invites, and without the rule a sender could
  push out a user's real ones (CWE-770; ADR-0965).
  Source: `src/homeserver/AGENTS.md`, `src/database/AGENTS.md`.

- **A key lookup that a server caused is counted for that server, as main verified it.** Use
  `resolve_verification_key_caused_by` with `verified_relay_origin`, or with the server a fetched event came from; never
  an empty source, and never the `origin` that a worker's frame claims.
  Why: all servers shared one bucket, so one that invented key IDs made main refuse the events of all others (CWE-400;
  ADR-0966).
  Source: `src/homeserver/AGENTS.md`.

- **Traffic that a later message makes good leaves a quarter of the outbound queue to events.** `make_dispatch_queue_entry`
  decides from the body whether a transaction is `replaceable`; never set it by hand, and count a new kind of EDU whose
  loss nothing repairs as not replaceable.
  Why: one user's typing and receipts could fill the queue, and an event that finds no place is lost to that server
  (ADR-0963).
  Source: `src/federation/AGENTS.md`.

- **An inbound event's tip status is asked of `homeserver::event_may_become_forward_extremity`, and its limit is per sender's
  server, never per room.** An event that cites a current tip is never refused. An accepted event that is not a tip writes
  no `current_state` row or membership.
  Why: a limit one server can fill would let its forks keep out another server's ban or demotion (ADR-0374, ADR-0602).
  Source: `src/homeserver/AGENTS.md`.

- **A device's OAuth session row is deleted in the transaction that deletes the device, and an OAuth client that has
  a session is never deleted.** Every device-deleting path goes through `database::delete_device`; the retention sweep
  and any cap choose candidates with `oauth_clients_without_sessions`, and `delete_oauth_clients` refuses a set that
  names a client with a session.
  Why: a session row that outlives its device would mark a later device of the same ID as an OAuth device, and the
  spec forbids deleting a client registration that has an active session (ADR-0776, ADR-0777).
  Source: `src/database/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **An OAuth session row never outlives every credential of its device.** A path that revokes all of a device's or a
  user's tokens calls `revoke_user_credentials`, `revoke_device_tokens` or `revoke_device_credentials`, which delete
  the matching `oauth_sessions` rows in the same transaction; the retention sweep deletes a row whose device holds no
  live token, judging it again in the hold that deletes it.
  Why: a row left behind keeps an ended session's client from being evicted or aged out, and keeps judging a device
  with no live credential as an OAuth device at the UIA gate (ADR-0808, CWE-613).
  Source: `src/database/AGENTS.md`.

- **A change to a stored event's JSON or status forgets the room in `ResolvedStateMemo`, and a memo hit is still applied
  through the normal write path.**
  Why: a resolution reads both, and `current_state` has other writers, so a stale or skipped result leaves state a
  resolution would have reverted (ADR-0600).
  Source: `src/database/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **A call to the external policy server resolves its operator-configured host itself, in the lock-release scope, takes a place
  in `policy_server_budget` first, and treats a refusal as "no decision".** Never call `OutboundClient::perform` without
  pinned addresses; never run the call under `runtime.mutex`.
  Why: each call holds a request thread for the round trip, on surfaces reachable before authentication (F-42, ADR-0361).
  Source: `src/homeserver/AGENTS.md`.

- **A federation worker asks main for public signing keys only, and only on a miss.** Its key mirror
  starts empty (ADR-0733). On a miss, `cached_pdu_key_lookup` and the resolver
  (`federation::KeyMirrorRefresh::on_miss`) both call `database::refresh_remote_signing_keys` for the
  server whose signature is being verified; in the worker that sends `server_keys_request` through
  `PersistentStore::remote_signing_key_source`. Main answers from its in-memory table with
  `database::public_signing_keys_of_server`: public columns only, never a row that holds a secret, at
  most 256 rows, never the network. The worker takes only the named server's rows without a secret.
  Both sides are enabled only for the `federation_worker` load profile
  (`LocalDatabase::remote_signing_keys_read_through`). Do not widen either side, ask main for any other
  table on demand, or give main's lookups the same flag.
  Why: only main writes those rows, after verifying the key and capping it at seven days, so the
  worker trusts nothing main does not; a wider answer would hand the most exposed process data it has
  no need for (ADR-0263, ADR-0733).
  Source: `src/federation_worker/AGENTS.md`.

- **Every room-scoped federation read checks that the authenticated origin is in the room.**
  `GET /state`, `/state_ids`, `/event`, `/backfill` and `POST /get_missing_events` take the
  X-Matrix-verified `origin` (never a value from the request) and answer `403 M_FORBIDDEN`
  with no room data unless `federation::origin_may_read_room` holds: the room's CURRENT
  state has a `join` member on that server, or its current `m.room.history_visibility` is
  `world_readable`. The check is in the provider (`src/federation/EventQuery.cpp`), so it
  runs in whichever process serves the endpoint (the federation worker from its room
  snapshot, main for `/event`). It runs before the event or the request body is looked at,
  and an unknown room answers 403 rather than 404 so room existence is not disclosed. A new
  room-scoped read endpoint must take the origin and call this gate. `/state` and
  `/state_ids` answer 404 for an `event_id` that is unknown or in another room (no fallback
  to current state); `get_missing_events` walks back from `latest_events`, caps `limit` at
  20, caps `latest_events` at 100 and bounds its lookups.
  Why: until 0.12.15 the only gate was the server ACL, so any federating server that knew a
  room ID could dump the state, member list and full history of a private room
  (`docs/threat-model.md`, "Federation reads not limited to servers in the room").
  The gate is then followed by a per-event filter: `/event`, `/backfill` and
  `/get_missing_events` redact (never drop) an event none of the origin's users could see
  under the history visibility in the state AT that event (`ServerEventFilter`), and `shared`
  needs a user of the origin joined now or in that state (ADR-0585); `/state`,
  `/state_ids` and `/event_auth` stay whole because state is part of the room's authorisation. So only state events
  may be in them: write the auth chain of `/event_auth` and `/state` with `append_auth_chain`, which leaves out rejected
  events and those without a `state_key`, and never follow the `auth_events` of a rejected event, which are its sender's
  words. The chain of a `send_join` answer has no such check, so it starts only from the current state and the accepted
  join (ADR-0960).
  Source: `src/federation/AGENTS.md`.

- **An event builds only on events of its own room.** Every path that takes a PDU refuses a
  `prev_event` held under another room (`database::find_event_in_other_room`, ADR-0583).
  Source: `src/federation/AGENTS.md`.

- **Authority comes from the state this server recorded, never from what an event cites.** A
  redaction is judged on the state before it and on current state (ADR-0586); `auth_events` are
  the sender's choice. Source: `src/events/AGENTS.md`.

- **A row that only records a bind at an identity server is not ownership.** Anything that
  treats a 3PID as proof asks `is_account_threepid` (ADR-0584). Source: `src/homeserver/AGENTS.md`.

- **Never relay a remote server's answer about users to a client unfiltered. Keep only
  the users you asked that server about, and only records that describe the user they are
  filed under.** For E2EE keys, go through `federation::accept_remote_key_query_response()`.
  Why: a client takes a master key it is shown as that user's cross-signing identity. A
  server answering a query for its own user could otherwise also answer for a user on any
  other server and have its keys accepted as theirs. Before 0.12.10 the `/keys/query` proxy
  passed through every user ID in the response (see `docs/threat-model.md`, "A remote server
  injecting E2EE identities").
  Source: `src/federation/AGENTS.md`.

- **An inbound EDU's identity claims belong to the sending server: bind the `sender` /
  `user_id` to the origin, deliver only to local users, de-duplicate by `message_id`, and
  cap what one EDU can write.** `m.direct_to_device` requires `sender` on the origin, targets
  only local active users, keeps a bounded `(origin, sender, message_id)` replay window (recorded only after the
  EDU's messages commit together) and queues at
  most 1 000 messages per EDU; `m.device_list_update` / `m.signing_key_update` record a
  change only for local users who share a joined room with the subject, as one batched write
  with one row per (observer, subject).
  Why: until 0.12.15 a peer could deliver verification and key-request to-device messages
  that appeared to come from any user, fill the queue with invented targets, and write one
  `device_list_changes` row per local user per EDU (audit FED-3, FED-7).
  Source: `src/federation/AGENTS.md`.

- **A device ID is never one of its account's cross-signing key IDs, and a removed device is
  announced to remote servers.** `POST /login` (every path that creates a device) answers
  403 `M_FORBIDDEN` for a `device_id` equal to a stored cross-signing key ID, and
  `POST /keys/device_signing/upload` answers 403 with nothing stored for a key whose ID is one of the
  uploader's device IDs. `DELETE /devices/{deviceId}`, `POST /delete_devices`, `POST /logout` and
  `POST /logout/all` enqueue one `m.device_list_update` with `deleted: true` per removed device and
  server, destinations read before the removal, no network I/O under the runtime lock.
  Why: the two identifiers share a signature namespace (a colliding device received the master key's
  uploaded signatures), and a remote cache kept a revoked device listed, possibly as verified.
  Source: `src/homeserver/AGENTS.md`.
- **Bind every EDU a worker relays to the EDUs of the request body main verified, once per occurrence.**
  `WorkerPool::handle` gives the pending request one digest per EDU of a signature-verified `/send` body
  (`verified_send_edu_digests`); `handle_edu_ingest_request` admits a relay only through
  `IpcChannel::consume_pending_edu` (live parent on the receiving channel, exact origin, an unused equal digest),
  hashing before it takes `runtime.mutex` and never holding the pending lock across the sink. A relay that is not in
  the body is refused and logged.
  Why: an EDU has no signature of its own, so origin correlation alone let a compromised worker holding any live
  verified request from server X inject to-device, receipt, typing and presence EDUs as X's users, any number of times
  (F-74, ADR-0395; refines ADR-0142).
  Source: `src/ipc/AGENTS.md`, `src/homeserver/AGENTS.md`.
- **Bind every worker relay that reaches data the worker's database role is denied to the request main verified.**
  The one-time-key claim and the key, device-list and profile query relays are admitted only through
  `IpcChannel::consume_pending_relay`, against the one permit `federation::verified_request_relay_digests` gave the
  verified request (a digest of the relay kind and its argument), once. The claim and keys-query relays carry the
  request body unchanged, the device-list relay the user ID `federation::user_devices_path_user_id` reads, and the
  profile relay the `user_id` `core::query_parameter` reads; the federation handler and the permit use the same reader,
  and the worker sends the frame only through `federation_worker::relay_to_main`. A new relay of such data gets a
  `WorkerRelayKind` and the same check.
  Why: main ran these frames as sent, so a compromised worker could claim, and so delete, any device's one-time keys
  and read any user's devices, keys and profile, around its own database grants (GHSA-3p5v-vrg8-f545, ADR-0595).
  Source: `src/homeserver/AGENTS.md`, `src/ipc/AGENTS.md`, `src/federation_worker/AGENTS.md`.

- **The worker IPC key exchange is mutually authenticated, and the module holds no libsodium.** Main derives the
  `crypto::IpcAuthKey` from the operator master key and hands the worker only that derived key over an inherited
  fd (`--ipc-key-fd`); the worker never holds the master key. Both peers MAC each other's ephemeral `crypto_kx`
  public keys with it before deriving session keys; a peer that cannot prove possession of the derived IPC key is
  rejected. The AEAD stream
  cipher is `crypto::IpcStreamCipher` in `src/crypto/IpcStreamCipher.cpp`; `scripts/reject-unsafe.sh` rejects direct
  libsodium use in `src/ipc/`.
  Why: confidentiality alone does not stop another local process that can reach the socketpair fd or a
  man-in-the-middle from joining the channel (CWE-306 Missing Authentication for Critical Function).
  Source: `src/ipc/AGENTS.md`.

- **No IPC frame signs, and none carries the signing secret or a client credential.** A worker never signs and never
  asks main to sign for it; main answers a `sign_request` with an error and no signature
  (`homeserver::refuse_forbidden_worker_request`, no runtime lock). Never add a generic "sign these bytes" frame:
  a worker that needs a signature gets a narrowly typed request in which main builds the payload. No Ed25519 secret
  key, client access token or inbound `Authorization` / `X-Matrix` credential goes into a frame body. The one
  exception is direction-specific: an outbound request frame carries this server's own request-bound
  `Authorization: X-Matrix` signature (`serialize_outbound_http_request`; see `docs/crypto-boundary.md`), which is
  not a reusable peer or client credential.
  Why: a generic signing frame makes a compromised worker a signing oracle for the server's identity (ADR-0078,
  superseding the signing-oracle part of ADR-0015).
  Source: `src/ipc/AGENTS.md`, `docs/hardening.md`.

- **An oversize IPC frame fails the send and is logged, never silently dropped; the cap comes from
  `homeserver::worker_ipc_frame_bytes` alone.** Both processes derive `max_frame_bytes` through it from the same
  `--config`, never a copy of the arithmetic and never negotiated over IPC. The cap applies to the built frame: an
  over-cap response becomes `{"ipc_error":"response_too_large"}` and the requester gets "no response" at once,
  `send_request` returns `nullopt` before registering a pending entry, and `send_notification` returns `false`.
  Response bodies are base64, not JSON-string-escaped, because base64's 4/3 expansion is fixed and escaping's depends
  on the payload.
  Why: a silently dropped frame loses federation work, and a payload-dependent expansion could push a near-cap
  response over the limit (ADR-0043, ADR-0368).
  Source: `src/ipc/AGENTS.md`.

- **Every frame a process writes is valid UTF-8, and only a failed read ends a channel.** `ipc_json_str` writes U+FFFD
  for invalid sequences; a `fed_request` field holding bytes a remote server chose goes through
  `append_lossless_member` (sent as `<key>_b64` when not UTF-8), and a new such field does the same. An authenticated
  frame whose payload does not parse is logged and dropped by `reader_loop`; only `read_frame` failing (length, short
  read, AEAD authentication) marks the channel unhealthy.
  Why: the reader parses frames with a parser that refuses invalid UTF-8, so one attacker-chosen byte could otherwise
  kill the channel for every request (ADR-0321, ADR-0322).
  Source: `src/ipc/AGENTS.md`.

- **Authorise an inbound `/invite` for a room we hold against the room's current state before
  signing it, never overwrite a `ban` from that path, and leave `current_state` to the
  transaction path.** The URL event ID must equal the event's own reference-hash ID.
  Why: the endpoint used to rewrite a banned user's membership to `invite` and store the
  forged event as their state, so the ban could be undone by any remote server (audit FED-5).
  Source: `src/federation/AGENTS.md`.

- **Main's `accepted_transactions` ring is the record of completed `/send` transactions,
  whichever process ran them.** A path that runs an inbound transaction outside main's handler
  records its completions there (`record_completed_federation_transaction`), with the 200 body
  it answered, and sends a transaction already there to main. A duplicate is given the kept
  body; the kept bodies are bounded in bytes as well as entries (ADR-0283).
  Why: each process kept its own ring, so a retry that reached main after the worker completed
  it (a room whose reload failed) was processed again and its EDUs delivered twice (OpenBSD CI,
  ADR-0160).
  Source: `src/federation/AGENTS.md`.

- **A room's version is read only through `homeserver::stored_room_version` /
  `stored_room_version_policy` (or `declared_room_version` for a create event in hand), and a
  federated join is refused unless the create event declares the make_join version.** A create
  without `room_version` is version 1, which has no policy; never substitute a default.
  Why: components each derived the version with their own default, so a resident server could
  seat a local user in a room judged under different rule sets by different components (ADR-0179).
  Source: `src/homeserver/AGENTS.md`.

- **Gap recovery for a PDU asks only for what the spec lets a peer serve, in the spec's terms,
  and stores nothing until it has what it needs.** `/get_missing_events` takes the PDU itself as
  `latest_events` and this room's forward extremities as `earliest_events`; a snapshot's named
  events are all fetched with `GET /event/{eventId}` before any is stored, and `/event_auth` is
  only the last resort for one event; held PDUs live in memory for one recovery and are verified
  again when placed; an event whose resolvable `auth_events` are disallowed, rejected or deny it
  is stored `rejected`, never dropped, and an unresolvable auth event stays a gap.
  Why: the reversed `/get_missing_events` arguments and the dependence on `/event_auth` left a
  PDU unplaced for ever against any peer that serves only the required endpoints, and dropping a
  rejected-auth outlier left every later event that named it unplaced.
  Source: `src/homeserver/AGENTS.md`.

- **A fetched event is authorised against the store only with the room stripe and `runtime.mutex`
  held.** `verify_and_store_backfilled_event` runs unlocked for its signature checks (a key may be
  fetched) and takes both locks before its first store read, holding them through the write.
  Why: its authorization reads ran unlocked, so a concurrent insertion into the event table could
  invalidate what they were reading and crash the server (CWE-362; PR #546 review).
  Source: `src/homeserver/AGENTS.md`.

- **The lock order is the room stripe, then `runtime.mutex`, and PDU ingestion refuses a caller
  that holds `runtime.mutex`.** `ingest_pdu_event` returns `internal_error`, does nothing and logs
  an error when the calling thread holds `runtime.mutex` at any level. Call it, or
  `federation.pdu_sink`, inside a `homeserver::RuntimeLockRelease` scope, and never make it release
  the caller's lock itself.
  Why: ingestion releases and re-takes `runtime.mutex` with the stripe held, so a caller holding
  `runtime.mutex` takes the stripe under it, in the reverse order. That can deadlock against an
  ingest of the same room, and a remote server chooses which rooms its PDUs name (CWE-833;
  ADR-0848).
  Source: `src/homeserver/AGENTS.md`.

- **An SRV lookup never calls a resolver function that keeps process-wide state.** On NetBSD and
  glibc each lookup owns its resolver state. On glibc, `res_ninit` and `res_nclose` run under
  `resolver_configuration_mutex` and `res_nquery` runs outside it. Never move the query under a
  lock, and never suppress a resolver report in `tsan.supp`.
  Why: on NetBSD the shared state has no lock, and a thread could block reading a socket another
  thread is closing, past any budget or request to stop. On glibc, `res_ninit`/`res_nclose`
  change a configuration array every thread shares (CWE-362). A lock around the query would let
  one slow name server, chosen by a remote operator, hold every other lookup (CWE-400; ADR-0355,
  ADR-0849).
  Source: `src/federation/AGENTS.md`.

- **Every outbound destination holds a bounded share of the dispatch queue, and every queued
  transaction has its own transaction ID. Never discard `DispatchWorker::enqueue`'s result.**
  Why: one dead or hostile peer filled the shared queue and starved every other peer; a shared
  transaction ID collapsed a fan-out into one durable row (CWE-400; ADR-0177).
  EDUs go through one `OutboundEduBatch` for each request or pass of a job, and what changes nothing sends nothing. "It
  is stored already" does not prove that others were told (ADR-0319): ask `AnnouncedDeviceChanges` too (ADR-0962).
  Source: `src/federation/AGENTS.md`.

- **Never store a received PDU's `unsigned`, and never build a client's `unsigned` from a stored copy.**
  Every path that stores a PDU another server sent removes it first (`events::without_unsigned`), and
  `client_event_with_id` and sliding sync build `unsigned` from what this server computes.
  Why: no signature or hash covers `unsigned`, so a relaying server could attach `m.relations`,
  `redacted_because` or `prev_content` to a third party's event and have clients show them as this
  server's own (CWE-345; F-70, F-84, ADR-0402).
  Source: `src/federation/AGENTS.md`, `src/sync/AGENTS.md`.

## Application Service API

- **`as_token`/`hs_token` live in `core::SecretBuffer` and are never logged;
  compare them with `crypto::constant_time_equal`, never `==`.** The
  `hs_token` must stay reversible (it is transmitted to the appservice) so it
  cannot be stored as a hash the way access tokens are.
  Why: these are long-lived bearer credentials shared with an external
  process; the same secret-handling and timing-side-channel concerns that
  apply to access tokens apply here.
  Source: `src/appservice/AGENTS.md`.

- **Namespace regexes are matched with `std::regex_match`, never
  `std::regex_search`.** A namespace pattern is a claim over a whole
  identifier, not a substring.
  Why: under an unanchored search, the spec's own example namespace
  `@_irc_.*` also matches `@evil@_irc_bob:example.org` — letting one
  appservice's *exclusive* namespace claim, and so block registration of, an
  unrelated local user whose ID merely contains the pattern as a substring.
  Source: `src/appservice/AGENTS.md`.

- **Registration `id` and `as_token` must be unique per appservice, and
  namespace-exclusivity conflicts must fail the whole registration set
  closed.** `validate_registrations()` enforces both at boot.
  Why: two registrations sharing an `id`/`as_token`, or two appservices both
  exclusively claiming an overlapping namespace, is an ambiguity that has no
  safe resolution by load order — refusing to start is safer than guessing
  which registration should win.
  Source: `src/appservice/AGENTS.md`.

- **A namespace regex is compiled once, when `appservice::Namespace` is built. Request paths
  match against the compiled form and never compile a pattern.**
  Why: namespace matching runs for every member of every room an event reaches, under the
  runtime lock. Compiling the regex on each match multiplied that cost (CWE-407; security
  audit run-1, `sp02.appservice-regex-compile-under-mutex`).
  Source: `src/appservice/AGENTS.md`.

- **The events queued for one appservice are capped (`appservice.max_queued_events`), and a refused event
  is counted, logged and audited, never silent.** `enqueue_appservice_delivery` skips an appservice
  whose queue is at the cap, increments `appservice_outbox_dropped`, and reports the first refusal and
  every thousandth after it at warning level (which writes an `appservice.outbox.full` audit row
  naming the appservice).
  Why: the outbox of a bridge that never returns would otherwise grow with all the traffic of every
  room it is interested in, without bound, in the database and in memory (CWE-770; ADR-0191).
  Source: `src/homeserver/AGENTS.md`, `src/appservice/AGENTS.md`.

- **Ephemeral data for an appservice is in memory, coalesced by key and bounded, and its
  per-update work is budgeted.** At most 512 items per appservice, 100 per transaction, and 20000
  member-against-namespace matches per presence update (finding the subject's rooms is not charged, so
  rooms the subject is not in cannot use the budget up).
  Why: typing, receipts and presence arrive far more often than events, from federation too; an
  unbounded or per-member-per-update cost under `runtime.mutex` is a denial of service (CWE-400;
  ADR-0190).
  Source: `src/homeserver/AGENTS.md`.

- **Presence answers the same for a user who does not exist as for one the caller may not see, and an
  inbound `m.presence` EDU is kept only for a user of its origin who shares a joined room with a local
  user.** `read_presence` answers 403 for both; `accept_inbound_presence` looks at the first
  `max_inbound_presence_entries` (100) entries, refuses a `presence` outside the enumeration and a
  `status_msg` over 1024 bytes, and does one pass over the memberships per EDU, not per entry. The rows of an EDU, or
  of an idle pass, are one commit, and an entry that changes nothing writes nothing and wakes nobody (ADR-0958).
  Why: a 404 for a missing user would let any caller enumerate accounts, and unbounded rows keyed by
  a remote server's invented users would grow memory and the database without limit (CWE-204,
  CWE-770).
  Source: `src/homeserver/AGENTS.md`.

- **The appservice ping takes a slot in the client-outbound budget before its outbound call**, as the
  `/thirdparty/*` lookups do (ADR-0181).
  Why: it holds a request-pool thread for up to the appservice timeout (ADR-0079).
  Source: `src/homeserver/AGENTS.md`.

- **`GET /profile/{userId}` and `GET /directory/room/{alias}` take one client-outbound slot for the
  whole appservice query loop, and only when a registration's namespace matches the identifier**
  (ADR-0417).
  Why: both are unauthenticated and each query holds a request-pool thread for the appservice timeout;
  a server with no matching appservice must never answer 429.
  Source: `src/homeserver/AGENTS.md`.

- **The admin audit view quotes every field as JSON, and the outbound client logs a URL without its
  query** (ADR-0416, ADR-0418).
  Why: audit actors and targets are text an unauthenticated caller chose, and the logger redacts by
  field name, so a URL's query can carry a credential under the non-sensitive key `url`.
  Source: `src/observability/AGENTS.md`, `src/http/AGENTS.md`.

- **An appservice's `?ts=` reaches the event composer only through `LocalHttpRequest::origin_server_ts`,
  which the dispatcher clears on every request and sets only for a validated masquerade (as_token)
  request on `PUT /send` and `PUT /state`. Never pass `ts` on through the rewritten target's query
  string** (ADR-0303).
  Why: the internal `POST /rooms/{roomId}/send` route also accepts a caller's own query string, so a
  `ts` carried there would let any user set an event's `origin_server_ts`, which `/timestamp_to_event`,
  clients' timelines and other servers trust as the sending time.
  Source: `src/appservice/AGENTS.md`.

## Identity Service client

- **Every Identity Service host must resolve to SSRF-safe pinned addresses via
  `federation::CachedServerDiscovery`'s `deny_ip_ranges` — never an ad-hoc DNS
  lookup, and never a client-supplied address.** Fail closed when resolution
  yields no usable address.
  Why: an Identity Service base URL is operator configuration, but the
  resolution path must still not trust whatever DNS or a client hands back —
  the same private/loopback SSRF class applies here as to any other outbound
  call the homeserver makes on a user's behalf.
  Source: `src/identity/AGENTS.md`.

- **Identity Service base URLs must be `https://`; never send the homeserver's
  signing key or an `Authorization: X-Matrix` header to an Identity Service.**
  Authenticated calls use the client's bearer `id_access_token` instead.
  Why: an Identity Service is a client-facing trust boundary, not a federation
  peer — handing it federation signing material or credentials would expose
  them to a party the Matrix trust model never intended to hold them.
  Source: `src/identity/AGENTS.md`.

- **A 3PID is proven to belong to the caller only by a trusted Identity Service
  saying so (`getValidated3pid`); this server never marks a validation session
  validated itself.** A `requestToken` with no trusted `id_server` is refused, a
  delegated session starts unvalidated, and `/account/3pid/add`, `/bind` and
  `/account/3pid` bind nothing until the identity server reports the same medium
  and address validated.
  Why: the server cannot send email or SMS, so a session it validated itself
  would let a user bind an address they do not own (AUTH-5), after which the
  real owner is refused `M_THREEPID_IN_USE`.
  Source: `src/identity/AGENTS.md`, `docs/auth-identity.md`.

- **An `id_access_token` is validated at the client-server boundary before it is forwarded
  (`identity::id_access_token_is_valid`: printable ASCII, no space, at most 4096 bytes).** A violation is
  `400 M_INVALID_PARAM`; no identity-server call is made. This is in addition to the outbound client's
  own header check (ADR-0180), which stays the control every outbound header passes.
  Why: the token arrives as a JSON string, so after unescaping it can hold CR and LF, and it becomes the
  `Authorization` header of a call to the identity server (CWE-113; security audit run-1,
  `sp02.is-token-crlf-header-injection`).
  Source: `src/identity/AGENTS.md`.

## OAuth 2.0 API

- **The `oauth` module holds no state, does no I/O and logs nothing; every reader has a stated cap, refuses rather
  than truncates or repairs, and never quotes its input in an error.** The one reader that normalises is
  `normalise_user_code`, which RFC 8628 section 6.1 requires; it skips only four separators and folds only case.
  Why: its inputs are attacker-chosen and some are secrets (PKCE verifiers, page passwords); a validator that repairs
  input checks one value and lets another through (CWE-20), and an error that echoes input leaks it into logs and
  pages (CWE-532).
  Source: `src/oauth/AGENTS.md`.

- **Every address a client supplies is read with `oauth::ParsedUri::read`, and a redirect URI is matched byte for
  byte (`match_redirect_uri`), except a native loopback URI's port.** Never `http::parse_outbound_url` or a private
  parser.
  Why: the redirect URI decides who receives the authorisation code. Two parsers, or a normalising one, can disagree
  with the browser about where a URI points, which is an open redirect and code theft (CWE-601).
  Source: `src/oauth/AGENTS.md`.

- **No redirect before the client and its redirect URI are validated.**
  Why: redirecting with an error to an unvalidated URI turns the authorisation endpoint into an open redirector
  (CWE-601).
  Source: `src/oauth/AGENTS.md`.

- **HTML is built only by `oauth::Page`, whose parts accept only `HtmlText` (escaped) or compile-time values; every
  page carries `page_headers()`, and only a matched redirect URI's origin is added to `form-action` (its scheme alone
  for a bracketed IPv6 loopback host, which CSP cannot name; ADR-0811).**
  Why: the pages take passwords and show text an unauthenticated client chose; one unescaped value is script
  injection on the login page (CWE-79), and a policy source built from raw input can add directives (CWE-116).
  Source: `src/oauth/AGENTS.md`.

- **No data member of type `HtmlText`, `HtmlLiteral`, `HtmlName` or `PagePath` has a default member initialiser other
  than empty braces** (`page-text-member-initialiser-tooling`).
  Why: clang 18 compiles the compile-time text check there as a run-time call, so text that needs escaping is found
  only when a request throws, not when the build runs (ADR-0800).
  Source: `src/oauth/AGENTS.md`.

- **PKCE is `S256` only, compared in constant time.**
  Why: `plain` sends the verifier through the browser, which defeats PKCE, and a variable-time comparison leaks how
  much of a guess matched (CWE-208).
  Source: `src/oauth/AGENTS.md`.

- **A client ID is only ever the keyed hash of the accepted metadata (`oauth_client_id_of`), and the number of
  registrations is capped: at the cap only idle clients without a session or pending authorisation are evicted, a
  bounded number per request, else 503 with nothing stored. Registration logs the client ID, application type and
  client host, never the body.**
  Why: registration is unauthenticated, so without the cap rows grow without bound (CWE-770); deleting a client in
  use breaks the spec's MUST NOT; the body is attacker-chosen text (CWE-117) (ADR-0779, ADR-0780).
  Source: `src/homeserver/AGENTS.md`.

- **Pending authorisations and authorization codes are kept only as the hash of a 32-byte random secret, found through
  a digest index and a constant-time comparison, bounded, and never evicted while live; a wrong browser token answers
  as an unknown identifier.**
  Why: a stored secret is a live grant to whoever reads memory or a dump (CWE-312); a timing or answer difference
  tells an attacker which identifiers exist (CWE-208, CWE-204); evicting a live entry lets an unauthenticated flood
  cancel every real login (CWE-400) (ADR-0782).
  Source: `src/homeserver/AGENTS.md`.

- **A password is checked only through `verify_login_credentials` (POST /login, `verify_password_login`) and a
  password account is created only through `register_password_account` (`register_local_user`,
  `create_local_account`).** Never copy the throttle, admission, dummy-hash, re-validation or account-state steps.
  Why: a check present on one path and missing on the other is an authentication bypass (CWE-287) or an account
  enumeration oracle (CWE-204) (ADR-0783).
  Source: `src/auth/AGENTS.md`.

- **An OAuth page sends `Referrer-Policy: same-origin`, gets no CORS header (`LocalHttpResponse::page`), and accepts
  a form post only when `oauth::form_post_origin_is_accepted` does; the query of `/_merovingian/oauth2/*` and
  `/_merovingian/account/*` is never logged.**
  Why: a cross-site post forges a login or a consent (CWE-352); a CORS header lets another origin read a page that
  holds a pending authorisation identifier (CWE-942); the query holds a state, a code or a login hint under names the
  marker redaction misses (CWE-532) (ADR-0784, ADR-0785, ADR-0786).
  Source: `src/oauth/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **An OAuth authorisation request is redirected only after its client and redirect URI are validated; a form post
  finds its pending authorisation only with the `pending` field and the `__Host-mv-oauth` cookie together, and an
  `Origin`, `Sec-Fetch-Site` or `Cookie` header sent twice counts as absent.**
  Why: a redirect to an unvalidated address is an open redirector that can leak a code (CWE-601); a pending
  identifier usable without the cookie lets a page another browser loaded be approved (CWE-352, login CSRF); resolving
  a duplicated header picks the copy an attacker chose (CWE-444) (ADR-0788).
  Source: `src/homeserver/AGENTS.md`.

- **An OAuth grant is written in one transaction, an authorization code is spent on redemption whatever follows, and a
  replayed code ends the session it produced; the two refresh endpoints refuse each other's sessions before rotating.**
  Why: a partial grant leaves a device or token the client was never told of; a code usable after a failed check can
  be guessed at (CWE-307); a replay is the sign of a stolen code (RFC 6749 section 4.1.2); a refresh token accepted at
  the wrong endpoint escapes its client binding (ADR-0792, ADR-0793).
  Source: `src/homeserver/AGENTS.md`, `src/auth/AGENTS.md`, `src/database/AGENTS.md`.

- **An OAuth sign-in carries the credential stamp of its password check, and every later step (`approve`, the code and
  device-code grants) refuses it once the stamp no longer matches.**
  Why: a sign-in in progress outlives the password check by up to ten minutes; without the stamp, someone who knew
  the old password signs in, waits for the user's change or reset, and still gets tokens (CWE-613). The stamp is a
  hash of the salted stored hash, never the hash itself, and is never logged (ADR-0807).
  Source: `src/homeserver/AGENTS.md`.

- **Every endpoint that asks for User-Interactive Authentication refuses an OAuth session with 403 before checking a
  password, except a replacing cross-signing upload, which offers only the `m.oauth` stage; revocation or a replay
  ends a session only through the path `POST /logout` uses.**
  Why: a session the user granted to an application must not be able to change the password, deactivate the account
  or delete devices with a password the application may have captured (CWE-306); a second end-of-session path forgets
  a token, the device list or the remote servers (ADR-0794, ADR-0795).
  Source: `src/homeserver/AGENTS.md`, `src/auth/AGENTS.md`.

- **An account-page form is accepted only with this server's `Origin`, the `__Host-mv-account` session and that
  session's form token (constant time); each page action calls the client API's own function; every password change,
  reset and deactivation ends the user's account-page sessions and reset approvals; a cross-signing reset approval is
  spent only by a stored upload and is never usable by a password session or with a password stage; an approval given
  on a page that named the requesting OAuth device is spent only by that device, and a `device_id` that is not one of
  the user's OAuth devices is never shown or bound; the `m.oauth` challenge reuses the user's live UIA session, so a
  polling client costs one session.**
  Why: a forged post signs out a device or deactivates an account (CWE-352); one session's token must not act for
  another; a copied action drifts and misses a revocation step (CWE-613); a page session or approval that outlives a
  password change keeps a stolen credential's reach (CWE-613); a token alone must not replace a user's cross-signing
  identity (CWE-306); another of the user's OAuth sessions must not spend an approval given for the device that asked
  (CWE-863); a session issued per poll fills the user's UIA pool (CWE-770) (ADR-0796 to ADR-0799, ADR-0809).
  Source: `src/homeserver/AGENTS.md`.

- **With `server.oauth.legacy_api_enabled=false` no legacy route issues a user a new session or lists the legacy
  logins, and the decision is `legacy_auth_refusal` alone; an application service registers only with
  `"inhibit_login": true`, judged before the user is created.**
  Why: a route that tests the key itself is the one a later change forgets, leaving a password login that bypasses
  the OAuth consent and device checks the operator chose (CWE-288); a refused registration that still created the
  user leaves an account behind (ADR-0801).
  Source: `src/homeserver/AGENTS.md`.

- **The legacy login hand-off sends a login token only to a `redirectUrl` that `oauth::hand_off_redirect_target`
  accepts, read again at every step, and only after the signed-in user confirmed on a page naming it.**
  Why: the spec's own example is a link that sends a victim's login token to `evil.com` (CWE-601, CWE-352); an
  allowlist alone does not stop a link spending the victim's session on a listed application (ADR-0802).
  Source: `src/homeserver/AGENTS.md`.

- **A device authorization grant's user code is looked up only for an address the wrong-code throttle lets through,
  a wrong, expired and answered code are one answer, one browser at a time answers a code, and the consent page warns
  first and never creates an account.**
  Why: a user code has about 34.5 bits, so its strength is the throttle (CWE-307); a different answer for an expired
  code tells a guesser it was once right (CWE-204); and the grant lets an attacker send a victim a code for the
  attacker's device, which only the victim's informed refusal stops (CWE-451, ADR-0804 to ADR-0806).
  Source: `src/homeserver/AGENTS.md`.

## HTTP and network boundary

- **Every TLS connection, inbound or outbound, requires TLS 1.3 or later** (ADR-0880). That covers
  the listeners, federation, push gateways, identity servers, application services, LiveKit, URL
  previews, SMTP and PostgreSQL. No setting may lower the floor for a host or a connection.
  The rule sets the version of every connection that uses TLS; it neither adds nor removes a
  cleartext path. The cleartext paths are:
  - a loopback client or federation listener that declares `reverse_proxy`, so a local proxy owns
    TLS (`is_safe_cleartext_listener`);
  - SMTP to a loopback IP literal when `server.email.require_tls` is false (ADR-0220);
  - application services at a loopback IP literal, or on the hosts in
    `appservice.allow_cleartext_hosts` (ADR-0515), a switch the CASA document lists as loosening a
    control, kept by the owner for local backends only, with each listed host logged at CRITICAL
    on start (ADR-0881);
  - LiveKit's room service at a loopback IP literal (`server.rtc.livekit.api_url`, ADR-0830);
  - URL previews of `http` pages, to which the server adds no credential (ADR-0213), kept by the
    owner as CASA exception E4 (ADR-0895); a secret in the user's URL itself still crosses in
    cleartext;
  - PostgreSQL on a local socket or loopback address, since remote PostgreSQL needs
    `sslmode=verify-full`.

  None of these paths may be widened, and no new one may be added without the owner.
  Why: TLS 1.3 removes the legacy key exchanges, static RSA, renegotiation and CBC suites that every
  TLS 1.2 downgrade and padding attack has relied on, and encrypts the certificate. A per-host
  exception would be exactly the downgrade the rule prevents (CWE-326, CWE-757).
  How: each client pins the floor in its own code and a failure to pin it stops the connection
  (ADR-0882): `SSL_CTX_set_min_proto_version(TLS1_3_VERSION)` in `make_tls_server_context`,
  `CURLOPT_SSLVERSION` = `CURL_SSLVERSION_TLSv1_3` in `configure_security_options` and SMTP's
  `configure_session`, and `ssl_min_protocol_version=TLSv1.3` on every PostgreSQL connection
  (`postgresql_connection_parameters`), whose connection string may not set another floor or ceiling
  (`validate_postgresql_conninfo`). TLS 1.3's suites are the library's defaults. A new TLS
  connection pins the floor the same way, with a test against a TLS 1.2-only peer.
  Source: ADR-0880, ADR-0882, `src/http/AGENTS.md`, `src/email/AGENTS.md`.

- **Rate limiting is applied before any auth check.** Do not move it after auth.
  Why: if rate limiting runs after authentication, an unauthenticated attacker can send
  unlimited requests that all fail auth cheaply but still consume server resources —
  rate-limit-before-auth is what actually bounds the cost of an unauthenticated flood.
  Source: `src/http/AGENTS.md`.

- **Header lookup must be case-insensitive** (`request_header(req, name)`); never index
  `req.headers[...]` directly.
  Why: HTTP header names are case-insensitive per spec; a case-sensitive lookup can miss a
  security-relevant header (an auth header, a `Content-Type` check feeding a MIME-sniffing
  decision) sent with different casing, silently falling through to a default that may be
  less strict.
  Source: `src/http/AGENTS.md`.

- **A response head that cannot be written safely is refused with a 500, never repaired or
  trimmed** (`http::format_response_head`, ADR-0767): an invalid header name, a value with CR,
  LF or another control character, a handler's framing header, or a second `Content-Type`.
  Why: a dropped header can be a security control (a content security policy, a cookie
  deletion), and a second `Content-Length` or `Content-Type`, which a federation worker could
  supply, lets a proxy or browser read a different response than the one intended.
  Source: `src/http/AGENTS.md`.

- **Form bodies and cookies are read by the strict readers in `core`** (`FormFields`,
  `RequestCookies`, ADR-0817, ADR-0766), and cookies are written only by `host_cookie`.
  Why: a lenient reader that resolves a repeated parameter or cookie silently lets one value
  be checked and another used; a cookie without the `__Host-` prefix can be overwritten by a
  sibling host.
  Source: `src/core/AGENTS.md`.

- **Route all outbound federation requests through `OutboundClient.hpp` — no ad-hoc HTTP
  calls from other modules.**
  Why: the outbound client implements the Matrix server-discovery protocol including the
  SSRF-relevant private/loopback-address blocking; an ad-hoc HTTP call from elsewhere in the
  codebase bypasses that vetted path entirely.
  Source: `src/http/AGENTS.md`.

- **One documented exception: Application Service transaction delivery is not
  SSRF-filtered.** `appservice::AppserviceClient` (`src/appservice/
  AppserviceClient.cpp`) resolves an appservice's `url` directly and sets
  `OutboundRequest::allow_cleartext_http = true`, bypassing
  `CachedServerDiscovery`'s private/loopback rejection and permitting plain
  `http://`. Do not generalize this pattern to any other outbound client.
  Why: an appservice `url` comes from an operator-placed registration file
  (`appservice.registration_files`), not network-reachable input, and most
  real-world bridges run as plain HTTP on `127.0.0.1` — the SSRF-safe path
  would make them unreachable. See `docs/threat-model.md`, "Outbound
  Application Service API transaction delivery" for the full justification
  and the condition under which this exemption must be revisited.
  Source: `src/appservice/AGENTS.md`; `docs/threat-model.md`.

- **Appservice cleartext http is limited to loopback IP literals and listed
  hosts (ADR-0515).** The `hs_token` is sent in every request to a
  registration `url`. `http://` is accepted only when the host is an IPv4
  address in 127.0.0.0/8, `::1` (`net::is_loopback_ip_literal`, the same
  definition SMTP uses), or an exact ASCII-case-insensitive entry of
  `appservice.allow_cleartext_hosts`. `localhost` is a name, not a literal. A
  listed host must be a local backend: on the same machine or a private
  container network the operator controls, never a host reached over a shared
  or public network. `start_runtime` logs each listed host at CRITICAL on every
  start (`appservice.cleartext_host_allowed`, ADR-0881); never remove that line. A
  `url` with userinfo or a query is refused. The check runs in
  `load_registrations` and again in `AppserviceClient` before any lookup; never
  remove the second as redundant, and never add an `http://` or `https://`
  literal to the client. Why: a network observer could otherwise read the token
  and impersonate the homeserver. Source: `src/appservice/AGENTS.md`.

- **`security.federation.allow_private_ip_ranges` reaches federation callers
  only.** `discover_server`, well-known fetches, `CachedServerDiscovery::discover`,
  the inbound origin check and the remote media re-check apply it.
  `resolve_federation_destination` applies it only when the caller passes it,
  and `CachedServerDiscovery::lookup_addresses_filtered` never does. A new
  outbound caller that fetches a client- or user-chosen URL (preview, redirect,
  pusher, identity server) must not pass it. Test any range check through
  `federation::ip_address_in_allowed_private_range`, which ignores a range
  `config::private_ip_range_is_allowable` refuses.
  Why: the allowance exists so federation can reach Docker or LAN peers
  (ADR-0231). Every caller that shares the discovery network would otherwise
  inherit an SSRF opening that was meant for server-to-server traffic only.
  Source: `src/federation/AGENTS.md`.

- **A URL a client names is fetched only through the URL preview gate
  (`gated_fetch` in `src/homeserver/UrlPreviewService.cpp`).** It resolves and checks every
  hop, redirects and images included, pins the connection to the checked addresses, and follows
  redirects itself. Its use of `allow_cleartext_http` is the second, and last, sanctioned one: the
  server adds no credential to the request, though the user's URL may carry one (CASA exception
  E4, ADR-0895), and the address pin applies to cleartext too. Every failure to
  fetch the target (refused address, unknown name, timeout, size, redirects, HTTP error) answers
  the same `502 M_UNKNOWN`. Answers given before any fetch keep their own status and say nothing
  about the target: `400` for bad parameters, `404` while previews are disabled, `429` from the
  rate limit or admission caps (the full list is in `docs/media-repository.md`).
  Why: a client-named URL is the classic SSRF vector; checking only the first hop, letting the
  HTTP client follow redirects, or resolving twice (DNS rebinding) each reopens it, and distinct
  errors turn the endpoint into an internal-network oracle (ADR-0213).
  Source: `src/homeserver/AGENTS.md`.

- **An upload's `filename` is validated at upload (`400 M_INVALID_PARAM` when
  `media::media_filename_is_valid` refuses it), so what is stored is what the client sent.**
  Why: the spec requires the download to carry the same filename, and a stored name later lands in
  a response header, where a CR or LF would split the response (CWE-113 Improper Neutralization
  of CRLF Sequences in HTTP Headers) (ADR-0211).
  Source: `src/media/AGENTS.md`.

- **Accepted client sockets must be `SOCK_CLOEXEC`** (both the plain-HTTP and TLS accept
  loops use `accept4(..., SOCK_CLOEXEC)`).
  Why: see the general CLOEXEC rule under "Memory safety and resource ownership" above — this
  is the specific, previously-missed instance of it (fixed; see `docs/threat-model.md` and
  `docs/http-transport.md`).
  Source: `src/net/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **Thread pool tasks must not throw — an escaped exception terminates the process. Wrap
  task bodies in `try`/`catch` and log the error.**
  Why: framed as a stability rule, but a process-wide crash triggerable by driving a worker
  task into an uncaught exception is a remotely-triggerable denial-of-service if the task's
  input is attacker-influenced; catching and logging turns a crash into a bounded, visible
  failure.
  Source: `src/net/AGENTS.md`.

- **Default request-body cap is `rt.limits.max_body_bytes` (64 KiB), applied at the top of
  the dispatch function. A new endpoint that accepts a larger body must explicitly opt out.**
  Why: an unbounded request body is a memory-exhaustion DoS vector; a default-deny cap means
  every new endpoint is safe unless someone deliberately widens it (and, per the media
  upload path, replaces the default cap with a different explicit one).
  Source: `src/homeserver/AGENTS.md`.

- **Never call `handle_local_http_request()` with a real, unwrapped client body.** The
  internal pipe-delimited format (`declared_mime|sniffed_mime|scanner_clean|bytes` for
  media) must be built by `ClientServerRuntime.cpp` — never constructed anywhere else — and the
  4th field's `|`-boundary logic depends on the first three fields never containing an
  unescaped `|`.
  Why: this internal format carries fields (`sniffed_mime`, `scanner_clean`) that downstream
  code trusts implicitly. Anything that lets an attacker influence those fields directly
  (e.g. a client-controlled `Content-Type` header containing `|`, spliced in unescaped)
  forges the scanner/MIME verdict the receiving code relies on — a real, fixed
  vulnerability (see `docs/threat-model.md`).
  Source: `src/homeserver/AGENTS.md`, `src/media/AGENTS.md`.

- **Never hold `HomeserverRuntime::mutex` across a blocking network call.** Wrap the call
  in a `homeserver::RuntimeLockRelease` scope (`homeserver/RequestLockScope.hpp`) and keep every
  read and mutation of runtime state outside it.
  Why: that mutex guards client-server request state and narrower inbound-federation
  setup/callback scopes, so a network call held across it turns any remote server into a
  denial-of-service lever — accepting a TCP connection and then never answering is enough
  to halt the whole homeserver for the length of the timeout, and both a `/keys/query`
  naming a user on the attacker's server and any media reference pointing at it reach that
  path without privilege. Copy the signing secret into an owned `core::SecretBuffer`
  before the scope opens and move it into `OutboundCall::secret_key`; the call owns
  the key and signs after the mutex is released (ADR-0086).
  Source: `src/homeserver/AGENTS.md`.

- **A client request that makes this server call another one takes a slot in the
  client-outbound budget first, and runs under a short total deadline.** Take it with
  `homeserver::admit_client_outbound_proxy` (key: `rate_limit_client_key`), answer `429
  M_LIMIT_EXCEEDED` with `retry_after_ms` when it is refused, hold the slot until the call has
  ended, and draw discovery and every request from one `OutboundDeadline`
  (`homeserver/ClientOutboundProxy.hpp`). Remote media is the exception: it runs on
  the media fetch pool under `media_fetch_budget` (ADR-0121). On the main pool the fetch
  runs in `RemoteMediaFetchMode::defer` and is handed to the pool, whose `admitted` run
  takes no ADR-0079 slot; it still checks `security.media.remote_fetch_enabled` and
  `allow_remote` before any discovery.
  Why: releasing the runtime mutex frees the mutex, not the thread; `publicRooms?server=` and a
  remote alias lookup are reachable without authentication, and a peer that
  never answers pinned all 8 request-pool threads (audit HTTP-2, OUT-7; ADR-0079). The caps are
  half of `server.http.request_threads`, never a separate setting. The `/thirdparty/*` lookups
  take the slot too, whenever they will call an appservice, but keep each appservice's own timeout
  rather than one shared deadline (ADR-0181). The space hierarchy takes the slot at the first
  child room it must ask another server for, holds it for the whole walk, and bounds the walk to
  16 remote requests and 3 servers per room. `timestamp_to_event` (authenticated) waits for a
  refused slot, within its own deadline and with the runtime mutex released (ADR-0306), and so
  does a remote invite offer, which queues the invite when no slot comes (ADR-0307); the
  unauthenticated proxies keep the immediate refusal. A waiter counts toward the global cap with
  the calls in flight (`try_reserve_wait`, ADR-0310), so waiting can never hold more than half
  the request pool.
  Source: `src/homeserver/AGENTS.md`.

- **Nothing may put a TLS client socket back into blocking mode after the handshake, and
  no code below the HTTP layer may perform a blocking I/O call on a connection
  descriptor.** Drive `SSL_read`/`SSL_write` through a non-blocking retry loop
  (`WANT_READ`/`WANT_WRITE`) against an explicit deadline instead of a raw blocking call.
  Why: every timeout in the HTTP layer is expressed as `poll()` on the raw descriptor,
  which is only a real timeout if nothing beneath it can block. `poll(POLLIN)` proves TCP
  bytes arrived, never that a complete TLS record did — a blocking `SSL_read` entered on a
  socket holding a partial record can hang in the kernel indefinitely, past every deadline
  the server believes it is enforcing, parking one worker thread for as long as the
  attacker holds the connection open.
  Source: [ADR-0054](adr/0054-tls-sockets-stay-non-blocking-for-the-life-of-the-connection.md).

- **`ERR_clear_error()` stands directly before every `SSL_read_ex`, `SSL_write_ex` and `SSL_accept` whose result goes to
  `SSL_get_error`, inside the retry loop.**
  Why: the error queue belongs to the thread, and `SSL_get_error` reads it first (before OpenSSL 4). A client that
  closed TCP without `close_notify` left an error there, and the next connection on that thread that only had to wait
  was closed as failed (CWE-459; security audit run-1).
  Source: [ADR-0971](adr/0971-every-openssl-call-on-a-connection-starts-with-an-empty-error-queue.md).

- **No thread of any pool may wait for a client to read its response.** Give a response to `respond` in `HttpServer.cpp`
  and do not touch the connection afterwards. A write to a client uses `write_some`, which never waits, and what is left
  goes to `HttpConnectionDispatcher::Impl::park_unread_response`. What waits there is counted in `ParkedResponseBudget`.
  Why: a few clients that asked for large responses and read nothing held all request threads, or the long-poll or media
  threads, for minutes (CWE-400; security audit run-1).
  Source: `src/homeserver/AGENTS.md`;
  [ADR-0970](adr/0970-a-response-its-client-does-not-read-waits-without-a-thread-within-a-budget.md).

- **No worker thread may wait on a connection with nothing to read.** Waiting for a first
  byte or the next keep-alive request is the connection dispatcher's job
  (`homeserver::HttpConnectionDispatcher` over `net::ConnectionParker`); a request round
  that has written its response hands the connection back rather than waiting on it. A
  connection is dispatched only when readable, at most one per worker and at most
  `max(1, request_threads / 4)` per client address (trusted proxies exempt), and it is owned
  by exactly one of the dispatcher, one pool task, one sync-pool task or one
media-fetch-pool task.
  Why: a worker tied to its connection through idle and partial-read phases let one client
  hold the whole pool with eight sockets — kept alive with one request every idle − 1
  seconds, trickled bodies, or connects that never send a byte (audit HTTP-1, ADR-0077).
  Source: `src/net/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **Request bodies are read under a minimum rate, and a large upload only after its head
  authenticates.** After a 10 s grace the body must have delivered 16 KiB/s × (elapsed −
  10 s) or the round ends with 408; the media upload routes read beyond the 1 MiB transport
  cap only once `media_upload_authentication_refusal` has accepted the access token, and
  otherwise answer 401 from the head and close. A new route that accepts a large body gets
  the same pre-body authentication.
  Why: a whole-body deadline with a 5 s inter-byte gap let one byte every 4.9 s hold a worker
  for most of an hour on an unauthenticated 50 MiB upload (audit HTTP-1, HTTP-6; ADR-0077).
  Source: `src/homeserver/AGENTS.md`, `src/http/AGENTS.md`.

- **A sync token never moves server-wide state.** A `/sync` `since` or sliding sync `pos` ahead of the
  server's streams is treated as foreign, and only `allocate_sync_stream_id` raises the sync stream counter,
  refusing to pass `INT64_MAX` (ADR-0315).
  Why: any user could raise the counter to 2^64-1 with one request. It wrapped, and other users' to-device
  messages were deleted undelivered (CWE-190; security audit run-2).
  Source: `src/sync/AGENTS.md`.
- **A token that lets the server delete or skip rows carries the stream token epoch, and one from another epoch
  acknowledges nothing.** `/sync` tokens, sliding sync `pos` and the `to_device` extension's `since` carry the
  database's epoch; a token whose epoch is not the store's, or that has none, is served as an initial sync,
  answered `M_UNKNOWN_POS`, or ignored (ADR-0592). `merovingian-server --after-restore` replaces the epoch.
  Why: after a database restore, a client offline until the counter passed its token presented a position the
  server issued again, and the to-device rows (room keys) numbered at or below it were deleted undelivered
  (issue 550).
  Source: `src/sync/AGENTS.md`.
- **Rows a user can add, and that requests scan under the runtime lock, are capped per user.**
  A new global account-data type past `server.client_api.max_global_account_data_per_user` is
  refused with `400 M_TOO_LARGE`; an update to a type the user holds is always allowed. Room
  account data is written only for a room the user holds a membership in, and a new type past
  `server.client_api.max_room_account_data_per_room` in that room is refused the same way. The
  `m.tag` and `m.fully_read` rows the tags and read-marker APIs write count towards that cap but
  are never refused by it, so tagging and read markers keep working at the cap (ADR-0197).
  Caps refuse, never evict (ADR-0118).
  `POST /createRoom` stops at `server.client_api.max_create_room_invites` and
  `max_create_room_initial_state` entries the same way, before the room is made (ADR-0316).
  Every account-data row, the server's own `m.tag` included, is also refused past
  `database::max_account_data_row_bytes` (256 KiB), and a room holds at most 100 tags of 1 KiB each (ADR-0339).
  A to-device message is refused past `max_to_device_message_bytes`, a recipient's queue is shared out per sender (a sender never evicts another's rows for its own share, ADR-0674) past
  `max_to_device_bytes_per_user_device`, and one `PUT /sendToDevice` names at most 1,000 local devices
  (ADR-0335, ADR-0336) and 256 remote servers that share no room with the sender (ADR-0924). An ID a client chooses is
  at most 255 bytes before it is stored (ADR-0914), and one user's account data and key backups each have a total in
  bytes (ADR-0931). A one-time or fallback key is a string of at most 256 bytes or a key object of at most 4 KiB
  (400 `M_BAD_JSON`), and `device_keys`, a cross-signing key or a signed key is at most 16 KiB (ADR-0338).
  The `eventType` and `txnId` of `/send`, `/redact` and `/sendToDevice` are at most 255 bytes (400 `M_INVALID_PARAM`),
  and the to-device transaction records they leave are deleted after 7 days (ADR-0381).
  Every path that queues to-device messages for local devices charges their number to the sender in
  `ToDeviceDeliveryBudget`, a remote server as a whole, and refuses with a 429 before it stores any (ADR-0961).
  Why: account-data reads scan every row under the lock, so one user adding types without bound
  slowed every request that reads them (CWE-770; security audit run-1, ADR-0173). Room rows
  multiply by rooms, so they need both bounds (conformance audit R10, ADR-0197).
  Source: `src/homeserver/AGENTS.md`.

- **The outbound client refuses a header name that is not an RFC 9110 token, or a value with a
  control character other than HTAB, before any network I/O (`OutboundError::invalid_header`).**
  Why: header values carry client-supplied data, and libcurl writes header lines verbatim, so
  CR/LF added header lines (CWE-113; ADR-0180).
  Source: `src/http/AGENTS.md`.

- **A new per-client limit uses `http::client_address_key` and says which address it keys on.**
  The per-IP connection cap (ADR-0072), the per-client worker share (ADR-0077) and the rate limiter share that key;
  the first two use the TCP peer and exempt `server.trusted_proxies`.
  Why: limits that key on different addresses (or group IPv6 differently) can be bypassed by whichever one is
  looser (CWE-770 Allocation of Resources Without Limits or Throttling).
  Source: `src/http/AGENTS.md`.

## Database

- **Never interpolate values into SQL strings — always use prepared statements with bound
  parameters.**
  Why: string-interpolated SQL is the textbook SQL injection vector; bound parameters are
  parsed by the database driver as data, never as executable SQL syntax, closing the
  class entirely rather than relying on escaping discipline. `PreparedStatement.hpp` enforces this
  mechanically.
  Source: `src/database/AGENTS.md`.

- **Never log raw query parameters that may contain tokens, passwords, or PII.**
  Why: the same secret-in-logs concern as everywhere else in this document, applied
  specifically to the database layer, where bound parameters routinely carry exactly this
  kind of sensitive value.
  Source: `src/database/AGENTS.md`.

- **Schema changes go in `migrations/`, not ad-hoc `ALTER TABLE` calls in application code.**
  Why: untracked schema changes can leave different deployments running different, unaudited
  schemas — including ones that never received a security-relevant column addition/removal
  that a migration would have applied consistently everywhere.
  Source: `src/database/AGENTS.md`.

- **Every write to a `BLOB` column sets `BoundValue::binary`; reads decode every `bytea`
  result column generically.**
  Why: on PostgreSQL a text-bound binary value truncates at a NUL or is rejected as
  non-UTF-8, and an undecoded `bytea` read returns its hex text. Either breaks
  `server_signing_keys.secret_key`, after which the server cannot load its own signing
  key (0.12.14 audit, DB-1).
  Source: `src/database/AGENTS.md`.

- **Nothing in the process opens a SQLite database file except SQLite: check it by name
  (`fstatat` with `AT_SYMLINK_NOFOLLOW`) or read it through SQLite's own handle
  (`SQLITE_FCNTL_FILE_POINTER`).**
  Why: closing any descriptor of a file releases every POSIX lock the process holds on it.
  A check that opened and closed the database released another connection's write lock, so
  another process took the live transaction's journal for a hot one and could roll it back
  (PR #509 CI, ADR-0157).
  Source: `src/database/AGENTS.md`.

- **A read on a read-only SQLite connection prepares through `prepare` and steps through
  `first_step`, never a bare `sqlite3_prepare_v2` or first `sqlite3_step`.**
  Why: a writer committing between SQLite's two hot-journal checks makes a read-only
  connection fail with `SQLITE_READONLY_ROLLBACK`, skipping the busy handler. Those helpers
  retry it for up to 2 s; without them the federation worker's room reload failed on OpenBSD
  and the room fell back to main (ADR-0159).
  Source: `src/database/AGENTS.md`.

- **A read that combines several tables into one picture of a room runs in one read
  transaction** (`SqliteReadTransaction`; `REPEATABLE READ READ ONLY` on PostgreSQL).
  Why: the worker's room reload read each table separately, so a commit between two reads
  gave it state (an ACL, a membership) naming an event its snapshot did not hold, a room
  main never committed (ADR-0161).
  Source: `src/database/AGENTS.md`.

- **Higher-level modules receive a `PersistentStore&` and must not downcast to a
  backend-specific type.**
  Why: downcasting to a specific backend (SQLite vs. PostgreSQL) breaks the abstraction that
  keeps backend-specific unsafe operations (e.g. a backend-specific raw-SQL escape hatch)
  from being reachable by unrelated modules that have no business using them.
  Source: `src/database/AGENTS.md`.

- **Migrations run exactly once, in ascending numeric order, and must never be modified
  after being applied to any environment — write a new migration instead. Never drop a
  column or table without explicit user approval. Always provide a `DEFAULT` when adding a
  `NOT NULL` column to an existing table.**
  Why: modifying an already-applied migration desynchronizes schema state across
  deployments that applied the old vs. new version — a correctness bug that can manifest as
  security-relevant state (e.g. a column meant to have been dropped silently isn't, in some
  environments). A `NOT NULL` column with no default fails the migration outright on
  existing rows, and dropping data is irreversible.
  Source: `migrations/AGENTS.md`.

- **Every table a migration creates is classified for the federation worker in the commit that adds it:
  in `federation_worker_table_allowlist`, in the set of tables the worker never reads in
  `tests/unit/test_worker_table_load_profile.cpp`, or as ungated infrastructure.**
  Why: `test_worker_table_load_profile.cpp` parses every `CREATE TABLE` in `migrations/*.sql` and fails on an
  unclassified or stale name, so the `federation_worker` load profile never silently covers a table nobody decided it
  may hold.
  Source: `migrations/AGENTS.md`.

- **The whole schema is one v1 migration, frozen from 1.0.0; a ledger naming a migration
  this build does not have is refused before anything is migrated or read, and every DDL
  path on PostgreSQL, the fresh-database bootstrap included, runs as
  `database.migration_role` when one is configured.**
  Why: a version number alone cannot tell this build's schema from another's (every
  pre-1.0 build wrote a v1 row too), so a database whose ledger is not this build's is
  refused rather than read through queries written for different tables. A bootstrap run
  as the login role would execute DDL with the widest privileges in the deployment and
  leave the migration role owning nothing, so the next migration could not `ALTER` the
  tables it must change.
  Source: [ADR-0224](adr/0224-pre-1-0-migrations-collapse-into-one-frozen-v1-schema.md);
  `src/database/AGENTS.md`, `migrations/AGENTS.md`.

- **Revocation is one-way: no function in the database layer may clear a `revoked`
  flag.** A requirement of the shape "revoke every token except this one" must be
  expressed as a narrower revoke (e.g. `revoke_tokens_for_user_except_device`), never
  as a broad revoke followed by a restore.
  Why: a restore primitive that exists to undo a revoke is indistinguishable, at the
  call site, from one that undoes an *intentional* one — a revoke-then-restore-the-
  caller's-device sequence used by password change once un-revoked every token ever
  revoked for that device, including ones revoked days earlier by an unrelated logout
  or admin action, handing an attacker's already-revoked token back at the exact
  moment (a password change after a compromise) the user is trying to invalidate it.
  Making the unsafe sequence unrepresentable, rather than merely unused, is what closes
  the class rather than the one instance.
  Source: [ADR-0052](adr/0052-revocation-of-credentials-is-one-way.md); `src/auth/AGENTS.md`.

- **A revocation made of several commits must stay retryable: perform the step a repeat reports
  as "already done" last, and mark in-memory sessions revoked only after the durable writes
  succeed.** Device deletion revokes tokens, verifies the store, marks sessions, answers 404 if
  there was no row, then deletes the row.
  Why: deleting the row first made the 404 the retry gate, so a failed token revocation could
  never be repeated and the token stayed live while a bulk delete reported success.
  Source: [ADR-0407](adr/0407-delete-the-device-row-after-its-tokens-are-revoked.md);
  `src/auth/AGENTS.md`.

- **Never retain committed statements in production; in-memory mirrors of append-only tables
  are bounded windows.** Statement capture is opt-in, bounded and off by default;
  `PersistentStore::audit_log` keeps only the newest 1 024 rows.
  Why: a committed statement's parameters include password and token hashes, so retaining
  every one keeps those hashes resident for the life of the process and grows memory with
  every write (CWE-316, CWE-770); an unbounded mirror of an append-only table lets any write
  path become a memory-exhaustion path.
  Source: `src/database/AGENTS.md`.

## Media

- **A moderation decision is never stored only with data that expires.** An administrator's decision on a remote file is a
  `remote_media` policy rule, and every path that serves or stores remote media asks for it. The rule names the server by
  `canonical_media_server_name`, which gives one name to every spelling that leads to the same server (ADR-0982).
  Why: a removed file was fetched and served again when its cached copy expired (CWE-672; security audit run-1). ADR-0974.
  Source: `src/media/AGENTS.md`.

- **MIME type is allow-listed** (`allowed_mime_types`) and **unknown types are quarantined
  by default** (`quarantine_unknown_mime = true`), not served directly.
  Why: default-allow on MIME type would let an attacker upload and later have served
  arbitrary content types (e.g. executable/script content) without any human review step;
  quarantining unknowns is a fail-safe default that limits the stored-content attack
  surface.
  Source: `src/media/AGENTS.md`.

- **Declared and sniffed MIME type must be derived independently — the client's
  `Content-Type` header must not be copied into both fields.**
  Why: the entire purpose of the declared-vs-sniffed mismatch check is catching an attacker
  who declares a benign, allow-listed type (e.g. `image/png`) while uploading actually
  dangerous content (e.g. HTML with an embedded `<script>`). If both fields are populated
  from the same untrusted header, the mismatch check compares a value to itself and can
  never fire — a real, fixed vulnerability (see `docs/threat-model.md`,
  `docs/media-repository.md`).
  Source: `src/media/AGENTS.md`.

- **The thumbnail worker runs as a separate, sandboxed process. Do not load image-decoding
  libraries in the main server process.**
  Why: image decoders (libpng, libjpeg-turbo, etc.) are a historically common source of
  memory-corruption vulnerabilities because they parse complex, attacker-controlled binary
  formats. Isolating decoding in a sandboxed worker with reduced privileges (seccomp,
  `setrlimit`, no filesystem/network access beyond stdio pipes) means a decoder exploit is
  contained to a throwaway process instead of the main server.
  Source: `src/media/AGENTS.md`, `docs/threat-model.md`.

- **The thumbnail worker's path, arguments and environment never come from a request, a remote server or a stored
  row.**
  Why: they reach `execve` unchecked, so a value a client could influence would choose the program the server runs.
  The path is a build-time constant, and a request reaches the worker only as a frame on stdin (ADR-0993).
  Source: `src/media/AGENTS.md`.

- **A federation media `multipart/mixed` boundary longer than 70 characters is refused, and
  delimiters are found with a linear scan.**
  Why: a remote server chooses the boundary and the body, and the parse runs under the runtime
  lock. Comparing the boundary at every offset made a long, repetitive boundary cost
  O(body × boundary) (CWE-407; security audit run-1, ADR-0176). RFC 2046 §5.1.1 limits a
  boundary to 70 characters.
  Source: `src/homeserver/AGENTS.md`.

- **The localpart `remote-media` is the server's own (`auth::localpart_is_reserved`), and remote
  media is told apart by `LocalMediaRecord::from_remote_fetch`, never by its owner string.**
  Why: a local account with that name imitated the remote media owner and escaped local quotas
  (ADR-0178).
  Source: `src/media/AGENTS.md`.

- **A file name reaches `Content-Disposition` only through `media::media_content_disposition`,
  which leaves out a name `media::media_filename_is_valid` refuses and encodes the rest.**
  Why: the name comes from a client (or a remote server) and is written into a response
  header; a CR or LF in it would split the response (CWE-113 Improper Neutralization of CRLF
  Sequences in HTTP Headers) (ADR-0211).
  Source: `src/media/AGENTS.md`.

- **A download that waits for a pending upload is admitted before it waits: at most
  `media_fetch_threads - 1` waits at once (none with a single worker) (half for one requester),
  and an ADR-0079 slot when it waits on a request thread; otherwise it answers
  `504 M_NOT_YET_UPLOADED` at once.**
  Why: a wait holds a worker for up to 20 s, and a client can create pending IDs freely; uncapped
  waits fill the media fetch pool and starve remote fetches, or hold main-pool workers with no
  admission (CWE-770 Allocation of Resources Without Limits or Throttling) (ADR-0212).
  Source: `src/homeserver/AGENTS.md`.

## Platform hardening

- **Check a sequence of irreversible restrictions in full before its first step.**
  OpenBSD `unveil(2)` calls are planned by `openbsd_unveil_rules()`, and none is made unless
  every path, or the directory it would be created in, exists.
  Why: the first `unveil` hides the rest of the filesystem and cannot be undone, so a call
  that failed partway left the federation worker running unable to see its own database
  (PR #510 OpenBSD CI, ADR-0162).
  Source: `src/platform/AGENTS.md`.

- **Nothing read at run time turns the runtime hardening plan off; only a test executable can
  leave its own process unhardened.** No environment variable, config key or argument skips the
  hardening plan or the seccomp filter in a shipped executable. The test executables call
  `homeserver::test_only_leave_process_unhardened()` from `tests/support/UnhardenedTestProcess.cpp`;
  nothing under `src/` calls it, and `merovingian-server` refuses to start if it is on.
  Why: the server used to honour `MEROVINGIAN_TEST_DISABLE_HARDENING`, a test-only environment variable,
  so anyone who could set the service's environment could run it unsandboxed (CASA 6.2.1, gap G6,
  ADR-0884).
  Source: `src/platform/AGENTS.md`.

- **Hardening is applied at startup, before any network socket is opened.**
  Why: this ordering closes the window during which the server would otherwise be reachable
  without seccomp/ASLR/other OS-level protections active — hardening that gets applied after
  the first socket opens is hardening that has a gap.
  Source: `src/platform/AGENTS.md`.

- **`hardening_self_check` must pass before serving requests — it aborts the process if a
  required control (seccomp, ASLR, stack canaries) is not verifiably active.**
  Why: a fail-open self-check (log a warning and continue) would mean a hardening
  regression silently ships to production; aborting is what makes "required" actually mean
  required.
  Source: `src/platform/AGENTS.md`.

- **The ELF probe reads the running image with `dl_iterate_phdr` and opens no file.**
  Why: the final self-check runs inside Capsicum, where a path cannot be opened, and OpenBSD
  has no path to the executable at all (ADR-0378).
  Source: `src/platform/AGENTS.md`.

- **Do not clear NetBSD's seccomp self-check until its thumbnail decoder is confined.**
  Why: the check is what stops a NetBSD server starting, and NetBSD has no pledge or Capsicum,
  so clearing it would decode untrusted images with the server's whole syscall surface and its
  read access to the master key and TLS keys (ADR-0378).
  Source: `src/platform/AGENTS.md`.

- **If a new syscall needs to be allowed by seccomp, add it to the allow-list — do not
  disable seccomp as a workaround.**
  Why: disabling the sandbox to unblock a syscall reopens the entire kernel attack surface
  seccomp was closing, for the sake of one syscall that could instead be added narrowly.
  Source: `src/platform/AGENTS.md`.

- **Sandbox profiles are named for the threat they contain, not for the kind of process
  that installs them. A new isolated child process gets its own profile unless its
  syscall needs are genuinely identical to an existing one.**
  Why: a profile named after a role (e.g. "worker") invites the next similar-sounding
  process to reuse it by analogy rather than by actually matching syscall needs. That is
  exactly how the thumbnail decoder — whose entire job is a pure function from bytes on
  stdin to bytes on stdout — ended up confined by the general server allowlist (sockets,
  `openat`, `execve`, `clone` all permitted) on Linux while the equivalent BSD sandboxes
  granted none of that. "It is also a worker" is not a reason to share `k_worker_*`.
  Source: [ADR-0053](adr/0053-the-thumbnail-decoder-gets-its-own-syscall-profile.md).

- **File paths from config must be validated before use — never pass a user-supplied path
  to `open()`/`stat()` without validation.**
  Why: an unvalidated, attacker- or operator-influenced path is a path-traversal vector
  (`../../etc/shadow`-style) and, combined with a check-then-use gap, a TOCTOU vulnerability.
  Source: `src/platform/AGENTS.md`.

- **`elf_probe` binary-hardening failures (missing PIE/RELRO/NX/canaries) are logged at
  `WARN`, not suppressed, even though they don't abort.**
  Why: unlike the runtime self-check, these are build/link-time properties that can't be
  fixed by aborting a running process — but silently swallowing the warning would let a
  hardening regression in the build pipeline go unnoticed indefinitely.
  Source: `src/platform/AGENTS.md`.

- **A documented command never leaves a secret file readable by others, not even for a moment.** Create the file with
  its final mode and owner first (`install -m 0400 ... /dev/null FILE`, or `umask 077`), and then write the secret.
  `secret-file-recipes-tooling` runs every shell block of `README.md` and `docs/` that writes one (ADR-0972).
  Why: the server checks the mode only when it starts. The manual's PostgreSQL recipe set it after the write, and a
  local user who had opened the file by then could read the password (CWE-276; security audit run-1).
  Source: `docs/adr/0972-a-documented-recipe-never-leaves-a-secret-file-readable-by-others-and-a-test-runs-each-one.md`.

- **Every secret file is read through `platform::read_secure_secret_file` or `read_secure_secret_line`, with the
  configuration key that names it, and that reader logs each load by name and path, never content.** The reader opens
  with `O_NOFOLLOW` and requires, on the opened descriptor, a regular file owned by the effective UID with mode `0400`
  and a size bound, then reads into a locked `SecretBuffer`. An application-service registration file is a secret
  file. A new secret file is also checked by `validate_existing_secret_files` and listed in the user manual's access
  policy.
  Why: a registration file holding `as_token` and `hs_token` was read with `std::ifstream` and no checks, so a
  world-readable or symlinked one was used (CASA 6.7.1, gap G7). One reader means one set of checks and one log line
  per read, which is the record of secret access CASA asks for (ADR-0888).
  Source: `src/platform/AGENTS.md`, `src/appservice/AGENTS.md`.

- **The federation worker's Landlock ruleset opt-out (`allow_without_landlock`) covers only
  "this kernel has no Landlock" — never "Landlock is present but broken".** A ruleset-create,
  add-rule, or `landlock_restrict_self` failure on a kernel that does support Landlock is
  always fatal, regardless of the opt-out.
  Why: an opt-out scoped to genuine kernel unavailability lets old-kernel deployments keep
  running without silently widening to cover a different failure mode (a broken ruleset,
  which would mean the sandbox never applied even though the operator believed only the
  "old kernel" case was being accepted). This mirrors the fail-closed seccomp policy in
  ADR-0041.
  Source: `src/platform/AGENTS.md`, `src/federation_worker/AGENTS.md`,
  [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md).

- **Landlock path rules for the federation worker must come from
  `build_worker_landlock_rules()`, as documented, best-effort fixed system paths — never a hard-coded
  secret file path, and never a rule derived from the database keys.**
  Why: the ruleset names generic OS-integration paths only; the worker opens no database, so no database
  directory is granted even to a configuration that still names one (ADR-0733, ADR-0736). It must *never* name
  the master key file, the database URI file, or TLS private keys. A second, drifting
  hard-coded list is exactly the kind of duplication that silently diverges from the first.
  Source: `src/platform/AGENTS.md`,
  [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md).

- **No thread may exist before a process's Landlock ruleset and seccomp filter are installed;
  every seccomp filter is installed with `SECCOMP_FILTER_FLAG_TSYNC`.** The logger starts no
  thread until `SingleLog::start_writers()` is called (it writes synchronously until then),
  and an executable that hardens itself calls that only after hardening. `TSYNC` failure is
  fatal; never fall back to a per-thread install. The hardening self-check reads
  `/proc/self/task/<tid>/status` for every task, not `/proc/self/status`.
  Why: seccomp and Landlock attach to the calling thread only. Landlock has no thread-sync
  flag on older kernels, so ordering is the only thing that confines a thread against it.
  The logger's constructor once started two threads before the federation worker was
  sandboxed, and a compromised worker thread could aim a signal handler at one of them and
  run unconfined with `execve`, `open` and `connect` available.
  Source: `src/platform/AGENTS.md`, `src/observability/AGENTS.md`,
  [ADR-0082](adr/0082-no-thread-may-start-before-process-hardening-seccomp-is-installed-with-tsync.md).

- **Every executable's `main()` calls `platform::ignore_sigpipe()` first, before any thread
  starts, and exits non-zero if it fails.**
  Why: OpenSSL's socket BIO writes with plain `write()` and no `MSG_NOSIGNAL`. With the
  default SIGPIPE disposition, one TLS client that completes the handshake and resets the
  connection kills the whole server on the error response it writes back.
  Source: `src/platform/AGENTS.md`.

## Sync

- **Use `StreamToken.hpp` — never parse or construct sync tokens manually.**
  Why: a sync token is opaque, client-supplied input on every subsequent request; a
  hand-rolled parser is much more likely to mishandle a malformed or adversarial token than
  the single, reviewed implementation, and inconsistent construction risks producing a token
  that either desyncs the client or leaks stream-position information it shouldn't.
  Source: `src/sync/AGENTS.md`.

- **Every client read path that returns room events or room state goes through
  `sync::HistoryVisibility` (events) and `sync::room_read_access_for` (state), and nothing
  else decides what a user may see.**
  Why: the spec judges visibility from the state at each event, and a path that re-derives a
  rule, or checks only "is a member", discloses history the room's owner restricted and lets a
  banned or departed user read on (audit CSAZ-2, CSAZ-3). The filter fails closed: no recorded
  state at an event means not visible, never a fallback to current state. Rule 3 (`shared`)
  orders the user's join and the event by depth, never by stream ordering (ADR-0308); because
  depth is chosen by the event's creator (a join's by the resident), a former member is never
  shown an event that descends from their leave (`may_descend_from_departure`, ADR-0311). An outlier with no
  state group was fetched as history and its stream ordering is only the fetch time, so it is denied, the user's
  own membership outlier excepted (ADR-0415). A `/members?at=` whose anchor event the user may not see is 403,
  and the members are never judged one by one (ADR-0414).
  Source: `src/sync/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **A sliding-sync sort key is computed once per room before the sort, never inside the
  comparator, and the shape of a request's lists is capped (32 lists, 3 sort keys and 64
  `bump_event_types` per list; 400 `M_INVALID_PARAM` beyond).**
  Why: the sort runs while the runtime lock is held. Until 0.12.31 `by_recency` and `by_name`
  rescanned the event store on every comparison, with nothing bounding the lists, so one
  authenticated request could stall the whole server (CWE-407 Inefficient Algorithmic
  Complexity; security audit run-1, ADR-0172).
  Source: `src/sync/AGENTS.md`.

- **A client-named room list is capped and de-duplicated, and its rooms are classified
  through `sync::room_access_index`, built once per request, not `room_access_for` per room.**
  The room-scoped extensions' (receipts, typing, sticky_events) `rooms` arrays share the `room_subscriptions` cap and
  their `lists` arrays the `lists` cap, and each serves only `joined_extension_scope_rooms`: a room named in `rooms`
  without a subscription is not reached.
  Why: `room_access_for` scans every membership row in the store, and this runs under the
  runtime lock. Uncapped arrays let one request repeat that scan thousands of times (CWE-407;
  security audit run-1, ADR-0174). A name is a claim, not an entitlement (CSAZ-1, ADR-0861).
  Source: `src/sync/AGENTS.md`.

- **A client's search term is matched with `core::FoldedSubstringMatcher`, never `std::search`, `find` or
  `string_view::find`, and a term over `core::max_search_term_bytes` (1024) is refused `400 M_TOO_LARGE`, not
  truncated. A list a client sends and a request judges per event (`keys`, `rooms`, `senders`, `types`) is prepared
  once per request (`sync::PreparedRoomEventFilter`, a key bit mask), and a whole-table walk happens once per
  request, never per match or per matching row.**
  Why: the standard-library searches are O(text x term) in the worst case, and the text (a 64 KiB body, name or
  topic, or a display name) and the term are both chosen by one caller, with the runtime lock held; a list scanned
  per event multiplies its length by the events scanned (CWE-407; security audit run-2 F-28..F-31, F-34, F-50,
  ADR-0330, ADR-0332, ADR-0333, ADR-0334).
  Source: `src/core/AGENTS.md`, `src/homeserver/AGENTS.md`, `src/sync/AGENTS.md`.

- **A resident plans the answer to a `send_join` before it stores the join, refuses 503 with nothing stored when the
  answer would not fit, and reads the state for a `make_join` by key.** `plan_send_join_answer` names the answer's
  events by ID and size and `send_join_answer_fits` checks them against `join_response_max_size` and the worker frame
  (events at twice their size); only an accepted join has its events copied out. `omit_members` is the exact value `true`
  on a `send_join`. The template provider and `decide_restricted_join` use `find_current_state_event_id`,
  `for_each_room_state_row` and `EventTable::find_in_room`, never a pass over `store.state` or `store.events`. An IPC
  response over the frame cap is replaced by an `ipc_error` reply, never left to its requester's timeout.
  Why: a join committed and sent on whose answer is then dropped is lost to its sender, and an answer of attacker-chosen
  size pinned relay and request threads for 60 to 130 s; a scan of every room's state under the runtime lock follows the
  size of the server, not the request (CWE-400, CWE-407; security audit run-2 F-19, F-23, ADR-0366, ADR-0367, ADR-0368).
  Source: `src/homeserver/AGENTS.md`, `src/federation/AGENTS.md`, `src/ipc/AGENTS.md`.

- **A `send_join` never plans the room's whole answer per request.** The acceptor uses `plan_send_join_answer_cached`:
  a room-wide base cached per room until `database::room_state_revision` moves, and only what the request changes. A
  writer of a current state row moves the revision after it writes the row to memory (ADR-0697).
  Why: a resend or a join refused for size cost a walk of the room under the runtime lock, at a rate a remote server
  chooses (CWE-407; release-gate audit, ADR-0624). Source: `src/homeserver/AGENTS.md`.

- **Failing outbound destinations share a bounded part of the dispatch queue, and a client's federated membership
  exchange holds a client-outbound slot.** Neither limit is per peer alone: a per-peer bound does not bound the number of
  peers, and a released mutex still holds a request thread.
  Why: sixteen dead peers filled the shared queue, and joins through slow servers pinned the pool (CWE-400; release-gate
  audit, ADR-0621, ADR-0622). Source: `src/federation/AGENTS.md`, `src/homeserver/AGENTS.md`.

- **A remote server's event rate must not set how many whole-room reloads a worker does.** `room_sync` goes through
  `RoomReloadCoalescer` (CWE-400; release-gate audit, ADR-0623). Source: `src/federation_worker/AGENTS.md`.

- **A resent `send_join` is answered again from current state, and the join is never stored or sent on a second time.**
  A join already stored is answered by `resent_send_join_state`, never from the state at its `prev_events`; a stored
  `rejected` join is refused 403 again.
  Why: the `prev_events` date from `make_join` and may predate a ban, and storing or sending a join twice would
  duplicate an event in the room (ADR-0372, refining ADR-0366).
  Source: `src/homeserver/AGENTS.md`.

## Push notifications

- **A pusher may name only a gateway host the operator lists.** `server.push.allowed_gateway_hosts`
  (default `matrix.org`) is compared by `push::push_gateway_host_is_allowed` alone: exact, case-folded
  host names, port ignored, never a wildcard or suffix. `POST /pushers/set` refuses any other host and
  delivery checks again before batch admission, before the circuit breaker and in
  `PushGatewayClient::notify` before any lookup. An entry is a host name, never an address. The list is in addition to the SSRF gate,
  never instead of it.
  Why: the Push Gateway API gives a gateway no way to show that it wants this server's notifications,
  so without the list any user could make the server send traffic to any public host (CASA 7.1.2,
  CWE-918 in its non-private form, ADR-0889). A suffix match would admit hosts below a listed domain
  that someone else controls.
  Source: `src/push/AGENTS.md`.
- **Glob matching for push rules is linear and never uses `std::regex`.** A pattern without
  wildcards is compared exactly; whole-value matching backtracks only to the last `*`;
  `content.body` matching is one pass over the body.
  Why: rules are evaluated for every local recipient of every event, under the runtime lock, on
  values the sender controls. The old matchers allocated per character and were quadratic in
  the body (CWE-407). `std::regex` backtracks and can take exponential time on patterns with
  several stars (CWE-1333). A randomised test pins the answers to the old implementation
  (ADR-0175).
  Source: `src/push/AGENTS.md`.
- **A user's push rules are bounded on write and re-validated on read.** At most
  `server.client_api.max_push_rules_per_user` user-defined rules, each with bounded ID, pattern and
  string lengths, condition and action counts and canonical size; the stored `m.push_rules` content
  is read through the same validator, and clients cannot set it through the account-data API (405).
  Why: a client's rules are evaluated under the runtime lock for every event it receives and every
  unread event a `/sync` counts, so their size is work the client would otherwise choose (CWE-400,
  ADR-0204).
  Source: `src/push/AGENTS.md`.
- **Unread counts, the push badge included, count only events the user may see, from their current
  join.** Every counted event passes `sync::HistoryVisibility::can_see` (`unread.visible()`,
  `classifier.visible()`); the join boundary alone does not exclude a backfilled pre-join event,
  which is ordered after the join; nor does a non-state event from a sender the user has ignored
  (`m.ignored_user_list`, resolved once by the classifier). Why: the user's rules decide what counts,
  so a keyword rule counted over history they may not see would disclose whether it contains a word
  (CWE-203, ADR-0205), and an ignored sender must not raise an indicator for an event the client is
  never sent.
  Source: `src/sync/AGENTS.md`.
- **Failed push notifications are retried only from the bounded queue, on the retry job.** Never
  sleep in a delivery task, never hold `runtime.mutex` across `notify`, and drop past the queue's
  bounds rather than block. The one retry thread starts no attempt past a time budget, takes retries
  one recipient at a time in turn, and sends with a shorter timeout, putting back what it did not
  reach. A recipient batch holds its slot for a deadline, not for pushers times the timeout, and
  requests in flight per gateway host and address are capped; an answer slower than half the timeout
  counts against the host's circuit. Why: a failing or slow gateway must not hold delivery slots,
  threads or unbounded memory (CWE-400, ADR-0206, ADR-0409, ADR-0410).
  Source: `src/push/AGENTS.md`.
- **What waits for shared push capacity is shared by sender.** A batch that finds no delivery slot goes to
  `PushWaitingLine`, never to a drop, and a full line or retry queue takes a place from the sender with the most in it.
  A new place where notifications wait needs the sender (`sent_by`) too. What a client may store in a pusher has a limit
  (`PusherLimits.hpp`), because each waiting delivery holds a copy. Why: one message makes a delivery for each
  member of a room, so a limit for each recipient does not stop one sender (CWE-770, ADR-0978).
  Source: `src/push/AGENTS.md`.
- **A deactivated account keeps no pusher and is never delivered to.** Deactivation deletes its
  pushers and queued retries, and delivery and the retry check refuse the recipient. Why: nobody can
  sign in to remove a pusher a compromised session registered, and it would keep receiving the
  account's room messages (CWE-200, ADR-0411).
  Source: `src/push/AGENTS.md`.
- **An email pusher mails only an email 3PID the account holds, re-checked before every send.**
  Registration refuses any other `pushkey`; the email job deletes a pusher whose address has left
  the account and never mails a deactivated one. Why: otherwise any account can make the server
  send mail to an arbitrary address, an open relay with this server's reputation (CWE-441,
  ADR-0219).
  Source: `src/push/AGENTS.md`, `src/homeserver/AGENTS.md`.
- **An email address or server name that fails its check is refused, never escaped or repaired,
  before it reaches libcurl or a header.** Why: a CR, LF, NUL or `>` in an address is SMTP command
  or header injection, and a repaired address may belong to someone else (CWE-93, CWE-147).
  Source: `src/email/AGENTS.md`.
- **SMTP requires TLS (`CURLUSESSL_ALL`, verification on, TLS 1.3 minimum pinned by
  `CURL_SSLVERSION_TLSv1_3`, ADR-0880) except to a loopback IP literal with
  `require_tls=false`, and credentials are never sent without it.** Why:
  opportunistic STARTTLS can be stripped by anyone on the path, exposing the recipient and the
  password (CWE-319, ADR-0220).
  Source: `src/email/AGENTS.md`.
- **A notification email carries the unread count and server name only.** Why: room, sender and
  message content would be copied into mail infrastructure this server cannot delete from
  (CWE-359, ADR-0219).
  Source: `src/email/AGENTS.md`.

## Delayed events

- **A delayed event is authorised, and its account re-checked, when it is sent, never trusted from when it was
  scheduled.** The job and the `send` action apply the account gate (deactivated, locked, suspended), the per-user rate
  limit and the room authorisation of the ordinary send path at the moment of sending.
  Why: the user may have left the room, lost power, been suspended or deactivated since the event was scheduled, and a
  stored decision would let them act after losing the right to (CWE-285).
  Source: `src/homeserver/AGENTS.md`; ADR-0825.

- **A delay ID is an identifier, never a credential, and an unknown ID and another user's ID get an identical
  answer.** Every use is authenticated and the lookup is by (user, ID); both cases answer `404 M_NOT_FOUND` with the
  same body, byte for byte.
  Why: a different answer for a foreign ID would tell a caller which IDs exist, and accepting the ID alone would let
  whoever learns it drive another user's event (CWE-639).
  Source: `src/homeserver/AGENTS.md`; ADR-0823.

- **A request that carries `org.matrix.msc4140.delay` is never sent at once by any route.** The delayed branch is taken
  before anything is sent, also when the feature is disabled; a route that does not honour the parameter refuses it with
  `400 M_INVALID_PARAM`, and the name is percent-decoded before it is compared. A new route that sends an event from the
  caller's body must refuse it the same way.
  Why: a request that asked for a delay and was sent at once is an event the user did not mean to send yet, and an
  encoded spelling must not slip past the check.
  Source: `src/homeserver/AGENTS.md`; ADR-0823.

- **Event content and state keys of delayed events are never logged.**
  Why: a call membership's state key holds a device ID and the content is whatever the client supplied.
  Source: `src/homeserver/AGENTS.md`; ADR-0825.

- **A stored delayed-event row the loader cannot read is skipped, never repaired and never guessed.** The numeric
  columns must be decimal digits, the status and booleans exactly the stored texts, a scheduled row's delay in range and
  a sent row's event ID unclaimed; the number skipped is logged once. A new column gets its check in both loaders.
  Why: a number read as 0 would make a scheduled row due at once, which is sending early, and a tampered row must not
  decide when an event goes out.
  Source: `src/database/AGENTS.md`; ADR-0824.

## Trust and safety

- **Never hard-code moderation decisions — all rules come from config or an
  operator-supplied policy file.**
  Why: moderation logic embedded directly in code is unreviewable by the operators who are
  accountable for it and can't be audited or changed without a code deployment; keeping it
  in config/policy makes the actual rules transparent and operator-controlled.
  Source: `src/trust_safety/AGENTS.md`.

- **Policy engine decisions are logged at `DEBUG` with the rule that triggered them.**
  Why: without this, there's no way to review why a specific moderation decision was made —
  essential for investigating both false positives (legitimate content blocked) and false
  negatives (abuse that should have been caught).
  Source: `src/trust_safety/AGENTS.md`.

## Packaging and deployment

- **Service files must drop privileges — the systemd unit and rc.d scripts must run
  merovingian as an unprivileged user (`merovingian` or `_merovingian`), never as root.**
  Why: running a network-facing service as root means any remote-code-execution
  vulnerability in the server is immediately a full host compromise, not just a
  compromise of the service's own limited privileges.
  Source: `packaging/AGENTS.md`.

- **The systemd unit must set at minimum `PrivateTmp=true`, `NoNewPrivileges=true`, and
  `ProtectSystem=strict`.**
  Why: these directives bound the blast radius of a compromised process — no privilege
  escalation via setuid binaries, no interference via shared `/tmp`, and a read-only view
  of the filesystem outside explicitly writable paths.
  Source: `packaging/AGENTS.md`, `docs/hardening.md`.

- **Do not hardcode installation paths — use the install prefix substituted at build time
  by `meson install`.**
  Why: a hardcoded path that doesn't match the actual install location can cause the server
  to load a file (a config, a library) from an unexpected, potentially attacker-writable
  location instead of the intended one.
  Source: `packaging/AGENTS.md`.

- **Complement image: only the release package goes in, the server never runs with privileges, and root never writes
  where the server's user can create entries.** Never compile in the image or copy a locally built binary over the
  package's. The entrypoint starts as root only because Complement passes no `--cap-drop`; its last command is the
  `exec setpriv` hand-over with an empty bounding set and `no_new_privs`, and the image has no `USER` or `VOLUME`.
  `SERVER_NAME` and the Landlock waiver reach the config and the certificate, so they are checked first and refused,
  never cleaned, and a script fails before it writes anything. The master key and TLS key live in
  `/var/lib/merovingian/secrets`, outside the directories Landlock grants the federation worker. The entrypoint writes
  in `/var/lib/merovingian`, `secrets/` and `/etc/merovingian` as root on every start, so those are root-owned and only
  `data/` belongs to `merovingian`; temporary files are removed, never written through.
  Why: a run is evidence only about the bytes that ship; a compromised server must not be able to plant a link that
  root follows on the next start (CWE-59 Improper Link Resolution Before File Access), and a worker that can read the
  config directory must not be able to read the keys.
  Source: `tests/complement/AGENTS.md`.

## Testing requirements for security-critical code

- **Auth, crypto, and token tests require negative-path scenarios**: reject invalid inputs
  (wrong size, wrong prefix, malformed), boundary values (zero-length, max-length,
  off-by-one), and error paths must not leak state or partial output.
  Why: security-critical code is disproportionately exercised by adversarial rather than
  well-formed input in production; a test suite that only covers the happy path gives no
  signal about how the code behaves under attack, which is precisely when it matters most.
  Source: `tests/unit/AGENTS.md`.

- **Any type marked thread-safe at runtime needs an actual concurrency test** (many threads,
  a release barrier so calls overlap, assert every call returns a valid result) — a comment
  saying "thread-safe" is not a substitute.
  Why: race conditions in shared security-critical state (session/auth state, rate-limit
  counters, key material) are exactly the kind of bug that doesn't show up without a test
  specifically designed to force concurrent access, and can manifest as TOCTOU-style
  authorization bypasses or corrupted secret state.
  Source: `tests/unit/AGENTS.md`.

- **Conformance tests must never have their assertions weakened, removed, or changed
  without citing the spec section that changed — a failing conformance test means the
  implementation is wrong, not the test.**
  Why: many conformance tests directly encode security-relevant Matrix spec requirements
  (auth rules, signing, redaction, X-Matrix auth); silently weakening one to make CI pass is
  equivalent to silently removing the security guarantee it was verifying.
  Source: `tests/conformance/AGENTS.md`.

- **Parsers that process untrusted/external input need fuzz coverage** (canonical JSON, HTTP
  requests, sync filters, config, stream tokens, query params, SRV records) —fuzzing asserts
  the parser does not crash, corrupt memory, or loop infinitely. **When a fuzz run finds a
  crash, the minimal reproducer becomes a permanent `[fuzz][regression]` unit test.**
  Why: any code that parses attacker-controlled bytes is a direct attack surface for
  memory-corruption and denial-of-service bugs; fuzzing is the practical way to find the
  edge cases a human wouldn't think to write a test for, and converting each crash into a
  permanent regression test prevents the same bug from being silently reintroduced later.
  Source: `tests/fuzz/AGENTS.md`, `security/coding-rules.md`.

- **Integration tests run clean under ASan/UBSan and TSan in CI.**
  Why: sanitizers catch memory-corruption and data-race bugs directly rather than relying on
  them manifesting as an observable test failure — many exploitable bugs never fail a
  correctness assertion but do trip a sanitizer.
  Source: `tests/integration/AGENTS.md`, `security/coding-rules.md`.

- **`tests/support/MasterKey.hpp` is for test binaries only and must never be included
  from a non-test binary.** `master_key_file()` writes a fresh random 256-bit master key to a
  file in the system temporary directory (mode 0400) and returns its path. This is a
  convention: no `static_assert` or build flag in the header prevents it from being linked
  into a production binary, so review any include of it from outside `tests/`.
  Why: a master key created on the fly in a shared temporary directory is not one the
  operator provisioned, backed up or protected; a server using it would encrypt its secrets
  under a key that is lost with the file, or readable to whoever controls that directory.
  Source: `tests/support/AGENTS.md`.

## Process: how these rules are enforced and kept current

- **Every entry in the security rule set should reference a CWE number or a named
  vulnerability class where one applies** (most entries above do; a few — process/ordering
  rules like "rate limit before auth" — are named failure modes without a single CWE).
  Why: tying a rule to a concrete vulnerability class keeps the rule set grounded in real
  failure modes rather than accumulating "because we said so" style entries that are hard to
  evaluate for continued relevance.
  Source: `security/AGENTS.md`.

- **CASA v2.1.1 is the security minimum, and a rule that goes beyond it is still binding:
  a change must not loosen it without the owner's agreement, asked for before the PR is
  raised.** [`casa-requirements.md`](casa-requirements.md) gives each CASA requirement's
  status and evidence; [its CASA minimum](casa-requirements.md#the-casa-minimum) is the
  binding text (ADR-0879).
  Why: many rules in this document are stricter than CASA, such as the TLS 1.3 minimum
  (ADR-0880). Without this rule, "CASA still holds" could be read as leave to relax one of
  them, and the project's security would drift down to the external minimum one change at a
  time.
  Source: `security/AGENTS.md`.

- **Changes to the security rule set require a security review comment in the PR.**
  Why: this is the gate that prevents an unreviewed weakening of a security rule from
  merging quietly alongside an unrelated change.
  Source: `security/AGENTS.md`.

- **`scripts/reject-unsafe.sh` enforces a subset of these rules automatically (banned
  patterns: raw `new`, `delete`, `malloc`, `free`, `calloc`, `realloc`, void-cast discards,
  unjustified `shared_ptr`, direct libsodium calls outside the crypto boundary, and
  unannotated manual lock release) — a new rule that can be grep-detected should be added to
  that script.** The platform hardening rules have two further gates: `scripts/check-elf-hardening.sh` inspects a
  built ELF binary for PIE, RELRO, `BIND_NOW` and a non-executable stack, and
  `scripts/check-startup-hardening-gate.sh` boots a packaged server and fails unless every startup hardening
  self-check reports `enabled`.
  Why: automated enforcement catches violations at commit time, before a human reviewer even
  sees the diff, which is strictly more reliable than relying on every reviewer to remember
  every rule in this document.
  Source: `security/AGENTS.md`.

- **Security defects block release; warnings are treated as errors at compile time.**
  Why: compiler diagnostics catch instances of several rule categories above (narrowing
  conversions, unused results, etc.) automatically — treating a warning as non-fatal means a
  caught instance of a banned pattern can still ship.
  Source: `security/coding-rules.md`.

- **No protocol feature ships without tests; no dependency is added without review.**
  Why: an untested protocol handler is exactly where CWE-20 (Improper Input Validation) and
  CWE-863 (Incorrect Authorization) surfaces hide, since Matrix protocol handling is
  reachable directly by untrusted federation input; an unreviewed dependency is a
  supply-chain risk (CWE-1104 Use of Unmaintained Third Party Components) — a vulnerability
  in a dependency becomes a vulnerability in Merovingian without anyone having decided to
  accept that risk.
  Source: `security/coding-rules.md`.

- **Performance work must not bypass validation, bounds checks, authorization, signature
  verification, redaction, logging controls, or policy enforcement.**
  Why: every item on that list is a security control, and "this is on a hot path" is not a
  justification for skipping one — a fast-path optimization that quietly drops a check is
  functionally identical to introducing the vulnerability that check exists to prevent.
  Source: `security/coding-rules.md`.

## Index by source `AGENTS.md` file

For finding everything a specific file contributed, without re-reading the whole document:

| Source file | Sections it contributed to above |
|---|---|
| `docs/coding-rules.md` (required by root `AGENTS.md`) | Memory safety and resource ownership |
| `security/AGENTS.md`, `security/coding-rules.md` | Memory safety; Secrets and logging; Cryptography; Process |
| `src/core/AGENTS.md` | Memory safety; Secrets and logging; HTTP and network boundary; Sync |
| `src/crypto/AGENTS.md` | Secrets and logging; Cryptography |
| `src/canonicaljson/AGENTS.md` | Cryptography |
| `src/auth/AGENTS.md` | Secrets and logging; Cryptography; Authentication and authorization; OAuth 2.0 API; Database |
| `src/events/AGENTS.md` | Cryptography; Authentication and authorization |
| `src/rooms/AGENTS.md` | Authentication and authorization |
| `src/federation/AGENTS.md` | Federation |
| `src/appservice/AGENTS.md` | Application Service API |
| `src/identity/AGENTS.md` | Identity Service client |
| `src/http/AGENTS.md` | HTTP and network boundary |
| `src/net/AGENTS.md` | Memory safety; HTTP and network boundary; Authentication and authorization |
| `src/oauth/AGENTS.md` | OAuth 2.0 API |
| `src/homeserver/AGENTS.md` | Secrets and logging; Authentication and authorization; OAuth 2.0 API; HTTP and network boundary; Federation; Media; Sync; Delayed events |
| `src/media/AGENTS.md` | HTTP and network boundary; Media |
| `src/database/AGENTS.md` | OAuth 2.0 API; Database; Delayed events |
| `migrations/AGENTS.md` | Database |
| `src/config/AGENTS.md` | Secrets and logging; Authentication and authorization |
| `src/observability/AGENTS.md` | Secrets and logging; Authentication and authorization |
| `src/platform/AGENTS.md` | Platform hardening |
| `src/federation_worker/AGENTS.md` | Platform hardening |
| `src/ipc/AGENTS.md` | Federation |
| `src/sync/AGENTS.md` | Sync |
| `src/push/AGENTS.md` | Push notifications |
| `src/email/AGENTS.md` | Push notifications |
| `src/trust_safety/AGENTS.md` | Trust and safety |
| `packaging/AGENTS.md` | Packaging and deployment |
| `scripts/AGENTS.md` | Memory safety; Process |
| `tests/unit/AGENTS.md` | Testing requirements |
| `tests/conformance/AGENTS.md` | Testing requirements |
| `tests/fuzz/AGENTS.md` | Testing requirements |
| `tests/integration/AGENTS.md` | Testing requirements |
| `tests/support/AGENTS.md` | Testing requirements |
| `tests/complement/AGENTS.md` | Packaging and deployment |

`tests/smoke/AGENTS.md` and `tests/fixtures/AGENTS.md` state no security rules and contribute to no section.

## Related documents

- [`threat-model.md`](threat-model.md) — the running log of specific vulnerabilities found
  and fixed; many entries above cite a specific fix logged there.
- [`crypto-boundary.md`](crypto-boundary.md), [`canonical-json.md`](canonical-json.md),
  [`auth-identity.md`](auth-identity.md), [`http-transport.md`](http-transport.md),
  [`media-repository.md`](media-repository.md), [`hardening.md`](hardening.md),
  [`observability-audit.md`](observability-audit.md) — capability notes for the modules
  referenced above, with implementation-level detail this document doesn't repeat.
- [`security-review-checklist.md`](security-review-checklist.md) — the pre-release
  verification checklist (a checklist of what to *check*, not a rule reference).
- [`coding-rules.md`](coding-rules.md) — the project-wide coding rules (naming, include order,
  formatting, and also ownership, `shared_ptr` review, lock release and error handling); the
  ownership and lock rules in it are security-relevant and are summarised under memory safety above.
