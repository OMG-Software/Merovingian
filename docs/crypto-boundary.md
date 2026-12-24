# Cryptography boundary and signing service

This capability note describes project-owned cryptography interfaces without
implementing custom cryptographic primitives.

## Included now

- Libsodium boundary rule: direct libsodium calls and `<sodium.h>` includes are
  permitted only in `src/crypto/`, `src/events/`, `src/auth/` and
  `src/core/SecretBuffer.cpp` (and the matching `include/merovingian/crypto/`,
  `events/` and `auth/` directories). Everything else goes through the crypto
  and auth wrappers. `scripts/reject-unsafe.sh` fails the build on any other
  use ([ADR-0014](adr/0014-confine-cryptographic-primitives-behind-providers.md)).
- Generic hashing (`GenericHash.cpp`) and hex/base64 encoding (`Encoding.cpp`)
  wrapping libsodium's `crypto_generichash`/`sodium_bin2hex`/`sodium_bin2base64`.
- Constant-time comparison boundary (fixed and variable-length inputs).
- `sha256` (`Sha256.cpp`), libsodium's `crypto_hash_sha256`, for protocols that name SHA-256: PKCE `S256` and the
  page policy's style hash (`oauth`, ADR-0768). The event hashes in `src/events/` call libsodium directly.
- `hmac_sha1` (`HmacSha1.cpp`), a wrapper over OpenSSL's `HMAC` with `EVP_sha1()`: the one place SHA-1 is used, because
  the coturn REST API defines a TURN password as the base64 of HMAC-SHA1 over the username (ADR-0480). libsodium has no
  SHA-1; OpenSSL is already a required dependency, so no new dependency enters the build, but `merovingian-crypto` now
  links it. No other code may use SHA-1 for a new purpose.
- LiveKit tokens (`LiveKitToken.cpp`, ADR-0828): HS256 JWTs, signed with libsodium's `crypto_auth_hmacsha256`, which
  stays inside the file. There is no general "sign this payload" function: `sign_livekit_participant_token` takes a
  `LiveKitParticipantGrant`, which cannot express `roomCreate`, `roomAdmin` or `hidden` and always writes
  `canPublish`, `canPublishData` and `canSubscribe` (LiveKit reads an absent `canPublish` as true), and
  `sign_livekit_room_create_token` grants `roomCreate` alone, and `sign_livekit_room_admin_token` grants `roomAdmin`
  over one named MSC4195 room alone (for `GetParticipant`). `verify_hs256_token` checks the signature in constant
  time and never trusts the header's `alg`. The API secret is a `core::SecretBuffer` the caller reads from its file
  for each signature; the boundary refuses one shorter than 32 bytes. Pinned vectors are in
  `tests/unit/test_crypto_livekit_token.cpp`.
- Variable-length comparison uses domain-separated hashing so it does not leak
  input length through a premature length check.
- Runtime signing secret material uses `core::SecretBuffer`, backed by
  `sodium_malloc`/`sodium_free` rather than the shared general-purpose heap.
  Separate allocations occupy isolated data pages, so freeing one small secret
  cannot unlock another live secret that happened to share a heap page.
  Explicit `sodium_mlock` records lock success; destruction wipes and unlocks
  only the owned allocation, and moves transfer ownership without copying bytes.
- Bounded libsodium-backed `secure_random_bytes` and `secure_random_hex` helpers, alongside the random-source interface.
- Ed25519 provider interface for reviewed signing and verification integration.
- Server signing-key store interface.
- Server signing service that selects the active server key and delegates
  signing to a provider.
- Runtime server signing-key persistence for the current local Ed25519 key.
- Explicit server signing-key rotation (`rotate_server_signing_key`) that retires
  the active key into `old_verify_keys` and activates a freshly generated key.
- Centralised runtime signing provider (`HomeserverRuntime::crypto_provider`)
  so every server signing path uses one provider instance.
- The out-of-process federation worker never signs ([ADR-0078](adr/0078-the-federation-worker-never-signs.md),
  which supersedes the signing-oracle part of ADR-0015): its runtime starts with
  `RuntimeStartOptions::signing_disabled`, which installs
  `crypto::RefusingEd25519Provider` (every `sign` and `verify` fails closed), and
  main refuses any `sign_request` frame with an error and no signature. There is
  no sign-back IPC channel; the private key never enters the worker address space
  and the worker cannot ask main to use it.
- Master-key-authenticated IPC key exchange (#318, key handoff redesigned 0.12.13
  finding N1 / [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md)):
  a 32-byte IPC auth key (the same material used for at-rest signing-secret
  encryption and v4 access-token keys) authenticates the `crypto_kx` handshake
  via a domain-separated label `merovingian:ipc-channel-auth:1` (distinct from
  the v3/v4 access-token HMAC labels). Each side MACs the other's ephemeral
  `crypto_kx` public key (and its role) with `crypto_auth` before deriving
  session keys, so a local process that reaches the inherited `AF_UNIX` fd
  without a valid auth key cannot complete the handshake or inject AEAD
  frames. Through 0.12.12 both processes independently derived this key from
  the operator master-key file, so the worker opened that file itself. As of
  0.12.13 only the main process ever opens it: `WorkerPool` derives the key
  once (`crypto::derive_ipc_auth_key`) and `WorkerSupervisor::spawn_and_connect`
  hands the worker only those derived bytes over a second inherited pipe fd
  (`--ipc-key-fd`); the worker (`federation_worker::read_ipc_auth_key`) never
  calls `crypto::load_master_key_material` or sees the master key material
  itself. The auth key is wiped with `sodium_memzero` after the handshake on
  both ends (`crypto::IpcAuthKey`'s own destructor), and the worker additionally
  clears `security.secrets.master_key_file` from its in-memory config copy
  (`federation_worker::clear_master_key_file`) before starting its runtime.
- Verified-identity IPC forwarding (#323): the main process verifies the inbound
  peer X-Matrix signature and forwards only the verified identity
  (`origin`/`key_id`/`sig_verified`) to the worker; the raw peer `access_token`
  and `Authorization`/`X-Matrix` headers are stripped from the `fed_request` frame
  and never cross IPC, so a compromised worker cannot harvest or replay peer
  homeserver credentials. The outbound `Authorization` header that does cross IPC
  is our own request-bound X-Matrix signature (not a reusable peer credential);
  the signing secret itself never enters the worker (#317).
- The outbound signing path keeps the server signing secret in a `core::SecretBuffer`,
  never a `std::string`. `make_federation_signature` takes a `std::span<std::uint8_t const>`
  from `SecretBuffer::bytes()` so the signing primitive still sees a span, but
  `OutboundCall::secret_key`, `DispatchWorkerConfig::secret_key`, and
  `perform_sync_outbound_call` now own a zeroising `SecretBuffer` copy made while the
  caller holds `runtime.mutex`. This removes the `std::string{reinterpret_cast<…>(…bytes().data()…)}`
  copies that left the key unpinned and unzeroised on the heap, and prevents a
  dangling span if the runtime key is rotated during the network round trip
  (ADR-0086).
- Validation for Ed25519 public-key shape, signature shape, and key IDs.
- Bounded random request-size validation.
- Event-signing integration tests using deterministic provider doubles.
- Cryptographically random Ed25519 keypair generation for runtime signing
  (replacing the previous deterministic derivation from public values).
- `secret_box` authenticated encryption for at-rest signing-secret storage,
  using a domain-separated XSalsa20-Poly1305 key derived from a configured
  master key (`security.secrets.master_key_file`).
- `crypto::load_master_key_material()` reads root bytes directly into a locked
  `core::SecretBuffer` through the descriptor-bound secret reader. The file
  must be a regular, effective-UID-owned, mode-0400 file; the final path
  component must not be a symlink. Inputs outside 32–4096 bytes, and all-zero
  roots, are rejected. These checks are not an entropy test: operators must
  provision cryptographically random material.
- Every secret file, the master key included, is read through
  `platform::read_secure_secret_file` or `read_secure_secret_line`, which take
  the configuration key that names the file. A successful read logs
  `secret_file.loaded` under the `secret_files` module with `name`, `path` and
  `change` (`new` or `changed` at info, `unchanged` at debug), never the
  content or anything derived from it (CASA 6.7.1, ADR-0888). Application
  service registration files, which hold `as_token` and `hs_token`, go through
  the same reader since 1.1.3: they were read with `std::ifstream` and no
  owner, mode or symlink check before.
- `SecretBoxKey`, `TokenHmacKey` and `IpcAuthKey` store their 32-byte values in
  `crypto::SecureKeyBytes`. Each copy owns its own locked sodium allocation;
  moves transfer ownership. Derivation and cache return paths fail closed
  when a locked allocation cannot be obtained. Both caches return no key on
  allocation failure rather than leaking an exception through their callers.
  The historical BLAKE2b message/key orientation and all domain labels are
  deliberately unchanged: silently replacing the derivation would make stored
  signing-key ciphertext and token hashes unusable. See
  [ADR-0128](adr/0128-lock-derived-key-storage-without-changing-persisted-derivations.md).
- **The master key file is no longer read once per HMAC key derivation.**
  `token_hmac_keys()` (`src/homeserver/AuthService.cpp`) derives the v3 and
  v4 access-token HMAC keys once and caches them, invalidated on the file's
  descriptor-validated file identity (path, device, inode, size, timestamps,
  mode and owner) so replacing the key still takes effect
  without a restart. Previously every authenticated request opened and read
  the master key file twice (once per key version) and ran the load-time
  `sodium_mlock`/`munlock` cycle on a fresh 4 KiB scratch buffer twice —
  narrowing that to a validated open plus `fstat()` on the steady-state path matters for a crypto
  boundary specifically because it shrinks how often the root secret every
  other key is derived from is actually materialised in process memory, and
  removes the concurrent `mlock` churn that could exhaust `RLIMIT_MEMLOCK`
  under load.
- **The OAuth 2.0 client ID key** (`derive_oauth_client_id_key`, label `merovingian:oauth-client-id:1`) is derived
  from the master key like the access-token keys, but never cached: each client registration derives it with
  `derive_oauth_client_id_key_from_file` (one open of the master key file, the bytes from that open) and drops it once
  the ID is made, so it holds locked memory only while a registration runs. Locked memory is a per-process budget
  (`RLIMIT_MEMLOCK`, 64 KiB by default on FreeBSD); a standing page for this key, held even with the OAuth 2.0 API off,
  left the registration token file unreadable into locked memory there (ADR-0779, amended). `TokenHmacKeys` holds the
  two access-token keys only. A key that cannot be derived fails the registration closed (500 `server_error`, logged as
  `oauth.client.id_key_unavailable`). `oauth_client_id` (`OAuthClientId.cpp`) is the keyed
  BLAKE2b-256 of the canonical client metadata, as unpadded URL-safe base64 (ADR-0779). The key is used for nothing
  else.
- **Master-key lock failure is fatal.** The secure-file reader rejects an
  unlocked `SecretBuffer` before returning material to
  `crypto::load_master_key_material()`; the loader also has a defensive lock
  check. The reader's failure currently reaches the generic
  `master_key.load_failed` diagnostic in the `crypto` module, not a distinct lock-failure
  event. Check file admission and the service's `RLIMIT_MEMLOCK`; raise the
  locked-memory allowance or provision `CAP_IPC_LOCK` where appropriate.
  The previous warn-and-continue policy is superseded by
  [ADR-0168](adr/0168-refuse-an-unlocked-master-key.md).
- **Locking guarantees depend on the owning type and call site.** A general
  `SecretBuffer` records a failed lock without failing construction. Master-key
  loading and `SecureKeyBytes` enforce locking; decrypted signing secrets and
  their runtime `SecretBuffer` copies do not all check `is_locked()`. They are
  zeroised on release, but the implementation does not establish that every
  signing-secret allocation is pinned. This documentation correction does not
  change that runtime policy.

## Security posture

Local homeserver password hashing, access-token generation, access-token
hashing, media deduplication hashes, and Matrix event hashes use LibSodium.
Event signing and verification now flow through the Ed25519 provider interface.
Runtime-created local room events use the persisted server signing-key record
and fail closed if the signing key cannot be materialized.
Access-token and refresh-token hashes are minted with a keyed BLAKE2b
(`token-hash:v4`) construction seeded from runtime secret material
(`hash_access_token_v4`, `src/auth/Token.cpp`). The older `token-hash:v3` (keyed,
legacy-label key) and unkeyed `token-hash:v2` forms are accepted only to look up
older persisted rows, never to issue new tokens.
- Every Ed25519 provider validates the secret key's size before handing it to
  libsodium. For `RuntimeEd25519Provider` the check is at *construction* — the
  trust boundary where forgery-capable material enters — so a `SecretBuffer`
  that is not exactly `ed25519_secret_key_bytes` is never retained; the
  malformed bytes are wiped when the by-value parameter goes out of scope.
  `sign()` keeps its own guard on the stored buffer as defence in depth, so a
  provider built from bad key material can never produce a signature by either
  route. `RuntimeMultiKeyEd25519Provider` already validated its stored keys.
- Variable-length secret comparison does not branch on input length before
  computing a fixed-size digest, removing a timing side-channel on secret size.
- Signing secret material is held in a `core::SecretBuffer` while in process memory
  and is wiped when the buffer is destroyed. The allocation comes from `sodium_malloc`
  and locking with `sodium_mlock` is attempted, not guaranteed (a failure is recorded, not fatal; see "Locking
  guarantees" below); `sodium_free` wipes it and unlocks it on release.
  The move constructor and move assignment transfer the allocation to the destination
  and leave the source empty (size 0, not locked), so no bytes are copied or wiped on a
  move, the secret is never duplicated in memory, and the moved-from object owns nothing. The outbound federation
  signing path (`make_federation_signature`, `OutboundCall`, `DispatchWorkerConfig`,
  `perform_sync_outbound_call`) consumes the key as a borrowing span off the
  `SecretBuffer` (or an owned `SecretBuffer` copy in the dispatch worker), so the key
  is never copied into an unpinned, unzeroised `std::string` to sign a request.

The runtime signing key is generated using `crypto_sign_keypair`, which produces
a cryptographically random keypair, written directly into a `core::SecretBuffer`
so the seed is zeroised on release and memory locking is attempted, rather than passing
through a plain `std::array` between generation and storage. The secret seed is
encrypted at rest with `secret_box` and a random nonce, stored as
`secretbox:v1:<base64(nonce || mac || ciphertext)>`, and transparently decrypted
on restart.

**`security.secrets.master_key_file` is mandatory (0.12.5).** There is no
plaintext fallback: a server that cannot read, lock, and derive from a master
key refuses to mint a signing secret, and `start_runtime` then refuses to start
with `no server signing key: ...`. Writing the seed as base64 with
`encrypted='false'` handed any database-exfiltration attacker a forgery-capable
federation key, which is the entire threat this column exists to defend against.
Rows written by earlier versions are still *read* through the legacy plaintext
branch, so an existing deployment keeps federating and can rotate on its own
schedule — but it can no longer write a new one. The same rule applies to
rotation as to first generation. An explicit rotation is available via
`rotate_server_signing_key`: it retires the active key (setting its
`valid_until_ts` to now so it publishes under `old_verify_keys` with a past
`expired_ts`) and activates a freshly generated key.

### Key lifetime

A signing key is the server's federation identity, and `valid_until_ts` is only
the point at which peers should re-fetch the published key list — not a lease
after which the server may adopt a different identity. The rules that follow from
that:

- `ensure_runtime_server_signing_key` selects the usable key with the greatest
  `valid_until_ts`, skipping the legacy `ed25519:auto` sentinel (which notary
  servers cached with a far-future expiry and therefore can only be retired by
  minting a new key id). A lapsed window does **not** disqualify a key.
- Once a key is more than halfway through its advertised window, the window is
  rolled forward to now + 7 days and persisted. `GET /_matrix/key/v2/server`
  advertises exactly the persisted window, so the server never claims a validity
  it does not itself honour.
- A new key is generated only on first boot (no usable key stored) or through an
  explicit rotation. Silent regeneration is prohibited: a key minted behind the
  running signing provider cannot sign anything (`signing key not held`), and no
  peer has ever seen it, so both local event composition and outbound federation
  fail at once.
- `ensure_runtime_server_signing_key` guarantees the runtime signing provider
  holds the key it returns, rebuilding the provider if it does not. The preferred
  key is always treated as active by `collect_active_server_signing_keys`, so a
  window that could not be refreshed (e.g. a database write failure) degrades to
  peers re-fetching sooner rather than to a server that cannot sign.
- The cached `/_matrix/key/v2/server` document carries a refresh deadline (one
  hour); past it the fast path re-publishes rather than serving a document whose
  advertised `valid_until_ts` has elapsed.
- The federation dispatch worker snapshots the signing identity when it is
  constructed, so `rotate_server_signing_key` hands it the new key directly. The
  refresh cannot live in `wire_federation_callbacks`: that function returns early
  once the federation callbacks exist, so a second call after a rotation never
  reaches the worker.

A single key is active at a time.
Comma-delimited PDUs without JSON are rejected when a signing key is available,
closing the legacy-verification bypass.

The boundary provides these guarantees:

- Application code depends on project-owned interfaces, not dependency-specific types.
- Signing fails closed when no active usable key exists.
- Providers returning invalid signature shapes are rejected.
- Key IDs must be Ed25519-shaped before use.
- Matrix event signatures are encoded as unpadded Base64 and verified against
  the redacted canonical payload.
- Runtime event signatures are stored with event rows and the corresponding
  public signing key is persisted for local verification/key publication work.
- Random byte requests are bounded at the interface edge.
- Runtime signing keys are generated from system entropy, not derived from
  public server identity values.
- Newly issued bearer-token digests are keyed, so a database leak no longer
  exposes reusable unkeyed token hashes for offline correlation.
- New signing secrets require an available master key and are encrypted at
  rest. Legacy plaintext records remain a separate read-compatibility path;
  absence of a master key never authorizes a new plaintext record.
- Commma-delimited PDUs without JSON body are rejected rather than bypassing
  Ed25519 cryptographic verification.

## IPC channel key exchange

The encrypted channel between `merovingian-server` and `merovingian-fed-worker`
uses libsodium key exchange and authenticated encryption. The primitives
(`crypto_kx`, `crypto_secretstream`) live in `src/crypto/IpcStreamCipher.cpp`;
`src/ipc/IpcChannel.cpp` only frames and carries the messages:

- **Ephemeral key pair**: each side generates a fresh `crypto_kx_keypair` on
  every connection. Neither party persists the IPC key material; compromise of
  the IPC key does not affect the server's Matrix signing key.
- **Key exchange**: `crypto_kx_server_session_keys` / `crypto_kx_client_session_keys`
  derive two one-directional session keys (tx and rx) from the ephemeral pair.
  The exchange is authenticated — both sides must contribute valid key material
  or the session fails.
- **Authenticated encryption**: all subsequent frames use
  `crypto_secretstream_xchacha20poly1305` (XChaCha20-Poly1305 AEAD). Each
  frame is independently authenticated; a truncated or tampered frame is
  rejected before the plaintext is consumed.
- **Framing**: `[4-byte big-endian ciphertext_length][ciphertext]`. The
  ciphertext includes the AEAD MAC overhead so the receiver can verify integrity
  before decrypting.
- **Isolation**: client access tokens are stripped from every forwarded request.
  The Matrix signing key is never transmitted over the IPC channel. The worker
  does not load the signing secret from the database and does not ask main to
  sign: there is no `sign_request` frame (ADR-0078). Main answers one, should a
  compromised worker send it, with an error and no signature, inline and without
  taking the runtime lock. Outbound requests are signed in main and cross the
  channel already signed.

The IPC channel is tested by `tests/unit/test_ipc_framing.cpp` covering:
concurrent key exchange, request/response pairing, notification delivery,
timeout behaviour when no reply arrives. That the worker's provider refuses to
sign is covered by `tests/unit/test_crypto.cpp` and
`tests/integration/test_server_signing_key_lifecycle_flow.cpp` (tag `[worker_signing_refused]`),
and that main refuses a `sign_request` without signing or taking the runtime lock
by `tests/integration/test_federation_worker_flow.cpp` (same tag).

## Administrator TOTP ([ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md))

`crypto/Totp.cpp` implements RFC 6238 with HMAC-SHA512 (libsodium `crypto_auth_hmacsha512`, ADR-0890), 6 digits and a
30-second step. HMAC-SHA1, the RFC default, is not used (ADR-0480). `verify_totp_code` accepts the step before, at
and after the given time, only for a step later than `last_used_step`, and compares codes in constant time.
`crypto/AdminTotpSecret.cpp` generates the 32-byte secret into a `SecretBuffer` and seals it with a secret box
(`totp-secretbox:v1:` prefix) under a key derived from the master key with the label
`merovingian:admin-totp-secretbox:1`. The key is derived on each call and never cached. `base32_encode_unpadded`
(`Encoding.cpp`) writes the secret into the otpauth URI. libsodium stays inside `src/crypto/`.

## Deliberately not included

These remain deferred:

- Simultaneously-active multiple signing keys (one key is active at a time).
- Audit-log persistence for signing-key lifecycle changes.
- Hardware-backed key support.
- Encrypted key storage without operator-supplied master-key material (the master
  key file must be provisioned and protected by the administrator).

## Next starting points

1. Add dependency review documentation for the selected crypto provider.
2. Add a concrete production provider behind the `RandomSource` interface
   (`include/merovingian/crypto/Random.hpp`) — the Ed25519 half is already done
   (`RuntimeEd25519Provider`, `RuntimeMultiKeyEd25519Provider`, wired in
   `src/homeserver/HomeserverRuntime.cpp`); production code paths call
   `secure_random_bytes`/`secure_random_hex` directly rather than going through
   a `RandomSource` implementation.
3. Add audit events for signing-key lifecycle changes.
4. Investigate hardware-backed key storage (HSM or key vault) for operator-managed
   deployments that cannot rely on a filesystem master key.
