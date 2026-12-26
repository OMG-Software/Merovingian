# Architecture

## Design priorities

1. Security first.
2. Correctness before features.
3. Hardened defaults.
4. Bounded resource usage.
5. Auditability.
6. Scale without bypassing checks.

## System context

Merovingian is designed to run behind a reverse proxy (which owns public TLS),
bound to loopback listeners. It talks to a SQL backend, isolates untrusted image
decoding in a sandboxed helper process, and federates with remote homeservers
over authenticated HTTPS.

```mermaid
flowchart TB
    client["Matrix client"]
    remote["Remote homeserver (federation peer)"]
    admin["Operator / admin"]
    proxy["Reverse proxy (nginx / Caddy)<br/>owns public TLS"]

    subgraph host["Merovingian host"]
        server["merovingian-server<br/>(loopback listeners)"]
        adminlistener["admin listener<br/>(loopback or private address, ADR-0887)"]
        fedworker["merovingian-fed-worker x N<br/>(IPC children, sharded by room ID)"]
        thumbnail["merovingian-thumbnail-worker<br/>(sandboxed, short-lived)"]
        db[("PostgreSQL / SQLite")]
    end

    client -->|HTTPS| proxy
    proxy -->|HTTP loopback| server
    admin -->|"HTTP on loopback, or TLS on a private address"| adminlistener
    adminlistener --- server
    remote <-->|HTTPS + X-Matrix| server
    server -->|encrypted AF_UNIX IPC| fedworker
    server -->|spawn + pipe| thumbnail
    server -->|prepared statements| db
    fedworker -->|prepared statements| db
    server -->|outbound HTTPS, pinned IPs| remote
```

Trust boundaries are explicit: every arrow crossing into `merovingian-server`
from `client`, `remote`, or `admin` carries untrusted input and is authenticated
and validated before it reaches state. The operator routes are served only on the
admin listener, never through the reverse proxy: the client listener answers them
`404` ([ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md)). See [threat-model.md](threat-model.md).

## Source tree

The production code is split into mirrored modules under `src/` and
`include/merovingian/`. Most modules compile into static libraries linked into
the server, worker, migration tool, and tests; `bootstrap` is currently a
header-only public boundary.

Within a module, a class, struct or enum lives in a header named exactly after it
(`database/PersistentStore.hpp`, `config/ServerConfig.hpp`), with a matching
`.cpp` when it has out-of-line members. Snake_case headers such as
`homeserver/RoomService.hpp` declare free functions and constants only. Some
older headers still define several types; they are being split as they are
touched ([ADR-0466](adr/0466-define-one-class-or-struct-per-file.md),
[ADR-0467](adr/0467-type-filenames-match-the-type-name-exactly.md),
[ADR-0513](adr/0513-single-file-helper-types-stay-in-the-anonymous-namespace.md),
[ADR-0514](adr/0514-enums-count-as-types-for-the-one-type-per-file-rule.md)).

| Module | Purpose |
|--------|---------|
| `appservice` | Application Service API (Matrix v1.19): registration-file parsing, namespace matching/exclusivity, `AppserviceRegistry`, the internal as_token-masquerade token. Outbound transactions are queued in the `appservice_outbox` table by the request path and sent by one drainer thread owned by `homeserver` (ADR-0163) |
| `auth` | Sessions, tokens, key API |
| `bootstrap` | Public bootstrap boundary for startup integration |
| `canonicaljson` | Matrix canonical JSON parser, serializer, signing |
| `config` | Configuration parsing, validation, reload |
| `core` | Utilities: file_descriptor, query_params, secret_buffer, not_null |
| `crypto` | Ed25519 signing/verification, constant-time comparison, secure random |
| `database` | Persistence layer: PostgreSQL, SQLite, schema, migrations |
| `email` | Outbound notification email: SMTP client (libcurl, TLS required), mailbox-address and relay-URL checks, notification email body; main process only (`src/email/AGENTS.md`) |
| `events` | Event parsing, authorization rules, redaction, state resolution |
| `federation` | Inbound/outbound federation, transactions, discovery |
| `federation_worker` | Worker CLI parsing and event loop for out-of-process federation |
| `homeserver` | Top-level runtime, HTTP serving, routing, auth/room/media services |
| `http` | Outbound HTTP client (libcurl), rate limiting |
| `identity` | Outbound Identity Service API client (3PID store-invite, lookup, bind, unbind, requestToken) |
| `ipc` | Encrypted AF_UNIX IPC channel (ephemeral key exchange, AEAD framing) |
| `media` | Media repository: upload, download, quarantine |
| `net` | TCP listener, thread pool, shutdown signal |
| `oauth` | OAuth 2.0 API building blocks, pure functions only: PKCE, scope parser, strict URI reader, redirect URI and client metadata validation, the page renderer and page headers (`src/oauth/AGENTS.md`, ADR-0768) |
| `observability` | Logging, health checks, structured diagnostics |
| `platform` | POSIX file metadata, hardening self-checks |
| `push` | Push rule evaluation (default and per-user rules), push gateway client with retry queue, circuit breaker and in-flight limiter, and the email digest queue |
| `rooms` | Room version policy, encryption policy |
| `sync` | Sync notifier, stream tokens, sync filters, MSC4186 sliding sync |
| `trust_safety` | Policy engine for moderation rules; `m.ignored_user_list` delivery-filter enforcement (`ignore_list`) |

Entry points: `src/main.cpp` (`merovingian-server`), `src/db_migrate.cpp`
(`merovingian-db-migrate`), `src/federation_worker/main.cpp`
(`merovingian-fed-worker`), and `src/media/thumbnail_worker_main.cpp`
(`merovingian-thumbnail-worker` when image codec dependencies are present).

### Module layering

Modules form a layered dependency graph. Edge transport and routing sit at the
top; protocol/domain services in the middle; shared foundations at the bottom.
Dependencies point downward - foundations never depend on services, with one
exception: `config` links `auth`, `email` and `observability` (`src/config/meson.build`; `src/meson.build` builds `observability` before `config`).
`Config.cpp` validates the admin listener's bind with `observability::admin_surface_is_safe` (G3, [ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md)) and the server name via `auth::server_name_is_valid` and
the SMTP settings via `email/SmtpEndpoint.hpp` and `email/MailboxAddress.hpp`. `email` in turn
links `net` (an edge module) for the loopback-literal check
(`src/email/meson.build`).

```mermaid
flowchart TB
    subgraph edge["Edge / transport"]
        net["net<br/>TCP, pools, shutdown"]
        http["http<br/>outbound client, rate limit"]
    end
    subgraph orchestration["Orchestration"]
        homeserver["homeserver<br/>runtime, routing, services"]
        fedworker_mod["federation_worker<br/>worker event loop"]
    end
    subgraph services["Protocol & domain services"]
        appservice["appservice<br/>registration, namespaces"]
        auth["auth"]
        oauth["oauth<br/>PKCE, scope, redirect URIs, pages"]
        rooms["rooms"]
        events["events"]
        federation["federation"]
        identity["identity"]
        media["media"]
        push["push<br/>push rules, gateway client, email digest queue"]
        email["email<br/>SMTP client, notification email"]
        sync["sync"]
        trust_safety["trust_safety"]
    end
    subgraph foundations["Shared foundations"]
        database["database"]
        crypto["crypto"]
        canonicaljson["canonicaljson"]
        observability["observability"]
        platform["platform"]
        config["config"]
        core["core"]
    end

    net --> homeserver
    fedworker_mod --> homeserver & federation & ipc & net
    homeserver --> auth & rooms & events & federation & media & push & email & sync & trust_safety & identity & appservice
    federation --> http
    identity --> http
    push --> http & federation
    email --> http & platform & net
    config --> email & observability
    sync --> trust_safety
    services --> database
    events --> crypto & canonicaljson & rooms & auth
    federation --> crypto & canonicaljson & events & rooms & config
    auth --> crypto & canonicaljson
    oauth --> auth & crypto & canonicaljson & core
    database --> canonicaljson & auth
    sync --> canonicaljson
    services --> observability
    homeserver --> config
    config --> auth
```

Most foundation modules use `core` (RAII utilities, `not_null`,
`secret_buffer`); it is the leaf of the graph. `observability` and `config`
do not use it directly. `http`, `email` and `canonicaljson` link it (`canonicaljson`
for `core::utf8_is_valid`), so `src/meson.build` builds `core` first.

## Runtime model

```text
merovingian-server
  - main pool (`server.http.request_threads`, default 32): all non-sync
    requests; a worker is given a connection only once it is readable, and one
    client address may hold at most a quarter of the pool (ADR-0077)
  - sync pool (`server.http.sync_threads`, default 128): runs a classic or
    sliding-sync request only after the main pool's first `route_request`
    returned `needs_wait`, and each resumed long-poll. A request that can be
    answered at once never reaches it. A long-poll with nothing to return does
    not hold a thread here: it parks (ADR-0569)
  - long-poll registry thread (`sync::ParkedPollRegistry`, owned by
    `SyncNotifier`, started by the connection dispatcher after hardening): holds
    the parked polls, keeps their deadlines in one ordered map, and on a
    publish that concerns the user, or on the deadline, resubmits the poll to
    the sync pool. It never runs a request itself
  - connection dispatcher thread: holds every connection that is not being
    served (before its first byte, between keep-alive requests, or while its
    client has not read the response, ADR-0970) in one `poll(2)` set and hands
    ready ones to the main pool (ADR-0077)
  - client listener thread: plain TCP accept loop
  - client TLS listener thread: OpenSSL accept loop
  - federation listener thread: plain TCP accept loop
  - federation TLS listener thread: OpenSSL accept loop
  - admin listener thread (plain TCP, or OpenSSL with `listeners.admin.tls`): the operator routes only, on a loopback or private address (ADR-0887)
  - DispatchWorker thread: outbound federation queue
  - WorkerPool: manages N WorkerSupervisor threads, one per federation shard,
    plus a handler pool that runs worker-to-main IPC request handlers off the
    per-channel dispatch thread
  - observability pipeline

merovingian-thumbnail-worker  [built only when libpng and libturbojpeg are found]
  Not a long-lived process: the server spawns one per thumbnail request (and
  once at start-up for the library report) through `media::generate_thumbnail`,
  with a fixed environment, pipes on stdin/stdout, and no inherited descriptors.
  It applies rlimits and its platform sandbox before reading any input, decodes
  the PNG or JPEG, and exits. The sandbox is no-new-privs plus a seccomp filter
  on Linux (sanitizer builds skip the seccomp filter), pledge on OpenBSD and
  Capsicum on FreeBSD; NetBSD has no primitive, so the worker refuses to decode. The parent enforces a wall-clock
  timeout and kills an overrunning worker. It holds no secrets. See
  `docs/media-repository.md` ("Thumbnailing").

merovingian-fed-worker x N  [spawned when security.federation.enabled=true]
  Each worker owns a subset of room IDs by FNV-1a hash of the room ID.
  - IPC reader thread: routes frames only — responses wake pending waiters,
    request frames are queued for the IPC dispatch thread
  - IPC dispatch thread: invokes the request handler for queued frames in order
  - local_pool (threads = federation.worker.threads): local room-scoped reads
  - reload_thread: `room_sync` reloads, coalesced per room (ADR-0623); an expensive room rests between them (ADR-0967)
  - relay_pool (threads = federation.worker.relay_threads): main-process relays
  - outbound_pool (one thread for each fetch main can have in flight): main's `outbound_http_request`
    frames (ADR-0950)
```

`start_client_server(config)` returns a `ClientServerRuntime` holding `HomeserverRuntime`, which owns the persistent store, federation state, media, outbound client, discovery network, sync notifier, and a recursive mutex serialising access to the runtime.

Request flow:

1. Listener thread accepts a connection, submits the fd to the pool.
2. Pool thread reads one HTTP request, routes it via `dispatch_local_http_request()`.
3. Authenticated client-server requests go to `handle_client_server_request()`.
4. With federation enabled, `main.cpp` creates `FederationProxy` and starts the worker pool; proxy construction failure aborts startup. The proxy verifies inbound X-Matrix signatures in main, selects a worker shard (`fnv1a_32(room_id) % federation.worker.shards`) and forwards the verified identity over authenticated encrypted IPC. Raw peer authorization headers do not cross IPC. Main serves designated local endpoints, EDU-only transactions, completed transaction retries and requests for rooms whose worker snapshot reload failed; normal room requests go to the worker. A runtime constructed without a proxy (for example in-process tests) uses `handle_federation_http_request()` directly. There is no `federation.worker.enabled` configuration switch.
5. In-process requests (room creation that needs both auth and federation) go through `handle_local_http_request()`.
6. For `/sync` long-polls: if no new data exists, `DispatchResult::needs_wait` is returned with `SyncWaitParams`. The HTTP server releases the runtime mutex and parks the connection in the `SyncNotifier`'s `ParkedPollRegistry`, which gives up the sync-pool thread. A publish that concerns the user, or the deadline, resubmits the poll to the sync pool, which re-acquires the lock and rebuilds the response (ADR-0569). If the registry refuses the park, the request waits in its own thread as before. This offloading keeps the main pool free for real requests.

For `PUT /_matrix/federation/v1/send/{txnId}`, the EDU-only worker bypass requires
a parsed object with an explicitly present, empty `pdus` array. A missing or
malformed first-PDU room ID is only a missing shard hint, not proof of an empty
transaction. Such nonempty transactions retain the empty key, skip the proxy's
room-sync fallback and enter worker shard zero. Later PDUs are not searched for
another room ID: that would risk selecting the main-process failed-sync fallback.
Main still parses the JSON envelope; ordinary room routing and media bypass
are unchanged. Direct in-process test runtimes remain supported. See
[ADR-0131](adr/0131-keep-malformed-first-pdu-transactions-inside-worker-shard-zero.md).

**Blocking network calls under the runtime mutex.** The recursive mutex above
guards client-server and local-router request state. Inbound federation takes
it for setup and narrower runtime callbacks, but releases it before entering
its federation core and across prepared database commits. Holding it still
blocks other clients and federation work that needs those scopes; it does not
serialise an entire `/send` under one global lock. Synchronous outbound calls made from a
request handler (remote device-key queries, remote media fetches, the
server-discovery cascade feeding both, and — since 0.12.1 — the
`trust_safety.policy_server_url` round trip made by `resolve_policy_server_hook`
on registration, room creation, and media download/thumbnail) therefore
release it for the duration of the network round trip and re-acquire it before
touching runtime state again. The release is RAII: the entry points publish
their guard through `homeserver::RequestLockScope`, and each network call sits
inside a `homeserver::RuntimeLockRelease` scope. The signing secret is copied into
an owned `core::SecretBuffer` before the scope opens and moved into the outbound
call, so the call can sign after the mutex is released (ADR-0086). See
[`http-transport.md`](http-transport.md) "Request lock and blocking network
calls".

Releasing the mutex frees the mutex, not the thread, so client requests that
proxy to a remote server (`publicRooms?server=`, a remote alias lookup, remote
media) additionally run under a bounded in-flight budget
(`http::InFlightBudget`, held by `HomeserverRuntime::client_outbound_budget`)
and a short total deadline, sized from the main request pool
(`homeserver/ClientOutboundProxy.hpp`, ADR-0079). See
[`http-transport.md`](http-transport.md) "Client-triggered outbound proxying".

**The recursion hazard, and how 0.12.6 removed it.**
`HomeserverRuntime::mutex` is recursive so that self-locking service functions
(`create_room`, `join_room`, `leave_room`, `invite_user_by_threepid`) stay
independently callable. When such a function runs beneath a request handler
that already holds its own guard, the nested acquisition is silent, and a
release that drops one level leaves the mutex held for the whole of the
"released" network call. That defect shipped three times: `create_room`
(0.12.1), `leave_room` (0.12.3, found by review on #485), and
`invite_user_by_threepid` (0.12.6, found by the regression test written for
issue #487). Each was fixed in place, and each fix had a different shape, which
is what made the pattern worth removing rather than auditing again.

Since 0.12.6 there is one release primitive, `homeserver::RuntimeLockRelease`,
and it **releases every recursion level the calling thread holds**, restoring
exactly that many on scope exit, including when the guarded call throws. It can
do so because `runtime.mutex` is a `homeserver::RuntimeMutex`: a
`std::recursive_mutex` that also records its owner, so a release scope can ask
whether the calling thread still holds it. Choosing the "wrong" guard to
release is no longer a way to keep the mutex locked across a network round
trip. The two earlier primitives (`NetworkIoUnlock`, acting on the thread's
published guard, and `ScopedGuardRelease`, acting on a guard in hand) are gone;
the two constructors of `RuntimeLockRelease` name the same distinction and
behave identically otherwise.

No hand-written `unlock()`/`lock()` pair around `runtime.mutex` remains in
`include/` or `src/`, and `scripts/reject-unsafe.sh` rejects new ones. The
regression cover is `tests/unit/test_request_lock.cpp`, which asserts on what
another thread can observe rather than on what a guard believes, and
`tests/integration/test_request_lock_contention_flow.cpp`, which drives a real
stalled TLS peer per affected route.

**Load/soak evidence for the remaining critical section.**
`tests/integration/test_runtime_lock_soak_flow.cpp` (opt-in, `build_load_tests`)
drives concurrent `/sync` long-polls, ordinary reads, message sends, and
signed inbound federation transactions — all over real sockets with
keep-alive — and reports throughput and latency percentiles, so any further
narrowing decision is backed by measurement. See
[`http-transport.md`](http-transport.md) "Load/soak evidence" and
`docs/todos/production-milestone.md` "Global runtime lock" for how to run it
and the numbers it produced.

**Fire-and-forget background work.** Some work must start from inside a
request handler but must not make the client wait on it: push notification
delivery (`RoomService.cpp`'s `dispatch_push_deliveries`, reached from
`send_event()` — `/send` and `/state` — and from every membership-mutating
path: invite, join, leave, kick, ban, knock, and the 3PID invite, via
`dispatch_membership_push_notification()`) uses this pattern rather than a
dedicated thread pool. (`join_room`'s background member fill used it too
until 0.12.59, when a join began persisting its whole state before returning:
ADR-0241.) The handler snapshots everything it needs
*while it still holds `runtime.mutex`* (for push delivery: which pushers to
notify, and the already-built notification bodies — no I/O), then submits a
`std::async(std::launch::async, [&runtime, ...]{ ... })` task that performs
the actual network calls without the lock, re-acquiring it only briefly to
persist an outcome (e.g. deleting a pusher the gateway rejected). The
resulting `std::future` is parked in `HomeserverRuntime::orphan_futures_`
(guarded by `orphan_futures_mutex_`); the runtime's destructor blocks on
every parked future before any of its other members (`outbound_client`,
`cached_discovery`, the persistent store) are torn down, so the task's
captured `runtime&` reference is always valid for as long as it can run.
Every call site that parks a future (push delivery, and the losers of
`join_room`'s make_join race) shares one reaping policy, `reap_completed_futures()`
(`HomeserverRuntime.hpp`/`.cpp`): every already-finished future is removed from
`orphan_futures_` before a new one is parked, so the vector does not grow
unboundedly over the runtime's lifetime. Push delivery additionally bounds
*concurrent* tasks — not just the vector's steady-state size — via
`HomeserverRuntime::push_delivery_in_flight_`, a `std::atomic<std::size_t>`
(tracked separately from the make_join race's use of the same vector so the
two do not starve each other) checked against
`server.push.max_in_flight_deliveries` (default 256) before a task is spawned.
Each task holds one recipient's batch, avoiding same-event head-of-line blocking
between recipients. Under `push_schedule_mutex_`, global and shared per-recipient
atomic counters jointly admit work; a recipient's cap is
`G > 1 ? min(8, G - 1) : 1`. Zero counter entries are swept on admission. A move-only
RAII permit releases both counters when the batch has been sent, not on destruction
of the parked future. Parking capacity is reserved before launch, preventing an
allocation failure after launch from waiting on work while a request owns the
runtime mutex. A batch that finds no slot waits in `push_waiting_line_`
(`push::PushWaitingLine`), where the senders take turns, and a task that has sent
its batch gives its slot back and takes the next one under one hold of
`push_schedule_mutex_` (ADR-0978, `PushDispatch.cpp`). `G=1` remains serial. See
[ADR-0140](adr/0140-isolate-push-delivery-capacity-per-recipient.md) and
`threat-model.md`, "Push delivery background tasks were unbounded". A task
deliberately never takes `orphan_futures_mutex_`: a task's completion
must never depend on acquiring a lock a waiter might be holding across a
blocking `future.wait()` on that very task. Both waiters
(`~HomeserverRuntime()` and the integration test's
`wait_for_background_tasks()`) hold `orphan_futures_mutex_` only long enough
to move the parked futures out of `orphan_futures_` before waiting on the
moved-out copies with the mutex released, for exactly this reason (see
`threat-model.md`, "The in-flight counter above deadlocked runtime
shutdown"). Tests wait on the same vector instead of sleeping — see
`tests/integration/test_join_room_flow.cpp` and
`tests/integration/test_push_delivery_flow.cpp`.

```mermaid
sequenceDiagram
    participant L as Listener thread
    participant P as Pool thread
    participant R as Router
    participant RT as HomeserverRuntime<br/>(recursive mutex)
    participant N as SyncNotifier

    L->>P: submit accepted fd
    P->>P: read one HTTP request
    P->>R: dispatch_local_http_request()
    R->>RT: lock + handle (auth / federation / local)
    alt /sync with no new data
        RT-->>P: needs_wait + SyncWaitParams
        P->>P: release runtime mutex
        P->>N: wait_for_change(since)
        N-->>P: counter advanced (or timeout)
        P->>RT: re-lock + rebuild response
    end
    RT-->>P: response
    P-->>L: write response, close/keep-alive
```

Shutdown uses the self-pipe trick: SIGINT/SIGTERM writes to a pipe watched by `poll(2)`. Both pools drain and join, listener threads are joined, and the process exits.

## Data flow

Data crosses five trust boundaries: the client edge, federation edge, IPC
channel, media-decode boundary, and persistence boundary. Untrusted bytes are
authenticated, parsed with bounded parsers, and validated against Matrix rules
**before** they reach the persistent store, and only validated events wake the
sync notifier.

### Local event write path

A client sending a room event flows through authentication, the event pipeline
(canonical JSON -> content hash -> Ed25519 signing -> authorization rules), and
persistence. Persisting an event publishes a sync-stream advance and queues
outbound federation delivery to resident peers.

```mermaid
flowchart LR
    client["Matrix client"] --> proxy["Reverse proxy<br/>(TLS)"]
    proxy --> listener["Client TLS listener"]
    listener --> pool["Main pool thread"]
    pool --> auth{"Access token<br/>valid?"}
    auth -- no --> reject["401 M_MISSING/UNKNOWN_TOKEN"]
    auth -- yes --> room["Room service"]
    room --> pipeline["Event pipeline<br/>canonical JSON * content hash<br/>* sign * auth rules"]
    pipeline -- rejected --> deny["403 / error"]
    pipeline -- authorized --> store[("Persistent store")]
    store --> notifier["SyncNotifier.publish()"]
    store --> outq["Outbound federation queue"]
    notifier --> waiters["waiting /sync responses"]
    outq --> dispatch["DispatchWorker"]
    dispatch -->|HTTPS + X-Matrix| peers["Resident peer servers"]
```

### Inbound federation PDU path

An inbound `PUT /send/{txnId}` transaction is authenticated at the transport
(X-Matrix), then each PDU is independently verified and authorized. Per the
Matrix spec, individual PDU failures are reported inside the response body - the
transaction still returns 200 so the peer does not back off all federation.

```mermaid
sequenceDiagram
    participant Peer as Remote homeserver
    participant FL as Federation TLS listener
    participant H as handle_inbound_federation_request
    participant K as remote_key_resolver / key cache
    participant V as PDU verification
    participant A as Event authorization
    participant S as Persistent store
    participant N as SyncNotifier

    Peer->>FL: PUT /send/{txnId} (X-Matrix auth)
    FL->>H: parse envelope (origin, origin_server_ts, pdus[])
    H->>K: resolve origin signing key
    K-->>H: verify keys (TTL-checked)
    H->>H: verify X-Matrix request signature
    loop each PDU
        H->>V: content-hash + sender-domain Ed25519 signature
        V-->>H: ok / drop
        H->>A: authorize_event_against_auth_events (resolved state)
        A-->>H: authorized / rejected_auth
        H->>S: persist authorized PDU
    end
    S->>N: publish stream advance
    H-->>Peer: 200 with per-PDU results
```

### Media upload and thumbnail path

Uploaded bytes are MIME-sniffed, policy-checked, deduplicated by content digest,
and stored. Thumbnails are generated **on demand** by spawning the sandboxed
worker; the server process never decodes untrusted image bytes itself.

```mermaid
sequenceDiagram
    participant C as Client
    participant M as media_service
    participant R as Media repository
    participant W as merovingian-thumbnail-worker<br/>(seccomp + rlimits)

    C->>M: POST /media/v3/upload
    M->>R: sniff MIME * policy * digest-dedupe * store blob
    R-->>C: mxc:// content URI
    C->>M: GET /thumbnail?width&height&method
    M->>R: load original blob
    M->>W: spawn, write framed request over pipe
    Note over W: decode (libpng/libjpeg-turbo)<br/>-> resample -> re-encode PNG
    W-->>M: framed PNG or error status (SIGKILL on timeout)
    alt worker ok
        M-->>C: 200 image/png
    else worker unavailable / unsupported / decode fail
        M-->>C: 200 original bytes (graceful fallback)
    end
```

## Data types

**Config** (`config/Config.hpp`): Aggregate of `ServerConfig`, `ListenersConfig`, `DatabaseConfig`, `SecurityConfig`. `DatabaseBackend` enum (`postgresql`, `sqlite`). `SecurityConfig` holds registration, encryption, federation, media, and logging sub-configs.

**JSON** (`canonicaljson/Value.hpp`): `Value` is a variant of `nullptr_t`, `bool`, `int64_t`, `string`, `Array`, `Object`. `ObjectMember` holds a key and owned `Value`. `Parser` and `Serializer` handle round-tripping. `Signable` builds Matrix canonical JSON signing payloads.

**Events** (`events/Event.hpp`): `EventEnvelope` carries parsed `room_id`, `event_type`, `sender`, `state_key`, `signatures`, and raw JSON. `EventSignature` is `{server_name, key_id, signature}`.

**Crypto** (`crypto/Ed25519.hpp`, `SigningService.hpp`): `Ed25519Provider` (virtual) for `sign()`/`verify()`. `SigningKeyStore` (virtual) for key lookup by server name. `RuntimeSigningKeyStore` wires production key resolution through the persistent store. Libsodium provides Ed25519 signing, constant-time comparison, and secure random.

**Core utilities**: `core::not_null<T>` null-checked pointer wrapper. `core::secret_buffer` zeroes memory on destruction. `core::file_descriptor` RAII POSIX fd wrapper. `core::query_params` URL query string parser.

## Database layer

Three backends via `PersistentStoreBackend` enum: `memory` (bootstrap), `postgresql` (libpq), `sqlite` (SQLite3).

`PersistentStore` (`database/PersistentStore.hpp`) is the central struct holding all in-memory data mirrors plus schema state and prepared statements. It contains vectors for: users, devices, access tokens, refresh tokens, signing keys, federation destinations/transactions, rooms, memberships, invites, events, state events, event edges/auth/signatures, device keys, OTKs, fallback keys, cross-signing keys, key backup versions/sessions, local/remote media, media blobs, audit log, policy rules, account data, to-device messages, device list changes, presence, filters, profiles, room aliases.

`DatabaseExecutor` (virtual) and `PostgresqlConnection` (concrete) handle query execution with `PreparedStatement` (named, parameterised, with `sensitive` flags for audit redaction). `SchemaState`, `MigrationStep`, and `MigrationPlan` manage schema versioning.

### Per-room inbound PDU ingestion

Inbound federation PDUs used to be ingested while holding the global `HomeserverRuntime::mutex` for the entire auth, persistence, membership-update, and sync-notification path. Under a burst of 30–40 events this serialized every PDU behind the previous one's database commit, turning quick succession into a drip-feed even though the SQLite/PostgreSQL backends open a fresh connection per transaction and could otherwise overlap.

`HomeserverRuntime` now owns `std::array<std::mutex, 256>` room-stripe mutexes keyed by `std::hash<std::string>(room_id) % 256`. The default `pdu_sink` reserves only a global `stream_ordering` token and `sync_stream_id` under the global lock, then calls `ingest_pdu_event()`:

1. Validate the envelope (`room_id`, `room_version`, canonical JSON, content hash, sender signature already verified upstream).
2. Lock the room's stripe mutex.
3. Build the auth map and run `authorize_event_against_auth_events`.
4. Prepare the event with all of its bookkeeping in `homeserver::store_received_event()`: its state groups, the forward extremities and what their resolution changes in the current state (ADR-0952).
5. Unlock the global `runtime.mutex` and commit the prepared statements as one transaction with `database::commit_persistent_transaction()`, so commits for different rooms can overlap while each room's stripe remains held for ordering. A commit that writes a `current_state` or membership row keeps `runtime.mutex` instead: local sends write those rows under `runtime.mutex` without a stripe, and releasing it would let one apply before this commit's apply and leave memory and the database apart (ADR-0696).
6. Re-lock the global `runtime.mutex` and mirror the committed rows in memory. If a local send changed the room meanwhile, the current state is recomputed.
7. Update membership and the runtime's `LocalRoom` view while still under the stripe lock.

This preserves ordering within a single room (all events for that room serialize on the same stripe) while allowing independent rooms to prepare, commit, and apply concurrently. The global `runtime.mutex` is held across a commit only when it writes a `current_state` or membership row (ADR-0696).

`handle_federation_http_request()` also avoids holding `HomeserverRuntime::mutex` across the federation core. It locks only long enough to check startup state, wire callbacks, publish `/_matrix/key/v2/server`, build the verified signed request, and evaluate local trust-safety policy; `handle_inbound_federation_request()` then runs without the global homeserver lock. `FederationRuntimeState` owns a federation-local mutex for its own mutable bookkeeping (`remotes`, accepted transaction IDs, and audit events), while production hooks such as `pdu_sink` and `edu_sink` re-enter `HomeserverRuntime` through their narrower existing locks. This prevents a worker shard from serializing whole `/send` transactions while each relayed PDU/EDU waits on worker-to-main IPC.

### Federation worker consistency model

`merovingian-fed-worker` runs a full `HomeserverRuntime` with its own `PersistentStore` copy, built at worker startup. Main remains authoritative for client-visible state; worker-local state is used only for room-scoped federation reads that main refreshes.

The worker opens no database, on either backend (C44, [ADR-0733](adr/0733-the-federation-worker-opens-no-database-main-sends-it-what-it-reads.md)): a SHARED lock it held on main's SQLite file made every write in main wait its busy timeout and fail. Its configuration copy is switched to `database.backend=memory` before Landlock and the runtime start, and its store comes from main over the IPC channel. At start it asks for the room list (`room_list_request`, paged) and then each room (`room_snapshot_request`, paged), one at a time, and builds its store from the snapshots before hydration (`RuntimeStartOptions::fill_store`); the channel's request handler waits behind a gate until the runtime exists. Main answers on its snapshot pool (`WorkerSnapshotService`), never under `runtime.mutex`: it reads the room as one commit left it with `database::load_room_snapshot` (on SQLite in short transactions, so a large room holds up no commit, ADR-0967), closes the last transaction, and only then sends the first page, so a worker that reads slowly holds nothing in main's database. Main reads a room for a worker only under a permit it issued: the listed rooms once each at start, and a `room_sync` generation once ([ADR-0735](adr/0735-a-worker-may-have-main-read-a-room-only-under-a-permit-main-issued-and-only-once.md)). A key-cache miss asks main for one server's public key rows (`server_keys_request`), answered from main's in-memory table. A frame that cannot be written ends the channel ([ADR-0734](adr/0734-a-failed-ipc-write-ends-the-channel.md)).

Room-scoped changes call `notify_room_changed(room_id)` after commit, including main's `membership_acceptor` once it has stored a `send_join`, `send_leave` or `send_knock` (since 0.12.59: the worker that relayed it answers the room's next `make_leave` from its own snapshot, and without the refresh built a template whose `auth_events` lacked the user's join). Main sends a best-effort `room_sync` IPC frame to every shard, not only the one the room's decoded ID hashes to (FNV-1a modulo `federation.worker.shards`): a `/send` goes whole to the shard its first PDU picks and may carry PDUs for rooms other shards own, so any shard may answer for any room (ADR-0758). Each worker reloads that room by asking main for it at that generation (`StoreReadGuard::reload_room_from`), and main keeps each shard's result apart: a request is judged on the copy held by the shard it is sent to. The reload covers the room, memberships, invites, events, state, the room's state groups with their entries and its events' state-group mappings, and event relation tables; it is not a full-store rehydrate. The state groups matter: federation reads (`timestamp_to_event`, worker-served `/backfill` and `/get_missing_events`) judge each event on the group recorded for it and fail closed without one, so a reload that left them behind made every event created after the worker started look invisible (404, or sent redacted). The reload is two steps (F-27, ADR-0360): the worker asks main for the snapshot with no lock held, and `database::apply_room_snapshot` swaps the room's rows in memory. In the worker `federation_worker::StoreReadGuard` puts one `std::shared_mutex` between them and the request threads: every provider that reads the store (ACL, room version, state, state_ids, event_auth, get_missing_events, backfill, timestamp_to_event, hierarchy, the local make_leave/make_knock template) holds it shared for its own call, and the swap holds it exclusively, so a reader sees a room before or after a reload, never during it. A relay transaction does not hold `runtime.mutex` across its round trips (`handle_federation_http_request` releases it before dispatch), so that mutex excludes nothing here. Main's providers take `runtime.mutex` themselves (`main_store_read_lock`, C11, ADR-0711), because every writer of main's store holds it. `GET /hierarchy` is not answered by a worker even though its provider is wrapped: it reads child rooms any shard may own, and the proxy judges only the room in the path, so a child room's pending or failed reload would go unseen; main answers it (`federation_request_should_bypass_worker`, C47, ADR-0712, ADR-0758). Hydration and room reloads call `database::reconstruct_event_relations()` so stored `prev_event_ids`, `auth_event_ids`, and signatures are rebuilt from their normalized tables.

Shard selection must use the same decoded room ID string on both sides. Writer-side notifications use the internal room ID, while federation paths can percent-encode Matrix IDs; `federation_worker_room_id_from_request()` decodes path components before hashing. Routes without a room ID, including `GET /_matrix/federation/v1/query/directory` and `GET /_matrix/federation/v1/event/{eventId}`, cannot be sharded by room from the request path alone. Verified EDU-only `PUT /_matrix/federation/v1/send/{txnId}` transactions are handled in main rather than routed to shard 0, because they ultimately call main's `edu_sink` and include E2EE to-device key shares.

A room whose last `room_sync` reload failed is served by main until a reload succeeds (`federation_proxy.room_sync_failed_fallback`), so one room's transactions can run in either process. While a reload is still pending, the room's reads (`state`, `state_ids`, `backfill`, `get_missing_events`, `event_auth`, `timestamp_to_event`, and the `make_leave` and `make_knock` templates) are served by main too (`federation_proxy.room_sync_pending_main`), and its writes go to the worker, so a remote server is never told an event this server has just sent does not exist, and a leave or knock template names an invite this server has just sent (ADR-0748, ADR-0759). A room the worker has never loaded (one created after it started, or first changed while its channel was down, until its first reload succeeds, and one its start-up copy left out, which the worker reports) is served by main in full, writes included, so the worker never judges an event under a room version it guessed; a `/send` naming any such room is served by main whole (ADR-0756). Main's dedupe ring is therefore the record of completed transactions: the proxy records each `/send` the worker answers with 200 there, and hands any `/send` already in it to main's handler, which answers the retry as a duplicate (ADR-0160). Main's read for a reload gives the room's tables as one commit left them, so the worker never serves a room in a state main never committed (ADR-0161): on PostgreSQL in one repeatable-read transaction, on SQLite in short ones, after which the rows that a commit changed in between are read again (ADR-0967).

Inbound signing-key resolution separates network-free verification-key reads from complete peer discovery (FED-10). `cached_pdu_key_lookup` reads owned local or fresh persistent remote keys; it also supports known-peer key rotation without changing discovery/trust state. Core inbound discovery-capable sender and origin resolution uses the source-address rate budget, per-runtime in-flight cap and bounded server/key failure cache. Parallel PDU sender pre-resolution and authorization fallbacks share that wrapper; per-transaction parallelism is not an admission grant. Admission guards release only owned reservations, and task scheduling permits/callables remain valid through asynchronous failure and unwind. These are per-runtime controls, not an aggregate cross-shard limiter. Local sender/authorising-key denial returns retryable 503 without charging or resetting relay trust or inserting accepted-transaction dedup; actual failures retain penalties even in mixed transactions. EDUs wait for retry, while already-ingested PDUs rely on event-ID idempotency. Main IPC PDU/membership/invite re-verification delegates to the same admitted key-only helper. Main relay cache misses share its common unknown-source bucket because these frames have no main-validated client address; worker-supplied source hints never choose the bucket. Within it a lookup counts for the registered domain of the server whose verified request the worker is serving, or that gave a fetched event, and recoveries have a total of their own (ADR-0966). A relayed event whose frame names no live request that main verified for its origin is refused with a retryable answer before any lookup (ADR-0991). Local denial defers before acceptance/mutation. Backfilled-event, snapshot and auth-chain verification now share the admitted key-only helper. `/send_join` state verification uses `resolve_join_state_key`: the same in-flight slots and failure cache, but it waits for a slot instead of being refused and is not charged a per-source rate, because a refused key would drop a member event from the joined room's state (ADR-0155). Request-local recovery provenance carries local denial to the existing main-overload result instead of ordinary missing state; further recovery calls stop. This slice passed fresh full-suite verification and independent source-only review. Additional sticky-denial/partial-progress tests and end-to-end worker socket-HTTP overload coverage remain before whole-finding closure; review is not transport runtime evidence (ADR-0135). No persisted or IPC format changes. See [ADR-0132](adr/0132-separate-cached-verification-keys-from-budgeted-discovery.md) and [ADR-0133](adr/0133-preserve-local-key-admission-denial-separately-from-remote-failure.md).

Workers relay operations that must observe main's current global state or must commit to main exactly once. Relayed hooks include `pdu_sink`, `edu_sink`, `membership_acceptor`, `invite_handler`, `one_time_keys_claim_provider`, `user_devices_provider`, `device_keys_query_provider`, `profile_query_provider`, `directory_query_provider` (`GET /query/directory` has no room ID, so a worker never learns of an alias created after it started), `public_rooms_provider` (`public_rooms_ingest`: the directory names no room and reads appservice registrations, ADR-0461), `event_query_provider`, and the `make_join` case of `membership_template_provider` (`membership_template_ingest`: a restricted room's allow conditions name rooms another shard owns, R04, ADR-0184). This keeps inbound PDUs/EDUs, federated joins/leaves/knocks, invites, one-time-key claims, device/profile reads, and event-by-ID reads consistent with the store that client `/sync` uses. Main does not trust the worker's room ACL or policy decision either (F-21, F-24, ADR-0358, ADR-0359): the relay handlers read the origin's federation policy rule and the room's current `m.room.server_acl` from main's own store, because a worker's copy of both can be stale (a reload lands after main's commit, and `/send` is routed by a room ID the sender chooses). Main does not trust the worker's signature check on a relayed PDU: `handle_pdu_ingest_request`, `handle_membership_ingest_request` and `handle_invite_ingest_request` re-verify the sender server's signature with main's own key-only cache/admission helper (`resolve_verification_key`), before taking `runtime.mutex`, and build the envelope from the verified event (ADR-0071).

Worker request execution uses three pools. `local_pool` (`federation.worker.threads`) handles endpoints answered from the worker room snapshot: `make_leave`, `make_knock`, `backfill`, `state`, `state_ids`, `event_auth`, `get_missing_events`, `timestamp_to_event`, and the no-op EDU route. `relay_pool` (`federation.worker.relay_threads`) handles endpoints that can block on main: PDU-bearing transactions, `make_join`, `send_join`, `send_leave`, `send_knock`, invites, key/profile/directory/device relays and event-by-ID. `outbound_pool` runs `outbound_http_request` (whose reply main uses only for the four signature-verified backfill fetches; every other outbound call runs on main's own client, ADR-0349). A `/send` holds a relay thread while main waits for these fetches, so they never share its pool (ADR-0950). Every room-scoped read (`state`, `state_ids`, `backfill`, `get_missing_events` on the worker snapshot; event-by-ID relayed to main together with the verified origin) enforces the origin-in-room gate (FED-2), so it applies on whichever process answers. The split is driven by `federation::federation_endpoint_requires_main_relay(FederationEndpoint)` so slow relays cannot starve local room reads of worker threads.

### Worker EDU origin correlation (FED-12; review/combined pending)

The remediation binds main-owned signature-verified origin to the exact outbound
channel's pending federation request before sending. An EDU relay carries the
original numeric `parent_request_id`; main's mandatory handler receives the
actual receiving channel rather than choosing the supervisor's latest snapshot.
After acquiring the runtime lock, main checks running/healthy channel state,
live non-ready pending entry, monotonic deadline and exact origin equality before
calling the existing sink. The pending lock is released before the sink runs.
Admission linearizes at this check, so already admitted work may complete after
its parent; this is not database rollback or strict cancellation of admitted work.

Worker propagation uses a per-task thread-local RAII parent scope, not a shared
mutable origin or per-request rewiring of shared callbacks. Ordinary requests
without main-owned identity cannot authorize EDUs. Parent IDs are routing values,
not capabilities, and matching origin alone does not establish signed-body content
binding; the digest binding below does. No persisted format or cryptographic derivation changes. Main/worker
must restart together; missing parent fields fail closed. Normal post-format
origin and lifecycle regressions, migrated worker/sync fixtures and the actual
socket-HTTP/separate-worker mixed PDU/EDU control pass. Independent source review
and fresh combined verification remain pending; this is not whole-finding
acceptance or adversarial restart-race coverage.
See [ADR-0142](adr/0142-bind-worker-edu-relays-to-live-main-verified-requests.md).

### Worker EDU relays are bound to the verified body (F-74, ADR-0395)

Origin correlation proves a relay names a server main authenticated, not that the EDU was in anything that server
sent. For a signature-verified `PUT /_matrix/federation/v1/send/{txnId}`, `WorkerPool::handle` takes the EDUs of the
body main holds (`federation::extract_transaction_edus`, the same lossless parse and canonical serialisation the
worker's `/send` handler applies) and passes one digest per EDU occurrence, `federation::edu_relay_digest` over the
length-prefixed type and the canonical content, to `IpcChannel::send_request`. `handle_edu_ingest_request` hashes the
relayed `(edu_type, content_json)` before taking `runtime.mutex` and admits it only through
`IpcChannel::consume_pending_edu`, which re-applies the origin, liveness and deadline checks and marks the first equal
unused digest used, so each EDU in the body is relayed at most as many times as it was sent. A relay with no such
digest is refused with `rejected_invalid`, logged at warning level, and never reaches `edu_sink`. A body with a float,
an out-of-range integer, a duplicate key or more EDUs than `security.federation.max_transaction_edus` yields no digests,
which matches the worker refusing that transaction whole. The worker still parses the EDUs and does all routing; main
adds one hash and one scan of at most the transaction's EDU limit under the pending lock, which never covers a sink call.

### Worker key-claim and key/profile query relays are bound to the verified request (GHSA-3p5v-vrg8-f545, ADR-0595)

The one-time-key claim relay deletes the keys it returns, and it and the three query relays (`device_keys_query_ingest`,
`user_devices_ingest`, `profile_query_ingest`) read tables the worker's database role is denied. For a
signature-verified request on one of the four routes, `WorkerPool::handle` passes one permit to
`IpcChannel::send_request`: `federation::verified_request_relay_digests` hashes the relay kind, the argument's length and
the argument the worker will relay (the claim or keys-query body, the user ID in the `user/devices` path, or the
profile query's `user_id`). The worker's relay frames carry `parent_request_id`, and the worker relays nothing outside
a forwarded request. The main handler hashes the frame's argument before taking `runtime.mutex`, then admits the relay
only through `IpcChannel::consume_pending_relay`, which applies the parent's liveness, deadline and verified-origin
checks and marks the first equal unused permit used. A refused relay is logged at warning level and answered with the
provider's empty answer. The worker's handlers read the argument through the functions main uses
(`federation/WorkerRelayBinding.hpp` and `core::query_parameter`), so the two cannot disagree, and the worker builds
and sends its four frames only through `federation_worker::worker_relay_frame` / `relay_to_main`. The directory, event and `make_join` relays stay unbound:
they read only what the worker's role may already read. The public rooms relay stays unbound too, for another reason:
it answers with the published room directory, which any server may request, and the worker relays it only because the
listing reads appservice registration files the worker does not load (ADR-0296, ADR-0461), not because its database
role is denied the data.

The federation LiveKit token route (`rtc/livekit/get_token`, MSC4195) is bound the same way, as
`WorkerRelayKind::livekit_token` with a permit over the request body (ADR-0831). Main judges it: the origin main
verified must be the user's server, and the user must be joined by main's own state. The worker never reads the LiveKit
configuration or the API secret, and signs nothing.

### IPC reader/dispatch split

`ipc::IpcChannel` runs two threads per channel end. The reader thread only routes frames: a `reply_to` frame wakes its pending `send_request` waiter, and request frames are queued for the dispatch thread, which invokes the registered request handler one frame at a time in arrival order. The reader must never run handler code: a handler that blocks on a lock held by a thread that is itself waiting inside `send_request` on the same channel would otherwise wedge frame routing until the `send_request` timeout. That exact cycle previously occurred on every relayed PDU: the worker's relay thread held the worker `runtime.mutex` across its `pdu_ingest` round trip to main, main's `pdu_ingest` handler sent a `room_sync` notification (whose handler needs that same worker mutex) immediately before the `pdu_ingest` response, and the worker's reader thread blocked on the notification before it could route the response — a 60-second stall per PDU that remote origins turned into retry-with-backoff drip feed. The mirror case existed on main: a client-server handler holding main's `runtime.mutex` across a proxied outbound call (e.g. remote `/keys/query`) starved main's reader from routing the worker's `outbound_http_response` whenever a `pdu_ingest` arrived first and blocked inline on the same mutex. For the same reason, the worker handles `room_sync` on `local_pool` rather than on the dispatch thread: `reload_room` needs `runtime.mutex`, and blocking the dispatch thread on it would delay every later queued request frame. On the main side, `WorkerPool` runs every worker-to-main request handler (`pdu_ingest`, `membership_ingest`, `edu_ingest`, `invite_ingest`, query-provider relays) on a dedicated handler pool sized from `federation.worker.relay_threads`; the per-channel IPC dispatch thread only classifies the frame and enqueues the work. This means a slow `pdu_ingest` — which reserves a sync-surface ID, acquires its room stripe, reserves its stream ordering once the event is ready to store (pending until applied, so no sync position passes it, ADR-0247), prepares the update, releases the global runtime lock for the backend commit, and re-acquires it only to apply the result and update membership — no longer serializes all later request frames on that channel behind it, eliminating the single-dispatch-thread throughput bottleneck that made high-rate inbound federation back up and drip-feed. `WorkerPool::stop()` drains `handler_pool_` before stopping the supervisors so no handler thread races the closing channel. Because the handler pool can still be running a `pdu_ingest` when `WorkerSupervisor` needs to stop or restart, the supervisor takes ownership of the `IpcChannel` under `channel_mu_` and releases the lock before calling `IpcChannel::stop()`; otherwise `stop()`'s join of the dispatch thread would deadlock against the same handler calling back into `channel_snapshot()` via `notify_room_changed()`. `WorkerSupervisor::stop()` also bounds its final `waitpid` with `WNOHANG` and escalates through `SIGTERM` to `SIGKILL`, so a TSan-slow or stuck worker child cannot block process shutdown or test teardown.

## Federation

**Inbound** (`federation/InboundRequest.hpp`, `InboundIngestion.hpp`): `FederationRuntimeState` holds config, remote caches, accepted transactions, audit events, and injected function hooks: `remote_key_resolver`, `pdu_sink`, `edu_sink`, `membership_template_provider`, `membership_acceptor`, `invite_handler`, `backfill_provider`, `profile_query_provider`, E2EE key hooks, event-graph query hooks. Its federation-local mutex protects remote-cache/trust updates, accepted transaction IDs, and audit events when multiple federation requests run concurrently. `handle_inbound_federation_request()` parses X-Matrix auth, verifies signatures, and dispatches to endpoint handlers. `PUT /_matrix/federation/v1/send/{txnId}` follows the Matrix v1.19 transaction envelope: `origin`, `origin_server_ts`, and a `pdus` array are required, `edus` is optional but must be an array when present, empty `pdus: []` remains valid, and every PDU of the transaction has an entry in the `pdus` response object, an empty object when it was handled and `{"error": ...}` when it was not, and individual PDU rejections are returned there rather than as an HTTP error; every federation error response is a standard `{errcode, error}` JSON object (`standard_error_body`); local key-admission or main-ingestion overload instead returns retryable 503 without recording transaction acceptance. See [Server-Server API: Request Authentication](matrix-v1.19-spec/server-server-api.md#request-authentication), [Transactions](matrix-v1.19-spec/server-server-api.md#transactions), [Authorization rules](matrix-v1.19-spec/server-server-api.md#authorisation-rules), and [Signing Events](matrix-v1.19-spec/server-server-api.md#signing-events).

A v12+ `PUT /invite` is checked by `validate_invite_room_state` (`federation/InviteRoomState.hpp`): its `invite_room_state` must hold the create event and only version-formatted, signed PDUs of the invite's room (src/federation/AGENTS.md rule 14). An invite, rescission or unban for a user of this server that this server holds no room state for is handled by `LocalHttpRouter.cpp` (see "Remote invites: reject, accept, rescind" in src/homeserver/AGENTS.md).

Implemented endpoints: `PUT /send/{txnId}`, `GET/PUT /make_join`, `GET/PUT /make_leave`, `GET/PUT /make_knock`, `PUT /send_join` (v1/v2), `PUT /send_leave` (v1/v2), `PUT /send_knock` (v2), `PUT /invite` (v1/v2), `GET /event/{eventId}`, `GET /state/{roomId}`, `GET /state_ids/{roomId}` (the state this server recorded for the event, never a walk of the graph, 404 when it has none; an auth chain over `max_state_auth_chain_events` (65536) is refused with 502 `M_TOO_LARGE`; ADR-0363, ADR-0364, ADR-0365), `GET /event_auth/{roomId}/{eventId}` (the complete auth chain of an event; one longer than `max_event_auth_chain_events` is refused with 502 `M_TOO_LARGE`, ADR-0284; in a room version 12 or later `event_auth`, `state` and `state_ids` also carry the room's create event, which no event lists in `auth_events`, ADR-0286), `GET /backfill/{roomId}`, `POST /get_missing_events/{roomId}`, `GET /timestamp_to_event/{roomId}`, `GET /hierarchy/{roomId}`, `GET /query/directory`, `GET /query/profile`, `GET /media/download/{mediaId}` and `GET /media/thumbnail/{mediaId}` (main only, never the worker), E2EE device keys/OTK/claim/device-list routes, and `GET /_matrix/key/v2/server`. `GET/POST /_matrix/federation/v1/publicRooms` shares its listing with the client-server `publicRooms` (`src/homeserver/PublicRooms.cpp`, ADR-0460) and reads its request with `src/federation/PublicRooms.cpp`. The client `GET/POST /publicRooms?server=<remote>` calls make the same federation request to the remote server (`public_rooms_fed_target`, `src/homeserver/ClientServerRuntime.cpp`; [http-transport.md](http-transport.md)). Backfill decodes URI path/query Matrix IDs before dispatch and walks stored `prev_events` from each requested event to return the requested PDU plus predecessors up to the request limit. `event`, `backfill` and `get_missing_events` send an event no user of the requesting server could see (its `m.room.history_visibility` and memberships in the state group recorded for that event) redacted rather than in full, keeping its signatures, hashes and place in the DAG; `timestamp_to_event` names only an event the requesting server may see, stepping over the others, and never a redacted one; `state`, `state_ids` and `event_auth` stay unfiltered because state is part of the room's authorisation (`ServerEventFilter`, `src/federation/EventQuery.cpp`). See [Joining Rooms](matrix-v1.19-spec/server-server-api.md#joining-rooms), [Backfilling and retrieving missing events](matrix-v1.19-spec/server-server-api.md#backfilling-and-retrieving-missing-events), [Room State Resolution](matrix-v1.19-spec/server-server-api.md#room-state-resolution), [Published Room Directory](matrix-v1.19-spec/server-server-api.md#published-room-directory), and [Retrieving server keys](matrix-v1.19-spec/server-server-api.md#retrieving-server-keys).

**E2EE keys** (`federation/KeyQuery.hpp`, `KeySignatures.hpp`): `key_query` builds the inbound `/user/keys/query`, `/user/keys/claim` and `/user/devices/{userId}` responses and the `m.device_list_update` / `m.signing_key_update` EDU contents, and filters remote `/user/keys/query` responses for the client `/keys/query` proxy (`accept_remote_key_query_response()`). `key_signatures` is the one place stored `/keys/signatures/upload` signatures are merged into a published key, with the per-viewer visibility rule from [ADR-0060](adr/0060-show-an-uploaded-key-signature-only-to-its-owner-audience.md). The client path in `homeserver/ClientServerRuntime.cpp` uses the same helpers, so what a local client and a remote server see cannot drift apart. Remote users' keys are proxied, never cached ([ADR-0061](adr/0061-proxy-remote-cross-signing-keys-rather-than-caching-them.md)).

**Outbound** (`federation/OutboundTransactionSupport.hpp`, `DispatchWorker.hpp`): `OutboundTransaction` queued with retry state. Every event this server composes, membership events included, is queued for the room's other servers by one function, `federate_local_event` in `RoomService.cpp`: the servers of the room's joined members once the event applies, plus a kick, ban or unban target's server (since 0.12.59; membership events composed here were not sent before). Both share one queueing function, `queue_event_to_room_servers`. A membership event this server accepts as the resident through `membership_acceptor` (`send_join`, `send_leave`, `send_knock`) is queued the same way by `federate_accepted_membership_event`: the stored copy (redacted after a hash mismatch, carrying this server's co-signature after a restricted join) goes to the servers of the room's joined members once the event applies, excluding this server and the requesting server, which already holds it. It runs in main with `runtime.mutex` held on both of the acceptor's call paths (direct and worker-relayed), only for an accepted event: a rejected one and a soft-failed one, which never applies to state, are sent to no one (since 0.12.60; before, a third server in the room never learnt of the join, leave or knock). `OutboundCall` composes resolved host/port, pinned addresses (SSRF defence), and signing identity. `DispatchWorker` drains a `std::deque<OutboundTransaction>` queue with per-destination circuit breaker and exponential backoff. The queue counts places of 32 KiB, keeps half of them at most for destinations that have not answered, and shares them by registered domain (ADR-0946 to ADR-0948). These controls govern Merovingian sending to remote homeservers; they are separate from inbound `/send` abuse controls, which key on the authenticated remote origin sending traffic to Merovingian.

**Discovery** (`federation/ServerDiscovery.hpp`): `ServerDiscoveryNetwork` (virtual) for `.well-known`, SRV, and direct resolution. `discover_server()` chains `.well-known` -> SRV -> direct with SSRF protection. `FederationDestination` tracks per-destination retry state. See [Server discovery](matrix-v1.19-spec/server-server-api.md#server-discovery).

**Security**: `federation_discovery_policy()` rejects private/loopback IPs. `verify_federation_request_signature()` checks Ed25519 signatures. `remote_trust_policy()` applies circuit breakers. Inbound `/send` applies Matrix v1.19 transaction count caps (50 PDUs, 100 EDUs by default) and authenticated per-origin transaction/PDU/EDU rate buckets after request signature verification; origin-level pressure returns `429 M_LIMIT_EXCEEDED`, while individual invalid PDUs remain per-PDU errors in a `200` transaction response. The inbound verify/handle path is split so the main process and the worker share it: `verify_inbound_federation_signature()` (main, before IPC dispatch) and `handle_inbound_federation_request()` (worker, after IPC) both call the shared `resolve_inbound_remote` (route match, TLS origin check, server/trust policy, remote-key resolution) and `check_inbound_request_signature` (Ed25519 verify) helpers. When the worker receives a `signature_verified` request from main, it skips re-verification and trusts the forwarded `origin`/`key_id` (#323).

**Server ACLs** (`federation/ServerAcl.hpp`, `ServerAcl.cpp`): per-room `m.room.server_acl` enforcement (MSC4436). `evaluate_server_acl()` strips ports, checks `allow_ip_literals`, applies deny-then-allow glob lists case-insensitively, and fail-closes to deny when an allow list exists and the server does not match. `room_server_acl_allows()` loads the current ACL from the persistent store; a request that checks several rooms passes one `ServerAclBudget` to all of them and the answer per ACL event version and host is cached (ADR-0653). `FederationRuntimeState` carries a `room_server_acl_provider` hook so the inbound path can reject protected endpoints, per-PDU transaction entries, and room-local EDUs (`m.typing`, `m.receipt`) before they reach room state.

Worker supervision retries temporary spawn failures rather than ending its loop
with no child. Each supervisor waits only on its owned positive PID. Retry delay
doubles from one second to 30 seconds and resets after 30 seconds of continuous
child and IPC health; shutdown interrupts the delay within a 100-millisecond
poll interval. The old channel is stopped outside the channel ownership mutex
before retrying. See [ADR-0096](adr/0096-retry-worker-spawn-failures-with-owned-child-waits.md).

## Client-server API

Implemented endpoints are grouped below. Matrix v1.19 behaviour is described in [Client Authentication](matrix-v1.19-spec/client-server-api.md#client-authentication), [Room event format](matrix-v1.19-spec/client-server-api.md#room-event-format), [Rooms](matrix-v1.19-spec/client-server-api.md#rooms), [Syncing](matrix-v1.19-spec/client-server-api.md#syncing), and the media endpoints under the [Client-Server API](matrix-v1.19-spec/client-server-api.md).

- **Unauthenticated**: `GET /versions`
- **Registration & auth**: `POST /register`, `POST /login`, `POST /logout`, `POST /logout/all`, `POST /refresh`, `POST /account/password`, account 3PID request/add/bind/unbind/delete/list routes
- **Devices**: `GET/PUT/DELETE /devices/{deviceId}`, `GET /devices`, `POST /delete_devices`
- **Rooms**: `POST /createRoom`, `POST /join/{roomIdOrAlias}`, `POST /knock/{roomIdOrAlias}`, `POST /rooms/{roomId}/join`, `POST /rooms/{roomId}/leave`, `POST /rooms/{roomId}/forget`, `POST /rooms/{roomId}/invite`, `POST /rooms/{roomId}/kick`, `POST /rooms/{roomId}/ban`, `POST /rooms/{roomId}/unban`, `PUT /rooms/{roomId}/send`, `PUT /rooms/{roomId}/state`, `GET /rooms/{roomId}/state`, `GET /rooms/{roomId}/members`, `GET /rooms/{roomId}/joined_members`, `PUT /rooms/{roomId}/typing/{userId}`, `POST /rooms/{roomId}/receipt/{receiptType}/{eventId}`
- **Sync**: `GET /sync`, `POST /_matrix/client/v4/sync` and MSC4186 sliding-sync unstable aliases (long-polling with `needs_wait` offload)
- **E2EE keys**: `POST /keys/query`, `POST /keys/claim`, `GET /keys/devices/{userId}`, `GET /keys/changes`, `POST /keys/upload`, `PUT /sendToDevice/{eventType}/{txnId}`, cross-signing and key backup routes
- **Presence**: `GET` and `PUT /presence/{userId}/status`, the `set_presence` parameter and `presence.events` of `GET /sync`, and the `m.presence` EDU both ways (`homeserver/PresenceService.cpp`; `presence.enabled` turns it all off). Inbound EDUs reach main from a federation worker through the same `edu_ingest` relay as every other EDU.
- **Profile**: `GET /profile/{userId}`, `PUT /profile/{userId}/displayname`, `PUT /profile/{userId}/avatar_url`
- **Account data**: `GET/PUT /user/{userId}/account_data/{type}`. Room-scoped account-data GET/PUT is not routed; internal room account data such as tags and read markers has separate routes.
- **Filters**: `POST /user/{userId}/filter`, `GET /user/{userId}/filter/{filterId}`
- **Directory**: `GET/POST /publicRooms`, `GET/PUT /directory/room/{alias}`, `GET /joined_rooms`
- **Media**: `POST /media/v3/upload`, `GET /media/v3/download/{server}/{mediaId}`, `GET /media/v3/thumbnail/{server}/{mediaId}`, `GET /media/v3/config`
- **Admin**: `GET /admin/safety/reports`, quarantine/release/remove media
- **Push notifications**: `GET /pushers`, `POST /pushers/set`, the Push Rules API (`GET`/`PUT`/`DELETE /pushrules/...`; a user's rules are their `m.push_rules` account data applied over the server defaults by `push::UserPushRules`, ADR-0204), `GET /notifications`. Unread counts are decided by the same rules (`homeserver::PushRuleUnreadClassifier`, ADR-0205), and a failed notification is retried with backoff by the `push-retry` job thread from a bounded in-memory queue (`push::PushRetryQueue`, ADR-0206). Gateway delivery is gated on `server.push.enabled` (default `false`); when enabled, `RoomService.cpp`'s `send_event()` evaluates each local joined recipient's push rules and dispatches Push Gateway API notifications asynchronously — see "Fire-and-forget background work" above and `push` in the module diagram. `GET /notifications` history recording (`database::store_notification`, a synchronous local write, not gateway I/O) happens in that same rule-evaluation step regardless of `push.enabled` or whether the recipient has a pusher — a user with push turned off still needs to see their notifications. Kind `"email"` pushers have their own switch, `server.email.smtp_url` (ADR-0219, ADR-0220): the same step notes a notification in `push::EmailDigestQueue` (no network), and the `email-push` job thread (`homeserver/EmailPush.cpp`) sends each due digest, re-reading the pusher, the account's email 3PID and the badge count under `runtime.mutex` and sending through `email::send_smtp_message` with the mutex released. Only the main process sends email; the federation worker clears `server.email` in its config copy.
- **Search**: `POST /search` — in-memory full-text search (`content.body`/`content.name`/`content.topic`) over `PersistentStore::events`, scoped to the caller's currently-joined, unencrypted rooms; bounded by `ClientApiLimits::max_search_events_scanned` rather than a SQL full-text index (SQLite FTS5/PostgreSQL `tsvector`), to avoid a second, divergent search backend in an architecture that does not otherwise read events from SQL at request time. See `docs/todos/capability-gaps.md` for the deliberately-left-out spec corners.
- **Calls (MatrixRTC)**: `GET /rtc/transports`; with the built-in LiveKit token service, `POST /rtc/livekit/get_token` and `POST /rtc/livekit/delegate_delayed_leave` (MSC4195), and LiveKit's signed webhook at `POST /_merovingian/livekit/webhook`, answered before the access-token gate (`homeserver/LiveKitTokenService.cpp`, `homeserver/LiveKitDelegations.cpp`). A token goes only to a user main finds joined; a request for another server's SFU is relayed to that server over signed federation; each call to LiveKit (`CreateRoom` on a token request, `GetParticipant` from the `livekit-delegations` job) goes only to `server.rtc.livekit.api_url` with a token of its own signed in `crypto/LiveKitToken.cpp`, with `runtime.mutex` released (ADR-0828 to ADR-0833). The job restarts a delegated delayed leave while LiveKit shows the participant and sends it once LiveKit does not, through `manage_delayed_event`; a webhook only brings a check forward. Delegations are kept in the `livekit_delegations` table (migration 004).
- **Other**: `GET /capabilities`, `GET /voip/turnServer`, OAuth 2.0 server metadata (`auth_metadata`, ADR-0773)

## Sync subsystem

**StreamToken** (`sync/StreamToken.hpp`): Triple `{event_ordering, membership_ordering, sync_stream_id}` encoded as hex string. `event_ordering` and `membership_ordering` reference the last-published stream position (not the next available slot). `sync_stream_id` covers to_device, device_lists, presence, and account_data surfaces.

**SyncNotifier** (`sync/SyncNotifier.hpp`): Long-polling primitive using `std::mutex` + `std::condition_variable`. Tracks `stream_ordering_` (timeline events) and `sync_stream_id_` (sync surfaces). `publish()` with no scope wakes all waiters; with a scope (the affected users) it wakes only those users' waiters (ADR-0437). `wait_for_change()` takes the waiting user and blocks until either counter advances past the client's `since` values or a publish concerning that user happens. A sliding-sync long-poll decides relevance from the caller's own joined rooms (per-user membership index) and a capped event walk (ADR-0609).

**Sync flow**: Client sends `GET /sync?since=...&timeout=...`. Handler acquires the runtime mutex, builds the response. If no new data since the token, returns `DispatchResult::needs_wait` with `SyncWaitParams`. The HTTP layer releases the mutex, waits on the notifier, re-acquires the lock, and rebuilds the response. Classic and sliding-sync waits are offloaded to `sync_pool`, sized by `server.http.sync_threads` (default 128); a wait with nothing to return then parks in `sync::ParkedPollRegistry` and holds no thread until a publish for its user or its deadline resumes it on the pool (ADR-0569).

**`rooms.leave` timeline content**: `rooms.leave.<room_id>.timeline` must carry the room's state changes up to the point the caller left; Matrix v1.19 describes leave behaviour in [Behaviour on Room Leave](matrix-v1.19-spec/client-server-api.md#behaviour-on-room-leave). Real clients derive membership by processing that timeline's state events, not merely from the `room_id` key being present under `rooms.leave`. `build_left_room()` (`ClientServerRuntime.cpp`) finds the user's current `m.room.member` event for the room in `store.state` (the event that ended their stay), takes the room's events up to and including it as the timeline window, and carries the leave in `state` when the timeline does not, including on idempotent repeat `/leave` calls.

**`rooms.leave` state**: an initial sync's `rooms.leave.<room_id>.state` is gated by `sync::room_read_access_for` like `GET /state` (ADR-0357). A user who never joined (a retracted knock, a declined invite, a ban before any join) is given only their own leave or ban; a user who joined is given the state as of their leave, never later.

## Build system

Meson (`>=1.1.0`), C++26, `-Werror`, warning level 3. Hardening: stack protector, PIE, hidden visibility, zero-init, stack clash protection, CF protection, FORTIFY_SOURCE=3, no-exec stack. Link flags: `-Wl,-z,noexecstack`.

Dependencies: libsodium, OpenSSL, libpq (+ pgcommon/pgport), libcurl, resolv (optional) - all **system-provided** (`allow_fallback: false`). SQLite3, yyjson, and Catch2 (tests) build from source-pinned subproject wraps when no system copy is present. The thumbnail worker links system `libpng` and `libjpeg-turbo`; when those codecs are absent the worker is not built and thumbnailing falls back to original bytes. See [platform-support.md](platform-support.md) for the per-platform system-dependency package names.

Install targets: `merovingian-server`, `merovingian-db-migrate`, `merovingian-fed-worker`, and (when image codecs are present) `merovingian-thumbnail-worker` under `libexecdir/merovingian`. Sysconfdir baked in as `MEROVINGIAN_SYSCONFDIR`; the thumbnail worker path as `MEROVINGIAN_THUMBNAIL_WORKER_PATH`; the federation worker libexec directory as `MEROVINGIAN_LIBEXECDIR`. The thumbnail worker is an out-of-process, seccomp/rlimit-sandboxed image decoder so untrusted PNG/JPEG bytes are never parsed in the server process. `merovingian-fed-worker` is an out-of-process federation handler that isolates inbound federation CPU and I/O from the client-server thread pool.

## Testing

Catch2 (v3, BDD-style `SCENARIO/GIVEN/WHEN/THEN`). Unit tests in `tests/unit/`, integration tests in `tests/integration/`, Matrix spec conformance tests in `tests/conformance/`. Live Synapse federation tests behind `build_live_tests` option. Fuzz tests behind `build_fuzz` option. Smoke tests in `tests/smoke/`. Tooling tests in `tests/tooling/`. Complement-style JSON fixtures in `tests/fixtures/complement/`.

Tests use in-process `ClientServerRuntime` - no real HTTP server. Requests are simulated via `handle_client_server_request(runtime, {method, target, access_token, body})`. Long-poll tests use `std::thread` producers that publish through the `SyncNotifier`.

## Security

### Trust boundaries

Four boundaries separate untrusted input from server state. Each has a mandatory
gate that runs before any state mutation:

| Boundary | Untrusted source | Gate enforced before state |
|---|---|---|
| Client edge | Matrix clients | Access-token authentication, rate limiting, bounded request parsing |
| Federation edge | Remote homeservers | X-Matrix request-signature verification, per-PDU content-hash + Ed25519 verification, event authorization rules |
| IPC channel | `merovingian-fed-worker` | Master-key-authenticated `crypto_kx` handshake (#318), AEAD-encrypted frames; main verifies inbound X-Matrix signatures and forwards only the verified peer identity (`origin`/`key_id`/`sig_verified`) - the raw peer `access_token` and `Authorization`/`X-Matrix` headers never cross the boundary (#323); the Ed25519 signing secret never crosses the boundary (#317) |
| Media decode | Uploaded/fetched image bytes | Out-of-process sandboxed worker (seccomp + rlimits); the server never decodes image bytes in-process |
| Persistence | All write paths | Prepared statements only; runtime/migration role separation |

The full attacker model, surface inventory, and per-threat mitigations live in
[threat-model.md](threat-model.md).

### Principles and controls

- All external input is hostile.
- Every queue is bounded.
- Every parser is fuzzed.
- References preferred over pointers.
- RAII required.
- No custom crypto.
- Encryption enabled by default where Matrix semantics allow.
- Config file permissions enforced (no group/other write/execute).
- SSRF defence: outbound HTTP client pins resolved addresses; federation security policy rejects private/loopback IPs.
- X-Matrix auth: full Ed25519 signature verification; expired keys rejected.
- TLS mandatory for federation outbound.
- `secret_buffer` zeroes memory on destruction.
- `constant_time::equal()` for token comparison.
- Rate limiting with configurable bucket/window.
- Audit logging across auth, federation, and media boundaries.
- Trust & safety policy engine for moderation rules.
- Media security: MIME sniffing, quarantine, AV scanner flag, sandboxed decoding flag, private IP fetch blocking. The AV scanner flag can never apply to encrypted-room attachments - see "Encrypted media is never scannable" in `docs/media-repository.md`.

Operational admission/recovery policies are startup snapshots. See [operator budgets](user-manual.md#operational-budgets) and [ADR-0109](adr/0109-configure-operational-budgets-with-shared-recovery-bounds.md) for policy composition across HTTP, IPC and event recovery.
