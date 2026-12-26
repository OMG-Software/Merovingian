# src/net/ — Network Primitives

Low-level TCP acceptor, thread pool, and shutdown coordination.
No Matrix-specific logic lives here.

## Key files

| File | Responsibility |
|---|---|
| `TcpAcceptor.cpp` | Opens and binds listening sockets with `SOCK_CLOEXEC` and `SO_REUSEADDR`; accepts inbound TCP connections and hands them to the HTTP layer |
| `RuntimeListeners.cpp` | Builds `ListenerPlan` / `RuntimeListeners` from config (client, federation and, when `listeners.admin.enabled`, admin bind addresses and TLS settings); makes no socket calls. `ListenerRole::admin` is the operator listener (ADR-0887): it dispatches in `HttpDispatchMode::admin` and the bind rule is enforced in config validation, never here |
| `ThreadPool.cpp` | Fixed-size thread pool; tasks submitted via `submit()`; `worker_count()` sizes the dispatcher's caps |
| `ConnectionParker.cpp` | `ConnectionParker`: one `poll(2)` thread holding connections that wait for input, or for room to write a response their client has not read (`awaited_events`, ADR-0970); hands a connection out only once ready, under a global and a per-client cap with an RAII `ActiveShare` (ADR-0077) |
| `LoopbackLiteral.cpp` | `is_loopback_ip_literal`: a 127.0.0.0/8 dotted quad or `::1` (bracketed or bare), never a name; shared by SMTP and the appservice cleartext rule |
| `ShutdownSignal.cpp` | Catches `SIGTERM` / `SIGINT` and initiates graceful shutdown |

## Rules

- **All sockets must be opened with `O_CLOEXEC` / `SOCK_CLOEXEC`.** File descriptors must not
  leak across `fork()` or `exec()`. Use `FileDescriptor` from `core/FileDescriptor.hpp`.
- **Thread pool threads must not throw.** Any exception that escapes a task terminates the
  process. Wrap task bodies in `try/catch` and log the error.
- **Graceful shutdown**: stop accepting, then stop the `ConnectionParker` (it closes every
  parked connection at once and joins its thread; it does no blocking I/O, so this is bounded),
  then drain the thread pools. In-flight requests are allowed to complete; a connection a worker
  hands back after the parker has stopped is closed, not parked.
- **A client key holds at most a sixteenth of each parked-connection budget (ADR-0719).** The dispatcher counts a
  parked connection against its key in two `http::ConnectionLimiter`s, and `Limits::max_ready_wait` closes a connection
  that stayed readable without a worker share.
- **No worker waits on a quiet socket (ADR-0077).** Waiting for input — a first byte, the next
  keep-alive request — is the `ConnectionParker`'s job. A pool task that would block on a
  connection with nothing to read is the defect HTTP-1 fixed. The same holds for a socket with no room to write: the
  connection parks with `awaited_events()` as `POLLOUT` (ADR-0970). It has an `output_deadline()`: until then it may wait
  for its client's share, and the parker closes it once its socket is dead, also when it waits for the share.
  It looks once a second then, because FreeBSD does not wake a `poll()` that asked for no event. Never ask for one
  there: it would spin. A response that lost its place says so itself (`output_abandoned()`): `poll()` does not report a
  local `shutdown()` on every system.
- **`ConnectionParker` locking**: one internal mutex, a leaf. It is never held while polling,
  closing a connection, calling a `Connection` method or running the dispatch callback, so the
  callback may call `park()` and release `ActiveShare`s freely. A connection is owned by exactly
  one of the parker and the holder of the `Dispatched` value it was handed out in.
- **No thread before hardening (ADR-0082)**: the parker's thread starts only in `start()`; the
  thread pools start in their constructors, so construct both after hardening.
- Prefer the separate `sync_pool` for long-poll sync requests to avoid starving the main pool
  (see `docs/http-transport.md`).
- `ThreadPool`'s optional `on_thread_start` constructor callback runs once per worker thread
  before it dequeues any work — use it to install thread_local state a worker's callbacks will
  need (e.g. the homeserver's audit-sink database pointer, see
  `docs/observability-audit.md`), not to do per-task setup.
