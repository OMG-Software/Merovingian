# Runtime hardening

This document describes the hardening defences Merovingian applies at build
_time_, at startup, and while serving traffic. It covers defences that are
cross_platform_ and defences that are _platform_specific_ (Linux, FreeBSD,
NetBSD, OpenBSD, and the portable/service-manager profile).

For open hardening work and production-gating status, see
[`todos/capability-gaps.md`](todos/capability-gaps.md).

## Cross-platform defences

These defences are present on every supported platform, either inside the
binary or in the service-manager configuration that ships with the packages.

### Build-time toolchain hardening

`meson.build` adds the following compile-and-link hardening whenever
`-Dhardening=true` is set (the default for packages):

| Defence | Where it lives | Notes |
| --- | --- | --- |
| Stack protector | `hardening_compile_flags` (`-fstack-protector-strong`) | Compiler inserts stack canaries. |
| Stack clash protection | `hardening_compile_flags` (`-fstack-clash-protection`) | Guards against stack clash attacks. |
| Control-flow protection | `hardening_compile_flags` (`-fcf-protection=full`) | CET/IBT on x86_64. |
| FORTIFY_SOURCE | `hardening_compile_flags` (`-D_FORTIFY_SOURCE=3`) when `optimization != '0'` | Checked libc wrappers. |
| Hidden visibility | `hardening_compile_flags` (`-fvisibility=hidden`) | Limits ELF symbol exposure. |
| Trivial auto-var init | `hardening_compile_flags` (`-ftrivial-auto-var-init=zero`) | Uninitialised locals are zeroed. |
| Position-independent executable | `hardening_compile_flags` (`-fPIE`) and `hardening_link_flags` (`-pie`) on Linux, FreeBSD and OpenBSD | Enables ASLR. FreeBSD's clang does not link a PIE without `-pie` (ADR-0757). |
| No-exec stack | `hardening_link_flags` (`-Wl,-z,noexecstack`) | ELF GNU_STACK note is non-executable. |
| RELRO + BIND_NOW | `hardening_link_flags` (`-Wl,-z,relro -Wl,-z,now`) on Linux, FreeBSD and OpenBSD | Full RELRO; dynamic relocations resolved at load time. |
| Static PIE fallback | `scripts/build-static-linux.sh` (`-static-pie`) | Fully static, position-independent musl build for Linux. |

The startup hardening self-check probes the same flags at runtime:

* `compiler hardening` checks for `__SSP__`/`__SSP_STRONG__`/`__SSP_ALL__`,
  `_FORTIFY_SOURCE > 0`, and `__PIE__`/`__pie__`.
* `linker hardening`, `PIE`, and `RELRO` read the running image's program headers
  with `dl_iterate_phdr` to confirm `PT_GNU_RELRO`, `DT_BIND_NOW`, and
  `PT_GNU_STACK` without `PF_X`, and a non-zero load offset for PIE. This opens no
  file, so it also works inside Capsicum (ADR-0378). A build that lacks any of
  these reports `unknown` rather than `disabled`.

### C++ memory and type safety

The project uses C++26 with strict rules that reduce memory-safety bugs:

* RAII everywhere; no raw `new`/`delete`, `malloc`/`free`.
* Smart pointers for dynamic ownership; references preferred over pointers.
* `core::FileDescriptor` is a move-only RAII wrapper that closes its fd on
  destruction and provides `set_cloexec()`.
* `core::SecretBuffer` owns isolated `sodium_malloc` pages, explicitly checks
  `sodium_mlock` success, and wipes/unlocks through `sodium_free` on destruction.
  Moves transfer ownership and leave the source empty. Separate allocations do
  not share data pages, so destroying one cannot unlock another live secret.
  It is move-only and non-copyable. Derived 32-byte keys use `SecureKeyBytes`;
  every copy must obtain its own locked allocation or fail. Linux kernel mapping
  checks and forced locked-memory exhaustion cover the storage and both caches.
  No key-derivation or new-token-issuance path silently accepts an unlocked key.
  `src/core` links libsodium; historical derivations are retained (ADR-0128).

### Cryptographic boundary

All cryptography is delegated to libsodium. The project does not implement its
own primitives.

* `sodium_init()` is wrapped in per-module `static` `sodium_is_ready()` helpers
  so it is called once and failures are checked (`src/events/EventSigner.cpp`,
  `src/homeserver/AuthService.cpp`, `src/crypto/SecretBox.cpp`, etc.).
* Passwords are hashed with Argon2id
  (`crypto_pwhash_str` / `crypto_pwhash_str_verify`). Registration tokens are
  256-bit random values that the server mints and that expire within 48 hours;
  the database keeps only a keyed BLAKE2b hash of each (ADR-0886).
* Access-token HMAC and signing-secret encryption keys are derived from the
  operator's master key with domain-separated libsodium generic hashes
  (`crypto_generichash`).
* The Ed25519 server signing secret is stored encrypted at rest via
  `crypto::secret_box_encrypt` (XSalsa20-Poly1305 with a random nonce).
* Constant-time comparison for fixed-size values uses `sodium_memcmp`. Variable
  length secrets are compared by hashing both inputs with a domain-separated
  `crypto_generichash` context and then comparing the fixed-size digests with
  `sodium_memcmp`, so the comparison does not leak the secret length.
* Short-lived plaintext secret buffers attempt `sodium_mlock` and are wiped on
  release. Master-key loading and `SecureKeyBytes` require a successful lock;
  general `SecretBuffer` allocations record failure without rejecting it.
  Not every signing-secret copy checks that result. See
  [crypto-boundary.md](crypto-boundary.md) for the precise guarantees.
* **Locked memory is a per-process budget the operating system sets.** Each
  secret locks at least one 4 KiB page, and a secret file (an appservice
  token, the LiveKit API secret) is not read at all when its buffer cannot be
  locked. FreeBSD's `default` login class allows 64 KiB (`memorylocked`), which
  is 16 secrets; a server over it refuses the secrets it cannot lock. The FreeBSD rc.d script therefore sets
  `merovingian_limits` to `-l 128m` itself (override it in `rc.conf`). A
  server started any other way on FreeBSD (a login shell, another supervisor)
  needs the limit raised by whoever starts it, for example
  `limits -l 128m merovingian-server --config ...` run as root before the
  privilege drop, or a login class with a larger `memorylocked`. Linux's usual
  8 MiB default is enough for about two thousand secrets.
* The seccomp-bpf allowlist permits `mlock`, `munlock`, `mlockall`,
  `munlockall`, and `getrandom` so libsodium can lock pages and fetch entropy.
* Main alone admits `fchmod(fd, 0600)` for descriptor-bound SQLite permission
  tightening; any other mode is denied. Federation and thumbnail profiles still
  deny all `fchmod`, and path-based chmod remains denied.
  The grant is mode-specific, not file-specific; database admission separately
  validates descriptor ownership/type. See
  [ADR-0129](adr/0129-restrict-main-fchmod-to-owner-only-database-mode.md).
* Main also admits only `umask(0077)`: supervised executables inherit main's
  seccomp across exec and must establish their private startup mask before their
  own sandbox installation. Other masks remain denied in main, and both workers
  deny every umask change once their stricter profiles are installed. Direct
  launches still run the same private-mask startup call. See
  [ADR-0130](adr/0130-admit-only-private-startup-umask-through-main-seccomp.md).

### Configuration and secret file permissions

Before loading configuration or secret files, the bootstrap path validates
POSIX metadata:

* `src/platform/FileMetadataSupport.cpp` reads file kind and mode with `lstat`.
* Configuration and TLS certificate files must be regular files without group
  or other write or any execute bit (`is_secure_config_file`).
* Secret files (master key, TLS private keys, database URI file, SMTP
  password, TURN and LiveKit secrets, application-service
  registration files) must be
  regular owner-read-only, non-executable files with no group/other access
  (`is_secure_secret_file`). Until 0.12.5 the predicate did not actually check
  `owner_write`, so `0600` was accepted despite this line; it now enforces what
  it documents, and operators upgrading from an earlier release need a one-time
  `chmod 0400` on each secret file (see `docs/user-manual.md`).
* Every `appservice.registration_files` entry, which holds the appservice's
  `as_token` and `hs_token`, was added to the startup metadata check in 1.1.3,
  and `load_registration_file` reads it through the descriptor-bound secret
  reader (no symbolic link, owner, mode `0400`, 256 KiB bound, locked memory).
  Before then it was read with a plain `std::ifstream` and no check (CASA G7,
  [ADR-0888](adr/0888-registration-files-are-secret-files-and-every-secret-file-load-is-logged.md)).
  A missing registration file is still allowed; that appservice is left out.
* Every secret-file read is logged as `secret_file.loaded` under the
  `secret_files` module, with the configuration key and path and never the
  content: at info when the file is new or changed, at debug when unchanged
  (ADR-0888).
* `security.secrets.master_key_file` was added to the startup metadata check in
  0.12.13. Before then the file was opened with a plain `std::ifstream` without
  an ownership, symlink, or file-kind check, so a group/world-readable or
  swapped-in master key was silently accepted.
* The `--log-file` path (ISO-6, [ADR-0146](adr/0146-open-the-log-file-without-following-links-and-owner-only.md))
  is opened `O_NOFOLLOW|O_CLOEXEC` and used only when it is a regular file the
  process owns; it is then made 0600 and truncated. A symlink, FIFO, device or
  another user's file is refused and the logger writes no file output.

- **Core-dump policy.** `setrlimit(RLIMIT_CORE, 0)` *and*, on Linux,
  `prctl(PR_SET_DUMPABLE, 0)` must both succeed. The prctl result was discarded
  until 0.12.5: `RLIMIT_CORE=0` stops the kernel writing a core file for an
  ordinary crash, but a `core_pattern` piping to a handler is not bound by the
  process rlimit, so the process image could still be captured while the policy
  reported success. `setrlimit` is POSIX and was only ever applied on the Linux
  path; BSD servers now clamp it too.

## Platform coverage of the hardening controls

The startup self-check runs the same probe on every platform where the control
exists, and reports "not applicable on this platform" only where the mechanism
itself does not exist. Until 0.12.69 the ELF and seccomp checks reported `unknown`
off Linux, so `is_ready()` refused to start every BSD server, on platforms that are
documented Tier 1.

NetBSD is still refused, on purpose. It has no syscall confinement for the thumbnail
decoder, so its seccomp check stays a blocker until it does (ADR-0378). The decoder
itself refuses to run there as well (ADR-0419), so opening the startup gate would not
by itself make NetBSD decode unconfined images.

| Control | Linux | FreeBSD | OpenBSD | NetBSD |
|---|---|---|---|---|
| Privilege drop / filesystem restrictions (`geteuid`) | probed | probed | probed | probed |
| Core-dump policy (`RLIMIT_CORE`) | probed, plus `PR_GET_DUMPABLE` | probed | probed | probed |
| `no_new_privs` | probed | n/a | n/a | n/a |
| Capability bounding | probed | n/a | n/a | n/a |
| ELF hardening (PIE, RELRO, BIND_NOW, noexec stack) | probed | probed | probed | probed |
| seccomp-bpf | probed | n/a | n/a | blocks startup |
| pledge / unveil | n/a | n/a | probed | n/a |
| Capsicum | n/a | probed | n/a | n/a |

### Thumbnail worker sandbox

The out-of-process thumbnail worker decodes untrusted PNG and JPEG bytes, so it
enters a sandbox before reading any input. By that point stdin and stdout are
already open and it needs nothing else for the rest of its life.

| Platform | Primitive |
|---|---|
| Linux | seccomp-bpf syscall allowlist (`platform::apply_decoder_seccomp_filter()`) |
| OpenBSD | `pledge("stdio")` |
| FreeBSD | Capsicum capability mode (`cap_enter`) |
| NetBSD | **none: the worker refuses to decode** — no equivalent in-process primitive |

On NetBSD `apply_decoder_hardening()` refuses with `no platform decoder sandbox`,
before it applies anything, so the worker exits `1` without reading its input and
no thumbnail is produced (ADR-0419). Resource limits alone would leave a decoder
exploit able to read everything the server's uid can, including the master key
file, the database URI file and the TLS keys. The server asks the worker for its
library report once at startup; there the refusal appears as a
`Thumbnail worker libraries not reported` warning. Every thumbnail request is
answered `404` by the ordinary worker-failure path, and no worker is left running.
NetBSD is also refused at server startup (ADR-0378), so today this is a second,
independent barrier. There will be no thumbnails on NetBSD until privilege
separation comes from outside the server process (a dedicated unprivileged user or
a chroot for the worker), at which point the platform ladder gets a NetBSD branch.

The library report the server requests at startup (0.12.45) and `--version` are
answered inside the same sandbox: the worker applies its hardening first and only
then calls libpng or describes either library, and it writes the answer with
`write(2)` as it does a thumbnail, never through iostreams (whose first write makes
the C library `fstat` stdout).

**The Linux profile is its own allowlist, not the general server filter or
the federation worker's filter (fixed 0.12.7).** Before this fix, the
decoder's `harden()` called `platform::apply_seccomp_filter()` — the general
*server* allowlist, which permits `socket`, `connect`, `sendto`, `openat`,
`unlinkat`, `execve`, and `clone` — so on the primary production platform the
decoder was effectively unconfined, while its own source comment claimed a
decoder exploit had "nothing to reach for". `apply_worker_seccomp_filter()`,
added for the federation worker, is **not** a substitute either: it removes
only `execve`/`execveat` and still permits sockets, `openat`, and `clone`,
because the federation worker genuinely needs network and thread creation.
`apply_decoder_seccomp_filter()` is a third, dedicated profile whose
allowlist is the seccomp-bpf equivalent of `pledge("stdio")` — I/O on
already-open descriptors, memory management, the per-thread syscalls glibc
issues from inside `malloc`, signal return, clock reads, and exit — denying
every socket call, every path-based filesystem call, `execve`/`execveat`,
and `clone`/`clone3`/`fork`/`vfork`. All three platforms now confine the
decoder equivalently. `tests/unit/test_seccomp_hardening.cpp` asserts the
decoder profile is strictly tighter than the worker profile on sockets,
`openat`, and `clone`, so a later "simplification" onto the shared filter
fails the suite rather than silently reopening this gap. **The rule this
sets for future code: sandbox profiles are named for the threat they
contain, not for the kind of process that installs them** — a new isolated
child process gets its own profile unless its syscall needs are genuinely
identical to an existing one. See
[ADR-0053](adr/0053-the-thumbnail-decoder-gets-its-own-syscall-profile.md).

**Signal delivery and path-based stat (0.12.93).** Two things the paragraph above
said were denied were not. The decoder profile allowed `fcntl` and `ioctl` for
every command, so a taken-over decoder could set a signal owner and `O_ASYNC` on
its pipe and have the kernel signal any process of the server's uid (the server,
the federation worker) when the pipe was next ready; and it allowed `newfstatat`
and `statx`, which take a path. Now `fcntl` and `ioctl` are argument-filtered in
`argument_check_block`. The decoder has an allowlist (`F_GETFD`, `F_SETFD`,
`F_GETFL`, `F_DUPFD_CLOEXEC`, `F_SETFL` without `O_ASYNC`; `TCGETS`, `FIONREAD`);
the federation worker is killed on exactly the signalling commands (`F_SETOWN`,
`F_SETOWN_EX`, `F_SETSIG`, `F_SETFL` with `O_ASYNC`, `FIOASYNC`, `FIOSETOWN`,
`SIOCSPGRP`, `TIOCSPGRP`) and keeps the rest, because a full allowlist for it was
not proved by a run (ADR-0642). The main server's own profile is unchanged. The
decoder keeps `fstat` and has no `newfstatat` or `statx`: a filter cannot read the
path, and an absolute path is resolved whatever descriptor and `AT_EMPTY_PATH` are
given, so the path forms cannot be made safe by arguments (ADR-0643, which
corrects ADR-0053). `tests/unit/test_seccomp_hardening.cpp` installs the real
filters in forked children and checks each command is killed or allowed. The
parent also reads at most a bounded thumbnail response whatever
`max_decode_output_bytes` is (ADR-0641).

**No terminal for a worker (1.0.1).** A server started from a shell (the
bootstrap-admin step, a debug run) used to hand the federation worker the
shell's terminal as stdin and as its controlling terminal, and the worker
profile allowed `TIOCSTI`, which queues bytes the shell runs when the server
stops. Kernels before Linux 6.2, or with `dev.tty.legacy_tiocsti=1`, honour it.
Now the worker profile also kills `TIOCSTI` and `TIOCLINUX` (the decoder's
allowlist already refused both), the supervisor spawns the worker with
`POSIX_SPAWN_SETSID` and `/dev/null` on stdin, `merovingian-fed-worker` calls
`setsid()` itself first where the C library lacks that flag, and the decoder's
forked child calls `setsid()` before `exec`. Main's profile admits `setsid` for
that reason: a seccomp filter survives `fork` and `exec`, so both calls run under
it. stdout and stderr are kept for
logs; the commands that change a terminal's settings (`TCSETS`, `TIOCSWINSZ`)
stay allowed, which can garble it but run nothing (ADR-0731).
`[terminal_injection]` in `tests/unit/test_seccomp_hardening.cpp` runs both
filters against a pseudo-terminal that is the child's controlling terminal, and
`[worker_session]` in `tests/unit/test_worker_supervisor.cpp` checks what a
spawned worker was given.
* These checks run in `src/main.cpp` before any listener is created.

### Signal handling and graceful shutdown

`src/net/ShutdownSignal.cpp` installs a self-pipe and SIGINT/SIGTERM handlers.
The handler does only signal-safe work: it writes one byte to the pipe and sets
an atomic flag. The main thread unblocks `poll()` and initiates clean shutdown.
`SIGPIPE` is ignored process-wide so a peer that vanishes mid-write cannot
terminate the process (HTTP-5, 2026-09-29 security audit). Before the HTTP-5 fix
this was only true after the first thumbnail was generated, because the sole
`SIG_IGN` sat in `src/media/Thumbnailer.cpp`. OpenSSL's socket BIO writes with
plain `write()` and no `MSG_NOSIGNAL`, so a TLS client that completed the
handshake, sent a partial request head and reset the connection made the
server's 408 write raise SIGPIPE, and the default disposition killed the
homeserver. The plain-HTTP and IPC paths use `MSG_NOSIGNAL` and were never
affected. Every executable (`merovingian-server`, `merovingian-fed-worker`,
`merovingian-thumbnail-worker`, `merovingian-db-migrate`) now calls
`platform::ignore_sigpipe()` (`sigaction(SIGPIPE, SIG_IGN)`,
`src/platform/SignalHardening.cpp`) first thing in `main()`, before any thread
starts and before any seccomp filter exists. A failure is fatal: the server and
`db-migrate` exit with `bootstrap::ExitCode::runtime_start_error` (80), the two
workers exit 1. The lazy `::signal(SIGPIPE, SIG_IGN)` in the thumbnailer is
kept as a second line of defence for the unit and integration tests, which call
the thumbnailer without going through any `main()` of ours.
`tests/unit/test_signal_hardening.cpp` forks a child that resets SIGPIPE to
`SIG_DFL` (so it never inherits a harness `SIG_IGN`), and proves both that the
child is killed without the call and that it survives with it.

### Out-of-process thumbnail worker sandbox

The main server **never** decodes untrusted image bytes in-process. It spawns
`merovingian-thumbnail-worker` via `fork()`/`execve()` (`src/media/Thumbnailer.cpp`
and `src/media/thumbnail_worker_main.cpp`):

* Parent and child communicate through `O_CLOEXEC` pipes (`pipe2()` on Linux,
  `pipe()` + `fcntl(F_SETFD, FD_CLOEXEC)` elsewhere).
* The child `dup2()`s the pipe ends onto stdio, then calls
  `core::close_all_file_descriptors_except()` with a `std::span<int const>` to
  close every inherited fd other than stdio. The span overload is allocation-free
  and async-signal-safe so it can run immediately after `fork()` in a
  multi-threaded parent. The sweep:
  * uses `/proc/self/fd` on Linux;
  * skips `/dev/fd` directory walks on FreeBSD, NetBSD, and OpenBSD (those
    directories contain an entry for every *possible* fd, not only open ones);
  * falls back to a capped `fcntl(F_GETFD)` scan of at most 1024 descriptors.
* The child executes with only `PATH=/usr/bin:/bin`, including the FreeBSD
  descriptor-based `fexecve()` path. Parent environment entries are not inherited.
  Before exec, fd 2 is redirected to an immutable, RAII-owned `/dev/null` sink
  opened before filesystem sandboxing. Its original descriptor is CLOEXEC and
  kept above stdio even when the service starts with stderr closed. A missing
  sink or failed stderr duplication prevents execution with inherited diagnostics.
* Before `execve()` the child sets `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` on Linux
  so a compromised worker cannot escalate through setuid/setcap helpers.
* Inside the worker, `main()` calls `media::apply_decoder_hardening()`
  (`include/merovingian/media/DecoderHardening.hpp`,
  `src/media/DecoderHardening.cpp`) **before reading a single byte of
  stdin**, and it is fail-closed (0.12.13 audit fix): the sequence clamps
  resources, then installs the platform sandbox, and if any applicable
  control fails the worker prints the failed control's name to stderr and
  exits `1` without ever reading its input or invoking libpng/libjpeg-turbo.
  Before 0.12.13, `harden()` discarded every hardening call's result with
  `std::ignore`, so a sandbox that failed to install still let the worker
  decode attacker-controlled bytes completely unconfined, silently. The
  parent (`src/media/Thumbnailer.cpp`) already treats a worker that exits
  before producing output as a normal failed-thumbnail response (malformed/
  empty worker response → HTTP 502), so this fails closed without any
  parent-side change.
  * `RLIMIT_CPU` = 15 s in production release builds, 60 s in non-release builds, 120 s under sanitizers (ASan/UBSan/TSan are slow on CI QEMU);
  * `RLIMIT_FSIZE` = 64 MiB;
  * `RLIMIT_CORE` = 0;
  * `RLIMIT_NOFILE` = 16;
  * `RLIMIT_AS` = 768 MiB in production builds (skipped under sanitizers);
    OpenBSD has no `RLIMIT_AS`, so there the same cap is `RLIMIT_DATA`, which
    on OpenBSD also bounds anonymous `mmap` (how its `malloc` allocates);
  * `platform::apply_decoder_seccomp_filter()` is installed in production
    builds (skipped under sanitizers) — the decoder's own allowlist, not the
    general server filter and not `apply_worker_seccomp_filter()`; see
    "Thumbnail worker sandbox" above and
    [ADR-0053](adr/0053-the-thumbnail-decoder-gets-its-own-syscall-profile.md).
  * Each control's syscall is behind an injectable function table
    (`DecoderHardeningOps`) so `tests/unit/test_media_decoder_hardening.cpp`
    can assert the fail-closed sequencing and the failed-control name for
    every control without actually installing a broken sandbox in the test
    process.
* The parent independently validates the complete PNG signature, the first
  chunk's 13-byte IHDR framing and nonzero, legal dimensions, and their equality
  to the worker's reported dimensions. A malformed or mismatched successful
  response produces 502 without media bytes, content type or dimensions. This is
  fixed-header validation, not parent-side decoding or CRC/image-data validation.
* The worker rejects decoded images when either axis exceeds 4096 or their area
  exceeds the effective pixel budget. Zero requests still use its
  4,096,000-pixel ceiling; positive requests cannot raise that ceiling. The final
  thumbnail and actual crop-fill intermediate share that pixel budget (MED-8).
  Before resampling, the worker checks the rounded fill axes in `uint64_t` and
  uses division to reject excess area before narrowing or allocating. This does
  not add a decoded-axis limit to intermediate images or an aggregate-memory cap.
  After hardening, a prebuilt empty `internal_error` frame lets the main exception
  boundary contain unexpected C++ failures without another string allocation.
  Startup exceptions before that frame exists fail closed without reading input.
  Signals and closed-pipe delivery are not guaranteed by the exception boundary.
  See proposed [ADR-0143](adr/0143-bound-thumbnail-crop-intermediates-by-pixel-budget.md).

### Out-of-process federation worker IPC security

When federation is enabled, `merovingian-server` spawns `merovingian-fed-worker`
and communicates through an `AF_UNIX SOCK_STREAM` socket pair created with
`SOCK_CLOEXEC` before the child is spawned via `posix_spawn`. The worker
inherits the client fd at file descriptor 3 (`--ipc-fd`) and the read end of a
one-shot pipe carrying the IPC auth key at file descriptor 4 (`--ipc-key-fd`,
see below). Both are placed by `posix_spawn_file_actions_adddup2`,
which clears `FD_CLOEXEC` only on the child's copies. Every other fd is
`FD_CLOEXEC` and does not survive the exec. Neither source is
allowed to sit on fd 3 or 4 in main: when one does (for example the socket
pair returns fds 0 and 3 because main runs with stdin closed),
`make_worker_ipc_socketpair` and `make_worker_secret_pipe` first move it past
fd 4 with `F_DUPFD_CLOEXEC`. Until 1.0.1 a third pipe at fd 5 (`--db-uri-fd`)
carried a PostgreSQL worker login; the worker opens no database now, and the
argument is refused as unknown (ADR-0736). A source already on its own target would make
the `adddup2` a same-fd `dup2`, which some libcs treat as a no-op that leaves
`FD_CLOEXEC` set, and the worker would start without that fd; a source on
another target would be overwritten before its own `dup2` ran. The last file
action opens `/dev/null` on the worker's stdin, and the spawn asks for a
session of its own (`POSIX_SPAWN_SETSID`), so the worker never holds the
terminal of the shell that started the server (ADR-0731).

The channel is hardened against a local attacker who gains access to a
separate process on the same host:

* **Authenticated ephemeral encryption** (#318, key handoff redesigned
  0.12.13 finding N1 / [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md)):
  every session uses a fresh `crypto_kx_keypair` pair and
  `crypto_secretstream_xchacha20poly1305` AEAD, and the key exchange itself is
  authenticated — both processes MAC each other's ephemeral public keys (and
  role) with `crypto_auth`, keyed by the same 32-byte IPC auth key, before
  deriving session keys. Through 0.12.12 both processes independently derived
  that key from the operator master-key file (domain-separated label
  `merovingian:ipc-channel-auth:1`), which meant the worker opened the master
  key file itself. As of 0.12.13 **only main ever opens that file**: `WorkerPool`
  derives the auth key once (`crypto::derive_ipc_auth_key`) and
  `WorkerSupervisor::spawn_and_connect` writes exactly those 32 bytes into a
  `pipe2(O_CLOEXEC)` pipe and closes its own write end
  (`make_worker_key_pipe`). The read end stays `FD_CLOEXEC` in main — clearing
  it in the multithreaded parent would let a concurrent spawn inherit the key —
  and an `adddup2` file action places it at fd 4 in the child only
  (`--ipc-key-fd 4`). The worker
  (`federation_worker::read_ipc_auth_key`) reads exactly that many bytes,
  requires EOF immediately after (rejecting a short or long write as
  fail-closed rather than silently truncating or padding), and closes the fd.
  A local process that reaches the inherited ipc-fd without a valid key on the
  key-fd cannot complete the handshake or inject AEAD frames. The session keys
  are never stored or logged; a captured IPC stream is useless after the
  session ends.
* **The worker's own config copy cannot reopen the master key file either**:
  immediately after the key-fd read succeeds, `WorkerEventLoop::run()` calls
  `federation_worker::clear_master_key_file()`, which empties
  `security.secrets.master_key_file` on the worker's in-memory `config::Config`
  before `homeserver::start_runtime()` is ever called — so no runtime code
  path reachable inside the worker, today or added later, has a path string to
  pass to `crypto::load_master_key_material`. See docs/threat-model.md,
  "Operator master key reachable from the federation worker" — part 3 (Linux
  Landlock, below) closes the filesystem-level residual gap this entry used
  to record.
* **No database at all (1.0.1, C44, [ADR-0733](adr/0733-the-federation-worker-opens-no-database-main-sends-it-what-it-reads.md)).**
  The worker's configuration copy is switched to `database.backend=memory` with
  every database location cleared (`federation_worker::clear_database_location`)
  before the Landlock rules are built, and its store is filled by main over the
  IPC channel. A SHARED lock it held on main's SQLite file used to make every
  write in main wait its busy timeout and fail; it now holds no descriptor,
  lock, login or Landlock grant on main's database. The separate PostgreSQL
  worker login of ADR-0062 part 2 is retired with it: main reads no worker URI
  file and hands no credential to the child, and the two configuration keys
  that configured it are refused at parse
  ([ADR-0736](adr/0736-the-retired-worker-database-keys-are-refused-at-parse.md)).
* **Linux Landlock filesystem restriction (ADR-0062 part 3):**
  `federation_worker::main()` calls `platform::apply_worker_landlock()`
  immediately before the worker seccomp filter below (Landlock's three
  syscalls are not on that filter's allowlist — applying Landlock first
  avoids adding a startup-only capability to it permanently) and before the
  event loop starts or handles any inbound request. It queries
  the kernel's Landlock ABI version, builds a rights mask downgraded to
  whatever that ABI supports, and grants exactly the paths
  `platform::build_worker_landlock_rules()` returns, none of which comes from
  the database keys (ADR-0733, ADR-0736), so no database directory is granted
  even to a configuration that still names one: a fixed set of best-effort, read-only or
  read-execute OS-integration paths (CA trust store candidates, resolver
  configuration, NSS/dynamic-linker library directories, timezone data).
  The master key file, the database URI file, TLS private keys and every
  `appservice.registration_files` entry (which hold the appservice tokens) are
  never in the rule set, and the worker refuses to start if any rule covers
  one of them — a rule on a directory grants everything beneath it. The
  secrets are taken from the operator's configuration, not the worker's
  cleared copy. The CA
  grants cover only the certificate stores, never all of `/etc/ssl` or
  `/etc/pki`, which hold the conventional private-key directories. Because a
  seccomp filter survives `execve`, the worker inherits the main server's
  filter, which therefore allows the three Landlock syscalls. When the
  running kernel has no Landlock support
  (older than Linux 5.13, or disabled at boot), the worker refuses to start
  unless `federation.worker.allow_without_landlock=true` is set, which logs
  CRITICAL on every start — mirroring the fail-closed seccomp policy below;
  any other Landlock failure (ruleset creation, a required rule, or
  `landlock_restrict_self` itself) is always fatal regardless of that
  opt-out. See
  [ADR-0062](adr/0062-federation-worker-holds-no-secret-files-secrets-arrive-over-inherited-fds.md),
  part 3, for the allowlist derivation.
* **No peer credentials in transit** (#323): the main process verifies the
  inbound X-Matrix signature itself and forwards only the verified peer identity
  (`origin`/`key_id`/`sig_verified`); the raw peer `access_token` and
  `Authorization`/`X-Matrix` headers are stripped from the `fed_request` frame and
  never cross IPC, so a compromised worker cannot harvest or replay peer
  homeserver credentials. The Ed25519 signing key is never forwarded either, and
  the worker cannot ask main to sign: there is no `sign_request` frame and the
  worker's provider refuses every request (#317, ADR-0078), so a compromised
  worker has neither the key nor a signing oracle. (The outbound `Authorization` header that does cross IPC is our own
  request-bound X-Matrix signature, not a reusable peer credential.)
* **A frame that cannot be written ends the channel** (1.0.1, C44,
  [ADR-0734](adr/0734-a-failed-ipc-write-ends-the-channel.md)): once a frame is
  encrypted the stream has moved on, so a write that fails part way (the 30 s
  send timeout, a peer that stopped reading) marks the channel unhealthy and
  shuts the socket down, and the supervisor replaces the worker (ADR-0323). A
  frame refused before encryption (over the cap) keeps the channel.
* **No filesystem socket path**: the transport is an `AF_UNIX` socket pair
  with no pathname in the filesystem namespace, so there is no socket file
  to impersonate or intercept via filesystem access.
* **SOCK_CLOEXEC**: the socket pair is created `SOCK_CLOEXEC` so it is
  not inherited by any further child processes.
* **Main fetches the answers it acts on itself; the worker's replies are checked** (F-43, ADR-0349): an
  outbound federation call whose answer main does not verify by signature (keys, alias, profile,
  publicRooms, `make_*`, `send_*`, invites, `state_ids`, `hierarchy`, `timestamp_to_event`) goes over
  main's own `OutboundClient`, not the worker, so a compromised worker cannot make main believe what only
  a remote server could say. Main therefore parses more remote responses than before. That is accepted:
  it is the same pinned (`CURLOPT_RESOLVE` after `federation::discover_server`), TLS-verified,
  size-capped libcurl path main already uses for key fetches, `DispatchWorker`, remote media and push
  gateways, so the same syscalls and resolver paths are in main's seccomp allowlist and no filter
  changed. The four backfill fetches, whose PDUs are each verified before storage, stay on the worker
  so the largest remote bodies are still parsed in the sandbox. What does cross the tunnel is checked in
  `WorkerPool::send_outbound_request` (`validate_worker_outbound_reply`): status in 100 to 599, body within
  the request's `max_response_body_bytes`, `error_detail` cut to 256 printable bytes. Inbound
  `fed_response` frames reaching remote peers from the worker are not covered by this and remain a
  residual (`docs/threat-model.md`).
* **Minimal worker environment** (#330): the worker is spawned with an
  explicit minimal environment (`PATH` only) rather than inheriting the parent
  environment, so no parent secret leaked via environment reaches the
  lower-privilege worker child.
* **Bounded IPC frames** (#325): the per-frame cap is 24 MiB
  (`merovingian::ipc::kIpcMaxFrameBytes`) by default, lowered from a prior
  50 MiB cap to bound memory-exhaustion DoS across concurrent workers;
  oversize frames are logged and propagated as send/request failures rather
  than silently dropped: a response over the cap is replaced by a small
  `ipc_error` reply that releases the requester at once instead of leaving it
  to its timeout (F-23, ADR-0368). Response bodies (`fed_response`/`outbound_http_response`)
  are base64-encoded before framing — a fixed 4/3 expansion — instead of raw
  JSON-string escaping, whose expansion depends on the response content and
  could otherwise push a response already at the response cap over the frame
  cap after escaping (issue #342). `WorkerPool` and the worker process each
  independently derive the channel's actual `max_frame_bytes` from
  `security.federation.join_response_max_size` via
  `ipc::frame_bytes_for_response_cap` (main process: `WorkerPool::WorkerPool`;
  worker: `WorkerEventLoop::run`) — both sides parse the same `--config` file,
  so they agree without negotiating the value over the channel itself. The
  24 MiB constant is only the floor used when that config value is at its
  16 MiB-equivalent minimum; raising `join_response_max_size` raises the
  frame cap in lockstep, and both processes must restart to pick up a change
  (see `docs/user-manual.md`).
* **Per-channel in-flight IPC cap** (0.12.13 finding H2 /
  [ADR-0065](adr/0065-cap-in-flight-ipc-requests-per-channel.md)): each
  worker channel is independently capped by
  `federation.worker.ipc_max_in_flight_requests` (default `256`). Main counts
  the requests it has accepted from that channel but not yet finished
  responding to; a request that arrives at the cap is rejected immediately
  with an explicit `main_overloaded` reply. The worker turns that reply into a
  retryable `503 M_UNKNOWN` for the remote server, preserving Matrix retry
  semantics, instead of silently dropping the request or queueing it on an
  unbounded handler pool. The cap is per channel, not global, so one slow or
  abusive worker cannot starve others and a crashed channel's count is released
  with the channel.
* **Bounded IPC dispatch queue** (CRY-2,
  [ADR-0111](adr/0111-bound-the-ipc-dispatch-queue.md)): the in-flight cap is
  applied when a request is dequeued, so the reader thread's queue in front of
  it is bounded separately, by `federation.worker.ipc_max_dispatch_queue_count`
  (default `1024` frames) and `federation.worker.ipc_max_dispatch_queue_bytes`
  (default 128 MiB). A worker that floods past either marks its channel
  unhealthy and the reader stops, so the supervisor replaces the worker instead
  of main buffering without limit. Every IPC socket has a 30 s send timeout, so
  a peer that stops reading cannot pin a writer.
* **A remote server cannot end the channel, and a dead channel is replaced**
  (F-35, F-09, F-08, [ADR-0321](adr/0321-every-ipc-frame-is-valid-utf-8-by-construction.md),
  [ADR-0322](adr/0322-an-authenticated-frame-whose-payload-does-not-parse-fails-one-request.md),
  [ADR-0323](adr/0323-the-supervisor-restarts-a-worker-whose-main-side-channel-failed.md)):
  every frame a process writes is valid UTF-8 (`ipc_json_str` replaces bad bytes;
  the `fed_request` target, header values and body carry non-UTF-8 bytes as
  `<key>_b64`), so remote bytes cannot make a frame the peer's parser refuses.
  Only a failed read (length, short read, AEAD authentication) ends a channel;
  an authenticated frame whose payload does not parse is logged and dropped, and
  the waiter of a response is released at once. If main's side of a channel does
  fail while the worker is alive, the supervisor kills and respawns the worker
  after the usual backoff.
* **The worker cannot signal or re-limit other processes** (ISO-2,
  [ADR-0112](adr/0112-restrict-worker-signals-and-resource-limits.md)): the
  worker seccomp filter has no `kill`, `tkill`, `setrlimit` or `prlimit64`, and
  allows `tgkill` only when its thread-group argument is the worker itself.
  On Landlock ABI 6 and later the ruleset also scopes signals to the worker's
  domain. The worker still shares main's uid, so these filters are what stop
  `kill(getppid(), SIGSTOP)`. `[iso2]` in
  `tests/unit/test_worker_hardening_threads.cpp` runs the real filter in a
  forked child.
* **The worker opens only the socket families it uses** (ISO-8,
  [ADR-0147](adr/0147-filter-worker-socket-families-and-restrict-systemd-address-families.md)):
  `socket()` admits `AF_UNIX`, `AF_INET` and `AF_INET6`; `AF_NETLINK` returns
  `EAFNOSUPPORT` so glibc's `getaddrinfo` address-sorting probe falls back instead
  of killing the worker; any other family (`AF_ALG`, `AF_PACKET`, …) kills it.
  `socketpair()` admits `AF_UNIX` only. Landlock does not govern `connect()` to a
  pathname `AF_UNIX` socket, so give the worker's PostgreSQL role password or
  certificate authentication, not `peer`. `[iso8]` in
  `tests/unit/test_seccomp_hardening.cpp` runs the real filter in forked children.
* **No thread exists before hardening; seccomp is installed with `TSYNC`
  (ISO-1, [ADR-0082](adr/0082-no-thread-may-start-before-process-hardening-seccomp-is-installed-with-tsync.md)):**
  seccomp filters and Landlock rulesets attach to the calling thread only, so
  a thread that already exists when they are installed keeps whatever it had.
  Before this fix the logger's constructor started two writer threads, the
  worker's first `LOG_INFO` constructed the logger before Landlock and the
  worker filter were applied, and those two threads were left with only the
  filter inherited from main, which allows `execve`, `open`, `socket` and
  `connect`. A compromised worker thread could aim a signal handler at one of
  them (`rt_sigaction` and `tgkill` are allowed) and run unconfined, reading the
  master key or `exec`ing a shell. Three controls now close this:
  * **Ordering.** `observability::SingleLog` starts no thread in its
    constructor. Until `start_writers()` is called it writes each line
    synchronously under a mutex (stdout, and the log file when one is open), so
    an early message is neither lost nor able to deadlock. The worker and the
    server call `start_writers()` only after their hardening is applied. The
    server's request pools and its connection dispatcher thread (ADR-0077)
    are likewise created in `serve_until_shutdown`, after the hardening
    self-check has passed.
    Because Landlock has no thread-sync flag on older kernels, this ordering is
    the only thing that confines a thread against Landlock.
  * **`SECCOMP_FILTER_FLAG_TSYNC`.** Every seccomp filter (main, worker and
    decoder profiles) is installed with the `seccomp(2)` syscall and
    `SECCOMP_FILTER_FLAG_TSYNC`, so any thread that already exists is confined
    in the same call. A failure, including `TSYNC` reporting a thread it could
    not synchronise, is fatal; there is no fallback to a per-thread install.
  * **Self-check reads every task.** `platform::probe_seccomp_status()` reads
    `/proc/self/task/<tid>/status` for every task and reports
    `Seccomp: 2` and `NoNewPrivs: 1` only if all of them have both. Reading
    `/proc/self/status` alone reports the thread-group leader and cannot see an
    unconfined sibling. A task that cannot be read or parsed counts as
    unconfined.
  `tests/unit/test_worker_hardening_threads.cpp` covers both properties in a
  forked child against the real kernel: a thread created before hardening is
  killed on `execve` and every task reports the confined state, and a logger
  that logged before hardening has created no thread, so the writers it starts
  afterwards inherit Landlock and seccomp and cannot open the master key path.
  A kernel without seccomp or Landlock makes those scenarios SKIP with a
  message rather than pass.
* **Worker-specific seccomp + runtime hardening** (#319): the worker applies,
  in order and each fail-closed, the core-dump policy (`RLIMIT_CORE` 0 and
  `PR_SET_DUMPABLE` 0), `PR_SET_NO_NEW_PRIVS` and the capability-bounding-set
  drop, then installs a stricter seccomp-bpf filter (on top of the inherited server filter) that
  denies `execve`/`execveat`/spawn-oriented `clone` — the worker never execs or
  spawns, so those syscalls are unreachable in normal operation and kill the
  worker on attempted abuse. This sequence (`apply_worker_hardening()` in
  `src/platform/RuntimeHardening.cpp`) is Linux-only, gated by
  `federation.worker.apply_hardening` (default `true`). **Fail-closed on
  other platforms (0.12.1):** on FreeBSD/OpenBSD/NetBSD there is no
  in-process worker sandbox equivalent to seccomp, and until 0.12.1
  `apply_worker_hardening()` silently reported success there regardless —
  the worker logged "runtime hardening applied" and ran fully unsandboxed.
  It now returns a fail-closed rejection
  (`worker_hardening_unavailable_decision()`) naming the unavailable
  controls, and the worker refuses to start. The server's first spawn then
  fails its IPC handshake and the server exits with status 80, rather than
  ever accepting unsandboxed federation traffic. An operator who accepts the
  risk can still run the worker there by setting both
  `federation.worker.apply_hardening=false` and
  `federation.worker.allow_without_landlock=true`: the worker applies Landlock
  first, whatever `apply_hardening` says, and refuses to start without it
  unless the second key is set. The key works on Linux too; keeping it is
  the owner-agreed CASA exception E3, and both processes log it at CRITICAL
  on every start (ADR-0894). Or run a
  non-federating server, which starts no worker, with
  `security.federation.enabled=false` (ADR-0377).
* **ASan exit-time leak check disabled in the worker (#319):** the worker
  filter denies `ptrace` — an escalation primitive a compromised worker must
  never possess. AddressSanitizer's exit-time LeakSanitizer suspends all
  threads with `ptrace` (`StopTheWorld`) before scanning; with `ptrace`
  denied the tracer is killed and the scan spins forever, so the worker would
  never exit and the supervisor's `waitpid` would hang. The worker therefore
  defines `__asan_default_options()` returning `detect_leaks=0` (guarded to
  ASan builds, C linkage at global scope). This affects only sanitised test
  builds — production builds compile the guard out — and only the worker; the
  main process retains full ASan/LSan coverage, and the worker's correctness
  is covered by its own unit and integration tests.
* **WorkerSupervisor isolation**: the supervisor thread monitors the child
  pid with `waitpid`. If the worker exits unexpectedly the supervisor
  closes the channel and respawns — the main process never acts on a
  half-open or unauthenticated channel.
* **PDU write authority**: the worker does not write accepted PDUs to the
  database directly. It sends a `pdu_ingest` call back to the main process
  over the IPC channel; only the main process writes to the persistent store
  and advances the authoritative `stream_ordering` counter.

## Platform-specific defences

### Linux

Linux receives the richest set of in-process controls.

| Defence | Implementation | Notes |
| --- | --- | --- |
| seccomp-bpf syscall allowlist | `src/platform/SeccompHardening.cpp` | Installed in `main.cpp` before listeners bind and inside the thumbnail worker, always with `SECCOMP_FILTER_FLAG_TSYNC` so every existing thread is covered (ADR-0082). |
| Architecture guard | `src/platform/SeccompHardening.cpp` | Filter starts with an `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64` guard and fails closed on unsupported architectures. |
| Fail-closed default | `src/platform/SeccompHardening.cpp` | Unlisted syscalls return `SECCOMP_RET_KILL_PROCESS`. |
| No new privileges | `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` | Applied by `apply_seccomp_filter()` and `apply_runtime_hardening_controls()`. |
| Capability bounding set drop | `apply_linux_capability_bounding_set()` | Calls `prctl(PR_CAPBSET_DROP, cap, ...)` for every capability. |
| Core dump policy | `apply_linux_core_dump_policy()` | `setrlimit(RLIMIT_CORE, {0, 0})` and `prctl(PR_SET_DUMPABLE, 0)`. |
| Self-check probes | `src/platform/HardeningSelfCheck.cpp` | Confirms `Seccomp: 2` and `NoNewPrivs: 1` for every task under `/proc/self/task`, `PR_GET_NO_NEW_PRIVS`, and `RLIMIT_CORE == 0`. |
| Ignored SIGPIPE | `src/platform/SignalHardening.cpp` | `platform::ignore_sigpipe()` is the first call in every executable's `main()`. |
| Fixed allocator thresholds | `src/platform/AllocatorThresholds.cpp` | `platform::fix_allocator_thresholds()` bounds the free memory that glibc keeps for each thread; called in `main()` of the server and the federation worker (ADR-0911). |
| systemd sandboxing | `packaging/systemd/merovingian.service` | `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `SystemCallArchitectures=native`, `MemoryDenyWriteExecute=true`, `UMask=0077`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictNamespaces=true`, `ProtectKernelTunables=`/`Modules=`/`Logs=`, `ProtectControlGroups=`, `ProtectClock=`, `ProtectHostname=` (ISO-8, ADR-0147), `ProtectProc=invisible`, `LimitNOFILE=65536`, `TasksMax=4096`, `TimeoutStopSec=300s` and a `SystemCallFilter` that is `@system-service` plus every call the processes' own seccomp filters allow (ADR-0499; `WatchdogSec` is absent because the server never calls `sd_notify`), etc. |

The seccomp-bpf filter is deliberately narrow: it allows only the syscalls the
runtime actually needs. The filter is installed in `main.cpp` before
`start_client_server` is called, so the database layer (SQLite) runs under the
filter from its first access onwards.

**Filesystem syscalls in the allowlist** — the filter permits the following
filesystem-mutating calls because SQLite requires them for correct operation:

| Syscall | Reason |
| --- | --- |
| `ftruncate` | WAL file truncation during checkpoints and journal rollback. |
| `unlink`, `unlinkat` | Journal file deletion on commit in DELETE journal mode. |
| `rename`, `renameat`, `renameat2` | Atomic commit in some SQLite configurations; `std::filesystem::rename`. |
| `fstatfs`, `statfs` | Device sector-size probe during WAL-mode open. |
| `fallocate` | `posix_fallocate(3)` path: SQLite pre-allocates database and WAL file space; glibc maps this to `fallocate(2)` on filesystems that support it. |

The path-based `truncate`, `chmod`, `fchmodat` and plain `mkdir` calls remain
blocked. `fchmod` and `umask` are not on the unconditional allowlist either:
main alone admits `fchmod(fd, 0600)` and `umask(0077)` (ADR-0129, ADR-0130), and
every other mode or mask is denied. `mkdirat` is allowed for
`std::filesystem::create_directories`. The service-manager sandbox
(`ProtectSystem=strict`, writable paths limited to `/var/lib/merovingian` and
`/run/merovingian`) bounds what `unlink`/`rename`/`ftruncate`/`fallocate` can
actually reach.

**glibc per-CPU and synchronisation syscalls** — allowed because modern glibc
(2.31+–2.35+) calls these from `malloc`, thread initialisation, process spawning,
and after `fork()`:

| Syscall | Nr (x86-64/aarch64) | Reason |
| --- | --- | --- |
| `clone3` | 435 | glibc 2.34+ uses `clone3` instead of `clone` for `pthread_create` and `posix_spawn`. Not defining `__NR_clone3` in the build headers silently omits this entry and causes SIGSYS at the first thread or process creation after seccomp is applied. |
| `close_range` | 436 | glibc 2.34+ `posix_spawn` uses `close_range` in the child to close inherited file descriptors before `exec`. The child inherits this filter, so the entry must be present even though only the child calls it. |
| `faccessat2` | 439 | glibc 2.33+ uses `faccessat2` (Linux 5.8+) for `faccessat()` calls with `AT_SYMLINK_NOFOLLOW` or `AT_EACCESS` flags. `getaddrinfo` and NSS module probing trigger this on Fedora 36+ hosts. |
| `rseq` | — | glibc 2.35+ registers a per-thread restartable-sequence area after `fork()`. glibc 2.36+ also uses `rseq` inside the `malloc` per-CPU cache. |
| `membarrier` | — | glibc 2.31+ issues `MEMBARRIER_CMD_PRIVATE_EXPEDITED` from the `malloc` fast path on multi-processor systems. |
| `getcpu` | — | Returns the running CPU/NUMA node; used by glibc's per-CPU TLS and `malloc` implementation. |

**Runtime-instrumentation syscalls** — allowed because sanitiser-instrumented
binaries use them after the filter is installed. The federation worker inherits the
server's seccomp filter across `execve`, so any syscall the sanitizer runtime
needs in the child must also be present:

| Syscall | Nr (x86-64/aarch64) | Reason |
| --- | --- | --- |
| `personality` | 135 | ThreadSanitizer calls `personality(ADDR_NO_RANDOMIZE)` in the worker after `execve` to disable ASLR for deterministic shadow-memory layout. Blocking it kills the child with SIGSYS before the IPC handshake completes. |

`personality` is gated behind `__has_feature(thread_sanitizer)` / `__SANITIZE_THREAD__`
in both the main and worker allowlists (#428): it is compiled into the filter only for
TSan builds. A production build must never carry it — `personality(ADDR_NO_RANDOMIZE)`
lets a caller with arbitrary code execution disable ASLR, weakening a core exploit
mitigation the platform self-check otherwise enforces.

**Build-header caveat** — `clone3`, `close_range`, and `faccessat2` were added in
Linux 5.3, 5.9, and 5.8 respectively. Kernel headers shipped with older build
environments (e.g. Ubuntu 20.04 `linux-libc-dev` at 5.4) may not define the
corresponding `__NR_*` macros; a naive `#ifdef __NR_clone3` guard would silently
drop the entry. The filter uses an `#elif defined(__x86_64__) || defined(__aarch64__)`
fallback with the raw numeric constant for each of these three syscalls, paralleling
the pattern already used for `SECCOMP_RET_KILL_PROCESS`.

### FreeBSD / NetBSD / OpenBSD (BSD)

Merovingian builds and runs on all three BSDs. OpenBSD and FreeBSD have full
in-process sandbox support; NetBSD is served by the portable service-manager
profile.

#### OpenBSD — `pledge(2)` + `unveil(2)`

`apply_runtime_hardening_controls()` (called from `start_client_server()`) first plans
every `unveil(2)` call with `openbsd_unveil_rules()`. If any listed path is missing
and so is the directory it would be created in, `unveil` would fail with `ENOENT`.
In that case no call is made and the control reports failure. The first `unveil`
hides the rest of the filesystem and cannot be undone, so a failure partway used to
leave the process seeing only the paths before it (ADR-0162). The calls are:

1. `unveil(path, "rx")` for every path in `filesystem.read_only_paths` (e.g.
   `/usr`, `/etc/merovingian`).
2. `unveil(path, "rwc")` for every path in `filesystem.writable_paths` (e.g.
   `/var/lib/merovingian`, `/var/run/merovingian`, `/tmp`). `/tmp` is included
   because SQLite writes its temporary files (large sorts, temporary tables,
   `VACUUM`) to the first usable directory of: `sqlite3_temp_directory` (never
   set by the server), `$SQLITE_TMPDIR`, `$TMPDIR`, `/var/tmp`, `/usr/tmp`,
   `/tmp` and the working directory. Unveil hides every directory not listed
   above, so SQLite skips them, and `/tmp` is listed so one is always usable. SQLite opens each one `O_EXCL|O_NOFOLLOW` under a
   random name and unlinks it at once. Nothing else in the server writes to
   `/tmp`; thumbnails pass through pipes.
3. `unveil("/etc/ssl", "r")` — LibreSSL CA bundle for outbound TLS.
4. `unveil(NULL, NULL)` — locks the vnode allowlist.
5. `pledge("stdio rpath wpath cpath flock inet unix dns proc exec", NULL)` — the
   `proc exec` promises allow `fork()`/`exec()` for the thumbnail worker;
   `unix` allows the AF_UNIX IPC channel to the federation worker. The optional clamd socket (ADR-0565) is not reachable under `unveil`, so the server refuses `security.media.clamd_socket_path` on OpenBSD, and on FreeBSD where Capsicum forbids connecting by path (ADR-0566); Linux (seccomp allows AF_UNIX `socket`/`connect`) and NetBSD are supported.

`openbsd_pledge_is_active()` returns `true` after step 5. The final startup
hardening self-check runs in `run_server()` after `start_client_server()` has
applied the BSD profile, so the snapshot reflects the post-apply state.

#### FreeBSD — Capsicum `cap_enter(2)`

FreeBSD Capsicum capability mode forbids opening files by path after `cap_enter()`.
The call therefore happens *after* all resources are open:

1. `apply_runtime_hardening_controls()` validates the BSD profile and returns
   accepted without calling `cap_enter()`.
2. TCP listeners bind, TLS certificates load, and the federation worker is
   spawned via `posix_spawn()` (path-based — must run before capability mode).
3. `run_server()` in `main.cpp` pre-opens the thumbnail worker binary with
   `open(path, O_RDONLY | O_EXEC | O_CLOEXEC)` and stores the fd in
   `RuntimeMediaConfig::thumbnail_worker_fd`.
4. `apply_freebsd_capsicum_capability_mode()` calls `cap_enter()`.
5. The child process (thumbnail worker) uses `fexecve(fd, argv, environ)` instead
   of `execv(path, argv)` because opening the binary by path is now forbidden.

`freebsd_capsicum_is_active()` probes `cap_getmode(2)`. The final startup
hardening self-check runs in `run_server()` after `cap_enter()` has been called,
so the snapshot reflects the confined state.

The federation worker's supervisor spawns by path, so it cannot restart a worker
that dies after `cap_enter()`. Federation answers 503 and each attempt logs a
warning until the server is restarted (ADR-0377).

#### NetBSD and other BSDs

No in-process sandbox primitives are implemented, and a NetBSD server refuses to
start: its seccomp check stays `unknown` until the thumbnail decoder has real
confinement (ADR-0378). The thumbnail worker refuses to decode on NetBSD
(`no platform decoder sandbox`, ADR-0419): there are no thumbnails there. The `rc.d` scripts only select the service user.

* The portable `setrlimit` gates are validated by the BSD hardening profile, and
  the thumbnail worker applies `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_CORE`,
  `RLIMIT_NOFILE`, and `RLIMIT_AS` (`RLIMIT_DATA` on OpenBSD, which has no
  `RLIMIT_AS`).
* The thumbnail worker fd sweep uses the capped `fcntl(F_GETFD)` fallback on
  every BSD instead of walking `/dev/fd`.
* Service-manager scripts apply the privilege drop and filesystem restrictions:
  * OpenRC: `packaging/openrc/merovingian` (`command_user=merovingian:merovingian`,
    `directory=/var/lib/merovingian`).
  * FreeBSD/NetBSD/OpenBSD rc.d: `packaging/rc.d/merovingian` and
    `packaging/openbsd/rc.d/merovingian` (`merovingian_user`, runtime and state
    directories owned by the service user).

### Portable / other Unix

On platforms that are neither Linux nor a recognised BSD, Merovingian uses the
`portable` hardening profile (`default_portable_hardening_profile()`). The
profile:

* requires that the hardening plan documents privilege drop, filesystem
  restrictions, resource limits, memory locking, random source, and signal
  handling;
* applies **no** kernel-specific syscalls itself;
* relies on the service manager to drop privileges and confine the filesystem.

## Startup hardening self-check

`src/platform/HardeningSelfCheck.cpp` is invoked from `src/main.cpp` after all
platform hardening controls have been applied (seccomp-bpf, Linux capability
bounding / no_new_privs / core-dump policy, OpenBSD pledge/unveil, FreeBSD
Capsicum). Each check reports one of:

* `enabled` — the defence is active;
* `disabled` — the defence was explicitly turned off (hard failure);
* `unknown` — the probe could not confirm the defence (e.g. static binary,
  unsupported kernel).

`run_server()` refuses to start serving traffic unless every check reports
`enabled`. `HardeningSelfCheck::is_ready()` returns true only when there are no
blockers, and `production_blockers()` lists every check that is not enabled.

## Packaging and deployment hardening

The packaging scripts request the same linker hardening that `meson.build`
advertises:

* `scripts/build-deb.sh` and `scripts/build-rpm.sh` pass
  `-pie -Wl,-z,relro -Wl,-z,now`.
* `scripts/build-static-linux.sh` passes `-static-pie -Wl,-z,relro -Wl,-z,now` and
  verifies the resulting binary has no dynamic interpreter.
* The RPM specs (`packaging/rpm/merovingian.spec`,
  `packaging/rhel/merovingian.spec`, `packaging/opensuse/merovingian.spec`)
  pass the same flags and strip conflicting `_FORTIFY_SOURCE` definitions from
  the distribution's `%optflags`.

Every packaging path also asks for an optimised build (0.12.26, audit OPS-5).
Meson builds `debug` (`-O0`) when no buildtype is given, `_FORTIFY_SOURCE` is
only defined when optimising, and the startup self-check refuses to start a
binary whose `FORTIFY_SOURCE` check is not `enabled`. So:

* `scripts/build-deb.sh`, `scripts/build-freebsd-pkg.sh`,
  `scripts/build-netbsd-pkg.sh`, `scripts/build-openbsd-pkg.sh`,
  `scripts/build-static-linux.sh` and the `Dockerfile` pass
  `--buildtype=release`. The RPM specs use the distribution `%meson` macro,
  whose `%optflags` supply `-O2`. `meson.build` keeps Meson's `debug` default
  for development and test builds ([ADR-0148](adr/0148-packaging-paths-pass-buildtype-release-explicitly.md)),
  and warns at configure time when hardening is on at `optimization=0`.
* `tests/tooling/test_packages_workflow.py` fails if any of those scripts, or
  the Dockerfile, configures Meson without `--buildtype=release`.

The `Dockerfile`:

* pins both stages' `debian:trixie-slim` base by the digest of its
  multi-architecture index, so a re-pushed tag cannot change the image;
* builds with libpq, OpenSSL, libpng and libturbojpeg, so the thumbnail worker
  is built rather than silently skipped;
* ships `merovingian-server`, `merovingian-db-migrate`, and both workers
  (`/usr/libexec/merovingian/merovingian-fed-worker`, the path the server
  spawns by default, and `merovingian-thumbnail-worker`), with their runtime
  libraries, and fails the image build if `ldd` finds an unresolved library in
  any of them;
* runs as the unprivileged `merovingian` user. A non-root process cannot drop
  its own capability bounding set, so the container must be started with
  `--cap-drop=ALL` (and should be started with
  `--security-opt=no-new-privileges`), or the `capability bounding` check
  stays `unknown` and the server refuses to start. The systemd unit gets the
  same result from `CapabilityBoundingSet=`.

`scripts/check-startup-hardening-gate.sh` proves a packaged binary actually
passes the gate. It boots the server against a throwaway SQLite config bound
to loopback with a fresh owner-only master key, waits for the final self-check,
and passes only when every check reports `enabled`, the number of `enabled`
checks equals the number the server says it ran, readiness is
`ready=true blockers=0`, the federation worker is spawned and still running a few
seconds later (its own seccomp and Landlock policy applies after it starts, and a
worker killed by it would otherwise go unnoticed while the supervisor restarts it), and
the server then exits 0 on `SIGTERM`. Unless
`--federation-worker` is given it leaves the worker path to the binary's
built-in libexec default, so a pass also proves the package installed the
worker where the server looks for it. Its decisions are covered by
`tests/tooling/test_startup_hardening_gate.py` against a fake server.

### The LiveKit SFU beside the server

The Linux packages install `packaging/systemd/merovingian-livekit.service`
disabled, for an operator-installed `livekit-server` (ADR-0860). LiveKit is a
third-party Go binary that takes media from the internet, so it gets none of the
server's in-process hardening. The isolation is the service manager's and the
file system's:

* it runs as its own `merovingian-livekit` account, never `merovingian`, so it
  cannot read the database, the signing key, the master key or any secret file
  but its own key file;
* the unit sets `NoNewPrivileges=true`, `PrivateTmp=true`, `PrivateDevices=true`,
  `ProtectSystem=strict`, `ProtectHome=true`, empty `CapabilityBoundingSet=` and
  `AmbientCapabilities=`, `LockPersonality=true`, `MemoryDenyWriteExecute=true`,
  `RestrictRealtime=true`, `RestrictSUIDSGID=true`,
  `SystemCallArchitectures=native`, `RestrictNamespaces=true`, the
  `ProtectKernel*`, `ProtectControlGroups=`, `ProtectClock=` and
  `ProtectHostname=` set, `ProtectProc=invisible`, `UMask=0077`,
  `LimitNOFILE=65536`, `TasksMax=4096` and `SystemCallFilter=@system-service`;
* `RestrictAddressFamilies=` adds `AF_NETLINK` to the server's
  `AF_UNIX AF_INET AF_INET6`, because Go lists the host's interfaces over
  netlink to gather ICE candidates;
* the sample `config/livekit.yaml.example` binds the signalling and room-service
  port to `127.0.0.1` and turns off `room.auto_create`, so a token can only join
  a room the server created (ADR-0830);
* `merovingian-livekit-setup` writes the shared secret twice, as
  `/etc/merovingian/livekit-secret` for `merovingian` and
  `/etc/merovingian/livekit-keys.yaml` for `merovingian-livekit`, each `0400`,
  from `/dev/urandom`, never on a command line and never replacing an existing
  file; run again, it refuses a pair that is not two regular files of the right
  owners with mode `0400`.
* the RPM `%post` leaves the unit out of `%systemd_post`, so a host preset
  policy of `enable *` cannot start the SFU before the operator has set it up.
  The Fedora package job in `packages.yml` installs each RPM under exactly that
  policy and fails unless `merovingian.service` comes out enabled (the policy
  ran) and `merovingian-livekit.service` disabled. On openSUSE, where
  `%systemd_post` presets only units `%systemd_pre` marked as new, the spec's
  `%pre` marks `merovingian.service` alone, never the LiveKit unit.
  The OpenRC script has none of the unit's sandboxing, only the account.

`tests/tooling/test_livekit_companion.py` checks the unit, the OpenRC script,
the sample configuration and the package scripts against each other, and runs
the setup helper.

## CI gates

Hardening is exercised by automated tests:

* `tests/unit/test_seccomp_hardening.cpp` asserts the fail-closed default action,
  the architecture guard, that SQLite journal syscalls are allowed, that
  privilege-mutation syscalls (chmod, fchmod, fchmodat, umask, mkdir, truncate) are not
  unconditionally allowed (`fchmod` and `umask` are argument-restricted, ADR-0129/ADR-0130),
  and that `clone3` (435), `close_range` (436), and `faccessat2` (439) are always present in
  the compiled filter regardless of build-time `__NR_*` macro availability.
* `tests/unit/test_file_descriptor.cpp` exercises `FileDescriptor::set_cloexec()`
  and `close_all_file_descriptors_except()`.
* `tests/unit/test_media_thumbnailer.cpp` covers the CLOEXEC pipe path and the
  sandboxed worker round-trip.
* `tests/unit/test_runtime_hardening.cpp` validates profile accept/reject logic,
  including (0.12.1) `worker_hardening_unavailable_decision()` — the pure,
  syscall-free decision builder `apply_worker_hardening()` falls back to on
  non-Linux platforms — proving it is fail-closed rather than a silent
  `accept()`, plus a non-Linux-only scenario exercising
  `apply_worker_hardening()` itself end to end.
* `tests/integration/test_server_startup_hardening_flow.cpp` spawns the real
  `merovingian-server` binary and verifies it either starts under full hardening
  or refuses to start when a control cannot be enabled. As of 0.12.1 the
  "starts under full hardening" branch also issues a real HTTP GET over a
  real TCP socket against the spawned process's client listener and asserts
  a genuine 200 response, plus a post-shutdown connect-refused check — proof
  the process actually serves traffic, not merely that it stays alive. The
  test skips in environments that cannot satisfy every control (for example,
  a `debug` Meson build omits `_FORTIFY_SOURCE`, or a non-root Linux process
  lacks `CAP_SETPCAP` to drop the capability bounding set). To exercise the
  live-serving path, build with `--buildtype debugoptimized` or `release`
  (or `--profile hardened`, which implies `release` + `-Dhardening=true`) and
  run the test as a non-root user that retains `CAP_SETPCAP` (ambient
  capability, `sudo setcap cap_setpcap+ep` on the binary, or a suitable
  container/security profile). **CI gate added in 0.12.1:** the
  `ubuntu-hardened-listener-coverage` job in `.github/workflows/ci.yml`
  builds the `hardened` profile and grants `merovingian-server`
  `CAP_SETPCAP` via `sudo setcap` (GitHub-hosted runners provide passwordless
  sudo) specifically so this scenario reaches its live-serving assertions in
  CI instead of taking the recorded `SKIP` that most other CI jobs still take
  (root containers skip before the server starts).
* `scripts/check-elf-hardening.sh` (0.12.1) statically inspects a built
  binary's ELF headers (PIE, `PT_GNU_RELRO`, `DT_BIND_NOW`, non-executable
  `PT_GNU_STACK`) and fails closed if any is missing — the CI-time
  counterpart to the runtime ELF probe above, needing no live process so it
  runs the same whether the job is root, non-root, or containerized. It reads
  both GNU binutils' and the BSDs' elftoolchain `readelf` output, which print
  the dynamic flags differently (ADR-0757). Run
  against every shipped binary in the `ubuntu-hardened-listener-coverage`
  CI job and per-platform in `.github/workflows/release.yml` via
  `scripts/collect-release-evidence.sh`.
* `scripts/check-startup-hardening-gate.sh` (0.12.26, audit OPS-5) runs the
  real startup gate against what is shipped. In
  `.github/workflows/packages.yml` the `deb` and `debian-pkg` jobs install the
  built `.deb` and run it as the `merovingian` user under
  `setpriv --bounding-set=-all`, and the `docker-image` job builds the
  `Dockerfile` and runs it inside the image with `--cap-drop=ALL
  --security-opt=no-new-privileges`. Since 0.12.69 the `rpm` job does the same as
  the `.deb` jobs on each Fedora image, and the `freebsd-pkg` job installs its
  package and runs it as `nobody`. The OpenBSD and NetBSD package jobs do not
  run it yet.
* The `complement-image` job (0.12.57, ADR-0233) builds `tests/complement/`
  from the trixie package and starts it as Complement does: no `--cap-drop`
  and no `no-new-privileges` flag. The image's root entrypoint drops both
  itself with `setpriv` before it `exec`s the server. The job reads
  `/proc/1/status` and requires a non-root UID, an empty `CapBnd` and
  `CapEff`, and `NoNewPrivs: 1`, then requires the worker to answer federation
  requests with Landlock still required.

Because seccomp/pledge/unveil are permanent in-process, a test executable must
not let `start_runtime()` harden the Catch2 process that runs all its scenarios.
Each Catch2 test executable that links the homeserver library calls
`homeserver::test_only_leave_process_unhardened()` once, during static
initialisation, from `tests/support/UnhardenedTestProcess.cpp`; `start_runtime()`
then skips the plan and logs `hardening.test_disable` at info. The fuzz targets
never start the runtime, so they do not list that file; `hardening-opt-out-tooling`
fails if a fuzz source calls `start_runtime()` or `start_client_server()`. No
environment variable, config key or argument can do this (CASA 6.2.1,
[ADR-0884](adr/0884-only-a-test-executable-can-leave-its-process-unhardened.md)):

* no production source reads an opt-out, and `merovingian-server` always applies
  its Linux runtime controls before the early self-check;
* nothing under `src/` calls the seam, and `merovingian-server` refuses to start,
  at CRITICAL, if it is ever on;
* `hardening-opt-out-tooling` (`tests/tooling/test_hardening_opt_out.py`) fails if
  a production source names the old `MEROVINGIAN_TEST_DISABLE_HARDENING`, if a
  build script or workflow still sets it, if a production source calls the seam,
  or if a built `merovingian-server`, `merovingian-fed-worker` or
  `merovingian-thumbnail-worker` contains the variable's name;
* `scripts/check-startup-hardening-gate.sh` and the live-binary scenario in
  `tests/integration/test_server_startup_hardening_flow.cpp` start the server
  with `MEROVINGIAN_TEST_DISABLE_HARDENING=1` set and require full hardening.

Before version 1.1.3 the server honoured that variable, which turned its
runtime hardening off for anyone who could set its environment (gap G6).

## What is intentionally deferred

The following controls are implemented as service-manager policy rather than
in-process syscalls:

* In-process privilege drop (`setresgid`/`setresuid`) — the server must never run
  as root; the service manager supplies a dedicated user.
* In-process Linux filesystem confinement (Landlock) **for the main
  `merovingian-server` process** — service-manager sandboxing
  (systemd/OpenRC/FreeBSD rc.d) enforces filesystem restrictions; the
  Merovingian hardening profile documents these requirements. The
  **federation worker** is the exception: as of ADR-0062 part 3 (0.12.13) it
  applies its own in-process Landlock ruleset (see "Out-of-process federation
  worker IPC security" above) — the worker is the more exposed, more
  frequently restarted process, so it gets an in-process control the main
  process still relies on the service manager for.
* A platform-specific in-process sandbox for the **federation worker**
  (`merovingian-fed-worker`) on FreeBSD/OpenBSD/NetBSD — unlike the main
  server, the worker has no pledge/unveil- or Capsicum-equivalent hardening
  sequence there. As of 0.12.1 this is a documented, fail-closed gap rather
  than a silent one: `federation.worker.apply_hardening=true` (the
  production default) makes the worker refuse to start on those platforms
  instead of running unsandboxed, and with federation enabled the server exits
  too. An operator can turn federation off with
  `security.federation.enabled=false`. Having confined the worker some other way,
  for example in a jail, they can instead set
  `federation.worker.apply_hardening=false` and
  `federation.worker.allow_without_landlock=true`. The packaged `rc.d` scripts only
  select the service user, and provide no such confinement.

OpenBSD `pledge`/`unveil` and FreeBSD `cap_enter()` are fully wired and exercised
in CI. The startup readiness gate will not pass until every hardening check
reports `enabled`. See [`todos/capability-gaps.md`](todos/capability-gaps.md) for
the current list.
