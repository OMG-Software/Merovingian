# src/platform/ — Platform Hardening Module

Runtime security hardening: seccomp syscall filtering, ELF integrity checks, and file metadata safety.
This module is security-critical. Changes here affect the server's attack surface at the OS level.

## Key files

| File | Responsibility |
|---|---|
| `RuntimeHardening.cpp` | Applies all hardening controls at startup in the correct order |
| `SeccompHardening.cpp` | Builds and installs the seccomp-BPF syscall allow-list (always with `SECCOMP_FILTER_FLAG_TSYNC`), and probes every task's `Seccomp:`/`NoNewPrivs:` state |
| `LandlockHardening.cpp` | ADR-0062 part 3: builds and installs the federation worker's Linux Landlock filesystem ruleset (`apply_worker_landlock`); real syscalls sit behind an injectable `LandlockHardeningOps` table, mirroring `media::DecoderHardeningOps` |
| `LandlockHardeningOps.cpp` | The `LandlockHardeningOps` default constructor: the raw `::syscall` wrappers for the Landlock calls and the kernel ABI structs they pass (Linux only) |
| `SignalHardening.cpp` | `ignore_sigpipe()`: `sigaction(SIGPIPE, SIG_IGN)`, called first in every executable's `main()` (HTTP-5) |
| `AllocatorThresholds.cpp` | Fixes glibc's trim and mapping thresholds at 1 MiB, called first in `main()` of the server and the federation worker (ADR-0911) |
| `HardeningSelfCheck.cpp` | Verifies that hardening controls are active; aborts if a required control failed |
| `ElfProbe.cpp` | Checks ELF binary properties (PIE, stack canaries, RELRO, NX) at startup |
| `FileMetadataSupport.cpp` | Safe file metadata helpers that avoid TOCTOU races, and the one secret-file reader, which logs each load (ADR-0888) |

## Security rules — non-negotiable

1. **Hardening is applied at startup before any network sockets are opened.**
   If you add a new syscall that is blocked by seccomp, add it to the allow-list in
   `SeccompHardening.cpp` — do not disable seccomp.

2. **`hardening_self_check` must pass before serving requests.** `main.cpp` refuses to start
   (`runtime_start_error`) unless `HardeningSelfCheck::is_ready()`, which requires every
   control to be `enabled`. A control reported as `unknown` or `disabled` is a production blocker.

3. **`elf_probe` failures block start-up.** If the probe cannot confirm PIE or RELRO, that
   check is set to `unknown`, which `is_ready()` treats as a blocker. Controls that are not
   enabled are logged through `log_diagnostic` (DEBUG by default) and summarised at start-up.

   The probe reads the running image with `dl_iterate_phdr` and opens no file, because the
   final self-check runs inside Capsicum (ADR-0378).

   Off Linux, `RuntimeHardening.cpp` applies the platform sandbox instead of seccomp:
   OpenBSD `pledge(2)`, and FreeBSD Capsicum capability mode, which `main.cpp` enters after
   the listeners bind. NetBSD has neither, so its seccomp check stays a blocker until the
   thumbnail decoder is confined; do not clear it before then (ADR-0378). The federation worker has its own path (`apply_worker_hardening`);
   see `docs/platform-support.md` and ADR-0041.

   OpenBSD `unveil(2)` calls are planned in full by `openbsd_unveil_rules()` before the first
   is made, and none is made if one would fail (ADR-0162): the first call hides the rest of the
   filesystem and none can be undone. Apply any new sequence of irreversible restrictions the
   same way.

4. **File paths from config must be validated** before use in `FileMetadataSupport.cpp`.
   Never pass user-supplied paths to `open()` or `stat()` without validation.

5. **`apply_worker_landlock` is Linux-only, worker-specific, and fail-closed like
   `apply_worker_hardening`.** It is called from `federation_worker::main()`
   before the worker seccomp filter (Landlock's syscalls are not on that
   filter's allowlist) and before the event loop starts or
   handles any inbound request. Any failure other than "this kernel has no
   Landlock" (ENOSYS/EOPNOTSUPP/ABI < 1) is always fatal, even when
   `federation.worker.allow_without_landlock=true` — see ADR-0062 part 3.
   Add a path to the allowlist only in `build_worker_landlock_rules()`,
   as a documented, best-effort fixed system path — never hard-code a secret
   file path there, and never derive a rule from the database keys: the
   worker opens no database, and the rules grant no database directory even
   when the config passed in still names one (ADR-0733, ADR-0736).

6. **No thread may exist before Landlock and the seccomp filter are installed (ISO-1,
   [ADR-0082](../../docs/adr/0082-no-thread-may-start-before-process-hardening-seccomp-is-installed-with-tsync.md)).**
   Both attach to the calling thread only, and Landlock has no thread-sync flag on older
   kernels, so a thread started earlier escapes it. The logger is the usual culprit:
   `SingleLog` starts no thread until `start_writers()`, which the worker and the server call
   only after hardening. Before adding any code that starts a thread (a pool, a timer, a
   library helper), check it cannot run before a hardening call in any process that hardens
   itself.
7. **Every seccomp filter is installed with `SECCOMP_FILTER_FLAG_TSYNC`, through the
   `seccomp()` syscall, and any result other than 0 is a failure** (with TSYNC the kernel
   returns the id of a thread it could not synchronise, which is positive). Never add a
   fallback that installs on the calling thread only, and never install with flags 0.
8. **The self-check inspects every task.** `probe_seccomp_status()` reads
   `/proc/self/task/<tid>/status` and reports `seccomp_active` only when all tasks have
   `Seccomp: 2` and `NoNewPrivs: 1`; a task that cannot be read counts as unconfined.
   `/proc/self/status` shows only the thread-group leader and must not be used for this. Note
   that after `apply_worker_landlock()` the worker cannot open `/proc`, so the worker does not
   run this probe itself; the forked test in `tests/unit/test_worker_hardening_threads.cpp`
   covers it.
9. **`ignore_sigpipe()` is the first call in every executable's `main()`** (server,
   federation worker, thumbnail worker, `db-migrate`), before any thread and before any
   seccomp filter, and a failure exits non-zero. It is not an optional control: OpenSSL's
   socket BIO writes without `MSG_NOSIGNAL`, so the default disposition lets one TLS client
   that resets its connection kill the process (HTTP-5).

10. **A seccomp profile that allows `fcntl` or `ioctl` filters the command (ADR-0642).** A descriptor with a signal
   owner and `O_ASYNC` signals any process of the same uid when it is next ready, which is the one kill route a profile
   without `kill`/`tgkill` still leaves. `argument_check_block` kills `F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG`, `F_SETFL`
   with `O_ASYNC`, `FIOASYNC`, `FIOSETOWN`, `SIOCSPGRP` and `TIOCSPGRP` in the worker profile, and gives the decoder an
   allowlist of commands. The worker profile also kills `TIOCSTI` and `TIOCLINUX`, which write into a terminal
   (ADR-0731); never allow either in any profile, whatever the kernel's `legacy_tiocsti` setting. A new command for the
   decoder is added there with a test in `test_seccomp_hardening.cpp` that runs the real filter in a forked child.
   Main's profile admits `setsid` (ADR-0731): a spawned child runs under main's filter for its whole life (a filter
   survives `fork` and `exec`, and the child's own filter only adds restrictions), so a call a child makes, before
   `exec` or before its own filter, must be on main's list. Test a spawn path with main's filter installed, never only
   without it. The decoder has no `newfstatat` or `statx` (ADR-0643): a filter cannot read
   a path, so only `fstat` is safe.

11. **Nothing read at run time turns the runtime hardening plan off (CASA 6.2.1,
    [ADR-0884](../../docs/adr/0884-only-a-test-executable-can-leave-its-process-unhardened.md)).** No environment
    variable, config key or argument may skip `apply_runtime_hardening_controls` or the seccomp filter in
    `merovingian-server` or a worker. The only way to leave a process unhardened is
    `homeserver::test_only_leave_process_unhardened()`, which only `tests/support/UnhardenedTestProcess.cpp` calls and
    which `main.cpp` refuses to run with. `hardening-opt-out-tooling` fails if a production source names the old
    `MEROVINGIAN_TEST_DISABLE_HARDENING` or calls the seam. A test that needs a hardened process spawns the real binary
    (`tests/integration/test_server_startup_hardening_flow.cpp`) or forks a child.
12. **Every secret file is read through `read_secure_secret_file` or `read_secure_secret_line`, with its name**
   (CASA 6.7.1, ADR-0888). They open with `O_NOFOLLOW`, require a regular file owned by the effective UID with mode
   `0400` and a size bound on the opened descriptor, read into a locked `SecretBuffer`, and log `secret_file.loaded`
   (`secret_files` module: `name`, `path`, `change`) on success. `name` is the configuration key or flag that names
   the file, never a value from the file. Never read a secret with `std::ifstream`, `fopen` or a raw `read` loop, and
   never log a load from a caller: one line per read, from the reader, is the contract. A refused read logs nothing
   here; the caller reports it. A new secret file also gets a check in `main.cpp` `validate_existing_secret_files`, a
   path in `worker_landlock_secret_paths` (`LandlockHardening.cpp`) and a row in the user manual's secret file access
   policy.

## Platform support

Seccomp is Linux-only. On other platforms (`__linux__` not defined), the seccomp functions
are no-ops. Landlock (`LandlockHardening.cpp`) is likewise Linux-only and, unlike seccomp, is
applied only to the federation worker, not the main process — the self-check adapts accordingly.
Check `docs/platform-support.md` for the per-platform hardening matrix.

## Key docs

- `docs/hardening.md` — full hardening control inventory
- `docs/platform-support.md` — per-OS hardening matrix
- `docs/threat-model.md` — OS-level threat assumptions
