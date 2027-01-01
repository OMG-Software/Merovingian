# Testing Standards

## Mandatory test structure

All tests in The Merovingian must use explicit Given/When/Then structure.

This rule applies to:

- unit tests
- integration tests
- federation tests
- property tests
- fuzz regression tests
- regression suites
- security tests

## Requirements

- Test names must describe observable behavior.
- Setup code is the `Given` phase.
- Trigger/action code is the `When` phase.
- Assertions are the `Then` phase.
- Avoid implementation-detail-oriented naming.
- Prefer one behavioral assertion group per test.
- Security-sensitive code requires negative-path tests.
- A scratch file or directory a test creates gets a unique name from `merovingian::tests::unique_temporary_path()`
  (`tests/support/TempDirectory.hpp`), never a fixed name in the shared temporary directory, and a test that writes
  one checks the write succeeded before using it: another account's leftover file cannot be replaced, and a
  concurrent run would overwrite it (ADR-0753). A test removes what it creates, even when an assertion fails: an
  integration test holds a scratch file in `merovingian::tests::ScratchFile` (`tests/integration/ScratchFile.hpp`),
  which removes it, and a SQLite database's `-wal`, `-shm` and `-journal` files, when it goes out of scope.

## Unit or integration

A unit test exercises one module. A scenario that builds a homeserver runtime (`start_runtime`, `start_client_server`,
`wire_federation_callbacks`) or drives the client-server stack (`handle_client_server_request`,
`handle_client_server_http_request`, `run_client_server_flow`) is an integration test, even when it then calls a single
service function: starting a runtime wires config, the store, the signing key and every service. Such scenarios go in
`tests/integration/test_<name>_flow.cpp`; `scripts/check-unit-test-isolation.sh` fails the suite when a file under
`tests/unit/` names one of those functions (ADR-0593). The directory guides, `tests/unit/AGENTS.md` and
`tests/integration/AGENTS.md`, have the rest of the split.

## Tooling tests that read the sources

A list that documents something in the code (the example configurations' `log_modules` lines, for one) is checked by a
tooling test that reads the code, never against a second list kept by hand in the test. Such a test fails on an argument
it finds but cannot resolve rather than skipping it, and it ignores comments. A form it does not recognise at all is
missed, not failed (ADR-0872), so a change that adds a new form adds it to the scan too; a green run never proves a form
the test does not name was checked. What it skips on purpose it names, in the test and in the documents that describe it.
`ExampleLogModuleListTests` in `tests/tooling/test_example_config.py` is the model: a logger call names its module with
a literal or a string constant in the same file; the only identifiers it skips are `module`, `mod` and `logger` where the
file declares them as string parameters (or copies one into them), and `__func__`; a level method is read only on `SingleLog::instance()` or a reference named `log`
or `logger`; and a new call form or a shared constant is added to the scan in the same change (ADR-0872).

## Concurrency and locking tests

Assert on what a thread holding none of the resource can observe, not on what a
guard reports about itself. A `std::recursive_mutex` answers `try_lock()` with
"yes" to its own owner at any depth, and `std::unique_lock::owns_lock()` is
bookkeeping that a release scope may deliberately leave stale (see
[ADR-0004](adr/0004-release-the-runtime-lock-through-the-mutex-not-a-guard.md)).
Neither distinguishes "the lock is free"
from "one level of it was released" — the distinction three separate
production stalls turned on.

- Probe from another thread and assert on the main thread. Catch2's assertion
  macros are not thread-safe (see "Thread safety tests" in
  `tests/unit/AGENTS.md`).
- Cover the nested case, not only the single-scope one. A primitive that is
  correct in isolation can still be wrong one frame down; that is exactly how a
  defect survived the first round of review on #490.
- Prove a new scenario fails against the unfixed code before trusting it. A
  regression test that passes either way documents nothing.

## Allocations in the runtime's moves

`merovingian-runtime-move-tests` replaces the global `operator new` and fails if `HomeserverRuntime`'s move constructor
or move assignment allocates ([ADR-0994](adr/0994-the-runtimes-move-operations-allocate-nothing.md)). The replacement
applies to the whole program, so do not add it to another test binary, and do not add scenarios that need no allocation
count to this one. In clang's AddressSanitizer and ThreadSanitizer builds the binary counts through the sanitizer's
allocation hook, because those runtimes define `operator new` themselves.

## Password hashing cost in the test binaries

The unit, conformance and integration binaries hash passwords at libsodium's minimum Argon2id cost
([ADR-0510](adr/0510-the-test-binaries-hash-passwords-at-minimum-cost.md)). `-Wl,--wrap=crypto_pwhash_str` sends the
production code's call to `tests/support/RealPasswordHashCost.cpp`, so no production code changes.

- The override refuses any cost but the one production asks for, so a downgrade in `src/auth/Password.cpp` makes every
  registration and login fail rather than go unnoticed.
- `merovingian-password-cost-tests` is linked without the override and proves what the shipped code does.
- A scenario that races another request against a password hash (the window in which the runtime lock is released around
  `crypto_pwhash_str`) pauses the hash with `merovingian::tests::PasswordHashPause`, never by timing it
  ([ADR-0851](adr/0851-a-scenario-that-races-a-password-hash-pauses-the-hash-instead-of-timing-it.md)):
  - arm the pause after the setup's own hashes;
  - declare, in this order, the state the worker writes, the worker's `JoiningThreads`, then the pause. Unwinding then
    releases the hash, joins the worker, and only then destroys what it wrote;
  - `REQUIRE` that `wait_until_hashing(timeout)` returned true;
  - make the competing request, then `release()` and join.

  A window of real cost is not a guarantee: on a loaded sanitizer runner the competing request landed after the change
  had committed, and the scenario failed while testing nothing.
- A scenario that races password *verification* (`crypto_pwhash_str_verify`, which the wrapper does not reach) holds
  `merovingian::tests::RealPasswordHashCost` from its first line. Verifying costs whatever the stored hash was made
  with, so a guard taken after the user registered is too late.
- Do not add a new test binary that registers users without the same link argument and support file, unless it exists to
  see the real cost.

## Scenarios about cost or order

A scenario that proves what work costs, or in what order it is done, never compares measured times and never waits for
time to change a state ([ADR-0997](adr/0997-a-scenario-about-cost-or-order-counts-the-work-and-does-not-time-it.md)).
On a busy machine both fail with correct code.

- Count the work. A read of a JSON document that costs more than `core::unmetered_parse_cost` can be counted, because it
  is refused while there is no parse memory. `tests/unit/test_dispatch_invites.cpp` is the model:
  1. `REQUIRE` that `merovingian::tests::take_free_parse_memory` returned true, and hold its permit until the last
     count is taken. No other thread may parse a costly document in that time: the memory it gives back lets a read
     succeed, and that read is not counted.
  2. Read one such document, and `REQUIRE` that `core::ParseMemoryGate::refusals_on_this_thread()` grew by one.
  3. Take the count before and after the work. Each thread has its own count, so take both on the thread that does the
     work, and assert on the scenario's thread.

  The count includes answers that are refused memory (ADR-0932), so the work must not write one that needs a permit.
- Set the state that depends on time through the type's own functions, which take `now`.

A scenario that proves a timeout is not about cost or order, and may wait for its deadline.

## Socket calls in integration tests

Every socket call in an integration test has a deadline, so a server that never
answers fails one scenario instead of holding the whole binary until meson's
timeout kills it. Connect with `merovingian::tests::connect_within`
(`tests/integration/BoundedConnect.hpp`), never a blocking `::connect()`: on
OpenBSD 7.9 a blocking connect to the test's own in-process listener never
returned. Bound reads and writes with `poll` or `SO_RCVTIMEO`/`SO_SNDTIMEO`.

## Integration test shards

`merovingian-integration-tests` runs as several Meson tests so that the suite's wall time is a fraction of the binary's
(it took 806 s serially on Ubuntu, against under 135 s for every other test). `tests/meson.build` registers:

- `integration-tests-shard-N-of-4` (N = 1..4, one per vCPU of a 4-vCPU CI runner): the scenarios not tagged `[postgresql]`
  or `[serial]`, run with `--order rand --rng-seed <fixed> --shard-count 4 --shard-index N-1`. Catch2 orders scenarios
  randomly with a seed chosen per process and gives a shard a contiguous slice of that order, so every shard must be
  given the same order and a numeric seed, or shards overlap and drop scenarios. The fixed seed spreads the heavy files
  over the shards. Local runs of the binary itself stay randomly ordered.
- `integration-tests-postgresql`: every `[postgresql]` scenario in one process. They share one database
  (`MEROVINGIAN_TEST_POSTGRESQL_URI`), so two processes must not run them at once. It passes
  `--allow-running-no-tests`, for the same reason as `integration-tests-serial` below: without a database nearly every
  scenario it selects skips, and Catch2 exits 4 when all of them do (ADR-0995).
- `integration-tests-serial` (`is_parallel: false`): scenarios tagged `[serial]`, which must run with no other test
  running. The only one probes a free port and lets a spawned `merovingian-server` bind it later; another process's
  sockets could take that port in between. Tag a scenario `[serial]` when it needs a port, or another machine-wide
  resource, to stay free between choosing it and using it. A scenario that reserves a port, closes it and expects
  connection refused is accepted: it would need a listener on that exact port to fail.
  The test passes `--allow-running-no-tests`: Catch2 exits 4 when every test it selects skips, and the one serial
  scenario skips wherever the server cannot start under full hardening. The skip still reaches the skip gate, and
  `integration-shard-coverage` fails a `[serial]` or `[postgresql]` filter that selects nothing (ADR-0951, ADR-0995).
- `integration-shard-coverage`: `scripts/check-integration-shards.sh` lists what the tests above select and fails unless
  every scenario of the binary is selected exactly once. Changing the shard count, seed or filters means changing them
  in the one place `tests/meson.build` defines them; `tests/tooling/test_integration_shards.py` checks the registration.

A scenario that reaches PostgreSQL must carry `[postgresql]` (below), or it would run in a shard beside the others.
`[serial]` and `[postgresql]` are mutually exclusive under this registration: a scenario with both is selected by both
Meson tests, twice, and `integration-shard-coverage` fails.
Scenario files, ports and temporary paths are already per process (ADR-0753; listeners bind port 0), which is why the
shards can run side by side. Each shard writes its own skip report (`<binary>-<pid>.xml`), which
`check_expected_skips.py` reads with the rest. With the PostgreSQL URI set, run `[postgresql]` through the Meson test,
not through several processes of your own.

## Live PostgreSQL scenarios

A scenario that reaches PostgreSQL carries the `[postgresql]` tag, because that tag is the whole of what the
`postgres-integration` job runs ([ADR-0511](adr/0511-a-commit-runs-each-workflow-once.md)). `tests/tooling/test_ci_run_scope.py`
checks for it, but it reads the scenario's own text, so it cannot see a helper that opens a connection for the scenario.

Without a database such a scenario records a Catch2 `SKIP`, never a pass
([ADR-0995](adr/0995-a-live-postgresql-scenario-without-a-database-is-a-recorded-skip.md)):

- Take the URI in the scenario itself from `merovingian::tests::live_postgresql_uri()`
  (`tests/integration/LivePostgresql.hpp`). It skips when `MEROVINGIAN_TEST_POSTGRESQL_URI` is not set or is empty.
  Never read the variable another way, and never use `SUCCEED` and `return`: Catch2 counts that as a pass, and the skip
  gate does not see it.
- A scenario that needs a role takes it from `live_postgresql_runtime_role()` or `live_postgresql_migration_role()`, after
  the URI. One that also runs without a role uses the `optional_` functions. No job lists a skip for a missing role, so a
  job with a database and no role fails.
- Add the scenario to the `no-postgresql` group of `tests/expected_skips.json`. Every job without a database names that
  group. `coverage` and `postgres-integration` have one and must not, so a job that loses its database fails.

`expected-skips-tooling` fails on a scenario that does not follow these rules, on a group that does not match the
scenarios, and on a job that names the group when its workflow sets the URI (or does not name it when the workflow does
not). A `[postgresql]` scenario that reaches no database is named in that test's `NEEDS_NO_DATABASE`.

### The upgrade fixture

`tests/fixtures/upgrade/<release>/` is a database the previous series' last release wrote through its own
HTTP API (ADR-0216), and `test_database_upgrade_flow.cpp` opens, migrates and serves it on SQLite and on
PostgreSQL (the `[fixture]` scenarios). Those scenarios read every ID, token and key from `manifest.json`, never
name one, and never regenerate the fixture with current code. The scenarios assert what opening the database does:
when the schema has changed since that release (1.1.0 adds migration 002), they assert the step was applied, and while it has
not, the migration is a no-op and they must not claim to prove a step that does not exist. The PostgreSQL
scenario carries `[postgresql]` and skips without `MEROVINGIAN_TEST_POSTGRESQL_URI`.

### Scenarios that need a quiet store

The database behind `MEROVINGIAN_TEST_POSTGRESQL_URI` must have the encoding `UTF8`, so make its cluster with
`initdb --encoding=UTF8`: the server refuses to open any other (ADR-0900).

The live PostgreSQL scenarios share one database (`MEROVINGIAN_TEST_POSTGRESQL_URI`),
and a runtime started on it replays the durable queues earlier scenarios left there
(the dispatch worker's `federation_transactions`, the retry job's `deferred_pdus`). Those
background workers then write to the store whenever a retry falls due. A scenario that asserts
on every write the store commits (`enable_statement_capture` and an empty
`captured_statements`), or that needs an empty schema, runs on a database of its own:
`merovingian::tests::ScratchPostgresqlDatabase`
(`tests/integration/ScratchPostgresqlDatabase.hpp`), declared before anything that
connects to it so it is dropped last. Do not narrow the assertion instead, by
filtering statement names, stopping a worker or capturing one thread only: each of
those also hides a write the code under test makes (ADR-0227).

## Live client-server probes

Tests that exercise an authenticated endpoint on a deployed Merovingian server
must be guarded by the build_live_tests option and read a short-lived access
token from an environment variable. They must skip when the token is absent,
never log the token or response content, and use a unique client-controlled
identifier when the endpoint supports one. The Sliding Sync live probe uses
MEROVINGIAN_LIVE_ACCESS_TOKEN.

## Conformance tests

- Matrix conformance and spec-facing tests must cite the exact spec version they
  are pinned to.
- Each conformance test file should carry a prominent comment stating that a
  failure means the implementation must be fixed before the assertion is
  weakened or removed.
- Each scenario should cite the relevant spec URL or section immediately above
  the scenario.
- If a conformance expectation changes, the test comment must cite the newer
  spec section that justifies the change.

## Complement

Complement, the external Matrix homeserver suite, runs against the release
package in the image under `tests/complement/` (ADR-0233). Its rules are in
`tests/complement/AGENTS.md`. In short: only the release package goes in, the
server runs unprivileged after a root entrypoint drops everything, and the
config departs from the defaults only where Complement's contract forces it,
plus the optional parts of the encryption policy and rate limits. A full run is a pre-release step,
not a per-PR gate (`docs/todos/production-milestone.md`). Every branch run of
`packages.yml` boots the image without Complement (`complement-image`), and
`tests/tooling/test_complement_image.py` tests its scripts directly. A run is
green by `scripts/summarise_complement.py`'s verdict over
`tests/complement/skip-list.toml`, never by `go test`'s exit status (ADR-0234).

## Fuzz testing

Fuzz targets live in `tests/fuzz/` and are built only when `-Dbuild_fuzz=true` is
passed to Meson. They require clang — libFuzzer is a compiler-rt component not
available with GCC.

### Running locally

```bash
sh scripts/run-fuzz-targets.sh --builddir build-fuzz --duration 60
```

Options:
- `--duration <seconds>` — per-target wall-clock budget (default 120)
- `--runs <count>` — libFuzzer `-runs=` cap; useful for quick smoke checks
- `--builddir <path>` — Meson build directory (default `build-fuzz`)

Each target runs under ASan + UBSan with `abort_on_error=1`. The working corpus
accumulates in `build-fuzz/fuzz-corpus/<target>/` across runs.

### Seed corpus

Checked-in seeds live in `tests/fuzz/corpus/<target>/`. The run script copies
them into the working corpus before each run so CI always starts from known-good
inputs. Seeds should be short, valid inputs that exercise distinct parse paths —
the fuzzer extends them automatically through mutation.

### CI schedule

| Trigger | Duration per target |
|---|---|
| Pull request / push | 120 s |
| Weekly (Sunday 02:11 UTC) | 900 s |

The `fuzz` workflow uploads the working corpora and any crash artifacts
(`crash-*`, `leak-*`, `timeout-*`) as a GitHub Actions artifact retained for
14 days.

### Adding a new target

1. Create `tests/fuzz/fuzz_<surface>.cpp` — one `LLVMFuzzerTestOneInput` that
   feeds raw bytes into a single parsing surface. Do not assert specific output;
   assert only that the call does not crash or loop.
2. Register the executable in `tests/fuzz/meson.build` with `fuzz_sanitizer_args`
   for both `cpp_args` and `link_args`. List all transitive static libraries
   explicitly in `link_with` (Meson does not propagate `link_with` from static
   libraries to executables). If the target's library calls into `observability_lib`
   (e.g. `diagnostic_log_summary`), add both `observability_lib` and `platform_lib`
   to `link_with` — `observability_lib` references `platform::HardeningSelfCheck`.
3. Add `run_target <name> "$builddir/tests/fuzz/<name>"` to
   `scripts/run-fuzz-targets.sh`.
4. Add at least two seed files to `tests/fuzz/corpus/<target>/`.
5. Update the target table in `tests/fuzz/CLAUDE.md`.

### Handling a crash finding

When the fuzzer finds a crash:

1. Minimise the input with `<target> -minimize_crash=1 crash-<hash>`.
2. Add the minimised bytes as a regression test in
   `tests/unit/test_<surface>.cpp`:

```cpp
SCENARIO("fuzz regression: <brief description>", "[<surface>][fuzz][regression]") {
    GIVEN("the crashing input") {
        // ...
        WHEN("parsed") {
            // ...
            THEN("it does not crash or produce undefined behaviour") {
                // ...
            }
        }
    }
}
```

3. Add the minimised input to `tests/fuzz/corpus/<target>/` so CI never
   regresses on it.
4. Fix the underlying bug before merging.

## Federation worker outbound IPC tests

`WorkerPool::send_outbound_request`, `FederationProxy::send_outbound_request`, and the
`outbound_http_request` branch in `WorkerEventLoop::run` can only be exercised by spawning
real worker processes over a live IPC channel. These paths belong in
`tests/integration/test_federation_worker_flow.cpp` under the
`MEROVINGIAN_TEST_FEDERATION_WORKER` guard.

The canonical pattern for an outbound IPC scenario is:
1. Construct a `WorkerPool` (or `FederationProxy`) with the real worker binary.
2. Wait for `pool.healthy()` or a `sleep_for(2s)` warm-up.
3. Build an `http::OutboundRequest` with a quick-failing `pinned_addresses` entry
   (e.g. `"host:port:127.0.0.1"` where port 9 is the discard port — ECONNREFUSED in < 1 ms).
4. Call `send_outbound_request()` and `REQUIRE_FALSE(result.ok)`.

For stopped-pool coverage: start a healthy pool, call `pool.stop()` to clear
`workers_`, then call `send_outbound_request()`. The `index >= workers_.size()`
guard fires immediately and returns a non-empty `error_detail` without touching
IPC. Do **not** pass a nonexistent binary path — the constructor calls
`posix_spawn()` directly and throws `std::runtime_error` when the binary is
absent, crashing the GIVEN block before any assertion runs.

### Playing a compromised worker (F-43, ADR-0349)

To test what main does with a worker's reply, without a worker process, set
`runtime.homeserver.test_worker_outbound_route`: it answers every `OutboundAnswerTrust::signature_verified`
call in place of the `FederationProxy`, and an `unverified` call never reaches it. A scenario that expects a
call to stay off the tunnel counts the hook's calls and points the remote server at a closed port, so a forged
body can appear only if main believed the hook (`[f-43]` in
`tests/integration/test_client_outbound_proxy_flow.cpp`). The reply checks themselves
(`validate_worker_outbound_reply`) are pure and tested in `tests/unit/test_federation_proxy.cpp`.

### Test-only environment variables

* None turns hardening off. `MEROVINGIAN_TEST_DISABLE_HARDENING` no longer exists
  (CASA 6.2.1, [ADR-0884](adr/0884-only-a-test-executable-can-leave-its-process-unhardened.md)), and the
  build scripts, `build.py vm --exec` and the workflows do not set it.

### Test executables leave their own process unhardened (ADR-0884)

The runtime hardening plan (seccomp, pledge and unveil, `no_new_privs`, capability bounding, rlimits) is permanent
for a process, and a test executable runs many scenarios in one Catch2 process. So every Catch2 test executable that
links `homeserver_lib` lists `tests/support/UnhardenedTestProcess.cpp` in its Meson sources. That file calls
`homeserver::test_only_leave_process_unhardened()` during static initialisation, and `start_runtime()` then skips the
plan. A direct run of a test binary needs nothing set. Rules:

* A new Catch2 test executable that links `homeserver_lib` lists the support file; `hardening-opt-out-tooling` fails if
  one does not.
* The fuzz targets link `homeserver_lib` but never start the runtime, so they do not list it. `hardening-opt-out-tooling`
  fails if any source under `tests/fuzz/` calls `start_runtime()` or `start_client_server()`; a fuzz target that needs
  the runtime lists the support file and changes that check in the same change.
* Never call the seam from `src/`, and never add an environment variable, config key or argument that skips the
  plan: a production binary must not be able to turn its hardening off.
* A scenario that needs a hardened process spawns the real binary, as
  `tests/integration/test_server_startup_hardening_flow.cpp` does (it sets the old variable in the child's
  environment and requires the server to ignore it), or forks a child.

### The federation worker path (compile-time macro)

`MEROVINGIAN_TEST_FEDERATION_WORKER` is not an environment variable. `tests/meson.build` defines it as a
compile-time macro (`-DMEROVINGIAN_TEST_FEDERATION_WORKER="<path>"`) holding the build-tree path of the built
`merovingian-fed-worker`, for the live federation-worker integration tests. When the macro is not defined,
`tests/integration/test_federation_worker_flow.cpp` defaults it to `""` and those scenarios skip.

### Freezing the event clock

Set `HomeserverRuntime::test_frozen_event_clock_ms` to make every event the
runtime composes carry that `origin_server_ts`, as if the clock stood still or
were stepped back. Use it to reproduce, every time, behaviour that otherwise
needs two requests inside one millisecond, instead of looping a scenario and
hoping for the timing: the `[create-room-collision]` scenarios are the example
(ADR-0156). No production path sets it.

## Live join_room integration tests

`join_room`'s outbound calls always resolve through `federation::discover_server()`,
which unconditionally rejects loopback and private-range addresses
(`src/federation/Security.cpp` `ip_address_is_private_or_loopback`) with no config
or environment override, and production outbound calls never populate an
in-memory CA bundle — so a local test TLS server can never be reached through the
real discovery path, and a test certificate issued by a test CA always fails TLS
verification. `HomeserverRuntime::test_forced_outbound_resolution` (see
`include/merovingian/homeserver/HomeserverRuntime.hpp`) closes that gap: a map from
destination `server_name` to a forced `{resolved_host, resolved_port,
pinned_addresses, trusted_ca_pem}`, consulted first in `perform_sync_outbound_call`
before it would otherwise call `discover_server()`. No production construction
path (`start_runtime`, `main.cpp`, the federation worker) ever populates this
map, so real-server SSRF and TLS-trust behaviour is unchanged.

`tests/integration/test_join_room_flow.cpp` is the canonical example:
1. Issue a test TLS certificate (`write_test_tls_certificate()`, which signs it with a
   throwaway test CA) and stand up a real `TcpAcceptor` +
   `TlsServerContext` (the same pattern as `test_federation_outbound_flow.cpp`)
   answering `make_join` then `send_join`.
2. Set `runtime.test_forced_outbound_resolution[destination]` to route that
   destination at `127.0.0.1:<bound port>` with the test CA's PEM
   (`certificate_pem`) as the trusted CA. Never trust a self-signed server
   certificate as its own anchor: libcurl on Ubuntu 26.10 and later verifies
   through upki, which refuses that (ADR-0650).
3. Call `wire_federation_callbacks(runtime)` **before** setting
   `runtime.federation.remote_key_resolver` — `join_room` calls it internally
   the first time `runtime.federation.pdu_sink` is unset, and that call
   overwrites `remote_key_resolver` with the real DNS/key-fetch resolver,
   clobbering a test double set beforehand. Calling it explicitly first (and
   setting the test resolver *after*) makes `join_room`'s internal call a
   no-op via the `pdu_sink` guard.
4. Drive `join_room` and assert on `runtime.database.persistent_store`/`.rooms`,
   holding `runtime.mutex`. The join's whole state is persisted before it
   returns (ADR-0241), so there is nothing to wait for.

## Expected skips

`meson test` counts a Catch2 test case that called `SKIP()` as passed, so a runner missing a precondition
would pass with the test silently not run. Each CI job that runs Catch2 therefore declares the skips it expects
([ADR-0546](adr/0546-ci-fails-on-a-catch2-skip-its-job-does-not-list.md)):

- `tests/expected_skips.json` holds `groups` (lists of `{test, message?, reason, unverified?}`) and `jobs` (a job
  name mapped to the groups it combines). `test` is the scenario name without the `Scenario: ` prefix;
  `message` is an optional substring the SKIP message must contain; `reason` says why this runner skips it.
- `<name>` is a key of the `jobs` object in `tests/expected_skips.json`. The build scripts take
  `--skip-job <name>` (`build-linux.sh`, `build-bsd.sh`); `build-wsl.sh` has no `--skip-job`, and `build.py vm` passes none, so
  WSL and VM runs are not skip-gated. They set
  `MEROVINGIAN_CATCH_REPORT_DIR`, so every test binary also writes an XML report there, and run
  `scripts/check_expected_skips.py` after the suite. A skip that is not listed for the job fails the job and is
  printed with the test name, message and source line. No report, a truncated report or a bad list also fails.
- A listed skip that did not happen only warns. Remove the entry (or its `unverified` flag) when the runner
  settles.
- Local runs are unchanged: without the variable the binaries use the command line they are given. To check a
  change locally, run a binary with `MEROVINGIAN_CATCH_REPORT_DIR=/some/dir` and then
  `python3 scripts/check_expected_skips.py --job ubuntu --reports /some/dir`.

Skip only what the host cannot do. Drop a privilege in a forked child, or test the property another way, before
adding a skip. Ask the kernel, not the code under test, whether the host lacks a facility, and accept only the errors
that say so; otherwise a defect in the code reads as a missing facility and skips.

Never report an unmet precondition with `SUCCEED` or `WARN` and a `return`: Catch2 counts that as a pass, so the gate
cannot see that the test did not run. Use `SKIP`.

To add an expected skip: add an entry to the group whose runners skip it (or a new group, then name it under
each job that needs it), with a one-line reason; add `message` when only one reason is acceptable. To add a job,
add it under `jobs` and pass its name to the build script in the workflow. `tests/tooling/test_expected_skips.py`
checks that every entry names an existing test case and that every workflow job passes a known name.
Never list `MEROVINGIAN_TEST_FEDERATION_WORKER is not defined`: on CI that skip means the worker binary was not found.

## Sanitizers and concurrency tests

- CI runs the suite under sanitizers in `.github/workflows/sanitizers.yml`:
  the `asan-ubsan` job (`-Db_sanitize=address,undefined`) catches memory and
  undefined-behaviour defects, and the `tsan` job (`-Db_sanitize=thread`)
  catches data races. ThreadSanitizer is the only sanitizer that detects data
  races; ASan and UBSan are blind to them. When the suite fails, each job's
  "Catch2 failure report" step prints each failed test's Catch2 output from
  `testlog.txt` (`scripts/catch2-failure-report.sh`, ADR-0877); read it there,
  not in the tail of the build step. It caps each test at its first 400 and
  last 100 lines and the report at 4000, so it can leave out an assertion: it
  says how many lines and tests it left out, and then the whole output is in
  `testlog.txt` (uploaded by the `tsan` job; elsewhere, run the test locally).
- Any type shared across threads at runtime must have a test that exercises
  `perform`/`run`/dispatch concurrently from multiple threads so TSan can check
  the exercised accesses for data races. A thread-safety claim in a header comment is
  not a substitute for a test that drives the contended path. See the
  concurrency scenario in `tests/unit/test_outbound_client.cpp` for the shape:
  many threads, a release barrier so calls overlap, and an assertion that every
  call returns its own well-formed result.
- TSan suppressions live in `tests/sanitizer/tsan.supp` and may target only
  third-party dependencies. Never suppress a report whose stack runs through
  `merovingian::` code — fix the race instead.
- A socket exchange orders nothing TSan can see. A test that reads what a mock
  server's thread recorded (`captured`, `request_seen`) joins that thread first,
  in the `WHEN` after the action; `ScopedThreadJoin` joins only at scope exit,
  after the `THEN` has read it. A counter a test double bumps from calls that
  may overlap is a `std::atomic`. Never order such accesses with a sleep.
- A mock server's responder runs on the mock's thread, so it never uses a
  Catch2 assertion (see "Concurrency and locking tests" above): TSan reports
  Catch2's last-assertion globals racing the main thread's. It records what
  went wrong as a value that the scenario asserts on after the join, as
  `InviteeServer::finish()` in `test_invite_federation_flow.cpp` does.
- A scenario that the TSan runtime itself makes unobservable skips under TSan
  and is listed in the `tsan` group of `tests/expected_skips.json`. That covers
  mlock lock state, since sanitizer_common's `mlock` interceptor locks nothing,
  a forked child's task count, since TSan starts its background thread
  again in the child, and a forked child under the decoder seccomp filter,
  which covers that thread and refuses its sleep (ADR-0852). Never widen a
  filter to let a sanitizer's thread through. Call `SKIP` as a statement at
  the top of a section, never from a helper an assertion calls: Catch2 reports
  a `SKIP` thrown inside a `REQUIRE` expression as an unexpected exception.
- A test calls `homeserver::ingest_pdu_event` with `runtime.mutex` released at
  every level: it refuses a caller that holds it (ADR-0848). Read the store under
  a `RuntimeLock`, then call ingestion inside a `RuntimeLockRelease` scope.

## Coverage

The `coverage` workflow measures line and branch coverage over the whole suite (unit,
conformance, integration with a live PostgreSQL, smoke) and uploads it to Codecov from its own `codecov` job; the Sonar scan is a step of the `coverage` job
([ADR-0846](adr/0846-one-coverage-build-feeds-the-sonar-scan-and-codecov-uploads-from-its-own-job.md)).
Codecov requires a fixed 50% target on a pull request's own lines (patch) and a fixed 60% target on overall line coverage
(project). Each target has a tolerance below it, not a limit on the drop from the base: the patch status passes
down to 45% (5% threshold) and the project status down to 58% (2% threshold), whatever the base was
(`.codecov.yml`; both statuses are non-informational). gcovr runs with
`--exclude-throw-branches` (ADR-0217): the unwinding edge the compiler adds to a call that
may throw is not counted, because only an injected allocation failure reaches it and it
holds no code of ours. The flag works only with GCC's gcov (clang's `llvm-cov gcov` does not
label those edges), so the coverage job alone builds with `gcc-14` and reads its data with
`gcov-14`; every other job builds with clang. Every decision branch still counts, so a partial line means a condition
went one way only. Cover it with a test of the other outcome, not an exclusion marker;
`LCOV_EXCL`/`GCOVR_EXCL` are for code that is genuinely unreachable, with the reason
beside them. One such case is GCC's cleanup of a braced list of log fields, which gcov labels a decision branch: a call
may mark it as the TURN log calls in `ClientServerRuntime.cpp` do, with no decision on the marked lines
([ADR-0874](adr/0874-a-braced-log-field-list-may-mark-gcc-s-cleanup-branches-excluded-from-coverage.md)).

## CI job order

GitHub Actions has no job priority, and the organisation runs at most 20 jobs at once across every pull request. A pull
request push starts few jobs: of `ci.yml`'s build-and-test jobs only `ubuntu-build-and-test` and
`freebsd-build-and-test` run there, after their `queue-after-analyses` gate, every other `ci.yml` job and every `packages.yml` job is skipped (a skipped job reports success), and the merge queue
(`merge_group`), pushes to `main`, `ci.yml`'s weekly schedule (`packages.yml` has none) and `workflow_dispatch` run the full matrix
([ADR-0840](adr/0840-a-pull-request-runs-a-core-gate-and-the-merge-queue-runs-the-full-matrix.md)). A new push to a
pull request cancels that pull request's superseded runs
([ADR-0842](adr/0842-a-new-push-to-a-pull-request-cancels-its-superseded-runs.md)). A push to a `claude/**` or `codex/**`
branch with no pull request still runs the documentation-site build (`pages.yml`); every other workflow needs a pull request,
or a manual run from the Actions tab (workflow, then Run workflow) of a workflow that declares `workflow_dispatch` ([ADR-0841](adr/0841-agent-branches-run-ci-through-a-pull-request-or-by-hand.md)). Queued
jobs are not served in the order they joined, so the only lever is when a job joins the queue. Jobs join in three tiers
([ADR-0580](adr/0580-the-long-ci-jobs-wait-for-a-gate-so-sonar-and-codeql-take-runners-first.md),
[ADR-0743](adr/0743-analyses-then-build-and-test-then-packages-take-runners.md)): the analyses (`coverage`, which also runs the Sonar scan, CodeQL, `tsan`, `asan-ubsan`, then fuzzing, clang-tidy,
gitleaks, dependency review and triage) need nothing and join at once; every build and test job in `ci.yml`,
`postgres-integration.yml` and `reproducible-build.yml` that needs no other job `needs:` that workflow's instant gate
`queue-after-analyses`; and every package job in `packages.yml` `needs:` `queue-after-build-and-test`, which sleeps 60
seconds first. Each gated job carries `if: ${{ !cancelled() }}`. CodeRabbit runs on its own service, not on these
runners. The
condition matters: without it a failed gate skips the jobs, and a skipped required check counts as passed.
A job that waits for the gate through another job states its condition on its own needs (`needs.<job>.result`, with
`!cancelled()` or `always()`), never `success()` or `failure()`, written or implicit: both look at every ancestor, the
gate included. `tests/tooling/test_ci_runner_order.py` fails when a job there needs nothing, when the package gate does not wait or a
build and test gate does, when a job behind the gate
has no `if`, uses `success()` or `failure()`, or uses `!cancelled()` without a `needs.<job>.result` check (a job on
`always()` must judge its needs in its steps, which the test cannot read), when an analysis waits for anything, or when the jobs that start at once exceed 20. A new workflow that runs for pull requests adds to that count.

## Catch2 example

```cpp
SCENARIO("SecretBuffer exposes bounded writable storage", "[core][secret]")
{
    GIVEN("a buffer with eight bytes of storage")
    {
        auto buffer = merovingian::core::SecretBuffer{8U};

        WHEN("the first byte is changed")
        {
            buffer.bytes()[0] = 0xAAU;

            THEN("the change is visible and the storage size is unchanged")
            {
                REQUIRE(buffer.bytes()[0] == 0xAAU);
                REQUIRE(buffer.bytes().size() == 8U);
            }
        }
    }
}
```

## Security rationale

Given/When/Then structure improves:

- auditability
- behavioral clarity
- security review readability
- negative-path visibility
- regression analysis
- protocol correctness verification
