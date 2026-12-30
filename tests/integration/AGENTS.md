# tests/integration/ — Integration / Flow Tests

Integration tests verify end-to-end behavior across module boundaries using real dependencies.
No mocks. Use a real in-process SQLite store or a PostgreSQL test database.

## Parallel shards

`merovingian-integration-tests` runs as four Catch2 shards plus a `[postgresql]` test and a `[serial]` test (see
`docs/testing-standards.md`, "Integration test shards"), so scenarios of one run share the machine with scenarios in other
processes. Bind listeners to port 0, build temp paths with `unique_temporary_path`, and tag a scenario `[postgresql]` when it
touches the shared database, and `[serial]` when it needs a port to stay free between choosing it and using it.

A `[postgresql]` scenario takes its URI from `merovingian::tests::live_postgresql_uri()` (`LivePostgresql.hpp`), which
records a `SKIP` when there is no database, and is named in the `no-postgresql` group of `tests/expected_skips.json`.
Never use `SUCCEED` and `return` for this, and never read the variable yourself: `expected-skips-tooling` fails on both
(ADR-0995).

A `[postgresql]` scenario that reaches no database takes no URI and is not in the group. Name it in
`NEEDS_NO_DATABASE` in `tests/tooling/test_expected_skips.py` instead.

## File naming

`test_<domain>_flow.cpp` — the `_flow` suffix distinguishes these from unit tests.

## What belongs here

- Behaviors that span two or more modules (e.g., auth + database + HTTP)
- Tests that require a live database connection
- Tests that exercise a complete user-visible action end-to-end (register → login → send message → sync)
- Tests that require a listening HTTP server
- Tests that build a homeserver runtime (`start_runtime`, `start_client_server`, `wire_federation_callbacks`) or drive the
  client-server stack (`handle_client_server_request`), even when they then call one service function directly. Unit
  files may not name these functions (ADR-0593, `scripts/check-unit-test-isolation.sh`). Run one area's scenarios by tag,
  for example `merovingian-integration-tests "[homeserver][rooms]"`

## What does NOT belong here

- Single-function isolation tests → `tests/unit/`
- Matrix spec MUST/SHOULD verification → `tests/conformance/`
- Live network or remote server tests → use opt-in `build_live_tests=true` and mark clearly

## Structure

Same SCENARIO/GIVEN/WHEN/THEN structure as unit tests. Set up the full server stack or
database fixture in `GIVEN`; trigger the user-visible action in `WHEN`; assert the observable
outcome in `THEN`.

## Upgrade fixture scenarios

`test_database_upgrade_flow.cpp` also opens the previous series' last release's own database
(`tests/fixtures/upgrade/1.0.3/`, ADR-0216) on SQLite and PostgreSQL and serves it. Read every
ID, token and key from `manifest.json`; never hard-code one, and never regenerate the fixture with
current code. Run them with the `[fixture]` tag. The PostgreSQL one needs `MEROVINGIAN_TEST_POSTGRESQL_URI`
and skips without it, so check that it ran.

## Live federation tests

`test_live_synapse_federation.cpp` is guarded by the `build_live_tests` Meson option.
Never make standard integration tests depend on external network connectivity.
Default build must pass with no internet access.

## Standalone E2EE smoke-test clients (not Meson tests)

`tests/matrix_e2ee_two_user_test.py` and `tests/matrix_e2ee_windows_test.py` are
manually-invoked Python smoke-test clients, not Catch2 tests — **neither is
registered in any `meson.build`** (confirmed by grep), so `meson test` never
runs them; run them directly against a live `merovingian-server`.

- `matrix_e2ee_two_user_test.py` registers two users via `matrix-nio[e2e]`
  (requires `pip install "matrix-nio[e2e]" aiofiles`, which pulls in native
  libolm), creates an `m.megolm.v1.aes-sha2`-encrypted DM, has each side
  pin/verify the other's device out-of-band, sends encrypted messages both
  ways, asserts each side decrypts the other's message, then logs both out.
  Key options: `--homeserver` (required), `--registration-token`,
  `--use-existing`, `--store-root`, `--keep-store`, `--timeout`, `--insecure`,
  `--log-level`.
- `matrix_e2ee_windows_test.py` is the Windows-native equivalent: native
  libolm is not a reliable install path on Windows, so this script generates
  a throwaway Node.js project and drives `matrix-js-sdk`'s Rust-Crypto WASM
  backend (via `npm install`) for the real Olm/Megolm crypto, then runs the
  same register/invite/join/encrypted-send/decrypt/logout flow as a child
  process. Requires Node.js LTS 20+/22+ and `npm` on `PATH`. Key options:
  `--homeserver` (required), `--registration-token`, `--use-existing`,
  `--workdir`, `--keep-workdir`, `--skip-npm-install`, `--timeout`,
  `--log-level`, `--matrix-js-sdk-version`.

## Sanitizers

Integration tests run under ASan/UBSan (`-Db_sanitize=address,undefined`) and TSan
(`-Db_sanitize=thread`) in CI. Write tests so they are clean under both.
