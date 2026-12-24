# The binary start-up scenario skips only for a control the runner may lack, and reads the plan decision

* Status: proposed
* Date: 2026-12-24

Technical Story: test review of the files merged by OMG-Software/Merovingian#614 (CASA v2.1.1 requirement 6.2.1).

## Context and Problem Statement

`tests/integration/test_server_startup_hardening_flow.cpp` spawns the real `merovingian-server` with the old
`MEROVINGIAN_TEST_DISABLE_HARDENING=1` in its environment, and must prove that the server still applies its runtime
hardening plan ([ADR-0884](0884-only-a-test-executable-can-leave-its-process-unhardened.md)). Most CI runners cannot
let the server start: a debug or sanitizer build has no `_FORTIFY_SOURCE`, an ordinary user has no `CAP_SETPCAP` to
drop the capability bounding set, and root fails the privilege-drop check. The server then refuses start-up, by
design. The scenario used to `WARN` and return on any refusal, which Catch2 counts as a pass, so a server that
honoured the variable again would also pass. How should the scenario tell a runner's limit from a regression?

On Linux the self-check does not see every regression. `run_server` applies the whole plan before `start_runtime()`
applies it again. A plan left off only in `start_runtime()` therefore changes no self-check result, and only the
decision that `start_runtime()` logs shows it. (Left off in both places, the core dump policy is lost too, and the
self-check reports that.)

## Considered Options

* Skip on any refusal (the old behaviour).
* Fail on any refusal.
* Read the plan's own decision, and skip only when every control the refusal names is one a runner or build may lack.

## Decision Outcome

Chosen option: the third. The scenario fails unless every `event=start.hardening_controls` line is
`accepted=true` with no reason (the federation worker's own fixed reason aside) and none gives the reason "left off
by the test executable". A refusal then becomes a recorded `SKIP`, which `tests/expected_skips.json` must list for
the job (ADR-0546), only when every control it names is on the scenario's list of runner and build controls
(compiler and linker hardening, PIE, RELRO, stack protector, `FORTIFY_SOURCE`, capability bounding, and seccomp on
NetBSD only). A refusal over any other control fails. The privilege-drop and filesystem checks are not on the list:
only root fails them, and the scenario skips for root before it starts the server.

Rules for future changes:

* Do not add a control the server applies to itself (seccomp off NetBSD, `no_new_privs`, the core dump policy,
  pledge/unveil, Capsicum) to that list to make a job green. Fix the server or the runner.
* Do not drop the decision check because the self-check seems to cover it: it does not see a plan left off only in
  `start_runtime()`, as above.
* The scenario never returns early as a pass: an unmet precondition is a `SKIP`, a broken build a failure.

### Positive Consequences

* A server that leaves its plan off fails the scenario on every non-root runner, whatever reason text it logs.
* Each job that skips the scenario is named in `tests/expected_skips.json`, and `ubuntu-hardened-listener-coverage`,
  which grants `CAP_SETPCAP` to a hardened build, must reach the listening state.

### Negative Consequences

* The scenario depends on the decision's log format (`accepted=<bool> reason=<text>`, logged at info). A change to
  that line must change the scenario with it.
* Jobs that run as root (containers, BSD VMs) still only skip; the decision check runs only as an ordinary user.
* The scenario is the only one tagged `[serial]`, and Catch2 exits 4 when every test it selects skips. The
  `integration-tests-serial` Meson test therefore passes `--allow-running-no-tests`. A `[serial]` filter that
  selects nothing is still refused by `integration-shard-coverage`, and the skip still reaches the skip gate's
  report. `ubuntu-hardened-listener-coverage` runs the binary without that option, so a skip fails that job.

## Pros and Cons of the Options

### Skip on any refusal

* Good, because no runner fails for a limit it cannot fix.
* Bad, because the regression the scenario exists for passes.

### Fail on any refusal

* Good, because nothing is hidden.
* Bad, because every debug, sanitizer and coverage job, and every runner without `CAP_SETPCAP`, would fail.

## Links

* Refines [ADR-0884](0884-only-a-test-executable-can-leave-its-process-unhardened.md)
* Uses [ADR-0546](0546-ci-fails-on-a-catch2-skip-its-job-does-not-list.md)
