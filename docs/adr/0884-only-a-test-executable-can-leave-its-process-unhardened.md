# Only a test executable can leave its process unhardened

* Status: accepted
* Date: 2026-12-21

Technical Story: gap G6 in [CASA requirements](../casa-requirements.md), against CASA v2.1.1 requirement 6.2.1
(ASVS 4.0.3 14.3.2, "debug modes are off in production"). See
[ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md).

## Context and Problem Statement

`start_runtime()` applies the runtime hardening plan: rlimits, `no_new_privs`, capability bounding, seccomp, and
pledge and unveil, depending on the platform. The plan is permanent for a process. The test executables run
`start_runtime()` thousands of times inside one long-lived Catch2 process, so the first start would restrict every
later scenario.

Until now, `start_runtime()` and `merovingian-server`'s `run_server()` read `MEROVINGIAN_TEST_DISABLE_HARDENING` with
`std::getenv` and skipped the plan when it was set. The build scripts and two workflows set it for `meson test`. The
production binary honoured it too: anyone who could set the service's environment (a drop-in unit, a container
`--env`, a wrapper script) could start the server without its runtime controls, and the server logged only an info
line. The documentation said production binaries never see the variable, but nothing enforced that.

How do the tests keep their own process unhardened while no shipped executable can be told to skip its hardening?

## Decision Drivers

* CASA 6.2.1 and the project's own rule ([the CASA minimum](../casa-requirements.md#the-casa-minimum)): no switch
  may turn a control off in a release build.
* The tests must keep working: about 2,200 calls of `start_runtime()` and `start_client_server()` across 270 test
  files, the server-spawning integration scenario and `scripts/check-startup-hardening-gate.sh`.
* The homeserver library is built once and linked into both the server and the tests.
* A secure default: forgetting a flag must leave a process hardened, never unhardened.

## Considered Options

1. A process-wide test-only seam in the homeserver library, `homeserver::test_only_leave_process_unhardened()`,
   which only the test executables call (from `tests/support/UnhardenedTestProcess.cpp`, during static
   initialisation). The library and `main.cpp` stop reading the environment.
2. An explicit `RuntimeStartOptions` field that each test call site sets.
3. Invert the default: `start_runtime()` hardens only when the caller asks, and `main.cpp` asks.
4. A compile-time macro that only the test executables define.
5. Keep the environment variable, and make the production `main()` refuse to start, at CRITICAL, when it is set.

## Decision Outcome

Chosen option: 1, the test-only seam, because it is the only option that removes the environment from the decision,
keeps the secure default and needs no change at the test call sites.

* No production source names the variable. `merovingian-server` always applies its Linux runtime controls before
  the early self-check, and `start_runtime()` asks only `process_left_unhardened_for_tests()`.
* The seam's flag is a constant-initialised atomic, so the support file can set it before `main()` with no
  initialisation-order risk. Every Catch2 test executable in `tests/meson.build` that links `homeserver_lib` lists
  the support file. The fuzz targets also link it but never start the runtime, so they do not list it.
* As defence in depth, `run_server()` refuses to start, at CRITICAL, if the flag is ever on. Its first step is
  `homeserver::harden_server_process()` (`ServerProcessHardening.cpp`): it refuses through
  `server_start_refused_for_unhardened_process()` before it installs anything, else installs the seccomp filter and the
  Linux runtime controls. Both are in the library, not `main.cpp`, which coverage does not measure, so the unit test
  binary (whose flag is on) proves the refusal and that nothing is hardened first; `main.cpp` holds the call and the exit.
* `hardening-opt-out-tooling` (`tests/tooling/test_hardening_opt_out.py`) fails if a source under `src/` or
  `include/` names the variable, if a build script or workflow still sets it, if anything but the seam's own files
  under `src/` names the seam, if a Catch2 test executable that links the homeserver library lacks the support file,
  if any source under `tests/fuzz/` calls `start_runtime()` or `start_client_server()`, or if
  a built `merovingian-server`, `merovingian-fed-worker` or `merovingian-thumbnail-worker` contains the variable's
  name.
* `scripts/check-startup-hardening-gate.sh` boots the packaged server with `MEROVINGIAN_TEST_DISABLE_HARDENING=1` in
  its environment, so every package job proves that a shipped server ignores it. The live-binary integration
  scenario does the same and requires that the server never logs `hardening.test_disable`.

### Positive Consequences

* A release or package build cannot be told, by anything an operator or attacker can set, to skip its hardening.
* A test binary run directly, without the build scripts, no longer hardens itself by accident.
* The build scripts, `build.py vm --exec` and the workflows need no hardening variable.

### Negative Consequences

* The seam's code is still linked into the server (the library is shared), so the defence is that no production
  code calls it, checked by a source scan, plus the refusal in `run_server()`. Code that already runs inside the
  process could flip it, but such code has already won.
* A new Catch2 test executable that links the homeserver library must list `tests/support/UnhardenedTestProcess.cpp`.
  A fuzz target that needs the runtime must list it too, and change the tooling test's fuzz check in the same change.
  The tooling test catches a missing entry, and a missing entry also fails loudly, because the first scenario hardens
  the test process.

## Pros and Cons of the Options

### 2. An explicit `RuntimeStartOptions` field

* Good, because each start states what it wants.
* Bad, because `start_client_server()` takes no `RuntimeStartOptions`, and about 2,200 test call sites use the
  short overloads. Each would need changing, and a missed one hardens the test process.

### 3. Invert the default

* Bad, because a production caller that forgets the flag runs unhardened: the default becomes the insecure one.
* Bad, because the federation worker with `federation.worker.apply_hardening=false` would stop getting the main
  profile from `start_runtime()`, a behaviour change outside this gap.

### 4. A compile-time macro defined only for the tests

* Good, because the release binary would not contain the code at all.
* Bad, because `homeserver_lib` is one static library linked into both. Building it twice costs a second compile of
  the largest module on every CI job. Link-time tricks such as `--wrap` do not apply when the caller and the callee
  are in the same object file.

### 5. Refuse at CRITICAL when the variable is set

* Good, because it is a small change.
* Bad, because the library would still read the environment, so every other path that reaches `start_runtime()`
  (the federation worker) would need the same refusal.
* Bad, because a test spawning the server would have to strip the variable, and the tests would still depend on it.

## Links

* Closes gap G6 in [CASA requirements](../casa-requirements.md#gaps)
* Refines [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
