# The federation worker's hardening switch stays, as an owner-agreed exception, and is logged at CRITICAL

* Status: accepted
* Date: 2026-12-22

Technical Story: CASA v2.1.1 gap G9 (requirement 6.2.1, ASVS 4.0.3 14.3.2), found by the review of the files that
OMG-Software/Merovingian#614 changed. Amends
[ADR-0884](0884-only-a-test-executable-can-leave-its-process-unhardened.md) and records exception E3 under
[ADR-0892](0892-a-requirement-met-but-for-one-owner-agreed-case-has-the-status-exception.md).

## Context and Problem Statement

`federation.worker.apply_hardening=false` makes the federation worker skip `apply_worker_hardening()`, the worker's
own sandbox step. On Linux, the step applies the core-dump policy, `PR_SET_NO_NEW_PRIVS`, the capability-bounding
drop and the worker's seccomp filter. Without it, `start_runtime()` still applies the platform's runtime controls,
fail-closed, as it does in the main process: on Linux the same core-dump policy, `PR_SET_NO_NEW_PRIVS` and
capability-bounding drop. So on Linux the key removes only the worker's seccomp filter, which no other step installs.
On the platforms with no worker sandbox, the step refuses to start the worker, and the key lets it start. The worker
still applies Landlock first, and refuses to start without it unless `federation.worker.allow_without_landlock=true`
is also set. ADR-0041
keeps the key for the platforms with no in-process worker sandbox, where an operator who has confined the worker
another way (a jail, for example) needs it. The key works on Linux too, in a release build, and until now the worker
logged it only at WARNING. That contradicts ADR-0884, which says that nothing an operator can set skips a release
build's hardening, so CASA 6.2.1 ("debug modes are off in production") was recorded as gap G9. Does the key stay?

## Decision Drivers

* The BSD packages need the key to federate at all, and only with the operator's own confinement (ADR-0041).
* The CASA minimum forbids keeping a loosening switch without the owner's agreement (ADR-0879), and a found gap is
  fixed before feature work.
* Three integration test files set the key to run the worker unfiltered: `test_federation_worker_flow.cpp`,
  `test_database_nul_transport_flow.cpp` and `test_security_audit_worker_snapshot_flow.cpp`.

## Considered Options

1. Refuse the key on Linux, where the worker sandbox exists, so it stays only where ADR-0041 needs it, and move the
   tests that set it to the test-only seam of ADR-0884.
2. Keep the key on every platform, record it as an owner-agreed exception with its remaining risk, and log it at
   CRITICAL on every start.

## Decision Outcome

Chosen option: 2, decided by the owner on 2026-12-22. The key is a documented, explicit operator choice with a safe
default, and the owner accepts its risk rather than a platform-dependent rule.

* `docs/casa-requirements.md` row 6.2.1 has the status Exception and names the case. Exception E3 in its
  owner-agreed exceptions list gives the case, this ADR and the risk that remains. G9 leaves the gap list, and its
  number is never reused.
* The main process logs `federation.worker_hardening_disabled` at CRITICAL on every start of a federating server
  whose configuration sets the key to `false`. The federation worker, the process left unhardened, logs its own
  line at CRITICAL, no longer at WARNING. A non-federating server starts no worker and logs nothing.
* The key itself is unchanged: default `true`, and only an explicit `false` turns the controls off. Landlock still
  comes first, and `federation.worker.allow_without_landlock` is still a separate key.
* ADR-0884 still holds for every other control: no production source reads an opt-out, and only a test executable
  can leave its own process unhardened. Its statement that nothing an operator can set skips a release build's
  hardening now has this one owner-agreed exception.
* Under ADR-0892, widening the case, for example by letting the key turn Landlock off as well, needs the owner's
  agreement first.

### Positive Consequences

* The BSD packages keep federating under the operator's own confinement, and the tests need no change.
* The setting is visible at every start, in both processes, not only in the configuration file.

### Negative Consequences

* On Linux, an operator who sets the key runs a worker that parses untrusted federation traffic with no seccomp
  filter, so it is not stopped from calling `execve`, `kill` or `setrlimit`. The capability-bounding drop,
  `PR_SET_NO_NEW_PRIVS`, the core-dump policy and Landlock (unless the kernel lacks it and
  `federation.worker.allow_without_landlock=true`) still apply, and the worker still holds no signing secret
  (ADR-0062, ADR-0078). The CRITICAL lines are the control.
* An assessor may read CASA 6.2.1 strictly and count any production switch that turns hardening off as a failure.

## Links

* Amends [ADR-0884](0884-only-a-test-executable-can-leave-its-process-unhardened.md)
* Relates to [ADR-0041](0041-refuse-to-start-the-federation-worker-unsandboxed.md),
  [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md) and
  [ADR-0892](0892-a-requirement-met-but-for-one-owner-agreed-case-has-the-status-exception.md)
