# The retired registration token-file key is ignored and announced at CRITICAL

* Status: accepted
* Deciders: the project owner
* Date: 2026-12-22

Technical Story: a review finding on OMG-Software/Merovingian#614 against
[ADR-0886](0886-registration-tokens-are-minted-by-an-administrator-expire-within-48-hours-and-live-in-the-database.md)
item 5. Amends ADR-0886.

## Context and Problem Statement

ADR-0886 retired `security.registration.token_file` and made the key a startup error, so that no token that never
expired would survive an upgrade unnoticed. The 1.0.x example configuration sets the key, and the packages wrote the
file it names. A package upgrade replaces the binary and only prints a notice, so the next restart fails until the
operator edits the configuration. The homeserver can go down during a routine upgrade, on every platform the project
packages. How should the server treat the retired key?

## Decision Drivers

* CASA 1.1.2: no registration token may outlive 48 hours. The old token must register no one.
* A package upgrade should not take the server down.
* The operator must still learn that the key is retired, and must keep learning it until it is removed.
* The project's rule that a weakened setting is announced on every start (ADR-0232, ADR-0236).

## Considered Options

* Keep the startup error, and let the pre-install scripts refuse the upgrade while the configuration names the key.
* Accept the key and ignore it: never read the file, and announce the key at CRITICAL on every start.
* Keep the startup error and only document the manual step.

## Decision Outcome

Chosen option: "accept the key and ignore it", decided by the owner, because the server keeps running through the
upgrade and CASA 1.1.2 still holds: nothing reads the file, so its token registers no one.

* The parser accepts `security.registration.token_file` with any value and keeps only the path, in
  `RegistrationSecurityConfig::retired_token_file`. It does not open, stat or read the file.
* `start_runtime` logs `registration.token_file_ignored` at CRITICAL, with the path, on every start while the key is
  set. The packages' notice about a leftover token file stays.
* This removes the evidence named for CASA 1.1.2 that the key is refused. The owner agreed to that, and
  `docs/casa-requirements.md` row 1.1.2 records the agreement and names the new evidence.

### Positive Consequences

* An upgrade from 1.0.x keeps the server running. Registration needs a minted token from the first start.
* The leftover key shows in the log at CRITICAL at every start, as the other weakenings do.

### Negative Consequences

* An operator who ignores the log keeps a dead line in the configuration, and maybe the old token file on disk. The
  file holds a token that no longer registers anyone, but it should still be deleted.
* Registration that relied on the old token stops working at the upgrade. Only the CRITICAL log says why.
