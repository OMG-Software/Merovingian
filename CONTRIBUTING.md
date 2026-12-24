# Contributing to Merovingian

Merovingian is a Matrix homeserver built with security as its first priority. This guide tells you where the
project's rules are and what a pull request must carry. It does not hold the rules: they are in the documents it
links, and where this guide and one of those documents disagree, the document wins. The same rules apply to human
contributors and to AI agents.

To report a vulnerability, follow [SECURITY.md](SECURITY.md). Never report one in a public issue or pull request.
Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- Set up a build with [docs/dev-environment.md](docs/dev-environment.md).
- Read [AGENTS.md](AGENTS.md). Its workflow rules apply to every contributor, not only to agents.
- Read [docs/coding-rules.md](docs/coding-rules.md). Its requirements are binding. It points to the
  [security coding rules](docs/security-coding-rules.md) and the [testing standards](docs/testing-standards.md).
- Read the `AGENTS.md` file of each directory you change.
- Read [docs/casa-requirements.md](docs/casa-requirements.md), the project's security minimum.

## The security minimum: CASA

All work on this project meets or exceeds the App Defense Alliance's CASA specification (v2.1.1, on OWASP ASVS
4.0.3). The binding text is the
[CASA minimum](docs/casa-requirements.md#the-casa-minimum) section of the CASA requirements document. In short:

1. **It applies to all work.** Every contributor and every kind of change, not only changes labelled "security". A
   feature, a refactor, a dependency bump, a build or CI change or a doc change can weaken a control.
2. **The author is responsible.** Whoever raises the pull request owns this check, and that includes an agent that
   prepares a pull request for its human. Before you open the pull request, check the change against the CASA
   document. In the pull request, name each CASA requirement the change touches and say how it still holds, or say
   why the change touches none. A reviewer's check is a second line of defence, not a substitute. A pull request that
   names no requirements is sent back.
3. **No erosion.** A change must not:
   - lower a requirement's status (for example from Met or By design to Exception or Gap), or add or widen an
     owner-agreed exception;
   - remove or weaken the code or test named as a requirement's evidence;
   - widen a "Not applicable" reason, or add a surface that makes it untrue;
   - add a switch, build option or environment variable that turns a control off or loosens it;
   - loosen any of the project's own security rules that go beyond CASA.

   If you cannot do the work without one of these, stop and ask the owner before you raise the pull request.
4. **A failure against CASA blocks the change**, whatever its severity. A newly found gap goes in the CASA document's
   [gap list](docs/casa-requirements.md#gaps) and is fixed before feature work. Recording a gap the code already has,
   or correcting a wrong status to Gap, is not itself a failure or erosion.

## Making a change

- Work on a branch made from an up-to-date `main`. Never work on `main`.
- Write the behaviour test before you change production code
  ([coding rules](docs/coding-rules.md#tests-and-verification)).
- Add your bullets to the newest version's entry in [CHANGELOG.md](CHANGELOG.md). Do not change the version: only
  the owner does that ([versioning](docs/versioning.md#bump-policy)).
- Update the documents that the [documentation update table](docs/AGENTS.md) names for your change. If the change
  touches a CASA requirement or its evidence, update that requirement's row in
  [docs/casa-requirements.md](docs/casa-requirements.md) in the same pull request.
- Record a decision in the [ADR register](docs/adr/index.md) when a future reader could undo it by accident.
- Install the pre-commit hook with `sh scripts/install-hooks.sh`, build and test with `python build.py linux` (or
  `vm` or `wsl`), and build the documentation site with `mkdocs build --strict`
  ([dev-environment.md](docs/dev-environment.md)). Read the completed results: a run that has not finished, or that
  timed out, is not a pass.

## Pull requests

The [pull request template](.github/pull_request_template.md) has the headings that
[AGENTS.md](AGENTS.md#pull-requests) requires: **Summary**, **What changed**, **Why it changed**, **CASA
requirements this touches** and **CI tests**. Fill in every section and tick the author's check only when it is
true.

Reviewers follow the [review skill](.agent/skills/merovingian-review/SKILL.md). It sends back a pull request that
does not name its CASA requirements, and it treats any failure against CASA as a blocker.
