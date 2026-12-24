# CASA is the security minimum, and the PR author checks every change against it

* Status: accepted; amended by [ADR-0892](0892-a-requirement-met-but-for-one-owner-agreed-case-has-the-status-exception.md) (2026-12-22)
* Date: 2026-12-21

Technical Story: the owner asked that all work on the project meet or exceed the App Defense Alliance's CASA
specification (v2.1.1, on OWASP ASVS 4.0.3), and that whoever raises a pull request answer for not eroding it.

## Context and Problem Statement

The project has many security rules (`docs/security-coding-rules.md`, the module `AGENTS.md` files, the release
checklist), but no named external minimum, and no record of which requirement each control serves. Without one, a
change that is not labelled "security" (a refactor, a dependency bump, a CI change, a doc change) can weaken a control
and pass review, because nobody asked which requirement it touched. How should the project fix a minimum and keep
every change from eroding it?

## Decision Drivers

* A minimum that an outsider recognises and can assess, with testable requirements.
* Every change is checked, whatever its label, by the person who knows it best: its author.
* Erosion must be visible in a diff: a lowered status, removed evidence, a new switch.
* The specification is CC BY-SA 4.0; the project's docs are GPL-3.0-or-later and must not copy it.

## Considered Options

1. CASA v2.1.1 as the minimum, with `docs/casa-requirements.md` as the project's own record (each requirement in the
   project's words with its ASVS reference, a status, the evidence and every gap), checked by the PR author and again
   by the reviewer, and named in every PR.
2. The whole of OWASP ASVS 4.0.3 Level 2 as the minimum.
3. Keep the current rules and leave the check to reviewers.
4. A CI job that fails a PR whose description has no CASA section.

## Decision Outcome

Chosen option: 1.

* **Statuses.** Met, By design, Not applicable (with the reason), Owner (met by how the project's accounts are run)
  and Gap. A Gap is never described as met; it is in the gap list and is fixed before feature work.
* **The rules** are in one place, the "CASA minimum" section of `docs/casa-requirements.md`. The root `AGENTS.md`,
  `CONTRIBUTING.md`, `docs/coding-rules.md`, the review skill and the pull request template each state them in short
  and point there. The owner asked for the rules to be explicit in each of those documents, so this is a deliberate
  exception to ADR-0465's "require, don't copy": the short forms add no rule of their own, and the CASA document wins
  if they disagree. `docs/AGENTS.md` forbids new general documents; the CASA document is one the owner asked for.
* **No erosion** means: no lowered status, no removed or weakened evidence, no widened or falsified "Not applicable"
  reason, no new switch, build option or environment variable that turns a control off or loosens it, and no
  loosened project rule that goes beyond CASA. A change that needs one stops and asks the owner before the PR is
  raised. A failure against CASA blocks the change whatever its severity; the review skill ranks it a Blocker. A
  change fails when it makes a requirement fail or a gap worse. Recording a gap the code already has, or correcting a
  wrong status to Gap, is neither a failure nor erosion: the first assessment's gaps were recorded by the PR that
  adopted this minimum, and like any found gap they are fixed before feature work.
* **The author answers for it.** An agent that prepares a PR for its human is the author for this purpose. The
  reviewer's check is a second line of defence.
* **`casa-requirements-tooling`** (`tests/tooling/test_casa_requirements.py`) checks the document's shape: every
  requirement of CASA v2.1.1 has exactly one well-formed row, every status is one of the five, every row names at
  least one repository file as evidence, the gap list names exactly the Gap rows and gives each as a number, and every
  repository file named as evidence exists, with a near-miss extension such as `.ymll` reported as misspelt. A deleted or renamed evidence file therefore fails CI and
  forces the row to be updated. It cannot judge whether the evidence still proves the requirement; review does that.
* The requirements are summarised, not copied, and the specification is credited (CC BY-SA 4.0). The document is a
  self-assessment, not a certification.

Option 2 was rejected for now: ASVS 4.0.3 Level 2 has several times as many requirements, and the owner chose
CASA, a testable selection drawn mostly from it. A rule here that goes beyond CASA stays binding. Option 3 is how the gaps this decision
records went unnoticed. Option 4 checks that a heading exists, not that its content is true, and the description
lives outside the repository, where the template and the review already ask for it; it may be added later as a
convenience, but it would not replace the author's check.

### Negative Consequences

* Every PR carries a CASA section, even when the answer is "none".
* The CASA document's evidence names files and tests, so a rename touches it; the tooling test makes the drift
  visible rather than silent.
* When the App Defense Alliance publishes a new CASA version, the document must be re-assessed against it before the
  minimum moves; until then, v2.1.1 is the minimum.

## Links

* Refines [ADR-0465](0465-root-agent-guidance-requires-the-coding-rules-without-copying-them.md) for the security
  minimum only.
* [ADR-0754](0754-agent-skills-are-committed-under-agent-skills-and-cite-the-binding-docs.md): the review skill
  cites the CASA document rather than restating it.
