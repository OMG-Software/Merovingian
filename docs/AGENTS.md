# docs/ — Project Documentation

Every code change that adds, removes, or changes observable behavior requires a doc update
in the same branch. "Update the docs" means updating the specific files below — not creating
new documents.

## Mandatory on every branch

| Document | What to add/update |
|---|---|
| `../CHANGELOG.md` (repo root) | Describe what changed. Add a new `# Version X.Y.Z` entry only when the owner asks for a new version, with exactly the headings `## Features`, `## Security Fixes`, `## Bug fixes` and `## Release notes`: bullets of two lines at most, and one short release-notes paragraph ([changelog format](versioning.md#changelog-format), [ADR-0741](adr/0741-each-changelog-version-has-features-security-fixes-bug-fixes-and-release-notes.md)). Every other change, documentation-only or not, adds bullets to the newest version's entry and never changes the version ([ADR-0835](adr/0835-the-version-changes-only-when-the-owner-asks.md)). Never add to `../CHANGELOG-pre-release.md`, the frozen record of the 0.x series ([ADR-0740](adr/0740-the-changelog-starts-at-1-0-0-and-the-pre-release-entries-are-a-frozen-record.md)). |

## Update when the matching domain changes

| Document | Update trigger |
|---|---|
| `coding-rules.md` | A project-wide coding rule is added, changed, or removed. Maintain the rule here; the root `AGENTS.md` requires this document rather than copying its rules. |
| `security-coding-rules.md` | A security-relevant rule is added, changed, or removed in any module `AGENTS.md` file |
| `casa-requirements.md` | A change touches a CASA requirement: its status, the code or test named as its evidence, a "Not applicable" reason, or the code-area table. A newly found gap goes in its gap list. Erosion needs the owner's agreement first ([the CASA minimum](casa-requirements.md#the-casa-minimum), [ADR-0879](adr/0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)) |
| `testing-standards.md` | A new testing convention is adopted |
| `versioning.md` | Version scheme or bump policy changes; see also its table of version locations |
| `auth-identity.md` | Auth, session token, or identity changes |
| `crypto-boundary.md` | Crypto interface, key management, or signing changes |
| `database-persistence.md` | Schema changes (migrations), store interface changes |
| `event-engine.md` | Event parsing, signing, hashing, authorization, or state resolution |
| `http-transport.md` | HTTP handling, TLS, rate limiting, or connection management |
| `media-repository.md` | Media upload, download, or deduplication |
| `threat-model.md` | New attack surface identified or an existing threat mitigated |
| `observability-audit.md` | New log fields, audit events, or observability changes |
| `trust-safety.md` | Policy engine changes |
| `architecture.md` | Module structure or cross-module dependency changes |
| `hardening.md` | Runtime hardening controls, seccomp, sandboxing, or build/link hardening changes |
| `user-manual.md` | A config key, default, reload policy, CLI flag, exit code, or admin API route is added or changed |
| `log-filtering.md` / `debug-logging.md` | A logger module name, log level behaviour, or diagnostic field changes |
| `dependencies/*.md` | A dependency is added, removed, upgraded, or its wrap/pin policy changes |
| `matrix-v1.19-client-server-api.md` | A Client-Server API endpoint is added, changed, or removed |
| `todos/capability-gaps.md` / `todos/production-milestone.md` | A tracked gap is closed or a new one is found |
| `../AGENTS.md` and the module's own `AGENTS.md` | A module is added: give it an `AGENTS.md`, a `CLAUDE.md` containing `@AGENTS.md`, and a row in the root `AGENTS.md` layout and index tables |
| `../mkdocs.yml` | A document under `docs/` is added, removed, or renamed: add, remove, or update its `nav` entry (or its `exclude_docs` pattern if it should not be published). `docs-site-tooling` fails on a published document with no nav entry. See [dev-environment.md](dev-environment.md#documentation-site) |
| `../.agent/skills/merovingian-review/` | A rule, heading, ADR, test convention or obligation the review skill cites is added, changed, renamed, or removed. The skill points at the binding text and does not restate it ([ADR-0754](adr/0754-agent-skills-are-committed-under-agent-skills-and-cite-the-binding-docs.md)) |
| `adr/index.md` | A design decision is made whose consequences outlive the change that prompted it — a constraint the code depends on but does not state locally, a rejected alternative that looks better in isolation, or a rule about how to write future code. Add a new ADR under `adr/`, and a line in `adr/index.md`. See [ADR-0000](adr/0000-record-architecture-decisions.md). |

## Do NOT create new documents for

- Per-feature implementation notes — those belong in `CHANGELOG.md`
- Debug notes or investigation results — those belong in commit messages
- Temporary analysis — work in conversation context, not files
### The one exception

Architecture Decision Records are the exception: each decision gets its own
immutable file under `docs/adr/`, numbered in order and never renumbered or
reused; gaps are allowed ([ADR-0543](adr/0543-adr-numbers-are-assigned-in-order-gaps-are-allowed-and-a-number-is-never-reused.md)). Copy
[`adr/template.md`](adr/template.md), fill in status and date (both mandatory),
and add a line to [`adr/index.md`](adr/index.md) in the same commit. The format
is MADR 2.1.2; see [ADR-0001](adr/0001-use-markdown-architectural-decision-records.md)
for what was adopted and what was deliberately not.

Design rationale goes there, not into a general-purpose document.

## Formatting

All docs are CommonMark Markdown. Use:
- ATX headings (`#`, `##`, `###`)
- Fenced code blocks with language tags (` ```cpp `, ` ```sql `, ` ```bash `)
- Pipe tables with header rows
- No trailing whitespace; newline at end of file
