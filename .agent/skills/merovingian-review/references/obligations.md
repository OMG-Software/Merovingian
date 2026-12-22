# Change obligations

What every branch must carry besides code. Sources: root `AGENTS.md`,
[docs/AGENTS.md](../../../../docs/AGENTS.md), [docs/versioning.md](../../../../docs/versioning.md),
[docs/casa-requirements.md](../../../../docs/casa-requirements.md) and ADR-0000/0001/0543/0740/0741/0879. Only the formats are checked by tooling (`test_changelog_format.py`,
`test_packages_workflow.py`). Whether each obligation was met is for the reviewer.

## CHANGELOG.md

- A bullet for this change under the right heading of the right version: `## Features` for new behaviour,
  `## Security Fixes` for vulnerabilities and DoS paths (audit findings included), `## Bug fixes` for every other
  correction (test and CI fixes included). `## Release notes` is one paragraph an operator must read before
  upgrading.
- The bullet says what changed for the operator or client, not how, and ends with its ADR or finding ID.
- `CHANGELOG-pre-release.md` is frozen (ADR-0740). Any diff to it is a finding.
- Every branch adds its bullets to the **newest** version's entry; it opens a new entry only when the owner asked
  for a new version (ADR-0835).

## Version

- The version changes only when the owner asks (ADR-0835). A branch whose version differs from its base's, with no
  request from the owner in its PR or linked discussion, is a finding, whatever the branch changes.
- Every place agrees with `meson.build`. The list is in `docs/versioning.md`: `src/main.cpp`,
  `src/db_migrate.cpp`, the FreeBSD manifest, the NetBSD Makefile, three RPM specs (each also with a new dated
  `%changelog` entry when the version changes), the `scripts/build-*.sh` scripts, and the CHANGELOG heading.

```bash
git show <base>:meson.build | grep -m1 "version:"; grep -m1 "version:" meson.build
grep -n 'version = std::string_view' src/main.cpp src/db_migrate.cpp
grep -n '^Version:' packaging/{rpm,rhel,opensuse}/merovingian.spec
grep -nE '^VERSION=' scripts/build-*.sh
```

## Docs

Every change to observable behaviour updates its owning doc in the same branch. Update existing files; do not add
per-feature notes. Table (from `docs/AGENTS.md`):

| Change | Doc |
|---|---|
| Project-wide coding rule | `docs/coding-rules.md` |
| Security rule in a module `AGENTS.md` | `docs/security-coding-rules.md` too |
| Testing convention | `docs/testing-standards.md` |
| Auth, sessions, identity | `docs/auth-identity.md` |
| Crypto interface, keys, signing | `docs/crypto-boundary.md` |
| Schema, migrations, store interface | `docs/database-persistence.md` |
| Event parse, sign, hash, auth, state resolution | `docs/event-engine.md` |
| HTTP, TLS, rate limits, connections | `docs/http-transport.md` |
| Media | `docs/media-repository.md` |
| New attack surface or mitigated threat | `docs/threat-model.md` |
| Log fields, audit events | `docs/observability-audit.md` |
| Policy engine | `docs/trust-safety.md` |
| Module structure, cross-module dependencies | `docs/architecture.md` |
| Hardening, seccomp, sandbox, build flags | `docs/hardening.md` |
| Config key, default, reload policy, CLI flag, exit code, admin route | `docs/user-manual.md` |
| Logger module or diagnostic field | `docs/log-filtering.md`, `docs/debug-logging.md` |
| Dependency change | `docs/dependencies/*.md` |
| Client-Server endpoint | `docs/matrix-v1.19-client-server-api.md` |
| Gap closed or found | `docs/todos/capability-gaps.md`, `docs/todos/production-milestone.md` |
| New module | module `AGENTS.md`, its `CLAUDE.md` with `@AGENTS.md`, and rows in the root `AGENTS.md` tables |
| Doc added, removed or renamed under `docs/` | `mkdocs.yml` nav |
| Something the review skill cites changed | `.agent/skills/merovingian-review/` |
| A CASA requirement's status, evidence or gap | `docs/casa-requirements.md` |

The usual miss: the user manual and CHANGELOG are updated, but the owning guide is not. Also check for comments
or docs that the change makes false.

## ADR

- Needed when a future reader would otherwise undo the decision by accident. That covers a constraint the code
  relies on but does not state, a rejected alternative that looks better in isolation, and a rule about how to
  write future code. Not needed for a fact with no alternative, or for spec-mandated behaviour.
- Copied from `docs/adr/template.md`, with `* Status:` and `* Date:`. Numbered above every number that exists on
  **any** branch, never reused. A line goes in `docs/adr/index.md` in the same commit. Supersession is marked,
  never deleted.
- A diff that reverses an existing ADR's decision without superseding it is a finding.

```bash
for r in $(git for-each-ref --format='%(refname)' refs/heads refs/remotes/origin); do
  git ls-tree --name-only "$r" docs/adr/; done | grep -oE '[0-9]{4}-' | sort -u | tail -3
git diff --name-status <base>...<head> -- docs/adr
git diff <base>...<head> | grep -oE 'ADR-[0-9]{4}' | sort -u | sed 's/ADR-//' | while read n; do
  ls docs/adr/$n-*.md >/dev/null 2>&1 || echo "cited but missing: ADR-$n"; done
```

## CASA minimum

The binding text is `docs/casa-requirements.md#the-casa-minimum` (ADR-0879). The author checks the change before
raising the PR; the reviewer checks again.

- The PR names each CASA requirement the change touches and how it still holds, or says why it touches none. A PR
  without this is sent back, whatever kind of change it is.
- No erosion: no requirement's status is lowered (correcting a wrong status to Gap records a found gap and is not
  erosion), no code or test named as evidence is removed or weakened, no "Not applicable" reason is widened or made
  untrue, no switch, build option or environment variable turns a control off or loosens it, and no project security
  rule is loosened. Any of these without the owner's recorded agreement is a Blocker.
- Each affected row of `docs/casa-requirements.md` is updated in the same PR, and a newly found gap is in its gap
  list.

```bash
git diff <base>...<head> -- docs/casa-requirements.md
git diff <base>...<head> | grep -nE '^\+.*(getenv|MEROVINGIAN_[A-Z_]+|option\()'
```

## Pull request description

Headings: **Summary**, **What changed** (bullets), **Why it changed**, **CASA requirements this touches**, **CI
tests** (bullets of modified tests, then bullets of new tests). `.github/pull_request_template.md` carries them and
the author's CASA check. Check that the CI tests list matches the test files in the diff, that the CASA section
matches the requirements the diff touches, and that every claim in the description is supported (see SKILL.md
Step 1).

## Branch

Not `main`. Based on a current `origin/main`, or on the PR it is stacked on, with the merge order stated.
