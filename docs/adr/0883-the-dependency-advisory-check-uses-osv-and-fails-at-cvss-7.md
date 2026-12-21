# The dependency advisory check uses OSV and fails at CVSS 7.0, unscored advisories included

* Status: accepted
* Date: 2026-12-21

Technical Story: gap G5 of [CASA requirements](../casa-requirements.md#gaps). CASA v2.1.1 requirement 6.1.1 (ASVS
4.0.3 14.2.1) allows no third-party library at a version with a vulnerability of CVSS 7.0 or above, unless the code
does not call the vulnerable path or no fix exists yet.

## Context and Problem Statement

`dependency-vulnerability-triage.yml` ran GitHub dependency review on pull requests and a Syft inventory with a Grype
scan, with `fail-build: false`. On 2026-12-21, Syft 1.58.0 run over the repository (`syft scan dir:.`) found 101
packages: 68 GitHub Actions, 2 workflows and 31 Python packages. It found none of the C and C++ libraries. The Meson
wraps (curl, SQLite, yyjson, Catch2) and the Alpine libraries that the static tarball links (musl, libstdc++,
OpenSSL, libsodium, libpq) were not checked by anything, and the scheduled scan could not fail. Which advisory source
and which rules make a check that covers them and cannot pass without looking?

## Decision Drivers

* The check covers what the release packages contain: every wrap a shipped binary builds in, and every system library
  a package links statically.
* It fails closed. An unreachable source, an answer it cannot read, or a source that has stopped indexing a library
  fails the check. Silence is not read as safety.
* No new third-party action or Python package: the check runs on the CI runner's and the Alpine container's own
  Python.
* An exception is deliberate, justified, dated, and cannot become permanent.

## Considered Options

* OSV API (`api.osv.dev`): the GIT ecosystem by upstream repository and release tag for wraps, and the distribution
  ecosystem for system packages.
* The NVD API by CPE.
* Grype with a hand-written CycloneDX or SPDX inventory of the wraps.
* OSV's bulk export (`osv-vulnerabilities` bucket), downloaded and matched locally.

## Decision Outcome

Chosen option: the OSV API, because it is the only source that indexes curl's own advisories (curl does not publish
CVSS scores; OSV carries curl's own records with curl's ratings), NVD-derived records for SQLite, yyjson and
libsodium by upstream release tag, and Alpine's security database by origin package, all through one documented
query. `scripts/check_dependency_advisories.py` implements it.

The rules:

1. **Threshold.** An advisory at CVSS 7.0 or above fails. A CVSS v3.0 or v3.1 base vector is scored in the script. A
   qualitative rating (`Critical`, `High`/`Important`, `Moderate`/`Medium`, `Low`) counts as the lowest score of its
   CVSS band (9.0, 7.0, 4.0, 0.1). The highest score of an advisory wins.
2. **Unscored advisories fail.** An advisory with neither a CVSS v3 vector nor a qualitative rating (a CVSS v4 or v2
   vector only, or no severity) counts as 7.0 or above. The script does not compute CVSS v4: the v4 scoring
   algorithm needs a lookup table of macro-vector scores, and a hand copy of it is a larger risk than a false
   failure, which an exception can settle.
3. **Records of one flaw are one advisory.** Records for the same component that share an ID or alias (curl's own
   `CURL-CVE-…` record and NVD's `CVE-…` copy of it) are merged, and scored by the highest score any of them carries.
   The merged advisory is unscored only when none carries a score. On 2026-12-21 OSV held, for curl 8.23.0, NVD copies
   of five curl advisories without any score, which curl rates Low; scored alone they would have failed the check.
   If NVD later scores a copy higher than curl's rating, the higher score wins.
4. **Wraps fail whether or not upstream has a fix.** The project chose the pin, so keeping a pin with an unfixed
   advisory of 7.0 or above needs an exception that says why (for example, the vulnerable feature is not built).
5. **System packages fail when the distribution has a fix, or may have one.** A distribution advisory whose
   range has a `fixed` event fails. One whose range has no bound at all (no `fixed`, no `last_affected`) is
   reported, not failed: CASA allows it, and the package cannot be moved to a release that does not exist. An
   advisory whose only bound is `last_affected` also fails, on purpose. OSV's schema defines `last_affected` as the
   affected ceiling "at the time of publication in the absence of a fixed version", so it records an affected range
   with no fixed release; it does not show that an unaffected release exists. A later package may or may not exist,
   and the check cannot tell, so it fails closed. This is stricter than the rule for an advisory with no bound, and
   the difference is intended. A finite `limit` event, an upper bound that also names no fixed release (OSV
   meant for git ranges), is read the same way; a `limit` holding `*` is OSV's infinity, no bound at all. The
   failure message does not name a fixed release to move to; a dated exception
   covers the time until a fixed package is on the mirror. The owner decided this on 2026-12-21. A distribution
   record that gives no range events for the queried package cannot say whether a fix exists, so it is refused
   rather than read as unfixed, which would pass it. A wrap's record with no ranges is read as unfixed, because a
   wrap fails either way.
6. **Proof that the source still looks.** For each wrap, a release known to be affected (curl 8.3.0, SQLite 3.44.0,
   yyjson 0.8.0) is queried under every repository spelling OSV uses; an empty answer refuses the check. For an
   Alpine release, OpenSSL is queried without a version; an empty answer means OSV does not know the ecosystem name,
   and refuses the check. OSV answers a query for an unknown ecosystem with an empty list, not an error (checked on
   2026-12-21 with `Alpine:v9.99`), so without this query a misspelt or future ecosystem would pass.
7. **Exceptions** live in `.github/dependency-advisory-exceptions.json`. Each names the advisory (its ID or an
   alias) and the component, gives the reason, the date it was recorded and a review date at most 180 days later.
   A recorded date after the day of the run is refused, so an entry cannot be dated ahead to run past its review.
   Every exception past its review date fails the check, whether or not OSV still returns its advisory, and an
   expired entry never excepts a finding, so a live entry for an alias cannot hide it. When two live entries name
   one finding, the earlier review date applies. A live exception that matches nothing is reported.
8. **Where it runs.** The `library-advisories` job of `dependency-vulnerability-triage.yml` checks the wraps on every
   push, pull request, merge-queue entry and weekly schedule. The static Linux job of `packages.yml` checks the wraps
   and the Alpine libraries it links before it builds. Grype's `fail-build` is `true`, so a fixed high advisory in a
   manifest dependency fails too. A failed scheduled run opens an issue, or comments on the open one.

### Positive Consequences

* Every library a release package contains is checked against an advisory database, and a pinned version with a
  known advisory of 7.0 or above stops the change or the build.
* A source that changes its repository URL or tag form, or a misspelt ecosystem, refuses the check instead of
  passing it.
* `generate_sbom.py` stays the one list of shipped wraps: a new shipped wrap without an advisory source refuses the
  check.

### Negative Consequences

* The check needs `api.osv.dev`. An OSV outage fails every pull request until it ends.
* An advisory scored only with CVSS v4, and any advisory without a rating that no linked record rates either, fails
  until someone records an exception or OSV adds a score. This trades false failures for no false passes.
* A qualitative rating stands in for a CVSS score. curl rates its own advisories and does not use CVSS; its `High`
  counts as 7.0.
* Distribution packages link their system libraries dynamically. The library that runs is the operator's
  distribution's, updated by its own security updates, so the version a package was built against says nothing about
  the deployed one, and the check does not query it. Only the static tarball, which carries its libraries, is
  checked.
* A released static tarball is checked when it is built, not afterwards. An advisory published after the release
  shows in the next scheduled run only for the wraps, not for the Alpine libraries in the published tarball.

## Pros and Cons of the Options

### OSV API

* Good, because one query form covers curl's own advisories, NVD-derived upstream records and Alpine's database.
* Good, because GIT records list the affected release tags, so a pinned tag is matched exactly.
* Bad, because records differ in how they rate severity (CVSS v3, CVSS v4, qualitative, none), so the script needs
  the scoring rules above.

### NVD API by CPE

* Good, because every NVD record has a CVSS score.
* Bad, because curl's advisories reach NVD late and with NVD's own score, CPE version ranges for these libraries are
  often missing or wrong, and the API is rate-limited without a key, which would be a secret in CI.
* Bad, because it has no Alpine data.

### Grype with a hand-written inventory

* Good, because the tooling is already in the workflow.
* Bad, because Grype matches C libraries by CPE and package type, and a generic or GitHub package for curl or yyjson
  matches poorly. A failed match is a silent pass, and nothing proves the match.

### OSV bulk export

* Good, because one download covers every query and needs no API.
* Bad, because the GIT export is over 240 MB, and the matching rules (range events, tags, ecosystems) would be
  reimplemented in the script instead of using OSV's own.

## Links

* Closes gap G5 of [CASA requirements](../casa-requirements.md#gaps), requirement 6.1.1
* Relates to [ADR-0598](0598-the-release-sbom-is-generated-from-the-licence-inventory-and-wrap-pins-inside-each-publishing-workflow.md)
  (the SBOM generator this check takes its wraps from)
* Relates to [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
