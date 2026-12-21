# Dependency reviews

This folder records reviewed third-party dependencies and the boundary each one
is allowed to cross. Each dependency must remain behind a project-owned module
or tooling boundary so upstream APIs do not leak across the homeserver.

## Reviewed dependencies

| Dependency | Scope | Review |
| --- | --- | --- |
| LibSodium | Runtime cryptography | [libsodium.md](libsodium.md) |
| OpenSSL | Runtime TLS listener boundary | [openssl.md](openssl.md) |
| libcurl | Federation outbound HTTP client | [libcurl.md](libcurl.md) |
| PostgreSQL libpq | Runtime PostgreSQL client | [postgresql-libpq.md](postgresql-libpq.md) |
| SQLite | Runtime/development embedded database | [sqlite.md](sqlite.md) |
| yyjson | Canonical JSON parser adapter | [yyjson.md](yyjson.md) |
| Catch2 | Test framework | [catch2.md](catch2.md) |
| MkDocs and Material for MkDocs | Documentation site tooling | [mkdocs.md](mkdocs.md) |

## Review rules

- Runtime dependencies must be wrapped behind a Merovingian namespace boundary.
- Third-party handles must be RAII-managed before they leave the implementation
  file that owns them.
- Third-party headers should be treated as system includes where supported so
  warning-as-error applies to project code.
- Direct third-party dependencies resolve from operating-system packages so
  production deployments receive distro security updates: **OpenSSL, LibSodium,
  PostgreSQL libpq, and libcurl** are system-provided on every platform
  (`allow_fallback: false`), as are the **libpng** and **libjpeg-turbo** image
  codecs used by the sandboxed thumbnail worker. Only **SQLite**, **yyjson**,
  and the **Catch2** test framework build from source-pinned wraps when no
  system copy is present (the build wrappers always use the wraps). The
  OS-supplied dependencies have no wrap file
  ([ADR-0218](../adr/0218-os-supplied-dependencies-carry-no-wrap.md)), except
  libcurl, whose wrap only the static musl build uses. See [platform-support.md](../platform-support.md) for
  per-platform package names.
- Direct dependencies must be pinned immutably. Source-pinned dependencies use
  Meson `[wrap-file]` entries with SHA-256 hashes. See the per-dependency review
  notes and [licenses.md](licenses.md) for the license compatibility matrix.
- Test-only dependencies must not be linked into production targets.

## Known vulnerabilities

No shipped library may sit at a version with a known vulnerability of CVSS 7.0
or above (CASA 6.1.1, [ADR-0883](../adr/0883-the-dependency-advisory-check-uses-osv-and-fails-at-cvss-7.md)).
`scripts/check_dependency_advisories.py` enforces it against the
[OSV](https://osv.dev) API:

- Every wrap a shipped binary builds in (the shipped wraps of
  `scripts/generate_sbom.py`: curl, SQLite, yyjson) is looked up at its pinned
  release by upstream repository and tag. Catch2 is test-only and not checked.
  The `library-advisories` job of `dependency-vulnerability-triage.yml` runs it
  on every push, pull request, merge-queue entry and weekly.
- The static Linux job of `packages.yml` also checks the Alpine libraries the
  tarball links (musl, libstdc++, OpenSSL, libsodium, libpq, zlib), at the
  installed versions, before it builds.
- An advisory at 7.0 or above fails. A CVSS v3 vector is scored; a qualitative
  rating counts as the bottom of its CVSS band; an advisory with neither counts
  as 7.0 or above. Records of one flaw that share an ID or alias (curl's own
  record and NVD's copy) are one advisory, at the highest score any carries.
  A wrap fails whether or not upstream has a fix. An Alpine library fails when
  Alpine has a fix, and when the advisory's only bound is `last_affected` or a
  finite `limit` (no fixed release is known, so the check fails closed); an
  advisory with no bound at all is reported, not failed.
- The check refuses (exit 2) when OSV cannot be reached, answers something it
  cannot read, or returns nothing for a release known to be affected.
- Grype, on the Syft inventory, fails on a fixed high advisory in the manifest
  dependencies (Python and GitHub Actions). A failed scheduled run of the
  workflow opens an issue, or comments on the open one.

Bumping a wrap is the fix. When that is not possible, add an entry to
`.github/dependency-advisory-exceptions.json`:

```json
{
  "exceptions": [
    {
      "advisory": "CVE-2023-38545",
      "component": "libcurl",
      "reason": "Why the code does not reach the flaw, or why no fixed release exists.",
      "recorded": "2026-12-21",
      "review_by": "2027-03-21"
    }
  ]
}
```

`advisory` is the OSV ID or any alias of it. `component` is the
`generate_sbom.py` name of a wrap, or `<origin> (Alpine:vX.Y)` for an Alpine
library, as the check prints it. `recorded` is no later than the day the check
runs, and `review_by` is at most 180 days after it. Once `review_by` passes, the
check fails until the entry is renewed with a new reason or removed, even if
the advisory no longer appears; an expired entry never excepts anything. Two
entries for one advisory (by its ID and an alias) apply the earlier review
date. The pull request that adds an entry names it under CASA
6.1.1.

The distribution packages link their system libraries dynamically: the copy
that runs is the operator's distribution's, kept current by its security
updates, so no check queries the version a package was built against.
