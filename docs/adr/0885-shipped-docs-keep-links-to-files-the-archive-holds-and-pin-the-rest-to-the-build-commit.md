# Shipped docs keep links to files the archive holds and pin the rest to the build commit

* Status: accepted
* Date: 2026-12-21

Technical Story: CodeRabbit's review of the CASA minimum pull request (OMG-Software/Merovingian#614) found that
`docs/security-review-checklist.md`, which every archive ships, links to `docs/casa-requirements.md`, which none
ships. The owner chose to fix the whole class of broken links in a pull request of its own.

## Context and Problem Statement

Three kinds of archive ship a few docs: the release tarball (`scripts/stage-release-tarball.sh`), the static Linux
fallback (`scripts/build-static-linux.sh`, the only tarball a release publishes) and the four CI artifacts in
`.github/workflows/ci.yml`. Each kept its own copy of the doc list, and the lists had drifted: the CI artifacts left
out `docs/release-process.md` and `LICENSE`, and put `README.md` inside `docs/`, where its `docs/...` links break.

The docs are written to be read in the repository, so they link to about 60 paths the archives do not hold: other
docs, ADRs, workflows, `CHANGELOG.md`, `CONTRIBUTING.md` and the BSD example config. Every one was a broken link in
an archive. How should a shipped doc's links resolve, and where is the list of shipped docs kept?

## Decision Drivers

* A link in a shipped doc must open something, offline where it can.
* A reader of the 1.1.3 checklist must read the 1.1.3 CASA document, not whatever `main` holds later.
* The archives must not grow by the whole documentation tree.
* The release evidence (checksums, signatures, attestations, reproducible static build) must not change in kind.
* One list of shipped docs, so the archives cannot drift apart again.

## Considered Options

* Ship the closure of linked docs.
* Rewrite every relative link to the published documentation site.
* Keep a defined set of shipped docs; keep a link relative when the archive holds its target, and rewrite every other
  repository link to GitHub at the commit the archive is built from.
* The same, pinned to the release tag rather than the commit.

## Decision Outcome

Chosen option: keep the defined set, keep links to files the archive holds, and pin every other repository link to
the build commit, because it is the only option that resolves every link, works offline for the shipped set and
pins every other link to the release's own text without growing the archive.

`scripts/stage_release_docs.py` holds `SHIPPED_DOCS`, the one list (`LICENSE`, `README.md`, `docs/user-manual.md`,
`docs/release-process.md`, `docs/security-review-checklist.md`), and every archive stages its docs by running it.
It copies each doc to the same path in the archive and judges each relative link against the finished archive: a
target the archive holds keeps its relative link; any other repository file or directory becomes
`<repo_url>/blob/<commit>/<path>` or `/tree/`, with `repo_url` read from `mkdocs.yml`; a link to nothing, or out
of the repository, refuses the staging, so a broken link stops the build instead of shipping. A path is judged after
percent-decoding, so `%2Fetc` is the absolute path `/etc` and is refused, and through symlinks, so a symlink in the
staged tree cannot make a file outside the archive count as shipped. Links are found by
`scripts/markdown_links.py`, the reader the documentation site's hooks also use.

Rules a future change must keep:

* **The commit, not a tag or a branch.** The stager accepts only a full commit ID (`--ref`, else `git rev-parse
  HEAD`, else `GITHUB_SHA`). `packages.yml` builds the `latest` packages from `main`, where no tag exists, and builds
  them again at the tag for a release
  ([ADR-0742](0742-build-test-and-package-platform-lists-and-a-tag-ships-what-latest-ships.md)); the commit pins
  both, and a tag can be moved. `main` changes under the reader. The documentation site is not versioned, so it
  cannot pin.
* **Run the stager last.** It keeps a link relative only when the target is already in the archive, so files staged
  before it, such as `config/merovingian.conf.example`, stay offline. A file staged after it is reached through its
  pinned URL, which still resolves.
* **The archive mirrors the repository layout.** A kept link is reproduced unchanged, which is correct only while a
  shipped file sits at its repository path. So the CI artifacts now carry `README.md` and `LICENSE` at their root and
  `docs/release-process.md` too, as the tarballs do.
* **Change the list in one place.** A doc is added to or removed from every archive by editing `SHIPPED_DOCS`, and
  `docs/release-process.md` and `docs/security-review-checklist.md` with it.
* **The BSD CI jobs stage the docs on the host.** The BSD VMs do not reliably have a `python3` command, so the host
  stages the config and docs before the VM action syncs the workspace into the guest, which adds the binary and
  packs the artifact.

`shipped-doc-links-tooling` (`tests/tooling/test_shipped_doc_links.py`) stages the release tarball and the static
fallback with fake build tools, simulates the CI artifact, checks that every CI artifact job runs the stager, and
fails on any relative link that does not open a file in the archive or any GitHub file link not pinned to one full
commit ID. It reads links with its own reader, not the stager's.

### Positive Consequences

* Every link in every shipped doc resolves; the CASA links from the checklist and `README.md` open the CASA document
  of the release.
* The static tarball stays reproducible: two builds of one commit write the same links.
* The three archive kinds ship the same docs at the same paths.

### Negative Consequences

* Links outside the shipped set need network access and GitHub.
* An archive built from a commit that was never pushed links to pages that do not exist. Such an archive is a local
  build, not a release.
* Staging needs a Python 3 interpreter (`PYTHON`, default `python3`) and either a git checkout or `GITHUB_SHA`.
* Anchors are kept as written and are not checked.

## Pros and Cons of the Options

### Ship the closure of linked docs

* Good, because every link works offline.
* Bad, because the closure takes in most of `docs/` and its more than 700 ADRs, and source files and workflows
  besides.

### Rewrite every relative link to the published documentation site

* Good, because the site renders the docs well.
* Bad, because the site is built only from `main` and is not versioned, so it cannot pin a release's text.
* Bad, because links between shipped docs would no longer work offline.

### Pin to the release tag rather than the commit

* Good, because a tag reads better than a commit ID.
* Bad, because the `latest` packages are built from `main`, where no tag exists, and a tag can be moved.

## Links

* Refines [ADR-0597](0597-a-release-is-any-tag-that-names-the-meson-version-and-ships-what-meson-installs.md)
* Relates to [ADR-0742](0742-build-test-and-package-platform-lists-and-a-tag-ships-what-latest-ships.md)
* Relates to [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
