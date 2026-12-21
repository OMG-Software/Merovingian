#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy the docs a release archive or CI artifact ships, with links that resolve (ADR-0881).

Usage: stage_release_docs.py [--ref COMMIT] PACKAGE_ROOT

SHIPPED_DOCS is the one list of docs that scripts/stage-release-tarball.sh,
scripts/build-static-linux.sh and the CI artifacts in .github/workflows/ci.yml
ship. Each is copied from this checkout to the same path under PACKAGE_ROOT
(README.md and LICENSE at its root, the rest under docs/), mode 0644.

Every relative link in a copied Markdown file is then judged against what
PACKAGE_ROOT holds, because the archive mirrors the repository's layout:

- a link to a file PACKAGE_ROOT holds stays relative, so it works offline;
- any other link to a repository file or directory becomes an absolute GitHub
  URL at the commit the archive is built from, so a reader of a release's docs
  reads that release's text, not main's;
- a link to nothing, or out of the repository, refuses the staging (exit 1).

Run it after everything else is staged, so links to files such as
config/merovingian.conf.example stay local. A file staged later is reached
through its pinned GitHub URL instead, which still resolves.

The commit is --ref, else `git rev-parse HEAD` in this checkout, else
GITHUB_SHA. It must be a full commit ID: a branch or tag can move.
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

from markdown_links import URL_SCHEME, map_link_targets

REPO_ROOT = Path(__file__).resolve().parents[1]

# The docs every archive ships, by repository path. release-process.md and
# security-review-checklist.md ("Release evidence") list them; change both
# with this list.
SHIPPED_DOCS = (
    "LICENSE",
    "README.md",
    "docs/user-manual.md",
    "docs/release-process.md",
    "docs/security-review-checklist.md",
)

_COMMIT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_REPO_URL = re.compile(r"^repo_url:\s*(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/?\s*$", re.MULTILINE)


class StagingError(Exception):
    """The docs cannot be staged with every link resolving."""


def checked_ref(ref: str) -> str:
    """Return ref if it is a full lower-case SHA-1 or SHA-256 commit ID."""
    if not _COMMIT_ID.fullmatch(ref):
        raise StagingError(f"{ref!r} is not a full commit ID; links must pin the archive's own commit")
    return ref


def build_ref(repo_root: Path) -> str:
    """Return the commit the archive is built from: git's HEAD, else GITHUB_SHA."""
    try:
        result = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
                                capture_output=True, text=True, check=False)
    except OSError:
        result = None
    if result is not None and result.returncode == 0:
        return checked_ref(result.stdout.strip())
    sha = os.environ.get("GITHUB_SHA", "")
    if sha:
        return checked_ref(sha)
    raise StagingError("cannot tell which commit this is: not a git checkout, GITHUB_SHA unset, and no --ref")


def repository_url(repo_root: Path) -> str:
    """Return the GitHub repository URL that mkdocs.yml names as repo_url."""
    match = _REPO_URL.search((repo_root / "mkdocs.yml").read_text(encoding="utf-8"))
    if match is None:
        raise StagingError("mkdocs.yml names no GitHub repo_url")
    return match.group(1)


def rewrite_links(markdown: str, *, source: str, archive_root: Path, repo_root: Path,
                  repo_url: str, ref: str) -> str:
    """Return markdown with each relative link resolving inside archive_root or pinned to ref.

    source is the document's repository path, which is also its path in the archive.
    """
    source_dir = posixpath.dirname(source)
    archive_real = archive_root.resolve()
    repo_real = repo_root.resolve()

    def rewrite(target: str) -> str:
        if not target or target.startswith("#") or URL_SCHEME.match(target):
            return target
        path, hash_mark, fragment = target.partition("#")
        # Judge the decoded path: "%2Fetc" is "/etc", which posixpath.join would
        # put in place of the document's directory.
        decoded = unquote(path)
        if decoded.startswith("/"):
            raise StagingError(f"{source}: link {target!r} is an absolute path")
        repo_path = posixpath.normpath(posixpath.join(source_dir, decoded))
        if repo_path == ".." or repo_path.startswith("../"):
            raise StagingError(f"{source}: link {target!r} points outside the repository")
        in_archive = archive_root / repo_path
        if in_archive.is_file():
            # A symlink in the staged tree must not make a file outside it count as shipped.
            if not in_archive.resolve().is_relative_to(archive_real):
                raise StagingError(f"{source}: link {target!r} leads outside the archive")
            return target
        location = repo_root / repo_path
        if location.exists() and not location.resolve().is_relative_to(repo_real):
            raise StagingError(f"{source}: link {target!r} points outside the repository")
        if location.is_file():
            kind = "blob"
        elif location.is_dir():
            kind = "tree"
        else:
            raise StagingError(f"{source}: link {target!r} names nothing in the repository")
        return f"{repo_url}/{kind}/{ref}/{repo_path}{hash_mark}{fragment}"

    return map_link_targets(markdown, rewrite)


def stage(package_root: Path, *, repo_root: Path, ref: str) -> None:
    """Copy SHIPPED_DOCS under package_root, rewriting the links in the Markdown ones."""
    if not package_root.is_dir():
        raise StagingError(f"{package_root} is not a directory")
    repo_url = repository_url(repo_root)
    for relative in SHIPPED_DOCS:
        (package_root / relative).parent.mkdir(parents=True, exist_ok=True)
    # Every doc is judged against the finished set, so write the plain files first.
    sources = {relative: (repo_root / relative).read_bytes() for relative in SHIPPED_DOCS}
    for relative, content in sources.items():
        write(package_root / relative, content)
    for relative, content in sources.items():
        if relative.endswith(".md"):
            markdown = content.decode("utf-8")
            rewritten = rewrite_links(markdown, source=relative, archive_root=package_root,
                                      repo_root=repo_root, repo_url=repo_url, ref=ref)
            write(package_root / relative, rewritten.encode("utf-8"))


def write(target: Path, content: bytes) -> None:
    # Replace, never write through, whatever is at the path (a symlink included).
    target.unlink(missing_ok=True)
    target.write_bytes(content)
    target.chmod(0o644)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", help="the full commit ID to pin links to (default: git HEAD, else GITHUB_SHA)")
    parser.add_argument("package_root", type=Path)
    args = parser.parse_args(argv)
    try:
        ref = checked_ref(args.ref) if args.ref is not None else build_ref(REPO_ROOT)
        stage(args.package_root, repo_root=REPO_ROOT, ref=ref)
    except (StagingError, OSError, UnicodeDecodeError) as error:
        print(f"stage_release_docs.py: {error}", file=sys.stderr)
        return 1
    print(f"Staged {len(SHIPPED_DOCS)} docs in {args.package_root}, links pinned to {ref}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
