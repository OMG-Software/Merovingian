#!/usr/bin/env python3
"""MkDocs hooks for the Merovingian documentation site.

The documents under docs/ are written to be read in the repository, so they
link freely to source files, workflows, module AGENTS.md files and the vendored
Matrix spec mirror, none of which the site publishes. These hooks:

- rewrite each link to a file outside the published site so it opens on GitHub
  at the commit the site was built from, and each link into the spec mirror so
  it opens the same section of https://spec.matrix.org/v1.19/;
- publish the repository CHANGELOG.md as the changelog page;
- stamp the footer with the project version and commit the site was built from.

A link whose target exists nowhere in the repository is left untouched, so the
strict build still reports it as broken.
"""
from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote

# MkDocs puts this file's directory on sys.path while it imports the hooks.
from markdown_links import URL_SCHEME, map_link_targets

REPO_ROOT = Path(__file__).resolve().parents[1]
CHANGELOG_PAGE = "changelog.md"
SPEC_MIRROR = "docs/matrix-v1.19-spec/"
SPEC_BASE = "https://spec.matrix.org/v1.19/"

_PROJECT_VERSION = re.compile(r"project\(.*?\bversion:\s*'([^']+)'", re.DOTALL)


def project_version(meson_build: str) -> str:
    """Return the version declared in the project() call of meson.build."""
    match = _PROJECT_VERSION.search(meson_build)
    if match is None:
        raise ValueError("meson.build declares no project version")
    return match.group(1)


def _spec_url(mirror_path: str, anchor: str) -> str:
    # Inverse of scripts/repoint_spec_links.py: "rooms/v12.md" -> "rooms/v12/",
    # "rooms/index.md" -> "rooms/", "index.md" -> "".
    page = mirror_path.removesuffix(".md")
    if page == "index" or page.endswith("/index"):
        page = page.removesuffix("index")
    else:
        page += "/"
    return SPEC_BASE + page + anchor


def _rewrite_target(
    target: str,
    *,
    origin_dir: str,
    page_dir: str,
    published: set[str],
    repo_root: Path,
    repo_url: str,
    ref: str,
) -> str:
    if not target or target.startswith(("#", "/")) or URL_SCHEME.match(target):
        return target

    path, hash_mark, fragment = target.partition("#")
    anchor = hash_mark + fragment
    repo_path = posixpath.normpath(posixpath.join(origin_dir, unquote(path)))
    if repo_path == ".." or repo_path.startswith("../"):
        return target

    if repo_path.startswith("docs/"):
        docs_path = repo_path.removeprefix("docs/")
        if docs_path in published:
            if origin_dir == "docs" or origin_dir.startswith("docs/"):
                return target
            return posixpath.relpath(docs_path, page_dir or ".") + anchor

    if repo_path.startswith(SPEC_MIRROR) and repo_path.endswith(".md"):
        if (repo_root / repo_path).is_file():
            return _spec_url(repo_path.removeprefix(SPEC_MIRROR), anchor)

    location = repo_root / repo_path
    if location.is_file():
        url = f"{repo_url}/blob/{ref}/{repo_path}{anchor}"
    elif location.is_dir():
        url = f"{repo_url}/tree/{ref}/{repo_path}{anchor}"
    else:
        return target
    return url


def rewrite_links(
    markdown: str,
    *,
    origin_dir: str,
    page_dir: str,
    published: set[str],
    repo_root: Path,
    repo_url: str,
    ref: str,
) -> str:
    """Rewrite relative link targets that the site does not publish.

    origin_dir is the repository directory the links were written relative to,
    page_dir the docs/-relative directory the page is published from, and
    published the docs/-relative paths of every page the site contains.
    Fenced code blocks and inline code spans are reproduced unchanged.
    """

    def rewrite(target: str) -> str:
        return _rewrite_target(
            target,
            origin_dir=origin_dir,
            page_dir=page_dir,
            published=published,
            repo_root=repo_root,
            repo_url=repo_url,
            ref=ref,
        )

    return map_link_targets(markdown, rewrite)


# --- MkDocs event handlers ---------------------------------------------------


def _build_ref() -> str:
    return os.environ.get("GITHUB_SHA") or "main"


def on_config(config):
    version = project_version((REPO_ROOT / "meson.build").read_text(encoding="utf-8"))
    commit = os.environ.get("GITHUB_SHA", "")
    built_from = f"Merovingian {version}"
    if commit:
        built_from += f" at {commit[:12]}"
    config.copyright = f"{config.copyright}<br>Documentation for {built_from}"
    return config


def on_files(files, config):
    from mkdocs.structure.files import File

    changelog = File.generated(
        config, CHANGELOG_PAGE, abs_src_path=str(REPO_ROOT / "CHANGELOG.md")
    )
    changelog.edit_uri = "../CHANGELOG.md"
    files.append(changelog)
    return files


def on_page_markdown(markdown, page, config, files):
    src_uri = page.file.src_uri
    page_dir = posixpath.dirname(src_uri)
    if src_uri == CHANGELOG_PAGE:
        origin_dir = ""
    else:
        origin_dir = posixpath.join("docs", page_dir) if page_dir else "docs"
    published = {file.src_uri for file in files.documentation_pages()}
    return rewrite_links(
        markdown,
        origin_dir=origin_dir,
        page_dir=page_dir,
        published=published,
        repo_root=REPO_ROOT,
        repo_url=config.repo_url.rstrip("/"),
        ref=_build_ref(),
    )
