#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Find and rewrite link targets in the project's Markdown.

The documentation site hooks (scripts/mkdocs_site_hooks.py) and the release
documentation stager (scripts/stage_release_docs.py) both rewrite relative
links in the same Markdown, so they share this one reader: inline links and
images (`[text](target)`, `![alt](target)`) and reference definitions
(`[label]: target`), with a target written bare or in angle brackets. Fenced
code blocks and inline code spans are reproduced unchanged. HTML `href` and
`src` attributes are not read.
"""
from __future__ import annotations

import re
from collections.abc import Callable

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_CODE_SPAN = re.compile(r"(`+)(?:.+?)\1")
_INLINE_TARGET = re.compile(r"(\]\(\s*)(<[^>]+>|[^)\s]+)")
_REFERENCE_TARGET = re.compile(r"^( {0,3}\[[^\]]+\]:\s*)(<[^>]+>|\S+)")
URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def map_link_targets(markdown: str, rewrite: Callable[[str], str]) -> str:
    """Return markdown with each link target replaced by rewrite(target).

    rewrite receives the target without angle brackets and returns the new
    target, or the same one to leave it. Angle brackets are kept around a
    target that had them.
    """

    def replace(match: re.Match[str]) -> str:
        target = match.group(2)
        bracketed = target.startswith("<") and target.endswith(">")
        raw = target[1:-1] if bracketed else target
        rewritten = rewrite(raw)
        if rewritten == raw:
            return match.group(0)
        return match.group(1) + (f"<{rewritten}>" if bracketed else rewritten)

    def rewrite_prose(line: str) -> str:
        pieces = []
        position = 0
        for span in _CODE_SPAN.finditer(line):
            pieces.append(_INLINE_TARGET.sub(replace, line[position : span.start()]))
            pieces.append(span.group(0))
            position = span.end()
        pieces.append(_INLINE_TARGET.sub(replace, line[position:]))
        return _REFERENCE_TARGET.sub(replace, "".join(pieces))

    output = []
    fence = ""
    for line in markdown.splitlines(keepends=True):
        opening = _FENCE.match(line)
        if fence:
            if opening and opening.group(1)[0] == fence[0] and len(opening.group(1)) >= len(fence):
                fence = ""
            output.append(line)
        elif opening:
            fence = opening.group(1)
            output.append(line)
        else:
            output.append(rewrite_prose(line))
    return "".join(output)
