#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 James Chapman
# SPDX-License-Identifier: GPL-3.0-or-later
"""The step reader the workflow tooling tests share: each step of a GitHub Actions workflow as a dict."""
from __future__ import annotations

import re

# A YAML literal block scalar indicator (`|`, with an optional chomping indicator and indentation digit).
LITERAL_BLOCK = re.compile(r"\|[-+]?[1-9]?|\|[1-9][-+]?")


def workflow_steps(workflow: str) -> list[dict[str, object]]:
    """Each step of every job: its top-level `key: value` pairs, a `with` dict, and `job`,
    the index of the `steps:` list it belongs to.

    A deliberately small reader for this repository's workflows (no PyYAML on
    every CI image): steps are the `- ` items under a `steps:` key, comment
    lines are ignored, and values keep their text with surrounding quotes removed.
    A literal block scalar (`run: |`) is read as its lines, each stripped, joined by a
    newline, without its blank and comment lines, so a test can check a command
    line by line. A folded one (`run: >`) is not read: YAML joins its lines, so a
    comment line in it comments out the command after it. Its value stays the
    indicator, which matches no command.
    """
    steps: list[dict[str, object]] = []
    steps_key_indent = None  # indentation of the `steps:` key being read, if any
    step_indent = None  # indentation of that key's `- ` items
    current: dict[str, object] | None = None
    in_with = False
    job = -1
    # The block scalar being read: the dict and key it belongs to, the key's indentation, and its lines so far.
    block: tuple[dict, str, int, list[str]] | None = None
    for raw in workflow.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        text = raw.strip()
        if block is not None:
            target, key, key_indent, lines = block
            if indent > key_indent:
                if not text.startswith("#"):
                    lines.append(text)
                    target[key] = "\n".join(lines)
                continue
            block = None
        if text.startswith("#"):
            continue
        if text == "steps:":
            steps_key_indent, step_indent, current, in_with = indent, None, None, False
            job += 1
            continue
        if steps_key_indent is None:
            continue
        if indent <= steps_key_indent:
            # Left the steps list (a sibling of `steps:` or a parent key).
            steps_key_indent, step_indent, current, in_with = None, None, None, False
            continue
        if step_indent is None and text.startswith("- "):
            step_indent = indent
        if step_indent is None:
            continue
        if indent == step_indent and text.startswith("- "):
            current = {"with": {}, "job": job}
            steps.append(current)
            text, indent, in_with = text[2:], indent + 2, False
        if current is None:
            continue
        key, separator, value = text.partition(":")
        if not separator:
            continue
        # YAML reads a quoted key as the same key.
        key = key.strip().strip("'\"")
        value = value.strip().strip("'\"")
        target: dict | None = None
        if indent == step_indent + 2:
            in_with = key == "with"
            if not in_with:
                target = current
        elif in_with and indent == step_indent + 4:
            target = current["with"]  # type: ignore[assignment]
        if target is None:
            continue
        if LITERAL_BLOCK.fullmatch(value):
            target[key] = ""
            block = (target, key, indent, [])
        else:
            target[key] = value
    return steps
