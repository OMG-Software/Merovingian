#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 James Chapman
# SPDX-License-Identifier: GPL-3.0-or-later
"""The workflow reader the tooling tests share: a GitHub Actions workflow, or one job of it, as dicts and lists.

Not every CI image has PyYAML, so this reads a small part of YAML: block mappings and lists, block scalars, and
values that end on their own line. It raises ValueError for anything else. A reader that passed over what it does
not know could read text as a key, or miss the end of a command, and a test would then judge a workflow that GitHub
does not run.
"""
from __future__ import annotations

import re

# A plain key, or a quoted one without an escape. YAML reads a quoted key as the same key.
KEY = re.compile(r"""(?:([A-Za-z0-9_][A-Za-z0-9_./-]*)|'([^'\\]*)'|"([^"\\]*)"):(?=\s|$)""")
# A block scalar's header, literal (`|`) or folded (`>`).
BLOCK_HEADER = re.compile(r"([|>](?:[-+]?[1-9]?|[1-9][-+]))(?:\s+#.*)?")
QUOTED = re.compile(r"""'((?:[^']|'')*)'(?!')|"([^"\\]*)\"""")
COMMENT_OR_END = re.compile(r"\s*$|\s+#")
# Characters YAML may take for a line break, or refuse, where Python's split("\n") does not, and the white space that
# Python's `\s` and strip() take for a blank where YAML, which knows only the space and the tab, keeps it as text.
UNREADABLE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]")


# The environment names a guarded workflow or job may set. Another, such as PATH or BASH_ENV, could change what a
# command runs.
COMPILER_NAMES = {"CC", "CXX"}


class _Reader:
    def __init__(self, text: str) -> None:
        if UNREADABLE.search(text):
            raise ValueError("a control character, or white space that YAML reads as text, is not read")
        self.lines = text.split("\n")
        self.position = 0

    def refuse(self, why: str) -> ValueError:
        return ValueError(f"line {self.position + 1}: {why}: {self.lines[self.position].strip()!r}")

    def peek(self) -> tuple[int, str] | None:
        """The indentation and text of the next line that is not blank or a comment."""
        while self.position < len(self.lines):
            line = self.lines[self.position]
            text = line.lstrip(" ")
            if text and not text.startswith("#"):
                if "\t" in text:
                    raise self.refuse("a tab is not read")
                return len(line) - len(text), text.rstrip()
            self.position += 1
        return None

    def node(self, indent: int) -> dict | list:
        line = self.peek()
        assert line is not None
        return self.items(indent) if line[1].startswith("- ") else self.mapping(indent)

    def mapping(self, indent: int) -> dict[str, object]:
        found: dict[str, object] = {}
        while (line := self.peek()) is not None and line[0] >= indent:
            text = line[1]
            if line[0] > indent:
                raise self.refuse("a line that continues the value above it is not read")
            if text.startswith("- "):
                break  # the next item of the list this mapping is in, or a stray one its caller refuses
            key = KEY.match(text)
            if key is None:
                raise self.refuse("not a plain `key: value`")
            name = next(group for group in key.groups() if group is not None)
            if name in found:
                raise self.refuse("a key is set twice")
            found[name] = self.value(text[key.end():].strip(), indent)
        return found

    def items(self, indent: int) -> list[object]:
        found: list[object] = []
        while (line := self.peek()) is not None and line[0] >= indent:
            text = line[1]
            if line[0] > indent:
                raise self.refuse("a line that continues the value above it is not read")
            if not text.startswith("- "):
                break  # the key after this list, when the list is not indented past its own key
            rest = text[2:].lstrip()
            if KEY.match(rest):
                # Read the item's mapping as if its first key stood on a line of its own.
                item_indent = indent + len(text) - len(rest)
                self.lines[self.position] = " " * item_indent + rest
                found.append(self.mapping(item_indent))
            else:
                found.append(self.scalar(rest))
                self.position += 1
        return found

    def value(self, text: str, indent: int) -> object:
        """The value of a key at `indent`, whose own line holds `text` after the key."""
        if BLOCK_HEADER.fullmatch(text):
            return self.block(text, indent)
        if text and not text.startswith("#"):
            read = self.scalar(text)
            self.position += 1
            return read
        self.position += 1
        line = self.peek()
        if line is not None and (line[0] > indent or (line[0] == indent and line[1].startswith("- "))):
            return self.node(line[0])
        return ""

    def block(self, header: str, indent: int) -> str:
        """A literal block as its lines, each stripped, without its blank and comment lines, so a test can check a
        script line by line. A folded block is its indicator, which matches no command: YAML joins its lines, so a
        comment line in it comments out the command after it."""
        indicator = header.split()[0]
        self.position += 1
        body: list[str] = []
        first_indent = None
        while self.position < len(self.lines):
            line = self.lines[self.position]
            line_indent = len(line) - len(line.lstrip(" "))
            if line.strip():
                if line_indent <= indent:
                    break
                first_indent = line_indent if first_indent is None else first_indent
                if line_indent < first_indent:
                    raise self.refuse("a line indented less than the block it is in is not read")
                if not line.strip().startswith("#"):
                    body.append(line.strip())
                elif "${{" in line:
                    # GitHub puts the expression's value in the script first, and its second line is no comment.
                    raise self.refuse("an expression in a script's comment is not read")
            elif "\t" in line or (first_indent is None and line_indent > indent + 1):
                raise self.refuse("a blank line that YAML may take for the block's indentation is not read")
            self.position += 1
        return "\n".join(body) if indicator.startswith("|") else indicator

    def scalar(self, text: str) -> str:
        """A value that starts and ends on this line, without its comment. A `[` or `{` collection stays text."""
        if text[0] in "'\"":
            quoted = QUOTED.match(text)
            if quoted is None or not COMMENT_OR_END.match(text, quoted.end()):
                raise self.refuse("a quoted value that has an escape or does not end on its line is not read")
            single, double = quoted.groups()
            return double if single is None else single.replace("''", "'")
        if text[0] in "[{":
            return text[:self.collection_end(text)]
        plain = re.split(r"\s#", text, maxsplit=1)[0].rstrip()
        if re.match(r"[!&*|>%@`#,\]}]|[-?:](?:\s|$)", plain) or re.search(r":(?:\s|$)", plain):
            raise self.refuse("not a plain value")
        return plain

    def collection_end(self, text: str) -> int:
        closers: list[str] = []
        position = 0
        while position < len(text):
            character = text[position]
            if character in "'\"":
                quoted = QUOTED.match(text, position)
                if quoted is None or text[position - 1] not in "[{,: ":
                    raise self.refuse("a quote in a collection is not read")
                position = quoted.end()
                continue
            if character in "[{":
                closers.append("]" if character == "[" else "}")
            elif character in "]}":
                if closers.pop() != character:
                    raise self.refuse("a collection is not closed as it was opened")
                if not closers:
                    if not COMMENT_OR_END.match(text, position + 1):
                        break
                    return position + 1
            elif character == "#" and text[position - 1] == " ":
                break
            position += 1
        raise self.refuse("a collection that does not end on its line is not read")


def read_workflow(text: str) -> dict[str, object]:
    """The mapping `text` holds, at whatever indentation it starts; a ValueError when any of it is not read."""
    reader = _Reader(text)
    line = reader.peek()
    if line is None:
        return {}
    found = reader.mapping(line[0])
    if reader.peek() is not None:
        raise reader.refuse("a line outside the mapping is not read")
    return found


def job_steps(job: object) -> list[dict[str, object]]:
    """The steps of one job from read_workflow, each as the keys it sets; none for a job without `steps`."""
    if not isinstance(job, dict):
        raise ValueError(f"a job is not a mapping: {job!r}")
    steps = job.get("steps", [])
    if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
        raise ValueError(f"the steps are not a list of mappings: {steps!r}")
    return steps


def key_problems(scope: str, settings: dict[str, object], allowed: set[str]) -> list[str]:
    """What `settings`, the keys of a workflow, a job or a step, sets beyond `allowed`, and any name but
    COMPILER_NAMES in its `env`."""
    problems = [f"the {scope} sets {key!r}" for key in sorted(settings.keys() - allowed)]
    environment = settings.get("env") or {}
    if not isinstance(environment, dict):
        return [*problems, f"the {scope}'s env is not a block mapping"]
    return problems + [f"the {scope}'s env sets {name!r}" for name in sorted(environment.keys() - COMPILER_NAMES)]


def workflow_steps(workflow: str) -> list[dict[str, object]]:
    """Each step of every job of a workflow, or of one job's own text, with its `with` as a dict even when it
    sets none, and `job`, the index of the job it belongs to."""
    tree = read_workflow(workflow)
    jobs = tree.get("jobs", {"": tree})
    if not isinstance(jobs, dict):
        raise ValueError(f"the jobs are not a mapping: {jobs!r}")
    found = []
    for index, job in enumerate(jobs.values()):
        for step in job_steps(job):
            inputs = step.get("with", {})
            if not isinstance(inputs, dict):
                raise ValueError(f"a step's `with` is not a mapping: {inputs!r}")
            found.append({**step, "with": inputs, "job": index})
    return found
