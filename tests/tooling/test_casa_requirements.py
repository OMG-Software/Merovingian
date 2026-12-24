#!/usr/bin/env python3
"""Hold docs/casa-requirements.md to its shape: one row per CASA v2.1.1 requirement (ADR-0879)."""
from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CASA_DOC = REPO_ROOT / "docs" / "casa-requirements.md"

# Every requirement of the App Defense Alliance CASA specification v2.1.1
# (2026-06-03), by its CASA number. A new CASA version changes this list and the
# document together, and EXPECTED_REQUIREMENT_COUNT with them.
EXPECTED_REQUIREMENT_COUNT = 55
CASA_REQUIREMENTS = (
    "1.1.1", "1.1.2", "1.1.3", "1.2.1", "1.3.1", "1.3.2", "1.3.3", "1.3.4",
    "2.1.1", "2.2.1", "2.2.2", "2.2.3", "2.3.1", "2.3.2", "2.3.3", "2.3.4", "2.4.1",
    "3.1.1", "3.1.2", "3.1.3", "3.1.4", "3.1.5", "3.1.6", "3.2.1", "3.2.2", "3.3.1",
    "4.1.1", "4.1.2", "4.1.3", "4.1.4",
    "5.1.1", "5.1.2", "5.1.3", "5.1.4", "5.1.5", "5.1.6", "5.1.7", "5.1.8", "5.1.9", "5.1.10",
    "5.2.1",
    "6.1.1", "6.2.1", "6.3.1", "6.4.1", "6.5.1", "6.6.1", "6.7.1",
    "7.1.1", "7.1.2", "7.2.1", "7.2.2", "7.2.3", "7.3.1", "7.3.2",
)
STATUSES = ("Met", "By design", "Not applicable", "Owner", "Exception", "Gap")

REQUIREMENT_ROW = re.compile(r"^\|\s*(\d+\.\d+\.\d+)\s*\|")
GAPS_HEADING = "## Gaps"
EXCEPTIONS_HEADING = "## Owner-agreed exceptions"
# Each list's heading, the letter its entries are numbered with, the status its entries must have, and whether an
# entry must name the ADR that records the owner's agreement.
LISTS = {
    GAPS_HEADING: ("G", "Gap", False),
    EXCEPTIONS_HEADING: ("E", "Exception", True),
}
LIST_ENTRY_START = re.compile(r"^\|\s*([A-Z])(\d+)\s*\|")
TABLE_SEPARATOR = re.compile(r"^\|(\s*:?-+:?\s*\|)+\s*$")
# A Markdown list item: a bullet, or a number with "." or ")", then any whitespace.
LIST_ITEM = re.compile(r"^(?:[-*+]|\d+[.)])\s")
ADR_REFERENCE = re.compile(r"\bADR-\d{4}\b")
# The one link form an owner's-agreement cell may use: [ADR-NNNN](adr/NNNN-name.md), where the file's number is the
# number shown, with an optional #fragment. The name allows no "/" or ".", so the link cannot leave docs/adr/.
ADR_LINK = re.compile(r"\[ADR-(\d{4})\]\(adr/(\1-[a-z0-9]+(?:-[a-z0-9]+)*\.md)(?:#[a-z0-9-]+)?\)")
# Characters that start any other kind of Markdown link: inline, titled, angle-bracketed, reference, shortcut,
# autolink or raw HTML. None may stay in the cell once its ADR links are taken out.
OTHER_LINK_SYNTAX = re.compile(r"[\[\]<>]")
# The extensions a backticked file at the repository root is recognised by, in
# any case, and the root-level file names with no extension that are recognised
# by name.
EVIDENCE_EXTENSIONS = ("build", "options", "py", "yml", "yaml", "md", "txt", "toml", "json")
ROOT_FILES_WITHOUT_EXTENSION = ("CODEOWNERS", "COPYING", "Dockerfile", "LICENSE", "Makefile", "NOTICE")
# A backticked repository path: a top-level directory the project keeps, then a
# path; or a file at the repository root. Globs and placeholders (`*`, `<`) are
# not checked.
EVIDENCE_PATH = re.compile(
    r"`((?:src|include|tests|scripts|packaging|config|migrations|docs|security|subprojects|\.github|\.agent)"
    r"/[^`*<>\s]+"
    r"|[A-Za-z][A-Za-z0-9_-]*\.(?i:" + "|".join(EVIDENCE_EXTENSIONS) + r")"
    r"|" + "|".join(ROOT_FILES_WITHOUT_EXTENSION) + r")`"
)
# A backticked `name.ext` with no folder. The document also cites identifiers in
# this shape (`m.oauth`), so only an extension one edit away from a recognised one
# is taken for a misspelt file name.
NAME_DOT_EXTENSION = re.compile(r"`([A-Za-z][A-Za-z0-9_-]*\.([A-Za-z]+))`")


def at_most_one_edit_apart(first: str, second: str) -> bool:
    """Whether one insertion, deletion or substitution turns first into second."""
    if abs(len(first) - len(second)) > 1:
        return False
    if len(first) == len(second):
        return sum(a != b for a, b in zip(first, second)) <= 1
    shorter, longer = sorted((first, second), key=len)
    return any(longer[:i] + longer[i + 1:] == shorter for i in range(len(longer)))


def in_repository(root: Path, path: str) -> Path | None:
    """Return where path resolves, or None unless it exists inside root.

    Resolving follows `..` and symlinks, so evidence that points outside the
    repository is refused rather than counted. A root-level name must match a
    file's name exactly, so `AGENTS.MD` does not count as `AGENTS.md` on a file
    system that ignores case.
    """
    if "/" not in path and path not in {entry.name for entry in root.iterdir()}:
        return None
    try:
        resolved = (root / path).resolve(strict=True)
        resolved.relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


ESCAPED_PIPE = "\\|"


def cells(row: str) -> list[str]:
    """Split a Markdown pipe-table row into its trimmed cells. Rows with an escaped pipe are refused before this."""
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


LIST_NAMES = {GAPS_HEADING: "gap list", EXCEPTIONS_HEADING: "exception list"}
ENTRY_KINDS = {GAPS_HEADING: "gap", EXCEPTIONS_HEADING: "exception"}


def is_list_header(row: list[str], heading: str) -> bool:
    """Whether row is the list's own header: its status word, then `CASA`.

    Only the first two cells are compared, so a header's wording may change. A row with a requirement number in
    its second cell is never a header, so a stale entry written with the header's first word cannot pass unseen.
    """
    return len(row) > 1 and row[0] == LISTS[heading][1] and row[1] == "CASA"


def is_adr_file(path: Path) -> bool:
    """Return whether path is a regular ADR file: not a directory, and not a symlink that could lead to another ADR."""
    return path.is_file() and not path.is_symlink()


def list_line_problem(line: str, heading: str, listed: set[str], root: Path) -> str | None:
    """Read one line of the gap or exception list into listed; return a problem when it cannot be read.

    Prose is allowed. A table line must be the header, the separator or a well-formed entry: `| G<n> | numbers |`
    in the gap list, `| E<n> | numbers |` naming an ADR in its owner's-agreement cell in the exception list. Every
    ADR that cell names must be a regular file in `docs/adr/` under root, not a symlink, so an entry cannot cite a
    decision that was never recorded or was removed (AGENTS.md: nothing may cite an ADR number that has no file);
    an ADR cited only in another cell does not count. A link in that cell must be [ADR-NNNN](adr/NNNN-name.md) with
    the same number and a regular file, and any other link syntax there is refused rather than parsed, so an entry
    cannot show one decision and link to another. A list item, and a table row without its leading pipe, are
    refused, because the check would otherwise skip them and a stale entry would pass unseen. An escaped pipe is
    refused in a table row, because the cell split would read it as a cell boundary and move the cells.
    """
    letter, _, needs_adr = LISTS[heading]
    stripped = line.strip()
    if not stripped:
        return None
    if LIST_ITEM.match(stripped):
        return f"the {LIST_NAMES[heading]} has an entry that is not a table row: {stripped[:60]!r}"
    if not stripped.startswith("|"):
        # Markdown renders a row without its outer pipes as part of the table, so it must not pass as prose. A pipe
        # inside inline code is prose.
        if "|" in re.sub(r"`[^`]*`", "", stripped):
            return f"the {LIST_NAMES[heading]} has a table row without its leading pipe: {stripped[:60]!r}"
        return None
    if TABLE_SEPARATOR.match(stripped):
        return None
    if ESCAPED_PIPE in stripped:
        return f"the {LIST_NAMES[heading]} has a table row with an escaped pipe: {stripped[:60]!r}"
    first = cells(stripped)[0]
    if is_list_header(cells(stripped), heading):
        return None
    match = LIST_ENTRY_START.match(stripped)
    if match is None or match.group(1) != letter:
        return f"the {LIST_NAMES[heading]} has an entry it cannot read: {first!r}"
    entry = f"{ENTRY_KINDS[heading]} {letter}{match.group(2)}"
    row = cells(stripped)
    named = {part.strip() for part in row[1].split(",") if part.strip()} if len(row) > 1 else set()
    if not named or not all(re.fullmatch(r"\d+\.\d+\.\d+", part) for part in named):
        return f"{entry} does not name its CASA requirements as numbers"
    if needs_adr:
        agreement = row[3] if len(row) > 3 else ""
        numbers = sorted(set(ADR_REFERENCE.findall(agreement)))
        if not numbers:
            return f"{entry} names no ADR for the owner's agreement"
        for number in numbers:
            # A directory, a dangling link or a link to another file with an ADR's name does not count.
            candidates = (root / "docs" / "adr").glob(f"{number.removeprefix('ADR-')}-*.md")
            if not any(is_adr_file(candidate) for candidate in candidates):
                return f"{entry} names {number}, which has no file in docs/adr/"
        if OTHER_LINK_SYNTAX.search(ADR_LINK.sub("", agreement)):
            return f"{entry} has a link that is not [ADR-NNNN](adr/NNNN-name.md) with that ADR's own number"
        for number, name in ADR_LINK.findall(agreement):
            # The destination is relative to docs/, where the CASA document is.
            if not is_adr_file(root / "docs" / "adr" / name):
                return f"{entry} links ADR-{number} to 'adr/{name}', which is not a regular file in docs/adr/"
    listed.update(named)
    return None


def document_problems(text: str, root: Path) -> list[str]:
    """Return every way text breaks the CASA document's shape; empty when it holds."""
    problems: list[str] = []
    rows: dict[str, list[str]] = {}
    refused: set[str] = set()
    listed: dict[str, set[str]] = {heading: set() for heading in LISTS}
    in_list: str | None = None
    for line in text.split("\n"):
        if line.startswith("## "):
            in_list = line.strip() if line.strip() in LISTS else None
        if in_list is not None:
            problem = list_line_problem(line, in_list, listed[in_list], root)
            if problem:
                problems.append(problem)
            continue
        match = REQUIREMENT_ROW.match(line)
        if not match:
            continue
        requirement = match.group(1)
        if ESCAPED_PIPE in line:
            # cells() would split there and move every later cell, so the status could be read from the wrong one.
            problems.append(f"CASA {requirement} row has an escaped pipe")
            refused.add(requirement)
            continue
        if requirement in rows:
            problems.append(f"CASA {requirement} has more than one row")
        rows[requirement] = cells(line)

    for requirement in CASA_REQUIREMENTS:
        if requirement in refused:
            continue
        row = rows.get(requirement)
        if row is None:
            problems.append(f"CASA {requirement} has no row")
            continue
        if len(row) != 6:
            problems.append(f"CASA {requirement} row has {len(row)} cells, expected 6")
            continue
        status = row[3].strip("*")
        if status not in STATUSES:
            problems.append(f"CASA {requirement} has status {status!r}, expected one of {list(STATUSES)}")
        for heading, (_, list_status, _) in LISTS.items():
            name = LIST_NAMES[heading]
            if status == list_status and requirement not in listed[heading]:
                article = "an" if list_status[0] in "AEIOU" else "a"
                problems.append(f"CASA {requirement} is {article} {list_status} but is not in the {name}")
            if status != list_status and requirement in listed[heading]:
                problems.append(
                    f"the {name} names CASA {requirement}, whose status is {status!r}, not {list_status}")
        # A directory may give context, but each row must name at least one file that exists.
        resolved = [in_repository(root, path) for path in EVIDENCE_PATH.findall(row[5])]
        if not any(found is not None and found.is_file() for found in resolved):
            problems.append(f"CASA {requirement} names no repository file as evidence")
    for requirement in rows:
        if requirement not in CASA_REQUIREMENTS:
            problems.append(f"CASA {requirement} is not a CASA v2.1.1 requirement")
    for heading, requirements in listed.items():
        for requirement in sorted(requirements):
            if requirement not in CASA_REQUIREMENTS:
                problems.append(
                    f"the {LIST_NAMES[heading]} names {requirement}, which is not a CASA v2.1.1 requirement")

    for path in sorted(set(EVIDENCE_PATH.findall(text))):
        if in_repository(root, path) is None:
            problems.append(f"evidence path {path} does not exist in the repository")
    for name, extension in sorted(set(NAME_DOT_EXTENSION.findall(text))):
        if extension.lower() not in EVIDENCE_EXTENSIONS and any(
                at_most_one_edit_apart(extension.lower(), known) for known in EVIDENCE_EXTENSIONS):
            problems.append(f"{name} looks like a file name with a misspelt extension")
    return problems


def sample(rows: list[str], gaps: list[str], exceptions: list[str] | None = None) -> str:
    """Build a small document with the given requirement rows, gap rows and, if given, exception rows."""
    header = "| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |\n|---|---|---|---|---|---|\n"
    gap_header = "| Gap | CASA | What is missing | Plan |\n|---|---|---|---|\n"
    exception_header = (
        "| Exception | CASA | The case | Owner's agreement | Risk that remains |\n|---|---|---|---|---|\n"
    )
    text = (
        "# CASA requirements\n\n## Requirements\n\n" + header + "\n".join(rows)
        + "\n\n" + GAPS_HEADING + "\n\nEvery Gap row above is listed here.\n\n" + gap_header + "\n".join(gaps)
        + "\n"
    )
    if exceptions is not None:
        text += "\n" + EXCEPTIONS_HEADING + "\n\n" + exception_header + "\n".join(exceptions) + "\n"
    return text


def full_rows(status_of: dict[str, str] | None = None, evidence: str = "`meson.build`") -> list[str]:
    """Return one well-formed row per CASA requirement, Met unless status_of says otherwise."""
    status_of = status_of or {}
    return [
        f"| {requirement} | 1.1.1 | summary | {status_of.get(requirement, 'Met')} | how | {evidence} |"
        for requirement in CASA_REQUIREMENTS
    ]


class CasaDocumentShapeTests(unittest.TestCase):
    def test_the_requirement_list_has_every_casa_requirement_once(self) -> None:
        # GIVEN the list of CASA v2.1.1 requirements this test holds the document to.
        # WHEN it is counted.
        # THEN it has all 55 requirements, each once, so a dropped entry cannot shrink the check.
        self.assertEqual(len(CASA_REQUIREMENTS), EXPECTED_REQUIREMENT_COUNT)
        self.assertEqual(len(set(CASA_REQUIREMENTS)), EXPECTED_REQUIREMENT_COUNT)

    def test_the_casa_document_holds_its_shape(self) -> None:
        # GIVEN the CASA requirements document as committed.
        text = CASA_DOC.read_text(encoding="utf-8")

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN every CASA v2.1.1 requirement has one row with a defined status
        # and evidence, every Gap is listed, and every evidence path exists.
        self.assertEqual(problems, [])

    def test_the_casa_document_is_published_and_cited_by_the_agent_guidance(self) -> None:
        # GIVEN the site navigation and the root agent guidance.
        nav = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")

        # WHEN they are read.
        # THEN the document is in the navigation and the guidance requires it.
        self.assertIn("casa-requirements.md", nav)
        self.assertIn("docs/casa-requirements.md#the-casa-minimum", agents)


class CasaShapeCheckTests(unittest.TestCase):
    def test_a_well_formed_document_passes(self) -> None:
        # GIVEN a document with one Met row per requirement and an empty gap list.
        text = sample(full_rows(), [])

        # WHEN its shape is checked.
        # THEN no problem is reported.
        self.assertEqual(document_problems(text, REPO_ROOT), [])

    def test_a_missing_requirement_is_reported(self) -> None:
        # GIVEN a document without a row for CASA 3.3.1.
        rows = [row for row in full_rows() if not row.startswith("| 3.3.1 |")]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the missing row is reported.
        self.assertIn("CASA 3.3.1 has no row", problems)

    def test_a_duplicate_row_is_reported(self) -> None:
        # GIVEN a document with two rows for CASA 1.1.1.
        rows = full_rows() + ["| 1.1.1 | 2.2.1 | summary | Met | how | `meson.build` |"]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the duplicate is reported.
        self.assertIn("CASA 1.1.1 has more than one row", problems)

    def test_an_undefined_status_is_reported(self) -> None:
        # GIVEN a row whose status is not one of the six defined statuses.
        text = sample(full_rows({"4.1.1": "Partly"}), [])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the status is reported.
        self.assertTrue(any(problem.startswith("CASA 4.1.1 has status 'Partly'") for problem in problems))

    def test_a_gap_missing_from_the_gap_list_is_reported(self) -> None:
        # GIVEN a Gap row for CASA 3.3.1 and a gap list that names only CASA 1.1.2.
        text = sample(full_rows({"3.3.1": "Gap", "1.1.2": "Gap"}), ["| G1 | 1.1.2 | missing | plan |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the unlisted gap is reported, and the listed one is not.
        self.assertIn("CASA 3.3.1 is a Gap but is not in the gap list", problems)
        self.assertNotIn("CASA 1.1.2 is a Gap but is not in the gap list", problems)

    def test_a_gap_row_may_name_several_requirements(self) -> None:
        # GIVEN two Gap rows covered by one gap-list row.
        text = sample(full_rows({"7.1.2": "Gap", "7.2.3": "Gap"}), ["| G1 | 7.1.2, 7.2.3 | missing | plan |"])

        # WHEN its shape is checked.
        # THEN no problem is reported.
        self.assertEqual(document_problems(text, REPO_ROOT), [])

    def test_removed_evidence_is_reported(self) -> None:
        # GIVEN a document whose evidence names a file that does not exist.
        text = sample(full_rows(evidence="`src/http/NoSuchFile.cpp`"), [])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the missing evidence is reported.
        self.assertIn("evidence path src/http/NoSuchFile.cpp does not exist in the repository", problems)

    def test_a_wrong_root_level_evidence_file_is_reported(self) -> None:
        # GIVEN a row that names a misspelt root-level file beside one that exists.
        rows = [row if not row.startswith("| 6.4.1 |")
                else "| 6.4.1 | 10.3.3 | summary | Owner | how | `meson.build`; `mkdocz.yml` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the misspelt file is reported, though the row still names a file that exists.
        self.assertIn("evidence path mkdocz.yml does not exist in the repository", problems)

    def test_a_missing_root_level_file_without_an_extension_is_reported(self) -> None:
        # GIVEN a row that names a missing extensionless root-level file beside one that exists.
        rows = [row if not row.startswith("| 6.4.1 |")
                else "| 6.4.1 | 10.3.3 | summary | Owner | how | `meson.build`; `NOTICE` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the missing file is reported, though the row still names a file that exists.
        self.assertIn("evidence path NOTICE does not exist in the repository", problems)

    def test_an_existing_root_level_file_without_an_extension_counts_as_evidence(self) -> None:
        # GIVEN a row whose only evidence is the repository's LICENSE file.
        rows = [row if not row.startswith("| 6.4.1 |")
                else "| 6.4.1 | 10.3.3 | summary | Owner | how | `LICENSE` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the row has its evidence file and nothing is reported.
        self.assertEqual([], problems)

    def test_a_misspelt_root_level_extension_is_reported(self) -> None:
        # GIVEN a row that names a root-level file with a misspelt extension beside one that exists,
        # a file whose name differs from a real one only in case, and a Matrix identifier in the
        # same `name.ext` shape.
        rows = [row if not row.startswith("| 6.4.1 |")
                else "| 6.4.1 | 10.3.3 | summary | Owner | `m.oauth` | `meson.build`; `mkdocs.ymll`; `AGENTS.MD` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the misspelt extension is reported, the wrong-case name is a missing file rather
        # than a misspelling, and the identifier is not reported.
        self.assertIn("mkdocs.ymll looks like a file name with a misspelt extension", problems)
        self.assertIn("evidence path AGENTS.MD does not exist in the repository", problems)
        self.assertFalse([problem for problem in problems if "AGENTS.MD looks like" in problem])
        self.assertFalse([problem for problem in problems if "m.oauth" in problem])

    def test_an_existing_root_level_file_with_an_uppercase_extension_counts_as_evidence(self) -> None:
        # GIVEN a repository whose root holds the other rows' evidence and a file with an
        # uppercase extension, and a row that names only that file.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "meson.build").write_text("project('x')\n", encoding="utf-8")
        (root / "README.MD").write_text("evidence\n", encoding="utf-8")
        rows = [row if not row.startswith("| 3.3.1 |")
                else "| 3.3.1 | 4.3.1 | summary | Met | how | `README.MD` |"
                for row in full_rows()]

        # WHEN its shape is checked against that repository.
        problems = document_problems(sample(rows, []), root)

        # THEN the file counts as the row's evidence, is not taken for a misspelling, and
        # nothing is reported.
        self.assertEqual([], problems)

    def test_a_gap_row_that_names_no_requirement_number_is_reported(self) -> None:
        # GIVEN a gap-list row whose CASA cell is not a list of requirement numbers.
        text = sample(full_rows(), ["| G9 | CASA 1.1.x | missing | plan |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the row is reported rather than skipped.
        self.assertIn("gap G9 does not name its CASA requirements as numbers", problems)

    def test_a_gap_row_with_a_blank_or_comma_only_requirement_cell_is_reported(self) -> None:
        # GIVEN gap-list rows whose CASA cell is blank or holds only commas.
        text = sample(full_rows(), ["| G8 | | missing | plan |", "| G9 | , | missing | plan |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN both rows are reported, as they name no requirement.
        self.assertIn("gap G8 does not name its CASA requirements as numbers", problems)
        self.assertIn("gap G9 does not name its CASA requirements as numbers", problems)

    def test_a_gap_list_entry_the_check_cannot_read_is_reported(self) -> None:
        # GIVEN gap-list entries that are list items of each kind, a lower-case number, a suffixed number and an
        # exception's letter.
        for entry in ("- G6: 6.2.1 still open", "-\tG6: 6.2.1 still open", "1. G6: 6.2.1 still open",
                      "1) G6: 6.2.1 still open", "2)\tG6: 6.2.1 still open", "| g6 | 6.2.1 | missing | plan |",
                      "| G6a | 6.2.1 | missing | plan |", "| E1 | 6.2.1 | missing | plan |"):
            with self.subTest(entry=entry):
                text = sample(full_rows(), [entry])

                # WHEN its shape is checked.
                problems = document_problems(text, REPO_ROOT)

                # THEN the entry is reported rather than skipped, so a stale gap cannot hide in the list.
                self.assertTrue(any(problem.startswith("the gap list has an entry") for problem in problems),
                                problems)

    def test_an_exception_list_entry_written_as_a_list_item_is_reported(self) -> None:
        # GIVEN an Exception row for CASA 4.1.1 listed as E1, a Met 7.1.1, and a stale E2 for 7.1.1 written as a
        # list item of each kind.
        for entry in ("- E2: 7.1.1 (ADR-0881)", "*\tE2: 7.1.1 (ADR-0881)", "1. E2: 7.1.1 (ADR-0881)",
                      "1) E2: 7.1.1 (ADR-0881)"):
            with self.subTest(entry=entry):
                text = sample(full_rows({"4.1.1": "Exception"}), [],
                              ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |", entry])

                # WHEN its shape is checked.
                problems = document_problems(text, REPO_ROOT)

                # THEN the entry is reported rather than read as prose, so the stale exception cannot pass unseen.
                self.assertTrue(any(problem.startswith("the exception list has an entry") for problem in problems),
                                problems)

    def test_an_exception_that_names_an_adr_with_no_file_is_reported(self) -> None:
        # GIVEN an Exception row for CASA 4.1.1 whose E1 entry names an ADR number that has no file, alone or beside
        # one that does.
        for adrs in ("ADR-9999", "ADR-0887, ADR-9999"):
            with self.subTest(adrs=adrs):
                text = sample(full_rows({"4.1.1": "Exception"}), [],
                              [f"| E1 | 4.1.1 | the case | {adrs} | the risk |"])

                # WHEN its shape is checked against the repository.
                problems = document_problems(text, REPO_ROOT)

                # THEN the missing decision is reported, so a green check means the agreement is on file.
                self.assertIn("exception E1 names ADR-9999, which has no file in docs/adr/", problems)

    def test_an_exception_whose_adr_is_a_directory_or_a_dangling_link_is_reported(self) -> None:
        # GIVEN a repository whose docs/adr/ holds ADR-0887 as a file, ADR-9998 as a directory, ADR-9997 as a
        # symlink to nothing and ADR-9996 as a symlink to ADR-0887, and an E1 entry that names one of the last three.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        adr = root / "docs" / "adr"
        adr.mkdir(parents=True)
        (adr / "0887-recorded.md").write_text("# Recorded\n", encoding="utf-8")
        (adr / "9998-a-directory.md").mkdir()
        (adr / "9997-a-dangling-link.md").symlink_to(root / "missing.md")
        (adr / "9996-a-link-to-another-adr.md").symlink_to("0887-recorded.md")
        for number in ("ADR-9998", "ADR-9997", "ADR-9996"):
            with self.subTest(number=number):
                text = sample(full_rows({"4.1.1": "Exception"}), [],
                              [f"| E1 | 4.1.1 | the case | {number} | the risk |"])

                # WHEN its shape is checked against that repository.
                problems = document_problems(text, root)

                # THEN the entry is reported: only a regular file records the owner's agreement.
                self.assertIn(f"exception E1 names {number}, which has no file in docs/adr/", problems)

    def test_an_exception_whose_adr_is_only_outside_the_agreement_cell_is_reported(self) -> None:
        # GIVEN an E1 entry with an empty owner's-agreement cell and a recorded ADR cited in its risk cell.
        text = sample(full_rows({"4.1.1": "Exception"}), [], ["| E1 | 4.1.1 | the case |  | ADR-0887 risk |"])

        # WHEN its shape is checked against the repository.
        problems = document_problems(text, REPO_ROOT)

        # THEN the missing agreement is reported, not satisfied by the citation in another cell.
        self.assertIn("exception E1 names no ADR for the owner's agreement", problems)

    def test_an_exception_whose_adr_link_is_not_the_strict_form_is_reported(self) -> None:
        # GIVEN E1 entries showing ADR-0887 whose link leads to another ADR, leaves docs/adr/, is not a .md file, or
        # uses a link form the check does not parse: a title, angle brackets, a reference or a shortcut reference.
        other = next((REPO_ROOT / "docs" / "adr").glob("0881-*.md")).name
        own = next((REPO_ROOT / "docs" / "adr").glob("0887-*.md")).name
        agreements = (
            f"[ADR-0887](adr/{other})",
            "[ADR-0887](casa-requirements.md)",
            f"[ADR-0887](adr/0887-x/../{other})",
            "[ADR-0887](adr/0887-notes.txt)",
            f'[ADR-0887](adr/{other} "Owner decision")',
            f'[ADR-0887](adr/{own} "Owner decision")',
            f"[ADR-0887](<adr/{own}>)",
            "[ADR-0887][x]",
            "[ADR-0887]",
            f"ADR-0887 <adr/{other}>",
        )
        for agreement in agreements:
            with self.subTest(agreement=agreement):
                text = sample(full_rows({"4.1.1": "Exception"}), [],
                              [f"| E1 | 4.1.1 | the case | {agreement} | the risk |", f"\n[x]: adr/{other}"])

                # WHEN its shape is checked against the repository.
                problems = document_problems(text, REPO_ROOT)

                # THEN the entry is refused rather than parsed: only the strict form can be checked.
                self.assertIn("exception E1 has a link that is not [ADR-NNNN](adr/NNNN-name.md) with that ADR's own "
                              "number", problems)

    def test_an_exception_whose_strict_adr_link_has_no_file_is_reported(self) -> None:
        # GIVEN an E1 entry in the strict form whose ADR-0887 link names a file that does not exist.
        text = sample(full_rows({"4.1.1": "Exception"}), [],
                      ["| E1 | 4.1.1 | the case | [ADR-0887](adr/0887-no-such-file.md) | the risk |"])

        # WHEN its shape is checked against the repository.
        problems = document_problems(text, REPO_ROOT)

        # THEN the entry is reported: the link must lead to a recorded decision.
        self.assertIn("exception E1 links ADR-0887 to 'adr/0887-no-such-file.md', which is not a regular file in "
                      "docs/adr/", problems)

    def test_an_exception_whose_strict_adr_link_is_a_symlink_to_another_adr_is_reported(self) -> None:
        # GIVEN a repository whose docs/adr/ holds ADR-0887 and ADR-0881 as files and 0887-linked-decision.md as a
        # symlink to ADR-0881, and an E1 entry whose strict link leads to that symlink.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        adr = root / "docs" / "adr"
        adr.mkdir(parents=True)
        (adr / "0887-recorded.md").write_text("# Recorded\n", encoding="utf-8")
        (adr / "0881-other-decision.md").write_text("# Other\n", encoding="utf-8")
        (adr / "0887-linked-decision.md").symlink_to("0881-other-decision.md")
        text = sample(full_rows({"4.1.1": "Exception"}), [],
                      ["| E1 | 4.1.1 | the case | [ADR-0887](adr/0887-linked-decision.md) | the risk |"])

        # WHEN its shape is checked against that repository.
        problems = document_problems(text, root)

        # THEN the entry is reported: the link would lead to another decision.
        self.assertIn("exception E1 links ADR-0887 to 'adr/0887-linked-decision.md', which is not a regular file in "
                      "docs/adr/", problems)

    def test_an_exception_whose_adr_link_points_at_that_adr_passes(self) -> None:
        # GIVEN E1 entries whose ADR-0887 link is in the strict form and leads to ADR-0887's file, with and without
        # a fragment.
        own = next((REPO_ROOT / "docs" / "adr").glob("0887-*.md")).name
        for agreement in (f"[ADR-0887](adr/{own})", f"[ADR-0887](adr/{own}#decision)"):
            with self.subTest(agreement=agreement):
                text = sample(full_rows({"4.1.1": "Exception"}), [],
                              [f"| E1 | 4.1.1 | the case | {agreement} | the risk |"])

                # WHEN its shape is checked against the repository.
                problems = document_problems(text, REPO_ROOT)

                # THEN nothing about the entry's ADR is reported.
                self.assertEqual(problems, [])

    def test_an_exception_that_names_a_recorded_adr_passes(self) -> None:
        # GIVEN an Exception row for CASA 4.1.1 whose E1 entry names ADR-0887, which has a file.
        text = sample(full_rows({"4.1.1": "Exception"}), [], ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |"])

        # WHEN its shape is checked against the repository.
        problems = document_problems(text, REPO_ROOT)

        # THEN nothing about the entry's ADR is reported.
        self.assertEqual(problems, [])

    def test_a_list_row_without_its_leading_pipe_is_reported(self) -> None:
        # GIVEN an exception list with a valid E1 entry and an E2 entry for a Met requirement, naming an ADR with no
        # file, written without its leading pipe; and a gap list with an entry written the same way.
        cases = (
            (sample(full_rows({"4.1.1": "Exception"}), [],
                    ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |", "E2 | 7.1.1 | case | ADR-9999 | risk"]),
             "the exception list has a table row without its leading pipe: 'E2 | 7.1.1 | case | ADR-9999 | risk'"),
            (sample(full_rows(), ["G1 | 1.1.1 | what is missing | the plan |"]),
             "the gap list has a table row without its leading pipe: 'G1 | 1.1.1 | what is missing | the plan |'"),
        )
        for text, expected in cases:
            with self.subTest(expected=expected):
                # WHEN its shape is checked.
                problems = document_problems(text, REPO_ROOT)

                # THEN the row is reported rather than read as prose, so a stale entry cannot pass unseen.
                self.assertIn(expected, problems)

    def test_a_row_with_an_escaped_pipe_is_reported(self) -> None:
        # GIVEN rows whose escaped pipe would make cells() read the cells out of place: an exception whose empty
        # owner's-agreement cell would be filled by the ADR after the escape, a gap entry, and a requirement row
        # whose escape joins its summary and status into one cell, which the split would read as two.
        rows = full_rows({"4.1.1": "Exception"})
        joined = [row.replace("| summary | Met |", "| summary \\| Met |", 1) if row.startswith("| 1.1.1 |") else row
                  for row in full_rows()]
        exception = "| E1 | 4.1.1 | case with \\| ADR-0887 | | risk |"
        gap = "| G1 | 1.1.1 | what is \\| missing | the plan |"
        cases = (
            (sample(rows, [], [exception]), f"the exception list has a table row with an escaped pipe: {exception!r}"),
            (sample(full_rows(), [gap]), f"the gap list has a table row with an escaped pipe: {gap!r}"),
            (sample(joined, []), "CASA 1.1.1 row has an escaped pipe"),
        )
        for text, expected in cases:
            with self.subTest(expected=expected):
                # WHEN its shape is checked.
                problems = document_problems(text, REPO_ROOT)

                # THEN the row is reported rather than split at the escape.
                self.assertIn(expected, problems)

    def test_prose_with_a_pipe_in_inline_code_in_a_list_passes(self) -> None:
        # GIVEN an exception list whose prose holds a pipe only inside inline code, above a valid E1 entry.
        text = sample(full_rows({"4.1.1": "Exception"}), [],
                      ["Cells are split on `|` when this list is read.", "",
                       "| E1 | 4.1.1 | the case | ADR-0887 | the risk |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN nothing is reported.
        self.assertEqual(problems, [])

    def test_a_list_entry_that_starts_like_the_header_is_reported(self) -> None:
        # GIVEN an Exception row for CASA 4.1.1 listed as E1, a Met 7.1.1, and a stale entry for 7.1.1 whose first
        # cell is a header word; and a gap list with an entry written the same way.
        cases = (
            (sample(full_rows({"4.1.1": "Exception"}), [],
                    ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |",
                     "| Exception | 7.1.1 | case | ADR-0881 | risk |"]), "the exception list has an entry"),
            (sample(full_rows({"4.1.1": "Exception"}), [],
                    ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |",
                     "| Gap | 7.1.1 | case | ADR-0881 | risk |"]), "the exception list has an entry"),
            (sample(full_rows(), ["| Gap | 6.2.1 | missing | plan |"]), "the gap list has an entry"),
        )
        for text, expected in cases:
            with self.subTest(expected=expected, text=text.splitlines()[-1]):
                # WHEN its shape is checked.
                problems = document_problems(text, REPO_ROOT)

                # THEN the entry is reported rather than skipped as the header, so the stale entry cannot pass.
                self.assertTrue(any(problem.startswith(expected) for problem in problems), problems)

    def test_a_listed_exception_with_its_adr_passes(self) -> None:
        # GIVEN an Exception row for CASA 4.1.1 and an exception-list row that names it and links ADR-0887's file.
        destination = next((REPO_ROOT / "docs" / "adr").glob("0887-*.md")).name
        text = sample(full_rows({"4.1.1": "Exception"}), [],
                      [f"| E1 | 4.1.1 | the case | [ADR-0887](adr/{destination}) | the risk |"])

        # WHEN its shape is checked.
        # THEN no problem is reported.
        self.assertEqual(document_problems(text, REPO_ROOT), [])

    def test_an_exception_missing_from_the_exception_list_is_reported(self) -> None:
        # GIVEN Exception rows for CASA 4.1.1 and 7.1.1, and an exception list that names only 4.1.1.
        text = sample(full_rows({"4.1.1": "Exception", "7.1.1": "Exception"}), [],
                      ["| E1 | 4.1.1 | the case | ADR-0887 | the risk |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the unlisted exception is reported, and the listed one is not.
        self.assertIn("CASA 7.1.1 is an Exception but is not in the exception list", problems)
        self.assertNotIn("CASA 4.1.1 is an Exception but is not in the exception list", problems)

    def test_the_exception_list_naming_a_met_requirement_is_reported(self) -> None:
        # GIVEN an exception-list row for CASA 3.3.1, whose row is Met.
        text = sample(full_rows(), [], ["| E1 | 3.3.1 | the case | ADR-0887 | the risk |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the stale exception is reported.
        self.assertIn("the exception list names CASA 3.3.1, whose status is 'Met', not Exception", problems)

    def test_an_exception_that_names_no_adr_is_reported(self) -> None:
        # GIVEN an exception-list row with no ADR for the owner's agreement.
        text = sample(full_rows({"4.1.1": "Exception"}), [], ["| E1 | 4.1.1 | the case | the owner said so | risk |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the row is reported: an exception stands only on a recorded decision.
        self.assertIn("exception E1 names no ADR for the owner's agreement", problems)

    def test_an_exception_with_no_list_is_reported(self) -> None:
        # GIVEN an Exception row in a document that has no exception list.
        text = sample(full_rows({"4.1.1": "Exception"}), [])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the exception is reported as unlisted.
        self.assertIn("CASA 4.1.1 is an Exception but is not in the exception list", problems)

    def test_a_missing_security_directory_path_is_reported(self) -> None:
        # GIVEN a row that names a missing file under security/ beside one that exists.
        rows = [row if not row.startswith("| 6.4.1 |")
                else "| 6.4.1 | 10.3.3 | summary | Owner | how | `meson.build`; `security/no-such-rules.md` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the missing path is reported, though the row still names a file that exists.
        self.assertIn("evidence path security/no-such-rules.md does not exist in the repository", problems)

    def test_evidence_that_climbs_out_of_the_repository_is_reported(self) -> None:
        # GIVEN a row whose only evidence climbs out of the repository with `..` to a file that exists.
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "proof.md").write_text("not this project's evidence\n", encoding="utf-8")
        root = outside / "repo"
        (root / "src").mkdir(parents=True)
        (root / "meson.build").write_text("project('x')\n", encoding="utf-8")
        rows = [row if not row.startswith("| 3.3.1 |")
                else "| 3.3.1 | 4.3.1 | summary | Met | how | `src/../../proof.md` |"
                for row in full_rows()]

        # WHEN its shape is checked against that repository.
        problems = document_problems(sample(rows, []), root)

        # THEN the row names no repository file, and the path is reported.
        self.assertIn("CASA 3.3.1 names no repository file as evidence", problems)
        self.assertIn("evidence path src/../../proof.md does not exist in the repository", problems)

    def test_evidence_that_is_a_symlink_out_of_the_repository_is_reported(self) -> None:
        # GIVEN a row whose only evidence is a symlink inside the repository to a file outside it.
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (outside / "proof.md").write_text("not this project's evidence\n", encoding="utf-8")
        root = outside / "repo"
        (root / "docs").mkdir(parents=True)
        (root / "meson.build").write_text("project('x')\n", encoding="utf-8")
        (root / "docs" / "evidence.md").symlink_to(outside / "proof.md")
        rows = [row if not row.startswith("| 3.3.1 |")
                else "| 3.3.1 | 4.3.1 | summary | Met | how | `docs/evidence.md` |"
                for row in full_rows()]

        # WHEN its shape is checked against that repository.
        problems = document_problems(sample(rows, []), root)

        # THEN the symlink is not counted as repository evidence.
        self.assertIn("CASA 3.3.1 names no repository file as evidence", problems)
        self.assertIn("evidence path docs/evidence.md does not exist in the repository", problems)

    def test_a_row_without_evidence_is_reported(self) -> None:
        # GIVEN a row whose evidence cell is empty.
        rows = [row if not row.startswith("| 5.1.8 |") else "| 5.1.8 | 5.3.4 | summary | Met | how | |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the empty evidence is reported.
        self.assertIn("CASA 5.1.8 names no repository file as evidence", problems)

    def test_prose_only_evidence_is_reported_even_when_other_rows_name_files(self) -> None:
        # GIVEN one row whose evidence is prose, while every other row names an existing file.
        rows = [row if not row.startswith("| 3.3.1 |") else "| 3.3.1 | 4.3.1 | summary | Met | how | trust me |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN that row is reported, because evidence is checked per row.
        self.assertIn("CASA 3.3.1 names no repository file as evidence", problems)

    def test_a_row_whose_only_evidence_is_a_directory_is_reported(self) -> None:
        # GIVEN a row whose evidence names only an existing directory.
        rows = [row if not row.startswith("| 4.1.3 |") else "| 4.1.3 | 6.2.5 | summary | Met | how | `src/crypto/` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the row is reported, because a directory is not a file that proves the requirement.
        self.assertIn("CASA 4.1.3 names no repository file as evidence", problems)

    def test_a_row_with_an_extra_cell_is_reported(self) -> None:
        # GIVEN a row split into seven cells by a stray pipe.
        rows = [row if not row.startswith("| 2.4.1 |") else "| 2.4.1 | 2.4.1 | sum | mary | Met | how | `meson.build` |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the malformed row is reported.
        self.assertIn("CASA 2.4.1 row has 7 cells, expected 6", problems)

    def test_a_gap_list_entry_for_a_requirement_that_is_not_a_gap_is_reported(self) -> None:
        # GIVEN a gap list that still names CASA 6.2.1 after its row was set to Met.
        text = sample(full_rows(), ["| G6 | 6.2.1 | missing | plan |"])

        # WHEN its shape is checked.
        problems = document_problems(text, REPO_ROOT)

        # THEN the stale gap-list entry is reported.
        self.assertIn("the gap list names CASA 6.2.1, whose status is 'Met', not Gap", problems)


if __name__ == "__main__":
    unittest.main()
