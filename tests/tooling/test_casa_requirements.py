#!/usr/bin/env python3
"""Hold docs/casa-requirements.md to its shape: one row per CASA v2.1.1 requirement (ADR-0879)."""
from __future__ import annotations

import re
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CASA_DOC = REPO_ROOT / "docs" / "casa-requirements.md"

# Every requirement of the App Defense Alliance CASA specification v2.1.1
# (2026-06-03), by its CASA number. A new CASA version changes this list and the
# document together.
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
STATUSES = ("Met", "By design", "Not applicable", "Owner", "Gap")

REQUIREMENT_ROW = re.compile(r"^\|\s*(\d+\.\d+\.\d+)\s*\|")
GAPS_HEADING = "## Gaps"
GAP_ROW = re.compile(r"^\|\s*G\d+\s*\|\s*([\d., ]+?)\s*\|")
# A backticked repository path: a top-level directory the project keeps, then a
# path. Globs and placeholders (`*`, `<`) are not checked.
EVIDENCE_PATH = re.compile(
    r"`((?:src|include|tests|scripts|packaging|config|migrations|docs|subprojects|\.github|\.agent)"
    r"/[^`*<>\s]+|meson\.build|meson\.options|build\.py)`"
)


def cells(row: str) -> list[str]:
    """Split a Markdown pipe-table row into its trimmed cells."""
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def document_problems(text: str, root: Path) -> list[str]:
    """Return every way text breaks the CASA document's shape; empty when it holds."""
    problems: list[str] = []
    rows: dict[str, list[str]] = {}
    gap_listed: set[str] = set()
    in_gaps = False
    for line in text.split("\n"):
        if line.startswith("## "):
            in_gaps = line.strip() == GAPS_HEADING
        if in_gaps:
            match = GAP_ROW.match(line)
            if match:
                gap_listed.update(part.strip() for part in match.group(1).split(",") if part.strip())
            continue
        match = REQUIREMENT_ROW.match(line)
        if not match:
            continue
        requirement = match.group(1)
        if requirement in rows:
            problems.append(f"CASA {requirement} has more than one row")
        rows[requirement] = cells(line)

    for requirement in CASA_REQUIREMENTS:
        row = rows.get(requirement)
        if row is None:
            problems.append(f"CASA {requirement} has no row")
            continue
        if len(row) < 6:
            problems.append(f"CASA {requirement} row has {len(row)} cells, expected 6")
            continue
        status = row[3].strip("*")
        if status not in STATUSES:
            problems.append(f"CASA {requirement} has status {status!r}, expected one of {list(STATUSES)}")
        if status == "Gap" and requirement not in gap_listed:
            problems.append(f"CASA {requirement} is a Gap but is not in the gap list")
        if not row[5]:
            problems.append(f"CASA {requirement} names no evidence")
    for requirement in rows:
        if requirement not in CASA_REQUIREMENTS:
            problems.append(f"CASA {requirement} is not a CASA v2.1.1 requirement")
    for requirement in sorted(gap_listed):
        if requirement not in CASA_REQUIREMENTS:
            problems.append(f"the gap list names {requirement}, which is not a CASA v2.1.1 requirement")

    for path in sorted(set(EVIDENCE_PATH.findall(text))):
        if not (root / path).exists():
            problems.append(f"evidence path {path} does not exist")
    return problems


def sample(rows: list[str], gaps: list[str]) -> str:
    """Build a small document with the given requirement rows and gap rows."""
    header = "| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |\n|---|---|---|---|---|---|\n"
    gap_header = "| Gap | CASA | What is missing | Plan |\n|---|---|---|---|\n"
    return (
        "# CASA requirements\n\n## Requirements\n\n" + header + "\n".join(rows)
        + "\n\n" + GAPS_HEADING + "\n\n" + gap_header + "\n".join(gaps) + "\n"
    )


def full_rows(status_of: dict[str, str] | None = None, evidence: str = "`meson.build`") -> list[str]:
    """Return one well-formed row per CASA requirement, Met unless status_of says otherwise."""
    status_of = status_of or {}
    return [
        f"| {requirement} | 1.1.1 | summary | {status_of.get(requirement, 'Met')} | how | {evidence} |"
        for requirement in CASA_REQUIREMENTS
    ]


class CasaDocumentShapeTests(unittest.TestCase):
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
        # GIVEN a row whose status is not one of the five defined statuses.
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
        self.assertIn("evidence path src/http/NoSuchFile.cpp does not exist", problems)

    def test_a_row_without_evidence_is_reported(self) -> None:
        # GIVEN a row whose evidence cell is empty.
        rows = [row if not row.startswith("| 5.1.8 |") else "| 5.1.8 | 5.3.4 | summary | Met | how | |"
                for row in full_rows()]

        # WHEN its shape is checked.
        problems = document_problems(sample(rows, []), REPO_ROOT)

        # THEN the empty evidence is reported.
        self.assertIn("CASA 5.1.8 names no evidence", problems)


if __name__ == "__main__":
    unittest.main()
