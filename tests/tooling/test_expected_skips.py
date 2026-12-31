#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_expected_skips.py and the allow-list it reads (ADR-0546).

They also hold the live PostgreSQL scenarios to a recorded SKIP when there is no database (ADR-0995).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_expected_skips.py"
ALLOWLIST = REPO_ROOT / "tests" / "expected_skips.json"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
INTEGRATION_TESTS = REPO_ROOT / "tests" / "integration"

# The one file that reads the live PostgreSQL variables, and skips the scenario when one it needs is not set.
LIVE_POSTGRESQL = INTEGRATION_TESTS / "LivePostgresql.hpp"
POSTGRESQL_URI = "MEROVINGIAN_TEST_POSTGRESQL_URI"
NO_POSTGRESQL_GROUP = "no-postgresql"
# The [postgresql] scenarios that reach no database, so they run everywhere and never skip.
NEEDS_NO_DATABASE = {
    "A PostgreSQL server that cannot be reached is refused",
    "A scratch database's connection string names only the scratch database",
}

FINISHED = '<OverallResults successes="1" failures="0" expectedFailures="0" skips="{skips}"/>'


def report(cases: list[tuple[str, list[str]]]) -> str:
    """A Catch2 XML report: each case is (name, skip messages)."""
    body = ""
    for name, messages in cases:
        skips = "".join(
            f'<Section name="s"><Skip filename="t.cpp" line="7">{message}</Skip></Section>' for message in messages
        )
        body += f'<TestCase name="{name}">{skips}<OverallResult success="true" skips="{len(messages)}"/></TestCase>'
    return f'<Catch2TestRun name="bin">{body}{FINISHED.format(skips=0)}</Catch2TestRun>'


ALLOW = {
    "groups": {
        "g": [{"test": "Landlock case", "message": "no Landlock", "reason": "kernel without Landlock"}],
        "h": [{"test": "Plain case", "reason": "any message"}],
    },
    "jobs": {"one": ["g"], "two": ["g", "h"], "none": []},
}

STRING = r'"(?:[^"\\\n]|\\.)*"'
# A literal is matched first, so a `//` or a quote inside one never starts a comment or another literal.
CHARACTER = r"'(?:[^'\\\n]|\\[^'\n]+|\\')'"
LITERAL_OR_COMMENT = re.compile(rf'(R"([^()\\\s]*)\(.*?\)\2"|{STRING}|{CHARACTER})|//[^\n]*|/\*.*?\*/', re.DOTALL)
# Any use of a scenario macro, wherever it stands on its line, so that one in an unknown form is refused, not missed.
SCENARIO_START = re.compile(r"\b\w*(?:SCENARIO|TEST_CASE)\w*\s*\(")
SCENARIO_HEAD = re.compile(rf"(?:SCENARIO|TEST_CASE)\s*\(\s*((?:{STRING}\s*)+),\s*((?:{STRING}\s*)+)\)\s*\{{")

SCENARIO_END = re.compile(r"^\}[ \t]*$", re.MULTILINE)


def without_comments(text: str) -> str:
    """C++ `text` with its comments removed and its literals kept."""
    return LITERAL_OR_COMMENT.sub(lambda match: match.group(1) or " ", text)


def without_literals(text: str) -> str:
    """Comment-free C++ `text` with each literal blanked to the same length, so that only code is left to search."""
    return LITERAL_OR_COMMENT.sub(lambda match: " " * len(match.group()), text)


def joined(literals: str) -> str:
    """The text of adjacent C++ string literals."""
    return "".join(literal[1:-1] for literal in re.findall(STRING, literals))


def scenarios(text: str, file_name: str) -> tuple[list[tuple[str, str, str]], str]:
    """Each scenario of comment-free `text` as (name, tags, body), and the text outside every scenario.

    The bodies and the text outside have their literals blanked: a word in a string is no call.
    A scenario this cannot read is an error, never passed over: it could pass without a database unseen.
    """
    def refuse(start: int) -> None:
        raise ValueError(
            f"{file_name}: cannot read the scenario that starts `{text[start:].splitlines()[0]}`. "
            'Write it as SCENARIO("name", "tags") or TEST_CASE("name", "tags"), with string literals and its closing '
            "brace at the start of a line, or teach scenarios() in tests/tooling/test_expected_skips.py the new form."
        )

    code = without_literals(text)
    found, outside, position = [], "", 0
    starts = [match.start() for match in SCENARIO_START.finditer(code)]
    for start, next_start in zip(starts, starts[1:] + [len(text)]):
        head = SCENARIO_HEAD.match(text, start)
        closing = SCENARIO_END.search(code, start)
        # An end past the next scenario is that scenario's own: this one's was not found.
        if head is None or closing is None or closing.start() > next_start:
            refuse(start)
        found.append((joined(head.group(1)), joined(head.group(2)), code[head.end():closing.start()]))
        outside += code[position:start]
        position = closing.end()
    return found, outside + code[position:]


def postgresql_gate_faults(source: str, file_name: str) -> list[str]:
    """How `source`, the text of `file_name`, could let a [postgresql] scenario pass without a database."""
    text = without_comments(source)
    faults = []
    if "MEROVINGIAN_TEST_POSTGRESQL" in text:
        faults.append("reads a live PostgreSQL variable itself: use tests/integration/LivePostgresql.hpp")
    found, outside = scenarios(text, file_name)
    if "live_postgresql_" in outside:
        faults.append("calls a live_postgresql_ function outside a scenario, where this test cannot see who skips")
    for name, tags, body in found:
        if "[postgresql]" not in tags:
            continue
        if re.search(r"\bSUCCEED\b", body):
            faults.append(f"'{name}' uses SUCCEED, which counts as a pass")
        if "live_postgresql_uri()" not in body and name not in NEEDS_NO_DATABASE:
            faults.append(f"'{name}' does not call live_postgresql_uri(), which skips it without a database")
    return faults


def jobs_with_a_database() -> dict[str, bool]:
    """Each skip-gated job name the workflows use, and whether its job names the PostgreSQL URI."""
    found = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        lines = path.read_text(encoding="utf-8").splitlines()
        text = "\n".join(re.split(r"(?:^|\s)#", line, maxsplit=1)[0] for line in lines)
        shared, _, jobs = text.partition("\njobs:\n")
        for job in re.split(r"(?m)^  (?=[A-Za-z0-9_-]+:\s*$)", jobs):
            names = re.findall(r"--skip-job\s+([A-Za-z0-9_-]+)", job)
            names += re.findall(r"check_expected_skips\.py\s+--job\s+([A-Za-z0-9_-]+)", job)
            names += re.findall(r"^\s+skip_job:[ \t]+([A-Za-z0-9_-]+)[ \t]*$", job, re.MULTILINE)
            for name in names:
                found[name] = found.get(name, False) or POSTGRESQL_URI in shared + job
    return found


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.reports = self.dir / "reports"
        self.reports.mkdir()
        self.allow = self.dir / "allow.json"
        self.allow.write_text(json.dumps(ALLOW), encoding="utf-8")

    def run_gate(self, job: str = "one", *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable, str(SCRIPT), "--job", job, "--reports", str(self.reports),
                "--allowlist", str(self.allow), *extra,
            ],
            capture_output=True, text=True, check=False,
        )

    def write(self, name: str, text: str) -> None:
        (self.reports / name).write_text(text, encoding="utf-8")

    def test_unexpected_skip_fails_and_names_test_and_message(self) -> None:
        # GIVEN a report where a test case that the job does not list skipped.
        self.write("a-1.xml", report([("Scenario: Surprise", ["runner lacks X"])]))
        # WHEN the gate runs.
        result = self.run_gate()
        # THEN it fails and prints the test name and the SKIP message.
        self.assertEqual(result.returncode, 1)
        self.assertIn("Surprise", result.stdout)
        self.assertIn("runner lacks X", result.stdout)

    def test_expected_skip_passes(self) -> None:
        # GIVEN a listed skip with a matching message (the Scenario: prefix is ignored).
        self.write("a-1.xml", report([("Scenario: Landlock case", ["kernel has no Landlock support"])]))
        # WHEN the gate runs, THEN it passes.
        self.assertEqual(self.run_gate().returncode, 0)

    def test_listed_test_skipping_for_another_reason_fails(self) -> None:
        # GIVEN a listed test that skips with a message the entry does not allow.
        self.write("a-1.xml", report([("Scenario: Landlock case", ["MEROVINGIAN_TEST_FEDERATION_WORKER is not defined"])]))
        # WHEN the gate runs, THEN it fails: the entry names the reason it accepts.
        self.assertEqual(self.run_gate().returncode, 1)

    def test_skip_listed_for_another_job_fails(self) -> None:
        # GIVEN a skip only job "two" lists.
        self.write("a-1.xml", report([("Plain case", ["whatever"])]))
        # THEN job one fails and job two passes.
        self.assertEqual(self.run_gate("one").returncode, 1)
        self.assertEqual(self.run_gate("two").returncode, 0)

    def test_no_skips_passes_and_a_stale_entry_only_warns(self) -> None:
        # GIVEN a run with no skips although the job lists one.
        self.write("a-1.xml", report([("Landlock case", [])]))
        # WHEN the gate runs, THEN it passes with a warning, and fails under --strict-stale.
        result = self.run_gate()
        self.assertEqual(result.returncode, 0)
        self.assertIn("did not happen", result.stderr)
        self.assertEqual(self.run_gate("one", "--strict-stale").returncode, 1)

    def test_skip_without_a_skip_element_still_counts(self) -> None:
        # GIVEN a case whose OverallResult says it skipped but which carries no Skip element.
        self.write(
            "a-1.xml",
            '<Catch2TestRun><TestCase name="Ghost"><OverallResult success="true" skips="1"/></TestCase>'
            f"{FINISHED.format(skips=1)}</Catch2TestRun>",
        )
        # THEN the gate fails.
        self.assertEqual(self.run_gate().returncode, 1)

    def test_every_report_in_the_directory_is_read(self) -> None:
        # GIVEN two binaries' reports, the second with an unexpected skip.
        self.write("a-1.xml", report([("Landlock case", ["no Landlock"])]))
        self.write("b-2.xml", report([("Surprise", ["x"])]))
        self.assertEqual(self.run_gate().returncode, 1)

    def test_missing_report_directory_fails_closed(self) -> None:
        # GIVEN no report directory at all.
        self.reports.rmdir()
        # THEN the gate refuses (exit 2), never passing for lack of data.
        self.assertEqual(self.run_gate().returncode, 2)

    def test_empty_report_directory_fails_closed(self) -> None:
        self.assertEqual(self.run_gate().returncode, 2)

    def test_malformed_report_fails_closed(self) -> None:
        self.write("a-1.xml", "<Catch2TestRun><TestCase name=")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("a-1.xml", result.stderr)

    def test_report_of_a_run_that_did_not_finish_fails_closed(self) -> None:
        # GIVEN well-formed XML with no OverallResults (the binary died after the last test case closed).
        self.write(
            "a-1.xml",
            '<Catch2TestRun><TestCase name="x"><OverallResult success="true" skips="0"/></TestCase></Catch2TestRun>',
        )
        self.assertEqual(self.run_gate().returncode, 2)

    def test_foreign_xml_fails_closed(self) -> None:
        self.write("a-1.xml", "<testsuites/>")
        self.assertEqual(self.run_gate().returncode, 2)

    def test_unknown_job_and_bad_allowlist_fail_closed(self) -> None:
        self.write("a-1.xml", report([("x", [])]))
        self.assertEqual(self.run_gate("nope").returncode, 2)
        self.allow.write_text('{"groups": {"g": [{"test": "t"}]}, "jobs": {"one": ["g"]}}', encoding="utf-8")
        self.assertEqual(self.run_gate("one").returncode, 2, "an entry without a reason is refused")
        self.allow.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.run_gate("one").returncode, 2)


class AllowListTests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(ALLOWLIST.read_text(encoding="utf-8"))

    def test_every_job_names_defined_groups_and_every_entry_has_a_reason(self) -> None:
        for job, groups in self.document["jobs"].items():
            for group in groups:
                self.assertIn(group, self.document["groups"], f"job {job}")
        for group, entries in self.document["groups"].items():
            for entry in entries:
                self.assertTrue(entry["test"].strip(), group)
                self.assertTrue(entry["reason"].strip(), f"{group}: {entry['test']}")

    def test_every_listed_test_exists_as_a_scenario(self) -> None:
        # A renamed test would leave its entry matching nothing, and the skip would then fail the job.
        names = set()
        for path in (REPO_ROOT / "tests").rglob("*.cpp"):
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in re.finditer(r'(?:SCENARIO|TEST_CASE)\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+)', text):
                names.add("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', match.group(1))))
        for group, entries in self.document["groups"].items():
            for entry in entries:
                self.assertIn(entry["test"], names, f"{group}: no test case is named '{entry['test']}'")

    def test_every_workflow_job_flag_names_a_known_job_and_every_job_is_used(self) -> None:
        used = set()
        for path in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            used.update(re.findall(r"--skip-job\s+([A-Za-z0-9_-]+)", text))
            used.update(re.findall(r"check_expected_skips\.py\s+--job\s+([A-Za-z0-9_-]+)", text))
            # A matrix job names its job in each leg (`skip_job: opensuse-leap`) and passes
            # `--skip-job ${{ matrix.skip_job }}` (ADR-0650); any other expression could not be read here.
            for expression in re.findall(r"--skip-job\s+(\$\{\{[^}]*\}\})", text):
                self.assertEqual(expression, "${{ matrix.skip_job }}", f"{path.name}: unreadable --skip-job")
            used.update(re.findall(r"^\s+skip_job:[ \t]+([A-Za-z0-9_-]+)[ \t]*$", text, re.MULTILINE))
        self.assertEqual(used, set(self.document["jobs"]))

    def test_workflows_that_run_catch2_through_the_build_scripts_pass_a_job(self) -> None:
        # Any build-linux.sh / build-bsd.sh call in a workflow that runs the tests must say which job it is.
        # A comment runs nothing, so the text after a `#` at the start of a line or after whitespace
        # is dropped first; `${VAR#prefix}` keeps its `#`.
        for path in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
            for full_line in path.read_text(encoding="utf-8").splitlines():
                line = re.split(r"(?:^|\s)#", full_line, maxsplit=1)[0]
                if re.search(r"scripts/build-(linux|bsd)\.sh", line) and not re.search(
                    r"--(skip-job|no-tests|setup-only|compile-only)", line
                ):
                    self.fail(f"{path.name}: runs the tests without --skip-job: {line.strip()}")


class LivePostgresqlScenarioTests(unittest.TestCase):
    """A [postgresql] scenario that finds no database records a SKIP, and only a job without one may allow it."""

    def setUp(self) -> None:
        self.document = json.loads(ALLOWLIST.read_text(encoding="utf-8"))
        self.group = self.document["groups"].get(NO_POSTGRESQL_GROUP, [])

    def test_no_test_file_lets_a_postgresql_scenario_pass_without_a_database(self) -> None:
        # GIVEN every Catch2 source and test header, but for the shared reader of the variables.
        # WHEN each is read for a way past the skip, THEN none has one.
        for path in sorted((REPO_ROOT / "tests").rglob("*.[ch]pp")):
            if path == LIVE_POSTGRESQL:
                continue
            text = path.read_text(encoding="utf-8")
            if path.parent == INTEGRATION_TESTS:
                self.assertEqual(postgresql_gate_faults(text, path.name), [], path.name)
            else:
                self.assertNotIn("MEROVINGIAN_TEST_POSTGRESQL", without_comments(text), path.name)

    def test_the_shared_reader_skips_and_never_succeeds(self) -> None:
        # GIVEN the helper every live scenario takes its URI from.
        text = without_comments(LIVE_POSTGRESQL.read_text(encoding="utf-8"))
        # THEN it skips with the message the allow-list names, and has no other way out.
        self.assertIn('SKIP(name << " is not set");', text)
        self.assertIn(f'return environment_value_or_skip("{POSTGRESQL_URI}");', text)
        self.assertNotIn("SUCCEED", text)

    def test_the_group_names_exactly_the_scenarios_that_need_a_database(self) -> None:
        # GIVEN the scenarios that take the URI, and the ones listed as needing none.
        needs, tagged = [], set()
        for path in sorted(INTEGRATION_TESTS.glob("test_*.cpp")):
            for name, tags, body in scenarios(without_comments(path.read_text(encoding="utf-8")), path.name)[0]:
                needs += [name] if "live_postgresql_uri()" in body else []
                tagged |= {name} if "[postgresql]" in tags else set()
        # THEN the group lists the first kind once each, and only for the missing URI: a missing role is no reason.
        self.assertEqual(sorted(entry["test"] for entry in self.group), sorted(needs))
        self.assertEqual({entry.get("message") for entry in self.group}, {f"{POSTGRESQL_URI} is not set"})
        # AND the second kind is still there, so the list of exceptions does not rot.
        self.assertEqual(tagged - set(needs), NEEDS_NO_DATABASE)

    def test_only_a_job_without_a_database_allows_the_skips(self) -> None:
        # GIVEN the workflows' jobs, of which some set the URI and some do not.
        jobs = jobs_with_a_database()
        self.assertEqual(set(jobs), set(self.document["jobs"]))
        self.assertEqual({job for job, database in jobs.items() if database}, {"coverage", "postgres-integration"})
        # THEN a job lists the group exactly when it has no database, so a job that loses its database fails.
        for job, database in jobs.items():
            self.assertEqual(NO_POSTGRESQL_GROUP in self.document["jobs"][job], not database, job)

    def test_one_skipped_scenario_fails_a_job_with_a_database_and_passes_one_without(self) -> None:
        # GIVEN a report where one live scenario skipped for want of the URI, and the repository's own allow-list.
        entry = self.group[0]
        with tempfile.TemporaryDirectory() as reports:
            Path(reports, "integration-1.xml").write_text(
                report([(f"Scenario: {entry['test']}", [entry["message"]])]), encoding="utf-8"
            )
            # WHEN the gate runs for each job, THEN it fails exactly the jobs that have a database.
            for job, database in jobs_with_a_database().items():
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), "--job", job, "--reports", reports],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, int(database), f"{job}: {result.stdout}{result.stderr}")

    def test_the_reader_finds_each_way_past_the_skip_and_ignores_comments(self) -> None:
        scenario = 'SCENARIO("Live",\n         "[database]"\n         "[postgresql]")\n{{\n{}\n}}\n'
        good = "    auto const uri = merovingian::tests::live_postgresql_uri();"
        cases = {
            "the helper": (scenario.format(good), 0),
            "SUCCEED in a comment": (scenario.format(good + " // not SUCCEED()\n    /* SUCCEED(); */"), 0),
            "SUCCEED after a literal with slashes": (
                scenario.format(good + '\n    use("https://a", R"({"b":"//"})"); SUCCEED("skipped"); return;'), 1,
            ),
            "its own getenv": (scenario.format(good + f'\n    std::getenv("{POSTGRESQL_URI}");'), 1),
            "no URI at all": (scenario.format("    return;"), 1),
            "a helper that takes the URI": (
                "auto open()\n{\n    return tests::live_postgresql_uri();\n}\n" + scenario.format("    open();"), 2,
            ),
            "a space before the parenthesis": (scenario.format("    SUCCEED(); return;").replace("(", " (", 1), 2),
            "an indented macro": ("    " + scenario.format("    SUCCEED(); return;"), 2),
            "a comment after the closing brace, before a scenario that takes the URI": (
                scenario.format("    return;").rstrip() + " // Live\n" + scenario.format(good), 1,
            ),
            "SUCCEED and a macro named only in literals": (
                scenario.format(good + '\n    INFO("no SUCCEED, no SCENARIO(");\n    use(R"(\n}\n)");'), 0,
            ),
            "a raw string with its own delimiter, before SUCCEED": (
                scenario.format(good + '\n    use(R"sql(SCENARIO( )" )sql"); SUCCEED("skipped");'), 1,
            ),
            "the helper named only in a literal": (
                scenario.format('    INFO("live_postgresql_uri()");\n    return;'), 1,
            ),
            "SUCCEED after a quote character": (scenario.format(good + """\n    use('"'); SUCCEED("skipped");"""), 1),
            "another tag": ('SCENARIO("Unit", "[database]")\n{\n    SUCCEED();\n}\n', 0),
        }
        for label, (source, faults) in cases.items():
            with self.subTest(case=label):
                found = postgresql_gate_faults(source, "test_a_flow.cpp")
                self.assertEqual(len(found), faults, found)

    def test_a_scenario_the_reader_cannot_read_is_refused_with_its_file_and_the_remedy(self) -> None:
        # GIVEN scenarios in a form the reader does not know, each of which would pass without a database.
        body = '\n{\n    SUCCEED("skipped");\n    return;\n}\n'
        cases = {
            "a name that is no literal": 'SCENARIO(name, "[postgresql]")' + body,
            "a fixture": 'TEST_CASE_METHOD(Fixture, "Live", "[postgresql]")' + body,
            "a template": 'TEMPLATE_TEST_CASE("Live", "[postgresql]", int)' + body,
            "no closing brace at the start of a line": 'SCENARIO("Live", "[postgresql]")\n{\n    SUCCEED(); }\n',
            "an indented closing brace, before a scenario that takes the URI": (
                'SCENARIO("Live", "[postgresql]")\n{\n    return;\n  }\n'
                'SCENARIO("Next", "[postgresql]")\n{\n    live_postgresql_uri();\n}\n'
            ),
        }
        for label, source in cases.items():
            # WHEN the file is read, THEN the error names the file, the scenario and what to do about it.
            with self.subTest(case=label):
                with self.assertRaises(ValueError) as refused:
                    postgresql_gate_faults(source, "test_a_flow.cpp")
                message = str(refused.exception)
                self.assertIn("test_a_flow.cpp: cannot read the scenario", message)
                self.assertIn(source.splitlines()[0], message)
                self.assertIn("or teach scenarios()", message)


if __name__ == "__main__":
    unittest.main()
