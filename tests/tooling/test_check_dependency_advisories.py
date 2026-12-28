#!/usr/bin/env python3
"""scripts/check_dependency_advisories.py fails at CVSS 7.0 against a shipped library and refuses
to pass when it cannot look (CASA 6.1.1, ADR-0883).

Every test answers the OSV queries from a fake, so none needs the network."""
from __future__ import annotations

import importlib.util
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_dependency_advisories.py"
EXCEPTIONS = REPO_ROOT / ".github" / "dependency-advisory-exceptions.json"
TODAY = date(2026, 12, 21)

_spec = importlib.util.spec_from_file_location("check_dependency_advisories", SCRIPT)
assert _spec is not None and _spec.loader is not None
advisories = importlib.util.module_from_spec(_spec)
sys.modules["check_dependency_advisories"] = advisories
_spec.loader.exec_module(advisories)

CURL = ("https://github.com/curl/curl.git", "https://github.com/curl/curl")
SQLITE = "https://github.com/sqlite/sqlite"
YYJSON = "https://github.com/ibireme/yyjson"


def vuln(identifier: str, *, cvss3: str | None = None, rating: str | None = None, fixed: bool = True,
         ecosystem: str = "GIT", package: str = "", aliases: tuple[str, ...] = ()) -> dict:
    """An OSV record shaped like the real ones: GIT records carry the repo, distribution records the package."""
    events = [{"introduced": "0"}] + ([{"fixed": "abc123"}] if fixed else [])
    affected: dict = {"ranges": [{"type": "GIT" if ecosystem == "GIT" else "ECOSYSTEM", "events": events}]}
    if ecosystem != "GIT":
        affected["package"] = {"name": package, "ecosystem": ecosystem}
    record: dict = {"id": identifier, "aliases": list(aliases), "summary": f"summary of {identifier}",
                    "affected": [affected]}
    if cvss3:
        record["severity"] = [{"type": "CVSS_V3", "score": cvss3}]
    if rating:
        record["database_specific"] = {"severity": rating}
    return record


class FakeOsv:
    """Answers each query from a table keyed by (ecosystem, package, version or None)."""

    def __init__(self, answers: dict[tuple[str, str, str | None], list[dict]], page_size: int = 0) -> None:
        self.answers = answers
        self.page_size = page_size
        self.queries: list[dict] = []

    def __call__(self, body: dict) -> dict:
        self.queries.append(body)
        package = body["package"]
        vulns = self.answers.get((package["ecosystem"], package["name"], body.get("version")), [])
        if not self.page_size:
            return {"vulns": vulns} if vulns else {}
        start = int(body.get("page_token", "0"))
        answer: dict = {"vulns": vulns[start:start + self.page_size]}
        if start + self.page_size < len(vulns):
            answer["next_page_token"] = str(start + self.page_size)
        return answer


def known_affected() -> dict[tuple[str, str, str | None], list[dict]]:
    """Advisories for the known-affected releases, so the source canaries pass."""
    return {
        ("GIT", CURL[0], "curl-8_3_0"): [vuln("CURL-CVE-2023-38545", rating="High", aliases=("CVE-2023-38545",))],
        ("GIT", CURL[1], "curl-8_3_0"): [vuln("CVE-2023-38545", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")],
        ("GIT", SQLITE, "version-3.44.0"): [vuln("CVE-2025-6965")],
        ("GIT", YYJSON, "0.8.0"): [vuln("CVE-2024-25713", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L")],
    }


def pinned_tags() -> dict[str, str]:
    """The tag each shipped wrap is pinned to in this checkout, read from the wrap files."""
    sbom = advisories.load_generate_sbom()
    return {
        "libcurl": advisories.UPSTREAMS["libcurl"].tag(sbom.read_wrap("curl.wrap")[0]),
        "sqlite": advisories.UPSTREAMS["sqlite"].tag(sbom.read_wrap("sqlite3.wrap")[0]),
        "yyjson": advisories.UPSTREAMS["yyjson"].tag(sbom.read_wrap("yyjson.wrap")[0]),
    }


def pinned_version(wrap: str) -> str:
    """The version a wrap is pinned to in this checkout, so a test does not break when the pin moves."""
    return advisories.load_generate_sbom().read_wrap(wrap)[0]


def next_minor(version: str) -> str:
    """A release after `version`, in the same form: 8.23.0 gives 8.24.0."""
    major, minor, *_ = version.split(".")
    return f"{major}.{int(minor) + 1}.0"


class Workspace:
    """A temporary copy of the wrap files in subprojects/ and an exception list, with a run helper."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="advisory-check-"))
        test.addCleanup(shutil.rmtree, self.root)
        self.subprojects = self.root / "subprojects"
        # The wrap files only: meson unpacks the sources of each wrap beside them, thousands of files that no
        # test reads, and to copy those for every test took longer than the test's time limit on OpenBSD.
        self.subprojects.mkdir()
        for wrap in (REPO_ROOT / "subprojects").glob("*.wrap"):
            shutil.copy(wrap, self.subprojects)
        self.exceptions = self.root / "exceptions.json"
        self.write_exceptions([])

    def pin_curl(self, version: str) -> None:
        wrap = self.subprojects / "curl.wrap"
        text = wrap.read_text(encoding="utf-8")
        current = advisories.load_generate_sbom().read_wrap("curl.wrap", self.subprojects)[0]
        text = text.replace(f"curl-{current}", f"curl-{version}")
        text = text.replace(f"curl-{current.replace('.', '_')}", f"curl-{version.replace('.', '_')}")
        wrap.write_text(text, encoding="utf-8")

    def write_exceptions(self, entries: list[dict]) -> None:
        self.exceptions.write_text(json.dumps({"exceptions": entries}), encoding="utf-8")

    def run(self, fetch, *extra: str, today: date = TODAY, **paths) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = advisories.main(list(extra), fetch=fetch, today=today, subprojects=self.subprojects,
                                     exceptions_file=self.exceptions, **paths)
        return status, out.getvalue(), err.getvalue()


class CvssScoringTests(unittest.TestCase):
    def test_cvss3_base_scores_match_the_published_values(self) -> None:
        # GIVEN CVSS v3 vectors whose base scores NVD publishes.
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": 8.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.0,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }
        for vector, expected in cases.items():
            # WHEN each is scored. THEN the score is the published one.
            self.assertEqual(advisories.cvss3_base_score(vector), expected, vector)

    def test_a_vector_that_is_not_complete_cvss3_has_no_score(self) -> None:
        # GIVEN a CVSS v4 vector, a CVSS v3 vector missing a metric, one with a bad value, and one repeating a metric.
        for vector in (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ):
            # WHEN it is scored. THEN it has none, so the advisory cannot be scored from it.
            self.assertIsNone(advisories.cvss3_base_score(vector), vector)

    def test_an_advisory_takes_its_highest_cvss3_or_qualitative_score(self) -> None:
        # GIVEN advisories rated by CVSS v3, by a qualitative rating, by both, or by neither.
        low_vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        both = vuln("X", cvss3=low_vector, rating="HIGH")
        v4_only = {"id": "Y", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}
        ubuntu = {"id": "Z", "severity": [{"type": "Ubuntu", "score": "medium"}]}

        # WHEN each is scored.
        # THEN CVSS v3 is computed, a rating counts as the bottom of its band, the highest wins,
        # and an advisory with neither has no score (which the check counts as 7.0 or above).
        self.assertEqual(advisories.advisory_score(vuln("A", cvss3=low_vector)), 5.9)
        self.assertEqual(advisories.advisory_score(vuln("B", rating="Critical")), 9.0)
        self.assertEqual(advisories.advisory_score(vuln("C", rating="Low")), 0.1)
        self.assertEqual(advisories.advisory_score(both), 7.0)
        self.assertEqual(advisories.advisory_score(ubuntu), 4.0)
        self.assertIsNone(advisories.advisory_score(v4_only))
        self.assertIsNone(advisories.advisory_score({"id": "D"}))


class WrapCheckTests(unittest.TestCase):
    def test_a_known_vulnerable_pinned_curl_fails_the_check(self) -> None:
        # GIVEN curl's wrap pinned to 8.3.0, which CVE-2023-38545 (SOCKS5 heap overflow, CVSS 9.8) affects.
        workspace = Workspace(self)
        workspace.pin_curl("8.3.0")
        fetch = FakeOsv(known_affected())

        # WHEN the check runs.
        status, out, err = workspace.run(fetch)

        # THEN it fails once for the vulnerability, which curl's record and NVD's copy describe
        # under the two repository spellings, at the higher of their scores.
        self.assertEqual(status, 1, out + err)
        self.assertIn("FAIL | libcurl 8.3.0 | CVE-2023-38545 | score 9.8", out)
        self.assertEqual(out.count("CVE-2023-38545 |"), 1, out)
        self.assertIn({"package": {"name": CURL[0], "ecosystem": "GIT"}, "version": "curl-8_3_0"}, fetch.queries)

    def test_the_current_pins_pass_when_their_advisories_are_below_7(self) -> None:
        # GIVEN this checkout's wraps, with curl advisories that curl rates Low and Medium, as OSV has them.
        workspace = Workspace(self)
        tags = pinned_tags()
        answers = known_affected()
        answers[("GIT", CURL[0], tags["libcurl"])] = [vuln("CURL-CVE-2026-1", rating="Low"),
                                                      vuln("CURL-CVE-2026-2", rating="Medium")]
        fetch = FakeOsv(answers)

        # WHEN the check runs.
        status, out, err = workspace.run(fetch)

        # THEN it passes, reports the advisories below the threshold, and queried every shipped wrap.
        self.assertEqual(status, 0, out + err)
        self.assertIn("below 7.0 | libcurl", out)
        queried = {(q["package"]["name"], q["version"]) for q in fetch.queries}
        self.assertTrue({(CURL[0], tags["libcurl"]), (CURL[1], tags["libcurl"]), (SQLITE, tags["sqlite"]),
                         (YYJSON, tags["yyjson"])} <= queried, queried)

    def test_an_unscored_advisory_fails_closed(self) -> None:
        # GIVEN an advisory against the pinned SQLite with only a CVSS v4 vector.
        workspace = Workspace(self)
        answers = known_affected()
        record = vuln("CVE-2099-0001")
        record["severity"] = [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}]
        answers[("GIT", SQLITE, pinned_tags()["sqlite"])] = [record]

        # WHEN the check runs.
        status, out, _ = workspace.run(FakeOsv(answers))

        # THEN it fails, because an advisory it cannot score counts as 7.0 or above.
        self.assertEqual(status, 1)
        self.assertIn("FAIL | sqlite", out)
        self.assertIn("unscored (counted as 7.0 or above)", out)

    def test_an_unfixed_wrap_advisory_still_fails(self) -> None:
        # GIVEN a CVSS 7.5 advisory against the pinned yyjson that upstream has not fixed.
        workspace = Workspace(self)
        answers = known_affected()
        answers[("GIT", YYJSON, pinned_tags()["yyjson"])] = [
            vuln("CVE-2099-0002", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", fixed=False)]

        # WHEN the check runs.
        status, out, err = workspace.run(FakeOsv(answers))

        # THEN it fails: the project chose this pin, so leaving it needs a dated exception. The message
        # says no fixed release exists, rather than asking for a move to one.
        self.assertEqual(status, 1)
        self.assertIn("FAIL | yyjson", out)
        self.assertIn("1 advisories at CVSS 7.0 or above have no fixed release yet: record a dated exception", err)
        self.assertNotIn("have a fixed release", err)

    def test_a_wrap_record_with_no_affected_ranges_still_fails(self) -> None:
        # GIVEN a CVSS 9.8 record against the pinned yyjson that carries no affected data at all.
        workspace = Workspace(self)
        answers = known_affected()
        record = vuln("CVE-2099-0050", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        del record["affected"]
        answers[("GIT", YYJSON, pinned_tags()["yyjson"])] = [record]

        # WHEN the check runs. THEN it fails: a wrap fails whether or not a fix exists, so the record is
        # read as unfixed rather than refused.
        status, out, err = workspace.run(FakeOsv(answers))
        self.assertEqual(status, 1, out + err)
        self.assertIn("FAIL | yyjson", out)

    def test_an_unscored_copy_of_a_rated_advisory_takes_the_rating(self) -> None:
        # GIVEN curl's own record of a flaw, rated Low, and NVD's unscored copy of it, as OSV held
        # both for curl 8.23.0 on 2026-12-21.
        workspace = Workspace(self)
        answers = known_affected()
        tag = pinned_tags()["libcurl"]
        answers[("GIT", CURL[0], tag)] = [vuln("CURL-CVE-2026-124334", rating="Low", aliases=("CVE-2026-124334",))]
        answers[("GIT", CURL[1], tag)] = [vuln("CVE-2026-124334")]

        # WHEN the check runs.
        status, out, err = workspace.run(FakeOsv(answers))

        # THEN the two are one advisory, scored by curl's rating, and the check passes.
        self.assertEqual(status, 0, out + err)
        self.assertIn("below 7.0 | libcurl", out)
        self.assertEqual(out.count("CVE-2026-124334 |"), 1, out)

    def test_a_higher_score_on_a_copy_wins_over_the_source_rating(self) -> None:
        # GIVEN curl rates a flaw Low, but NVD's copy of it carries a CVSS 7.5 vector.
        workspace = Workspace(self)
        answers = known_affected()
        tag = pinned_tags()["libcurl"]
        answers[("GIT", CURL[0], tag)] = [vuln("CURL-CVE-2099-0020", rating="Low", aliases=("CVE-2099-0020",))]
        answers[("GIT", CURL[1], tag)] = [vuln("CVE-2099-0020", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")]

        # WHEN the check runs. THEN the higher score fails it.
        status, out, _ = workspace.run(FakeOsv(answers))
        self.assertEqual(status, 1)
        self.assertIn("FAIL | libcurl", out)
        self.assertIn("CVE-2099-0020 | score 7.5", out)

    def test_the_same_record_from_both_repository_spellings_keeps_its_higher_score(self) -> None:
        # GIVEN OSV returning one advisory ID for both spellings of curl's repository, rated Low in the
        # first answer and carrying a CVSS 9.8 vector in the second.
        workspace = Workspace(self)
        answers = known_affected()
        tag = pinned_tags()["libcurl"]
        answers[("GIT", CURL[0], tag)] = [vuln("CVE-2099-0030", rating="Low")]
        answers[("GIT", CURL[1], tag)] = [vuln("CVE-2099-0030", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]

        # WHEN the check runs. THEN the second record is merged, not dropped, and its score fails it once.
        status, out, _ = workspace.run(FakeOsv(answers))
        self.assertEqual(status, 1, out)
        self.assertEqual(out.count("FAIL | libcurl"), 1, out)
        self.assertIn("CVE-2099-0030 | score 9.8", out)

    def test_every_page_of_an_answer_is_read(self) -> None:
        # GIVEN OSV answering the pinned curl in pages of one, with a 9.8 advisory on the third page.
        workspace = Workspace(self)
        answers = known_affected()
        answers[("GIT", CURL[1], pinned_tags()["libcurl"])] = [
            vuln("CVE-2099-0010", rating="Low"), vuln("CVE-2099-0011", rating="Low"),
            vuln("CVE-2099-0012", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]

        # WHEN the check runs.
        status, out, _ = workspace.run(FakeOsv(answers, page_size=1))

        # THEN the advisory on the last page fails it.
        self.assertEqual(status, 1)
        self.assertIn("CVE-2099-0012", out)


class ExceptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = Workspace(self)
        self.workspace.pin_curl("8.3.0")
        self.fetch = FakeOsv(known_affected())

    def entry(self, advisory: str, **overrides) -> dict:
        entry = {"advisory": advisory, "component": "libcurl",
                 "reason": "The static build does not enable SOCKS5 proxies.",
                 "recorded": "2026-12-01", "review_by": "2027-03-01"}
        entry.update(overrides)
        return entry

    def test_a_dated_exception_for_each_advisory_lets_the_check_pass(self) -> None:
        # GIVEN an exception naming curl's own record of CVE-2023-38545, which NVD's copy aliases.
        self.workspace.write_exceptions([self.entry("CURL-CVE-2023-38545")])

        # WHEN the check runs before the review date.
        status, out, err = self.workspace.run(self.fetch)

        # THEN the one finding for the vulnerability is excepted and the check passes, showing the reason.
        self.assertEqual(status, 0, out + err)
        self.assertEqual(out.count("EXCEPTED until 2027-03-01: The static build does not enable SOCKS5 proxies."), 1)

    def test_an_exception_past_its_review_date_fails(self) -> None:
        # GIVEN an exception whose review date has passed.
        self.workspace.write_exceptions([self.entry("CVE-2023-38545", review_by="2026-12-20")])

        # WHEN the check runs.
        status, out, _ = self.workspace.run(self.fetch)

        # THEN it fails, names the expired exception, and the advisory is not excepted.
        self.assertEqual(status, 1)
        self.assertIn("passed its review date 2026-12-20", out)
        self.assertIn("FAIL | libcurl 8.3.0 | CVE-2023-38545 | score 9.8", out)
        self.assertNotIn("EXCEPTED", out)

    def test_an_expired_exception_fails_even_when_it_matches_no_advisory(self) -> None:
        # GIVEN a live exception for the one advisory curl 8.3.0 fails on, and an expired one for an
        # advisory OSV no longer returns.
        self.workspace.write_exceptions([
            self.entry("CVE-2023-38545"),
            self.entry("CVE-2020-0001", recorded="2026-07-01", review_by="2026-12-20"),
        ])

        # WHEN the check runs.
        status, out, err = self.workspace.run(self.fetch)

        # THEN it fails on the expired entry alone, which is not reported as merely unused, and the
        # message asks for the exception to be reviewed, not for a component to be moved.
        self.assertEqual(status, 1, out)
        self.assertIn("1 exceptions past their review date: review each and renew it", err)
        self.assertNotIn("move the component", err)
        self.assertIn("EXCEPTED until 2027-03-01", out)
        self.assertIn("exception for CVE-2020-0001 in libcurl passed its review date 2026-12-20", out)
        self.assertNotIn("CVE-2020-0001 in libcurl matches no advisory", out)

    def test_a_live_alias_exception_does_not_hide_an_expired_one(self) -> None:
        # GIVEN a live exception naming NVD's ID, listed first, and an expired one naming curl's own
        # record of the same vulnerability.
        self.workspace.write_exceptions([
            self.entry("CVE-2023-38545"),
            self.entry("CURL-CVE-2023-38545", review_by="2026-12-20"),
        ])

        # WHEN the check runs. THEN the expired entry fails it.
        status, out, _ = self.workspace.run(self.fetch)
        self.assertEqual(status, 1, out)
        self.assertIn("exception for CURL-CVE-2023-38545 in libcurl passed its review date 2026-12-20", out)

    def test_of_two_live_exceptions_for_one_advisory_the_earlier_review_date_applies(self) -> None:
        # GIVEN two live exceptions for the same vulnerability, by ID and by alias, with different
        # review dates.
        self.workspace.write_exceptions([
            self.entry("CVE-2023-38545", review_by="2027-05-01"),
            self.entry("CURL-CVE-2023-38545", review_by="2027-01-15"),
        ])

        # WHEN the check runs.
        status, out, err = self.workspace.run(self.fetch)

        # THEN it passes under the earlier date, and neither entry is reported as unused.
        self.assertEqual(status, 0, out + err)
        self.assertIn("EXCEPTED until 2027-01-15", out)
        self.assertNotIn("matches no advisory", out)

    def test_an_exception_for_another_component_does_not_apply(self) -> None:
        # GIVEN an exception for the same advisory, recorded against SQLite.
        self.workspace.write_exceptions([self.entry("CVE-2023-38545", component="sqlite")])

        # WHEN the check runs. THEN curl still fails, and the unused exception is reported.
        status, out, _ = self.workspace.run(self.fetch)
        self.assertEqual(status, 1)
        self.assertIn("warning | exception for CVE-2023-38545 in sqlite matches no advisory", out)

    def test_a_malformed_exception_list_is_refused(self) -> None:
        # GIVEN exception entries that miss a reason, run longer than 180 days, end before they begin,
        # carry an unknown key, repeat, are not dates, or were recorded after the day of the run.
        bad_entries = [
            [self.entry("CVE-1", reason=" ")],
            [self.entry("CVE-1", review_by="2027-06-01")],
            [self.entry("CVE-1", review_by="2026-11-01")],
            [dict(self.entry("CVE-1"), approved="yes")],
            [self.entry("CVE-1"), self.entry("CVE-1")],
            [self.entry("CVE-1", recorded="1 Dec 2026")],
            [self.entry("CVE-1", recorded="2026-12-22", review_by="2027-03-01")],
        ]
        for entries in bad_entries:
            self.workspace.write_exceptions(entries)
            # WHEN the check runs. THEN it refuses with exit 2 before asking OSV anything.
            fetch = FakeOsv(known_affected())
            status, _, err = self.workspace.run(fetch)
            self.assertEqual(status, 2, entries)
            self.assertIn("refused", err)
            self.assertEqual(fetch.queries, [])

    def test_an_advisory_failure_asks_for_a_fixed_release(self) -> None:
        # GIVEN curl pinned to 8.3.0 and no exception. WHEN the check runs.
        status, _, err = self.workspace.run(self.fetch)

        # THEN the message asks for a fixed release, and says nothing of expired exceptions.
        self.assertEqual(status, 1)
        self.assertIn("1 advisories at CVSS 7.0 or above have a fixed release: move the component to it", err)
        self.assertNotIn("no fixed release yet", err)
        self.assertNotIn("past their review date", err)

    def test_the_repository_exception_list_is_well_formed(self) -> None:
        # GIVEN the exception list the workflows use.
        # WHEN it is loaded. THEN every entry has an advisory, component, reason and dates within 180 days.
        entries = advisories.load_exceptions(EXCEPTIONS, datetime.now(timezone.utc).date())
        for entry in entries:
            # A wrap is named as generate_sbom.py names it, an Alpine package as "origin (Alpine:vX.Y)".
            self.assertTrue(entry.component in advisories.UPSTREAMS
                            or re.fullmatch(r"\S+ \(Alpine:v\d+\.\d+\)", entry.component), entry)


class RefusalTests(unittest.TestCase):
    def test_a_source_that_no_longer_indexes_a_wrap_is_refused(self) -> None:
        # GIVEN OSV returning nothing for SQLite's known-affected release (a moved repository or tag form).
        workspace = Workspace(self)
        answers = known_affected()
        del answers[("GIT", SQLITE, "version-3.44.0")]

        # WHEN the check runs.
        status, _, err = workspace.run(FakeOsv(answers))

        # THEN it refuses rather than pass on an empty answer.
        self.assertEqual(status, 2)
        self.assertIn("version-3.44.0", err)

    def test_a_network_failure_is_refused(self) -> None:
        # GIVEN an OSV API that cannot be reached.
        workspace = Workspace(self)

        def unreachable(_body: dict) -> dict:
            raise advisories.Refused("cannot reach the OSV API after 3 attempts: test")

        # WHEN the check runs. THEN it refuses with exit 2.
        status, _, err = workspace.run(unreachable)
        self.assertEqual(status, 2)
        self.assertIn("cannot reach the OSV API", err)

    def test_osv_post_refuses_every_failure_of_the_transport_or_the_answer(self) -> None:
        # GIVEN urlopen replaced by fakes that fail the way a network or a server can.
        import http.client
        import urllib.error

        class Answer:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload

            def __enter__(self) -> "Answer":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def read(self, _limit: int) -> bytes:
                if isinstance(self.payload, BaseException):
                    raise self.payload
                return self.payload

        def answering(payload: object):
            return lambda _request, timeout: Answer(payload)  # type: ignore[arg-type]

        def raising(error: BaseException):
            def fail(_request, timeout):
                raise error
            return fail

        cases = {
            "an unreachable host": (raising(urllib.error.URLError("no route")), "cannot reach the OSV API"),
            "a timeout": (raising(TimeoutError("timed out")), "cannot reach the OSV API"),
            "an answer cut short": (answering(http.client.IncompleteRead(b"{")), "cannot reach the OSV API"),
            "a bad status line": (raising(http.client.BadStatusLine("x")), "cannot reach the OSV API"),
            "an HTTP 400": (raising(urllib.error.HTTPError(advisories.OSV_QUERY_URL, 400, "bad", {}, None)),
                            "HTTP 400"),
            "a persistent HTTP 503": (raising(urllib.error.HTTPError(advisories.OSV_QUERY_URL, 503, "busy", {}, None)),
                                      "cannot reach the OSV API"),
            "an oversized answer": (answering(b" " * (advisories.MAX_RESPONSE_BYTES + 1)), "more than"),
            "an answer that is not JSON": (answering(b"<html>"), "invalid JSON"),
            "an answer that is not UTF-8": (answering(b'{"a":"\x80"}'), "invalid JSON"),
            "a JSON answer that is not an object": (answering(b"[]"), "something other than a JSON object"),
        }
        original_urlopen = advisories.urllib.request.urlopen
        original_sleep = advisories.time.sleep
        advisories.time.sleep = lambda _seconds: None
        try:
            for name, (fake, message) in cases.items():
                with self.subTest(case=name):
                    advisories.urllib.request.urlopen = fake

                    # WHEN one query is posted.
                    # THEN it raises Refused, which the check turns into exit 2, and never another exception.
                    with self.assertRaises(advisories.Refused) as raised:
                        advisories.osv_post({"version": "1"})
                    self.assertIn(message, str(raised.exception))
        finally:
            advisories.urllib.request.urlopen = original_urlopen
            advisories.time.sleep = original_sleep

    def test_a_malformed_answer_is_refused(self) -> None:
        # GIVEN OSV answering with a vulns entry that has no id.
        workspace = Workspace(self)

        # WHEN the check runs. THEN it refuses.
        status, _, err = workspace.run(lambda _body: {"vulns": [{"summary": "no id"}]})
        self.assertEqual(status, 2)
        self.assertIn("malformed", err)

    def test_a_record_with_malformed_nested_fields_is_refused(self) -> None:
        # GIVEN records that are JSON objects with an id, but whose aliases, severity, affected
        # entries, ranges or events are not the lists of strings or objects OSV's schema defines, or
        # whose events do not hold exactly one of its four event keys.
        good = vuln("CVE-2099-0040", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        broken = []
        for path, value in ((("aliases",), "CVE-1"), (("aliases",), [7]), (("severity",), ["9.8"]),
                            (("affected",), [None]), (("affected", 0, "package"), "openssl"),
                            (("affected", 0, "ranges"), [None]), (("affected", 0, "ranges", 0, "events"), [None]),
                            (("affected", 0, "ranges", 0, "events"), "fixed"),
                            (("affected", 0, "ranges", 0, "events"), [{"fixed": 7}]),
                            (("affected", 0, "ranges", 0, "events"), [{"unexpected": "0"}]),
                            (("affected", 0, "ranges", 0, "events"), [{"introduced": "0", "fixed": "1"}]),
                            (("affected", 0, "ranges", 0, "events"), [{}]), (("id",), "")):
            record = json.loads(json.dumps(good))
            target = record
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            broken.append((path, record))
        for path, record in broken:
            workspace = Workspace(self)
            answers = known_affected()
            answers[("GIT", CURL[1], pinned_tags()["libcurl"])] = [record]

            # WHEN the check runs. THEN it refuses with exit 2, naming the malformed record, and
            # does not crash.
            status, _, err = workspace.run(FakeOsv(answers))
            self.assertEqual(status, 2, (path, err))
            self.assertIn("malformed record", err, path)

    def test_a_vulns_value_that_is_not_a_list_is_refused(self) -> None:
        # GIVEN OSV answering with a vulns value that is present but not a list, falsey ones included.
        for value in (0, False, "", {}, None, "CVE-1"):
            workspace = Workspace(self)

            # WHEN the check runs. THEN it refuses rather than reading the answer as no advisories.
            status, _, err = workspace.run(lambda _body, value=value: {"vulns": value})
            self.assertEqual(status, 2, value)
            self.assertIn("malformed vulns list", err, value)

    def test_a_shipped_wrap_without_an_advisory_source_is_refused(self) -> None:
        # GIVEN a new wrap that generate_sbom.py neither ships nor lists as test-only.
        workspace = Workspace(self)
        shutil.copy(workspace.subprojects / "yyjson.wrap", workspace.subprojects / "zlib.wrap")

        # WHEN the check runs. THEN it refuses, naming the wrap.
        status, _, err = workspace.run(FakeOsv(known_affected()))
        self.assertEqual(status, 2)
        self.assertIn("zlib.wrap", err)

    def test_a_wrap_whose_source_names_another_release_is_refused(self) -> None:
        # GIVEN wraps whose version, as generate_sbom.py reads it, is not the release their source
        # names: SQLite's wrapdb_version moved without its archive, curl's archive moved without its
        # release tag, and yyjson's directory (its version, having no wrapdb_version) moved without
        # its archive.
        pin = pinned_version("sqlite3.wrap")
        moved = next_minor(pin)
        sqlite = ("sqlite3.wrap", f"wrapdb_version = {pin}-", f"wrapdb_version = {moved}-",
                  rf"read as {re.escape(moved)}, but its directory \(sqlite-amalgamation-\d{{7}}\) names {re.escape(pin)}")
        pin = pinned_version("curl.wrap")
        moved = next_minor(pin)
        curl = ("curl.wrap", f"/curl-{pin}.tar", f"/curl-{moved}.tar", f"names {re.escape(moved)}")
        pin = pinned_version("yyjson.wrap")
        moved = next_minor(pin)
        yyjson = ("yyjson.wrap", f"directory = yyjson-{pin}", f"directory = yyjson-{moved}",
                  f"read as {re.escape(moved)}, but its source_url")
        for wrap, old, new, named in (sqlite, curl, yyjson):
            workspace = Workspace(self)
            path = workspace.subprojects / wrap
            text = path.read_text(encoding="utf-8")
            self.assertIn(old, text, wrap)
            path.write_text(text.replace(old, new, 1), encoding="utf-8")
            fetch = FakeOsv(known_affected())

            # WHEN the check runs.
            status, _, err = workspace.run(fetch)

            # THEN it refuses before asking OSV anything, naming the wrap and the release its source names.
            with self.subTest(wrap=wrap):
                self.assertEqual(status, 2, err)
                self.assertIn(f"subprojects/{wrap}", err)
                self.assertRegex(err, named)
                self.assertEqual(fetch.queries, [])

    def test_a_wrap_whose_source_has_no_release_in_the_expected_form_is_refused(self) -> None:
        # GIVEN a SQLite wrap with no directory, and one whose archive number is not seven digits.
        for old, new in ((r"^directory = sqlite-amalgamation-\d{7}\n", ""),
                         (r"^(source_filename = sqlite-amalgamation-\d{6})\d\.zip", r"\1.zip")):
            workspace = Workspace(self)
            path = workspace.subprojects / "sqlite3.wrap"
            text, replaced = re.subn(old, new, path.read_text(encoding="utf-8"), flags=re.MULTILINE)
            self.assertEqual(replaced, 1, old)
            path.write_text(text, encoding="utf-8")

            # WHEN the check runs. THEN it refuses rather than guess the release.
            status, _, err = workspace.run(FakeOsv(known_affected()))
            with self.subTest(new=new):
                self.assertEqual(status, 2, err)
                self.assertIn("in the form expected", err)

    def test_the_pinned_wraps_name_one_release_each(self) -> None:
        # GIVEN this checkout's shipped wraps.
        sbom = advisories.load_generate_sbom()

        # WHEN each is compared with the names its source gives the release.
        # THEN they agree, and SQLite's archive number reads as its dotted version.
        for mapping in sbom.COMPONENTS.values():
            if mapping.wrap:
                version = sbom.read_wrap(mapping.wrap)[0]
                problems = advisories.wrap_source_problems(sbom.SUBPROJECTS / mapping.wrap,
                                                           advisories.UPSTREAMS[mapping.name], version)
                self.assertEqual(problems, [], mapping.wrap)
        self.assertEqual(advisories.sqlite_release("3540100"), "3.54.1")
        self.assertEqual(advisories.sqlite_release("3071701"), "3.7.17.1")
        self.assertIsNone(advisories.sqlite_release("354010"))

    def test_every_shipped_wrap_has_an_advisory_source(self) -> None:
        # GIVEN generate_sbom.py's shipped wraps.
        sbom = advisories.load_generate_sbom()
        shipped = {mapping.name for mapping in sbom.COMPONENTS.values() if mapping.wrap}

        # WHEN they are compared with the check's sources. THEN each has one, and none is extra.
        self.assertEqual(shipped, set(advisories.UPSTREAMS))


class AlpineCheckTests(unittest.TestCase):
    INSTALLED = (
        "C:Q1abc=\nP:openssl-libs-static\nV:3.5.4-r0\nA:x86_64\no:openssl\n\n"
        "P:libcrypto3\nV:3.5.4-r0\no:openssl\n\n"
        "P:libsodium-static\nV:1.0.20-r1\no:libsodium\n\n"
        "P:musl-dev\nV:1.2.5-r10\no:musl\n"
    )

    def setUp(self) -> None:
        self.workspace = Workspace(self)
        self.db = self.workspace.root / "installed"
        self.db.write_text(self.INSTALLED, encoding="utf-8")
        self.release = self.workspace.root / "alpine-release"
        self.release.write_text("3.23.2\n", encoding="utf-8")
        self.answers = known_affected()
        self.answers[("Alpine:v3.23", "openssl", None)] = [vuln("ALPINE-CVE-2018-0734")]

    def run_alpine(self, *packages: str) -> tuple[int, str, str, FakeOsv]:
        fetch = FakeOsv(self.answers)
        args = [item for package in packages for item in ("--apk-package", package)]
        status, out, err = self.workspace.run(fetch, *args, apk_db=self.db, alpine_release=self.release)
        return status, out, err, fetch

    def test_installed_packages_are_queried_by_origin_in_their_release(self) -> None:
        # GIVEN the static build's libraries installed in an Alpine 3.23 container.
        # WHEN the check runs for them.
        status, out, err, fetch = self.run_alpine("openssl-libs-static", "libsodium-static", "musl-dev")

        # THEN it passes and asked OSV for each origin at its installed version in Alpine:v3.23.
        self.assertEqual(status, 0, out + err)
        for origin, version in (("openssl", "3.5.4-r0"), ("libsodium", "1.0.20-r1"), ("musl", "1.2.5-r10")):
            self.assertIn({"package": {"name": origin, "ecosystem": "Alpine:v3.23"}, "version": version}, fetch.queries)

    def test_a_fixed_high_advisory_in_a_linked_library_fails(self) -> None:
        # GIVEN Alpine has fixed a CVSS 7.5 OpenSSL advisory in a later release than the one installed.
        self.answers[("Alpine:v3.23", "openssl", "3.5.4-r0")] = [vuln(
            "ALPINE-CVE-2099-1", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            ecosystem="Alpine:v3.23", package="openssl")]

        # WHEN the check runs. THEN it fails.
        status, out, _, _ = self.run_alpine("openssl-libs-static")
        self.assertEqual(status, 1)
        self.assertIn("FAIL | openssl (Alpine:v3.23) 3.5.4-r0 | ALPINE-CVE-2099-1", out)

    def test_a_last_affected_bound_without_a_fixed_version_fails_the_check(self) -> None:
        # GIVEN a CVSS 7.5 OpenSSL advisory whose range ends at the installed release with last_affected
        # and names no fixed release: OSV's schema makes last_affected the affected ceiling at publication
        # when no fixed version is known, so it does not show that an unaffected package exists.
        record = vuln("ALPINE-CVE-2099-3", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", fixed=False,
                      ecosystem="Alpine:v3.23", package="openssl")
        record["affected"][0]["ranges"][0]["events"].append({"last_affected": "3.5.4-r0"})
        self.answers[("Alpine:v3.23", "openssl", "3.5.4-r0")] = [record]

        # WHEN the check runs.
        status, out, err, _ = self.run_alpine("openssl-libs-static")

        # THEN it fails closed, though an advisory with no range bound at all is only reported, because
        # the check cannot tell whether a later package exists (ADR-0883 rule 5). The message does not
        # claim a fixed release to move to.
        self.assertEqual(status, 1, out)
        self.assertIn("FAIL | openssl (Alpine:v3.23) 3.5.4-r0 | ALPINE-CVE-2099-3", out)
        self.assertIn("1 advisories at CVSS 7.0 or above have no fixed release yet", err)
        self.assertNotIn("have a fixed release", err)

    def test_a_finite_limit_bound_fails_like_last_affected_and_an_infinite_one_does_not(self) -> None:
        # GIVEN CVSS 7.5 OpenSSL advisories whose range ends in a limit event and names no fixed release:
        # one at a version (an upper bound, like last_affected), one at OSV's infinity "*" (no bound).
        high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
        for limit, expected in (("3.6.0-r0", 1), ("*", 0)):
            record = vuln("ALPINE-CVE-2099-5", cvss3=high, fixed=False, ecosystem="Alpine:v3.23", package="openssl")
            record["affected"][0]["ranges"][0]["events"].append({"limit": limit})
            self.answers[("Alpine:v3.23", "openssl", "3.5.4-r0")] = [record]

            # WHEN the check runs.
            status, out, err, _ = self.run_alpine("openssl-libs-static")

            # THEN the finite bound fails closed with no fixed release named, and the infinite one is
            # reported as having no fix, as an advisory with no bound is (ADR-0883 rule 5).
            self.assertEqual(status, expected, (limit, out + err))
            if expected:
                self.assertIn("FAIL | openssl (Alpine:v3.23) 3.5.4-r0 | ALPINE-CVE-2099-5", out)
                self.assertNotIn("have a fixed release", err)
            else:
                self.assertIn("noted: no fix released yet | openssl (Alpine:v3.23)", out)

    def test_a_record_that_cannot_say_whether_alpine_has_a_fix_is_refused(self) -> None:
        # GIVEN CVSS 9.8 OpenSSL records with no affected entry, with an affected entry for another
        # package, or with an affected entry for openssl that has no ranges: none says whether Alpine
        # has a fix, and a system package fails only when it has one.
        high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        no_affected = vuln("ALPINE-CVE-2099-4", cvss3=high, ecosystem="Alpine:v3.23", package="openssl")
        del no_affected["affected"]
        other_package = vuln("ALPINE-CVE-2099-4", cvss3=high, ecosystem="Alpine:v3.23", package="libressl")
        no_ranges = vuln("ALPINE-CVE-2099-4", cvss3=high, ecosystem="Alpine:v3.23", package="openssl")
        del no_ranges["affected"][0]["ranges"]
        for record in (no_affected, other_package, no_ranges):
            self.answers[("Alpine:v3.23", "openssl", "3.5.4-r0")] = [record]

            # WHEN the check runs. THEN it refuses with exit 2 rather than reading it as unfixed and passing.
            status, _, err, _ = self.run_alpine("openssl-libs-static")
            self.assertEqual(status, 2, (record, err))
            self.assertIn("cannot say whether a fix exists", err)

    def test_an_unfixed_distribution_advisory_is_reported_not_failed(self) -> None:
        # GIVEN a CVSS 9.8 advisory against the installed libsodium with no fix in Alpine yet.
        self.answers[("Alpine:v3.23", "libsodium", "1.0.20-r1")] = [vuln(
            "ALPINE-CVE-2099-2", cvss3="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", fixed=False,
            ecosystem="Alpine:v3.23", package="libsodium")]

        # WHEN the check runs. THEN it passes but reports the advisory as having no fix.
        status, out, _, _ = self.run_alpine("libsodium-static")
        self.assertEqual(status, 0)
        self.assertIn("noted: no fix released yet | libsodium (Alpine:v3.23)", out)

    def test_an_ecosystem_osv_does_not_know_is_refused(self) -> None:
        # GIVEN OSV knows no OpenSSL advisory in the container's Alpine release (an unknown ecosystem name).
        del self.answers[("Alpine:v3.23", "openssl", None)]

        # WHEN the check runs. THEN it refuses rather than read silence as safety.
        status, _, err, _ = self.run_alpine("musl-dev")
        self.assertEqual(status, 2)
        self.assertIn("Alpine:v3.23", err)

    def test_a_package_that_is_not_installed_is_refused(self) -> None:
        # GIVEN a package name the container does not have.
        # WHEN the check runs. THEN it refuses, naming it.
        status, _, err, _ = self.run_alpine("libpq-dev")
        self.assertEqual(status, 2)
        self.assertIn("libpq-dev", err)

    def test_alpine_releases_map_to_osv_ecosystems(self) -> None:
        # GIVEN /etc/alpine-release lines. WHEN mapped. THEN each names its branch; nonsense is refused.
        self.assertEqual(advisories.alpine_ecosystem("3.23.2\n"), "Alpine:v3.23")
        self.assertEqual(advisories.alpine_ecosystem("3.24.0_alpha20261201"), "Alpine:v3.24")
        with self.assertRaises(advisories.Refused):
            advisories.alpine_ecosystem("edge")


class SummaryTests(unittest.TestCase):
    def test_the_summary_names_each_component_and_failure(self) -> None:
        # GIVEN a failing run asked for a Markdown summary.
        workspace = Workspace(self)
        workspace.pin_curl("8.3.0")
        summary = workspace.root / "summary.md"

        # WHEN the check runs.
        status, _, _ = workspace.run(FakeOsv(known_affected()), "--summary", str(summary))

        # THEN the summary says it failed and lists the components and the failing advisory.
        text = summary.read_text(encoding="utf-8")
        self.assertEqual(status, 1)
        self.assertIn("## Dependency advisory check FAILED", text)
        self.assertIn("| sqlite |", text)
        self.assertIn("| FAIL | libcurl 8.3.0 | CVE-2023-38545 | 9.8 |", text)


if __name__ == "__main__":
    unittest.main()
