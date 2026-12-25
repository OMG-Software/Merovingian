#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail when a shipped third-party library has a known vulnerability of CVSS 7.0 or above.

CASA 6.1.1 (ASVS 4.0.3 14.2.1); the source, threshold and exception rules are ADR-0883.

What is checked:

- Every Meson wrap that a shipped binary builds from, at its pinned upstream release.
  The wraps and their versions come from generate_sbom.py, so the SBOM and this check
  name the same components. Each is looked up in OSV's GIT ecosystem by its upstream
  repository and release tag. Test-only wraps (generate_sbom.UNSHIPPED_WRAPS) are skipped.
- With --apk-package, the Alpine packages a static build links, at the versions
  installed where this runs. Each is looked up in OSV's Alpine:vX.Y ecosystem by its
  origin (source) package.

The advisory source is the OSV API, https://api.osv.dev/v1/query.

How an advisory is scored: a CVSS v3.0 or v3.1 base vector is scored here; a
qualitative rating (Critical, High, Moderate, Low) counts as the lowest score of its
CVSS band; the highest of these wins. Records of one flaw for the same component that
share an ID or alias (curl's own record and NVD's copy of it) are one advisory, at the
highest score any of them carries. An advisory that none of its records scores (a CVSS
v4 or v2 vector only, or no severity) counts as 7.0 or above: the check fails closed.

What fails (exit 1):

- an advisory at 7.0 or above against a wrap's pinned release, fixed upstream or not;
- an advisory at 7.0 or above against a system package that its distribution has
  fixed in a later version, or whose affected range ends at a last_affected version
  (no fixed release is known, so the check cannot tell whether one exists, and fails
  closed); an advisory with no range bound at all is reported, not failed: CASA
  allows it, and the package cannot be moved to a fix that does not exist;
- an exception whose review date has passed, whether or not it still matches an advisory.

An advisory is excepted only by an entry in the exception list
(.github/dependency-advisory-exceptions.json) that names it and the component, gives
the reason, the date it was recorded (not later than the day of the run) and a review
date at most 180 days later. An expired entry never excepts anything.

Refused (exit 2), so that the check cannot pass without having looked: unreadable or
unmapped inputs, a wrap whose directory, source URL or source file names a release other
than the version it is read as, a malformed exception list (a recorded date in the future included), a network or API failure, or OSV no
longer indexing a source (a version known to be affected returns no advisory).

Not proven: that OSV knows the pinned release's tag. The known-affected query proves the
repository spelling and tag form, but OSV answers a tag that no record lists (a release
newer than every advisory's ranges) with nothing, as it answers a clean release.

Usage: check_dependency_advisories.py [--apk-package NAME ...] [--summary FILE]

The exception list is always the repository's own: there is no option to read another.
"""

from __future__ import annotations

import argparse
import configparser
import http.client
import importlib.util
import json
import math
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
GENERATE_SBOM = REPO_ROOT / "scripts" / "generate_sbom.py"
DEFAULT_EXCEPTIONS = REPO_ROOT / ".github" / "dependency-advisory-exceptions.json"
APK_INSTALLED_DB = Path("/lib/apk/db/installed")
ALPINE_RELEASE = Path("/etc/alpine-release")

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
USER_AGENT = "merovingian-dependency-advisory-check"
THRESHOLD = 7.0
MAX_EXCEPTION_DAYS = 180
MAX_PAGES = 50
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
ATTEMPTS = 3
TIMEOUT_SECONDS = 60

# An Alpine package with advisories in every release, queried without a version to
# prove that OSV knows the ecosystem name: an unknown name would return nothing.
ALPINE_CANARY_PACKAGE = "openssl"

# Qualitative ratings, at the lowest CVSS v3 score of their band. "Important" is Red
# Hat's name for High. A rating not listed here is ignored.
QUALITATIVE_SCORES = {
    "critical": 9.0,
    "high": 7.0,
    "important": 7.0,
    "moderate": 4.0,
    "medium": 4.0,
    "low": 0.1,
    "negligible": 0.0,
    "none": 0.0,
}


class Refused(Exception):
    """The check cannot speak for every component, so it refuses rather than pass."""


@dataclass(frozen=True)
class Upstream:
    """Where OSV indexes one vendored component.

    repositories: every spelling of the upstream URL that OSV records use for it.
    tag_template and separator turn a wrap version (8.23.0) into a release tag
    (curl-8_23_0). known_affected is a release with advisories under every spelling,
    queried to prove the spelling and tag form still match OSV's records. It does not
    prove that OSV knows the pinned release's tag: OSV answers a tag that no record
    lists with nothing, as it answers a clean release.

    source_names maps each [wrap-file] key that names the release (directory,
    source_url, source_filename) to a regular expression whose group 1 is that name;
    decode turns it into a version. Every key must be present, match, and decode to
    the version the wrap is read as, so the tag queried is the release the hashed
    archive holds (see wrap_source_problems).
    """

    repositories: tuple[str, ...]
    tag_template: str
    separator: str
    known_affected: str
    source_names: tuple[tuple[str, str], ...]
    decode: Callable[[str], str | None] = lambda name: name

    def tag(self, version: str) -> str:
        return self.tag_template.format(version=version.replace(".", self.separator))


def sqlite_release(number: str) -> str | None:
    """SQLite's archive number (XYYZZWW: 3540100) as its version (3.54.1); a non-zero WW is a fourth
    part (3.7.17.1). None for a number that is not seven digits."""
    if not re.fullmatch(r"[0-9]{7}", number):
        return None
    parts = [int(number[0]), int(number[1:3]), int(number[3:5]), int(number[5:7])]
    if parts[3] == 0:
        parts.pop()
    return ".".join(str(part) for part in parts)


# Keyed by generate_sbom.py's component name. A shipped wrap with no entry here
# stops the check, so a new vendored dependency cannot go unchecked.
_DOTTED = r"([0-9]+(?:\.[0-9]+)+)"
UPSTREAMS: dict[str, Upstream] = {
    "libcurl": Upstream(
        ("https://github.com/curl/curl.git", "https://github.com/curl/curl"), "curl-{version}", "_", "8.3.0",
        (("directory", rf"curl-{_DOTTED}"),
         # The release tag, then the archive name, in the download URL.
         ("source_url", r"https://github\.com/curl/curl/releases/download/curl-([0-9]+(?:_[0-9]+)+)/curl-[^/]+"),
         ("source_url", rf"https://github\.com/curl/curl/releases/download/[^/]+/curl-{_DOTTED}\.tar\.xz"),
         ("source_filename", rf"curl-{_DOTTED}\.tar\.xz")),
        lambda name: name.replace("_", "."),
    ),
    "sqlite": Upstream(
        ("https://github.com/sqlite/sqlite",), "version-{version}", ".", "3.44.0",
        (("directory", r"sqlite-amalgamation-([0-9]+)"),
         ("source_url", r"https://www\.sqlite\.org/[0-9]{4}/sqlite-amalgamation-([0-9]+)\.zip"),
         ("source_filename", r"sqlite-amalgamation-([0-9]+)\.zip")),
        sqlite_release,
    ),
    "yyjson": Upstream(
        ("https://github.com/ibireme/yyjson",), "{version}", ".", "0.8.0",
        (("directory", rf"yyjson-{_DOTTED}"),
         ("source_url", rf"https://github\.com/ibireme/yyjson/archive/refs/tags/{_DOTTED}\.tar\.gz"),
         ("source_filename", rf"yyjson-{_DOTTED}\.tar\.gz")),
    ),
}


@dataclass(frozen=True)
class Target:
    """One OSV query: a component at a version, under one package name."""

    component: str
    version: str
    ecosystem: str
    package: str
    query_version: str
    fixed_only: bool


@dataclass(frozen=True)
class AdvisoryException:
    advisory: str
    component: str
    reason: str
    recorded: date
    review_by: date


@dataclass
class Finding:
    component: str
    version: str
    advisory: str
    aliases: tuple[str, ...]
    score: float | None
    fixed: bool
    summary: str
    blocking: bool
    excepted_by: AdvisoryException | None = None
    # The only range bound is last_affected: no fixed release is known (see fix_state).
    bounded: bool = False

    @property
    def names(self) -> set[str]:
        return {self.advisory, *self.aliases}


@dataclass
class Report:
    checked: list[tuple[str, str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    expired: list[AdvisoryException] = field(default_factory=list)
    unused: list[AdvisoryException] = field(default_factory=list)

    @property
    def failures(self) -> list[Finding]:
        return [finding for finding in self.findings if finding.blocking and finding.excepted_by is None]

    @property
    def passed(self) -> bool:
        return not self.failures and not self.expired


Fetch = Callable[[dict], dict]


# --- CVSS ----------------------------------------------------------------------------

_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_CVSS3_PREFIX = re.compile(r"^CVSS:3\.[01]/")


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: the smallest one-decimal number not below value."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """The base score of a CVSS v3.0 or v3.1 vector, or None if it is not one."""
    if not _CVSS3_PREFIX.match(vector):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        key, separator, value = part.partition(":")
        if not separator or key in metrics:
            return None
        metrics[key] = value
    try:
        scope = metrics["S"]
        weights = {key: _CVSS3_WEIGHTS[key][metrics[key]] for key in _CVSS3_WEIGHTS}
        privileges = _CVSS3_PRIVILEGES[scope][metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


def _qualitative(value: object) -> float | None:
    if isinstance(value, str):
        return QUALITATIVE_SCORES.get(value.strip().lower())
    return None


def advisory_score(vuln: dict) -> float | None:
    """The advisory's highest CVSS v3 or qualitative score; None when it has neither."""
    scores: list[float] = []
    severities = list(vuln.get("severity") or [])
    specifics = [vuln.get("database_specific")]
    for affected in vuln.get("affected") or []:
        if isinstance(affected, dict):
            severities.extend(affected.get("severity") or [])
            specifics.extend((affected.get("database_specific"), affected.get("ecosystem_specific")))
    for severity in severities:
        if not isinstance(severity, dict):
            continue
        score = severity.get("score")
        if not isinstance(score, str):
            continue
        if severity.get("type") == "CVSS_V3":
            computed = cvss3_base_score(score)
            if computed is not None:
                scores.append(computed)
        elif severity.get("type") == "Ubuntu":
            rated = _qualitative(score)
            if rated is not None:
                scores.append(rated)
    for specific in specifics:
        if isinstance(specific, dict):
            rated = _qualitative(specific.get("severity"))
            if rated is not None:
                scores.append(rated)
    return max(scores) if scores else None


# --- OSV -----------------------------------------------------------------------------


def osv_post(body: dict) -> dict:
    """POST one query to the OSV API and return its JSON answer, retrying transient failures."""
    data = json.dumps(body).encode("utf-8")
    last_error = "no attempt made"
    for attempt in range(1, ATTEMPTS + 1):
        request = urllib.request.Request(
            OSV_QUERY_URL,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                payload = response.read(MAX_RESPONSE_BYTES + 1)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise Refused(f"OSV answered with more than {MAX_RESPONSE_BYTES} bytes")
            answer = json.loads(payload)
            if not isinstance(answer, dict):
                raise Refused("OSV answered with something other than a JSON object")
            return answer
        except urllib.error.HTTPError as error:
            last_error = f"HTTP {error.code}"
            if error.code != 429 and error.code < 500:
                raise Refused(f"OSV refused the query {json.dumps(body)}: HTTP {error.code}") from error
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as error:
            # An answer cut short (IncompleteRead) or a malformed status line is transient, like a lost connection.
            last_error = str(error) or type(error).__name__
        except ValueError as error:
            # Invalid JSON, and bytes that are not UTF-8 (UnicodeDecodeError), are refused: never a traceback.
            raise Refused(f"OSV answered with invalid JSON: {error}") from error
        if attempt < ATTEMPTS:
            time.sleep(2 * attempt)
    raise Refused(f"cannot reach the OSV API after {ATTEMPTS} attempts: {last_error}")


OSV_EVENT_KEYS = frozenset({"introduced", "fixed", "last_affected", "limit"})


def _list_of(value: object, kind: type) -> bool:
    """True when value is absent (None) or a list whose every item is a kind."""
    return value is None or (isinstance(value, list) and all(isinstance(item, kind) for item in value))


def record_shape_error(vuln: dict) -> str | None:
    """What is malformed in an OSV record's fields this script reads, or None. A malformed field is
    refused rather than skipped: skipping a range could hide a fix, and skipping an alias list could
    keep a record from the score of its copy."""
    if not isinstance(vuln.get("id"), str) or not vuln["id"]:
        return "an id that is not a non-empty string"
    for key in ("aliases", "upstream"):
        if not _list_of(vuln.get(key), str):
            return f"{key} that is not a list of strings"
    if not _list_of(vuln.get("severity"), dict):
        return "severity that is not a list of objects"
    if not _list_of(vuln.get("affected"), dict):
        return "affected that is not a list of objects"
    for affected in vuln.get("affected") or []:
        if not (affected.get("package") is None or isinstance(affected["package"], dict)):
            return "an affected package that is not an object"
        if not _list_of(affected.get("severity"), dict):
            return "an affected severity that is not a list of objects"
        if not _list_of(affected.get("ranges"), dict):
            return "affected ranges that are not a list of objects"
        for affected_range in affected.get("ranges") or []:
            if not _list_of(affected_range.get("events"), dict):
                return "range events that are not a list of objects"
            for event in affected_range.get("events") or []:
                # OSV's schema allows exactly one of these keys per event; an unknown one would be
                # ignored, which could read a fixed advisory as unfixed.
                if len(event) != 1 or not set(event) <= OSV_EVENT_KEYS:
                    return "a range event that is not exactly one of introduced, fixed, last_affected or limit"
                if not all(isinstance(value, str) for value in event.values()):
                    return "a range event whose version is not a string"
    return None


def query(fetch: Fetch, body: dict, first_page_only: bool = False) -> list[dict]:
    """Every advisory OSV returns for one query, following its page tokens."""
    vulns: list[dict] = []
    page_token = None
    for _ in range(MAX_PAGES):
        request = dict(body)
        if page_token:
            request["page_token"] = page_token
        answer = fetch(request)
        # OSV omits vulns when there are none; any other non-list value is refused, not read as none.
        page = answer.get("vulns", [])
        if not isinstance(page, list) or not all(isinstance(vuln, dict) for vuln in page):
            raise Refused(f"OSV answered {json.dumps(body)} with a malformed vulns list")
        for vuln in page:
            problem = record_shape_error(vuln)
            if problem is not None:
                raise Refused(f"OSV answered {json.dumps(body)} with a malformed record ({problem}): "
                              f"{json.dumps(vuln)[:200]}")
        vulns.extend(page)
        page_token = answer.get("next_page_token")
        if not page_token or (first_page_only and vulns):
            return vulns
    raise Refused(f"OSV kept paging past {MAX_PAGES} pages for {json.dumps(body)}")


def target_body(target: Target) -> dict:
    return {"package": {"name": target.package, "ecosystem": target.ecosystem}, "version": target.query_version}


def fix_state(vuln: dict, target: Target) -> str:
    """What the advisory's ranges say about a fix for the target's package: "fixed" when a range has a
    fixed event; "bounded" when ranges end only in last_affected, which OSV's schema defines as the
    affected ceiling at publication when no fixed version is known, so it does not show that an
    unaffected release exists, or in a finite limit, an upper bound that names no fixed release
    either; "none" otherwise (a limit of "*" is OSV's infinity, no bound).

    A system package with a "bounded" advisory fails as a "fixed" one does: the check cannot tell
    whether a later package exists, so it fails closed (ADR-0883). A system package fails only when
    this says something, so a record that gives no range events for the queried package is refused,
    never read as "none". A wrap fails either way, so for a wrap such a record is read as "none"."""
    events = [
        event
        for affected in vuln.get("affected") or []
        if target.ecosystem == "GIT"
        or ((affected.get("package") or {}).get("ecosystem") == target.ecosystem
            and (affected.get("package") or {}).get("name") == target.package)
        for affected_range in affected.get("ranges") or []
        for event in affected_range.get("events") or []
    ]
    if not events and target.fixed_only:
        raise Refused(f"OSV's record {vuln['id']} gives no affected range for {target.package} in "
                      f"{target.ecosystem}, so it cannot say whether a fix exists")
    if any("fixed" in event for event in events):
        return "fixed"
    # A finite limit bounds the range without naming a fixed release, as last_affected does; a limit
    # holding "*" is OSV's infinity, the same as no bound.
    if any("last_affected" in event or "*" not in event.get("limit", "*") for event in events):
        return "bounded"
    return "none"


# --- Inventory -----------------------------------------------------------------------


def load_generate_sbom():
    if "generate_sbom" in sys.modules:
        return sys.modules["generate_sbom"]
    spec = importlib.util.spec_from_file_location("generate_sbom", GENERATE_SBOM)
    if spec is None or spec.loader is None:
        raise Refused(f"cannot load {GENERATE_SBOM}")
    module = importlib.util.module_from_spec(spec)
    # Its dataclasses look their module up in sys.modules while they are defined.
    sys.modules["generate_sbom"] = module
    spec.loader.exec_module(module)
    return module


def wrap_source_problems(path: Path, upstream: Upstream, version: str) -> list[str]:
    """Each way the wrap's source names a release other than `version`: generate_sbom.read_wrap
    takes a wrapdb version (sqlite3's 3.54.1-1) before the directory, so the version could
    otherwise disagree with the archive the wrap's hash pins, and the check would query the
    wrong tag. A key that is missing, or that does not have the form the component's
    source_names expects, is a problem too: the check refuses rather than guess."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(path, encoding="utf-8")
    wrap = parser["wrap-file"] if parser.has_section("wrap-file") else {}
    problems: list[str] = []
    for key, pattern in upstream.source_names:
        value = wrap.get(key, "")
        match = re.fullmatch(pattern, value)
        named = upstream.decode(match.group(1)) if match else None
        if named is None:
            problems.append(f"its {key} ({value or 'missing'}) does not name a release in the form expected")
        elif named != version:
            problems.append(f"its {key} ({value}) names {named}")
    return problems


def wrap_targets(subprojects: Path | None = None) -> tuple[list[Target], list[Target]]:
    """The queries for every shipped wrap, and the known-affected queries that prove them."""
    sbom = load_generate_sbom()
    directory = sbom.SUBPROJECTS if subprojects is None else subprojects
    shipped = {mapping.wrap: mapping.name for mapping in sbom.COMPONENTS.values() if mapping.wrap}
    for path in sorted(directory.glob("*.wrap")):
        if path.name not in shipped and path.name not in sbom.UNSHIPPED_WRAPS:
            raise Refused(f"subprojects/{path.name} is neither a shipped nor a test-only wrap in generate_sbom.py")
    targets: list[Target] = []
    canaries: list[Target] = []
    for wrap, component in sorted(shipped.items()):
        upstream = UPSTREAMS.get(component)
        if upstream is None:
            raise Refused(f"the shipped wrap {wrap} ({component}) has no advisory source in {Path(__file__).name}")
        try:
            version, _, _ = sbom.read_wrap(wrap, directory)
        except sbom.Refused as error:
            raise Refused(str(error)) from error
        problems = wrap_source_problems(directory / wrap, upstream, version)
        if problems:
            raise Refused(f"subprojects/{wrap} is read as {version}, but " + "; ".join(problems) +
                          ": the check would query a release the wrap does not build")
        for repository in upstream.repositories:
            targets.append(Target(component, version, "GIT", repository, upstream.tag(version), fixed_only=False))
            canaries.append(
                Target(
                    component,
                    upstream.known_affected,
                    "GIT",
                    repository,
                    upstream.tag(upstream.known_affected),
                    fixed_only=False,
                )
            )
    return targets, canaries


def alpine_ecosystem(release: str) -> str:
    """The OSV ecosystem of an /etc/alpine-release line (3.23.2 -> Alpine:v3.23)."""
    match = re.fullmatch(r"\s*(\d+)\.(\d+)(?:\.\d+)?(?:_\w+)?\s*", release)
    if match is None:
        raise Refused(f"cannot read an Alpine release from {release.strip()!r}")
    return f"Alpine:v{match.group(1)}.{match.group(2)}"


def read_apk_installed(text: str) -> dict[str, tuple[str, str]]:
    """Each installed package's version and origin, from apk's installed database."""
    installed: dict[str, tuple[str, str]] = {}
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            key, separator, value = line.partition(":")
            if separator and len(key) == 1 and key not in fields:
                fields[key] = value.strip()
        name = fields.get("P")
        if not name:
            continue
        version = fields.get("V")
        if not version:
            raise Refused(f"the apk database gives no version for {name}")
        installed[name] = (version, fields.get("o") or name)
    return installed


def apk_targets(packages: Iterable[str], installed_db: Path, release_file: Path) -> tuple[list[Target], list[dict]]:
    """The queries for the named installed Alpine packages, by origin, and the ecosystem canary."""
    try:
        ecosystem = alpine_ecosystem(release_file.read_text(encoding="utf-8"))
        installed = read_apk_installed(installed_db.read_text(encoding="utf-8"))
    except OSError as error:
        raise Refused(f"cannot read the Alpine package database: {error}") from error
    origins: dict[str, str] = {}
    for package in packages:
        if package not in installed:
            raise Refused(f"the Alpine package {package} is not installed")
        version, origin = installed[package]
        if origins.setdefault(origin, version) != version:
            raise Refused(f"the Alpine origin {origin} is installed at two versions")
    targets = [
        Target(f"{origin} ({ecosystem})", version, ecosystem, origin, version, fixed_only=True)
        for origin, version in sorted(origins.items())
    ]
    canary = {"package": {"name": ALPINE_CANARY_PACKAGE, "ecosystem": ecosystem}}
    return targets, ([canary] if targets else [])


# --- Exceptions ----------------------------------------------------------------------

EXCEPTION_FIELDS = {"advisory", "component", "reason", "recorded", "review_by"}


def _parse_date(value: object, where: str) -> date:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise Refused(f"{where} is not a YYYY-MM-DD date")
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise Refused(f"{where} is not a date: {error}") from error


def load_exceptions(path: Path, today: date) -> list[AdvisoryException]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise Refused(f"cannot read the exception list {path}: {error}") from error
    if not isinstance(document, dict) or set(document) != {"exceptions"} or not isinstance(
        document["exceptions"], list
    ):
        raise Refused(f"{path} must be an object with one key, exceptions, holding a list")
    exceptions: list[AdvisoryException] = []
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(document["exceptions"]):
        where = f"{path.name} entry {index}"
        if not isinstance(entry, dict) or set(entry) != EXCEPTION_FIELDS:
            raise Refused(f"{where} must have exactly the keys {sorted(EXCEPTION_FIELDS)}")
        for key in ("advisory", "component", "reason"):
            if not isinstance(entry[key], str) or not entry[key].strip():
                raise Refused(f"{where} has an empty {key}")
        recorded = _parse_date(entry["recorded"], f"{where} recorded")
        review_by = _parse_date(entry["review_by"], f"{where} review_by")
        if review_by < recorded or review_by - recorded > timedelta(days=MAX_EXCEPTION_DAYS):
            raise Refused(f"{where} review_by must be on or after recorded and at most {MAX_EXCEPTION_DAYS} days later")
        if recorded > today:
            # A future recorded date would let an entry run up to 180 days past any review.
            raise Refused(f"{where} recorded {recorded.isoformat()} is after today, {today.isoformat()}")
        key = (entry["advisory"], entry["component"])
        if key in seen:
            raise Refused(f"{where} repeats the exception for {key[0]} in {key[1]}")
        seen.add(key)
        exceptions.append(
            AdvisoryException(entry["advisory"], entry["component"], entry["reason"].strip(), recorded, review_by)
        )
    return exceptions


# --- Check ---------------------------------------------------------------------------


def _summary_line(vuln: dict) -> str:
    text = vuln.get("summary") or vuln.get("details") or ""
    return " ".join(str(text).split())[:160]


def merge_records(records: list[Finding]) -> list[Finding]:
    """One finding per vulnerability and component: records that share an ID or alias (curl's own
    record and NVD's copy of it, say) are merged. The merged score is the highest any record
    carries, and it is unscored only when none carries one; it is fixed if any record says so."""
    groups: list[list[Finding]] = []
    for record in records:
        joined = [group for group in groups
                  if group[0].component == record.component and any(record.names & other.names for other in group)]
        merged = [record]
        for group in joined:
            merged.extend(group)
            groups.remove(group)
        groups.append(merged)
    findings: list[Finding] = []
    for group in groups:
        scores = [record.score for record in group if record.score is not None]
        scored = sorted((record for record in group if record.score is not None),
                        key=lambda record: (-(record.score or 0.0), record.advisory))
        primary = scored[0] if scored else sorted(group, key=lambda record: record.advisory)[0]
        names = set().union(*(record.names for record in group)) - {primary.advisory}
        findings.append(Finding(primary.component, primary.version, primary.advisory, tuple(sorted(names)),
                                max(scores) if scores else None, any(record.fixed for record in group),
                                primary.summary, blocking=False,
                                bounded=not any(record.fixed for record in group)
                                and any(record.bounded for record in group)))
    return findings


def check(
    fetch: Fetch,
    targets: list[Target],
    canaries: list[Target],
    ecosystem_canaries: list[dict],
    exceptions: list[AdvisoryException],
    today: date,
) -> Report:
    for canary in canaries:
        if not query(fetch, target_body(canary)):
            raise Refused(
                f"OSV returns no advisory for {canary.package} at {canary.query_version}, which is known to be "
                f"affected: it no longer indexes this source as {Path(__file__).name} expects"
            )
    for body in ecosystem_canaries:
        if not query(fetch, body, first_page_only=True):
            raise Refused(f"OSV returns no advisory for {json.dumps(body['package'])}: it does not know the ecosystem")

    report = Report()
    records: list[Finding] = []
    seen_versions: set[tuple[str, str]] = set()
    fixed_only: dict[str, bool] = {}
    for target in targets:
        fixed_only[target.component] = target.fixed_only
        if (target.component, target.version) not in seen_versions:
            seen_versions.add((target.component, target.version))
            report.checked.append((target.component, target.version, target.ecosystem))
        # Every record goes to merge_records, repeats included: the same ID returned for two
        # repository spellings merges there, keeping the highest score and any fix.
        for vuln in query(fetch, target_body(target)):
            # query() has refused any record whose alias lists are not lists of strings.
            aliases = tuple(alias for key in ("aliases", "upstream") for alias in vuln.get(key) or [])
            state = fix_state(vuln, target)
            records.append(
                Finding(target.component, target.version, str(vuln["id"]), aliases, advisory_score(vuln),
                        state == "fixed", _summary_line(vuln), blocking=False, bounded=state == "bounded")
            )
    found = merge_records(records)
    for finding in found:
        at_or_above = finding.score is None or finding.score >= THRESHOLD
        # A system package fails on a fixed advisory, and on a last_affected-bounded one because the
        # check cannot tell whether a later package exists (fail closed, ADR-0883 rule 5).
        finding.blocking = at_or_above and (finding.fixed or finding.bounded or not fixed_only[finding.component])

    # Every expired entry fails the run, whether or not OSV still returns its advisory, and none
    # excepts a finding. Of the live entries that name one finding (by its ID or an alias), the one
    # with the earliest review date applies, so a second entry cannot extend the first.
    report.expired = [exception for exception in exceptions if exception.review_by < today]
    live = [exception for exception in exceptions if exception.review_by >= today]
    used: set[AdvisoryException] = set()
    for finding in found:
        matching = [exception for exception in live
                    if exception.component == finding.component and exception.advisory in finding.names]
        if matching:
            finding.excepted_by = min(matching, key=lambda exception: (exception.review_by, exception.advisory))
            used.update(matching)
    report.unused = [exception for exception in live if exception not in used]
    report.findings = sorted(found, key=lambda finding: (finding.component, finding.advisory))
    return report


def _score_text(score: float | None) -> str:
    return "unscored (counted as 7.0 or above)" if score is None else f"{score:.1f}"


def _state(finding: Finding) -> str:
    if finding.excepted_by is not None:
        return f"EXCEPTED until {finding.excepted_by.review_by.isoformat()}: {finding.excepted_by.reason}"
    if finding.blocking:
        return "FAIL"
    if finding.score is None or finding.score >= THRESHOLD:
        return "noted: no fix released yet"
    return "below 7.0"


def describe(report: Report) -> list[str]:
    lines = [f"checked {component} {version} ({ecosystem})" for component, version, ecosystem in report.checked]
    for finding in report.findings:
        lines.append(
            f"{_state(finding)} | {finding.component} {finding.version} | {finding.advisory} | "
            f"score {_score_text(finding.score)} | {finding.summary}"
        )
    for exception in report.expired:
        lines.append(
            f"FAIL | exception for {exception.advisory} in {exception.component} passed its review date "
            f"{exception.review_by.isoformat()}"
        )
    for exception in report.unused:
        lines.append(f"warning | exception for {exception.advisory} in {exception.component} matches no advisory")
    return lines


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(report: Report) -> str:
    """The report as a Markdown section for a job summary."""
    out = [
        f"## Dependency advisory check {'passed' if report.passed else 'FAILED'}",
        "",
        "An advisory at CVSS 7.0 or above fails the check (ADR-0883).",
        "",
        "| Component | Version | Source |",
        "|---|---|---|",
    ]
    out += [f"| {_cell(c)} | {_cell(v)} | OSV {_cell(e)} |" for c, v, e in report.checked]
    if report.findings or report.expired:
        out += ["", "| State | Component | Advisory | Score |", "|---|---|---|---|"]
        for finding in report.findings:
            out.append(
                f"| {_cell(_state(finding))} | {_cell(finding.component)} {_cell(finding.version)} | "
                f"{_cell(finding.advisory)} | {_score_text(finding.score)} |"
            )
        for exception in report.expired:
            out.append(
                f"| FAIL: exception expired {exception.review_by.isoformat()} | {_cell(exception.component)} | "
                f"{_cell(exception.advisory)} | |"
            )
    return "\n".join(out) + "\n"


def main(
    argv: list[str],
    *,
    fetch: Fetch = osv_post,
    today: date | None = None,
    subprojects: Path | None = None,
    apk_db: Path = APK_INSTALLED_DB,
    alpine_release: Path = ALPINE_RELEASE,
    exceptions_file: Path = DEFAULT_EXCEPTIONS,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--apk-package",
        action="append",
        default=[],
        metavar="NAME",
        help="an installed Alpine package whose origin a static build links (repeatable)",
    )
    parser.add_argument("--summary", type=Path, default=None, help="append a Markdown summary to this file")
    args = parser.parse_args(argv)
    today = today or datetime.now(timezone.utc).date()

    try:
        exceptions = load_exceptions(exceptions_file, today)
        targets, canaries = wrap_targets(subprojects)
        system_targets, ecosystem_canaries = apk_targets(args.apk_package, apk_db, alpine_release) if args.apk_package else ([], [])
        report = check(fetch, targets + system_targets, canaries, ecosystem_canaries, exceptions, today)
    except Refused as error:
        print(f"check_dependency_advisories.py: refused: {error}", file=sys.stderr)
        return 2

    for line in describe(report):
        print(line)
    if args.summary is not None:
        with args.summary.open("a", encoding="utf-8") as summary:
            summary.write(markdown(report))
    if report.passed:
        print(f"no unexcepted advisory at CVSS {THRESHOLD} or above in {len(report.checked)} components")
        return 0
    fixed = [finding for finding in report.failures if finding.fixed]
    unfixed = [finding for finding in report.failures if not finding.fixed]
    if fixed:
        print(
            f"{len(fixed)} advisories at CVSS {THRESHOLD} or above have a fixed release: move the component "
            "to it, or record a dated exception (ADR-0883)",
            file=sys.stderr,
        )
    if unfixed:
        # A wrap's advisory fails with no fix; a system package's fails with no fix only when its range
        # is bounded by last_affected. Neither has a release to move to.
        print(
            f"{len(unfixed)} advisories at CVSS {THRESHOLD} or above have no fixed release yet: record a dated "
            "exception giving why the build is not exposed or until a fixed release is published, or replace "
            "the component (ADR-0883)",
            file=sys.stderr,
        )
    if report.expired:
        print(
            f"{len(report.expired)} exceptions past their review date: review each and renew it with a new "
            "reason and dates, or remove it (ADR-0883)",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
