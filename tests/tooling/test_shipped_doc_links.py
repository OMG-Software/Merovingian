#!/usr/bin/env python3
"""Every link in the docs a release archive or CI artifact ships resolves (ADR-0885).

The release tarball (scripts/stage-release-tarball.sh), the static Linux
fallback (scripts/build-static-linux.sh) and the four CI artifacts in
.github/workflows/ci.yml ship a few docs from the repository. A relative link
in one of them must open a file the archive holds; any other repository link
must be an absolute GitHub URL pinned to one full commit ID, never a branch or
a tag that can move.

The links are read here with a reader of the test's own, not the stager's, so a
fault in the stager's reader cannot hide itself.
"""
from __future__ import annotations

import importlib.util
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from urllib.parse import unquote

from workflow_steps import job_steps, key_problems, read_workflow


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
STAGER = SCRIPTS / "stage_release_docs.py"
TARBALL_SCRIPT = SCRIPTS / "stage-release-tarball.sh"
STATIC_SCRIPT = SCRIPTS / "build-static-linux.sh"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SH = shutil.which("sh")

REPO_URL = "https://github.com/OMG-Software/Merovingian"
SHIPPED_DOCS = (
    "LICENSE",
    "README.md",
    "docs/user-manual.md",
    "docs/release-process.md",
    "docs/security-review-checklist.md",
)
CI_JOBS = (
    "ubuntu-build-and-test",
    "freebsd-build-and-test",
    "openbsd-build-and-test",
    "netbsd-build-and-test",
)
CI_DOCS_STEP = "python3 scripts/stage_release_docs.py artifacts"
CI_CONFIG_STEP = "cp config/merovingian.conf.example artifacts/config/"
# The keys allowed in the workflow, in a job that stages docs, and in its staging step. A list of the keys that are
# not allowed would miss one nobody thought of.
WORKFLOW_KEYS = {"name", "on", "permissions", "concurrency", "env", "jobs"}
JOB_KEYS = {"name", "needs", "if", "permissions", "runs-on", "strategy", "timeout-minutes", "env", "steps"}
STAGING_STEP_KEYS = {"name", "run"}
# One command, with no quote, expansion, redirection, separator or line continuation. A step of only these runs each
# in turn and stops at the first that fails: nothing in it can skip the stager or hide its failure.
PLAIN_COMMAND = re.compile(r"(?:mkdir|cp|python3|tar) [A-Za-z0-9 ./_-]+")

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
CODE_SPAN = re.compile(r"(`+).+?\1")
INLINE = re.compile(r"\]\(\s*(<[^>]+>|[^)\s]+)")
REFERENCE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
PINNED = re.compile(re.escape(REPO_URL) + r"/(blob|tree)/([^/]+)/([^#]*)")
COMMIT_ID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

# Each step's `merovingian-*` executables, so the layouts stage as they would.
FAKE_MESON = """#!/bin/sh
set -eu
command=$1
destdir=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --destdir) destdir=$2; shift 2 ;;
        *) shift ;;
    esac
done
[ "$command" = install ] || exit 0
[ -n "$destdir" ] || exit 64
for path in $FAKE_MESON_INSTALL; do
    mkdir -p "$(dirname "$destdir/$path")"
    printf 'binary %s\\n' "$path" > "$destdir/$path"
    chmod 0755 "$destdir/$path"
done
"""
FAKE_QUIET = "#!/bin/sh\nexit 0\n"
INSTALLED = (
    "usr/bin/merovingian-server",
    "usr/bin/merovingian-db-migrate",
    "usr/libexec/merovingian/merovingian-fed-worker",
    "usr/libexec/merovingian/merovingian-thumbnail-worker",
)


def link_targets(markdown: str) -> list[tuple[int, str]]:
    """Return (line number, target) for every link outside code."""
    found = []
    fence = ""
    for number, line in enumerate(markdown.splitlines(), 1):
        opening = FENCE.match(line)
        if fence:
            if opening and opening.group(1)[0] == fence[0] and len(opening.group(1)) >= len(fence):
                fence = ""
            continue
        if opening:
            fence = opening.group(1)
            continue
        prose = CODE_SPAN.sub("", line)
        for target in INLINE.findall(prose) + REFERENCE.findall(prose):
            found.append((number, target[1:-1] if target.startswith("<") else target))
    return found


def broken_links(archive: Path) -> list[str]:
    """Return a description of every link in the archive's Markdown that does not resolve."""
    problems = []
    commits = set()
    for document in sorted(archive.rglob("*.md")):
        relative_document = document.relative_to(archive).as_posix()
        for number, target in link_targets(document.read_text(encoding="utf-8")):
            where = f"{relative_document}:{number}: {target}"
            pinned = PINNED.match(target)
            if pinned:
                kind, ref, path = pinned.groups()
                commits.add(ref)
                if not COMMIT_ID.match(ref):
                    problems.append(f"{where} is not pinned to a full commit ID")
                location = REPO_ROOT / unquote(path)
                if not (location.is_file() if kind == "blob" else location.is_dir()):
                    problems.append(f"{where} names no {('file' if kind == 'blob' else 'directory')} in the repository")
                continue
            if SCHEME.match(target) or target.startswith("#"):
                continue
            if target.startswith("/"):
                problems.append(f"{where} is an absolute path")
                continue
            path = unquote(target.partition("#")[0])
            if path.startswith("/"):
                problems.append(f"{where} decodes to an absolute path")
                continue
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative_document), path))
            if resolved == ".." or resolved.startswith("../"):
                problems.append(f"{where} leaves the archive")
            elif not (archive / resolved).is_file():
                problems.append(f"{where} is not a file in the archive")
    if len(commits) > 1:
        problems.append(f"links are pinned to more than one commit: {sorted(commits)}")
    return problems


def ci_job(workflow: str, job: str) -> str:
    match = re.search(r"^  " + re.escape(job) + r":\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                      workflow, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{job} is missing from ci.yml"
    return match.group(1)


def workflow_problems(workflow: str) -> list[str]:
    """What the workflow sets at its top level that could change how every job's steps run."""
    try:
        return key_problems("workflow", read_workflow(workflow), WORKFLOW_KEYS)
    except ValueError as error:
        return [str(error)]


def docs_staging_problems(job_text: str) -> list[str]:
    """What is wrong with how one CI job stages its artifact's docs, read from its steps
    (read_workflow), not from its text: a disabled step, or a stager chained to a command that
    hides its failure, would still name the command (ADR-0885).

    The job sets only JOB_KEYS, so no `defaults` (which can change the shell of every step), no
    `continue-on-error`, and no `env` but the compiler's names. Its `if` is not judged: a job that
    does not run ships no artifact. Exactly one step runs the stager. That step sets only
    STAGING_STEP_KEYS, so no `if`, no `continue-on-error` and no `shell` (the default shell stops at
    the first failed command). Its script is only plain commands (PLAIN_COMMAND), so no shell
    construct can skip the stager or hide its failure, and it runs CI_CONFIG_STEP and then
    CI_DOCS_STEP, each as a line of its own.

    Nothing else in the job names the stager or copies Markdown. That is judged on the job's text
    without its comment lines, not on the steps, so a VM action's script or a folded block, which
    read_workflow does not give the lines of, cannot hide it."""
    problems: list[str] = []
    text = "\n".join(line for line in job_text.splitlines() if not line.lstrip().startswith("#"))
    if text.count("stage_release_docs.py") > 1:
        problems.append("the job names the stager more than once")
    if re.search(r"\bcp\s.*\.md\b", text):
        problems.append("the job copies Markdown of its own")
    try:
        job = read_workflow(job_text)
        steps = job_steps(job)
    except ValueError as error:
        return [*problems, str(error)]
    problems += key_problems("job", job, JOB_KEYS)
    commands = [(index, line) for index, step in enumerate(steps) for line in str(step.get("run", "")).splitlines()]
    stager = [(index, line) for index, line in commands if "stage_release_docs.py" in line]
    stager_steps = sorted({index for index, _ in stager})
    if len(stager) != 1 or len(stager_steps) != 1:
        problems.append(f"expected one command that runs the stager, found {len(stager)} in "
                        f"{len(stager_steps)} steps")
    for index, line in stager:
        if line != CI_DOCS_STEP:
            problems.append(f"the stager runs as {line!r}, not as the command of its own {CI_DOCS_STEP!r}")
    for index in stager_steps:
        step = steps[index]
        problems += key_problems("stager's step", step, STAGING_STEP_KEYS)
        lines = str(step.get("run", "")).splitlines()
        for line in lines:
            if line and not line.startswith("#") and PLAIN_COMMAND.fullmatch(line) is None:
                problems.append(f"the stager's step runs {line!r}, which is not one plain command")
        if CI_CONFIG_STEP not in lines:
            problems.append("the stager's step does not copy the example config first")
        elif CI_DOCS_STEP in lines and lines.index(CI_CONFIG_STEP) > lines.index(CI_DOCS_STEP):
            problems.append("the stager runs before the example config is copied")
    return problems


def load_stager():
    spec = importlib.util.spec_from_file_location("stage_release_docs", STAGER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    saved_path = sys.path.copy()
    sys.path.insert(0, str(SCRIPTS))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved_path
    return module


class Workspace:
    """A scratch checkout holding what the staging scripts copy, plus fake build tools."""

    def __init__(self, test: unittest.TestCase) -> None:
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for relative in ("LICENSE", "README.md", "docs/user-manual.md", "docs/release-process.md",
                         "docs/security-review-checklist.md"):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO_ROOT / relative, target)
        shutil.copytree(REPO_ROOT / "config", self.root / "config")
        shutil.copytree(REPO_ROOT / "packaging", self.root / "packaging")
        (self.root / "build").mkdir()
        tools = self.root / "tools"
        tools.mkdir()
        for name, body in (("meson", FAKE_MESON), ("readelf", FAKE_QUIET), ("sha256sum", FAKE_QUIET)):
            (tools / name).write_text(body, encoding="utf-8", newline="\n")
            (tools / name).chmod(0o755)
        self.env = dict(
            os.environ,
            PATH=f"{tools}{os.pathsep}{os.environ.get('PATH', '')}",
            PYTHON=sys.executable,
            FAKE_MESON_INSTALL=" ".join(INSTALLED),
            MEROVINGIAN_VERSION="0.0.0",
        )

    def run(self, *command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(list(command), cwd=self.root, env=self.env,
                              capture_output=True, text=True, check=False)


@unittest.skipUnless(SH, "needs a POSIX sh")
class ShippedDocLinkTests(unittest.TestCase):
    def assert_no_broken_links(self, archive: Path) -> None:
        for relative in SHIPPED_DOCS:
            self.assertTrue((archive / relative).is_file(), f"{relative} is not shipped")
        problems = broken_links(archive)
        self.assertEqual(problems, [], "\n".join(problems))

    def test_the_release_tarball_links_resolve(self) -> None:
        # GIVEN a checkout and a build that installs the four release executables.
        workspace = Workspace(self)

        # WHEN the release tarball directory is staged.
        result = workspace.run(SH, str(TARBALL_SCRIPT), "build", "pkg")

        # THEN it ships the documented docs, and every link in them opens a file
        # in the tarball or a repository file at one pinned commit.
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_broken_links(workspace.root / "pkg")

    def test_the_static_linux_fallback_links_resolve(self) -> None:
        # GIVEN a checkout and a static build that installs the release executables.
        workspace = Workspace(self)

        # WHEN the static Linux fallback is built.
        result = workspace.run(SH, str(STATIC_SCRIPT))

        # THEN its package directory ships the documented docs, and every link
        # in them opens a file in the tarball or a pinned repository file.
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_broken_links(workspace.root / "merovingian-0.0.0-linux-static-x86_64")

    def test_every_ci_artifact_stages_its_docs_with_the_one_stager(self) -> None:
        # GIVEN the CI workflow.
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        # Workflow-level defaults could change the shell of every job's steps.
        self.assertEqual(workflow_problems(workflow), [])
        jobs = read_workflow(workflow)["jobs"]

        for job in CI_JOBS:
            # WHEN the steps of the job that packs a CI artifact are read.
            text = ci_job(workflow, job)

            # THEN it packs the artifact, and one enabled step copies the example config and then
            # runs the shared stager as a command of its own, and no step copies Markdown of its own.
            with self.subTest(job=job):
                self.assertIn("-artifacts.tar.gz", text)
                self.assertEqual(docs_staging_problems(text), [])
                # AND the text judged is the whole job GitHub runs under that name.
                self.assertEqual(read_workflow(text), jobs[job])

    def test_the_ci_artifact_links_resolve(self) -> None:
        # GIVEN an artifact directory with the example config, as every CI job stages it.
        workspace = Workspace(self)
        (workspace.root / "artifacts" / "config").mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / "config" / "merovingian.conf.example",
                        workspace.root / "artifacts" / "config" / "merovingian.conf.example")

        # WHEN the docs are staged the way the CI step stages them.
        result = workspace.run(sys.executable, str(STAGER), "artifacts")

        # THEN every link in them opens a file in the artifact or a pinned repository file.
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_no_broken_links(workspace.root / "artifacts")


class DocsStagingStepRuleTests(unittest.TestCase):
    """docs_staging_problems reads the steps, so a stager that cannot fail the job is caught."""

    STEP = (
        "    steps:\n"
        "      - uses: actions/checkout@v7\n"
        "      - name: Stage\n"
        "{extra}"
        "        run: |\n"
        "          mkdir -p artifacts/config\n"
        "          cp config/merovingian.conf.example artifacts/config/\n"
        "          # The shipped docs come from one script.\n"
        "          {docs}\n"
        "      - name: Pack\n"
        "        run: tar -C artifacts -czf merovingian-ci-artifacts.tar.gz .\n"
    )

    def job(self, docs: str = CI_DOCS_STEP, extra: str = "") -> str:
        return self.STEP.format(docs=docs, extra=extra)

    def in_job_name(self, header: str) -> str:
        """A job whose name's text looks like the staging step, and whose one real step does not stage."""
        return (f"    name: {header}\n      steps:\n        - run: |\n            {CI_CONFIG_STEP}\n"
                f"            {CI_DOCS_STEP}\n    steps:\n      - run: make\n")

    def test_an_enabled_step_that_runs_the_stager_after_the_config_passes(self) -> None:
        # GIVEN a job whose staging step copies the config and then runs the stager.
        # WHEN its steps are judged. THEN nothing is wrong.
        self.assertEqual(docs_staging_problems(self.job()), [])
        # AND neither a job condition nor another plain command after the stager is a problem.
        self.assertEqual(docs_staging_problems("    if: ${{ !cancelled() }}\n" + self.job()), [])
        self.assertEqual(docs_staging_problems(self.job(docs=CI_DOCS_STEP + "\n          tar -cf docs.tar .")), [])
        # AND neither the job's own indentation nor a comment after a value is.
        self.assertEqual(docs_staging_problems(textwrap.indent(self.job(), "  ")), [])
        self.assertEqual(docs_staging_problems("    strategy: {fail-fast: false} # the runner's\n" + self.job()), [])

    def test_a_stager_that_cannot_fail_the_job_is_refused(self) -> None:
        # GIVEN staging steps that are disabled, that may fail without failing the job, or whose
        # stager command is chained to another command or run in a shell that ignores its failure.
        cases = {
            "disabled": self.job(extra="        if: false\n"),
            "disabled expression": self.job(extra="        if: ${{ false }}\n"),
            "disabled by a quoted key": self.job(extra='        "if": false\n'),
            "disabled by a key with a space after it": self.job(extra="        if : false\n"),
            "disabled by a tagged key": self.job(extra="        !!str if: false\n"),
            "disabled by an anchored key": self.job(extra="        &key if: false\n"),
            "disabled by an escaped key": self.job(extra='        "\\x69f": false\n'),
            "disabled by an explicit key": self.job(extra="        ? if\n        : false\n"),
            "continue-on-error": self.job(extra="        continue-on-error: true\n"),
            "quoted continue-on-error": self.job(extra="        'continue-on-error': true\n"),
            "another shell": self.job(extra="        shell: sh {0}\n"),
            "or true": self.job(docs=CI_DOCS_STEP + " || true"),
            "and chained": self.job(docs="true && " + CI_DOCS_STEP),
            "errors ignored": self.job(docs="set +e\n          " + CI_DOCS_STEP),
            "errors ignored by name": self.job(docs="set +o errexit\n          " + CI_DOCS_STEP),
            "errors ignored among options": self.job(docs="set -u +e\n          " + CI_DOCS_STEP),
            "errors ignored before a separator": self.job(docs="set +e;\n          " + CI_DOCS_STEP),
            "never reached": self.job(docs="if false; then\n            " + CI_DOCS_STEP + "\n          fi"),
            "in a function nothing calls": self.job(docs="stage() {\n            " + CI_DOCS_STEP + "\n          }"),
            "after an exit": self.job(docs="exit 0\n          " + CI_DOCS_STEP),
            "in a here-document": self.job(docs="cat <<END\n          " + CI_DOCS_STEP + "\n          END"),
            "continued from the line before": self.job(docs="echo \\\n          " + CI_DOCS_STEP),
            "in a quoted name of several lines": (
                "    steps:\n      - run: mkdir -p artifacts/config\n        name: \"\n        'run': |\n"
                f"          {CI_CONFIG_STEP}\n          {CI_DOCS_STEP}\n        \"\n"),
            "in an item that is only text": self.job().replace("- name: Stage", "- |"),
            "in a folded job name of several lines": self.in_job_name(">-"),
            "in a literal job name of several lines": self.in_job_name("|"),
            "job shell": "    defaults:\n      run:\n        shell: bash {0}\n" + self.job(),
            "job shell in a job indented further": textwrap.indent(
                "    defaults:\n      run:\n        shell: bash {0}\n" + self.job(), "  "),
            "job shell after the steps": self.job() + "    defaults:\n      run:\n        shell: bash {0}\n",
            "job shell by a quoted key": '    "defaults":\n      run:\n        shell: bash {0}\n' + self.job(),
            "job shell start-up file": "    env:\n      BASH_ENV: tools/env.sh\n" + self.job(),
            "job search path in a collection": "    env: {PATH: tools}\n" + self.job(),
            "job container": "    container: other\n" + self.job(),
            "an expression in a comment": self.job(docs="# ${{ inputs.a }}\n          " + CI_DOCS_STEP),
            "job continue-on-error": "    continue-on-error: true\n" + self.job(),
            "quoted job continue-on-error": "    'continue-on-error': true\n" + self.job(),
            "tagged job continue-on-error": "    !!str continue-on-error: true\n" + self.job(),
            "explicit job continue-on-error": "    ? continue-on-error\n    : true\n" + self.job(),
            "commented out": self.job(docs="# " + CI_DOCS_STEP),
            "twice": self.job(docs=CI_DOCS_STEP + "\n          " + CI_DOCS_STEP),
        }
        for name, job in cases.items():
            # WHEN its steps are judged. THEN the job is refused.
            with self.subTest(name):
                self.assertNotEqual(docs_staging_problems(job), [])

    def test_workflow_defaults_are_refused_however_the_key_is_written(self) -> None:
        # GIVEN a workflow that sets the shell of every job's steps.
        self.assertEqual(workflow_problems("name: CI\nenv:\n  BASH_ENV: a\n"), ["the workflow's env sets 'BASH_ENV'"])
        for key in ("defaults", '"defaults"', "defaults ", "!!str defaults", "? defaults"):
            # WHEN its top-level keys are judged. THEN the key is refused.
            with self.subTest(key):
                workflow = f"name: CI\n# defaults:\n{key}:\n  run:\n    shell: bash {{0}}\njobs:\n"
                self.assertNotEqual(workflow_problems(workflow), [])
        self.assertEqual(workflow_problems("name: CI\n# defaults:\njobs:\n"), [])

    def test_a_second_stager_or_a_markdown_copy_cannot_hide_from_the_step_reader(self) -> None:
        # GIVEN a sound staging step beside a VM action whose script runs the stager again or copies
        # Markdown, or beside a step whose folded block does so.
        vm = "      - uses: vmactions/freebsd-vm@v1\n        with:\n          {key}: |\n            {command}\n"
        folded = "      - run: >\n          {command}\n"
        for command in (CI_DOCS_STEP, "cp README.md artifacts/"):
            extras = {
                "with.run": vm.format(key="run", command=command),
                "with.prepare": vm.format(key="prepare", command=command),
                "folded run": folded.format(command=command),
                "folded with.run": vm.format(key="run", command=command).replace("run: |", "run: >"),
            }
            for name, extra in extras.items():
                # WHEN the job is judged. THEN it is refused.
                with self.subTest(where=name, command=command):
                    self.assertNotEqual(docs_staging_problems(self.job() + extra), [])

    def test_a_stager_before_the_config_copy_or_beside_copied_markdown_is_refused(self) -> None:
        # GIVEN a job that stages the docs before the config is copied, and one that also copies Markdown.
        before = self.job().replace(
            "          cp config/merovingian.conf.example artifacts/config/\n          # The shipped docs come from one "
            "script.\n          " + CI_DOCS_STEP,
            "          " + CI_DOCS_STEP + "\n          cp config/merovingian.conf.example artifacts/config/")
        markdown = self.job(docs=CI_DOCS_STEP + "\n          cp README.md artifacts/")

        # WHEN their steps are judged. THEN each is refused.
        self.assertNotEqual(docs_staging_problems(before), [])
        self.assertNotEqual(docs_staging_problems(markdown), [])


class StagerRuleTests(unittest.TestCase):
    COMMIT = "0123456789abcdef0123456789abcdef01234567"

    def setUp(self) -> None:
        self.stager = load_stager()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.archive = Path(tmp.name)
        (self.archive / "docs").mkdir()
        (self.archive / "docs" / "user-manual.md").write_text("x", encoding="utf-8")
        (self.archive / "config").mkdir()
        (self.archive / "config" / "merovingian.conf.example").write_text("x", encoding="utf-8")

    def rewrite(self, markdown: str, source: str = "docs/security-review-checklist.md") -> str:
        return self.stager.rewrite_links(markdown, source=source, archive_root=self.archive,
                                         repo_root=REPO_ROOT, repo_url=REPO_URL, ref=self.COMMIT)

    def test_a_link_to_a_file_the_archive_holds_stays_relative(self) -> None:
        # GIVEN links to a shipped doc and to the shipped example config.
        markdown = "[manual](user-manual.md#install) and [config](<../config/merovingian.conf.example>)\n"

        # WHEN the links are rewritten for the archive.
        rewritten = self.rewrite(markdown)

        # THEN both stay as written, so they work offline.
        self.assertEqual(rewritten, markdown)

    def test_a_link_to_a_file_the_archive_lacks_is_pinned_to_the_commit(self) -> None:
        # GIVEN links to a repository file and directory the archive does not hold.
        markdown = "[CASA](casa-requirements.md#the-casa-minimum) [todos](todos)\n[ADR]: <adr/index.md>\n"

        # WHEN the links are rewritten for the archive.
        rewritten = self.rewrite(markdown)

        # THEN each opens on GitHub at the given commit, keeping its anchor and brackets.
        self.assertEqual(
            rewritten,
            f"[CASA]({REPO_URL}/blob/{self.COMMIT}/docs/casa-requirements.md#the-casa-minimum) "
            f"[todos]({REPO_URL}/tree/{self.COMMIT}/docs/todos)\n"
            f"[ADR]: <{REPO_URL}/blob/{self.COMMIT}/docs/adr/index.md>\n",
        )

    def test_urls_anchors_and_code_are_left_alone(self) -> None:
        # GIVEN an absolute URL, an anchor, a code span and a fenced block that look like links.
        markdown = ("[site](https://omg-software.github.io/Merovingian/) [here](#top) `[x](missing.md)`\n"
                    "```md\n[y](missing.md)\n```\n")

        # WHEN the links are rewritten for the archive.
        rewritten = self.rewrite(markdown)

        # THEN nothing changes.
        self.assertEqual(rewritten, markdown)

    def test_a_link_to_nothing_is_refused(self) -> None:
        # GIVEN a link whose target exists neither in the archive nor in the repository.
        markdown = "[gone](no-such-document.md)\n"

        # WHEN the links are rewritten for the archive.
        # THEN staging refuses, naming the link, rather than ship it broken.
        with self.assertRaisesRegex(self.stager.StagingError, "no-such-document.md"):
            self.rewrite(markdown)

    def test_a_link_out_of_the_repository_is_refused(self) -> None:
        # GIVEN a link that climbs above the repository root.
        markdown = "[outside](../../etc/passwd)\n"

        # WHEN the links are rewritten for the archive.
        # THEN staging refuses it.
        with self.assertRaisesRegex(self.stager.StagingError, "outside the repository"):
            self.rewrite(markdown)

    def test_an_encoded_absolute_path_is_refused(self) -> None:
        # GIVEN links whose percent-decoded path is absolute, to a file that exists on the host.
        for target in ("%2Fetc%2Fpasswd", "<%2fetc/passwd>", "/etc/passwd"):
            markdown = f"[host]({target})\n"

            # WHEN the links are rewritten for the archive.
            # THEN staging refuses each, rather than keep it or pin a path outside the repository.
            with self.subTest(target=target), self.assertRaisesRegex(self.stager.StagingError, "absolute path"):
                self.rewrite(markdown)

    def test_a_link_through_a_symlink_out_of_the_archive_is_refused(self) -> None:
        # GIVEN an archive directory that is a symlink to a directory outside the archive.
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        (Path(outside.name) / "secret.md").write_text("x", encoding="utf-8")
        (self.archive / "docs" / "elsewhere").symlink_to(outside.name, target_is_directory=True)

        # WHEN a link through it is rewritten for the archive.
        # THEN staging refuses it: the archive holds no such file of its own.
        with self.assertRaisesRegex(self.stager.StagingError, "outside the archive"):
            self.rewrite("[secret](elsewhere/secret.md)\n")

    def test_only_a_full_commit_id_is_accepted_as_the_ref(self) -> None:
        # GIVEN refs that can move or are not commit IDs.
        for ref in ("main", "v1.1.3", "0123456", self.COMMIT.upper(), self.COMMIT + "\n"):
            # WHEN one is checked.
            # THEN it is refused: a shipped link must keep naming the release's own text.
            with self.subTest(ref=ref), self.assertRaises(self.stager.StagingError):
                self.stager.checked_ref(ref)

        # AND a full SHA-1 or SHA-256 commit ID is accepted.
        self.assertEqual(self.stager.checked_ref(self.COMMIT), self.COMMIT)
        self.assertEqual(self.stager.checked_ref("a" * 64), "a" * 64)

    def test_the_stager_names_the_shipped_docs(self) -> None:
        # GIVEN the stager's list of shipped docs.
        # WHEN it is compared with what release-process.md documents.
        # THEN it is the documented set.
        self.assertEqual(tuple(self.stager.SHIPPED_DOCS), SHIPPED_DOCS)

    def test_the_repository_url_is_the_one_mkdocs_names(self) -> None:
        # GIVEN mkdocs.yml, the one place the repository URL is configured.
        # WHEN the stager reads it.
        # THEN it is the project's GitHub repository.
        self.assertEqual(self.stager.repository_url(REPO_ROOT), REPO_URL)


if __name__ == "__main__":
    unittest.main()
