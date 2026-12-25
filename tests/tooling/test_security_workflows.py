#!/usr/bin/env python3
from __future__ import annotations

import re
import textwrap
import unittest
from pathlib import Path

from workflow_steps import job_steps, key_problems, read_workflow, workflow_steps


REPO_ROOT = Path(__file__).resolve().parents[2]
SECRET_SCAN_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "secret-scan.yml"
DEPENDENCY_TRIAGE_WORKFLOW = (
    REPO_ROOT / ".github" / "workflows" / "dependency-vulnerability-triage.yml"
)
SBOM_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "sbom.yml"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
PACKAGES_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "packages.yml"
SANITIZERS_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "sanitizers.yml"
CODEQL_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "codeql.yml"
GITLEAKS_CONFIG = REPO_ROOT / ".gitleaks.toml"
DEPENDENCY_REVIEW_CONFIG = REPO_ROOT / ".github" / "dependency-review-config.yml"
RELEASE_READINESS_SCRIPT = REPO_ROOT / "scripts" / "check-release-readiness.sh"
ADVISORY_CHECK = REPO_ROOT / "scripts" / "check_dependency_advisories.py"
ADVISORY_EXCEPTIONS = REPO_ROOT / ".github" / "dependency-advisory-exceptions.json"
CURL_WRAP_BUILD = REPO_ROOT / "subprojects" / "packagefiles" / "curl" / "meson.build"
STATIC_BUILD_SCRIPT = REPO_ROOT / "scripts" / "build-static-linux.sh"
SERVER_MAIN = REPO_ROOT / "src" / "main.cpp"
SMOKE_TESTS = REPO_ROOT / "tests" / "smoke" / "meson.build"


ADVISORY_COMMAND = 'python3 scripts/check_dependency_advisories.py --summary "$GITHUB_STEP_SUMMARY"'
# The keys the workflow, the advisory job and its step may set. Any other, such as `if`, `continue-on-error`, `shell`,
# `defaults` or `env`, could skip the check, replace the shell that runs it, or hide its failure.
ADVISORY_WORKFLOW_KEYS = {"name", "on", "concurrency", "jobs"}
ADVISORY_JOB_KEYS = {"name", "runs-on", "permissions", "steps"}
ADVISORY_STEP_KEYS = {"name", "run"}
# The same for the workflow and the job that filter the CodeQL report.
CODEQL_WORKFLOW_KEYS = {"name", "on", "concurrency", "permissions", "env", "jobs"}
CODEQL_JOB_KEYS = {"name", "runs-on", "permissions", "env", "steps"}


def advisory_problems(workflow: str) -> list[str]:
    """Each way the library-advisories job could pass when the OSV advisory check does not run or fails."""
    try:
        tree = read_workflow(workflow)
        jobs = tree.get("jobs")
        job = jobs.get("library-advisories") if isinstance(jobs, dict) else None
        if not isinstance(job, dict):
            return ["the workflow has no library-advisories job"]
        steps = job_steps(job)
    except ValueError as error:
        return [str(error)]
    problems = key_problems("workflow", tree, ADVISORY_WORKFLOW_KEYS) + key_problems("job", job, ADVISORY_JOB_KEYS)
    checks = [step for step in steps if step.get("run") == ADVISORY_COMMAND]
    if len(checks) != 1:
        problems.append(f"expected one step whose whole command is the check, found {len(checks)}")
    for step in checks:
        problems += key_problems("check's step", step, ADVISORY_STEP_KEYS)
    return problems


def job_block(workflow: str, job: str) -> str:
    """The text of one job under `jobs:`, comment lines removed; empty when there is no such job."""
    lines: list[str] = []
    inside = False
    for raw in workflow.splitlines():
        if raw.lstrip().startswith("#"):
            continue
        if raw.startswith("  ") and not raw.startswith("   ") and raw.rstrip().endswith(":"):
            inside = raw.strip() == f"{job}:"
            continue
        if raw and not raw.startswith(" "):
            inside = False
        if inside:
            lines.append(raw)
    return "\n".join(lines)


def apk_add_packages(job: str) -> set[str]:
    """The packages the job's `apk add --no-cache` command installs."""
    match = re.search(r"apk add --no-cache((?:\s*\\\n\s*[A-Za-z0-9+_.-]+)+)", job)
    if match is None:
        return set()
    return {word for word in re.split(r"[\s\\]+", match.group(1)) if word}


def codeql_upload_problems(workflow: str) -> list[str]:
    """What is wrong with how codeql.yml analyses, filters and uploads (ADR-0226)."""
    try:
        steps = workflow_steps(workflow)
        tree = read_workflow(workflow)
    except ValueError as error:
        return [str(error)]
    if not isinstance(tree.get("jobs"), dict):
        return ["the workflow has no jobs"]

    def find(predicate) -> list[int]:
        return [index for index, step in enumerate(steps) if predicate(step)]

    analyze = find(lambda step: step.get("uses") == "github/codeql-action/analyze@v4")
    filtered = find(lambda step: step.get("run") == "python3 scripts/filter_codeql_sarif.py codeql-results")
    upload = find(lambda step: step.get("uses") == "github/codeql-action/upload-sarif@v4")
    problems = []
    for name, found in (("analyze", analyze), ("filter", filtered), ("upload", upload)):
        if len(found) != 1:
            problems.append(f"expected one {name} step, found {len(found)}")
    if problems:
        return problems
    analyze_with = steps[analyze[0]]["with"]
    upload_with = steps[upload[0]]["with"]
    if len({steps[index]["job"] for index in (analyze[0], filtered[0], upload[0])}) != 1:
        # Separate jobs do not share a workspace, so the filter could not see the report.
        problems.append("analyze, filter and upload are not steps of one job")
    if not analyze[0] < filtered[0] < upload[0]:
        problems.append("steps are not analyze, then filter, then upload")
    if analyze_with.get("upload") != "never":  # type: ignore[union-attr]
        problems.append("the analyze step uploads its own results")
    if analyze_with.get("output") != "codeql-results":  # type: ignore[union-attr]
        problems.append("the analyze step does not write codeql-results")
    if upload_with.get("sarif_file") != "codeql-results":  # type: ignore[union-attr]
        problems.append("the upload step does not upload codeql-results")
    # The upload runs only after a filter that ran and passed: with a condition or an ignored failure on the
    # filter, another shell or interpreter for it, or a condition on the upload, the unfiltered report could be
    # uploaded.
    problems += key_problems("workflow", tree, CODEQL_WORKFLOW_KEYS)
    for job in tree["jobs"].values():  # type: ignore[attr-defined]
        problems += key_problems("job", job, CODEQL_JOB_KEYS)
    problems += key_problems("filter step", steps[filtered[0]], {"name", "run", "with", "job"})
    if "if" in steps[upload[0]]:
        problems.append("the upload step has a condition of its own")
    if analyze_with.get("category") != "/language:c-cpp" or upload_with.get("category") != "/language:c-cpp":  # type: ignore[union-attr]
        problems.append("analyze and upload do not share the /language:c-cpp category")
    for index, step in enumerate(steps):
        if index != upload[0] and step.get("uses", "").startswith("github/codeql-action/upload-sarif"):  # type: ignore[union-attr]
            problems.append("another step uploads SARIF")
        if "query-filters" in step["with"] or "config" in step["with"]:  # type: ignore[operator]
            problems.append("a CodeQL step filters queries; the rule must stay on for production code")
    return problems


def move_step_after(workflow: str, moved: str, anchor: str) -> str:
    """`workflow` with the step named `moved` cut out and pasted after the step named `anchor`."""
    lines = workflow.splitlines(keepends=True)

    def span(name: str) -> tuple[int, int]:
        start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
        end = start + 1
        while end < len(lines) and not lines[end].lstrip().startswith("- name:") and not (
            lines[end].strip().startswith("#") and lines[end].startswith("      #")
        ):
            end += 1
        return start, end

    start, end = span(moved)
    block = lines[start:end]
    del lines[start:end]
    _, anchor_end = span(anchor)
    lines[anchor_end:anchor_end] = block
    return "".join(lines)


class SecurityWorkflowTests(unittest.TestCase):
    def test_secret_scan_workflow_uses_gitleaks_and_uploads_sarif(self) -> None:
        # GIVEN the repository secret-scan workflow.
        self.assertTrue(SECRET_SCAN_WORKFLOW.is_file(), "secret scan workflow is missing")
        workflow = SECRET_SCAN_WORKFLOW.read_text(encoding="utf-8")

        # WHEN repository history is scanned for leaked credentials.
        # THEN the workflow runs Gitleaks and publishes SARIF results.
        self.assertIn("ghcr.io/gitleaks/gitleaks:v8.30.0", workflow)
        self.assertIn("--report-format sarif", workflow)
        self.assertIn("github/codeql-action/upload-sarif@v4", workflow)
        self.assertIn("security-events: write", workflow)

    def test_secret_scan_uses_a_repository_allowlist_for_known_test_fixtures(self) -> None:
        # GIVEN the repository Gitleaks configuration.
        self.assertTrue(GITLEAKS_CONFIG.is_file(), "gitleaks config is missing")
        config = GITLEAKS_CONFIG.read_text(encoding="utf-8")

        # WHEN test fixtures and CI placeholders are scanned.
        # THEN the allowlist keeps those reviewed placeholders from breaking the gate.
        self.assertIn("useDefault = true", config)
        self.assertIn("(^|/)tests/", config)
        self.assertIn("^\\.github/workflows/postgres-integration\\.yml$", config)

    def test_dependency_triage_reviews_pull_requests_and_uploads_scan_results(self) -> None:
        # GIVEN the repository dependency-triage workflow.
        self.assertTrue(DEPENDENCY_TRIAGE_WORKFLOW.is_file(), "dependency triage workflow is missing")
        workflow = DEPENDENCY_TRIAGE_WORKFLOW.read_text(encoding="utf-8")

        # WHEN dependency changes or scheduled triage runs occur.
        # THEN the workflow reviews PR dependency diffs and uploads SBOM-backed SARIF results.
        self.assertIn("actions/dependency-review-action@v5", workflow)
        self.assertIn("anchore/sbom-action@", workflow)
        self.assertIn("anchore/scan-action@", workflow)
        self.assertIn("github/codeql-action/upload-sarif@v4", workflow)
        self.assertIn("output-format: sarif", workflow)

    def test_dependency_triage_checks_the_shipped_wraps_on_every_event(self) -> None:
        # GIVEN the dependency-triage workflow (CASA 6.1.1, ADR-0883).
        workflow = DEPENDENCY_TRIAGE_WORKFLOW.read_text(encoding="utf-8")
        job = job_block(workflow, "library-advisories")

        # WHEN a push, pull request, merge queue entry or the weekly schedule runs it.
        # THEN the OSV advisory check runs unconditionally with a read-only token, and
        # the workflow is triggered by every one of those events.
        self.assertTrue(job, "the library-advisories job is missing")
        self.assertIn("run: python3 scripts/check_dependency_advisories.py", job)
        self.assertNotIn("\n    if:", job)
        self.assertNotIn("continue-on-error", job)
        # Read as YAML: nothing on the workflow, the job or the step can skip the check, and the step's whole command
        # is the check, so its exit status is the step's.
        self.assertEqual(advisory_problems(workflow), [])
        self.assertIn("    permissions:\n      contents: read\n\n", job)
        self.assertIn("persist-credentials: false", job)
        for trigger in ("  push:", "  pull_request:", "  merge_group:", "  schedule:"):
            self.assertIn(trigger, workflow.split("\njobs:")[0])
        self.assertTrue(ADVISORY_CHECK.is_file())
        self.assertTrue(ADVISORY_EXCEPTIONS.is_file())

    def test_the_advisory_step_check_catches_a_step_that_cannot_fail(self) -> None:
        # GIVEN copies of the workflow, each changed so the check could no longer fail its job.
        workflow = DEPENDENCY_TRIAGE_WORKFLOW.read_text(encoding="utf-8")
        run = f"        run: {ADVISORY_COMMAND}\n"
        job = "  library-advisories:\n"
        other_shell = "defaults:\n  run:\n    shell: echo {0}\n"
        self.assertEqual(workflow.count(run), 1)
        self.assertEqual(workflow.count(job), 1)
        # Each with the problem it must be reported for: a copy that is not valid YAML would be refused for that.
        not_the_check = "whole command is the check, found 0"
        weakened = {
            "a chained || true": (workflow.replace(run, run[:-1] + " || true\n"), not_the_check),
            "|| true on the next line": (
                workflow.replace(run, run + "          || true\n"), "continues the value above it"),
            "a pipe without a space": (workflow.replace(run, run[:-1] + " |cat\n"), not_the_check),
            "the command in the background": (workflow.replace(run, run[:-1] + " &\n"), not_the_check),
            "a mask after a no-break space and #": (
                workflow.replace(run, run[:-1] + "\u00a0# || true\n"), "white space that YAML reads as text"),
            "a step-level if: false": (workflow.replace(run, "        if: false\n" + run), "step sets 'if'"),
            "a step-level continue-on-error": (
                workflow.replace(run, "        continue-on-error: true\n" + run), "step sets 'continue-on-error'"),
            "another shell on the step": (
                workflow.replace(run, "        shell: echo {0}\n" + run), "step sets 'shell'"),
            "another shell on the job": (
                workflow.replace(job, job + textwrap.indent(other_shell, "    ")), "job sets 'defaults'"),
            "another shell on the workflow": (other_shell + workflow, "workflow sets 'defaults'"),
            "a shell start-up file": (
                workflow.replace(job, job + "    env:\n      BASH_ENV: tools/env.sh\n"), "job sets 'env'"),
            "a job-level if": (workflow.replace(job, job + "    if: false\n"), "job sets 'if'"),
            "a job-level continue-on-error": (
                workflow.replace(job, job + "    continue-on-error: true\n"), "job sets 'continue-on-error'"),
            "no check": (workflow.replace(run, "        run: make\n"), not_the_check),
            "no job": (workflow.replace(job, "  other:\n"), "no library-advisories job"),
        }
        for name, (text, expected) in weakened.items():
            with self.subTest(change=name):
                self.assertNotEqual(text, workflow, "the change did not apply")

                # WHEN it is read with the helper the triage test uses. THEN the helper reports the weakening.
                self.assertIn(expected, "\n".join(advisory_problems(text)))

    def test_dependency_triage_scan_fails_on_a_fixed_high_advisory(self) -> None:
        # GIVEN the Grype scan of the Syft inventory.
        steps = workflow_steps(DEPENDENCY_TRIAGE_WORKFLOW.read_text(encoding="utf-8"))
        scan = [step for step in steps if str(step.get("uses", "")).startswith("anchore/scan-action@")]

        # WHEN it finds a high or critical advisory with a fix.
        # THEN the job fails instead of passing silently, and the SARIF is still uploaded.
        self.assertEqual(len(scan), 1)
        self.assertEqual(scan[0]["with"].get("fail-build"), "true")
        self.assertEqual(scan[0]["with"].get("severity-cutoff"), "high")
        self.assertEqual(scan[0]["with"].get("only-fixed"), "true")
        upload = [step for step in steps if str(step.get("uses", "")).startswith("github/codeql-action/upload-sarif@")]
        self.assertEqual(upload[0].get("if"), "always()")
        self.assertEqual(upload[0]["with"].get("sarif_file"), scan[0]["with"].get("output-file"))

    def test_a_failed_scheduled_scan_opens_an_issue(self) -> None:
        # GIVEN the dependency-triage workflow's scheduled runs.
        workflow = DEPENDENCY_TRIAGE_WORKFLOW.read_text(encoding="utf-8")
        job = job_block(workflow, "report-scheduled-failure")

        # WHEN either scan fails on the schedule.
        # THEN a job holding only the issues permission, running no repository code,
        # opens an issue or comments on the open one.
        self.assertTrue(job, "the report-scheduled-failure job is missing")
        self.assertIn("      - dependency-triage\n      - library-advisories\n", job)
        self.assertIn("    if: failure() && github.event_name == 'schedule'\n", job)
        self.assertIn("    permissions:\n      issues: write\n\n", job)
        self.assertNotIn("actions/checkout", job)
        self.assertIn('gh api "repos/${REPOSITORY}/issues"', job)
        # Every page of open issues is read, so an existing issue is found however many are open.
        self.assertIn('gh api --paginate "repos/${REPOSITORY}/issues?state=open&per_page=100"', job)
        self.assertIn('gh api "repos/${REPOSITORY}/issues/${number}/comments"', job)

    def test_the_static_tarball_checks_every_library_it_links(self) -> None:
        # GIVEN the static Linux fallback job, which links Alpine's libraries into the tarball.
        job = job_block(PACKAGES_WORKFLOW.read_text(encoding="utf-8"), "static-linux-fallback")
        installed = apk_add_packages(job)
        checked = set(re.findall(r"--apk-package ([A-Za-z0-9+_.-]+)", job))
        # Installed but not linked: the build uses the curl wrap, configured without these.
        not_linked = {"curl-static": None, "brotli-static": "--without-brotli",
                      "nghttp2-static": "--without-nghttp2", "zstd-static": "--without-zstd"}

        # WHEN the job runs.
        # THEN it runs the advisory check before the build, for every static archive it
        # installs that the build links, the C runtime, the C++ runtime and libpq.
        self.assertTrue(installed, "cannot read the job's apk add list")
        self.assertLess(job.index("scripts/check_dependency_advisories.py"),
                        job.index("run: sh scripts/build-static-linux.sh"))
        self.assertLessEqual(checked - {"libstdc++-dev"}, installed)
        self.assertIn("g++", installed, "libstdc++-dev is checked because g++ installs it")
        self.assertIn("python3", installed, "the advisory check needs an interpreter the job installs")
        self.assertTrue({"musl-dev", "libstdc++-dev", "libpq-dev"} <= checked, checked)
        for package in sorted(installed):
            if package.endswith("-static") and package not in not_linked:
                self.assertIn(package, checked, f"{package} is linked statically but not checked")
        self.assertIn("-Dstatic_curl_wrap=true", STATIC_BUILD_SCRIPT.read_text(encoding="utf-8"))
        curl_wrap = CURL_WRAP_BUILD.read_text(encoding="utf-8")
        for flag in (flag for flag in not_linked.values() if flag):
            self.assertIn(f"'{flag}'", curl_wrap)

    def test_dependency_review_configuration_enables_license_checks(self) -> None:
        # GIVEN the dependency-review action configuration.
        self.assertTrue(DEPENDENCY_REVIEW_CONFIG.is_file(), "dependency review config is missing")
        config = DEPENDENCY_REVIEW_CONFIG.read_text(encoding="utf-8")

        # WHEN pull requests add vulnerable or incompatible dependencies.
        # THEN the repository fails on high-severity vulnerability introductions,
        # reports patched versions, and checks license compatibility.
        self.assertIn("fail-on-severity: high", config)
        self.assertIn("vulnerability-check: true", config)
        self.assertIn("license-check: true", config)
        self.assertIn("show-patched-versions: true", config)

    def test_both_publishing_workflows_attach_the_sbom_before_signing(self) -> None:
        # GIVEN the tag release and rolling latest workflows.
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        packages = PACKAGES_WORKFLOW.read_text(encoding="utf-8")

        # WHEN either stages the assets it publishes (ADR-0598). A tag's assets are
        # staged by packages.yml, which release.yml calls (ADR-0742).
        # THEN the SPDX and CycloneDX SBOM are generated into those assets before they
        # go to the GPG signing workflow, and no separate SBOM workflow remains to wait
        # on a release event that a GITHUB_TOKEN-made release never sends.
        generate = packages.index("python scripts/generate_sbom.py")
        self.assertIn("--spdx packages/merovingian.spdx.json", packages)
        self.assertIn("--cyclonedx packages/merovingian.cdx.json", packages)
        self.assertLess(generate, packages.index("uses: ./.github/workflows/sign-artifacts.yml"))
        self.assertIn("uses: ./.github/workflows/packages.yml", release)
        self.assertIn("name: signed-packages\n", release)
        self.assertNotIn("generate_sbom.py", release)
        self.assertLess(packages.index("python scripts/generate_sbom.py"),
                        packages.index("sha256sum -- * > SHA256SUMS"))
        self.assertFalse(SBOM_WORKFLOW.exists(), "sbom.yml publishes nothing a release keeps")

    def test_codeql_filters_catch2_false_positives_before_upload(self) -> None:
        # GIVEN the repository CodeQL workflow.
        self.assertTrue(CODEQL_WORKFLOW.is_file(), "codeql workflow is missing")
        workflow = CODEQL_WORKFLOW.read_text(encoding="utf-8")

        # WHEN its steps are read, each with its own `with:` values.
        problems = codeql_upload_problems(workflow)

        # THEN the analyze step writes SARIF without uploading it, the filter
        # (ADR-0226) rewrites it, and only then is it uploaded under the same category.
        self.assertEqual(problems, [])

    def test_codeql_upload_check_binds_each_value_to_its_step(self) -> None:
        # GIVEN workflows that keep every expected string but put one in the wrong
        # place: upload: never on another step or only in a comment, the categories
        # swapped onto other steps, or the filter after the upload; and workflows whose filter may
        # not run, or may fail, before the upload.
        workflow = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        never = "          upload: never\n"
        sarif = "          sarif_file: codeql-results\n"
        filter_run = "        run: python3 scripts/filter_codeql_sarif.py codeql-results\n"
        category = "          category: '/language:c-cpp'"
        job = "  analyze:\n"
        self.assertEqual(workflow.count(job), 1)
        # Each with the problem it must be reported for: a variant that is not valid YAML would be refused for that.
        variants = {
            "upload: never moved to the upload step": (
                workflow.replace(never, "", 1).replace(sarif, sarif + never, 1), "uploads its own results"),
            "upload: never only in a comment": (
                workflow.replace(never, "          # upload: never\n", 1), "uploads its own results"),
            "upload category differs": (
                workflow.replace(sarif + category, sarif + "          category: '/language:other'", 1),
                "do not share the /language:c-cpp category"),
            "filter skipped": (
                workflow.replace(filter_run, filter_run + "        if: false\n", 1), "filter step sets 'if'"),
            "filter skipped, as a literal script": (
                workflow.replace(filter_run, "        if: false\n" + filter_run.replace(
                    "run: ", "run: |\n          "), 1), "filter step sets 'if'"),
            "filter failure ignored": (
                workflow.replace(filter_run, filter_run + "        continue-on-error: true\n", 1),
                "filter step sets 'continue-on-error'"),
            "filter failure hidden on the next line": (
                workflow.replace(filter_run, filter_run + "          || true\n", 1), "continues the value above it"),
            "an expression in a comment of the filter's script": (
                workflow.replace(filter_run, filter_run.replace(
                    "run: ", "run: |\n          # ${{ github.head_ref }}\n          "), 1),
                "expression in a script's comment"),
            "filter run by another shell": (
                workflow.replace(filter_run, filter_run + "        shell: echo {0}\n", 1), "filter step sets 'shell'"),
            "every step run by another shell": (
                "defaults:\n  run:\n    shell: echo {0}\n" + workflow, "workflow sets 'defaults'"),
            "job run in another container": (
                workflow.replace(job, job + "    container: other\n", 1), "job sets 'container'"),
            "another search path for every step": (
                "env:\n  PATH: tools\n" + workflow, "workflow's env sets 'PATH'"),
            "a shell start-up file for the job": (
                workflow.replace("      CC: clang\n", "      CC: clang\n      BASH_ENV: tools/env.sh\n", 1),
                "job's env sets 'BASH_ENV'"),
            "upload after a failed filter": (
                workflow.replace(sarif + category, sarif + category + "\n        if: always()", 1),
                "upload step has a condition"),
            "filter after upload": (
                move_step_after(workflow, "Filter excluded results", "Upload CodeQL results"),
                "not analyze, then filter, then upload"),
            "filter and upload in another job": (
                workflow.replace(
                    "      # Drops only what the ADRs name",
                    "  publish:\n    runs-on: ubuntu-latest\n    steps:\n      # Drops only what the ADRs name", 1),
                "not steps of one job"),
            "no jobs": ("steps:\n" + workflow.split("    steps:\n", 1)[1], "no jobs"),
        }

        for name, (variant, expected) in variants.items():
            with self.subTest(variant=name):
                self.assertNotEqual(variant, workflow, "the variant did not change the workflow")

                # WHEN the check reads it.
                problems = codeql_upload_problems(variant)

                # THEN it reports that problem.
                self.assertIn(expected, "\n".join(problems))

    def test_sanitizer_workflow_runs_threadsanitizer_with_project_suppressions(self) -> None:
        # GIVEN the repository sanitizer workflow.
        self.assertTrue(SANITIZERS_WORKFLOW.is_file(), "sanitizers workflow is missing")
        workflow = SANITIZERS_WORKFLOW.read_text(encoding="utf-8")

        # WHEN concurrency regressions are checked in CI.
        # THEN the workflow keeps a dedicated ThreadSanitizer job wired to the
        # repository suppressions file instead of relying only on ASan/UBSan.
        self.assertIn("asan-ubsan:", workflow)
        self.assertIn("tsan:", workflow)
        self.assertIn("TSAN_OPTIONS: suppressions=${{ github.workspace }}/tests/sanitizer/tsan.supp", workflow)
        self.assertIn("sh scripts/build-linux.sh --builddir build-tsan --buildtype debug --sanitize thread", workflow)

    def test_release_readiness_requires_security_workflow_assets(self) -> None:
        # GIVEN the release-readiness script.
        self.assertTrue(RELEASE_READINESS_SCRIPT.is_file(), "release readiness script is missing")
        script = RELEASE_READINESS_SCRIPT.read_text(encoding="utf-8")

        # WHEN release metadata is checked.
        # THEN the secret-scan and dependency-triage workflows, the SBOM generator, and their configs must exist.
        self.assertIn(".github/workflows/secret-scan.yml", script)
        self.assertIn(".github/workflows/dependency-vulnerability-triage.yml", script)
        self.assertIn("scripts/generate_sbom.py", script)
        self.assertIn("scripts/check_dependency_advisories.py", script)
        self.assertIn(".github/dependency-advisory-exceptions.json", script)
        self.assertNotIn(".github/workflows/sbom.yml", script)
        self.assertIn(".gitleaks.toml", script)
        self.assertIn(".github/dependency-review-config.yml", script)

    def test_admin_bootstrap_is_an_explicit_operator_startup_path(self) -> None:
        # GIVEN public registration must not implicitly create admin users.
        self.assertTrue(SERVER_MAIN.is_file(), "server main is missing")
        self.assertTrue(SMOKE_TESTS.is_file(), "smoke tests are missing")
        server_main = SERVER_MAIN.read_text(encoding="utf-8")
        smoke_tests = SMOKE_TESTS.read_text(encoding="utf-8")

        # WHEN an operator needs to provision the first administrator.
        # THEN the server exposes an explicit startup flag pair wired to the
        # reviewed bootstrap_admin_user path and covered by help smoke tests.
        self.assertIn("--bootstrap-admin", server_main)
        self.assertIn("--bootstrap-admin-password-file", server_main)
        self.assertTrue(
            re.search(r"\bbootstrap_admin_user\s*\(\s*runtime_result\.runtime\.homeserver\b", server_main),
            "operator bootstrap must call the reviewed admin creation path",
        )
        self.assertIn("server-admin-bootstrap-help-smoke-test", smoke_tests)


class WorkflowStepReaderTests(unittest.TestCase):
    def test_a_value_that_goes_on_to_the_next_line_is_refused(self) -> None:
        # GIVEN a step with a value whose next lines are its text but look like keys.
        step = "    steps:\n      - id: make\n        {value}\n        run: true\n"
        for value in ('name: "a', "name: 'it''s", 'name: "a\\"', "env: {A: 1,", "name: !!str 'a", "? 'a", "- |",
                      "shell: sh\n          || true", "shell: 'sh'\n          || true", "env: {A: 1}\n          B: 2",
                      "shell:\n          sh", "name: >-\n            a\n          run: b"):
            # WHEN the steps are read. THEN the workflow is refused rather than misread.
            with self.subTest(value), self.assertRaises(ValueError):
                workflow_steps(step.format(value=value))

        # AND a value that ends on its line, or quotes inside a block or a comment, are read.
        for value in ('name: "a: b" # it\'s', "name: it's", "env: {A: '}'}", "env: {A: 1} # it's [",
                      "name: a # it's\n          # b", "env:\n          steps: a", "\"name\": 'it''s'",
                      "with:\n          script: >\n            echo 'a", "# it's \"open"):
            with self.subTest(value):
                self.assertEqual([step["run"] for step in workflow_steps(step.format(value=value))], ["true"])

    def test_yaml_outside_the_part_it_reads_is_refused(self) -> None:
        # GIVEN YAML that is valid, or that GitHub refuses, but that the reader does not know.
        cases = {
            "tagged key": "!!str if: false\n",
            "anchored key": "&a if: false\n",
            "escaped key": '"\\x69f": false\n',
            "explicit key": "? if\n: false\n",
            "merged keys": "<<: *a\n",
            "alias": "env: *a\n",
            "key set twice": "run: a\nrun: b\n",
            "mapping as a plain value": "run: a: b\n",
            "nested list": "steps:\n  - - run: a\n",
            "second document": "run: a\n---\nrun: b\n",
            "tab": "run:\ta\n",
            "line break only YAML sees": "run: a\u2028if: false\n",
            "no-break space before a #": "run: a\u00a0# || true\n",
            "ideographic space in a block": "run: |\n  a\n  \u3000# b\n",
            "text after a collection": "env: {A: 1} b\n",
            "collection closed by the wrong bracket": "env: [1}\n",
            "dedent out of the mapping": "  run: a\nname: b\n",
        }
        for name, text in cases.items():
            # WHEN it is read. THEN it is refused rather than guessed at.
            with self.subTest(name), self.assertRaises(ValueError):
                read_workflow(text)

        # AND steps that are not a block list of mappings are refused where steps are wanted.
        for text in ("steps: [{run: a}]\n", "steps:\n  - a\n", "steps:\n  run: a\n"):
            with self.subTest(text), self.assertRaises(ValueError):
                job_steps(read_workflow(text))

    def test_text_of_a_block_outside_the_steps_is_not_a_step(self) -> None:
        # GIVEN a job whose name is a block that looks like steps, and whose real step comes after it.
        for header in ("|", ">-"):
            workflow = (f"jobs:\n  a:\n    name: {header}\n      steps:\n        - run: fake\n"
                        "    steps:\n    - run: real\n")

            # WHEN its steps are read. THEN only the real one is found.
            with self.subTest(header):
                self.assertEqual([step["run"] for step in workflow_steps(workflow)], ["real"])

    def test_a_block_scalar_is_read_line_by_line_and_ends_with_its_step(self) -> None:
        # GIVEN a job whose steps hold a `run: |` block with a comment and a blank line, and a `with`
        # value that is a block too.
        workflow = (
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - name: Stage\n"
            "        run: |\n"
            "          mkdir -p out\n"
            "          # a comment\n"
            "\n"
            "          make || true\n"
            "        shell: bash\n"
            "      - uses: vmactions/vm@0123\n"
            "        with:\n"
            "          run: |-\n"
            "            tar -czf out.tar.gz out\n"
            "          usesh: true\n"
            "      - run: plain\n"
        )

        # WHEN its steps are read.
        steps = workflow_steps(workflow)

        # THEN each block holds its own lines without the comment and blank line, the keys after a
        # block are read again, and a plain value is unchanged.
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[0]["run"], "mkdir -p out\nmake || true")
        self.assertEqual(steps[0]["shell"], "bash")
        self.assertEqual(steps[1]["with"], {"run": "tar -czf out.tar.gz out", "usesh": "true"})
        self.assertEqual(steps[2]["run"], "plain")

    def test_a_folded_block_is_not_read_as_commands(self) -> None:
        # GIVEN a step whose folded `run: >` block has a comment line above the command. YAML joins the
        # two lines with a space, so the shell sees one comment and runs nothing.
        workflow = (
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - name: Filter\n"
            "        run: INDICATOR\n"
            "          # Filter excluded results\n"
            "          python3 scripts/filter_codeql_sarif.py codeql-results\n"
            "        shell: bash\n"
        )

        for indicator in (">", ">-", ">+", ">2-"):
            with self.subTest(indicator=indicator):
                # WHEN its steps are read.
                steps = workflow_steps(workflow.replace("INDICATOR", indicator))

                # THEN the step does not hold the command, and the keys after the block are read.
                self.assertEqual(len(steps), 1)
                self.assertEqual(steps[0]["run"], indicator)
                self.assertEqual(steps[0]["shell"], "bash")


if __name__ == "__main__":
    unittest.main()
