#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""No shipped binary can be told to skip its runtime hardening (CASA 6.2.1, ADR-0881).

`MEROVINGIAN_TEST_DISABLE_HARDENING` once made `start_runtime()` and
`merovingian-server` skip the runtime hardening plan, and the production binary
honoured it. The test executables now leave their own process unhardened by
calling `homeserver::test_only_leave_process_unhardened()`, which nothing under
`src/` calls. These tests pin that:

* no source under `src/` or `include/` names the variable, and the build and CI
  files no longer set it;
* the seam is defined once and called only from the test support file;
* every Catch2 test executable in `tests/meson.build` that links
  `homeserver_lib` lists that file, and no fuzz target starts the runtime, so
  the fuzz targets need no exception from the hardening plan;
* the packaged-binary gate boots the server with the variable set, so every
  package job proves the packaged server ignores it;
* when Meson passes the built executables as arguments, none of them contains
  the variable's name, so no lookup of it can exist in a release binary.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
VARIABLE = "MEROVINGIAN_TEST_DISABLE_HARDENING"
SEAM = "test_only_leave_process_unhardened"
SEAM_HEADER = REPO_ROOT / "include" / "merovingian" / "homeserver" / "TestOnlyProcessHardening.hpp"
SEAM_SOURCE = REPO_ROOT / "src" / "homeserver" / "TestOnlyProcessHardening.cpp"
SEAM_CALLER = REPO_ROOT / "tests" / "support" / "UnhardenedTestProcess.cpp"
GATE_SCRIPT = REPO_ROOT / "scripts" / "check-startup-hardening-gate.sh"
TEST_MESON = REPO_ROOT / "tests" / "meson.build"
FUZZ_ROOT = REPO_ROOT / "tests" / "fuzz"
RUNTIME_STARTERS = ("start_runtime(", "start_client_server(")
CODE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".ipp"}

# Meson passes the built executables as arguments. Read them before unittest
# parses the command line, and hide them from it.
BINARIES = [Path(argument) for argument in sys.argv[1:] if not argument.startswith("-")]
sys.argv = [sys.argv[0]] + [argument for argument in sys.argv[1:] if argument.startswith("-")]


def code_files(*roots: Path) -> list[Path]:
    """Every C or C++ source and header under the given directories."""
    files: list[Path] = []
    for root in roots:
        files.extend(path for path in root.rglob("*") if path.is_file() and path.suffix in CODE_SUFFIXES)
    return sorted(files)


def files_naming(text: str, files: list[Path]) -> list[str]:
    """The repository-relative paths of the files whose text contains `text`."""
    return [
        str(path.relative_to(REPO_ROOT))
        for path in files
        if text in path.read_text(encoding="utf-8", errors="replace")
    ]


def strip_comment(line: str) -> str:
    """The line without a Meson `#` comment that starts outside a quoted string."""
    quoted = False
    for index, character in enumerate(line):
        if character == "'":
            quoted = not quoted
        elif character == "#" and not quoted:
            return line[:index]
    return line


def executable_calls(meson: str) -> list[str]:
    """The argument text of every `executable(...)` call, comments removed.

    Parentheses are counted outside quoted strings, so a call ends at its own
    closing parenthesis whatever its indentation.
    """
    text = "\n".join(strip_comment(line) for line in meson.splitlines())
    calls: list[str] = []
    start = text.find("executable(")
    while start != -1:
        position = start + len("executable(")
        depth = 1
        quoted = False
        while position < len(text) and depth > 0:
            character = text[position]
            if character == "'":
                quoted = not quoted
            elif not quoted and character == "(":
                depth += 1
            elif not quoted and character == ")":
                depth -= 1
            position += 1
        calls.append(text[start + len("executable(") : position - 1])
        start = text.find("executable(", position)
    return calls


class SourceTests(unittest.TestCase):
    def test_no_production_source_names_the_variable(self) -> None:
        offenders = files_naming(VARIABLE, code_files(REPO_ROOT / "src", REPO_ROOT / "include"))
        self.assertEqual(offenders, [], f"{VARIABLE} is named in production sources")

    def test_build_and_ci_files_no_longer_set_the_variable(self) -> None:
        candidates = [REPO_ROOT / "build.py"]
        candidates += sorted((REPO_ROOT / "scripts").glob("build-*.sh"))
        candidates += sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
        offenders = files_naming(VARIABLE, [path for path in candidates if path.is_file()])
        self.assertEqual(offenders, [], f"{VARIABLE} has no effect now; these files still set it")

    def test_the_seam_is_defined_once_and_called_only_by_the_test_support_file(self) -> None:
        self.assertTrue(SEAM_HEADER.is_file(), SEAM_HEADER)
        self.assertTrue(SEAM_SOURCE.is_file(), SEAM_SOURCE)
        production = files_naming(SEAM, code_files(REPO_ROOT / "src", REPO_ROOT / "include"))
        self.assertEqual(
            sorted(production),
            sorted([str(SEAM_HEADER.relative_to(REPO_ROOT)), str(SEAM_SOURCE.relative_to(REPO_ROOT))]),
            "only the seam's own header and source may name it under src/ and include/",
        )
        callers = files_naming(SEAM + "()", code_files(REPO_ROOT / "tests"))
        self.assertEqual(callers, [str(SEAM_CALLER.relative_to(REPO_ROOT))])

    def test_every_catch2_test_executable_that_links_the_homeserver_library_leaves_itself_unhardened(self) -> None:
        # A test executable that calls start_runtime() without the seam would
        # harden its own process and break every later scenario. Each
        # executable() call in tests/meson.build that links homeserver_lib
        # lists the support file. The fuzz targets are the other executables
        # that link it; the next test keeps them from starting the runtime.
        linking = [call for call in executable_calls(TEST_MESON.read_text(encoding="utf-8")) if "homeserver_lib" in call]
        self.assertGreater(len(linking), 0)
        for call in linking:
            name = call.split("'", 2)[1]
            self.assertTrue("support/UnhardenedTestProcess.cpp" in call, f"{name} does not list support/UnhardenedTestProcess.cpp")

    def test_no_fuzz_target_starts_the_runtime(self) -> None:
        # The fuzz targets link homeserver_lib but do not list the support file:
        # they never start the runtime, so nothing hardens their process. A fuzz
        # target that needs the runtime must add the support file to its sources
        # and change this test in the same change. Every code file under
        # tests/fuzz is scanned, not only the current targets.
        sources = code_files(FUZZ_ROOT)
        self.assertGreater(len(sources), 0)
        offenders = sorted({path for starter in RUNTIME_STARTERS for path in files_naming(starter, sources)})
        self.assertEqual(offenders, [], "a fuzz target starts the runtime without support/UnhardenedTestProcess.cpp")

    def test_the_packaged_binary_gate_boots_the_server_with_the_variable_set(self) -> None:
        gate = GATE_SCRIPT.read_text(encoding="utf-8")
        self.assertTrue(
            f'{VARIABLE}=1 "$server" --config "$config"' in gate,
            f"the gate does not boot the server with {VARIABLE}=1 set",
        )


class BinaryTests(unittest.TestCase):
    @unittest.skipUnless(BINARIES, "Meson passes the built executables; none were given")
    def test_no_built_executable_contains_the_variable(self) -> None:
        needle = VARIABLE.encode("ascii")
        for binary in BINARIES:
            with self.subTest(binary=str(binary)):
                self.assertTrue(binary.is_file(), f"{binary} was not built")
                self.assertFalse(needle in binary.read_bytes(), f"{binary} still names {VARIABLE}")


if __name__ == "__main__":
    unittest.main()
