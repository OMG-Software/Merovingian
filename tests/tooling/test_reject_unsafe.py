#!/usr/bin/env python3
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
GATE = REPO_ROOT / "scripts" / "reject-unsafe.sh"


def pcre_grep_available() -> bool:
    """True when the gate can find a grep with -P, as it looks for one: grep, then ggrep.

    The BSD greps have no -P (NetBSD, FreeBSD and OpenBSD CI hosts), and there the
    gate refuses to run at all; see RejectUnsafeNeedsPcreGrepTests.
    """
    for candidate in ("grep", "ggrep"):
        path = shutil.which(candidate)
        if path is None:
            continue
        probe = subprocess.run([path, "-qP", "x"], input="x\n", text=True, capture_output=True, check=False)
        if probe.returncode == 0:
            return True
    return False


class GateRunner(unittest.TestCase):
    """Runs reject-unsafe.sh over a scratch tree holding only the given files."""

    def run_gate(self, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not available")
        with tempfile.TemporaryDirectory(prefix="reject-unsafe-") as scratch:
            root = Path(scratch)
            for directory in ("include", "src", "tests"):
                (root / directory).mkdir()
            for relative, text in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
            return subprocess.run(
                [bash, str(GATE)],
                cwd=root,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )


@unittest.skipUnless(pcre_grep_available(), "no grep with -P on this host; the gate refuses to run here")
class RejectUnsafeVoidCastTests(GateRunner):
    """reject-unsafe.sh refuses void-cast discards (AGENTS.md: use std::ignore).

    GCC, unlike clang, does not let a void cast silence warn_unused_result, so a
    cast that builds on clang fails the GCC coverage job under -Werror.
    """

    def assert_rejected(self, files: dict[str, str]) -> None:
        result = self.run_gate(files)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("void cast", result.stdout)

    def assert_accepted(self, files: dict[str, str]) -> None:
        result = self.run_gate(files)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_static_cast_to_void_is_rejected(self) -> None:
        # GIVEN production code that discards a result with static_cast<void>.
        # WHEN the gate runs.
        # THEN it rejects the file.
        self.assert_rejected({"src/a.cpp": "void f() {\n    static_cast<void>(compute());\n}\n"})

    def test_c_style_void_cast_is_rejected_in_every_root(self) -> None:
        # GIVEN a C-style (void) discard in src/, include/ or tests/.
        for path in ("src/a.cpp", "include/merovingian/a.hpp", "tests/unit/test_a.cpp"):
            with self.subTest(path=path):
                # WHEN the gate runs.
                # THEN it rejects the file.
                self.assert_rejected({path: "void f() {\n    (void)compute();\n}\n"})

    def test_void_cast_after_an_assignment_or_return_is_rejected(self) -> None:
        # GIVEN void casts that do not start the line.
        # WHEN the gate runs.
        # THEN each is rejected.
        self.assert_rejected({"src/a.cpp": "auto g() { return (void) compute(); }\n"})
        self.assert_rejected({"src/b.cpp": "void h() { if (x) static_cast< void >(compute()); }\n"})

    def test_void_cast_after_a_string_holding_double_slash_is_rejected(self) -> None:
        # GIVEN a void cast after a string or character literal that contains "//",
        # which is not a comment.
        # WHEN the gate runs.
        # THEN the cast is still rejected.
        self.assert_rejected(
            {"src/a.cpp": 'void f() { auto url = "https://example.org"; (void)write(fd, data, size); }\n'}
        )
        self.assert_rejected(
            {"src/b.cpp": 'void g() { auto s = "a \\" // b"; static_cast<void>(compute()); }\n'}
        )

    def test_raw_string_literals_are_read_whole(self) -> None:
        # GIVEN raw string literals, which may hold unescaped quotes and parentheses.
        # WHEN the gate runs.
        # THEN a cast spelled inside one is not code and is accepted...
        self.assert_accepted({"src/a.cpp": 'auto const s = R"tag(text " (void)x )tag";\n'})
        self.assert_accepted({"src/b.cpp": 'auto const s = u8R"q(say "static_cast<void>(x)")q";\n'})
        # AND a real cast after one is still rejected.
        self.assert_rejected({"src/c.cpp": 'void f() { auto s = R"(a "b")"; (void)compute(); }\n'})

    def test_std_ignore_and_void_in_types_are_accepted(self) -> None:
        # GIVEN std::ignore discards, function types and C-style empty parameter lists.
        source = (
            "#include <functional>\n"
            "#include <tuple>\n"
            "using Callback = std::function<void(int)>;\n"
            "int legacy(void);\n"
            "void (*pointer)(void) = nullptr;\n"
            "auto method(void) const -> int;\n"
            "void f() {\n"
            "    std::ignore = compute();\n"
            "}\n"
        )
        # WHEN the gate runs.
        # THEN none of them is mistaken for a void cast.
        self.assert_accepted({"src/a.cpp": source})

    def test_comments_that_name_the_rule_are_accepted(self) -> None:
        # GIVEN comments that mention the banned forms.
        source = (
            "// Never write (void)expr or static_cast<void>(expr); use std::ignore.\n"
            "int x = 0; // was (void)compute();\n"
        )
        # WHEN the gate runs.
        # THEN comments are not code and are not rejected.
        self.assert_accepted({"src/a.cpp": source})

    def test_cast_spelled_inside_a_string_is_accepted(self) -> None:
        # GIVEN string and character literals that merely spell the banned forms.
        source = (
            'auto const message = "write std::ignore, not static_cast<void>(x) or (void)x";\n'
            "char const quote = '\"'; int y = 0; // (void)y\n"
        )
        # WHEN the gate runs.
        # THEN text inside a literal is not code and is not rejected.
        self.assert_accepted({"src/a.cpp": source})

    # The repository's own tree is not scanned here: the pre-commit hook and the
    # CI jobs already run the gate over it, and doing it again on a slow mount
    # costs longer than this suite's timeout.


@unittest.skipUnless(pcre_grep_available(), "no grep with -P on this host; the gate refuses to run here")
class RejectUnsafeRangesStringLiteralTests(GateRunner):
    """reject-unsafe.sh refuses a bare string literal as a ranges algorithm's value (ADR-0870).

    The constrained algorithms require std::equality_comparable_with<element, value>,
    which needs the value type to compare with itself. C++26 removed array == array
    (P2865), so for a "literal" (a char array) GCC 16 rejects the call while older
    compilers accept it: the Fedora RPM jobs broke on main and nothing else saw it.
    """

    def assert_rejected(self, files: dict[str, str]) -> None:
        result = self.run_gate(files)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("string literal as a std::ranges algorithm's value", result.stdout)

    def assert_accepted(self, files: dict[str, str]) -> None:
        result = self.run_gate(files)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_find_with_a_literal_is_rejected_in_every_root(self) -> None:
        # GIVEN the call that broke the Fedora RPM build, in src/, include/ or tests/.
        source = 'bool f() { return std::ranges::find(list.sort, "by_notification_count") != list.sort.end(); }\n'
        for path in ("src/a.cpp", "include/merovingian/a.hpp", "tests/unit/test_a.cpp"):
            with self.subTest(path=path):
                # WHEN the gate runs.
                # THEN it rejects the file.
                self.assert_rejected({path: source})

    def test_every_value_taking_algorithm_is_covered(self) -> None:
        # GIVEN each constrained algorithm that compares elements with a value.
        for algorithm in ("find", "find_last", "count", "contains", "remove"):
            with self.subTest(algorithm=algorithm):
                # WHEN the gate runs over a call that passes it a literal.
                # THEN it rejects the file.
                self.assert_rejected({"src/a.cpp": f'auto n = std::ranges::{algorithm}(names, "x");\n'})

    def test_a_literal_on_the_next_line_or_after_a_projection_is_rejected(self) -> None:
        # GIVEN calls the formatter wraps, and a first argument with nested calls.
        wrapped = (
            "auto const n =\n"
            "    std::ranges::count(world.runtime().store.devices,\n"
            '                       "@alice:example.org", &Device::user_id);\n'
        )
        nested = 'REQUIRE(std::ranges::find(view(a, b).ids, "$event") != end);\n'
        # WHEN the gate runs.
        # THEN both are rejected.
        self.assert_rejected({"tests/integration/test_a_flow.cpp": wrapped})
        self.assert_rejected({"tests/unit/test_b.cpp": nested})

    def test_a_typed_value_is_accepted(self) -> None:
        # GIVEN values that are not arrays: a string_view literal, a std::string literal,
        # an explicit string_view, a braced pair holding literals, and a named variable.
        source = (
            "using namespace std::string_view_literals;\n"
            'auto a = std::ranges::find(names, "x"sv);\n'
            'auto b = std::ranges::count(names, "x"s);\n'
            'auto c = std::ranges::remove(names, std::string_view{"x"});\n'
            'auto d = std::ranges::find(keys, std::pair<std::string, std::string>{"t", "k"});\n'
            "auto e = std::ranges::find(names, wanted);\n"
            'auto f = std::find(names.begin(), names.end(), "x");\n'
        )
        # WHEN the gate runs.
        # THEN none of them is rejected.
        self.assert_accepted({"src/a.cpp": source})

    def test_the_iterator_overload_value_is_checked(self) -> None:
        # GIVEN the iterator-and-sentinel overloads, whose value is the third argument
        # and has the same comparison requirement.
        # WHEN the gate runs.
        # THEN a bare literal there is rejected...
        self.assert_rejected({"src/a.cpp": 'auto i = std::ranges::find(names.begin(), names.end(), "x");\n'})
        self.assert_rejected({"src/b.cpp": 'auto n = std::ranges::count(begin(v), end(v), "x", &T::name);\n'})
        # AND a typed value there is accepted.
        self.assert_accepted({"src/c.cpp": 'auto i = std::ranges::find(names.begin(), names.end(), "x"sv);\n'})

    def test_raw_and_concatenated_literals_are_read_whole(self) -> None:
        # GIVEN raw literals and adjacent literals, which the compiler joins into one.
        # WHEN the gate runs.
        # THEN the value's type is the joined literal's: bare is rejected...
        self.assert_rejected({"src/a.cpp": 'auto i = std::ranges::find(names, R"(x)");\n'})
        self.assert_rejected({"src/b.cpp": 'auto i = std::ranges::find(names, "long" "name");\n'})
        self.assert_rejected({"src/c.cpp": 'auto i = std::ranges::find(names, u8R"tag(a)" b)tag");\n'})
        # AND suffixed is accepted, whichever part carries the suffix.
        self.assert_accepted({"src/d.cpp": 'auto i = std::ranges::find(names, R"(x)"sv);\n'})
        self.assert_accepted({"src/e.cpp": 'auto i = std::ranges::find(names, "long" "name"sv);\n'})
        self.assert_accepted({"src/f.cpp": 'auto i = std::ranges::find(names,\n    "long"\n    "name"sv);\n'})

    def test_calls_inside_comments_and_strings_are_accepted(self) -> None:
        # GIVEN the banned form written only in comments and string or raw literals,
        # some of them spanning lines.
        source = (
            '// Previously: std::ranges::find(names, "x")\n'
            '/* std::ranges::count(names,\n   "x") */\n'
            'auto const doc = "std::ranges::find(names, \\"x\\")";\n'
            'auto const raw = R"(\nstd::ranges::find(names, "x")\n)";\n'
            "char const quote = '\"'; auto y = 1'000; // std::ranges::find(v, \"x\")\n"
        )
        # WHEN the gate runs.
        # THEN none of it is code, and nothing is rejected.
        self.assert_accepted({"src/a.cpp": source})

    def test_a_call_after_a_comment_or_literal_is_still_rejected(self) -> None:
        # GIVEN real calls that follow a comment, a string holding "//" and quotes, a raw
        # literal and a digit separator.
        source = (
            '/* "unterminated in a comment */ auto s = "a // b \\" c";\n'
            'auto r = R"(")";\n'
            "auto n = 1'000;\n"
            'auto i = std::ranges::find(names, "x");\n'
        )
        # WHEN the gate runs.
        # THEN the call is rejected.
        self.assert_rejected({"src/a.cpp": source})


@unittest.skipUnless(pcre_grep_available(), "no grep with -P on this host; the gate refuses to run here")
class RejectUnsafeLateRangesTests(GateRunner):
    """reject-unsafe.sh refuses the ranges features GCC 12's libstdc++ lacks (ADR-0992).

    NetBSD builds against that library and no pull request job does.
    """

    def assert_rejected(self, source: str, path: str = "src/a.cpp") -> None:
        result = self.run_gate({path: source})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("ranges feature that NetBSD's standard library lacks", result.stdout)

    def test_a_late_algorithm_is_rejected_in_every_root(self) -> None:
        # GIVEN the calls that broke the NetBSD build, in src/, include/ or tests/.
        for path in ("src/a.cpp", "include/merovingian/a.hpp", "tests/unit/test_a.cpp"):
            with self.subTest(path=path):
                # WHEN the gate runs.
                # THEN it rejects the file.
                self.assert_rejected("auto a = std::ranges::contains(names, wanted);\n", path)

    def test_other_late_algorithms_and_views_are_rejected(self) -> None:
        # GIVEN other names that arrived in GCC 13 or later, under both spellings of the views namespace.
        for call in (
            "std::ranges::find_last(names, wanted)",
            "std::ranges::fold_left(sizes, 0, std::plus{})",
            "std::ranges::fold_left_with_iter(sizes, 0, std::plus{})",
            "std::ranges::fold_left_first_with_iter(sizes, std::plus{})",
            "names | std::ranges::to<std::vector>()",
            "std::views::zip(ids, positions)",
            "std::ranges::views::enumerate(ids)",
        ):
            with self.subTest(call=call):
                # WHEN the gate runs.
                # THEN it rejects the file.
                self.assert_rejected(f"auto a = {call};\n")

    def test_a_call_between_two_comments_is_rejected(self) -> None:
        # GIVEN a line that begins and ends with a block comment and has a call between them.
        # WHEN the gate runs.
        # THEN it rejects the file.
        self.assert_rejected("/* a */ auto a = std::ranges::contains(names, wanted); /* b */\n")

    def test_the_cpp20_forms_and_comments_are_accepted(self) -> None:
        # GIVEN the C++20 forms, names that only begin like a refused one, a member of our own, and a comment.
        source = (
            "auto a = std::ranges::find(names, wanted) != names.end();\n"
            "auto b = std::ranges::count(names, wanted) != 0;\n"
            "auto c = names | std::views::reverse | std::views::take(2);\n"
            "auto d = std::ranges::total_order();\n"
            "auto e = held.contains(wanted);\n"
            "// std::ranges::contains(names, wanted) is not available on NetBSD.\n"
            "/* std::ranges::contains(names, wanted) is not either. */\n"
        )
        # WHEN the gate runs.
        # THEN none of them is rejected.
        result = self.run_gate({"src/a.cpp": source})
        self.assertEqual(result.returncode, 0, result.stdout)


def pcre_grep() -> str | None:
    """The path of the first of grep and ggrep that has -P, as the gate chooses it."""
    for name in ("grep", "ggrep"):
        path = shutil.which(name)
        if path is None:
            continue
        probe = subprocess.run([path, "-qP", "x"], input="x\n", text=True, check=False, stderr=subprocess.DEVNULL)
        if probe.returncode == 0:
            return path
    return None


class RejectUnsafeNeedsPcreGrepTests(unittest.TestCase):
    """Without a grep that has -P the gate fails closed instead of checking nothing.

    Every rule uses -P. A BSD grep exits 2 for each pattern, which the rules would
    read as "no match", so the gate passed on NetBSD without checking anything.
    """

    def test_gate_refuses_to_run_without_a_pcre_grep(self) -> None:
        bash = shutil.which("bash")
        real_grep = shutil.which("grep")
        if bash is None or real_grep is None:
            self.skipTest("bash or grep is not available")
        with tempfile.TemporaryDirectory(prefix="reject-unsafe-nopcre-") as scratch:
            root = Path(scratch)
            # GIVEN a host whose grep and ggrep both refuse -P, as the BSD greps do.
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for name in ("grep", "ggrep"):
                fake = fake_bin / name
                fake.write_text(
                    "#!/bin/sh\n"
                    'for arg in "$@"; do\n'
                    '  case "$arg" in -P|--perl-regexp|-[A-Za-z]*P*) '
                    'echo "grep: The -P option is not supported" >&2; exit 2;; esac\n'
                    "done\n"
                    f'exec "{real_grep}" "$@"\n',
                    encoding="utf-8",
                    newline="\n",
                )
                fake.chmod(0o755)
            # AND a tree with nothing to reject, so a silent pass would look like success.
            for directory in ("include", "src", "tests"):
                (root / "tree" / directory).mkdir(parents=True)
            (root / "tree" / "src" / "a.cpp").write_text("int f() { return 0; }\n", encoding="utf-8")
            environment = dict(os.environ, PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

            # WHEN the gate runs.
            result = subprocess.run(
                [bash, str(GATE)],
                cwd=root / "tree",
                env=environment,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )

        # THEN it fails and says why, rather than passing without checking.
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("grep with -P", result.stdout)

    def test_the_late_ranges_rule_refuses_to_pass_when_its_grep_fails(self) -> None:
        bash = shutil.which("bash")
        # The BSDs' own grep has no -P and GNU grep is ggrep there, so use the one the gate itself would.
        real_grep = pcre_grep()
        if bash is None or real_grep is None:
            self.skipTest("bash or a grep with -P is not available")
        with tempfile.TemporaryDirectory(prefix="reject-unsafe-greperror-") as scratch:
            root = Path(scratch)
            # GIVEN a grep that has -P but exits 2, with no output, on the late ranges rule's pattern alone.
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for name in ("grep", "ggrep"):
                fake = fake_bin / name
                fake.write_text(
                    "#!/bin/sh\n"
                    'for arg in "$@"; do\n'
                    '  case "$arg" in *contains_subrange*) exit 2;; esac\n'
                    "done\n"
                    f'exec "{real_grep}" "$@"\n',
                    encoding="utf-8",
                    newline="\n",
                )
                fake.chmod(0o755)
            # AND a tree with nothing to reject, so a silent pass would look like success.
            for directory in ("include", "src", "tests"):
                (root / "tree" / directory).mkdir(parents=True)
            (root / "tree" / "src" / "a.cpp").write_text("int f() { return 0; }\n", encoding="utf-8")
            environment = dict(os.environ, PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

            # WHEN the gate runs.
            result = subprocess.run(
                [bash, str(GATE)],
                cwd=root / "tree",
                env=environment,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )

        # THEN it fails and names the rule it could not check.
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("could not check late ranges features", result.stdout)


if __name__ == "__main__":
    unittest.main()
