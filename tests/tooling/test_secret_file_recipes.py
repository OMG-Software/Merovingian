#!/usr/bin/env python3
"""Runs each shell block of the documents that writes a secret file, and checks the file's mode after every command.

A secret that is world-readable for one moment is lost: whoever opened the file then keeps the descriptor, and a later
chmod does not close it. So the final mode proves nothing; the mode between the commands does (ADR-0972).
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = re.compile(r"(?:/usr/local|/usr/pkg)?/etc/merovingian\b")
SHELL_BLOCK = re.compile(r"^(?P<indent>[ \t]*)```(?:sh|bash|shell)\n(?P<text>.*?)^[ \t]*```", re.MULTILINE | re.DOTALL)
# What names the file it writes: a redirection, tee, openssl's -out, and `install ... /dev/null FILE`.
WRITTEN_FILE = re.compile(r"(?:>>?|\btee(?:\s+-\S+)*|\s-out|/dev/null)\s+\"?(?P<path>[/$][^\s\"|;)]+)")
SECRET_NAME = re.compile(r"key|password|secret|token|uri", re.IGNORECASE)

# The commands a block may use. It sees no other: one that needs another fails here, and is then judged by a person.
REAL_COMMANDS = ("cat", "chmod", "head", "mktemp", "openssl", "rm", "rmdir", "tee")
STUB_COMMANDS = {
    # The test has one user, so nothing is owned by another.
    "chown": "exit 0\n",
    "merovingian-server": "exit 0\n",
    "sudo": 'exec "$@"\n',
    "install": 'args=()\nwhile [ $# -gt 0 ]; do\n  case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac\ndone\n'
    + 'exec {install} "${args[@]}"\n',
}

# Appends "MODE NAME" for each file below the directory argv[1] to the file argv[2]. Not `find -printf`:
# NetBSD's find has no such option.
RECORDER = """import os, stat, sys
with open(sys.argv[2], "a", encoding="utf-8") as seen:
    for directory, _, names in os.walk(sys.argv[1]):
        for name in names:
            mode = os.lstat(os.path.join(directory, name)).st_mode
            if stat.S_ISREG(mode):
                seen.write(f"{stat.S_IMODE(mode):o} {name}\\n")
"""


def documents() -> list[Path]:
    return [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").glob("*.md"))]


def secret_files_written(block: str) -> list[str]:
    paths = [match["path"] for match in WRITTEN_FILE.finditer(block.replace("\\\n", " "))]
    return sorted({path for path in paths if SECRET_NAME.search(path.rsplit("/", 1)[-1])})


def secret_blocks() -> list[tuple[str, str]]:
    found = []
    for document in documents():
        text = document.read_text(encoding="utf-8")
        for match in SHELL_BLOCK.finditer(text):
            block = textwrap.dedent(match["text"])
            if secret_files_written(block):
                line = text.count("\n", 0, match.start()) + 1
                found.append((f"{document.relative_to(REPO_ROOT)}:{line}", block))
    return found


def run_block(block: str) -> tuple[subprocess.CompletedProcess[str], list[tuple[str, str]]]:
    """Runs `block` under the usual umask. Returns its result, and each (mode, name) seen between its commands."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        commands = root / "bin"
        files = root / "files"
        seen = root / "seen"
        for path in (commands, files / "etc", files / "tmp"):
            path.mkdir(parents=True)
        for name in REAL_COMMANDS:
            (commands / name).symlink_to(shutil.which(name) or f"/missing/{name}")
        for name, body in STUB_COMMANDS.items():
            stub = commands / name
            stub.write_text(f"#!{shutil.which('bash')}\n" + body.replace("{install}", str(shutil.which("install"))))
            stub.chmod(0o755)

        recorder = root / "record.py"
        recorder.write_text(RECORDER, encoding="utf-8")
        record = shlex.join([sys.executable, "-I", str(recorder), str(files), str(seen)])
        # The DEBUG trap runs before every simple command, with -T in subshells too; the last line sees the end state.
        script = f'trap "{record}" DEBUG\n' + CONFIG_DIR.sub(str(files / "etc"), block) + f"\n{record}\n"
        result = subprocess.run(
            [str(shutil.which("bash")), "-T", "-c", script],
            input="postgresql://merovingian:example@localhost/merovingian\n",
            env={"PATH": str(commands), "TMPDIR": str(files / "tmp")},
            capture_output=True,
            text=True,
            umask=0o022,
            timeout=60,
            check=False,
        )
        lines = seen.read_text(encoding="utf-8").splitlines() if seen.exists() else []
        return result, [(line.split(" ", 1)[0], line.split(" ", 1)[1]) for line in lines]


@unittest.skipUnless(shutil.which("bash") and shutil.which("openssl"), "the recipes need bash and openssl")
class SecretFileRecipeTests(unittest.TestCase):
    def test_the_recipes_that_write_secrets_are_found(self) -> None:
        # GIVEN the documents, WHEN their shell blocks are searched for secret files
        written = {path.rsplit("/", 1)[-1] for _, block in secret_blocks() for path in secret_files_written(block)}

        # THEN the known ones are among them: a search that finds nothing would pass the test below
        self.assertLessEqual({"master-key", "db-uri", "password", "metrics-token"}, written)

    def test_no_recipe_leaves_a_secret_readable_by_others_at_any_moment(self) -> None:
        for place, block in secret_blocks():
            with self.subTest(place=place):
                # GIVEN a recipe, WHEN it runs under umask 022
                result, seen = run_block(block)

                # THEN its file never has a bit for the group or others, and ends as the server demands it
                self.assertEqual(result.returncode, 0, result.stderr)
                names = {path.rsplit("/", 1)[-1] for path in secret_files_written(block)}
                modes = [(mode, name) for mode, name in seen if name in names]
                self.assertEqual({name for _, name in modes}, names)
                self.assertEqual([entry for entry in modes if int(entry[0], 8) & 0o077], [])
                self.assertEqual(modes[-1][0], "400")

    def test_the_check_sees_a_mode_that_a_later_command_corrects(self) -> None:
        # GIVEN a recipe that restricts the file only after the secret is in it
        block = "echo secret > /etc/merovingian/token\nchmod 0400 /etc/merovingian/token\n"

        # WHEN it runs
        _, seen = run_block(block)

        # THEN both modes were seen
        modes = [mode for mode, _ in seen]
        self.assertEqual((modes[0], modes[-1]), ("644", "400"))


if __name__ == "__main__":
    unittest.main()
