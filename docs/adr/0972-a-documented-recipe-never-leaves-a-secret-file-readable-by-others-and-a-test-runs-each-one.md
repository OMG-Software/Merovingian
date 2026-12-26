# A documented recipe never leaves a secret file readable by others, and a test runs each one

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), the PostgreSQL setup of the manual writes the password into a file
that all local users can read

## Context and Problem Statement

The manual wrote the database URI with `sudo tee` and set the mode of the file afterwards. Until then every local user
could open it, and a descriptor that is open stays open. The server checks the mode when it starts, which is too late to
see this. The other recipes for secrets were right, and nothing kept them so.

## Considered Options

1. Create the file empty with its final mode and owner, then write into it, and run every such recipe in a test.
2. Correct the recipe only.
3. A script in the packages that sets the database up.

## Decision Outcome

Chosen option: 1. A recipe creates the file with `install -m 0400 ... /dev/null FILE`, or under `umask 077`, before the
secret goes in. `tests/tooling/test_secret_file_recipes.py` finds the shell blocks of `README.md` and `docs/` that write
a file whose name says it is a secret. It runs each under umask 022, with stand-ins for `sudo` and `chown`, and looks at
the mode before every command. The final mode alone would have passed the faulty recipe.

The recipe reads the URI from the terminal, so the password is not in the shell's history.

### Negative Consequences

* The test sees a mode only between two commands. One command that opens the file up and closes it again is not seen.
* A recipe that uses a command the test does not know fails until somebody has looked at it.
