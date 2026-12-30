# The thumbnail worker's path comes only from the build

* Status: accepted
* Date: 2026-12-30

Technical Story: SonarQube Cloud `cppsecurity:S2076` (command injection, reported twice) and `cppsecurity:S2083` (path
injection) on `main`, at the `execve` call in `src/media/Thumbnailer.cpp`.

## Context and Problem Statement

`exchange_with_worker` starts the thumbnail worker from the path in `ThumbnailerConfig::worker_path`, which is also the
worker's only argument. SonarQube Cloud reports that a client can choose both, and the findings fail the quality gate.

The trace does not follow the path. It marks the whole `HomeserverRuntime` as tainted because a request handler passes
it along, then reaches `media_repository.config.thumbnail_worker_path` through it. No request value is ever written to
that field. `make_runtime_media_config` sets it once, at start-up, from `MEROVINGIAN_THUMBNAIL_WORKER_PATH`, which
`src/media/meson.build` defines from the install prefix. No configuration key sets it.

The `execve` call does not check the path. What makes the call safe is where the path comes from, and nothing there
said so.

## Considered Options

* Keep trusting the build's path, state the rule, and dismiss the reports as false positives
* Restructure the calls until the analyser's trace no longer connects
* Check the path against an allow-list before `execve`

## Decision Outcome

Chosen option: "Keep trusting the build's path, state the rule, and dismiss the reports as false positives", because no
client, remote server or administrator can influence the path. ADR-0587 decided the same for the SQLite path.

`RuntimeMediaConfig::thumbnail_worker_path` is set only from the build-time constant; tests may set it to a worker they
built. It must never be derived from a request, a federation message, an admin API body or a database row. The same
holds for the worker's arguments and environment: what a request asks for reaches the worker only as a frame on its
standard input. A change that needs any of these to vary at run time has to supersede this record first.

### Negative Consequences

* The reports stay open, and the quality gate stays red, until the project owner dismisses them in SonarQube Cloud.

## Pros and Cons of the Options

### Restructure the calls until the analyser's trace no longer connects

* Good, because the reports would go away without an owner step.
* Bad, because the code would become harder to read and no safer, and the next analysis could report it again.

### Check the path against an allow-list before `execve`

* Good, because a future mistake that let a request reach the path would be contained.
* Bad, because the only allowed value is the constant itself, so today the check would compare it with itself.

## Links

* Follows [ADR-0587](0587-the-sqlite-path-comes-only-from-operator-configuration.md)
