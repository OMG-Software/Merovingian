# Registration files are secret files, and every secret-file load is logged

* Status: accepted
* Date: 2026-12-21

Technical Story: CASA gap G7 (CASA v2.1.1 requirement 6.7.1, ASVS 4.0.3 6.4.1). An application-service registration
file holds the `as_token` and `hs_token`, but `load_registration_file` read it with a plain `std::ifstream`, with none
of the checks every other secret file passes. CASA's test guide also asks that access to secrets is logged or
monitored, which nothing showed.

## Context and Problem Statement

Every other secret file (master key, TLS private key, database URI, registration token, SMTP password, TURN secret,
LiveKit secret, bootstrap admin password) is read through `platform::read_secure_secret_file` or
`read_secure_secret_line`: `O_NOFOLLOW`, a regular file owned by the effective UID, mode `0400`, a size bound, and a
read into a locked `SecretBuffer`. `--check-config` and start-up also refuse an insecure configured secret file with
exit code 79. Three questions follow:

1. Which mode should a registration file need: `0400`, or `0440` so that a bridge's group can read the server's copy?
2. Should an insecure registration file stop the server, or drop only that one appservice, as a registration that
   does not parse does today?
3. How should a secret-file load be logged without flooding the info log, given that some secrets are read on every
   use (the SMTP password per send, the TURN secret per credential request, the LiveKit secret per token and per
   webhook)?

## Decision Drivers

* A registration file grants an appservice the power to act as any user in its namespaces. It is as sensitive as
  any secret the server reads.
* The rule an operator learns for one secret file should hold for all of them: the example configurations already
  say the registration files "must be owner-only".
* The info log is for lifecycle events (`src/observability/AGENTS.md`). A line per request at info, some of them
  before authentication (the LiveKit webhook reads its secret before it can check the signature), is a log-flooding
  lever and hides the lines that matter.
* No read of a secret may go unlogged, and a changed file must stand out.

## Considered Options

Mode:

1. `0400`, owned by the server's user, as every other secret file.
2. `0440`, so that a bridge running under another account can read the server's copy through a shared group.

When a registration file is insecure:

1. Refuse the configuration (exit code 79), at `--check-config` and at start, as for every other secret file; the
   loader also refuses it, so a file made insecure after the check is dropped with a warning.
2. Drop only that appservice with a `start.appservice_registration_rejected` warning, and start.

Logging:

1. Log every read at info.
2. Log in the shared reader, keyed by the configuration key and path: at info the first time a file is read and
   whenever its identity (device, inode, size, modification and change times) differs from the last read under that
   key; at debug when it is unchanged.
3. Log only at the start-up call sites.

## Decision Outcome

Mode: option 1, `0400`. A bridge needs its tokens in its own configuration, not in the server's copy: the operator
copies the registration file the bridge generated and gives the copy to the server's user. `0440` would also widen
the secret-file rule in `platform::open_secure_secret_file`, which every other secret relies on, and the owner check
would still refuse a file the bridge's account owns. So no group access is allowed.

Insecure file: option 1. A registration file is a secret file, so the documented fail-closed rule for secret files
applies ("unsafe existing secret file permissions" in the user manual). A missing registration file is not a secrecy
problem and keeps its earlier treatment: the configuration check passes and start-up drops that appservice with a
warning. A file that does not parse also keeps its earlier treatment: an operator typo in one bridge's registration
must not stop the server.

Logging: option 2. `read_secure_secret_file` and `read_secure_secret_line` take the secret's name, normally its
configuration key, and log `secret_file.loaded` under the `secret_files` module with `name`, `path` and `change`
(`new`, `changed` or `unchanged`). Every read is logged; only an unchanged repeat is at debug. A read the reader
refuses logs no load: each caller already reports its own failure, several of them once per outage, and a refusal
logged here would undo that. The record of what was read is held in memory per name and path, at most 256 pairs, so
two keys that name one file each log their own `new`. Past the cap the oldest pair is forgotten, so its next read
logs at info as `new` again: the cap can only add info lines, never hide a load. Recording a load allocates; a load
that cannot be recorded is refused (`std::nullopt`), like any other allocation failure in the reader, so no secret
is handed out without its log line. A real configuration has a dozen secret files at most; the test binaries, which read many temporary files, are
what reach it.

### Positive Consequences

* Every secret file the server reads now passes one set of checks, through one reader, and a future secret cannot
  skip the log: the name is a parameter of the reader.
* An operator sees each secret file once at start, sees a rotated or replaced file when it is next read, and can
  see every read with `log_modules.secret_files=debug` and `--debug`.

### Negative Consequences

* An upgrade with a registration file that is not `0400` and owned by the server's user is refused at start (exit
  code 79) until the operator runs `chown` and `chmod 0400`. The CHANGELOG release notes say so.
* An unchanged secret read per request is visible only at debug; monitoring that needs every read must turn the
  module up.
* The Complement image installs registrations `0400`, owned by `merovingian`, instead of `0640` owned by root.

## Pros and Cons of the Options

### Mode `0440`

* Good, because a bridge and the server could share one file.
* Bad, because every account in the group could read the tokens, and the secret-file rule would have two modes.

### Drop only the insecure appservice

* Good, because the other appservices and the server keep running.
* Bad, because a secret in a world-readable file would be noticed only in a warning, and the rule would differ from
  every other secret file.

### Log every read at info

* Good, because one level shows everything.
* Bad, because per-request and pre-authentication reads would put a line per request into the info log.

### Log only at the start-up call sites

* Good, because it is simple.
* Bad, because secrets read per use (SMTP, TURN, LiveKit) would never be logged, and a new secret could forget to log.

## Links

* Implements CASA 6.7.1: see [CASA requirements](../casa-requirements.md) and
  [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
