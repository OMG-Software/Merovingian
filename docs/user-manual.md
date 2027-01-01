# Merovingian User Manual

This manual covers installing, configuring, running, and operating The
Merovingian Matrix homeserver. It is written for server administrators and
assumes basic familiarity with POSIX systems, networking, and the Matrix
protocol.

> **Production status.** Merovingian 1.0.0 is the first production release. Its
> known limitations are listed in the 1.0.0 section of the changelog. The
> Complement blocker stays open for later releases; see
> [`docs/todos/production-milestone.md`](todos/production-milestone.md).

For developer-oriented documentation — build internals, testing conventions, and
contribution rules — see [`docs/dev-environment.md`](dev-environment.md) and the
other docs linked from [`README.md`](../README.md).

## Table of contents

- [What Merovingian is](#what-merovingian-is)
- [System requirements](#system-requirements)
- [Installation](#installation)
- [Verifying release artifacts](#verifying-release-artifacts)
- [Initial setup](#initial-setup)
- [Configuration](#configuration)
- [Database backends](#database-backends)
- [Running the server](#running-the-server)
- [Reverse proxy](#reverse-proxy)
- [User management](#user-management)
- [Federation](#federation)
- [Media repository](#media-repository)
- [Logging and diagnostics](#logging-and-diagnostics)
- [Maintenance](#maintenance)
- [Troubleshooting](#troubleshooting)
- [Security checklist](#security-checklist)

## What Merovingian is

Merovingian is a Matrix homeserver written in C++26 with a security-first
design. It treats secure defaults, fail-closed validation, narrow trust
boundaries, and operational visibility as primary requirements rather than
later hardening passes.

Key design choices that affect operators:

- **Reverse-proxy-first deployment.** Client and federation listeners default to
  loopback (`127.0.0.1:8008` and `127.0.0.1:8009`) with TLS disabled and
  `reverse_proxy=true`. A reverse proxy owns public TLS and routes traffic to
  the loopback listeners. Public listeners must use TLS and set
  `reverse_proxy=false`; loopback cleartext without an explicit reverse-proxy
  declaration is rejected at startup.
- **A separate admin listener.** The operator routes (`/_merovingian/admin/*`)
  are served only on `listeners.admin.bind` (default `127.0.0.1:8010`), never on
  the client or federation listener, and every use of administrator authority
  needs a TOTP second factor (see [Admin API](#admin-api), ADR-0887).
- **Fail-closed configuration.** Startup rejects unsafe or ambiguous settings
  before binding listeners, scaffolding the database, or launching federation
  workers.
- **Out-of-process federation worker.** When federation is enabled (the default),
  all inbound federation traffic is handled by one or more separate
  `merovingian-fed-worker` child processes that communicate with the main
  process over an encrypted AF_UNIX channel.
- **Redaction-aware logs.** Diagnostic logs and the audit log intentionally omit
  tokens, secrets, event content, and media bytes.

## System requirements

Merovingian targets POSIX server platforms. See
[`docs/platform-support.md`](platform-support.md) for the full support-tier
matrix.

### Build toolchain (for source builds)

- **Clang ≥ 18** or **GCC ≥ 14** with a matching C++26 standard library
- **Meson ≥ 1.1.0** and Ninja
- POSIX shell, Python (for `build.py`), Perl, Bison, Flex, M4

### Runtime dependencies

These are resolved from the operating-system package manager and receive normal
OS security updates:

- OpenSSL
- LibSodium
- PostgreSQL libpq
- libcurl
- libpng / libjpeg-turbo (media)

SQLite, yyjson, and Catch2 are vendored as Meson subprojects and built from
source-pinned wraps.

#### Library versions in the startup log

At startup, before it binds a listener (and in `--dry-run`), the server logs one
`INFO` line per library it runs:

```text
Library libsodium 1.0.18 (dynamic, /lib/x86_64-linux-gnu/libsodium.so.23; built against 1.0.18)
Library SQLite 3.54.1 (static)
Thumbnail worker library libpng 1.6.43 (dynamic, /lib/x86_64-linux-gnu/libpng16.so.16; built against 1.6.43)
Thumbnail worker library libjpeg-turbo version not reported (dynamic, /lib/x86_64-linux-gnu/libturbojpeg.so.0; built against 2.1.5)
```

- **static**: compiled into the binary. It changes only when Merovingian is
  rebuilt, so a security fix in it needs a new Merovingian release.
- **dynamic**: a shared object the loader opened, named by its path. An OS
  package update replaces it under the binary at the next start. The line also
  gives the version the binary was built against; when the two differ, the
  library was updated after the build.
- The linkage is read from the dynamic loader at runtime (`dladdr(3)`), not from
  the build configuration, so it is what the process actually runs.
- libpng and libjpeg-turbo are linked only into the sandboxed thumbnail worker,
  so the server runs the worker once to ask it. If thumbnailing is disabled, or
  the worker cannot run, a `Thumbnail worker libraries not reported: <reason>`
  line says so (a warning when thumbnailing is enabled). libjpeg-turbo's TurboJPEG
  API has no runtime version call, so its version is the one it was built
  against.
- The federation worker logs its own libraries as `Federation worker library …`,
  and `merovingian-thumbnail-worker --version` prints the worker's.

### Minimum platform versions

| Platform | Minimum version |
|---|---|
| Ubuntu | 24.04 LTS |
| Debian | 13 (trixie) |
| Fedora | 44 or the current release (RPM); 40+ (source build) |
| RHEL-compatible | RHEL 10 / AlmaLinux 10 |
| OpenSUSE | Tumbleweed, or Leap 16.0 |
| FreeBSD | 14.1+ |
| OpenBSD | 7.6+ with the `llvm` package |
| NetBSD | 10+ with pkgsrc `clang` |

Older Linux distributions cannot run a glibc-dynamic build linked against newer
libraries. Use the portable static Linux tarball (musl) for those hosts.

### Resource guidance

- **Small evaluation / single-user:** 1 vCPU, 1 GiB RAM, SQLite backend.
- **Small federation-enabled server:** 2 vCPUs, 2 GiB RAM, PostgreSQL backend.
- **Large federated rooms:** Federation joins to rooms with tens of thousands of
  members need extra RAM and a higher `security.federation.join_timeout` budget
  (see [Federation](#federation)).
- **Hosts with 4 GiB or less:** the server limits the memory of each kind of costly work by itself, but not all of them
  together, and the worst sums are above 4 GiB: 4,135 to 4,647 MiB with one federation worker and 5,127 to 6,151 MiB
  with two (ADR-0932), before the stored rows and the database. On such a host set `federation.worker.shards=1` and
  lower `server.client_api.max_key_backup_bytes_per_user`: each MiB less is about 3.7 MiB less at the peak.

## Installation

### Install from a distro package (recommended)

Tier 1 and Tier 2 CI produces `.deb`, `.rpm`, `.pkg`, and `.tgz` packages for
Ubuntu, Debian, Fedora, RHEL/AlmaLinux, OpenSUSE, FreeBSD, OpenBSD, and NetBSD.
The rolling `latest` GitHub prerelease is rebuilt on every push to `main`, and
each tagged release carries the same `.deb` and `.rpm` packages.

```sh
# Ubuntu example: use the package whose -ubuntuNN.NN suffix matches
# VERSION_ID in /etc/os-release (24.04, 26.04 or 26.10)
apt install ./merovingian_X.Y.Z_amd64-ubuntu26.04.deb

# Debian trixie example
apt install ./merovingian_X.Y.Z_amd64-debian13.deb

# Fedora example: use the RPM whose .fcNN tag matches `rpm -E %fedora`
dnf install merovingian-X.Y.Z-1.fc44.x86_64.rpm

# openSUSE example: .tumbleweed is Tumbleweed, .leap16 is Leap 16.0
zypper install merovingian-X.Y.Z-1.leap16.x86_64.rpm

# FreeBSD 15 example
pkg add merovingian-X.Y.Z-freebsd15.pkg

# OpenBSD and NetBSD: use the .tgz whose suffix names your release, from uname -r
pkg_add ./merovingian-X.Y.Z-openbsd7.8.tgz
```

A package installs only on the distribution release it was built on, because it
links against that release's libraries. There is one Ubuntu package each for
24.04 LTS, 26.04 LTS and 26.10, one Debian package for Debian 13, one RPM each for
Fedora 44 and 45, and one each for RHEL 10, openSUSE Tumbleweed and Leap 16.0. On any
other release, including Debian 12, use the static tarball below or build from source.

On FreeBSD and OpenBSD, the federation worker's in-process sandbox is not
available, so with the default settings the worker refuses to start and the
server exits with status 80. Choose one of:

- `security.federation.enabled=false`, to run a non-federating server, which
  starts no worker.
- `federation.worker.apply_hardening=false` and
  `federation.worker.allow_without_landlock=true`, only if you have confined the
  worker yourself, for example in a jail. Both are needed, because the worker
  checks Landlock first. The packaged rc.d script only selects the service user,
  and provides no jail, chroot or filesystem sandbox
  ([ADR-0041](adr/0041-refuse-to-start-the-federation-worker-unsandboxed.md)).

On FreeBSD, a federation worker that dies after startup cannot be restarted,
because the main process is by then in Capsicum capability mode. Federation
answers 503 until you restart the server
([ADR-0377](adr/0377-the-server-exits-when-its-federation-worker-cannot-start.md)).

A NetBSD server refuses to start, because NetBSD has no in-process confinement for
the thumbnail decoder
([ADR-0378](adr/0378-probe-elf-hardening-in-memory-and-keep-netbsd-refused.md)).
For the same reason the thumbnail worker refuses to decode on NetBSD, so there are no
thumbnails there (`404`) until the worker can be confined from outside the server
process
([ADR-0419](adr/0419-the-thumbnail-decoder-refuses-to-run-without-a-platform-sandbox.md)).

Linux packages create the `merovingian` system user and group, install the systemd
unit, and stage the example configuration at `/etc/merovingian/
merovingian.conf.example`.

The BSD packages create the same user and group, with `/var/db/merovingian` as its
home, and install an rc.d script that creates `/var/db/merovingian`,
`/var/log/merovingian` and `/var/run/merovingian`. They stage
`merovingian.conf.sample`, made from the BSD example
[`config/merovingian.conf.bsd.example`](../config/merovingian.conf.bsd.example), not
the Linux one. Each package fills in its own configuration directory, which is also
where the rc.d script looks for the config. Secret files belong in the same
directory, and the commented SQLite path points into `/var/db/merovingian`
([ADR-0738](adr/0738-one-bsd-example-config-whose-configuration-directory-each-package-fills-in.md)):

| System | Config the rc.d script reads | Secret files |
|---|---|---|
| FreeBSD | `/usr/local/etc/merovingian/merovingian.conf` | `/usr/local/etc/merovingian/` |
| OpenBSD | `/etc/merovingian/merovingian.conf` | `/etc/merovingian/` |
| NetBSD (pkgsrc) | `/usr/pkg/etc/merovingian/merovingian.conf` | `/usr/pkg/etc/merovingian/` |

On FreeBSD, create the file from the sample and enable the service:

```sh
cp /usr/local/etc/merovingian/merovingian.conf.sample \
   /usr/local/etc/merovingian/merovingian.conf
sysrc merovingian_enable=YES
```

On OpenBSD, `pkg_add` installs the sample. Copy it to
`/etc/merovingian/merovingian.conf` and run `rcctl enable merovingian`. Read the
federation worker note above before the first start on either system.

Wherever the steps below say `/etc/merovingian`, use your system's directory from the
table, and use `/var/db/merovingian` wherever they say `/var/lib/merovingian`.

### Install the portable static Linux tarball

For older Linux distributions, use the musl-linked tarball. It has no glibc or
runtime package dependencies.

```sh
tar xzf merovingian-X.Y.Z-linux-static-x86_64.tar.gz
cp merovingian-X.Y.Z-linux-static-x86_64/bin/merovingian-server /usr/local/bin/
cp merovingian-X.Y.Z-linux-static-x86_64/bin/merovingian-db-migrate /usr/local/bin/
install -d /usr/libexec/merovingian
cp merovingian-X.Y.Z-linux-static-x86_64/libexec/merovingian/merovingian-fed-worker \
   /usr/libexec/merovingian/
```

The tarball is built with the prefix `/usr`, so the server looks for the
federation worker at `/usr/libexec/merovingian/merovingian-fed-worker`. To put it
anywhere else, set `federation.worker.binary` to its path. The tarball carries no
thumbnail worker.

The static tarball does **not** receive automatic dependency security updates;
redeploy a new tarball to pick up OpenSSL/LibSodium/libcurl fixes.

#### Verifying release artifacts

Every release artifact is accompanied by a detached GPG signature (`.asc`), and
`SHA256SUMS` lists the SHA-256 of every artifact. Verification uses the maintainer signing key fingerprint
published in [`docs/release-process.md`](release-process.md):

```sh
# Import the release signing key.
gpg --keyserver keys.openpgp.org --recv-keys 66DFCC50187C8E46B5ED85FD92A3A264F0A7BE20

# Download the tarball and its signature, and SHA256SUMS and its signature,
# then verify both signatures.
gpg --verify merovingian-X.Y.Z-linux-static-x86_64.tar.gz.asc \
             merovingian-X.Y.Z-linux-static-x86_64.tar.gz
gpg --verify SHA256SUMS.asc SHA256SUMS

# Verify the checksum of every listed file downloaded here.
sha256sum --check --ignore-missing SHA256SUMS
```

A valid signature reports a "Good signature" from `The Merovingian Release
Signing Key`. An invalid or missing signature, or a mismatched checksum, is a
distribution failure: do not install the artifact.

### Build from source

The unified build script configures, compiles, and tests in one step:

```sh
sh scripts/setup-dev-env.sh      # install toolchain and configure build dir
python build.py linux             # on Windows: `python build.py vm` (Linux or FreeBSD VM) or `python build.py wsl`
```

After a successful build, the binaries are at:

- `build/src/merovingian-server`
- `build/src/merovingian-db-migrate`
- `build/src/federation_worker/merovingian-fed-worker`

For detailed platform-specific instructions, sanitizer builds, and packaging
commands, see [`docs/dev-environment.md`](dev-environment.md).

### Directory layout after installation

| Path | Purpose |
|---|---|
| `/etc/merovingian/` | Configuration files and secret files (master key, DB URI). |
| `/var/lib/merovingian/` | Database files (SQLite), runtime state, and federation queues. |
| `/var/log/merovingian/` | Diagnostic log files when `--log-file` is used. |
| `/usr/libexec/merovingian/` | Helper binaries (`merovingian-fed-worker`, thumbnail worker). |
| `/usr/bin/` | User-facing binaries (`merovingian-server`, `merovingian-db-migrate`). |

## Initial setup

### 1. Create the service user

Distro packages create this automatically. For a manual or static install:

```sh
groupadd -r merovingian
useradd -r -g merovingian -d /var/lib/merovingian \
        -s /sbin/nologin -c "Merovingian homeserver" merovingian
install -d -o merovingian -g merovingian -m 0750 /var/lib/merovingian
install -d -o merovingian -g merovingian -m 0750 /var/log/merovingian
```

### 2. Copy and edit the example configuration

```sh
install -d -m 0755 /etc/merovingian
install -m 0644 config/merovingian.conf.example /etc/merovingian/merovingian.conf
```

The three values that must match your deployment are:

```ini
server.name=example.org
server.public_baseurl=https://matrix.example.org
server.trusted_proxies=127.0.0.1
```

### 3. Generate the master key

The master key encrypts the Ed25519 signing secret before it is stored in the
database. Generate 32 random bytes and protect the file:

```sh
(umask 077; openssl rand -out /etc/merovingian/master-key 32)
chmod 0400 /etc/merovingian/master-key
chown merovingian:merovingian /etc/merovingian/master-key
```

Without a master key, fresh signing keys cannot be created; the server can only
load legacy plaintext keys for migration.

### 4. Configure the database

See [Database backends](#database-backends). For a quick evaluation, switch to
SQLite by uncommenting the SQLite block and commenting out the PostgreSQL keys.

### 5. Validate the configuration

```sh
merovingian-server --check-config /etc/merovingian/merovingian.conf
```

A clean validation exits with status `0`. A rejected key, unsafe permission,
or missing secret produces a clear message and a non-zero exit code.

### 6. Create the first admin account

Run this shell as the service account so the password file has the required
owner. Use a newly created private directory, not a predictable shared path:

```sh
umask 077
password_dir="$(mktemp -d)" || exit 1
chmod 0700 "$password_dir"
trap 'rm -f -- "$password_dir/password"; rmdir -- "$password_dir"' EXIT
openssl rand -base64 24 > "$password_dir/password"
chmod 0400 "$password_dir/password"
merovingian-server --config /etc/merovingian/merovingian.conf \
  --bootstrap-admin alice \
  --bootstrap-admin-password-file "$password_dir/password"
```

This creates `@alice:<server.name>` with admin privileges and then continues
running the server; it is not a one-shot command. The in-memory password buffer
is wiped immediately after the bootstrap attempt. Delete the file from another
service-account shell after the creation message, or stop the server to run the
cleanup trap. Public registration never grants admin privileges.

Then give the administrator a second factor. With the server stopped, as the
service account:

```sh
merovingian-server --config /etc/merovingian/merovingian.conf \
  --enrol-admin-totp alice \
  --admin-totp-uri-file "$password_dir/alice-totp"
```

Load the `otpauth://` URI in that file into an authenticator app (most read it
from a QR code: `qrencode -t ansiutf8 < "$password_dir/alice-totp"`), then delete
the file. Administrator authority needs a code from it (see [Admin API](#admin-api)).

## Configuration

The bootstrap configuration uses a simple `key=value` format. Full-line comments
start with `#`; inline trailing comments are not supported.

### Format rules

- One `key=value` pair per line.
- Blank lines are ignored.
- Lines beginning with `#` are ignored.
- Whitespace around keys and values is trimmed.
- Booleans must be exactly `true` or `false`.
- Unsigned integers contain digits only.
- Lists are comma-separated.
- Duplicate keys, unknown keys, and malformed lines are rejected.
- Files larger than 1 MiB or lines longer than 4 KiB are rejected.

### Configuration validation modes

```sh
# Validate without starting the server
merovingian-server --check-config /etc/merovingian/merovingian.conf

# Validate and print the startup summary, but do not bind listeners
merovingian-server --dry-run --config /etc/merovingian/merovingian.conf

# Plan whether a reload can be applied without a restart
merovingian-server --plan-config-reload current.conf next.conf
```

### Bootstrap exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success, help, version, successful config check, or successful reload plan |
| `64` | Usage error |
| `66` | Config file open/read failure |
| `78` | Config parse failure |
| `79` | Config validation failure |
| `80` | Runtime start error: hardening self-check refused start, runtime/federation-worker start failure, `--bootstrap-admin` failure, or `--after-restore` failure |
| `81` | Listener error: listener bind failure or signal-handler setup failure |

### Fail-closed startup

Startup rejects configuration before doing any runtime work — binding
listeners, scaffolding the database, or launching federation workers — when
parser or validation findings are present. `--check-config <path>` runs the
same file metadata, parser, validation, and secret-file permission checks,
but exits before the startup runtime summary.

Rejected cases include:

- unreadable or missing config path
- unsafe config file permissions, or unsafe existing secret file permissions
- oversized config file or config line
- duplicate, unknown, or malformed config keys
- invalid boolean or unsigned-integer values
- empty required server/listener/database values
- non-HTTPS public base URL
- malformed listener bind address
- a cleartext listener on a non-loopback interface
- a TLS listener without certificate/private-key paths, or a missing/unsafe
  configured certificate or private-key file
- open registration without a token requirement
- disabled default encryption for new rooms, or disabled direct-message
  encryption requirement
- invalid federation default policy, or deny-by-default federation without
  allowed servers
- malformed federation allowed/denied server entries
- disabled federation TLS validation or JSON signature verification
- missing private/loopback federation deny ranges
- invalid federation transaction size or remote timeout
- invalid media upload size
- disabled private-IP blocking for remote media fetches, or invalid media
  remote-fetch timeout
- trust-safety transport enabled without a policy server URL, a non-HTTPS
  policy server URL, or an invalid policy server timeout
- disabled sandboxed media decoding
- disabled token or event-content log redaction

### Size and duration value formats

Byte-size values accept a positive bounded size with one of these suffixes:
`B`, `KiB`, `MiB`, `GiB` (e.g. `security.media.max_upload_size=50MiB`).
Values such as `0MiB`, `50MB`, `-1MiB`, `50 MiB`, and `unbounded` are rejected.

Duration values accept a positive bounded duration with one of these
suffixes: `s`, `m` (e.g. `security.federation.remote_timeout=60s`). Values
such as `0s`, `30`, `30ms`, and `forever` are rejected.

### Configuration parameter reference

The complete, authoritative accepted-key list lives in
[`config/merovingian.conf.example`](../config/merovingian.conf.example). Its BSD
edition, [`config/merovingian.conf.bsd.example`](../config/merovingian.conf.bsd.example),
holds the same keys with BSD paths; a tooling test fails if the two drift apart. The
following sections describe each group and the situations in which you might
change them.

#### Server identity — `server.*`

| Key | Default | When to change |
|---|---|---|
| `server.name` | `example.org` | **Required.** The Matrix server name used in user IDs and federation. Must match the host part served by your reverse proxy. The shipped `config/merovingian.conf.example` sets `matrix.example.org`. |
| `server.public_baseurl` | `https://matrix.example.org` | **Required.** The HTTPS URL clients use. Must be HTTPS. With `server.oauth.enabled=true` it is also the OAuth issuer, and must have a host and no query, fragment or userinfo. |
| `server.trusted_proxies` | (empty) | **Required behind a reverse proxy.** Comma-separated list of proxy IPs whose `X-Forwarded-For` header is trusted for rate limiting. Without this, every client shares one per-IP bucket. The client is the rightmost `X-Forwarded-For` entry that is not itself a trusted proxy (ADR-0073), so a proxy may append to the header or overwrite it; list every proxy hop you control. The shipped example sets `127.0.0.1`. |

#### CORS policy — `server.cors.*`

| Key | Default | When to change |
|---|---|---|
| `server.cors.allowed_origins` | `*` | Change to an explicit origin list only when embedding web clients in a mixed-trust context. |
| `server.cors.allow_methods` | `GET, POST, PUT, DELETE, OPTIONS` | Change if you add non-standard client methods. |
| `server.cors.allow_headers` | `authorization, content-type` | Usually sufficient for Matrix clients. |
| `server.cors.allow_credentials` | `false` | Set `true` only with an explicit origin list; `*` plus `true` is rejected by the parser. |
| `server.cors.max_age` | `86400` | Preflight cache lifetime in seconds. |

> Your reverse proxy must **not** emit `Access-Control-Allow-*` headers for
> `/_matrix/` traffic. Merovingian emits them itself; duplicate values cause
> browser clients to fail with CORS errors.

Wildcard `*` is the safe default for Matrix because clients authenticate with
`Authorization: Bearer` tokens, not browser cookies. The parser rejects
`allow_credentials=true` combined with a wildcard origin, since the CORS spec
forbids that combination. CORS is **not** hot-reloadable — a change to any
`server.cors.*` key requires a restart.

#### HTTP transport — `server.http.*`

Controls the main request pool and HTTP/1.1 persistent connections
(keep-alive). A worker thread of the request pool is only ever given a
connection that has a request to read: new connections before their first
byte, and kept-alive connections between requests, are held by one connection
dispatcher thread, which closes a new connection that sends nothing within
5 seconds and a kept-alive one that stays idle for `keep_alive_idle_seconds`.
One client address may hold at most a quarter of the workers at once
(`request_threads / 4`, at least one); its further requests wait until one of
its own requests finishes, while other clients are served.

| Key | Default | When to change |
|---|---|---|
| `server.http.request_threads` | `32` | Threads in the main request pool that serves every listener, 4..256. Raise for a busy server with many cores; each client address may use a quarter of them, and remote directory and media proxying at most half. |
| `server.http.client_outbound_max_per_client` | `3` | Remote calls one client address may have in flight at once (directory, profile and key lookups, remote media without the fetch pool, and federated joins, knocks and leaves), 1..128, never more than `request_threads / 2`. Remote joins, knocks, leaves and invite rejections are also counted against the account, with the same number (ADR-0927). A call over it is answered `429 M_LIMIT_EXCEEDED` with `retry_after_ms`, except `/keys/query` and `/keys/claim`, which still answer locally and list the remote servers they could not ask in `failures`. Raise when many users share one address and no `server.trusted_proxies` entry tells them apart (ADR-0751). |
| `server.http.keep_alive` | `true` | Set `false` to restore strict one-request-per-connection behaviour (e.g. in front of a proxy that pools upstream connections itself). |
| `server.http.keep_alive_idle_seconds` | `15` | Idle window per kept-alive connection, seconds, 1..300. Raise for chatty API clients that re-use connections; lower to close idle connections sooner. |
| `server.http.keep_alive_max_connections` | `256` | Process-wide cap on connections parked awaiting a next request, 1..4096. Beyond the cap the server answers `Connection: close`. A parked connection holds no worker thread, so this bounds open descriptors and memory and need not match `request_threads`; raise it to let more clients re-use their connections. |
| `server.http.max_connections_per_ip` | `256` | Open connections one client may hold on the client and federation listeners, 1..65535. A further connection is closed at accept time, before a byte is read or a TLS handshake starts. Shared-address users also share this cap. |
| `server.http.ipv6_client_prefix_length` | `64` | Prefix length IPv6 clients are grouped by for the connection cap, the per-client worker share and the per-IP rate limiter, 1..128. `128` counts each address separately; a shorter prefix groups a whole allocation. |

The parser rejects pool sizes outside 4..256, idle windows outside 1..300
seconds, parked-connection caps outside 1..4096, per-IP caps outside 1..65535
and prefix lengths outside 1..128. These keys are read when the listeners start
and are **not** hot-reloadable — a change to any `server.http.*` key requires a
restart.

Fixed limits that are not configurable:

- a request head must arrive within 30 seconds, with no gap over 5 seconds;
- a request body may start slowly, but from 10 seconds into the body it must
  have arrived at an average of at least 16 KiB/s, or the server answers
  `408` and closes the connection;
- a media upload larger than 1 MiB is read only if its request carries a
  valid access token; otherwise the server answers `401`
  (`M_MISSING_TOKEN` / `M_UNKNOWN_TOKEN`) without reading the body and closes
  the connection;
- a connection is closed (`Connection: close` on the response) after 1 000
  requests or one hour, and clients open a new one.

**Behind a reverse proxy**, every client arrives from the proxy's address, so
addresses listed in `server.trusted_proxies` are exempt from the per-IP
connection cap and from the per-client worker share. Limit connections and
concurrent requests per client at the proxy (for example nginx `limit_conn`);
the per-IP rate limiter still applies to the forwarded client address.

#### Operational budgets

All settings below require a restart, including the federation workers. The runtime copies these policies at startup; SIGHUP does not reconstruct their consumers. Existing config files keep their explicit values after upgrade: update those values or remove the overrides to use the defaults in 0.12.19.

Client traffic has generic/media/sync/federation defaults of 600/120/3000/3000 requests per minute per source address. Login and registration retain 20/minute, administrative traffic retains 30/minute, key/device and room directory refinements allow 120/minute and thumbnails 240/minute. Explicit `client_rate_limits.per_ip`, `per_user` and `tier` overrides retain precedence. Several users behind one address share its bucket; prefer narrow prefix overrides when a particular route needs more capacity.

`server.client_api` budgets bound room timelines, paging, scan work, sliding-sync state and transient sessions. A higher timeline maximum allows a larger client-requested limit; it does not make the client request more messages automatically. Search context can multiply work by page size, so tune both together. A bounded `/sync` room list is not a capacity guarantee for a user's entire room set.

A page of the public room list ends early when the state events it is made from reach 4 MiB, whatever `max_public_rooms_page_size` says; `next_batch` continues it (ADR-0976). It also ends at 1 MiB of answer. In the first requests after a start a page or a search covers fewer rooms, until the server has read the state of the published rooms once (ADR-0981).

A sliding-sync connection also keeps at most 64 KiB of its request's lists, and one device's connections 256 KiB together; a list may name at most 16 `room_types`, 16 `not_room_types` and 16 ranges, and a `conn_id` or list name is at most 255 bytes. Over any of these the request is `400 M_INVALID_PARAM`. These are fixed limits, not configuration keys (ADR-0663). All that the connections of one user keep is limited to 128 MiB, and that of all users to 1 GiB. Over a limit the connections unused for the longest time are dropped, and their clients get a full response at the next request. Signing a device out drops its connections (ADR-0975).

Notification history retains the newest `max_notifications_retained_per_user` rows per user (default 1,000), including when push delivery is disabled. Raising retention preserves future rows; it cannot restore entries already pruned.

`max_create_room_invites` and `max_create_room_initial_state` limit the entries of one `POST /createRoom` (ADR-0316). Each entry stores one event while the server holds its global lock, so a request past either cap is refused with HTTP 400 `M_TOO_LARGE` before anything is stored. A user listed twice in `invite` is invited once, and the raw list length is what is counted.

The to-device queue is bounded in bytes as well as rows (ADR-0335). A queue is shared out per sender (a user of this server, or a remote server as a whole): once another sender is queued, one sender holds at most half of a device's or a user's budget and a message from a sender at that share evicts the sender's own oldest row; a message that finds the budget full evicts the oldest row of the sender holding the most, and is always queued (ADR-0674). `max_to_device_message_bytes` is the largest content one to-device message may have: a client `PUT /sendToDevice` with any message over it is refused with HTTP 413 `M_TOO_LARGE` and queues nothing, while an inbound `m.direct_to_device` EDU loses only the oversized message. `max_to_device_bytes_per_user_device` is the content bytes one `(user, device)` queue may hold; when a new message would pass it the device's oldest rows are evicted first, as `max_to_device_messages_per_user_device` does for rows. One `PUT /sendToDevice` may address at most 1,000 local devices (a `*` counts one per device) and is refused with 413 `M_TOO_LARGE` past that (ADR-0336). It may name at most 256 remote servers that share no room with the user, and is refused the same way past that (ADR-0924). A message larger than the byte budget could never be queued, so the validator refuses a message limit over the budget. `max_to_device_messages_per_user` and `max_to_device_bytes_per_user` bound all of one user's queues together; past either, the user's oldest rows are evicted first, whichever device holds them (ADR-0618).

A local user holds at most 1,024 invites and 32 MiB of them from other servers, with at most an eighth of each from one server, and one server may hold at most 16,384 invites and 64 MiB of them here in all, whatever the number of users, while all remote invites together may take at most 256 MiB (ADR-0707). An invite's `invite_room_state` may take at most 64 KiB. Past these an invite is answered 403 `M_FORBIDDEN` (400 `M_INVALID_PARAM` for an over-large `invite_room_state`). Invites from this server's own users are not counted. A user may have at most 128 knocks pending on rooms elsewhere, holding at most 2 MiB between them (ADR-0619, ADR-0708); a resident's `knock_room_state` keeps one entry for each state, the last. These limits are fixed.

Uploaded keys and room tags are bounded by fixed limits rather than configuration. A one-time or fallback key must be a string of 1 to 256 bytes or a key object (`key`, optional `signatures` object and boolean `fallback`) of at most 4 KiB, or `/keys/upload` answers 400 `M_BAD_JSON`; `device_keys`, each cross-signing key and each signed key of a signature upload may be at most 16 KiB, or the request answers 400 `M_TOO_LARGE` (ADR-0338). A room holds at most 100 tags per user, each tag's value at most 1 KiB, and a tag name at most 255 bytes (the spec's limit; 400 `M_INVALID_PARAM`); any account-data row, including the `m.tag` row the server writes itself, is at most 256 KiB (ADR-0339).

A room ID and a session ID of a key backup, a user ID and a key ID of a signature upload, and an account data type may
each be at most 255 bytes; a longer one is refused with 400 `M_INVALID_PARAM`. So may the event ID of a redaction, the
room ID or alias of a join or knock, and the room ID, user ID or server name of an administrator's policy rule or review
(ADR-0914), on the operator review route as on the client one. One `PUT /room_keys/keys` or
`PUT /room_keys/keys/{roomId}` holds at most 5,000 sessions, else 413
`M_TOO_LARGE` with nothing stored (ADR-0921).

A user, or a remote server as a whole, may send about 12,000 to-device messages to devices of this server in a minute,
where one to `*` counts once for each device. Past that `PUT /sendToDevice`, or the server's transaction, is answered 429
`M_LIMIT_EXCEEDED` until the minute has passed (ADR-0961). This is a fixed limit, not a configuration key.

Per-user caps bound end-to-end key material, filters, account data, push rules and room aliases. A request that would take a user over a cap is refused with HTTP 400 `M_TOO_LARGE` and stores nothing from that request; stored rows are never evicted to make room, so a client at its cap must delete or consume entries first. `max_one_time_keys_per_device` limits the one-time keys held for one device on `/keys/upload` (key IDs the device already holds are not counted twice, and a refused upload stores no device, one-time or fallback keys). `max_fallback_keys_per_device` limits the fallback keys held for one device. A device keeps one fallback key per algorithm, as the Matrix specification requires, and a new fallback key replaces the previous key of its algorithm, so the cap bounds the distinct algorithms (the key ID up to its first `:`); replacing the key of an algorithm the device already holds always succeeds, even on a device left above a lowered cap, which can add no algorithm until it is back under it (GHSA-3p9g-gpvx-2cx9, ADR-0594). `max_key_signatures_per_user` limits the distinct (target user, target key) pairs a user has signed through `/keys/signatures/upload`. `max_key_backup_sessions_per_user` limits the backed-up room-key sessions a user holds across all their backup versions, and `max_key_backup_versions_per_user` the versions themselves. A `PUT /room_keys/keys` (whole, per room or per session) is checked before anything is written and counts only the sessions it would add, so replacing a session already held is always accepted; one that would take the user over the cap is refused with `M_TOO_LARGE`, as is a `POST /room_keys/version` past the version cap. Deleting sessions or a version makes room (ADR-0606). `max_filters_per_user` limits the filters stored through `POST /user/{userId}/filter`, and each list of a filter (`types`, `not_types`, `senders`, `not_senders`, `rooms`, `not_rooms`, `event_fields`) may hold at most 100 entries, refused with `M_INVALID_PARAM` at upload and whenever a filter is used (ADR-0657); and `types` and `not_types` hold at most 16 patterns with a `*` before their last character between them (400 `M_INVALID_PARAM`, also for a filter stored by an earlier version; ADR-0922); a filter identical to one the user already stores (compared in canonical JSON form; new filters are stored in that form) returns the existing `filter_id` instead of storing a duplicate, even at the cap. `max_global_account_data_per_user` limits the global (non-room) account-data types a user stores through `PUT /user/{userId}/account_data/{type}`; updating a type the user already holds always succeeds, and room account data is not counted. `max_room_account_data_per_room` limits the account-data types a user stores for one room through `PUT /user/{userId}/rooms/{roomId}/account_data/{type}`; updating a held type always succeeds, the tags and read-marker APIs are never refused (their `m.tag` and `m.fully_read` rows still count), and the room must be one the user is or was a member of. The Matrix specification has no way to delete account data, so a user at either cap cannot make room: every new type is refused with `M_TOO_LARGE` until an operator raises the cap. `max_push_rules_per_user` limits the user-defined push rules (created through `PUT /pushrules/global/{kind}/{ruleId}`, counted across all five kinds) a user holds; a `PUT` that would create one more is refused with `M_TOO_LARGE`, updating an existing rule always succeeds, server-default rules are not counted, and deleting a rule makes room. `max_room_aliases_per_user` limits the room aliases a user has created through `PUT /directory/room/{roomAlias}` and `POST /createRoom` (`room_alias_name`), and `max_room_aliases_per_room` the aliases one room holds; a new alias past either is refused with `M_TOO_LARGE` and an alias that already exists keeps its old answer. A registered application service is exempt from the per-user cap only. Deleting an alias makes room. Two more per-user limits are fixed in code and have no configuration key (ADR-0582): a user holds at most 200 devices, and a login that would create a 201st is refused with HTTP 403 `M_FORBIDDEN` (logging in with a device the user already has still works; the user can delete a device to make room, nothing is evicted); and a device display name (`initial_device_display_name` on login and registration, `display_name` on a device rename) is at most 256 bytes, refused with HTTP 400 `M_TOO_LARGE` and never truncated.

The HTTP generic body cap and the client API body cap both apply to ordinary client JSON requests; raise both if necessary. Federation `/send` instead uses `security.federation.max_transaction_size`. Media uploads retain authenticated admission and their media-specific cap. Head byte/count limits remain enforced before bodies. `sync_max_in_flight` bounds parked, queued and running sync long-polls together and is not limited by `sync_threads`, because a parked wait holds no thread (ADR-0569, ADR-0570); each parked wait keeps its socket open, so a high value needs file-descriptor headroom. The per-device and per-user caps cannot exceed the global cap.

`security.federation.backfill.max_state_ids` and `max_auth_chain_ids` bound advertised lists, including events already in local storage. `max_auth_chain_ids` also bounds the entries of a `/event_auth` answer: above it the answer is refused whole, and so is one holding an entry that is not a well-formed PDU. `max_snapshot_events` bounds their unique union. `max_outbound_calls` bounds general recovery calls, `max_snapshot_outbound_calls` bounds event/auth-chain materialisation, and `max_total_outbound_calls` plus `timeout` are shared across the entire incoming PDU recovery. The deadline prevents new work and shortens HTTP timeouts; synchronous discovery, verification or database work already in progress is not preempted. Failed requests consume calls too; remote timeouts are shortened to the remaining deadline. `timeout` is the time for all PDUs of one `/send` together, and for one retry of a retained PDU (ADR-0949). None of these controls bypass signature, hash, authorization or server-ACL checks.

The default 65,536-ID caps cover the supplied 51,463-state/47,596-auth-chain response, but not necessarily the network work to fetch every uncached event. Recovery may still fail on call/time/body caps or remote errors. An ordinary PDU that is still unresolved after recovery is kept in the `deferred_pdus` table (at most 500 per room, 2,000 in total, 32 MiB of JSON; ADR-0896) and retried with a back-off from 30 seconds to one hour until it is placed, 10 retries have failed or 24 hours have passed (audit event `federation.pdu_deferral_expired`); a PDU dropped before R03 is not restored.

State resolution has a separate policy under `security.federation.state_resolution`, used for local events and federated events alike. Per-group capacity defaults to 65,536, aggregate submitted entries to 131,072, distinct/conflicted keys to 65,536 and auth-walk visits to 131,072. The aggregate limit prevents group count from multiplying the allowed work unchecked. Single-parent state bookkeeping reads the parent's state without fork resolution; these resolver budgets apply when merging forks. Increasing ID recovery alone would leave a large stored snapshot unable to merge under the previous 10,000-entry resolver ceiling.

Pending-join limits apply per room, except `pending_join_max_rooms`, which is process-wide. Together the default room/byte caps permit up to 128MiB of queued JSON plus object overhead. Larger queue/cache/push settings increase memory and outbound work. Application-service timeouts and response caps apply to all its outbound request types; HTTPS/SSRF and registration-namespace checks remain mandatory.

`server.client_api.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `max_sync_rooms` | `1000` | 1..10,000; the joined rooms one `/sync` serves (ADR-0654) |
| `max_sync_events_per_room` | `100` | 1..1,000 |
| `max_search_events_scanned` | `10000` | 1..1,000,000; a search also stops at 16 MiB of event JSON (ADR-0922) |
| `max_messages_events_examined` | `10000` | 1..1,000,000; also the rows `/context` (per side) and `/initialSync` examine (ADR-0656); a page also stops at 2 MiB of event JSON (ADR-0977). The same two limits hold for `/relations` (ADR-0990) |
| `max_messages_page_size` | `500` | 1..1,000 |
| `max_context_events` | `100` | 1..1,000 |
| `max_search_page_size` | `100` | 1..1,000 |
| `max_search_context_events` | `100` | 1..1,000; the contexts of one search share 40,000 rows and 4 MiB (ADR-0922) |
| `sliding_sync_max_timeline_limit` | `100` | 1..1,000 |
| `sliding_sync_max_room_subscriptions` | `100` | 1..4,096 (above 100 acts as 100: MSC4186 caps a request at 100 subscriptions) |
| `sliding_sync_max_required_state_entries` | `256` | 1..4,096 |
| `sliding_sync_connections_per_device` | `16` | 1..64 |
| `max_registration_validation_sessions` | `1024` | 1..65,536; for each of registration, third-party addresses and password reset (ADR-0973) |
| `max_registration_validation_sessions_per_remote` | `16` | 1..256; counted per client address as the rate limiter resolves it (ADR-0684). A password reset over either limit drops an older session and is never refused |
| `max_uia_sessions` | `2048` | 1..65,536; one owner holds at most 16, and a full pool answers a new challenge 429 (ADR-0683) |
| `max_safety_report_rows` | `1000` | 1..10,000 |
| `max_notifications_page_size` | `1000` | 1..10,000; a page also ends at 2 MiB of event JSON, with a `next_token` (ADR-0923) |
| `max_relations_page_size` | `500` | 1..1,000 |
| `max_public_rooms_page_size` | `1000` | 1..10,000 |
| `max_create_room_invites` | `100` | 1..10,000 |
| `max_create_room_initial_state` | `100` | 1..10,000 |
| `max_hierarchy_rooms` | `1000` | 1..10,000; a page also ends after 1 MiB of state read, about 300 ordinary rooms, or 131,072 JSON values, with a `next_batch` (ADR-0902, ADR-0981) |
| `max_threads_page_size` | `500` | 1..1,000 |
| `max_notifications_retained_per_user` | `1000` | 1..100,000 |
| `max_to_device_messages_per_user_device` | `10000` | 1..1,000,000 |
| `to_device_message_ttl_seconds` | `604800` | 1..31,536,000 |
| `max_to_device_message_bytes` | `65536` | 1..16,777,216 |
| `max_to_device_bytes_per_user_device` | `16777216` | 1..1,073,741,824 |
| `max_to_device_messages_per_user` | `50000` | 1..10,000,000 |
| `max_to_device_bytes_per_user` | `67108864` | 1..4,294,967,295 |
| `max_one_time_keys_per_device` | `1000` | 1..100,000 |
| `max_fallback_keys_per_device` | `16` | 1..1,024 |
| `max_key_signatures_per_user` | `10000` | 1..1,000,000 |
| `max_key_backup_sessions_per_user` | `500000` | 1..100,000,000 |
| `max_key_backup_versions_per_user` | `100` | 1..10,000 |
| `max_key_backup_bytes_per_user` | `268435456` | 1,048,576..1,073,741,824 (ADR-0931) |
| `max_filters_per_user` | `1000` | 1..100,000 |
| `max_global_account_data_per_user` | `1000` | 1..100,000 |
| `max_room_account_data_per_room` | `100` | 1..100,000 |
| `max_account_data_bytes_per_user` | `8388608` | 1,048,576..134,217,728 (ADR-0931) |
| `max_push_rules_per_user` | `200` | 1..10,000 |
| `max_room_aliases_per_user` | `100` | 1..100,000 |
| `max_room_aliases_per_room` | `100` | 1..100,000 |
| `max_body_size` | `1MiB` | 1 byte..64MiB |

`max_key_backup_bytes_per_user` counts the room IDs, session IDs and JSON of all the sessions a user has backed up, over
all backup versions, as they are written in an answer; only an ID with control characters, quotation marks or
backslashes takes more bytes there. The default, 256 MiB, holds about 297,000 sessions of an ordinary client. The server
keeps them in memory, so plan for this much for each user with a very large backup. When an upload would pass the limit,
the server refuses it with HTTP 400 `M_TOO_LARGE`, and the user's client stops backing up new message keys. What the
user sees depends on the client: a key backup that does not finish, an error, or nothing. Messages stay readable on the
devices that have the keys, and what is already backed up can still be restored. Better copies of keys that are already
in the backup are accepted up to a sixteenth above the limit. The server writes one warning for each refused upload:

    event=key_backup.upload_refused user_id=@alice:example.org reason=... held_bytes=268434912

Raise the limit and restart the server, or ask the user to delete a backup version they no longer need. Do this soon: a
user who loses all devices loses the keys that were not backed up.

`max_account_data_bytes_per_user` counts the room ID, type and content of all of a user's account data, with tags and
push rules, counted in the same way. Over it, a change that makes a row larger is refused with `M_TOO_LARGE`.

A user who is already above either limit when it is introduced or lowered loses nothing and is refused only growth. If
your users have key backups of more than about 297,000 sessions, raise `max_key_backup_bytes_per_user` before you
upgrade.

Large answers with this data share a limited amount of memory (ADR-0932). While many are being written, the server
answers a `/sync` or a restore of a backup with 429 and `retry_after_ms`. Clients wait and ask again. Answers with a
room's state or messages share it too (`/sync`, `/state`, `/members`, `/messages`, `/context`, `/search`, ADR-0936). A
user has at most two large answers in progress, at most one of them over 64 MiB of memory, and a client that reads one
very slowly is cut off after 60 s and 1 s more for each 128 KiB (ADR-0937).

A client that reads nothing of a response for 30 s is cut off too. Responses that wait for slow clients hold no thread.
Together they may take 512 MiB of memory; when that is full, the client with the most waiting loses one (ADR-0970).

`server.http.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `sync_threads` | `128` | 4..512 |
| `sync_max_in_flight` | `512` | 1..16,384 |
| `sync_max_per_user` | `4` | 1..64 |
| `sync_max_per_device` | `2` | 1..16 |
| `media_fetch_threads` | `16` | 1..256 |
| `media_fetch_max_in_flight` | `64` | 1..1,024 |
| `media_fetch_max_per_client` | `8` | 1..256 |
| `max_start_line_bytes` | `8192` | 1..8,192 |
| `max_header_bytes` | `32768` | 1..65,536 |
| `max_header_count` | `100` | 1..200 |
| `max_body_size` | `1MiB` | 1 byte..64MiB |

`server.push.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `max_pushers_per_delivery` | `25` | 1..256 |
| `max_in_flight_deliveries` | `256` | 1..4,096 |
| `max_pushers_per_user` | `20` | 1..1,000 |
| `gateway_failure_threshold` | `3` | 1..100 |
| `gateway_cooldown_seconds` | `300` | 1..86,400 |

`max_pushers_per_user` caps the distinct pushers (`app_id`, `pushkey`) one user may
register: `POST /pushers/set` refuses a new one beyond it with 400 `M_INVALID_PARAM`;
updating or deleting an existing pusher is always allowed. A gateway host (its
case-folded `host:port`) that cannot be reached `gateway_failure_threshold` times in a
row (a DNS, connection, TLS or timeout failure) is not contacted for
`gateway_cooldown_seconds`; after that one delivery per cooldown is let through as a
probe until one reaches it, and deliveries skipped meanwhile are logged
(`push.delivery.circuit_open`) and retried like failed ones (below). Any HTTP answer, a 5xx or 429 included, counts as
reaching the host: a gateway shared by many users is never closed to all of them
because it keeps refusing one user's pusher. The exception is an answer slower than half
of `total_timeout_seconds`, which counts against the host like an unreachable gateway
(`push.delivery.slow_gateway`): a gateway answering just inside the timeout would
otherwise hold a delivery slot as long as one that never answers. At most an eighth of
`max_in_flight_deliveries` requests are in flight to one gateway host, and a quarter to
one resolved address; a request over either is retried (below), not counted against the
host. A gateway's `rejected` list removes only
the pushers whose pushkeys it names. OUT-3, ADR-0151, ADR-0409.

A quarter of `max_in_flight_deliveries` (none under 4) is kept for recipients whose
gateway hosts have all answered promptly within the last hour, and one gateway host may
carry at most an eighth of the batches in flight; a batch over either waits like one
over the whole limit, so gateways that never answer cannot hold every slot. A gateway never reached since the
A gateway is proved by an answer within an eighth of `total_timeout_seconds`; one that answers more slowly (but within half) stops counting as reachable without being counted as a failed delivery, and while the reserve is in use one gateway host carries at most a thirty-second of the budget. ADR-0634, ADR-0721.

The in-flight limit counts recipient batches, not whole events: gateways for one
recipient run sequentially in that recipient's task. For global limit `G`, each
recipient can hold at most `G > 1 ? min(8, G - 1) : 1` batches. A batch stops contacting
gateways after twice `total_timeout_seconds` and queues the pushers it has not reached for
retry (`push.delivery.deferred`), so it holds its slot for that and one attempt. At `G=1`, delivery
is serial. See [ADR-0140](adr/0140-isolate-push-delivery-capacity-per-recipient.md).

A batch that finds no slot waits in memory for one. The senders take turns: each local user, and each
remote server, is one sender, so a user of this server who sends much to a large room does not hold up
the notifications of others. The users of one remote server share its turn, so there one can delay the others. At most
64 MiB wait, and 8,192 batches. Past that the sender with the most waiting loses the newest (`push.delivery.dropped`
with `scope=waiting_line`). A restart forgets what waits. ADR-0978.

A pusher may hold 4 KiB in the members of `data` other than `url` and `format`, and 2 KiB in each other text.
`POST /pushers/set` answers more with 400.

A notification the gateway answers with an HTTP error status, or that could not reach the
gateway, is sent again 5 seconds later, then after 10, 20 and so on up to 10 minutes, and given up
after 8 retries, about 20 minutes after the first attempt (`push.delivery.gave_up`). One
`push-retry` thread sends retries; they never hold a request thread. It takes due retries one
recipient at a time in turn, waits at most 10 seconds for a gateway to answer a retry, and
starts no attempt after 30 seconds of one run, leaving the rest queued for the next
(ADR-0410). At most 1,024 notifications
wait for a retry, 32 per recipient; past that a retry is dropped and logged
(`push.delivery.retry_dropped`). A pushkey the gateway rejects stops its retries along with its
pusher, and a retry whose pusher has been removed, or whose account has been deactivated, is
not sent. Deactivating an account deletes its pushers. Retries are kept in memory and do
not survive a restart. These limits are fixed. See
[ADR-0206](adr/0206-retry-failed-push-notifications-from-a-bounded-in-memory-queue.md).

`security.federation.backfill.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `max_missing_events` | `20` | 1..100 |
| `max_outbound_calls` | `16` | 1..256 |
| `max_state_ids` | `65536` | 1..262,144 |
| `max_auth_chain_ids` | `65536` | 1..262,144 |
| `max_snapshot_events` | `131072` | 1..524,288 |
| `max_snapshot_outbound_calls` | `256` | 1..4,096 |
| `max_total_outbound_calls` | `512` | 1..4,096 |
| `response_max_size` | `16MiB` | 1 byte..64MiB |
| `timeout` | `45s` | 1..300 seconds |

`security.federation.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `accepted_transaction_cache_entries` | `50000` | 1..1,000,000 |
| `audit_event_cache_entries` | `10000` | 1..1,000,000 |
| `key_resolution_cache_entries` | `16384` | 1..1,000,000 |
| `bad_signature_cache_entries` | `4096` | 1..1,000,000 |
| `pending_join_max_rooms` | `32` | 1..256 |
| `pending_join_max_pdus` | `32` | 1..4,096 |
| `outbound_queue_capacity` | `4096` | 1..65,536 places of 32 KiB; a transaction takes one for each started 32 KiB of its body |
| `outbound_max_retries` | `32` | 1..256 |
| `outbound_delivery_threads` | `4` | 1..64 |
| `pending_join_max_size` | `512KiB` | 1 byte..16MiB |
| `bad_signature_per_ip_rate` | `30/60s` | Positive N/Ws |

`security.federation.query.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `max_backfill_pdus` | `500` | 1..10,000 |
| `max_missing_events_pdus` | `100` | 1..1,000 |
| `max_missing_events_latest` | `100` | 1..1,000 |
| `max_missing_events_traversal` | `4096` | 1..100,000 |

`security.federation.state_resolution.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `max_state_groups` | `1000` | 1..4,096 |
| `max_state_tips_per_server` | `32` | 1..4,096 |
| `max_unprivileged_state_tips` | `128` | 1..4,096 |
| `max_events_per_state_group` | `65536` | 1..262,144 |
| `max_total_state_events` | `131072` | 1..1,048,576 |
| `max_conflicted_state_keys` | `65536` | 1..262,144 |
| `max_mainline_auth_chain_depth` | `10000` | 1..100,000 |
| `max_auth_chain_walk_events` | `131072` | 1..524,288 |

`max_state_groups` is the most distinct forward-extremity states one room's current state is resolved from, and the
most forward extremities a room holds before an accepted event with no `state_key` that cites none of them stops
becoming one (ADR-0374). Extremities that share a state group count once. When a room's extremities cannot be
resolved the server logs `state.current.refused` at warning level and keeps the current state it had (ADR-0375).

`max_state_tips_per_server` is how many of a room's forward extremities the events of one server may hold before a further
event of that server that cites none of them stops becoming one (ADR-0602). Such an event is stored and delivered but does
not change current state; a `send_join`, `send_leave` or `send_knock` past the limit is answered 503. Changing it needs a
restart.

`max_unprivileged_state_tips` is how many of a room's forward extremities the events of senders without power may hold
together, whatever their servers, before a further such event that cites none of them stops becoming one (ADR-0695). A
sender holds power when it may change the room's power levels or ban; it is exempt from this limit, and only
`max_state_tips_per_server` applies to it.
Changing it needs a restart.

`appservice.*`:

| Key suffix | Default | Valid range |
|---|---|---|
| `connect_timeout_seconds` | `10` | 1..120 |
| `total_timeout_seconds` | `30` | 1..300 |
| `response_max_size` | `16MiB` | 1 byte..64MiB |
| `max_queued_events` | `100000` | 1..10,000,000 |

Application-service connect timeout must not exceed its total timeout. Byte sizes accept the existing binary size syntax. Zero and unlimited values are rejected for these operational bounds. Matrix transaction maxima (50 PDUs/100 EDUs), event-format limits, cryptographic validity rules and parser/sandbox structural ceilings remain fixed. The defaults are deployment starting points, not a verified 100-user throughput promise.

#### TURN server — `server.turn.*`

VoIP clients request TURN relay credentials through
`GET /_matrix/client/v3/voip/turnServer`. When no TURN server is configured the
endpoint returns an empty JSON object so clients gracefully disable relay
support. Each answer the handler writes is logged under the `turn` module (`log_modules.turn`): an
issued credential at info, an unreadable shared secret file at error, and a
request answered `{}` at debug, naming the user and never a credential. The debug
line needs `--debug` as well as `log_modules.turn=debug`. A request refused for a
missing or expired access token never reaches the handler: it is logged under
`client_server` as `request.auth.rejected`. See
[log filtering](log-filtering.md#module-names).

| Key | Default | When to change |
|---|---|---|
| `server.turn.server` | (empty) | TURN server URI advertised to clients, e.g. `turn:turn.example.org:3478?transport=udp`. Leave empty to keep the endpoint returning `{}`. |
| `server.turn.uris` | (empty) | Several TURN URIs advertised in the order listed, e.g. `turn:turn.example.org:3478?transport=udp,turns:turn.example.org:5349?transport=tcp`. An alternative to `server.turn.server`, which stays for existing files; setting both is refused. The list uses the configuration's ordinary comma-separated syntax: whitespace around an entry and empty entries are ignored. Each entry is then checked, and refused (never repaired) unless it follows RFC 7065: `turn:` or `turns:` in lower case, a host (a name or IPv4 address of ASCII letters, digits, `.` and `-` that does not start or end with `.` or `-`, or a valid IPv6 address in square brackets such as `[2001:db8::1]`, with no zone identifier), an optional `:port` from 1 to 65535, and an optional `?transport=udp` or `?transport=tcp`. No user name, path, fragment or other query. An entry is at most 512 bytes of printable ASCII, may appear once, and the list holds at most 16 entries. A bad entry refuses the configuration. `server.turn.server` is not checked this way, so an existing value keeps working. TURN is on when either key is set (ADR-0821). |
| `server.turn.username` | (empty) | Static username issued to authenticated clients. Required when `server.turn.server` or `server.turn.uris` is set (unless `shared_secret_file` is used). |
| `server.turn.password` | (empty) | Static password issued alongside the username. Required when `server.turn.server` or `server.turn.uris` is set (unless `shared_secret_file` is used). |
| `server.turn.shared_secret_file` | (empty) | Path to an owner-read-only file (mode `0400`, as every secret file) holding the TURN server's `static-auth-secret`, for coturn run with `use-auth-secret`. Each client then gets its own credentials: username `<expiry>:<user_id>`, password the base64 HMAC-SHA1 of that username under the secret (the coturn REST API), valid for `ttl_seconds`. Cannot be combined with `username` and `password`: the configuration is refused if both are set. |
| `server.turn.ttl_seconds` | `86400` | Credential lifetime in seconds, 1..86400, advertised in the response, and with `shared_secret_file` the time until the username's expiry. A value above 86400 (24 hours) refuses the configuration, whether or not a TURN server is set: a shared-secret credential cannot be revoked, and CASA 2.2.3 requires it to expire within 24 hours ([CASA requirements](casa-requirements.md)). |

> **Security note.** With `server.turn.username` and `server.turn.password` the
> configured static credentials go to every authenticated client: only supply
> credentials that are acceptable for all users of this homeserver, or run a TURN
> server that does not require authentication. With `shared_secret_file` the
> secret never leaves the server; clients receive credentials that expire. The
> file is read on each request, wiped from memory after use and never logged;
> an unreadable or empty file makes the endpoint answer `500` and log an error.
> Set the same value as coturn's `static-auth-secret`, and keep
> `server.turn.ttl_seconds` at or below coturn's own limits.

#### Voice and video calls — `server.rtc.*` and `server.turn.*`

Merovingian does not carry call media. A call needs a media service you run beside it:

- **1:1 calls** need a TURN server such as coturn. Configure it with `server.turn.*` (above).
- **Group calls (MatrixRTC)** need a LiveKit SFU, and something that hands each caller a LiveKit token. Choose one:
  - **The built-in token service** (`server.rtc.livekit.url` and the keys beside it). This server issues the tokens
    itself (MSC4195), to users it finds joined to the room. You run LiveKit only.
  - **An external `lk-jwt-service`** (`server.rtc.livekit.service_url`). Element's service issues the tokens and
    checks who is calling through this server's OpenID endpoints
    (`/_matrix/client/v3/user/{userId}/openid/request_token` and the federation `openid/userinfo`), so it must be able
    to reach this server over HTTPS. Merovingian only tells clients where it is.

  The two cannot be combined: setting `service_url` together with any built-in key refuses the configuration.

##### The built-in token service — `server.rtc.livekit.*`

Set all four of `url`, `api_url`, `api_key` and `api_secret_file`, or none. A partial set refuses the configuration
(ADR-0829). Every key below requires a restart.

| Key | Default | When to change |
|---|---|---|
| `server.rtc.livekit.url` | (empty) | The SFU's WebSocket address that clients connect to, for example `wss://livekit.example.org`. It must be an absolute `wss` URL with a host, no user name or password, no query or `#fragment`, a path that does not end in `/`, and at most 2048 bytes. Clients are told this address, and a token request naming any other `url` for this server is refused. |
| `server.rtc.livekit.api_url` | (empty) | Where this server calls LiveKit's room service, for example `https://livekit.example.org`. `https`, or `http` only to `127.0.0.1` or `[::1]` when LiveKit runs on the same host; otherwise the same rules as `url`. Only this address is ever called (ADR-0830). |
| `server.rtc.livekit.api_key` | (empty) | The LiveKit API key, 1 to 128 ASCII letters, digits, `_`, `-` and `.`. |
| `server.rtc.livekit.api_secret_file` | (empty) | Path to an owner-read-only file (mode `0400`, as every secret file) holding the matching API secret, at least 32 bytes, on its first line. The file is read each time a token is signed and never kept in memory; the server refuses to start if its owner or mode is wrong. |
| `server.rtc.livekit.token_lifetime` | `3600s` | How long an issued token can be used to join, `60s` to `3600s` (or `1m` to `60m`). A participant already in the call stays in it after the token expires. |

What the service does:

- A client asks `POST /_matrix/client/v1/rtc/livekit/get_token` (or the unstable
  `/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token`) for a room. The caller must be joined to the
  room by this server's own current state; anyone else gets 403 `M_FORBIDDEN`, the same answer whether or not the room
  exists.
- Before answering, the server asks LiveKit to create the call's room (`CreateRoom`, at most 10 seconds, with a token
  of its own allowed only to create rooms). If LiveKit cannot be reached, the client gets 502 and no token.
- The token lets its holder join that one LiveKit room, publish and subscribe. It never grants room creation,
  administration or hidden participation. The LiveKit room name and participant identity are hashes (MSC4195), so the
  SFU does not learn Matrix user, device or room IDs.
- A user of another server joined to the room can get a token from this server for its SFU, through that user's
  server over federation (`POST /_matrix/federation/v1/rtc/livekit/get_token`). That token may subscribe but not
  publish, and no LiveKit call is made for it (ADR-0831).
- When a local user asks for a token for another server's SFU, this server relays the request to that server over
  federation, but only to a server it finds in the room.
- Token requests are rate limited per user (60 a minute by default; override with `client_rate_limits.per_user.<path>` for each path)
  and share the outbound-request budget of other client-triggered calls. Federated requests are limited per server by
  `security.federation.per_origin_request_rate`.
- The `livekit` logger records each issued or refused token with the user and room, never the token, the secret or
  the device.
- A client may hand this server its call membership's delayed leave
  (`POST /_matrix/client/v1/rtc/livekit/delegate_delayed_leave`, or the `io.element.msc4195` unstable path), so the
  leave is sent when it drops out of the call even if it vanishes without a word (ADR-0832). The delayed event must be
  the caller's own, scheduled, in a room the caller is joined to, with a delay of at least 5 minutes; a user holds at
  most 20 delegations, and asking is limited to 30 a minute per user. The `livekit-delegations` job asks LiveKit about
  each delegation every 30 seconds (`GetParticipant`, with a token of its own valid for that one room): while the
  participant is in the call it restarts the event once less than half the delay is left, and once LiveKit no longer
  shows the participant it sends the event at once. A participant never seen in the call is given 2 minutes to
  connect. If LiveKit cannot be reached nothing is restarted, so the event is sent by its own timer: a lost LiveKit
  ends memberships late, never early. Delegations survive a restart.
- To end memberships within seconds rather than within 30 seconds, point LiveKit's webhooks at this server:
  `webhook.urls: ["https://<your client address>/_merovingian/livekit/webhook"]` and `webhook.api_key: <api_key>` in
  LiveKit's configuration (ADR-0833). The path is served on the client listener only while the built-in service is on.
  A webhook is accepted only when signed by LiveKit with this API key and secret, for its exact body, and recent; it
  then only makes the job check that participant at once. A webhook never sends or restarts an event by itself, so a
  forged or replayed one can at most cause an early check. Without webhooks everything still works, 30 seconds slower.

With the service on, `GET /_matrix/client/v1/rtc/transports` lists `{"type":"livekit","url":"<server.rtc.livekit.url>"}`
and, on the stable path only, the same with type `m.livekit`. `/_matrix/client/versions` adds `org.matrix.msc4195`
and `org.matrix.msc4195.stable`. The `.well-known` `org.matrix.msc4143.rtc_foci` member is not served by the built-in
service, because the older clients that read it expect `lk-jwt-service`'s OpenID flow.

##### Running LiveKit beside Merovingian

The Linux packages (`.deb` and `.rpm`) set up a LiveKit SFU on the same host as the server, for the built-in token
service (ADR-0860). They do not ship LiveKit itself: you install `livekit-server` from LiveKit, and the packages give
you the rest.

- a `merovingian-livekit` system account, created on install, that the SFU runs as. It is never the `merovingian`
  account, so the SFU, which takes media from the internet, cannot read the homeserver's database, keys or secrets;
- the `merovingian-livekit` systemd service, installed disabled: neither package enables it, whatever the host's
  preset policy says;
- `/usr/sbin/merovingian-livekit-setup`, which creates the API key and secret both sides share;
- `/etc/merovingian/livekit.yaml.example`, a LiveKit configuration for this layout.

The BSD packages include none of this, because LiveKit publishes no BSD builds. On a Linux host that uses OpenRC
instead of systemd, which the packages do not set up, take the same pieces from the release tarball before step 1:
create a `merovingian-livekit` system account and group with no login shell, and install
`packaging/openrc/merovingian-livekit` as `/etc/init.d/merovingian-livekit` (mode `0755`),
`packaging/livekit/merovingian-livekit-setup` as `/usr/sbin/merovingian-livekit-setup` (mode `0755`) and
`config/livekit.yaml.example` as `/etc/merovingian/livekit.yaml.example`.

To set it up, as root:

1. Install `livekit-server` from [LiveKit's releases](https://github.com/livekit/livekit/releases) to
   `/usr/local/bin/livekit-server`, LiveKit's own install location, checking the release's checksum. For another
   location, give the service an `ExecStart=` drop-in (`systemctl edit merovingian-livekit`), or set
   `livekit_command` in `/etc/conf.d/merovingian-livekit` under OpenRC.
2. Run `merovingian-livekit-setup`. It writes `/etc/merovingian/livekit-secret` (owner `merovingian`, mode `0400`) and
   `/etc/merovingian/livekit-keys.yaml` (owner `merovingian-livekit`, mode `0400`), both holding one new 256-bit
   secret, and prints the `server.rtc.livekit.*` lines for `merovingian.conf` and the webhook `api_key`. It never
   prints the secret or passes it to another program on a command line, and never replaces either file. Run again, it
   checks that both files still have that owner and mode and hold the same secret, and prints the settings once more;
   it refuses a pair that fails either check. To replace the key and secret, stop both services, remove both files,
   run it again, put the new `api_key` it prints into `merovingian.conf` (and into `livekit.yaml`'s `webhook` block
   if you use webhooks), then start both services.
3. Copy `/etc/merovingian/livekit.yaml.example` to `/etc/merovingian/livekit.yaml` and read it through. It binds
   LiveKit's signalling port, 7880, to `127.0.0.1` only. It turns off `room.auto_create`, because this server creates
   every call's room before issuing a token for it (ADR-0830), so a token can only ever join a room this server made.
   To use webhooks (above), uncomment its `webhook` block and give it the printed API key and your client address.
4. Add the printed lines to `merovingian.conf`, with `server.rtc.livekit.url` set to the SFU's public `wss` address.
   `server.rtc.livekit.api_url` stays `http://127.0.0.1:7880`: this server calls LiveKit over loopback.
5. Serve the `wss` address from your TLS reverse proxy, passing WebSocket upgrades through to `http://127.0.0.1:7880`.
   Open TCP 7881 and UDP 50000–60000 in the firewall. Clients reach these media ports directly, not through the
   proxy, and LiveKit binds them on every address whatever `bind_addresses` says.
6. `systemctl enable --now merovingian-livekit` (or `rc-update add merovingian-livekit default` and
   `rc-service merovingian-livekit start`), then restart `merovingian`.

Under systemd the service runs with no capabilities, a read-only system, no home directory, no devices and the
`@system-service` system call set. The OpenRC script gives it only its own account, a `077` umask and an open-file
limit, none of the systemd unit's other restrictions; the account is then its only isolation from the homeserver.
LiveKit refuses a key file that others can read, and the setup helper makes both files owner-only.
Removing the package stops and disables the service. Purging it leaves the two key files and the account, as it leaves
`merovingian`'s.

##### An external `lk-jwt-service` — `server.rtc.livekit.service_url`

| Key | Default | When to change |
|---|---|---|
| `server.rtc.livekit.service_url` | (empty) | The HTTPS URL of your `lk-jwt-service`, for example `https://livekit-jwt.example.org/lk-jwt-service`. Empty means no external service is advertised. Clients build `<url>/sfu/get` and `<url>/get_token` by appending to it, so give the address without a trailing `/` and without a query: `https://host`, `https://host:8443` and `https://host/jwt` are accepted, `https://host/` and `https://host/jwt?x=1` are refused. It must be an absolute `https` URL with a host, no user name or password, no `#fragment`, no whitespace and at most 2048 bytes; anything else refuses the configuration. The server never contacts this URL. This key is reloadable. |

With the key set, an authenticated client reading `GET /_matrix/client/v1/rtc/transports` (or the older
`GET /_matrix/client/unstable/org.matrix.msc4143/rtc/transports`) learns a transport of type `livekit` with that
`livekit_service_url`, and `GET /.well-known/matrix/client` gains an `org.matrix.msc4143.rtc_foci` member with the same
entry, which clients built on the Rust SDK fall back to. `/_matrix/client/versions` always lists `org.matrix.msc4143`
and `org.matrix.msc4143.stable` (ADR-0822). The URL is shown to anyone who can read the well-known document, so give
it only an address you are happy to publish.

##### Delayed events — `server.delayed_events.*`

All four keys require a restart (they are copied into the runtime at start-up). The keys below are checked at
start-up; anything outside the range, or not a boolean or unsigned integer, refuses the configuration (ADR-0826).

| Key | Default | Range | Meaning |
|---|---|---|---|
| `server.delayed_events.enabled` | `true` | `true` or `false` | `false` stops new events being scheduled; events already scheduled are still sent and can still be managed. |
| `server.delayed_events.max_delay_ms` | `86400000` (24 hours) | `1000` to `2678400000` (31 days) | The longest delay accepted, in milliseconds. Element Call needs `3600000` (one hour) or more. |
| `server.delayed_events.max_scheduled_per_user` | `100` | `1` to `1000` | Scheduled events one user may hold. |
| `server.delayed_events.max_finalised_per_user` | `100` | `1` to `1000` | Finalised events kept per user (and for at most 7 days). |

##### Sticky events — `server.sticky_events.*`

Sticky events (MSC4354) are message events that a server keeps delivering to clients, and to other servers, until
they expire, for at most one hour. Element Call's `matrix_2_0` mode needs them for call membership; its default
`compatibility` mode does not. All three keys require a restart and are checked at start-up (ADR-0854).

| Key | Default | Range | Meaning |
|---|---|---|---|
| `server.sticky_events.enabled` | `true` | `true` or `false` | `false` refuses a sticky send with 403 and stops serving the sticky sections; events already stored are unchanged. |
| `server.sticky_events.max_per_sender` | `60` | `1` to `1000` | Unexpired sticky events one sender may hold across all rooms. Recording one more expires the sender's oldest. |
| `server.sticky_events.max_per_room` | `1000` | `1` to `10000` | Unexpired sticky events one room may hold, all senders together. Recording one more expires the oldest event of the server whose users hold the most in the room, so a server that floods a room displaces only its own (ADR-0857). This also bounds a room's classic `/sync` section (ADR-0858). |

##### Delayed events and call membership

A call member who loses connection should stop being listed. With delayed events (MSC4140) the client schedules the
"leave" of its own call membership and keeps restarting that timer while it is connected. If the client vanishes
(a crash or lost network), the timer runs out and the server sends the leave, so the participant is no longer listed.
Element Call asks for a delay of 18 seconds and restarts it every few seconds. Delayed events are on by default and
need no configuration. The keys that bound them are in the
[`server.delayed_events.*` table](#delayed-events-serverdelayed_events) above: `enabled`, `max_delay_ms`,
`max_scheduled_per_user` and `max_finalised_per_user`. Keep `max_delay_ms` at `3600000` (one hour) or more, because
Element Call uses a one-hour delay when the LiveKit service takes over the leave; a client whose delay is refused
joins without a delayed leave. The endpoints are listed in
[the client-server API reference](matrix-v1.19-client-server-api.md).

The wire shapes were taken from the source of Element Web 1.12.35, Element X 26.11.0, Element Call 0.28.2 and
`lk-jwt-service` 0.10.0 at those releases (ADR-0823). No real client has been run against this server yet.
With the built-in token service, a delegated leave is handled by this server itself (see
[the built-in token service](#the-built-in-token-service-serverrtclivekit) above). With an external `lk-jwt-service`,
0.10.0 manages a delegated leave as an application service acting for the user, so an operator who wants that
registers it as an application service whose user namespace covers the local users; see the
[application service section](#application-service-api-appservice).

What you will notice in operation (ADR-0824, ADR-0825):

- A due event is sent as the user and is authorised against the room when it is sent, not when it was scheduled.
- Events that fell due while the server was stopped are sent when it starts. A restart longer than a client's delay
  therefore ends call memberships, and the clients rejoin.
- A failed send is recorded and not retried. A suspended or locked account's delayed events fail.
- Deactivating an account deletes its delayed events.
- Setting `server.delayed_events.enabled` to `false` stops new scheduling; events already scheduled are still sent.
- Scheduling and management are rate limited per user and per address; the built-in values can be overridden with
  `client_rate_limits.*` (see [client rate limits](#client-rate-limits-client_rate_limits)).

Not provided: the listing endpoint (MSC4486) and sticky events (MSC4354). Element Call's `matrix_2_0` mode is
therefore not supported; the default `compatibility` mode is the one this serves.

#### OAuth 2.0 API — `server.oauth.*`

Merovingian has a built-in OAuth 2.0 API (Matrix v1.19 "OAuth 2.0 API"), which
clients such as Element X use to create accounts and log in through pages the
homeserver serves. It is **off by default**: `GET /_matrix/client/v1/auth_metadata`
and its unstable form `GET /_matrix/client/unstable/org.matrix.msc2965/auth_metadata`
answer `404 M_UNRECOGNIZED`, as the spec asks of a server without the API. With
`server.oauth.enabled=true` both answer the server metadata. In 1.1.0 the API
is being built in phases; this release serves the metadata, client
registration (`POST /_merovingian/oauth2/register`), the sign-in pages
(`/_merovingian/oauth2/authorize`, where a user signs in or creates an account
and allows the application), the token endpoint
(`POST /_merovingian/oauth2/token`, the authorization code and refresh grants)
revocation (`POST /_merovingian/oauth2/revoke`), the account pages
(`/_merovingian/account`) and, when turned on, the device authorization grant
(see [The device authorization grant](#the-device-authorization-grant)). Every authorisation asks
for the password; the server keeps no browser session for it. At most 10000
client registrations are held; once every held one is in use, a new client is
answered `503 temporarily_unavailable` until one is freed.

The account pages are where a user signed in through OAuth manages the account
(spec "Account management"; ADR-0796 to ADR-0798). The metadata names them as
`account_management_uri` and lists all six actions: the overview, the device
list, one device, signing a device out, deactivation and approving a
cross-signing reset. A user signs in there with the password (the same
throttle as `POST /login`) and gets a session of 15 minutes that is never
extended and is kept only in memory, so a restart signs every browser out of
the pages. The pages also change the password. A password change there signs
out every session of the account, in every application and on every device,
and keeps the devices; every application must sign in again. A password change,
a reset and a deactivation each end the user's account-page sessions.

A client signed in through OAuth asks for User-Interactive Authentication only
to replace its cross-signing keys. It is then sent to the account page
(`?action=org.matrix.cross_signing_reset`, the `m.oauth` stage), where the
user allows one reset within 10 minutes. The other User-Interactive
Authentication endpoints (`POST /account/password`, `/account/deactivate`,
`/account/3pid/add`, `DELETE /devices/{deviceId}`, `POST /delete_devices`,
`/login/get_token`) still answer an OAuth session `403 M_FORBIDDEN` naming the
account page (ADR-0794); the user does those things on the pages, except
adding an email address and minting a login token, which have no page yet.

An OAuth access token always expires: it lives
`security.access_token_lifetime_ms`, or one hour when that is `0` (ADR-0791),
and the client renews it with its refresh token.

No address is configured. The issuer is `server.public_baseurl` with one
trailing slash, and every endpoint is under it: `/_merovingian/oauth2/register`,
`/_merovingian/oauth2/authorize`, `/_merovingian/oauth2/token`,
`/_merovingian/oauth2/revoke`, `/_merovingian/oauth2/device`,
`/_merovingian/oauth2/link` and `/_merovingian/account` (ADR-0773). A reverse proxy in front of the server must
pass `/_merovingian/oauth2/` and `/_merovingian/account` through, as it does
`/_matrix/`.

| Key | Default | When to change |
|---|---|---|
| `server.oauth.enabled` | `false` | Set `true` to serve the OAuth 2.0 API. `server.public_baseurl` must then be an `https` URL with a host and no query, fragment or userinfo (a path is allowed), and `server.sso.authorization_url` must be empty. |
| `server.oauth.legacy_api_enabled` | `true` | Set `false` to stop the legacy login and registration API issuing new sessions to users (ADR-0813, ADR-0801). Refused unless `server.oauth.enabled=true`, so users always have a way to log in. See [Turning the legacy API off](#turning-the-legacy-api-off). |
| `server.oauth.device_grant_enabled` | `false` | Set `true` to serve the device authorization grant (RFC 8628): `POST /_merovingian/oauth2/device`, the code page `/_merovingian/oauth2/link` and the device code grant at the token endpoint, and the metadata lists the grant type and `device_authorization_endpoint`. Off, those routes are `404 M_UNRECOGNIZED` and the grant `unsupported_grant_type`. Refused unless `server.oauth.enabled=true`. See [The device authorization grant](#the-device-authorization-grant). |
| `server.oauth.hand_off_redirect_allowlist` | (empty) | Comma-separated places the hand-off from the legacy SSO redirect may send the browser: `https` origins (`https://app.example.com`, `https://app.example.com:8443`, nothing after the host or port) and bare private-use schemes (`io.element.app:`), in lower case. Never a URL prefix (ADR-0774). At most 32 entries, none twice. Refused unless `server.oauth.enabled=true`. Empty, any `https` address, a loopback `http` address or a private-use scheme is accepted. See [The hand-off for legacy clients](#the-hand-off-for-legacy-clients). |

The metadata offers `prompt=create` (`prompt_values_supported`) only while
`security.registration.enabled=true`: account creation through the pages
follows the legacy registration settings (ADR-0814).

Every `server.oauth.*` key needs a restart.

##### The device authorization grant

With `server.oauth.device_grant_enabled=true`, a device without a usable browser
(a television, a command-line client) can be signed in from another device
(RFC 8628; ADR-0804 to ADR-0806). The device asks
`POST /_merovingian/oauth2/device` for a code and shows the user a code such as
`BCDF-GHJK` and the address `/_merovingian/oauth2/link` (or a QR code of the
address with the code in it). The user opens it in any browser, enters the
code, signs in with the password, and allows or denies; the device polls the
token endpoint every 5 seconds and is signed in once the user allows. The page
never creates an account, and warns first that a different device is being
signed in: someone who sends a user a code is asking to be let into that
account, so turn the grant on only if your users need it.

- A code lives 10 minutes and works once.
- At most 4096 device sign-ins are in progress at once, and 8 from one client
  address; past either the device is answered `503 temporarily_unavailable`.
- Five wrong codes entered from one client address in 10 minutes block that
  address until the 10 minutes end (`429` with `Retry-After`, the right code
  included). Behind a shared address (a carrier NAT, an office) this blocks
  everyone there; the log line is `oauth.device.throttled`.
- One browser at a time signs in with a code. Another browser entering it is
  answered `409` until the first has been idle for two minutes, after which the
  second takes over and the first can no longer answer.
- A restart ends every device sign-in in progress.

The pages and the token endpoint share the `auth_sensitive` rate limit of their
address (20 a minute), so a device polling from the same network as the
browser leaves about 8 requests a minute for the pages.

##### The hand-off for legacy clients

With `server.oauth.enabled=true` and `server.oauth.legacy_api_enabled=true` (the
default), clients that know only the legacy API are sent to this server's own
sign-in pages (ADR-0802). `GET /_matrix/client/v3/login` adds `m.login.sso`
with `"oauth_aware_preferred": true`, and `m.login.token` when
`security.login_token.enabled` did not already add it; `m.login.password` stays.
`GET /_matrix/client/v3/login/sso/redirect` (and `/{idpId}`, whatever the ID)
needs a `redirectUrl`:

- `https://` with a host; `http://` only to `localhost`, `127.0.0.1` or
  `[::1]`; or a private-use scheme holding a `.` (`io.element.app:/callback`).
  Anything else, and an address `server.oauth.hand_off_redirect_allowlist`
  does not list when it is set, gets a 400 page and no redirect.
- `action=register` opens the registration page (when registration is open);
  anything else the sign-in page.
- After the password, a confirmation page names the account and where the
  browser goes next. Continue sends the browser there with a `loginToken` that
  works once, within 30 seconds; Cancel sends it nowhere.

#### Turning the legacy API off

With `server.oauth.legacy_api_enabled=false` users sign in and register only
through the OAuth 2.0 API (ADR-0801):

| Request | Answer |
|---|---|
| `GET /_matrix/client/v3/login` | `404 M_UNRECOGNIZED` |
| `POST /_matrix/client/v3/login`, a user's login of any type | `404 M_UNRECOGNIZED` |
| `POST /_matrix/client/v3/login`, `m.login.application_service` | `400 M_APPSERVICE_LOGIN_UNSUPPORTED` |
| `POST /_matrix/client/v3/register`, a user | `403 M_FORBIDDEN` |
| `POST /_matrix/client/v3/register`, an application service without `"inhibit_login": true` | `400 M_APPSERVICE_LOGIN_UNSUPPORTED`, nothing created |
| `POST /_matrix/client/v3/register`, an application service with `"inhibit_login": true` | served as before |
| `GET /_matrix/client/v3/login/sso/redirect` and `/{idpId}` | `404 M_UNRECOGNIZED`; no hand-off |
| `POST /_matrix/client/v1/login/get_token` | `404 M_UNRECOGNIZED`; `m.get_login_token` reports `enabled: false` |

Unchanged: every session already issued, with `/refresh`, `/logout`,
`/logout/all`, User-Interactive Authentication and every authenticated
endpoint; `GET /register/available`; the registration token validity check;
the email and phone token requests; and password reset by email. An
application service must send `"inhibit_login": true` when it registers a
user, and acts as its users with its `as_token`.

**`server.oidc.*` is refused.** Before 1.1.0 these keys made `auth_metadata`
advertise an external authorisation server that Merovingian could not log
anyone in through. A configuration that still sets any `server.oidc.*` key does
not start; the message names `server.oauth.enabled`. Delete those lines, and set
`server.oauth.enabled=true` if you want the built-in API (ADR-0816).

#### Identity Service API — `server.identity_server.*`

Used for 3PID (email/phone) invites, binds, unbinds, and `requestToken`
flows. With `trusted_servers` empty (the default) every operation that needs
an identity server fails closed rather than silently minting tokens locally.

Merovingian cannot send email or SMS itself, so a user can add an email address
or phone number to their account only through a trusted identity server: the
client asks for the validation token with `id_server` and `id_access_token`,
the identity server messages the user, and the address is added only once the
identity server confirms the user completed validation. Without a trusted
identity server the `requestToken` endpoints answer
`M_THREEPID_MEDIUM_NOT_SUPPORTED` and adding an email address or phone number
is not possible. 3PIDs are not used for login or password reset.

| Key | Default | When to change |
|---|---|---|
| `server.identity_server.trusted_servers` | (empty) | Comma-separated allow-list of identity server base URLs (must be HTTPS). A 3PID operation naming an `id_server` outside this list is refused. |
| `server.identity_server.allowed_bind_domains` | (empty) | Comma-separated email domains this server may tell an identity server about (ADR-0498). Empty restricts nothing. When set, an email address on any other domain (exact match, letter case ignored, subdomains do not match) is refused with `403 M_THREEPID_DENIED` on the identity-server `requestToken`, bind and 3PID invite paths. msisdn numbers have no domain and are not restricted, and `POST /account/3pid/add` (verified locally, nothing bound on an identity server) is outside this key, so it is **not** a limit on every email a user may add. Entries are bare domains: one that is empty or holds `@`, `*` or whitespace is a start-up configuration error. |
| `server.identity_server.connect_timeout_seconds` | `10` | Outbound connect timeout for identity server HTTP calls. |
| `server.identity_server.total_timeout_seconds` | `30` | Outbound total timeout for identity server HTTP calls. Must be `>=` `connect_timeout_seconds`. |

#### Push notifications — `server.push.*`

Push Gateway API delivery (Matrix v1.19 push-gateway-api / CS API
push-notifications module) is **disabled by default** — pushers can still be
registered via `POST /pushers/set`, but no notification is ever sent to a
gateway until `server.push.enabled=true`. Like the other opt-in features, this
means merging this capability cannot start sending traffic to
client-supplied gateway URLs on upgrade.

| Key | Default | When to change |
|---|---|---|
| `server.push.enabled` | `false` | Set `true` to actually deliver notifications to registered pushers' gateways. |
| `server.push.connect_timeout_seconds` | `10` | Outbound connect timeout when contacting a pusher's gateway URL (client-supplied, untrusted). |
| `server.push.total_timeout_seconds` | `30` | Outbound total timeout for a gateway push request. Must be `>=` `connect_timeout_seconds`. |
| `server.push.allowed_gateway_hosts` | `matrix.org` | The push gateway hosts a pusher may name, comma-separated. Add the gateway of each client your users run; an empty value refuses every `http` pusher. **Requires restart.** See below. |

**Push gateway allowlist (CASA 7.1.2, ADR-0889).** The Push Gateway API gives a gateway
no way to show that it wants this server's notifications, so the server sends only to
gateway hosts the operator lists. `POST /pushers/set` refuses a pusher whose `data.url`
names any other host with `400 M_INVALID_PARAM`, whether or not push is enabled. A pusher
stored before its host was taken off the list stays (the user can still delete it) but
is never sent to: each skipped delivery is logged at warning level as
`push.delivery.gateway_not_allowed` and is not retried.

Each entry is a lowercase host name, not an IP address, with no scheme, port, path,
wildcard or trailing dot; at most 64 entries, none repeated. The server refuses to start with any other entry.
A pusher's host matches only an entry that is exactly the same name, in any case and on
any port: listing `example.org` does not allow `push.example.org`. A listed host is still
resolved through the SSRF filter, so listing a host never lets the server reach a
private, loopback or link-local address.

The default, `matrix.org`, is the gateway Element X uses on iOS and on Android with
Firebase. Element X with UnifiedPush defaults to `matrix.gateway.unifiedpush.org`, and a
UnifiedPush distributor such as ntfy can name its own server: list those hosts if your
users need them, for example
`server.push.allowed_gateway_hosts=matrix.org,matrix.gateway.unifiedpush.org,ntfy.example.org`.

#### Presence — `presence.*`

Presence (Matrix v1.19 CS API "Presence", SS API `m.presence`) is **on by default**: a user's
state (`online`, `unavailable` or `offline`, with an optional status message) is stored, shown to
the users who share a room with them in `/sync` (`presence.events`) and by
`GET /presence/{userId}/status`, and sent to other servers that share a room with them as an
`m.presence` EDU. `PUT /presence/{userId}/status` sets it, and so does `/sync`: omitting
`set_presence` marks the user online, `unavailable` marks them idle, `offline` leaves it as it
is. A device that synced online in the last 5 minutes keeps the user online while another of their devices syncs
`unavailable`; a sync from that device with `set_presence=offline` ends its hold at once. A user's presence changes at
most once every 5 seconds: a later change by `/sync` in that time is ignored, and `PUT /presence` answers `429` with
`retry_after_ms`. While as many accounts as the server tracks (65,536) have all changed in the last 5 seconds, a change
by any other account is refused the same way (`too many accounts are changing presence`) until the soonest of those
5 seconds ends. With that many accounts tracked and some of them not changed lately, a new one takes the place of the
account whose devices went quiet soonest instead, which loses its online hold until it next syncs. Both are logged by
the warning `presence.tracker.full`, at most once a minute. The server's own idle
change (an online user inactive for 5 minutes becomes `unavailable`) is not limited and does not start those 5 seconds.
Presence reaches only users who share a joined room with the user; anyone else asking for it gets `403 M_FORBIDDEN`, as
for a user who does not exist.

| Key | Default | When to change |
|---|---|---|
| `presence.enabled` | `true` | Set `false` to track no presence at all. `GET /presence/{userId}/status` then answers `404 M_NOT_FOUND`, `PUT` answers `200` and keeps nothing, `/sync` carries no presence events and does not mark anyone online, no `m.presence` EDU is sent, and one that arrives is dropped. **Requires restart.** |

A status message is at most 1024 UTF-8 bytes. An inbound `m.presence` EDU is kept only for a user
of the server that sent it who shares a joined room with a user of this server, and only its first
100 entries are looked at.

#### Email notifications — `server.email.*`

The same relay sends the **password-reset code** (ADR-0481): with `server.email.smtp_url` set, a user who cannot sign
in can reset the password from their client (`m.login.email.identity`, an 8-character code emailed to an address on the
account). The message holds the code and the server name only, and the endpoint answers alike whether or not an account
holds the address. Without a relay `POST /account/password/email/requestToken` is `400 M_THREEPID_MEDIUM_NOT_SUPPORTED`.
Phone-number reset is not supported (no SMS).
A reset mail goes to one address at most ten times a day, whoever asks: the first five at least a minute apart, each later
one 4 hours after the one before, and at most three for one client address. A mail that the relay was never handed does
not count, unless its send ended with an internal error: the server cannot tell then whether the relay has the mail, so
it counts (ADR-0996). The log shows such an error as `password_reset.mail_failed` with "the send threw", unless the
server cannot write the line either, such as for want of memory. A locked account is sent none, and its password cannot
be reset; a suspended one can. A request that may not send a mail is still answered as usual. Every code mailed in the
last 15 minutes is good in any session for the address (ADR-0973).

Email pushers (`kind: "email"` in `POST /pushers/set`) are **refused unless
`server.email.smtp_url` is set**; the section is independent of
`server.push.enabled`. Only an email address already added to the account as a
3PID can receive notification emails, and an email carries only an unread count,
never message content, room names or sender names. When the server stopped counting early, the email says "At least N
unread notifications", or gives no number (ADR-0904). Every key requires a restart.

The libcurl the server links must support `smtp`/`smtps`; the server refuses to start with a
relay it cannot speak. RHEL 10, AlmaLinux 10 and Fedora install `libcurl-minimal` by default,
which has no SMTP: replace it with the full library (`dnf swap libcurl-minimal libcurl`) before
setting `smtp_url`. `curl --version` lists the protocols on its `Protocols:` line.

| Key | Default | When to change |
|---|---|---|
| `server.email.smtp_url` | empty | `smtps://host[:port]` (TLS from the first byte, port 465) or `smtp://host[:port]` (STARTTLS, port 587). No userinfo, path or query. Empty disables email pushers. |
| `server.email.require_tls` | `true` | Set `false` only for a cleartext `smtp://` relay at a loopback IP literal (`127.0.0.0/8` or `[::1]`, a local MTA) with no credentials. A name such as `localhost` does not qualify. |
| `server.email.from` | empty | Envelope sender and `From:` address, a plain `local@domain`. Required when `smtp_url` is set. |
| `server.email.username` | empty | SMTP AUTH user name (printable ASCII, no spaces, at most 256 bytes). Set together with `password_file`. |
| `server.email.password_file` | empty | Owner-only file holding the SMTP AUTH password, read for each email. Set together with `username`. |
| `server.email.connect_timeout_seconds` | `10` | Outbound connect timeout for the relay (1..300). |
| `server.email.total_timeout_seconds` | `30` | Outbound total timeout for one email (1..600). Must be `>=` `connect_timeout_seconds`. |
| `server.email.notification_delay_seconds` | `600` | Seconds after a notification before the email is sent (0..86,400). If the user has read everything by then, none is sent. |
| `server.email.notification_throttle_seconds` | `3600` | Least time between two emails to one address (0..604,800). |

#### SSO login — `server.sso.*`

`m.login.sso` is **disabled by default**; `GET /login` does not advertise it
and `GET /login/sso/redirect[/{idpId}]` returns 404 until `server.sso.
enabled=true` *and* both `authorization_url` and `redirect_url_allowlist`
are populated — a half-configured setup (e.g. `enabled=true` with an empty
allowlist) is rejected at config-parse time rather than shipping a flow
that advertises itself but then 400s every redirect. Merovingian does not
itself implement an external SSO protocol (CAS/SAML/OIDC) —
`authorization_url` points at that external system, and completing the
round trip into a usable login token is the job of the operator's own
external-IdP adapter calling `homeserver::complete_sso_login`; see
`docs/auth-identity.md` ("SSO login").

`redirect_url_allowlist` is a **security-critical** setting: a client's
`redirectUrl` query parameter on `/login/sso/redirect` is attacker
-controlled input, and every entry not covered by this allowlist is
rejected before any redirect (or later, a login token) is ever sent there —
see `docs/threat-model.md` ("Open redirect and login-token exfiltration via
SSO redirectUrl"). List HTTPS URL prefixes, not bare domains — an entry
matches any `redirectUrl` that starts with it.

`identity_providers` entries are configured with dotted keys of the form
`server.sso.identity_providers.<idpId>.<field>`, where `<idpId>` is the
opaque provider id (may itself contain dots, e.g.
`com.example.idp.github`) and `<field>` is one of `name` (required),
`icon` (optional `mxc://` URI), or `brand` (optional).

| Key | Default | When to change |
|---|---|---|
| `server.sso.enabled` | `false` | Set `true` once `authorization_url` and `redirect_url_allowlist` are configured. |
| `server.sso.authorization_url` | (empty) | **Required when enabled.** HTTPS entry point of the external SSO system `/login/sso/redirect[/{idpId}]` redirects the browser to. |
| `server.sso.redirect_url_allowlist` | (empty) | **Required when enabled.** Comma-separated HTTPS URL prefixes a client's `redirectUrl` must start with to be accepted. |
| `server.sso.identity_providers.<idpId>.name` | (empty) | **Required per IdP.** Human-readable name shown to the user. |
| `server.sso.identity_providers.<idpId>.icon` | (empty) | Optional `mxc://` URI for the IdP's icon. |
| `server.sso.identity_providers.<idpId>.brand` | (empty) | Optional UI brand hint (see the spec's IdP brand registry). |

#### Listeners — `listeners.client.*`, `listeners.federation.*` and `listeners.admin.*`

| Key | Default | When to change |
|---|---|---|
| `listeners.client.bind` | `127.0.0.1:8008` | Client-server API and media. |
| `listeners.client.tls` | `false` | Set `true` only if binding to a public interface without a reverse proxy. |
| `listeners.client.reverse_proxy` | `true` | Set `false` for a direct public TLS listener; must be `true` for loopback cleartext. |
| `listeners.client.tls_certificate_file` | (empty) | Required when `tls=true`. |
| `listeners.client.tls_private_key_file` | (empty) | Required when `tls=true`. |
| `listeners.federation.bind` | `127.0.0.1:8009` | Federation and key API. Must be separate from the client listener. |
| `listeners.federation.tls` | `false` | Set `true` only for direct public federation without a proxy. |
| `listeners.federation.reverse_proxy` | `true` | Set `false` for a direct public TLS listener; must be `true` for loopback cleartext. |
| `listeners.federation.tls_certificate_file` | (empty) | Required when federation TLS is enabled. |
| `listeners.federation.tls_private_key_file` | (empty) | Required when federation TLS is enabled. |
| `listeners.admin.enabled` | `true` | The operator routes' own listener (ADR-0887). Set `false` to serve no operator route at all. |
| `listeners.admin.bind` | `127.0.0.1:8010` | The only place `/_merovingian/admin/*` is served. Cleartext only on `127.0.0.1` or `[::1]`; any other loopback or private address (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) needs `listeners.admin.tls=true`. A public, wildcard, link-local or host name bind, or the bind of another listener, is refused at start-up. Write an IPv6 address in brackets. |
| `listeners.admin.tls` | `false` | Set `true` to bind a private address, for example to scrape metrics over a private network. |
| `listeners.admin.tls_certificate_file` | (empty) | Required when `listeners.admin.tls=true`. |
| `listeners.admin.tls_private_key_file` | (empty) | Required when `listeners.admin.tls=true`; owner-only like the other keys. |
| `listeners.admin.metrics_token_file` | (empty) | Optional. An owner-only (`0400`) file holding one line of 32 to 256 printable characters: the scrape token. It reads `GET /_merovingian/admin/metrics`, `/media/metrics` and `/health` on the admin listener, and nothing else. A file that cannot be read, or with looser permissions, stops start-up. |
| `listeners.max_queued_connections` | `1024` | Accepted connections allowed to wait for their first request before new ones are refused. `0` disables the cap. |

`listeners.max_queued_connections` bounds how many accepted connections may be
waiting, at once, for their first request (they are held by the connection
dispatcher, not by worker threads). Without a cap a connection flood grows
that set until the process runs out of descriptors or memory. Past the cap a
new connection is closed immediately, which sheds load in the one way the
client can observe and retry. Raise it if legitimate bursts are being refused;
lower it to shed load sooner under a smaller memory budget. One client
address may hold at most a sixteenth of the cap (and of `server.http.keep_alive_max_connections`), so a few
addresses cannot fill it for everyone; a trusted reverse proxy is exempt (ADR-0719). The long-poll
`/sync` pool's queue uses the same bound. The reload plan classifies this setting
as reloadable, though the live reload control path is not yet wired; restart the
server to apply a changed value today.

A listener with `tls=false` must bind to a loopback address (`127.0.0.1`,
`localhost`, `::1`, or `[::1]`) **and** declare `reverse_proxy=true`, which is
Merovingian's default and matches a reverse-proxy deployment. A non-loopback
(public) listener must use TLS with `reverse_proxy=false`. When `tls=true`
both `tls_certificate_file` and `tls_private_key_file` must be set:

```ini
# Direct public client listener (no reverse proxy)
listeners.client.bind=0.0.0.0:8443
listeners.client.tls=true
listeners.client.reverse_proxy=false
listeners.client.tls_certificate_file=/etc/merovingian/client.pem
listeners.client.tls_private_key_file=/etc/merovingian/client.key

# Direct public federation listener (no reverse proxy)
listeners.federation.bind=0.0.0.0:8448
listeners.federation.tls=true
listeners.federation.reverse_proxy=false
listeners.federation.tls_certificate_file=/etc/merovingian/federation.pem
listeners.federation.tls_private_key_file=/etc/merovingian/federation.key
```

Configured certificate files must be regular, non-executable, and not
group/other-writable. Configured private-key files must additionally be
owner-only: a regular file (not a symlink) owned by the service user with mode
`0400`. The key is read through the descriptor that was checked, so it cannot be
swapped between the check and the load (ISO-7). Startup loads the certificate chain and private key, verifies
the key matches the certificate, and fails closed if OpenSSL rejects either
file. The client listener defaults to `127.0.0.1:8008`; the federation
listener defaults to `127.0.0.1:8009` so a reverse proxy can own the public
federation port `8448`.

#### Database — `database.*`

| Key | Default | When to change |
|---|---|---|
| `database.backend` | `postgresql` | Set to `sqlite` for development/evaluation. Only `postgresql` and `sqlite` are accepted; only one backend line is allowed. |
| `database.uri_file` | `/etc/merovingian/db-uri` | Path to an owner-only file containing the PostgreSQL URI. |
| `database.role` | `runtime` | Use `migration` only with `merovingian-db-migrate`. |
| `database.migration_role` | (empty) | PostgreSQL role assumed for the DDL/migration phase only. Must be set together with `database.runtime_role`. |
| `database.runtime_role` | (empty) | PostgreSQL role assumed to serve requests, dropping DDL rights. Both empty issues no `SET ROLE`, leaving an existing single-role deployment unchanged. |
| `database.pool_size` | `16` | PostgreSQL connections persisted writes keep and use at once; a write waits for a free one rather than opening another (DB-7, ADR-0154). SQLite writes always share one connection, since SQLite runs one write at a time (ADR-0834). Requires restart. |
| `database.sqlite_path` | `/var/lib/merovingian/merovingian.sqlite3` | Path for SQLite single-file store. Commented out in the shipped example, which defaults to PostgreSQL. The file itself must not be a symlink and is created `0600`; missing directories are created `0700`. Directories that already exist may be symlinks (for example `/var/lib/merovingian` pointing at a data volume). |

#### PostgreSQL TLS admission

Non-local PostgreSQL destinations require `sslmode` to be explicitly set to
`verify-full` in the connection options stored in the private URI file.
Omitted, empty or weaker supplied modes are rejected before connecting, even
when the parent has a secure `PGSSLMODE` default. The minimal federation worker
does not inherit libpq environment defaults. No insecure remote opt-out is
provided, and service-file indirection is rejected.

Every PostgreSQL connection, local or remote, is opened with
`ssl_min_protocol_version=TLSv1.3` (ADR-0880, ADR-0882): the server must offer
TLS 1.3 whenever the connection uses TLS. A connection string that sets
`ssl_min_protocol_version` or `ssl_max_protocol_version` to anything but
`TLSv1.3`, an empty value included, is refused before connecting, and `PGSSLMINPROTOCOLVERSION` is
ignored. A PostgreSQL server that offers only TLS 1.2 can no longer be reached:
its OpenSSL must support TLS 1.3 (OpenSSL 1.1.1 or newer), and its
`ssl_max_protocol_version`, if set, must not be below `TLSv1.3`.

The existing local exemption covers Unix-socket destinations, literal
`localhost` and IPv4/IPv6 loopback addresses. Every effective `host` and
`hostaddr` entry must be local to use the exemption; an arbitrary DNS name is
not treated as local merely because it resolves to loopback.

For remote deployments, provision trusted certificate authorities and a server
certificate matching the configured host. Configure `sslrootcert` and any
required client-certificate options in the private connection options rather
than relying on parent-only environment variables. Trust and client-key files
must be accessible to the appropriate service process within its sandbox;
do not relax secret-file admission or forward the parent's environment to
work around a certificate-access failure. Admission tests do not establish
live TLS handshakes or worker certificate-file access. See
[ADR-0138](adr/0138-require-explicit-remote-postgresql-tls-policy.md).

#### Registration — `security.registration.*`

| Key | Default | When to change |
|---|---|---|
| `security.registration.enabled` | `false` | Set `true` to allow public self-registration. |
| `security.registration.require_token` | `true` | Set `false` only on private test servers. With `enabled=true`, `false` is a startup error unless `allow_open_registration=true`. |
| `security.registration.allow_open_registration` | `false` | The explicit acknowledgement that `enabled=true` with `require_token=false` is intended: anyone who can reach the client API can create an account. Logged as `registration.open` at CRITICAL on every start (ADR-0232). |
| `security.password_policy.min_length` | `12` | Minimum length in bytes (1-1024) of a password a person chooses: registration, the bootstrap administrator and `POST /account/password`. A refused password gets `400 M_WEAK_PASSWORD`. Below 12 is logged at CRITICAL on every start (ADR-0236). |
| `security.password_policy.require_character_classes` | `true` | Require a lower-case and an upper-case ASCII letter, an ASCII digit and an ASCII symbol. `false` is logged at CRITICAL on every start. Appservice users' generated credentials are never checked. |
| `security.password_hashing.max_concurrent` | `4` | How many Argon2id hashes (password logins, registrations, user-interactive password checks) run at once (1-128). A request past it is answered `429 M_LIMIT_EXCEEDED` with `retry_after_ms` 1000 at once, before any hash work, and is never counted as a failed attempt. Each hash is memory-hard: raise it only with the memory to match (ADR-0246, ADR-0090). |

**Registration tokens expire (1.1.3, ADR-0886).** With `require_token=true` a
new account needs a registration token (`m.login.registration_token`). A server
administrator mints each token with `POST /_merovingian/admin/registration_tokens`
on the admin listener, after a second-factor step-up (see [Registration tokens](#registration-tokens)). Every token expires: the
default lifetime is 24 hours and the longest is 48 hours. A token can also carry
a use limit. No config key turns the expiry off or makes it longer. The server
keeps only a keyed hash of each token, in the database; the token itself is
shown once, in the mint response. `GET /_matrix/client/v1/register/m.login.registration_token/validity`
tells a client whether a token would register an account now, and spends no use.
An expired, used-up or revoked token is refused with `403`. Successful public
registration always creates a normal user; admin accounts can only be created
through `--bootstrap-admin`.

**Upgrade from 1.1.2 or earlier.** The key `security.registration.token_file`
is retired. The server still starts while the config names it, but never reads
the file, so its token registers no one, and it logs
`registration.token_file_ignored` at `CRITICAL`, with the path, on every start
(ADR-0891). Remove the line, delete the old token file (for example
`/etc/merovingian/registration-token`), and mint a new token on the admin
listener. Migration 007 adds the `registration_tokens` table. The packages
no longer write a token file; on upgrade they print a notice if an old one is
still there.

#### At-rest secret protection — `security.secrets.*`

| Key | Default | When to change |
|---|---|---|
| `security.secrets.master_key_file` | (empty) | Path to the random master key file (32-byte minimum, 4096-byte maximum; all-zero material is refused). **Required.** The shipped example sets `/etc/merovingian/master-key`. |

The Ed25519 server signing secret is encrypted at rest with `secret_box`
(`secretbox:v1:...`) before being stored in the database, under a key derived
from this file.

**A master key is required to start (0.12.5).** The server will not write a
signing secret it cannot encrypt, so with no usable master key it has no signing
key and refuses to start:

```
start.rejected reason="no server signing key: set security.secrets.master_key_file
so the signing secret can be encrypted at rest"
```

The file must also be lockable into memory. If `sodium_mlock()` fails — normally
`RLIMIT_MEMLOCK` exhaustion — the key is refused rather than used from swappable
memory, and startup fails with the second form of that message. Raise
`RLIMIT_MEMLOCK` for the service (`LimitMEMLOCK=` in the systemd unit) or grant
`CAP_IPC_LOCK`.

Generate one with:

```bash
install -m 0400 -o merovingian -g merovingian /dev/null /etc/merovingian/master-key
head -c 32 /dev/urandom > /etc/merovingian/master-key
```

**Secret files must be mode `0400` (0.12.5).** Every path the server treats as a
secret (see the [access policy](#secret-file-access-policy) below) must be a
regular, non-executable, owner-read-only file owned by the service account.
`0600` was accepted until 0.12.5 despite `docs/hardening.md` documenting
owner-read-only; the master key file itself was not validated at all until
0.12.13, and application-service registration files not until 1.1.3. Upgrading
servers need a one-time `chmod 0400` on each secret file, or startup is
rejected with

```
Configuration rejected: <field>: secret file must be a regular owner-only
non-executable file
```

The write bit matters because the service account is also the account a
compromised worker process runs as: a writable master key lets an attacker who
reaches code execution substitute a key of their own and then decrypt or re-sign
at will. The file is never written after provisioning, so `0400` costs nothing.

A server upgrading from an earlier version that already holds a legacy plaintext
signing secret keeps reading it and continues to federate. The server has no
operator command that rotates the signing key (see
[Signing-key rotation](#signing-key-rotation)), so nothing re-encrypts that
secret under the at-rest format.

New access and refresh token issuance also requires a usable master key. Losing
the file, changing it to an insecure mode/owner, or exhausting locked memory
returns HTTP 503 rather than minting tokens with an unkeyed digest. Existing
legacy validation formats are not a fallback for new issuance.

#### Secret file access policy

This is the access policy for every secret the server reads from a file (CASA
6.7.1, ADR-0888). The same rules hold for each file:

- **Who may read it.** Only the service account (`merovingian` in the packages).
  The file is owned by that account with mode `0400`: no group or other access,
  and not writable even by its owner. No group access is offered: an
  application service keeps its own copy of its registration file, readable by
  its own account, and gives the server a copy that only the server can read.
- **How it is stored.** A regular file, never a symbolic link, device or FIFO,
  under `/etc/merovingian/` in the packages (`/usr/local/etc/merovingian/` on
  the BSDs). The server opens it with `O_NOFOLLOW`, checks owner, mode and type
  on the opened descriptor, refuses an empty file or one over the size shown,
  and reads it into locked memory that is wiped when it is freed. The process
  umask is `0077`. The federation worker refuses to start if its Landlock
  rules would let it read one of these files (ADR-0062).
- **When it is checked.** `--check-config` and start refuse an insecure file
  with exit 79, before the server listens. A missing optional file is allowed
  where the table says so.
- **How its use is logged.** Each read logs `secret_file.loaded` under the
  `secret_files` logger module, with `name` (the key or flag below), `path` and
  `change`; the content is never logged. The first read of a file under each
  key in a process, and any read after the file changed (device, inode, size,
  or modification or change time), logs at `INFO` with `change=new` or
  `change=changed`. A read of
  an unchanged file logs at `DEBUG` with `change=unchanged`, because some files
  are read per request. A refused read is reported by the feature that needed
  the file, at `WARNING` or `ERROR`. To watch every read, set
  `log_modules.secret_files=debug`.

| Secret | Key or flag (`name`) | Size bound | Read |
|---|---|---|---|
| Master key | `security.secrets.master_key_file` | 32 to 4096 bytes | At start; when the federation worker starts; when a derived key is needed and the file changed; at each OAuth client registration |
| TLS private key | `listeners.client.tls_private_key_file`, `listeners.federation.tls_private_key_file`, `listeners.admin.tls_private_key_file` | 64 KiB | When the listener's TLS context is built |
| Database URI | `database.uri_file` (may be missing) | 4096 bytes, first line | At start |
| SMTP password | `server.email.password_file` | 4096 bytes | At each email sent |
| TURN shared secret | `server.turn.shared_secret_file` | 4096 bytes, first line | At each `GET /voip/turnServer` |
| LiveKit API secret | `server.rtc.livekit.api_secret_file` | 4096 bytes, first line | At each token, room-service call and webhook |
| Bootstrap administrator password | `--bootstrap-admin-password-file` | 4096 bytes, first line | Once, at start |
| Application-service registration | `appservice.registration_files` (each entry; may be missing) | 256 KiB | At start |
| Admin scrape token | `listeners.admin.metrics_token_file` (may be empty) | 256 bytes, first line | At start |

A missing registration file leaves that application service out, with the
`start.appservice_registration_rejected` warning; an insecure or empty one, or one
over 256 KiB, stops `--check-config` and start with exit 79.

#### Login tokens: `security.login_token.enabled`

| Key | Default | When to change |
|---|---|---|
| `security.login_token.enabled` | `false` | Boolean. Turns on `POST /_matrix/client/v1/login/get_token` and the `m.login.token` flow it feeds. A signed-in user re-enters the account password on every call (a recent successful call is never reused) and gets a single-use token valid for 2 minutes; a client with no session logs in with it as that user and gets a new device. A token is spent by the first login attempt that names it, whether or not that attempt succeeds. Each user holds at most 4 live tokens and the server at most 1024 (over either: `429 M_LIMIT_EXCEEDED`), and a user is limited to 4 requests per minute to the endpoint. Tokens are held in memory only (no database table), so a restart drops every unredeemed token. Off: the endpoint answers `404 M_UNRECOGNIZED`, `GET /login` offers no `m.login.token` flow and `m.get_login_token` reports `enabled: false`. Reloadable. |

#### Token lifetimes — `security.*_token_lifetime_ms`

| Key | Default | When to change |
|---|---|---|
| `security.access_token_lifetime_ms` | `3600000` (1 hour) | Milliseconds, `0..2592000000` inclusive (30-day maximum); `0` disables expiry. |
| `security.refresh_token_lifetime_ms` | `2592000000` (30 days) | Milliseconds, `0..31536000000` inclusive (365-day maximum); `0` disables expiry. |
| `security.audit_log_retention_days` | `365` | How long `audit_log` rows are kept. `0` keeps every row for ever; otherwise `30..3650` (anything else is refused at start-up). An hourly job deletes older rows in small batches and writes an `audit.retention.purged` audit row for every purge. Raise it, or use `0`, if you must keep evidence longer. Reloadable. Sessions and tokens that can no longer authenticate (revoked or long-expired access tokens, expired refresh tokens) are deleted by the same job; there is nothing to configure. |

Configuration parsing and typed validation report field-specific findings for
negative or oversized lifetimes. These are project admission limits, not Matrix
protocol maxima. Use `0` explicitly to disable expiry; values are not clamped or
replaced, and existing persisted sessions are not rewritten. Direct typed runtime
snapshot/reload admission, checked clock arithmetic and broader stored-expiry
hydration are separate OPS-4 requirements, not established by these policy checks.
See [ADR-0141](adr/0141-bound-configured-token-lifetimes-without-coercion.md).

For finite access lifetimes, `/login` and `/refresh` advertise `expires_in_ms` from
`security.access_token_lifetime_ms`; zero omits the optional field. A token past its
TTL is rejected even when its session is not
revoked — the request returns `401 M_UNKNOWN_TOKEN` and the audit log records
`access_token.rejected` with reason `token expired`. Existing rows written
without an expiry remain valid, so upgrading does not invalidate legacy
sessions.

#### Failed-login throttle — `security.login_throttle.*`

| Key | Default | When to change |
|---|---|---|
| `security.login_throttle.max_failures_per_source` | `5` | Failed password logins for one account from one client source (and failed UIA password checks from one device) inside the window before that source is refused. `1` to `1000`; `0` is rejected. |
| `security.login_throttle.max_failures_per_account` | `50` | Failed password logins for one account across all sources inside the window before every source is refused. `1` to `100000`; must not be below the per-source value. Lower it on a small server where 50 guesses a quarter of an hour is too generous. |
| `security.login_throttle.window` | `15m` | Counting window, and how long a source or account stays refused once it trips. `1s` to `1440m` (`s` and `m` suffixes only). |

A refused login returns `429 M_LIMIT_EXCEEDED` with `retry_after_ms`, even for
the correct password. Because the per-source counter keys on the client source,
set `server.trusted_proxies` when running behind a reverse proxy: otherwise every
client shares the proxy's address and one person's failures lock out everyone's
logins for that account. The counters hold at most 100 000 entries each. The reload
plan classifies all three keys as reloadable, but nothing applies a reload at runtime
today (see [Reloadability policy](#reloadability-policy)), so a changed value needs a
restart. See `docs/auth-identity.md` "Failed-login throttle".

#### Encryption policy — `security.encryption.*`

These keys decide, when a room is created (`POST /createRoom`), whether it is
encrypted and whether a request for an unencrypted room is refused. They apply
to rooms this server creates only: they do not stop anyone joining an
unencrypted room another server created, and they do not touch federation
ingest. `private` below means the `private_chat` and `trusted_private_chat`
presets; an unknown preset is treated as private.

The Matrix API has no way to ask for an unencrypted room, so the request is read
from `initial_state`: the last `m.room.encryption` entry with an empty (or
absent) `state_key` is the request, and it asks for encryption only when its
`content.algorithm` is exactly `m.megolm.v1.aes-sha2`. Any other entry is a
request for an unencrypted room. No such entry means the request is
unspecified. An entry under a non-empty `state_key` does not count. A refused
request is answered `400 M_INVALID_ROOM_STATE` and nothing is stored.

Setting `m.room.encryption` later with `PUT /rooms/{roomId}/state/m.room.encryption`
is refused with `400 M_BAD_JSON` unless `content.algorithm` is exactly
`m.megolm.v1.aes-sha2`, so an empty body cannot switch encryption off. This
applies to clients and appservices on this server only; events from other
servers are not checked.

A room is encrypted when the request asks for it, or when the request is
unspecified and encryption is required or on by default. Encryption is required
for a direct room (`is_direct`) with `require_for_direct_messages`, for a
private room with `require_for_private_rooms`, for a public room when
`allow_unencrypted_public_rooms` is `false`, and for a private room that can
federate (federation enabled and `m.federate` not `false`) with
`block_unencrypted_federated_private_rooms`. It is on by default for private
and direct rooms with `default_for_new_rooms`.

| Key | Default | When to change |
|---|---|---|
| `security.encryption.default_for_new_rooms` | `true` | Must stay `true`: the server refuses to start with `false` (a configuration validation error, exit code for config validation). |
| `security.encryption.require_for_direct_messages` | `true` | Must stay `true`: the server refuses to start with `false`. |
| `security.encryption.require_for_private_rooms` | `true` | Should stay `true` in production. `false` lets a request for an unencrypted private room through (unless a federation block below applies). |
| `security.encryption.allow_unencrypted_public_rooms` | `true` | Set `false` to require encryption even for public rooms. |
| `security.encryption.block_unencrypted_federated_private_rooms` | `true` | Keep `true` to refuse creating an unencrypted private room that can federate. Rooms created with `m.federate: false`, or on a server with federation off, are not affected. Joins of rooms other servers created are not checked. |

#### Federation policy — `security.federation.*`

| Key | Default | When to change |
|---|---|---|
| `security.federation.enabled` | `true` | Set `false` to run a non-federating server. |
| `security.federation.default_policy` | `allow` | Set `deny` for allow-list federation. Requires `allowed_servers`. |
| `security.federation.allowed_servers` | (empty) | Comma-separated server names allowed when `default_policy=deny`. See [Federation policy](#federation-policy-reach) for what this covers. |
| `security.federation.denied_servers` | (empty) | Comma-separated server names always blocked: their requests, events they wrote, and everything outbound. |
| `security.federation.require_valid_tls` | `true` | Disable only in controlled test labs. |
| `security.federation.verify_json_signatures` | `true` | Disable only in controlled test labs. |
| `security.federation.deny_ip_ranges` | private/loopback ranges | IPv4/IPv6 literals or CIDRs blocked during remote discovery/fetching, including public ranges. Keep the defaults; built-in SSRF blocks cannot be disabled, except for the private networks named in `allow_private_ip_ranges`. Every entry must be a well-formed address or CIDR range (prefix no longer than the address): a malformed entry is a startup error, because the boundary would otherwise treat it as denying every address. |
| `security.federation.allow_private_ip_ranges` | (empty) | Comma-separated CIDR networks that federation may reach although they are private, e.g. `172.16.0.0/12` for Docker bridges. Each must have an explicit prefix, no host bits, and lie wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`; anything else (loopback, link-local, CGNAT, public space) is a startup error. An address inside one passes both the built-in block and `deny_ip_ranges`. Applies to federation discovery, key fetch, the inbound origin check and remote media; never to URL preview, media redirects, push gateways or identity servers. Each range is logged at CRITICAL on every start. Meant for test harnesses such as Complement and private federations (ADR-0231). |
| `security.federation.remote_timeout` | `60s` | General outbound federation HTTP timeout. |
| `security.federation.max_transaction_size` | `20MiB` | Inbound `/send` body cap, enforced at HTTP admission as well as federation parsing. Positive and at most `64MiB`. |

The default of `outbound_queue_capacity` holds at most about 128 MiB of transaction bodies. Servers that never answered,
or whose last attempt failed, share at most half of the places (ADR-0946, ADR-0947). Typing, receipts, presence and
device lists take at most three quarters, so that events find a place (ADR-0963).

Remote lookups that a client triggers (`GET`/`POST /publicRooms?server=` and a
room-alias lookup for a remote alias) are not governed by
`remote_timeout` alone: they are limited to half of `server.http.request_threads`
in flight at once across all clients (16 with the default of 32) and 3 per client
address (`server.http.client_outbound_max_per_client`), and end after at most 10 s,
whichever of that and `remote_timeout` is shorter. A request over the limit is
answered `429 M_LIMIT_EXCEEDED` with `retry_after_ms` 1000 and a `Retry-After`
header; a lookup that runs out of time is answered `502`. The overall limit is
half of `server.http.request_threads`, not a key of its own: it exists to keep half
of the request pool free for requests that never leave this server. Behind a reverse
proxy set `server.trusted_proxies`, or every client shares one address and so one
client's slots.

#### Federation join/leave budget — `security.federation.join_*`

| Key | Default | When to change |
|---|---|---|
| `security.federation.join_timeout` | `180s` | Limit of one step of a federated join: the resident's `send_join` answer, and again the signing keys of the servers in it. A whole join ends at `join_race_deadline` plus twice this value (405 s by default, ADR-0927). |
| `security.federation.join_parallelism` | `8` | Concurrent `make_join` candidate probes. |
| `security.federation.join_race_deadline` | `45s` | Overall wall-clock budget for the whole candidate race. |
| `security.federation.join_max_candidates` | `20` | Hard cap on `via` candidates raced. |
| `security.federation.join_state_key_parallelism` | `100` | Concurrent remote signing-key resolutions while verifying `send_join` state. |
| `security.federation.join_response_max_size` | `64MiB` | Response body cap specifically for `make_join`/`send_join`, in both directions: the size of a join response this server accepts when it joins, and the size of the answer it will send as the resident (a join whose answer would be larger, or would not fit the worker channel's frame, is refused `503` before it is stored; see below). **Requires restart.** |

`join_parallelism` bounds *concurrency*, not *total elapsed time*. A room
with a large `via` candidate list races in batches of `join_parallelism`,
and with no overall bound the whole race could take
`ceil(candidate_count / join_parallelism) * join_timeout` — many minutes for
a large `via` list. `join_race_deadline` closes that gap: it is the overall
wall-clock budget for the *entire* race, independent of the per-candidate
`join_timeout`. When it elapses without a winner, `join_room` returns `502`
immediately; candidates still in flight are parked in a background queue and
drained on shutdown. It cannot be disabled via config, only extended.
`join_max_candidates` caps how many `via`-derived candidates are actually
raced — every candidate is spawned as an OS thread immediately, throttled to
*run* by `join_parallelism` but not to *spawn*, so an unbounded `via` list
otherwise means unbounded upfront thread creation.

A `send_join` response's `state` array carries one `m.room.member` event per
room member, each signed by that member's home server; `join_room` verifies
every signature before the event enters the graph rather than trusting the
resident server's response wholesale. `join_state_key_parallelism` caps
concurrent remote signing-key resolutions for that verification pass —
distinct `(sender_domain, key_id)` pairs are deduplicated first, so it bounds
concurrent *distinct home servers* contacted, not concurrent events. The
whole of `state`, every member's `m.room.member` event included, and the
auth chain are verified and persisted before `join_room` returns (ADR-0241),
so the first join to a room spanning many servers waits on this pass; raise
the cap to shorten it.

`join_response_max_size` exists because a `send_join` response embeds the
room's full current state as a single HTTP response body, which for a large
room routinely exceeds the general 16 MiB response cap every other
federation call uses. It also sizes the federation-worker IPC channel's
frame budget, which is fixed for the worker process's lifetime — raising
this value takes effect only after both the main process and the worker
restart.

The JSON documents that take much memory to read, such as the state of a large room, share 896 MiB in the server and
896 MiB in its federation worker (ADR-0910). While that is taken, a federation request is answered 503 and the other
server sends it again. A document with more than 8,388,608 values (above 64 MiB, one for each 8 bytes) is refused
(ADR-0908). If you raise `join_response_max_size`, allow for up to 14 times that size of memory for one join.

As the resident of a room, this server plans the answer to a `send_join` before it stores the join. If the
events it would send (the room's state and the auth chain, counted at twice their size for the worker channel) do
not fit `join_response_max_size` or the channel's frame, it answers `503` with nothing stored and nothing sent to the
room's other servers, and the reason says to retry with `omit_members=true`. A joining server that sends
`?omit_members=true` (server-server-api.md) gets a reduced answer: no membership events in `state` except the five
heroes' when the room has no name or alias, `members_omitted: true` and `servers_in_room`. A join sent twice is
answered twice. This server never asks for a reduced answer when it joins a room.

#### Federation inbound abuse controls — `security.federation.*`

Inbound `/send/{txnId}` transactions are authenticated by `X-Matrix` request
signatures before buckets are charged. Buckets are keyed by the verified
remote origin, not the event sender ID, because a remote server can relay
events for many users and an abusive remote can rotate sender IDs.

| Key | Default | When to change |
|---|---|---|
| `security.federation.max_transaction_pdus` | `50` | Hard cap on PDUs per inbound `/send` transaction. Matrix v1.19 caps this at `50`, and a lower limit would refuse legal transactions, so `50` is the only accepted value. |
| `security.federation.max_transaction_edus` | `100` | Hard cap on EDUs per inbound `/send` transaction. Matrix v1.19 caps this at `100`, and a lower limit would refuse legal transactions, so `100` is the only accepted value. |
| `security.federation.per_origin_transaction_rate` | `600/60s` | Maximum accepted `/send` transactions per verified remote origin per window. |
| `security.federation.per_origin_pdu_rate` | `6000/60s` | Weighted PDU budget per verified remote origin per window — a transaction with 40 PDUs consumes 40 units. |
| `security.federation.per_origin_edu_rate` | `12000/60s` | Weighted EDU budget per verified remote origin per window. |
| `security.federation.per_origin_request_rate` | `3000/60s` | Per-origin cap on inbound federation requests **outside** `/send` (query, backfill, membership, key and state endpoints). `/send` counts only against the weighted trio above, so a transaction and its contents are never double-counted. |

| `security.federation.key_resolution_per_ip_rate` | `30/60s` | Per-**source-IP** cap on network-capable origin and relayed-PDU sender-key resolutions. Direct verification-key cache reads do not spend it. Each federation worker shard gets this divided by `federation.worker.shards` (at least 1), so all shards together stay within it (FED-10, ADR-0153). Main counts what a relayed or fetched event needs for the registered domain of the server that sent it: at most this number for one domain, and eight times it for all (ADR-0966). **Requires restart.** |
| `security.federation.key_resolution_max_in_flight` | `16` | Cap on concurrent key resolutions; over it, requests are rejected rather than queued. Main has the whole cap; each federation worker shard gets it divided by `federation.worker.shards` (at least 1) (FED-10, ADR-0153). **Requires restart.** |
| `security.federation.key_resolution_failure_ttl` | `60s` | How long a failed `(server_name, key_id)` resolution is remembered; includes relayed PDU senders. `0s` disables. Admission overload is not a failed lookup. **Requires restart.** |

The three `key_resolution_*` keys bound network-capable resolutions both
**before** request authentication and **after** authentication when a relay names
other PDU sender domains. Resolving a peer's signing key necessarily precedes
verifying the signature that key is for, so an unauthenticated sender can name
any origin in an `X-Matrix` header and cause `.well-known` + SRV + DNS discovery
plus an outbound `GET /_matrix/key/v2/server` against that host — load here, and
a reflection vector at whoever was named. They are keyed on the source IP rather
than the origin because the origin is the field an attacker varies to miss every
cache. Setting `default_policy=deny` with a populated `allowed_servers` list
closes the same hole independently, since the policy check runs first.

The same source budget, runtime-wide cap and `(server_name, key_id)` negative
cache apply to relayed sender-key resolution, including parallel pre-resolution
and authorization fallbacks (FED-10). Cached verification uses a separate read
that performs no DNS or HTTP; it remains available with exhausted outbound limits.
Known-peer rotation can read another fresh cached key while preserving discovery
state. A previously unknown origin still needs an admitted discovery-bearing
resolution even if its persistent key is fresh. Local sender/authorising-key
admission overload returns 503 for `/send`, not a normal accepted per-event
response. The original transaction remains retryable and its EDUs are deferred;
local denial does not penalize or reset relay trust. Actual remote failures
retain their penalties. Direct membership/invite requests likewise return 503
before acceptance. See [ADR-0133](adr/0133-preserve-local-key-admission-denial-separately-from-remote-failure.md).
Main's PDU, membership and invite relay re-verification uses those same controls.
All main relay misses share one unknown-source bucket: no validated client address
is available in these frames, and main does not trust a worker-provided address.
Within it each lookup counts for the registered domain of the server whose request
main verified, so one server cannot use up what the others need ([ADR-0966](adr/0966-key-lookups-that-a-server-causes-are-counted-for-its-domain.md)).
Matching cached keys still work without a full resolver and still require a valid
sender signature and event-time key validity. Main denial returns the existing
PDU overload status or unaccepted 503 for membership/invites, before mutation.
See [ADR-0134](adr/0134-share-key-admission-with-main-worker-relay-verification.md).
Backfill/snapshot/auth-chain verification now uses the same admitted key-only
helper and shared unknown-source bucket. Local key denial stops further recovery
and defers the PDU as overload rather than accepted missing state; the unchanged
transaction can retry. Earlier verified outliers are not rolled back. See
[ADR-0135](adr/0135-preserve-key-admission-denial-through-backfill-recovery.md).
Fresh post-backfill full-suite verification and independent source-only review
passed. Additional sticky-denial/partial-progress tests and end-to-end worker
socket-HTTP overload coverage for this extension remain pending.
The limits are per runtime/process, not an aggregate across worker shards. See
[ADR-0132](adr/0132-separate-cached-verification-keys-from-budgeted-discovery.md).

A legitimate new peer needs exactly one resolution before its record is cached,
so the defaults are generous for real traffic. If you tighten them and a new
federation partner intermittently fails to join, look for
`key_resolution.throttled` at warning level — it names the origin and which
budget denied it.

A request whose `X-Matrix` signature fails is charged to the **source address**
(after `trusted_proxies` and IPv6-prefix grouping, as above), never to the origin
it names, because that origin is unauthenticated until the signature verifies.
Beyond 30 failed signatures per 60 seconds from one address (a fixed limit, not
a config key), that address is answered `429 M_LIMIT_EXCEEDED` with a
`federation.rate_limited` audit event, and other addresses are unaffected. A
real peer that shares an address with a sender of forged requests, including
every peer behind a reverse proxy that has no `trusted_proxies` configured,
shares that budget. Separately, an origin that sends malformed transactions or
PDUs it authored itself (the PDU's sender is on that origin) that fail
verification, after a valid signature, is backed off after three consecutive
failures; the backoff lapses after five minutes without a further failure. A
PDU that an origin merely relays from a third server, and that fails
verification here, is answered with a per-PDU error and is not counted against
the relay. Only a `/send` transaction changes the count: a read, a join, a leave,
a knock or an invite never resets it.

Rate values use `N/Ws` or `N/Wm` syntax (e.g. `300/60s`). The six `per_origin_*`
and transaction keys require restart. An origin that exceeds a bucket gets `429 M_LIMIT_EXCEEDED` for
the transaction and a `federation.rate_limited` audit event; invalid
individual PDUs inside an otherwise-valid transaction still report per-PDU
errors in the `200` transaction response, matching Matrix retry semantics
and avoiding destination-wide backoff for one bad event.

#### Federation outbound delivery controls

The `per_origin_*` keys above apply only to inbound federation traffic (`/send`
for the weighted trio, every other federation endpoint for
`per_origin_request_rate`); they do
not throttle Merovingian's own delivery to other homeservers. Outbound
federation queues an `OutboundTransaction` record per destination, and a
dispatch worker drains that queue with destination retry state, a circuit
breaker, and exponential backoff — a failing or slow destination is delayed
before the next attempt so it does not spin the sender or block unrelated
destinations. Outbound HTTP also applies the same private/loopback address
rejection and pinned resolved addresses used during federation discovery.

| Key | Default | Reload | Notes |
|---|---|---|---|
| `security.federation.remote_timeout` | `60s` | requires restart | General outbound federation HTTP timeout for calls other than the join/leave dance. |
| `security.federation.deny_ip_ranges` | private/loopback ranges | requires restart | Adds IPv4/IPv6 destination blocks to the mandatory built-in SSRF policy, on main and worker discovery paths. |
| `security.federation.allow_private_ip_ranges` | (empty) | requires restart | Opens the named RFC 1918 / ULA networks to federation only (ADR-0231). Copied into the discovery network at startup. |
| `security.password_policy.min_length` | `12` | requires restart | A weaker policy is logged at CRITICAL at start-up; a reload cannot loosen it without that line (ADR-0236). |
| `security.password_policy.require_character_classes` | `true` | requires restart | As above. |
| `security.password_hashing.max_concurrent` | `4` | requires restart | The admission semaphore is built at start-up (ADR-0246). |
| `security.federation.key_resolution_*` | see above | requires restart | Budgets pre-authentication remote-key resolution. Snapshotted into the federation runtime config at startup, which SIGHUP does not rebuild. |
| `federation.worker.relay_threads` | `32` | requires restart | Thread pool for worker paths that can block on synchronous main-process relays. |

#### Federation worker — `federation.worker.*`

When a user joins a large federated room, inbound PDU verification, state
resolution, and the membership state machine can saturate the main thread
pool and make all connected clients unresponsive. The federation worker
moves that work into one or more dedicated child processes, each with its
own thread pool. It is **mandatory** when federation is enabled; startup
fails fatally if the worker binary cannot be launched, and there is no
in-process fallback — requests return `503` while a crashed worker restarts.

| Key | Default | When to change |
|---|---|---|
| `federation.worker.threads` | `4` | Thread pool for endpoints answered entirely from the worker's own local snapshot (`make_join`/`make_leave`/`make_knock`, `backfill`, directory/state queries, `get_missing_events`, `hierarchy`) — these never block on main, so this can stay small. |
| `federation.worker.relay_threads` | `32` | Thread pool for endpoints that can block on a synchronous IPC round-trip to main (PDU-bearing `send`, `send_join`/`send_leave`/`send_knock`, `invite`, profile/key queries, `event/{eventId}`). Deliberately separate and generously sized from `threads`, since sharing one pool would let a burst of slow relay calls starve the fast local endpoints — see [`docs/architecture.md`](architecture.md), "Federation worker relay pool separation". At most a quarter of them, and never more than 8, run recoveries of missing PDU history for requests; outbound HTTP runs on a pool of its own (ADR-0949, ADR-0950). |
| `federation.worker.shards` | `1` | Number of independent worker processes. Requests are routed by `fnv1a_32(room_id) % shards`; non-room endpoints go to shard 0. Must be `>= 1`. The shipped example sets `2`. |
| `federation.worker.request_timeout_seconds` | `120` | Base per-request IPC timeout in seconds. The actual IPC timeout for inbound federation requests is `max(request_timeout_seconds, security.federation.remote_timeout) + 10 s`, so a worker-side outbound HTTP call can complete before main gives up. A request slower than the effective timeout returns `504` to the remote server. The shipped example sets `30`. |
| `federation.worker.ipc_max_in_flight_requests` | `256` | Per-channel cap on concurrent IPC requests from each worker process to main. Requests that arrive while the channel is at the cap receive an explicit `main_overloaded` error and the worker answers the remote with a retryable `503 M_UNKNOWN`, so nothing is silently dropped. Larger values increase memory use on main; smaller values raise the chance of transient retries from legitimate traffic. **Requires restart.** |
| `federation.worker.ipc_max_dispatch_queue_count` | `1024` | Cap on request frames from one worker waiting for main's dispatch thread. A worker that exceeds it, or the byte cap below, has its channel closed and is restarted. `0` disables the cap (not recommended). **Requires restart.** |
| `federation.worker.ipc_max_dispatch_queue_bytes` | `134217728` (128 MiB) | Cap on the bytes of those queued frames. `0` disables the cap (not recommended). **Requires restart.** |
| `federation.worker.apply_hardening` | `true` | Apply seccomp/capability sandboxing to workers. Keep `true` in production. `false` is for a worker you have confined yourself where the platform has no worker sandbox; the server and the worker log it at CRITICAL on every start (ADR-0894). |
| `federation.worker.binary` | (empty) | Absolute path to `merovingian-fed-worker`; empty uses the compile-time libexec path (`$libexecdir/merovingian/merovingian-fed-worker`). |
| `federation.worker.database_uri_file` | — | **Retired in 1.0.1 (ADR-0736).** The federation worker opens no database (ADR-0733), so a configuration that still sets this key is refused at start-up with an error naming it. Remove the line; the worker's PostgreSQL role and its login can be dropped (`DROP ROLE`). |
| `federation.worker.allow_shared_database_credentials` | — | **Retired in 1.0.1 (ADR-0736).** Refused at start-up with an error naming it, like `database_uri_file` above. Remove the line. |
| `federation.worker.allow_without_landlock` | `false` | Explicit opt-out (ADR-0062 part 3): the worker restricts its own filesystem access with Linux Landlock before handling any inbound request. **Requires Linux 5.13+ with Landlock enabled** (`CONFIG_SECURITY_LANDLOCK=y`, and included in the `lsm=` boot parameter if that parameter is set). On a kernel without Landlock the worker refuses to start unless this is `true`, in which case it runs with **no filesystem sandbox** and logs `CRITICAL` on every start — a worker compromised through a memory-safety bug can then open any file this process's Unix permissions allow, including the operator master key and TLS private keys. Any other Landlock failure (not merely "unavailable") is always fatal regardless of this setting. |

The worker communicates with the main process over an `AF_UNIX SOCK_STREAM`
socket pair inherited at spawn. Every frame is encrypted with an ephemeral
`crypto_kx` key exchange and `crypto_secretstream_xchacha20poly1305` AEAD —
no sensitive material crosses the channel in plaintext. The server signing
key never reaches the worker, which never signs, and client access tokens are
stripped from every request before forwarding. The worker opens no database:
main sends it the rooms it serves, and a server's public signing keys, over
this channel (1.0.1, ADR-0733). If
the worker crashes, the supervisor restarts it with exponential back-off
(1s, 2s, 4s, 8s, capped at 30s).

#### Application Service API — `appservice.*`

Matrix v1.19 Application Service API (bridges and bots). **Empty by
default** — with no registration files configured, the entire appservice
surface (as_token auth, `m.login.application_service`, namespace
exclusivity) is inert.

| Key | Default | When to change |
|---|---|---|
| `appservice.registration_files` | (empty) | Comma-separated list of paths to appservice registration documents. Each file is first parsed as a bounded block-style YAML subset; if that fails, JSON is tried as a fallback. Comments and plain (unquoted) scalars are supported. Anchors, aliases, tags, block scalars, tabs, document markers, and non-empty flow collections are unsupported. An unknown key refuses the file, except a namespaced extension key such as `de.sorunome.msc2409.push_ephemeral` or `org.matrix.msc3202`, and `push_ephemeral`, which are ignored with a warning (ADR-0273). See a real bridge's documentation for its required `as_token`/`hs_token`/`sender_localpart`/`namespaces` fields, or the example in `docs/matrix-v1.19-spec/application-service-api.md#registration`. **Requires restart** — the registry is parsed once at startup and never re-read on `SIGHUP`. Each file holds the appservice's `as_token` and `hs_token`, so it is a secret file: owned by the service user, mode `0400`, not a symbolic link (see the [secret file access policy](#secret-file-access-policy)). `--check-config` and start refuse an insecure or empty file, or one over 256 KiB, with exit 79 (since 1.1.3, ADR-0888); a missing file leaves that appservice out with a warning. |
| `appservice.allow_cleartext_hosts` | (empty) | Comma-separated hosts, besides loopback IP literals, to which an appservice registration `url` may use plain `http://`. A registration `url` with scheme `http` is accepted only when its host is an IPv4 address in 127.0.0.0/8, the IPv6 address `::1`, or an exact, ASCII-case-insensitive match for an entry here; the name `localhost` is not a literal and must be listed. `https://` urls need no entry, and a `null` url sends no traffic. A registration that breaks the rule, or whose url has userinfo or a query string, is skipped with a `start.appservice_registration_rejected` warning. Each entry is a bare host name or IP literal: no scheme, port, path, `@`, brackets or wildcard. **Security:** the homeserver sends the registration's `hs_token` as a bearer token in every request, so a listed host receives it in cleartext. List only a host whose connection never leaves this machine or a private network you control: a container host alias such as `host.docker.internal`, a container on this host's bridge network, or `localhost`. A bridge on another machine, or reached over a shared network, must use `https`. Each listed host is logged at CRITICAL (`appservice.cleartext_host_allowed`) on every start. **Requires restart** (ADR-0515, ADR-0881). |
| `appservice.max_queued_events` | `100000` | The most events queued for one appservice (the `appservice_outbox` table). A bridge that is down keeps accumulating the events it is interested in; at this cap further events for that appservice are **not queued**, counted in `merovingian_appservice_outbox_dropped_total{appservice_id}`, and the first refusal and every thousandth after it is logged at warning level and written to the audit log as `appservice.outbox.full` naming the appservice. The oldest events are kept, so a bridge that returns still receives them in order, but it misses the events that arrived while the queue was full and must resynchronise another way (ADR-0191). Raise it only for a bridge you expect to be down for a very long time. **Requires restart.** |

A registration file with a duplicate `id` or `as_token` against another
configured registration is rejected — per spec this MUST be unique — and
drops every registration from the batch rather than guessing which one
should win; check the startup log for `start.appservice_registration_rejected`
events. `as_token`/`hs_token` are held in an mlocked `core::SecretBuffer` and
never appear in logs or diagnostics.

An application service is refused (`403`) on every operator and admin route,
even when it asserts a server administrator: to use one, log in as that
administrator.

Identity assertion (`?user_id=` with the `as_token`) acts only as a user that
exists and is not deactivated: a bridge must create each virtual user with
`POST /register` (`type: m.login.application_service`) before asserting it,
otherwise the request is `403 M_FORBIDDEN`. The bridge's own
`sender_localpart` user is created at startup. A bridge cannot register, log in
as or assert a user inside another bridge's *exclusive* namespace
(`M_EXCLUSIVE`), and an `as_token` request is refused (`403 M_FORBIDDEN`) on the
Account Management endpoints (`/account/password`, `/account/deactivate`,
`/account/3pid*`); only `GET /account/whoami` accepts assertion.

Outbound delivery (`PUT /_matrix/app/v1/transactions/{txnId}`) is wired into
the event pipeline: every event is queued durably, one event per transaction,
for each appservice interested in it. An appservice is interested in an event
when the sender, or the `state_key` of an `m.room.member` event (an invite,
kick or ban names its target there, so a virtual user is told it was invited
before it joins), is a local user in its `users` namespaces, when a user
joined to the room is, or when the room matches its `rooms` or `aliases`
namespaces (any alias of the room). `POST /createRoom` queues the events it
creates (create, membership, power levels, join rules, ...) like any other. A
registration with `receive_ephemeral: true` also receives `m.typing`,
`m.receipt` and `m.presence` data in the transaction's `ephemeral` array: typing and receipts for
rooms it is interested in (a private read receipt only for a user in its
namespaces), presence for users in its namespaces or sharing a room with one of
its users. Ephemeral data is held in memory, at most 512 items per appservice,
the latest per room, user or receipt slot, so it is not redelivered after an
outage or a restart (ADR-0190).

An appservice can test the connection with `POST
/_matrix/client/v1/appservice/{appserviceId}/ping`, authenticated with its
own `as_token`; the homeserver calls `POST /_matrix/app/v1/ping` on the
registered `url` and answers `{"duration_ms": N}`, or `400 M_URL_NOT_SET`,
`403 M_FORBIDDEN`, `502 M_CONNECTION_FAILED`, `502 M_BAD_STATUS` (with the
appservice's `status` and `body`) or `504 M_CONNECTION_TIMEOUT`. The call is
bounded by `appservice.total_timeout_seconds`. An appservice can publish a room to the
directory of one of the protocols it declares with `PUT
/_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}`, and
`POST /publicRooms`, and the federation `publicRooms` other servers call, list those
rooms for `third_party_instance_id` (the `instance_id` from
`GET /thirdparty/protocol/{protocol}`) or together with the ordinary directory for
`include_all_networks`. The outbound query hooks
(`GET /_matrix/app/v1/users/{userId}`, `GET /_matrix/app/v1/rooms/{roomAlias}`) are called on a local miss
inside the owning appservice's namespace. Every client request that makes the server
call an appservice (the ping, and the `GET /thirdparty/*` lookups) first takes a slot in the
client-outbound budget (ADR-0079) and is answered `429 M_LIMIT_EXCEEDED` when none is free. `/_matrix/client/v3/thirdparty/*`
(`protocols`, `protocol/{protocol}`, `location`, `location/{protocol}`,
`user`, `user/{protocol}`) is implemented, backed by the outbound
`GET /_matrix/app/v1/thirdparty/*` calls to every appservice that declares a
matching protocol — see `docs/todos/capability-gaps.md`, "Application
Service API".

#### Media repository — `security.media.*`

| Key | Default | When to change |
|---|---|---|
| `security.media.max_upload_size` | `50MiB` | Maximum local upload size. Match your reverse-proxy body-size limit. |
| `security.media.max_total_size` | `250GiB` | Cap on stored local media bytes, in the database; cached remote media has its own budget below. Media is read from the database per request, so this bounds storage, not memory. Empty means no limit. |
| `security.media.max_size_per_user` | `10GiB` | Per-user media quota in bytes. Keep it at or above `max_upload_size`. Empty means no limit. |
| `security.media.max_records` | `1000000` | Cap on local media records. Each record's metadata is still held in memory (roughly 300-500 bytes), so this also bounds memory: 1,000,000 records is about 400 MB. `0` means no limit. |
| `security.media.max_records_per_user` | `20000` | One user's share of `max_records`: the live local records they own, deduplicated uploads included. An upload past it is refused with 403 `M_FORBIDDEN` (internal 507), so one account cannot fill the server-wide cap. An admin-removed record frees its slot but still counts against `max_records`. Cached remote media is never counted. `0` means no per-user limit. |
| `security.media.allowed_mime_types` | built-in list | Comma-separated allow-list; keep `application/octet-stream` so encrypted-room attachments are accepted. |
| `security.media.quarantine_unknown_mime` | `true` | Quarantine uploads whose MIME type is not in the allow-list. |
| `security.media.block_private_ip_fetches` | `true` | Block private/loopback origins when fetching remote media. |
| `security.media.remote_fetch_enabled` | `false` (the example config sets `true`) | Opt-in for live remote media fetching. While it is `false` (the default) a download or thumbnail of media hosted on another server is answered `404 M_NOT_FOUND` before any server discovery or outbound call, on the legacy `/_matrix/media/v3/` routes and the authenticated `/_matrix/client/v1/media/` routes alike. When it is `true`, fetches run on a dedicated media fetch pool, so a slow remote server never holds a main request thread, with at most `server.http.media_fetch_max_in_flight` (64) fetches running or waiting and `server.http.media_fetch_max_per_client` (8) for one client; over either the answer is `429 M_LIMIT_EXCEEDED` with `retry_after_ms` 1000. Requests for the same remote file at the same time share one fetch, and each fetch has a 30 s total deadline. A request that carries `allow_remote=false` is never fetched remotely, whatever this is set to. |
| `security.media.remote_fetch_timeout` | `30s` | Parsed and validated, but the live path does not read it: remote fetches use the fixed 30 s client-outbound deadline (bounded further by `security.federation.remote_timeout` when that is shorter). |
| `security.media.decode_in_sandbox` | `true` | Decode/thumbnail media inside a sandboxed child process. |
| `security.media.enable_av_scanner` | `true` | Does not launch a real antivirus engine — with it on, uploads are checked for the EICAR test signature, and by clamd when `clamd_socket_path` is set (`media::content_matches_eicar_test_signature`). See the warning below. |
| `security.media.clamd_socket_path` | empty (off) | Absolute path (at most 103 bytes) of a local ClamAV daemon's AF_UNIX socket. When set, media is scanned with clamd's `INSTREAM` command and cleared only by `stream: OK`; infected media, a clamd error, a timeout, an unreachable socket and media above `clamd_max_scan_size` all stay quarantined. Scans apply to media whose policy is `allow-after-scan` (local uploads, URL-preview images, and remote media once `remote_fetch_media_policy` is relaxed to it); `allow` is never scanned. Requires `enable_av_scanner=true`. Refused at startup on FreeBSD (Capsicum) and OpenBSD (unveil). Requires a restart. |
| `security.media.clamd_timeout_ms` | `10000` | Deadline for one file's whole clamd exchange, including waiting for a scan place, 100..120000. Requires a restart. |
| `security.media.clamd_max_scan_size` | `25MiB` | Media above this is not sent to clamd and stays quarantined; positive, at most `1GiB`. Match clamd's `StreamMaxLength` (default 25 MiB) and keep it at or above `max_upload_size`, or larger uploads are never scanned (startup warns). Requires a restart. |
| `security.media.clamd_max_concurrent` | `4` | Scans in flight at once, 1..64; a further scan waits for a place until its deadline, then fails closed. Requires a restart. |
| `security.media.local_upload_policy` | `allow-after-scan` | `allow`/`allow-after-scan`/`quarantine`/`deny`. |
| `security.media.remote_fetch_media_policy` | `quarantine` | Same values; defaults to `quarantine` because federated origins are unaccountable. |
| `security.media.remote_media_cache_ttl_seconds` | `86400` | How long admitted remote media is served from the local copy before it is fetched again. |
| `security.media.remote_media_cache_max_entries` | `50000` | Maximum remote media files kept; when full, the least recently used one is deleted to make room. `0` disables the cache: every request for remote media goes to the origin, and only the latest fetched file is kept. |
| `security.media.remote_media_cache_max_size` | `25GiB` | Bytes of cached remote media. The least recently used remote files are deleted to stay within it; a single file larger than this is refused with `507`. Empty means no limit. |
| `security.media.thumbnail_cache_size` | `64MiB` | Bytes of generated thumbnails kept in memory, least recently used first out, so a repeated thumbnail request does not run the decoder again. A cached thumbnail is served only while its media is still servable. Empty or `0` disables the cache. Requires a restart. |
| `security.media.thumbnail_max_concurrent_per_user` | `2` | Thumbnail decodes one requester (the user, or the client address when unauthenticated) may run at once, 1..64. A further request is refused with `429 M_LIMIT_EXCEEDED`. Requires a restart. |
| `security.media.pending_upload_ttl_seconds` | `86400` | How long an `mxc://` URI reserved by `POST /_matrix/media/v1/create` stays usable without content (the spec's recommended 24 hours), 60..604800. Returned to the client as `unused_expires_at`. Requires a restart. |
| `security.media.max_pending_uploads_per_user` | `10` | Live reservations one user may hold, 1..1000. Past it `create` answers `429 M_LIMIT_EXCEEDED`. Requires a restart. |
| `security.media.max_pending_uploads` | `10000` | Live reservations the whole server may hold, 1..1000000. Requires a restart. |
| `security.media.pending_upload_max_wait_ms` | `20000` | The longest a download of a reserved but not yet uploaded media ID waits (never longer than the request's `timeout_ms`) before `504 M_NOT_YET_UPLOADED`, 0..60000. The wait runs on the media fetch pool, never on a main request thread, and at most `server.http.media_fetch_threads` - 1 waits run at once; past that a download answers `504` at once. Requires a restart. |
| `security.media.url_preview_enabled` | `false` | Serve `GET /_matrix/client/v1/media/preview_url` (and the deprecated `/_matrix/media/v3/preview_url`). The server then fetches URLs your users name; every fetch and redirect is refused if it resolves to a private, loopback, link-local or reserved address or one in `security.federation.deny_ip_ranges`; `security.federation.allow_private_ip_ranges` never applies here. A page or image named by an `http` URL, or reached by a redirect to one, is fetched in cleartext, so the network path can read and change it, and can read any token in the URL itself (CASA exception E4, ADR-0895). While `false` the endpoint answers `404 M_UNRECOGNIZED`. Requires a restart. |
| `security.media.url_preview_max_page_size` | `1MiB` | Largest page a preview fetches; a larger one is not previewed. At most `64MiB`. Requires a restart. |
| `security.media.url_preview_max_image_size` | `5MiB` | Largest `og:image` a preview fetches and stores (also capped by `max_upload_size`). The image is stored as the requesting user's media and counts against their quota. At most `64MiB`. Requires a restart. |
| `security.media.url_preview_timeout_seconds` | `10` | Total time for one preview (page, redirects and image), 1..30. Requires a restart. |
| `security.media.url_preview_max_redirects` | `3` | Redirects a preview follows, each checked like the first hop, 0..5. Requires a restart. |
| `security.media.url_preview_cache_ttl_seconds` | `3600` | How long a preview is served from memory before the URL is fetched again, 0..86400 (`0` disables the cache). Failures are cached for at most 5 minutes. Requires a restart. |
| `security.media.url_preview_cache_max_entries` | `1000` | Previews kept in memory, least recently used first out, 0..100000. Requires a restart. |

The three local capacity limits bound media your users upload, which would otherwise
be unbounded: upload spam grows it until the database fills. Size limits must be empty
(no limit) or use the suffixes `B`, `KiB`, `MiB` or `GiB`; anything else is rejected at
startup rather than read as no limit. The effective limits are logged at startup. An upload that would cross any limit is refused with
`403 M_FORBIDDEN` (the spec's answer for "The user has reached a quota for uploaded content"; a
file type the server does not permit gets the same, and an oversized upload `413 M_TOO_LARGE`);
nothing is evicted, because clients hold `mxc://` URIs
for what is already stored and eviction would break those links rather than shed
load. Bytes are counted over stored blobs, so a deduplicated upload consumes a
record but no additional bytes.

Remote media is stored under one `@remote-media:<origin>` owner per origin and is
charged only to its own budget, `remote_media_cache_max_entries` and
`remote_media_cache_max_size`, never to the local limits, so caching other servers'
media cannot make a local upload fail. Size the disk for both budgets together.
Repeated requests for the same remote media
within `remote_media_cache_ttl_seconds` are served from the stored copy without
contacting the origin, including after a restart; remote media held in quarantine
is answered `451` from the cache rather than fetched again. When you quarantine or
remove a remote file yourself, it stays blocked until you end the decision, also after
its stored copy is gone. Release it by its media ID while the copy is held. For a
removed file, or when the copy is gone, find its rule in
`GET /_matrix/client/v3/admin/safety/policy_rules` (scope `remote_media`) and delete it
with `DELETE /_matrix/client/v3/admin/safety/policy_rules/remote_media/{server}%2F{mediaId}`,
with the server name as the list shows it: in lower case, without `:8448` or a dot at the end, and an IP
address in its usual form.
Media bytes live only in
the database and are read for each request, so memory use does not grow with stored
media.

> **Encrypted-room media can never be scanned, under any configuration, by
> design.** Matrix E2EE attachments are encrypted client-side before upload;
> the homeserver only ever receives and stores an opaque
> `application/octet-stream` ciphertext blob and never holds the decryption
> key — that key travels only inside the (also encrypted) room event, which
> the server cannot read either. No setting below, no proxy placement, and no
> future scanner integration changes this without breaking E2EE's
> confidentiality guarantee. Anything below that mentions a "scanner
> verdict" applies only to plaintext media in unencrypted rooms.

Two `security.media.*` keys are not fully wired end to end yet:
`security.media.enable_av_scanner` is parsed, but does not configure or
launch an antivirus engine — it only changes how the media policy treats a
scanner verdict supplied by an upstream caller. `security.media.remote_fetch_timeout`
is parsed and validated, but the live remote-fetch path still uses
hard-coded discovery and outbound HTTP timeouts.

`local_upload_policy` and `remote_fetch_media_policy` select the acceptance
disposition for authenticated local uploads and for bytes fetched from a
federated origin, independently. Each accepts:

- `allow` — accept unconditionally; the scanner verdict is ignored.
- `allow-after-scan` — accept only when the scanner verdict is clean;
  quarantine or reject otherwise. This is the only behaviour that existed
  before these keys were introduced.
- `quarantine` — always hold for manual admin review via the
  `/_merovingian/admin/media/{quarantine,release,remove}` routes.
- `deny` — reject unconditionally.

`remote_fetch_media_policy` defaults to `quarantine` rather than mirroring
`local_upload_policy`'s `allow-after-scan` default: unlike a local upload, a
federated origin has no accountable local identity behind it, and Merovingian
does not run a real AV scanner for *any* media source today, so there is
never a genuine "clean" verdict to trust for remote-fetched bytes. Operators
who accept that risk, or who front the server with a real scanning proxy
that populates the scanner verdict, can set this to `allow-after-scan` or
`allow` explicitly.

#### Trust and safety — `security.trust_safety.*`

The trust-safety transport is opt-in and fail-closed by default.

| Key | Default | When to change |
|---|---|---|
| `security.trust_safety.enabled` | `false` | Set `true` to consult a remote policy service for registration, room creation, inbound federation, and media downloads. |
| `security.trust_safety.policy_server_url` | (empty) | HTTPS URL of the policy service. Required when enabled. |
| `security.trust_safety.policy_server_timeout` | `5s` | Policy request timeout. |
| `security.trust_safety.policy_server_allow_without_result` | `false` | Set `true` to allow the guarded workflow when the policy service is unreachable. Defaults fail-closed. |

When enabled, Merovingian POSTs a small JSON decision request — `surface`,
`entity`, `server_name` — to the configured HTTPS endpoint. The response
body is expected to be JSON with at least:

- `action` — one of `allow`, `deny`, `quarantine`, `lock_account`,
  `suspend_account`.
- `rule_id` — optional, recommended for audit correlation.
- `summary` / `reason` — optional operator-facing text.

If the policy server is unreachable, returns a non-2xx status, omits a
usable decision, or sends malformed JSON, the guarded workflow is rejected
unless `security.trust_safety.policy_server_allow_without_result=true`.

For inbound federation the decision about an origin is kept for 30 seconds, and
simultaneous requests from one origin wait for a single request to the policy service,
so a peer cannot use up the calls the policy service is allowed at once to decide for
others. When no call is allowed because others hold them all, an origin decided about
within the last ten minutes keeps that decision; any other origin is judged by
`policy_server_allow_without_result`. A change you make at the policy service can take
up to 30 seconds to reach requests already decided. Registration, room and media checks
are not remembered. ADR-0635.

The host in `policy_server_url` is resolved by this server, as it is for an
application service: it is your own configuration, so a policy service on a
private network or a loopback address works, and the usual private-address
refusal for federation peers does not apply to it. The certificate must still
be valid for the host name. A failed lookup or connection is logged at warning
level (`Policy server call failed`). To protect the request threads, at most a
quarter of `server.http.request_threads` (at least 2) policy calls are in
flight at once, and half of that for any one kind of request (registration,
room creation, media, federation). A call over that is not made and counts as
"no usable decision": the workflow is rejected, or allowed with
`policy_server_allow_without_result=true`, as for an unreachable server (log
line `Policy server call not made: too many are in flight`).

#### Logging redaction — `security.logging.*`

| Key | Default | When to change |
|---|---|---|
| `security.logging.redact_tokens` | `true` | Only `true` is accepted: `false` is refused at start-up with a configuration error, because tokens are always redacted from logs. |
| `security.logging.redact_event_content` | `true` | Only `true` is accepted: `false` is refused at start-up, because event content is always redacted from logs. |

#### Client rate limits — `client_rate_limits.*`

Two independent wall-clock token-bucket tiers are enforced on every
client-server request:

- **Per-IP**, keyed by `(effective_client_ip, normalized_route)`.
- **Per-user**, keyed by the authenticated `user_id` plus the normalized
  route for requests that present a valid access token.

The longest matching `<target>` prefix wins; path parameters such as
`roomId`, `deviceId`, and `mediaId` are coalesced into placeholders so a
single cap covers all rooms/devices/media. Every entry rejects a zero cap, a
zero window or a window over 3600 seconds at startup. Changes require a server restart.

| Key | Default | When to change |
|---|---|---|
| `client_rate_limits.per_ip.<target>` | see defaults below | Per-IP cap for requests matching `<target>` prefix. |
| `client_rate_limits.per_user.<target>` | see defaults below | Per-user cap keyed by authenticated `user_id`. |
| `client_rate_limits.default_per_ip` | `600/60s` | Fallback cap for unmatched targets. |
| `client_rate_limits.tier.<auth_sensitive\|media\|sync\|federation\|admin\|generic>` | see engine defaults | Per-tier override. An unknown tier name is a config parse error. |

Default route-aware policies applied when no override is configured:

| Endpoint class | Default policy |
|---|---|
| Login / registration | 20/60s per IP; 5/60s per user on `/login` |
| Device and key APIs | 120/60s per IP |
| Delayed-event management and lookup (`/_matrix/client/v1/delayed_events/`, `/_matrix/client/unstable/org.matrix.msc4140/delayed_events/`) | 3000/60s per IP; 120/60s per user |
| Media uploads and downloads | 120/60s per IP |
| Media thumbnails | 240/60s per IP |
| Search (`/_matrix/client/v3/search`) | 20/60s per IP |
| Room directory (`/_matrix/client/v3/publicRooms`) | 120/60s per IP |
| Classic sync (`/_matrix/client/v3/sync`) and unstable sliding-sync aliases | 3000/60s per IP |
| Stable sliding sync (`/_matrix/client/v4/sync`) | 600/60s generic per-IP default |
| Login token minting (`/_matrix/client/v1/login/get_token`) | 4/60s per user |
| URL previews (`/_matrix/client/v1/media/preview_url`, `/_matrix/media/v3/preview_url`) | 30/60s per user |
| Asynchronous upload reservations (`/_matrix/media/v1/create`) | 30/60s per user |
| Delayed-event scheduling paths (`.../rooms/{roomId}/delayed_event/{eventType}/{txnId}`, both prefixes) | 60/60s per user |
| LiveKit token requests (`/_matrix/client/v1/rtc/livekit/get_token`, `/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token`) | 60/60s per user |
| Generic client APIs | 600/60s per IP fallback |

Example overrides:

```ini
client_rate_limits.per_ip./_matrix/client/v3/login=20/60s
client_rate_limits.per_user./_matrix/client/v3/login=5/60s
client_rate_limits.default_per_ip=600/60s
```

Client startup or opening a large room can request many different thumbnails
in a short burst. Those requests share a per-IP thumbnail bucket, whose
240/minute default accommodates ordinary browsing without widening upload or
full-download limits. For installations still seeing thumbnail HTTP 429
responses, increase the thumbnail prefixes only, for example:

```ini
client_rate_limits.per_ip./_matrix/client/v1/media/thumbnail=480/60s
client_rate_limits.per_ip./_matrix/media/v3/thumbnail=480/60s
```

Restart to apply, then review actual 429 responses and resource use before
raising the cap further. These overrides preserve upload/download limits.
A `client_rate_limits.tier.media` override would change all media operations.
Classic sync and the unstable sliding-sync aliases have a 3000/60s per-IP
default. The current classifier leaves stable `/v4/sync` in the generic tier
(default 600/60s). Investigate immediate responses, shared IPs and retry loops
before tuning the tier used by the route. Search has a separate 20/60s per-IP default.
Hiding warnings does not prevent HTTP 429s.

#### Per-module log levels — `log_modules.*`

| Key | Default | When to change |
|---|---|---|
| `log_modules.<module>` | unset | Override the level for a specific module. |
| `log_modules.*` | unset | Set the default level for all unlisted modules. |

The default is `info`. `--debug` enables debug output at the console sink;
module/default settings still filter both console and file output. To enable
debugging for a module, use `--debug` and `log_modules.<module>=debug`.
Use `log_modules.*=debug` only when debug output is wanted for unlisted modules
as well. See [`docs/log-filtering.md`](log-filtering.md) for the module list.

### Reloadability policy

Configuration keys are classified as **reloadable** or **restart-required**.
Restart-required keys affect stable process identity or secret-source
selection; reloadable keys are runtime policy or limit values intended to be
applied through a future reload path without a full homeserver restart.

**Today every configuration change needs a restart.** The server reads its
configuration once, at start-up. It installs no SIGHUP handler (only SIGINT and
SIGTERM, for shutdown, and SIGPIPE, which is ignored), has no admin socket, and
no other code path re-reads the file or applies a changed value to a running
process. The classification below is therefore not a promise that a key can be
changed live. It is used by `--plan-config-reload`, which compares two config
files offline and reports how each differing key *would* be classified once a
reload path exists, and by the runtime config snapshot described below, which
only the unit tests call. A key marked "Reloadable" still needs a restart to
take effect.

| Key or key group | Policy |
|---|---|
| `server.name` | Restart required |
| `database.uri_file` | Restart required |
| `database.role` | Restart required |
| `database.migration_role` | Restart required |
| `database.runtime_role` | Restart required |
| `listeners.*.tls_certificate_file` | Restart required |
| `listeners.*.tls_private_key_file` | Restart required |
| `listeners.*.reverse_proxy` | Restart required |
| `listeners.admin.*` | Restart required |
| `security.federation.*` | Restart required |
| `server.client_api.*` | Restart required |
| `client_rate_limits.*` | Restart required |
| `listeners.max_queued_connections` | Reloadable |
| `log_modules.*` | Restart required |
| `security.secrets.master_key_file` | Restart required |
| `federation.worker.*` | Restart required |
| `server.cors.*` | Restart required |
| `server.http.*` | Restart required |
| `server.identity_server.*` | Restart required |
| `server.push.*` | Restart required |
| `server.email.*` | Restart required |
| `appservice.*` | Restart required |
| `presence.*` | Restart required |
| `database.pool_size` | Restart required |
| `server.turn.*` | Reloadable |
| `server.rtc.livekit.service_url` | Reloadable |
| `server.rtc.livekit.*` (the built-in token service) | Restart required |
| `server.delayed_events.*` | Restart required |
| `server.sticky_events.*` | Restart required |
| `security.trust_safety.*` | Reloadable |
| `security.access_token_lifetime_ms` / `security.refresh_token_lifetime_ms` / `security.audit_log_retention_days` | Reloadable |
| `security.login_throttle.*` | Reloadable |
| `security.login_token.enabled` | Reloadable |
| Other `listeners.*` keys (except `reverse_proxy` and `listeners.admin.*`) | Reloadable |
| `security.registration.*` | Reloadable |
| `security.encryption.*` | Reloadable |
| `security.media.thumbnail_cache_size` / `security.media.thumbnail_max_concurrent_per_user` | Restart required |
| `security.media.url_preview_*` | Restart required |
| `security.media.pending_upload_ttl_seconds` / `security.media.pending_upload_max_wait_ms` / `security.media.max_pending_uploads` / `security.media.max_pending_uploads_per_user` | Restart required |
| `security.media.clamd_*` | Restart required |
| Other `security.media.*` keys | Reloadable |
| `security.password_policy.*` | Restart required |
| `security.password_hashing.max_concurrent` | Restart required |
| `security.logging.*` | Reloadable |
| `server.oauth.*` | Restart required |
| `server.sso.*` | Reloadable |

`--plan-config-reload <current> <next>` compares two validated configs and
reports the reload action:

```text
Reload plan: changes=1 reloadable=1 restart_required=0
Reload action: reloadable
security.media.remote_fetch_timeout=reloadable
```

```text
Reload plan: changes=1 reloadable=0 restart_required=1
Reload action: restart required
server.name=restart_required
```

```text
Reload plan: changes=0 reloadable=0 restart_required=0
Reload action: no changes
```

A successful plan always exits with status `0`, even when the action says a
restart is required, because the planning operation itself succeeded.

### Runtime config snapshot

The runtime config snapshot owns the currently validated in-memory config and
can apply a candidate config only when the reload plan has no
restart-required changes:

| Outcome | Meaning |
|---|---|
| `unchanged` | Candidate config matches the current runtime config. |
| `applied` | Candidate config changed only reloadable keys and replaced the in-memory snapshot. |
| `restart_required` | Candidate config changed at least one restart-required key and was not applied. |

The snapshot is an internal foundation for future live reload. Nothing in the
server binary constructs it: it is not connected to SIGHUP, an admin socket, or
any external control API, and only the unit tests call `apply_reload`.

### Startup hardening self-check

Startup logs a fixed checklist of hardening signals and refuses to start
unless every check reports `enabled` (`src/main.cpp`). Most checks are real
compile-time macros or runtime probes (ELF inspection, `/proc/self/status`,
`pledge`/Capsicum queries, `getrlimit`/`prctl`); a check reports `unknown`
only when its probe cannot run on the current platform (e.g. the Linux-only
probes on non-Linux, non-BSD platforms), never as a placeholder.

No environment variable, config key or command-line flag turns the runtime
hardening off. The server ignores `MEROVINGIAN_TEST_DISABLE_HARDENING`, which
older versions honoured; remove it from a unit or container if it is still set
([ADR-0884](adr/0884-only-a-test-executable-can-leave-its-process-unhardened.md)).

| Check | Current signal source |
|---|---|
| `compiler hardening` | Compile-time stack-protector + FORTIFY_SOURCE + PIE macros |
| `linker hardening` | ELF probe (RELRO, bind-now, noexecstack); `unknown` for statically-linked binaries |
| `PIE` | ELF probe; `unknown` if the probe cannot run or the binary is static |
| `RELRO` | ELF probe |
| `stack protector` | Compile-time macro |
| `FORTIFY_SOURCE` | Compile-time macro |
| `seccomp` | Runtime probe via `/proc/self/status` (Linux); `unknown` if the filter isn't applied or the platform isn't Linux |
| `pledge/unveil` | Runtime probe on OpenBSD; reports `enabled` (not applicable) on other platforms |
| `capsicum` | Runtime probe on FreeBSD; reports `enabled` (not applicable) on other platforms |
| `privilege drop` | Runtime non-root check on Linux; `unknown` on platforms without a probe |
| `filesystem restrictions` | Runtime non-root check on Linux; `unknown` on platforms without a probe |
| `core dump policy` | `getrlimit(RLIMIT_CORE)` probe on Linux; `unknown` elsewhere |
| `no_new_privs` | `PR_SET_NO_NEW_PRIVS` probe on Linux; `unknown` elsewhere |
| `capability bounding` | Capability bounding-set drop probe on Linux; `unknown` elsewhere |
| `secret redaction policy` | Enabled by validated logging defaults |

### Production packaging

Production package assets are intentionally separated from the bootstrap
config: `packaging/systemd/merovingian.service`, `packaging/openrc/merovingian`,
`packaging/rc.d/merovingian`, and `Dockerfile`. These assets are deployment
scaffolds until the production gates in
[`docs/todos/production-milestone.md`](todos/production-milestone.md) pass —
do not publish them as a production release while runtime listeners, durable
storage, federation verification, or hardening checks remain incomplete.

The server refuses to start unless every check in the table above reports
`enabled`, and two deployment details decide that:

* **Build optimised.** Meson's default buildtype is `debug` (`-O0`), which
  leaves `_FORTIFY_SOURCE` undefined, so the `FORTIFY_SOURCE` check stays
  `unknown`. The packaging scripts and the `Dockerfile` pass
  `--buildtype=release`; if you build from source, do the same
  (`meson setup build --buildtype=release -Dhardening=true`). Meson prints a
  warning at configure time if you do not.
* **Run with no capabilities.** A non-root process cannot drop its own
  capability bounding set. The systemd unit empties it with
  `CapabilityBoundingSet=`; for the Docker image, start the container with
  `docker run --cap-drop=ALL --security-opt=no-new-privileges ...`, or the
  `capability bounding` check stays `unknown`.
* **Provide the master key.** The image's `/etc/merovingian/merovingian.conf` is
  the example config, which sets `security.secrets.master_key_file` to
  `/etc/merovingian/master-key`. The image ships no key, so mount one there
  (generated as in [Generate the master key](#3-generate-the-master-key), mode
  `0400`, owned by the `merovingian` user) or point the setting at your own
  path. Without it `--check-config` and startup reject the configuration.

## Database backends

### SQLite (development and evaluation)

SQLite is a single-file store with no separate server process. It is not
recommended for production because it lacks connection pooling, concurrent
write scaling, and role separation.

```ini
database.backend=sqlite
database.sqlite_path=/var/lib/merovingian/merovingian.sqlite3
```

Remove or comment out the PostgreSQL keys when switching to SQLite. Only one
`database.backend` line may be active.

### PostgreSQL (production)

Keep the default backend and store the connection URI in an owner-only secret
file. The first command creates the file, empty, with its final owner and mode, so
that no other local user can open it when the password goes in:

```sh
sudo install -m 0400 -o merovingian -g merovingian /dev/null /etc/merovingian/db-uri
sudo tee /etc/merovingian/db-uri > /dev/null
```

The second command reads the URI from the terminal, which keeps the password out of
the shell's history. Type it on one line, such as
`postgresql://merovingian:PASSWORD@localhost/merovingian`, then press Enter and Ctrl-D.

**If you followed this section in 1.1.3 or older** and the host has other local accounts,
change the password of the database role: the file was readable by all of them until the
`chmod`. The old recipe also left the mode `0600`, which the server refuses; set `0400`.

```ini
database.backend=postgresql
database.uri_file=/etc/merovingian/db-uri
database.role=runtime
database.pool_size=16
```

`database.role=migration` is reserved for the offline migration planner. The live
server requires `database.role=runtime`. Startup fails closed if the URI file
is missing, unreadable, or empty; the server never falls back to an ephemeral
in-memory database. The programmatic-only in-memory backend exists for tests
and cannot be selected in the config file.

### PostgreSQL database encoding

The database's encoding must be `UTF8`. The server refuses to start on any other, because PostgreSQL then stores text
that is not valid, or refuses text that is. Create the database with its encoding named:

    sudo -u postgres createdb --encoding=UTF8 --template=template0 --owner=merovingian merovingian

Check an existing one:

    sudo -u postgres psql -d merovingian -Atc 'SHOW server_encoding'

`initdb` in the locale `C` or `POSIX` makes `SQL_ASCII` databases. An encoding cannot be changed in place. To move the
data of such a database:

1. Stop the server, and make a backup as in "Backup and restore".
2. Dump the database as UTF-8. **Keep `--encoding=UTF8`**: without it PostgreSQL copies text that is not valid into the
   new database without an error.

       sudo -u postgres pg_dump --encoding=UTF8 --format=custom merovingian > merovingian-utf8.dump

3. If the dump stops with "invalid byte sequence", some stored text is not UTF-8. Save this as `find-invalid-text.sql`
   and run it with `sudo -u postgres psql -d merovingian < find-invalid-text.sql`. It prints each column with such
   text and the number of its rows:

       CREATE FUNCTION pg_temp.is_utf8(value text) RETURNS boolean LANGUAGE plpgsql AS $$
       BEGIN
         PERFORM convert_from(textsend(value), 'UTF8');
         RETURN true;
       EXCEPTION WHEN character_not_in_repertoire OR untranslatable_character THEN
         RETURN false;
       END $$;
       SELECT format('SELECT %L AS table_name, %L AS column_name, count(*) AS rows FROM %I '
                     'WHERE NOT pg_temp.is_utf8(%I) HAVING count(*) > 0',
                     table_name, column_name, table_name, column_name)
       FROM information_schema.columns WHERE table_schema = 'public' AND data_type = 'text' \gexec

   Rows of `to_device_messages.message_type` are safe to delete: they came from a client that sent a broken event type,
   and no client can read them. The function lives as long as its session, so do it in one `psql` session. First put the
   file where the user `postgres` can read it, with `install -m 0644 find-invalid-text.sql /tmp/`, and then:

       \i /tmp/find-invalid-text.sql
       DELETE FROM to_device_messages WHERE NOT pg_temp.is_utf8(message_type);

   Do the same for `account_data.event_type`, `room_account_data.event_type` and `client_txn_ids.txn_id`. For any other
   column look at the rows before you change them. Then dump again.
4. Create the new database and restore into it:

       sudo -u postgres createdb --encoding=UTF8 --template=template0 --owner=merovingian merovingian_utf8
       sudo -u postgres pg_restore --exit-on-error --single-transaction --dbname=merovingian_utf8 < merovingian-utf8.dump

5. Rename the databases, so that the connection URI stays as it is:

       sudo -u postgres psql -d postgres -c 'ALTER DATABASE merovingian RENAME TO merovingian_old'
       sudo -u postgres psql -d postgres -c 'ALTER DATABASE merovingian_utf8 RENAME TO merovingian'

   Settings and grants made on the database itself (`ALTER DATABASE ... SET`, `GRANT ... ON DATABASE`) are not in the
   dump: make them again as in the provisioning script.
6. Start the server, check it, and drop `merovingian_old` when you no longer need it.

### Rows the first start deletes

Earlier versions stored some rows that can stop the server or a user's sync. The server deletes them at every start,
before it loads the tables. The log names each statement and its number of rows as `store.rows_repaired`.
**Make a backup of the database before you update.** Deleted rows can only come back from a backup. The server deletes:

- queued federation transactions and delivery records whose server name is over 255 bytes;
- delivery records of servers that never answered, with nothing queued and a next retry more than a day past;
- key signatures, key backup sessions and account data with a user, device, room or session ID or a type over 255 bytes
  (a client that used such IDs must upload these entries again under shorter ones);
- on SQLite, to-device messages, account data and transaction records whose type or transaction ID is not UTF-8.

On SQLite, stop every other program that uses the database first. If one is writing while there are rows to delete, the
server refuses to start and changes nothing. Start the server again.

### Offline migration planning

`merovingian-db-migrate` plans schema migrations without starting the runtime:

```sh
merovingian-db-migrate --plan 1 2 --migrations migrations/
```

The schema is at version 2 and `migrations/` holds `001_initial_schema.sql` and
`002_oauth_tables.sql` (1.1.0), so `--plan 1 2` is the plan that takes a 1.0.x
database to this release: migration 002 alone. With `--migrations`, the steps come
from the files whose version lies between `<current-version>` (exclusive) and
`<target-version>`, and the plan is rejected (exit 78) unless they run
contiguously; without `--migrations`, the plan is built from the steps this build
carries. A plan to a version this build does not have, such as `--plan 2 3`, is
rejected.

The tool only prints a plan. It takes no database URI or config file, never
opens a database, and never changes one: it sets the migration role
internally and does not read a config. It only reads the
`*.sql` migration files named by `--migrations`, if given, and writes the plan
to standard output.

| Exit code | Meaning |
|---|---|
| `0` | The plan was built and printed, or `--help` / `--version` was given. |
| `64` | Usage error: wrong arguments, or a version that is not a decimal integer between 0 and 4294967295. |
| `65` | The `--migrations` directory or one of its files could not be loaded. |
| `78` | The plan was rejected, for example a version this build does not have or a gap in the migration files. The reason is printed. |

The live server applies pending migrations automatically on startup.

## Running the server

### Command-line interface

```text
merovingian-server [--dry-run]
merovingian-server [--dry-run] --config <path>
merovingian-server [--config <path>] --bootstrap-admin <localpart> \
  --bootstrap-admin-password-file <path>
merovingian-server [--config <path>] --after-restore
merovingian-server [--config <path>] --enrol-admin-totp <localpart> \
  --admin-totp-uri-file <path>
merovingian-server --check-config <path>
merovingian-server --plan-config-reload <current> <next>
merovingian-server --help
merovingian-server --version
```

| Flag | Purpose |
|---|---|
| `--config <path>` | Path to `merovingian.conf`. |
| `--dry-run` | Validate config and print the startup summary without binding listeners. |
| `--check-config <path>` | Validate the config file and exit. |
| `--after-restore` | Give the database a fresh sync token epoch and exit, without serving. Run it once after restoring a backup, before the server first starts on the restored database (see [Restore and recovery validation](#restore-and-recovery-validation), ADR-0592). Refuses the `memory` backend; cannot be combined with `--dry-run` or `--bootstrap-admin`. |
| `--bootstrap-admin <localpart>` | Create an admin account during startup, then continue serving. Requires `--bootstrap-admin-password-file`. |
| `--bootstrap-admin-password-file <path>` | Nonempty, service-owned mode-0400 regular password file, at most 4096 bytes; symlinks are rejected and the first line is read into locked memory. |
| `--enrol-admin-totp <localpart>` | Give the administrator `@<localpart>:<server.name>` a new TOTP secret, replacing any earlier one, and exit without serving (ADR-0887). Requires `--admin-totp-uri-file`; cannot be combined with `--dry-run`, `--after-restore` or `--bootstrap-admin`. Needs `security.secrets.master_key_file`. See [Admin API](#admin-api). |
| `--admin-totp-uri-file <path>` | Where to write the new secret's `otpauth://` URI: a new file (it must not exist; a symbolic link is refused), created mode `0400`. The file is created first, and the URI is written and synced before the new secret is stored, so a path that is refused or a write that fails leaves the earlier secret in place. The URI holds the secret. Load it into an authenticator, then delete the file. |
| `--plan-config-reload <current> <next>` | Compare two configs and report reloadability. |
| `--debug` | Enable debug-level console diagnostics. |
| `--log-file <path>` | Write trace/debug diagnostics to a file. |

The thumbnail worker (`libexecdir/merovingian/merovingian-thumbnail-worker`) takes
one flag of its own: `--version` prints its version and its libpng and
libjpeg-turbo lines in the form shown in
[Library versions in the startup log](#library-versions-in-the-startup-log),
after entering its sandbox as it does for every request.

### Start the server

```sh
merovingian-server --config /etc/merovingian/merovingian.conf
```

The process binds the configured listeners, launches the federation worker
(when enabled), runs a hardening self-check, and logs `Listeners active;
awaiting traffic. Send SIGINT or SIGTERM to stop.`

### systemd

Distro packages install `packaging/systemd/merovingian.service`. The `.deb`
enables it on install. The `.rpm` packages (Fedora, RHEL and openSUSE) leave it
to the host's systemd preset policy, which on those distributions disables a new
unit unless a preset file names it. Enable and start it:

```sh
systemctl enable --now merovingian.service
```

The unit runs as the `merovingian` user, restricts filesystem access to
`/var/lib/merovingian` and `/var/log/merovingian`, and applies
`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, and other hardening.

### Smoke test

After starting:

```sh
curl -s http://127.0.0.1:8008/_matrix/client/versions
```

Expect a JSON response listing supported Matrix client-server versions.

## Reverse proxy

Merovingian is designed to sit behind a reverse proxy. The proxy should:

- Own public TLS, and accept **TLS 1.3 only**: the project's minimum on every connection is TLS 1.3
  ([ADR-0880](adr/0880-tls-1-3-is-the-minimum-on-every-connection.md)). The nginx, Apache and HAProxy
  examples below set it, and so do the Caddy and Traefik examples: in Caddy, a `tls` block with
  `protocols tls1.3` in each site, because Caddy's default also allows TLS 1.2; in Traefik, a TLS option
  with `minVersion: VersionTLS13` on each router. In Cloudflare, set the minimum TLS version to 1.3 for
  the edge and use TLS 1.3 to the origin.
- Forward `Origin` and `Authorization` headers unmodified.
- **Not** add `Access-Control-Allow-*` headers for `/_matrix/` routes.
- Route `/_matrix/client/` and `/_matrix/media/` to `127.0.0.1:8008`.
- Route `/_matrix/federation/` and `/_matrix/key/` to `127.0.0.1:8009`.
- Serve `/.well-known/matrix/client` and `/.well-known/matrix/server` directly
  (or forward them, but keep their own CORS headers).
- Overwrite `X-Forwarded-For` with the direct TCP peer IP (never append to a
  client-supplied value) so `server.trusted_proxies` can enforce per-client
  rate limits correctly.

Set Merovingian's listeners to loopback cleartext behind the proxy:

```ini
listeners.client.bind=127.0.0.1:8008
listeners.client.tls=false
listeners.federation.bind=127.0.0.1:8009
listeners.federation.tls=false
server.trusted_proxies=127.0.0.1
```

### nginx example

Terminates TLS in nginx, serves the `.well-known` discovery JSON inline, and
routes client/media traffic to `8008` and federation/key traffic to `8009` by
path. Replace `matrix.example.org` with your `server.public_baseurl` host.

```nginx
server {
    listen 80;
    server_name matrix.example.org;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name matrix.example.org;

    ssl_certificate     /etc/letsencrypt/live/matrix.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/matrix.example.org/privkey.pem;
    ssl_protocols       TLSv1.3;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    # Do NOT add Access-Control-Allow-* here — Merovingian emits CORS headers
    # on all /_matrix/ responses; duplicate values break browser clients.

    location = /.well-known/matrix/client {
        default_type application/json;
        add_header Access-Control-Allow-Origin "*" always;
        return 200 '{"m.homeserver":{"base_url":"https://matrix.example.org"}}';
        # With server.rtc.livekit.service_url set, a document served here instead of by Merovingian must carry the
        # "org.matrix.msc4143.rtc_foci" member itself:
        # {"m.homeserver":{...},"org.matrix.msc4143.rtc_foci":[{"type":"livekit","livekit_service_url":"https://..."}]}
    }

    location = /.well-known/matrix/server {
        default_type application/json;
        add_header Access-Control-Allow-Origin "*" always;
        return 200 '{"m.server":"matrix.example.org:443"}';
    }

    location /_matrix/federation/ {
        proxy_pass http://127.0.0.1:8009;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        # $remote_addr, not $proxy_add_x_forwarded_for — the latter lets a
        # client forge another user's rate-limit bucket.
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    location /_matrix/key/ {
        proxy_pass http://127.0.0.1:8009;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    location /_matrix/client/ {
        proxy_pass http://127.0.0.1:8008;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    # Media needs its own block: falling through to the catch-all below
    # breaks upload/download CORS preflight, and nginx's default
    # client_max_body_size (1 MiB) silently 413s uploads before Merovingian
    # ever sees them. Match security.media.max_upload_size (default 50 MiB).
    location /_matrix/media/ {
        proxy_pass http://127.0.0.1:8008;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        client_max_body_size 50m;
    }

    location / {
        return 403;
    }
}

# Native federation listener for servers that skip .well-known delegation.
# Optional if every remote server follows .well-known/matrix/server, but
# harmless to keep.
server {
    listen 8448 ssl http2;
    server_name matrix.example.org;

    ssl_certificate     /etc/letsencrypt/live/matrix.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/matrix.example.org/privkey.pem;
    ssl_protocols       TLSv1.3;

    location /_matrix/federation/ {
        proxy_pass http://127.0.0.1:8009;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    location /_matrix/key/ {
        proxy_pass http://127.0.0.1:8009;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    location / {
        return 403;
    }
}
```

nginx agrees the TLS version before it knows which `server_name` the client
asked for, so it may use the `ssl_protocols` of the socket's default server. If
other sites share `:443` or `:8448` with Merovingian, set `ssl_protocols TLSv1.3;`
on that socket's default server too, or give Merovingian its own socket. Then
check the result with the TLS test under [Smoke test for every
proxy](#smoke-test-for-every-proxy).

**Apache** serves the discovery files from static files — create them once
before reloading:

```sh
mkdir -p /var/www/merovingian/.well-known/matrix
printf '{"m.homeserver":{"base_url":"https://matrix.example.org"}}' \
    > /var/www/merovingian/.well-known/matrix/client
printf '{"m.server":"matrix.example.org:443"}' \
    > /var/www/merovingian/.well-known/matrix/server
```

A static `client` file is not produced by Merovingian: with `server.rtc.livekit.service_url` set, add the
`org.matrix.msc4143.rtc_foci` member to it yourself (see Voice and video calls above), or let Merovingian answer
`/.well-known/matrix/client`.

### Apache httpd example

This example assumes `mod_ssl`, `mod_headers`, `mod_proxy`,
`mod_proxy_http`, and `mod_rewrite` are enabled. Apache owns public ports `443`
and `8448`; Merovingian listens only on loopback ports `8008` and `8009`. The
`443` vhost handles both client and delegated federation traffic by path.

```apache
# Port 8448 must be declared before the VirtualHost blocks that use it.
Listen 8448

# ── HTTP → HTTPS redirect ─────────────────────────────────────────────────────
# Redirect all plain-HTTP requests to HTTPS so no Matrix credentials or tokens
# are ever sent in the clear.
<VirtualHost *:80>
    ServerName matrix.example.org
    RewriteEngine On
    RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
</VirtualHost>

# ── Primary HTTPS block (client-server API + delegated federation) ────────────
# Handles: Matrix clients (/_matrix/client/), media (/_matrix/media/), and
# federation delegated from port 443 via /.well-known/matrix/server.
<VirtualHost *:443>
    ServerName matrix.example.org

    # ── TLS ───────────────────────────────────────────────────────────────────
    # Terminate TLS here; Merovingian binds to cleartext loopback only.
    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/matrix.example.org/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/matrix.example.org/privkey.pem
    # Disable TLS 1.0 and 1.1 — both have known practical attacks.
    # Matrix spec requires TLS; older versions are non-compliant.
    SSLProtocol           -all +TLSv1.3

    # ── Security response headers ──────────────────────────────────────────────
    # HSTS: instructs browsers to enforce HTTPS for one year and opts the domain
    # into browser-bundled preload lists for first-visit protection.
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
    # Prevent MIME-type sniffing that could cause a browser to execute an
    # uploaded file served with a safe content-type.
    Header always set X-Content-Type-Options "nosniff"
    # Block this domain from being embedded in a frame on another origin,
    # protecting the login page against clickjacking.
    Header always set X-Frame-Options "DENY"
    # Do NOT add Access-Control-Allow-* here — Merovingian emits CORS headers on
    # all /_matrix/ responses. Adding them at the proxy level creates duplicate
    # values (e.g. "*, *") that browsers reject; clients show "Failed to connect"
    # even though the server returns HTTP 200.

    # ── Forwarding headers ────────────────────────────────────────────────────
    # Pass the original Host: header to Merovingian so it knows the server name
    # when constructing federation responses and verifying X-Matrix signatures.
    ProxyPreserveHost On
    # Tell Merovingian the downstream connection arrived over HTTPS.  Without
    # this, code that inspects the forwarded protocol sees cleartext.
    RequestHeader set X-Forwarded-Proto "https"
    # Overwrite X-Forwarded-For with the IP Apache received the TCP connection
    # from.  The unset+set pair prevents a client from injecting a fake IP to
    # steal another client's rate-limit budget (IP-bucket forgery).
    # Requires server.trusted_proxies=127.0.0.1 in merovingian.conf so
    # Merovingian reads this header for per-client rate limiting instead of
    # using the raw peer address (127.0.0.1 for all proxied traffic).
    RequestHeader unset X-Forwarded-For
    RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"

    # ── Proxy routing ─────────────────────────────────────────────────────────
    # Exclude /.well-known/ from proxying so the Alias directives below are
    # reached.  Without the "!" exclusion, Apache forwards well-known requests
    # to Merovingian, which returns 404 because it does not own those paths.
    ProxyPass        "/.well-known/" "!"
    # /_matrix/federation/ and /_matrix/key/ go to the federation listener (8009)
    # so X-Matrix signature auth is applied, not the client access-token gate.
    ProxyPass        "/_matrix/federation/" "http://127.0.0.1:8009/_matrix/federation/"
    ProxyPassReverse "/_matrix/federation/" "http://127.0.0.1:8009/_matrix/federation/"
    # /_matrix/key/ exposes Merovingian's signing keys for remote servers to
    # verify federation request signatures and PDU event signatures.
    ProxyPass        "/_matrix/key/" "http://127.0.0.1:8009/_matrix/key/"
    ProxyPassReverse "/_matrix/key/" "http://127.0.0.1:8009/_matrix/key/"
    # Client-server API and media go to the client listener (8008).
    # Apache does not impose a default body-size limit, so no special handling
    # is needed for media uploads; if you add LimitRequestBody, set it to at
    # least the value of security.media.max_upload_size in merovingian.conf.
    ProxyPass        "/_matrix/client/" "http://127.0.0.1:8008/_matrix/client/"
    ProxyPassReverse "/_matrix/client/" "http://127.0.0.1:8008/_matrix/client/"

    # ── Static discovery files ────────────────────────────────────────────────
    # Served by Apache directly (see the shell snippet above) so they are
    # available even when Merovingian is restarting.  The ProxyPass "!" above
    # ensures requests for these paths are never forwarded to Merovingian.
    Alias "/.well-known/matrix/client" "/var/www/merovingian/.well-known/matrix/client"
    Alias "/.well-known/matrix/server" "/var/www/merovingian/.well-known/matrix/server"

    <Directory "/var/www/merovingian/.well-known/matrix">
        Require all granted
    </Directory>

    # ── Access control ────────────────────────────────────────────────────────
    # Default-deny: block every path so a misconfiguration never accidentally
    # exposes internal services.  Apache Location directives merge in document
    # order with later entries winning, so these specific allows must come AFTER
    # the "Require all denied" catch-all below.
    <Location "/">
        Require all denied
    </Location>

    <Location "/_matrix/client/">
        Require all granted
    </Location>

    <Location "/_matrix/federation/">
        Require all granted
    </Location>

    <Location "/_matrix/key/">
        Require all granted
    </Location>

    # /.well-known discovery — CORS is required here because browser clients
    # fetch these from a different origin (e.g. element.io or localhost).  This
    # is NOT a duplicate of Merovingian's CORS: Apache serves these files
    # directly from disk and never proxies them to Merovingian.
    <Location "/.well-known/matrix/client">
        Require all granted
        ForceType application/json
        Header always set Access-Control-Allow-Origin "*"
    </Location>

    <Location "/.well-known/matrix/server">
        Require all granted
        ForceType application/json
        Header always set Access-Control-Allow-Origin "*"
    </Location>
</VirtualHost>

# ── Native federation listener (port 8448) ────────────────────────────────────
# Handles direct federation connections from servers that do not follow the
# .well-known/matrix/server delegation to port 443.  Optional if all remote
# servers support .well-known discovery, but harmless to keep.
<VirtualHost *:8448>
    ServerName matrix.example.org

    # Same certificate as port 443.
    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/matrix.example.org/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/matrix.example.org/privkey.pem
    SSLProtocol           -all +TLSv1.3

    # HSTS on the federation port prevents protocol-downgrade during server
    # discovery even when the remote server connects directly to port 8448.
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"

    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader unset X-Forwarded-For
    RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"

    # Only federation and key endpoints are reachable on port 8448.
    # The client-server API is never exposed here.
    ProxyPass        "/_matrix/federation/" "http://127.0.0.1:8009/_matrix/federation/"
    ProxyPassReverse "/_matrix/federation/" "http://127.0.0.1:8009/_matrix/federation/"
    ProxyPass        "/_matrix/key/" "http://127.0.0.1:8009/_matrix/key/"
    ProxyPassReverse "/_matrix/key/" "http://127.0.0.1:8009/_matrix/key/"

    # Default-deny: block everything not explicitly allowed above.
    <Location "/">
        Require all denied
    </Location>

    <Location "/_matrix/federation/">
        Require all granted
    </Location>

    <Location "/_matrix/key/">
        Require all granted
    </Location>
</VirtualHost>
```

### Caddy example

Caddy terminates TLS automatically with Let's Encrypt. Use a single
`matrix.example.org` site block that serves the well-known discovery
files inline and routes `/_matrix/` traffic to the loopback listeners.
Federation is reached either via the same `:443` block (with `/.well-known/
matrix/server` pointing at `:443`) or a separate `:8448` site.

```caddyfile
# ── Client-server API + delegated federation (port 443) ──────────────────────
# Caddy automatically obtains and renews a Let's Encrypt certificate for this
# site — no ssl_certificate directives are needed.  Caddy also adds HSTS and
# enables OCSP stapling by default.
matrix.example.org {
    # Accept TLS 1.3 only (ADR-0880).  Caddy's default also allows TLS 1.2.
    tls {
        protocols tls1.3
    }

    # ── Matrix homeserver discovery (served inline, not proxied) ─────────────
    # These two well-known endpoints are required by the Matrix spec and are
    # served inline by Caddy so they remain available while Merovingian restarts.
    #
    # /.well-known/matrix/client: tells Matrix clients the base URL of the
    # homeserver.  Clients request this before logging in.  CORS is required
    # here because browser clients fetch it from a different origin
    # (e.g. element.io).  This is NOT a duplicate of Merovingian's CORS —
    # Caddy serves this path directly and never proxies it.
    @clientDiscovery path /.well-known/matrix/client
    handle_response @clientDiscovery {
        header Content-Type application/json
        header Access-Control-Allow-Origin "*"
        respond `{"m.homeserver":{"base_url":"https://matrix.example.org"}}` 200
    }

    # /.well-known/matrix/server: tells remote homeservers where to send
    # federation traffic.  "m.server":"matrix.example.org:443" delegates
    # federation to this site block so no separate port 8448 DNS entry is
    # required.  Remote servers fetch this during server discovery.
    @serverDiscovery path /.well-known/matrix/server
    handle_response @serverDiscovery {
        header Content-Type application/json
        header Access-Control-Allow-Origin "*"
        respond `{"m.server":"matrix.example.org:443"}` 200
    }

    # ── Federation and key-server API ─────────────────────────────────────────
    # Routes /_matrix/federation/ and /_matrix/key/ to the federation listener
    # (8009).  The split from port 8008 (client) is intentional: federation uses
    # X-Matrix signature auth, not Bearer tokens, and must not be routed through
    # the client-server access-token gate.
    @federation path /_matrix/federation/* /_matrix/key/*
    reverse_proxy @federation 127.0.0.1:8009

    # ── Client-server API and media ───────────────────────────────────────────
    # /_matrix/client/ handles login, registration, sync, messages, etc.
    # /_matrix/media/ must be listed alongside — without it media requests fall
    # through to the `respond 403` catch-all below, failing the browser CORS
    # preflight and breaking uploads, downloads, and user avatars.
    @client path /_matrix/client/* /_matrix/media/*
    reverse_proxy @client 127.0.0.1:8008

    # ── Catch-all: deny everything else ───────────────────────────────────────
    # Block any path not matched above so a misconfiguration never accidentally
    # exposes an internal service on this hostname.
    respond 403
}

# ── Native federation listener (port 8448) ────────────────────────────────────
# Handles direct federation connections from servers that do not follow the
# .well-known/matrix/server delegation to port 443.  Optional if all remote
# servers support .well-known discovery, but harmless to keep.  Only federation
# and key endpoints are forwarded; all other paths return 403.
matrix.example.org:8448 {
    tls {
        protocols tls1.3
    }
    @federation path /_matrix/federation/* /_matrix/key/*
    reverse_proxy @federation 127.0.0.1:8009
    respond 403
}
```

Caddy ships sane defaults for HSTS and OCSP stapling, so no extra `header`
directives are required for those. Its TLS default also allows TLS 1.2, so keep
the `protocols tls1.3` blocks. CORS preflight is still
emitted by Merovingian; the `Access-Control-Allow-Origin` lines above are
only for the discovery JSON, which Caddy serves directly.

### Traefik example

Traefik v3 with the file provider. Use routers + services split by path
prefix; the static discovery files are served by a dedicated `file`
provider or a tiny HTTP backend.

```yaml
# traefik.yml (excerpt)
entryPoints:
  # Redirect all plain-HTTP traffic to HTTPS so no Matrix credentials are
  # sent in the clear.
  web:
    address: ":80"
    http:
      redirections:
        entryPoint:
          to: websecure
  # Main TLS entry point for client-server API and delegated federation.
  websecure:
    address: ":443"
  # Native Matrix federation port.  Required for servers that do not follow
  # .well-known/matrix/server delegation; optional but harmless otherwise.
  federation:
    address: ":8448"

# dynamic.yml
http:
  routers:
    # ── Client-server API + media ──────────────────────────────────────────────
    # Routes /_matrix/client/ and /_matrix/media/ to the client listener (8008).
    # Media must be included here: omitting it causes media requests to match no
    # router, return a CORS error, and break uploads, downloads, and avatars.
    client-server:
      rule: "Host(`matrix.example.org`) && (PathPrefix(`/_matrix/client/`) || PathPrefix(`/_matrix/media/`))"
      service: merovingian-client
      entryPoints: [websecure]
      tls: { certResolver: letsencrypt, options: tls13 }

    # ── Federation + key API on port 443 (delegated) ──────────────────────────
    # Routes /_matrix/federation/ and /_matrix/key/ to the federation listener
    # (8009) so X-Matrix signature auth is applied, not the client access-token
    # gate on 8008.
    federation-443:
      rule: "Host(`matrix.example.org`) && (PathPrefix(`/_matrix/federation/`) || PathPrefix(`/_matrix/key/`))"
      service: merovingian-federation
      entryPoints: [websecure]
      tls: { certResolver: letsencrypt, options: tls13 }

    # ── Native federation listener on port 8448 ───────────────────────────────
    # Accepts connections from servers that do not follow .well-known delegation.
    # The wildcard Host rule is safe here because only the federation entryPoint
    # binds port 8448 — no other services are reachable on this port.
    federation-8448:
      rule: "Host(`matrix.example.org`)"
      service: merovingian-federation
      entryPoints: [federation]
      tls: { certResolver: letsencrypt, options: tls13 }

  services:
    # Client listener (8008): login, registration, sync, messages, media, keys.
    merovingian-client:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:8008" }]
    # Federation listener (8009): server-to-server PDU exchange, key fetching,
    # and X-Matrix signature authentication.
    merovingian-federation:
      loadBalancer:
        servers: [{ url: "http://127.0.0.1:8009" }]

# Accept TLS 1.3 only (ADR-0880); every router above uses this option.
tls:
  options:
    tls13:
      minVersion: VersionTLS13
```

`/.well-known/matrix/client` and `/server` are served by Merovingian
itself; with the wildcard CORS default no Traefik middleware is needed.
Do **not** add a `headers` middleware that sets `Access-Control-Allow-Origin` —
this would create duplicate header values that browsers reject.

### HAProxy example

HAProxy is the cheapest option for high-traffic deployments because it
does not buffer requests. The frontend terminates TLS; the backends
forward to the loopback listeners. ACLs route by path prefix so client
and federation traffic land on the correct backend.

```haproxy
# ── HTTPS frontend (port 443) ─────────────────────────────────────────────────
# Terminates TLS and routes to backends by path-prefix ACL.  ACLs are evaluated
# in order; the first matching use_backend rule wins.
frontend ft_https
    bind *:443 ssl crt /etc/haproxy/certs/matrix.example.org.pem alpn h2,http/1.1 ssl-min-ver TLSv1.3
    # Redirect any plain-HTTP request to HTTPS so no Matrix credentials are
    # sent in the clear (applies when the client connects on port 80 to the
    # same listener, e.g. if bind *:80 is also present).
    http-request redirect scheme https code 301 if !{ ssl_fc }

    # Path-prefix ACLs — determines which backend handles each request.
    acl is_client        path_beg /_matrix/client/
    acl is_media         path_beg /_matrix/media/
    acl is_federation    path_beg /_matrix/federation/
    acl is_key           path_beg /_matrix/key/

    # Client-server API and media both target the client listener (8008).
    use_backend bk_merovingian_client     if is_client || is_media
    # Federation and key-server API target the federation listener (8009) so
    # X-Matrix signature auth is applied, not the client access-token gate.
    use_backend bk_merovingian_federation if is_federation || is_key
    # /.well-known/matrix/{client,server} falls through to the client backend;
    # Merovingian does not own those paths but the client listener returns 404,
    # which is sufficient — serve them from a separate static backend if needed.
    use_backend bk_merovingian_client
    default_backend bk_merovingian_client

# ── Client-server backend ─────────────────────────────────────────────────────
# Serves the client-server API and media repository on port 8008.
backend bk_merovingian_client
    # Append the real client IP to X-Forwarded-For so Merovingian can use it
    # for per-client rate limiting.  Requires server.trusted_proxies=127.0.0.1
    # in merovingian.conf; without that, all clients share one rate-limit bucket.
    option forwardfor header X-Forwarded-For
    # Tell Merovingian the downstream connection arrived over HTTPS.
    http-request set-header X-Forwarded-Proto https
    server merovingian 127.0.0.1:8008 check

# ── Federation backend ────────────────────────────────────────────────────────
# Serves the server-to-server API and signing-key endpoints on port 8009.
backend bk_merovingian_federation
    option forwardfor header X-Forwarded-For
    http-request set-header X-Forwarded-Proto https
    server merovingian 127.0.0.1:8009 check

# ── Native federation listener (port 8448) ────────────────────────────────────
# Accepts direct federation connections from servers that do not follow the
# .well-known/matrix/server delegation to port 443.  Optional if all remote
# servers support .well-known discovery, but harmless to keep.  All traffic on
# this port is forwarded to the federation backend; the backend's Merovingian
# router returns 403 for any path that is not /_matrix/federation/ or
# /_matrix/key/.
frontend ft_federation_native
    bind *:8448 ssl crt /etc/haproxy/certs/matrix.example.org.pem alpn h2,http/1.1 ssl-min-ver TLSv1.3
    default_backend bk_merovingian_federation
```

HAProxy does not edit response headers unless told to; CORS preflight
therefore reaches the client as Merovingian emits it. Do **not** add
`http-response set-header Access-Control-Allow-Origin` to the backends —
this would create duplicate header values that browsers reject.

### Cloudflare example

Cloudflare's CDN terminates TLS and can route to an origin over HTTPS
or HTTP. The two gotchas are (a) Cloudflare adds its own
`Cf-Connecting-IP` and may strip `Authorization` if caching is on for
the route, and (b) `Origin` request headers are passed through, so
Merovingian's preflight handling still works.

```yaml
# Illustrative only: set these in the Cloudflare dashboard, its API or Terraform.
record:
  - name: matrix
    type: A
    value: 203.0.113.10   # origin server public IP
    proxied: true

origin_rules:
  - name: "Matrix client + delegated federation (port 443)"
    condition: { hostname: "matrix.example.org" }
    destination: { port: 443 }    # the origin's nginx, which accepts TLS 1.3 only and splits by path

  - name: "Federation native (port 8448)"
    condition: { hostname: "matrix.example.org", port: 8448 }
    destination: { port: 8448 }   # the origin's nginx federation listener

ssl: strict   # "Full (strict)": Cloudflare verifies the origin's certificate
```

Set the TLS minimum separately; the block above does not carry it. Also turn on
**SSL/TLS → Edge Certificates → Always Use HTTPS**, which is required with this
example: in Full (strict) mode Cloudflare reaches the origin with the visitor's
own scheme, and the origin rules send every request for the host to nginx's TLS
ports. A plain-HTTP visitor request would otherwise travel to the origin in
cleartext and never reach the port 80 redirect, so it must be redirected at
Cloudflare's edge. In the
dashboard, set **SSL/TLS → Edge Certificates → Minimum TLS Version** to
**TLS 1.3**; through the API or Terraform it is the zone setting
`min_tls_version` with the value `"1.3"`. That covers clients reaching
Cloudflare. For HTTPS requests, Cloudflare's own connection to the origin is
held to TLS 1.3 by the origin: the nginx example above accepts TLS 1.3 only (ADR-0880). So the origin
rules send traffic to nginx's `:443` and `:8448`, never straight to Merovingian's
cleartext loopback ports. Cloudflare proxies only a fixed list of ports: check
that list for 8448, and if it is not there, serve federation through
`.well-known` delegation to port 443 instead.

For a Cloudflare-fronted deployment the cleanest split is to put nginx
in front of Merovingian on the origin box (the nginx example above
already handles that). Cloudflare then connects to nginx's `:443` over
HTTPS and forwards `Origin`, `Authorization`, and `Cf-Connecting-IP`
unmodified. Make sure the Cloudflare cache is **off** for `/_matrix/`
routes (set cache level to "Bypass" on the page rule) and that
"Authenticated Origin Pulls" is enabled so the origin only accepts
connections from Cloudflare.

### Smoke test for every proxy

After deploying, first check the TLS minimum on each public port. Every line
it prints MUST start with `ok`; a `FAIL` line means that port accepts TLS 1.2,
refuses TLS 1.3 or did not answer within 10 seconds. The snippet's exit status
is non-zero when any line is a `FAIL`, so a deployment script can gate on it;
it does not call `exit`, so pasting it into a shell does not close the shell.
`openssl s_client` exits non-zero when the handshake fails, and `timeout` exits
124 when it stops a probe that hangs. Where `timeout` is not installed, as on
some macOS versions, install GNU coreutils and set `TIMEOUT_CMD=gtimeout` first:

```sh
probe() {
    "${TIMEOUT_CMD:-timeout}" 10 openssl s_client -connect "matrix.example.org:$1" \
        -servername matrix.example.org "$2" </dev/null >/dev/null 2>&1
}
failed=0
for port in 443 8448; do
    probe "$port" -tls1_3
    case $? in
        0) echo "ok: port $port accepts TLS 1.3" ;;
        124) echo "FAIL: port $port did not answer within 10 seconds"; failed=1; continue ;;
        *) echo "FAIL: port $port refuses TLS 1.3"; failed=1 ;;
    esac
    probe "$port" -tls1_2
    case $? in
        0) echo "FAIL: port $port accepts TLS 1.2"; failed=1 ;;
        124) echo "FAIL: port $port did not answer TLS 1.2 within 10 seconds"; failed=1 ;;
        *) echo "ok: port $port refuses TLS 1.2" ;;
    esac
done
[ "$failed" -eq 0 ]
```

Then run this from the host that resolves
`matrix.example.org`. The 200 response MUST include the
`Access-Control-Allow-Origin` line; if it does not, the browser will
block the preflight and Element will fail to join a room.

```sh
curl -X OPTIONS \
    -H "Origin: vector://vector" \
    -H "Access-Control-Request-Method: GET" \
    -i https://matrix.example.org/_matrix/client/v3/versions
```

Expected response (200 + the CORS headers Merovingian emits):

```text
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS
Access-Control-Allow-Headers: authorization, content-type
Access-Control-Max-Age: 86400
Vary: Origin
```

Run the same preflight against a media endpoint. This is the check that catches a
missing `/_matrix/media/` proxy route — uploads, downloads, and avatars break
even when client traffic works:

```sh
curl -X OPTIONS \
    -H "Origin: vector://vector" \
    -H "Access-Control-Request-Method: GET" \
    -i https://matrix.example.org/_matrix/media/v3/config
```

A non-2xx here (typically `403` from a catch-all `location /`) is the classic
symptom: the browser reports "Response to preflight request doesn't pass access
control check: It does not have HTTP ok status" and the request fails with
`net::ERR_FAILED`. Merovingian itself answers this OPTIONS with `200` + CORS on
the client-server listener, so a failure is always a proxy routing gap.

## User management

### Create the first admin

Use `--bootstrap-admin` before opening public registration:

```sh
merovingian-server --config /etc/merovingian/merovingian.conf \
  --bootstrap-admin alice \
  --bootstrap-admin-password-file /run/merovingian/admin-pw
```

### Enable public registration

```ini
security.registration.enabled=true
security.registration.require_token=true
```

Mint a token as the administrator, on the admin listener (`$ADMIN_TOKEN` is
the administrator's access token, stepped up with the second factor first: see
[Admin API](#admin-api)). This one expires in 24 hours and registers one account:

```sh
curl -s -X POST http://127.0.0.1:8010/_merovingian/admin/registration_tokens \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"lifetime_ms": 86400000, "uses_allowed": 1}'
```

The response has the token in `token`. It is shown only this once: give it to
the new user over a private channel.

### Register a user

```sh
TOKEN='<the token from the mint response>'
curl -s -X POST http://127.0.0.1:8008/_matrix/client/v3/register \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"alice\",\"password\":\"CorrectHorse7!\", \
       \"auth\":{\"type\":\"m.login.registration_token\",\"token\":\"$TOKEN\"}}"
```

### Log in and get an access token

```sh
curl -s -X POST http://127.0.0.1:8008/_matrix/client/v3/login \
  -H 'Content-Type: application/json' \
  -d '{
    "type": "m.login.password",
    "identifier": {"type": "m.id.user", "user": "@alice:example.org"},
    "password": "CorrectHorse7!",
    "device_id": "MY_DEVICE"
  }'
```

## Federation

### Enable or disable federation

Federation is enabled by default:

```ini
security.federation.enabled=true
```

Set it to `false` to run a non-federating server.

### Ports, DNS and delegation

Other servers find yours from the server name in your user IDs (`server.name`),
by the steps of the Matrix specification's "Resolving server names"
([server-server API](matrix-v1.19-spec/server-server-api.md#resolving-server-names)).
This server resolves other servers the same way (`src/federation/ServerDiscovery.cpp`),
and a peer that follows the specification resolves yours as follows:

1. If the server name is an IP literal or has an explicit port, the peer connects
   there.
2. Otherwise it fetches `https://<server name>/.well-known/matrix/server`. A
   response of `{"m.server": "host:port"}` delegates federation to that host and
   port. With a host and no port, the peer looks up SRV records for the delegated
   host, then uses port `8448`.
3. With no usable well-known answer, the peer looks up the SRV record
   `_matrix-fed._tcp.<server name>` (falling back to the deprecated
   `_matrix._tcp.<server name>`), and finally connects to the server name on
   port `8448`.

Merovingian does not serve `/.well-known/matrix/server`: the reverse proxy does
(see the [nginx example](#nginx-example)). It does serve
`/.well-known/matrix/client` for clients.

| Port | Used by | Open to |
|---|---|---|
| `443` | The reverse proxy: client API, and federation when `.well-known` delegates to `<name>:443` | Everyone |
| `8448` | Federation, when you do not delegate: either the proxy or a federation listener with TLS (`listeners.federation.tls=true`, `reverse_proxy=false`) | Everyone, if used |
| `8008`, `8009` | The default loopback client and federation listeners behind the proxy | Nothing outside the host |

Two ways to publish a name such as `example.org` for a server at
`matrix.example.org`:

- Delegation by well-known: serve `{"m.server": "matrix.example.org:443"}` at
  `https://example.org/.well-known/matrix/server`. Only port `443` needs to be
  reachable, and no SRV record is needed.
- Delegation by SRV record, with no well-known file:

  ```text
  _matrix-fed._tcp.example.org. 3600 IN SRV 10 5 443 matrix.example.org.
  ```

  The certificate presented must be valid for `example.org`, not for the SRV
  target.

Allow outbound traffic as well: this server connects to other servers on the ports
they publish, and resolves SRV records through the system resolver.

### Allow-list federation

```ini
security.federation.default_policy=deny
security.federation.allowed_servers=matrix.org,example.net
security.federation.denied_servers=bad.example
```

Deny-by-default federation requires a non-empty `allowed_servers` list.

<a id="federation-policy-reach"></a>
These lists mean this server has nothing to do with the named server, whichever way the contact comes:

- A request from it is refused.
- An event it wrote is refused wherever it comes from: a `/send` by another server, a federation worker relay,
  backfill, or a `send_join` answer. Its signing keys are not fetched. An event descending from a refused one has a
  gap in its history here. With `default_policy=deny`, a room created on a server not in `allowed_servers` cannot be
  joined, because its create event is refused (ADR-0390).
- Nothing is sent to it: no PDUs, EDUs, membership calls, key queries or media requests. Rows already queued for it
  are dropped at the next start. `sendToDevice` to it answers 200 and sends nothing, and media from it answers 404
  (ADR-0391).

Names are compared as exact strings, so `example.org:8448` is a different name from `example.org`: list each form a
server uses. Admin federation rules also apply to events a server wrote, but not to outbound traffic, which reads only
these two lists.

### Federation worker

When federation is enabled, the worker is mandatory. Startup fails if the worker
cannot be launched. Tune `federation.worker.shards` to distribute CPU across
multiple worker processes for busy servers.

### Federation join diagnostics

Large remote room joins are the most resource-intensive federation operation.
If joins to big rooms time out or return `502`:

- Increase `security.federation.join_timeout`.
- Increase `security.federation.join_response_max_size` (requires restart).
- Tune `federation.worker.relay_threads` for more concurrent join traffic.
- Check that `security.federation.join_race_deadline` fits within your reverse
  proxy's own request timeout.

## Media repository

### Local uploads

- `security.media.max_upload_size` bounds local uploads. Match this value in
  your reverse proxy (e.g. `client_max_body_size` in nginx).
- Unknown MIME types are quarantined by default.
- Encrypted-room attachments are uploaded as `application/octet-stream`; keep
  that type in the allow-list.

### Remote media fetching

Remote fetching is off unless configured. The example config
(`config/merovingian.conf.example`) turns it on, so a server set up from it can download
attachments sent from other servers; a config without the line refuses every remote download
with `404`:

```ini
security.media.remote_fetch_enabled=true
```

Fetched bytes default to `quarantine` because federated origins are unaccountable
and no AV engine is integrated today.

### Inbound federation media serving

Locally uploaded media that is not quarantined or removed is automatically
available to remote homeservers through
`GET /_matrix/federation/v1/media/download/{mediaId}`. The endpoint is
authenticated with `X-Matrix` request signatures, bypasses the federation worker
because the worker has no access to the local media store, and returns a
`multipart/mixed` response per Matrix v1.19 (an empty JSON metadata part
followed by the media bytes). No extra configuration is required.

### Sandbox

`security.media.decode_in_sandbox=true` runs the thumbnail/decoder worker as a
separate process with resource limits and (on Linux) a seccomp-bpf filter. Keep
it enabled.

## Logging and diagnostics

### Console and file logging

```sh
merovingian-server --debug --log-file /var/log/merovingian/debug.log \
  --config /etc/merovingian/merovingian.conf
```

`--debug` lowers the console sink threshold to `debug`. `--log-file` enables
the file sink, whose threshold is `trace`. The path must be a regular file owned
by the server's user, or not exist yet: it is created or tightened to `0600` and
truncated at start-up. A symlink (including `/dev/stderr`), FIFO, device or
another user's file is refused: no file output is written, and an error on the
console says so (ADR-0146). Both sinks still obey the
configured module/default levels, so set the relevant modules to `debug`
or `trace` to receive those diagnostics.

### Per-module log levels

```ini
log_modules.http_server=info
log_modules.client_server=debug
log_modules.rate_limit=debug
log_modules.*=debug
```

Restart the server for log-module changes to take effect. See
[`docs/log-filtering.md`](log-filtering.md) for the module list.

### Audit log

High-signal events (rate-limit hits, login rejections, access-token rejections,
request rejections, locked/suspended-account request rejections, registration
policy denials) are written to the structured audit log. Query it through the
admin endpoint:

```sh
curl -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:8010/_merovingian/admin/audit?category=policy'
```

The endpoint answers a JSON object (`application/json`) whose `entries` array holds one
object per matching row, the most recent 1 024 audit rows the running process holds;
`audit_events` is the retained count and `evicted` appears once older rows have left that
window, and the `audit_log` table keeps every row younger than `security.audit_log_retention_days`. Rejections that any unauthenticated client can
trigger (`access_token.rejected`, `rate_limit.exceeded`, `request.rejected`) are
written at most 10 times per kind per 60 seconds; the first row after a busier
window carries `suppressed=<n>` in its reason. `actor`, `target` and `reason` are
recorded as at most 255 bytes. See [`docs/observability-audit.md`](observability-audit.md),
"Audit volume bounds".

### Admin API

The operator routes (`/_merovingian/admin/*`) are served only on the admin
listener (`listeners.admin.bind`, default `127.0.0.1:8010`). The client and
federation listeners answer them `404`, and the admin listener answers every
other path `404` (ADR-0887).

Every route needs a normal client access token (`Authorization: Bearer <token>`)
of a user whose account has the `admin` flag set, and that token's session must
hold a **second-factor step-up**: a missing or invalid token returns `401`, a
valid token for a non-admin user returns `403`, and an administrator's token
without a live step-up returns `403` with the line `admin second factor required`.
The scrape token (`listeners.admin.metrics_token_file`) is the one exception: it
reads the health and metrics routes only.

The same step-up is needed for every other use of administrator authority: the
Matrix admin routes (`PUT`/`GET /_matrix/client/v1/admin/lock/{userId}` and
`/suspend/{userId}`, `GET /_matrix/client/v3/admin/whois/{userId}`), the safety
review and policy routes, the `m.account_moderation` capability, and an
administrator's right to redact another local user's event. These stay on the
client listener, as the Matrix specification places them.

#### The second factor (TOTP)

Each administrator has a TOTP secret (RFC 6238 with HMAC-SHA512, six digits,
30-second steps). The authenticator app must support SHA-512: the enrolment URI
says `algorithm=SHA512`, and an app that ignores it shows codes the server
refuses. The secret is enrolled offline with `--enrol-admin-totp`, stored sealed
under a key derived from the master key, and replaced by enrolling again with a
new `--admin-totp-uri-file` path (delete the old file: it holds the old secret).
Deactivating the account deletes it. An administrator who has never enrolled
cannot step up and so cannot act as an administrator.

To step up, post a code from the authenticator, with the token to step up, on
the admin listener:

```sh
curl -s -X POST http://127.0.0.1:8010/_merovingian/admin/mfa \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"code":"123456"}'
```

A correct code answers `200` with `{"expires_in_ms":900000}`: that one session
(not the user's other devices) holds administrator authority for 15 minutes,
fixed, then needs a new code. The authority is held in memory, so a restart ends
every step-up. A code is accepted from the step before, the current step or the
step after, and each step only once: a code already used, or an earlier one, is
refused. Five wrong codes in 15 minutes for one account answer `429` with a
`Retry-After` header until the window passes, even for a correct code.
Re-enrolling ends every step-up of that administrator, and so does locking or
suspending the account: after the lock is lifted, the administrator posts a
fresh code. Every step-up and every
wrong code is in the audit log (`admin.mfa_verified`, `admin.mfa_failed`), and so
is every enrolment (`admin.totp_enrolled`).

Implemented routes:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/_merovingian/admin/mfa` | Step the token's session up with a TOTP code (above). Needs only the administrator's own token. |
| `GET` | `/_merovingian/admin/health` | Health summary. Also takes the scrape token. |
| `GET` | `/_merovingian/health` | Not an admin route: no token. The probe for a load balancer or orchestrator. `200` with the body `ok` while the server serves requests, `503` with `unavailable` once it has stopped accepting them (shutdown). It reveals nothing else (no version, counts or configuration), is not rate-limited, and takes no lock a slow request can hold: it reads one atomic flag, so a busy server still answers it. It is served on every listener, so a probe may use the client, federation or admin port. |
| `GET` | `/_merovingian/admin/metrics` | Prometheus-format server metrics. Also takes the scrape token. |
| `GET` | `/_merovingian/admin/media/metrics` | Media-repository metrics. Also takes the scrape token. |
| `GET` | `/_merovingian/admin/audit` | Audit log query (`?category=`, `?event_type=`); a JSON object with an `entries` array. |
| `POST` | `/_merovingian/admin/media/quarantine/{mediaId}` | Quarantine a stored media item. |
| `POST` | `/_merovingian/admin/media/release/{mediaId}` | Release a quarantined media item. |
| `POST` | `/_merovingian/admin/media/remove/{mediaId}` | Remove a stored media item. |
| `GET` | `/_merovingian/admin/accounts/{userId}` | Summary of one local account. |
| `POST` | `/_merovingian/admin/accounts/{userId}` | `deactivate`, `lock`, `unlock`, `suspend` or `unsuspend` an account. |
| `POST` | `/_merovingian/admin/review/{targetType}/{targetId}` | Hold a target for review. |
| `GET` | `/_merovingian/admin/registration_tokens` | List registration tokens, without the tokens themselves. |
| `POST` | `/_merovingian/admin/registration_tokens` | Mint a registration token that expires. |
| `DELETE` | `/_merovingian/admin/registration_tokens/{tokenId}` | Revoke a registration token. |

A media ID is at most 255 bytes: a download or thumbnail of a longer one is answered `404`, and no other server is asked
for it. An item that an earlier version stored under a longer ID can no longer be downloaded; the three routes above
still act on it (ADR-0940).

#### Managing an account

`GET /_merovingian/admin/accounts/{userId}` reports on one account of this server. `{userId}` is the full Matrix
user ID, percent-encoded (`@alice:example.org` is `%40alice%3Aexample.org`). The answer is a JSON object saying
whether the account is `deactivated`, `locked`, `suspended` or an `admin`, and how many `devices` it has. It never
shows a password, a password hash or a token.

`POST /_merovingian/admin/accounts/{userId}` with a JSON body `{"action": "..."}` changes it:

| Action | Effect |
|---|---|
| `lock` / `unlock` | A locked user's next request is refused with `M_USER_LOCKED`; their sessions are kept. |
| `suspend` / `unsuspend` | A suspended user can read but not act (`M_USER_SUSPENDED`). |
| `deactivate` | Closes the account for good: every token and pusher is removed, login is refused, and the name is never reissued. It needs `"confirm": true` in the body; without it the request is refused and nothing happens. It does not unbind identity-server addresses. |

Each action and its audit row are written in one transaction (ADR-0629): if the audit row cannot be written the action is refused with `500` and nothing changes. A deactivated account's access token is refused as unknown (`401`) even if revoking it failed (ADR-0626); repeat the deactivation to finish revoking.

The answer to a successful action is the same summary, after the change. Asking again for something already in effect
is not an error (`200`). Once an account is deactivated, the four other actions are refused with `409`. You cannot act on
your own account or on another administrator (`403`), and a user who is not on this server is `400`; an unknown local
user is `404`. Every action is recorded in the audit log under your user ID. Errors come back as a line of plain text.

#### Registration tokens

`POST /_merovingian/admin/registration_tokens` mints a registration token
(ADR-0886). The body is optional; when present it is a JSON object of at most
1 KiB with these optional whole numbers:

| Member | Default | Allowed values |
|---|---|---|
| `lifetime_ms` | `86400000` (24 hours) | `60000` (1 minute) to `172800000` (48 hours) |
| `uses_allowed` | `0` (no use limit) | `0` to `100000` |

A value outside these ranges, another member or a body that is not a JSON
object is refused with `400`, and a body over 1 KiB with `413`. The answer is
the token's record (below) plus `token`: 43 characters of URL-safe base64
from 256 random bits. The server stores only a keyed hash of it, so the token
cannot be shown again; every answer of these routes carries
`Cache-Control: no-store`. At most 1024 unexpired tokens exist at once, used
up or not; a mint past that is refused with `409` until one expires or you
revoke one. Expired tokens are deleted when the next token is minted; a
used-up token stays, shown as not valid, until it expires (ADR-0893).

`GET /_merovingian/admin/registration_tokens` answers
`{"registration_tokens": [...]}`. Each record has `token_id` (16 hex digits,
the name used to revoke), `created_by`, `created_ms`, `expires_ms`,
`uses_allowed`, `uses_completed` and `valid` (whether it would register an
account now). It never shows a token or a hash.

`DELETE /_merovingian/admin/registration_tokens/{tokenId}` revokes a token:
`200` with `{}`, or `404` for an unknown ID. Accounts the token already created
stay. A registration uses up one use when its account is created; a failed
registration gives the use back. Minting and revoking are each recorded in the
audit log (`admin.registration_token.minted`, `admin.registration_token.revoked`)
in the same transaction as the change; if the audit row cannot be written the
request is refused with `500` and nothing changes.

#### Holding a target for review

`POST /_merovingian/admin/review/{targetType}/{targetId}` (`media`, `room`, `federation` or `federation_server`; the ID
percent-encoded; an optional `{"reason": "..."}` body) holds the target for review. It is the same operation as
`POST /_matrix/client/v3/admin/safety/review/{targetType}/{targetId}`: the two cannot differ. A room ID or server name
over 255 bytes is refused with `400 M_INVALID_PARAM`; a media ID has no limit here.

There is no route that stops the server. Stop it with the service manager.

### Removing a moderator

A kick or ban made by a moderator can stop holding on this server after that moderator is demoted, kicked or banned
(CASA gap G10, see the [threat model](threat-model.md)). This can let the removed user back into the room. After you
demote or remove a moderator, check the bans and kicks that moderator made. Have an administrator of the room repeat
each one that no longer holds.

### A join refused because a setting cannot be verified

A user cannot join a room of another server while its encryption, its server ACL or its history visibility cannot be
verified. The join is answered `502` with the types that are missing, and the room is not stored here. The log shows
`room.join.protection_not_verified` with the room, the type and, in `sender_domain`, the server of the member who made the
setting. `room.join.state_event_rejected` just before it shows which server's signature could not be checked.

| Cause | What to do |
|---|---|
| That server cannot be reached now | Try again when it is back; it can take a minute more |
| It is gone for good | Ask an administrator of the room to make the setting again. It must be one whose own membership does not rest on the server that is gone, for example through an invite from there |
| You deny that server (`security.federation.denied_servers`, or an administrator's rule) | Decide whether to go on denying it; trying again does not help |
| It is your own server's name, and the old signing key is lost | As when a server is gone for good |

Other servers can show the user as joined until the user joins, or until an administrator of the room removes the user.

Earlier releases joined such a room without the setting, and apps then showed an encrypted room as not encrypted. If a
room that must be encrypted does not show it, do not write in it. **All users of this server** must leave the room before
the first one joins it again: while one of them is still in it, a join uses what is stored here and repairs nothing. If
the room needs an invite, each user needs a new one.

### Metrics and alerting

`GET /_merovingian/admin/metrics` answers Prometheus text format
(`text/plain; version=0.0.4`). It is served only on the admin listener (default
`127.0.0.1:8010`), which no reverse proxy example routes. Scrape it from the
same host, or bind the admin listener to a private address with
`listeners.admin.tls=true` and scrape it over a private network.

An administrator's token works only while its session holds a second-factor
step-up (15 minutes), so an unattended scraper uses the **scrape token** instead
(ADR-0887). Create it as an owner-only file and name it in the configuration:

```sh
umask 077
openssl rand -hex 32 > /etc/merovingian/metrics-token
chown merovingian: /etc/merovingian/metrics-token
chmod 0400 /etc/merovingian/metrics-token
```

```ini
listeners.admin.metrics_token_file=/etc/merovingian/metrics-token
```

The scrape token is not a user and holds no other authority: it reads
`/_merovingian/admin/metrics`, `/_merovingian/admin/media/metrics` and
`/_merovingian/admin/health` on the admin listener, and every other route answers
it `401`. It is read once at start-up and kept only as a keyed hash. Give
Prometheus a copy it can read:

```yaml
scrape_configs:
  - job_name: merovingian
    metrics_path: /_merovingian/admin/metrics
    scheme: http
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/merovingian-metrics-token
    static_configs:
      - targets: ['127.0.0.1:8010']
```

The metrics the server exports (`admin_metrics` in `src/homeserver/HomeserverRuntime.cpp`
and `media_repository_metrics` in `src/media/LocalMediaRepository.cpp`):

| Metric | Type | Meaning |
|---|---|---|
| `merovingian_server_identity{server_name}` | gauge | Always `1`; carries the server name. |
| `merovingian_runtime_started` | gauge | `1` once startup has completed. |
| `merovingian_database_schema_version` | gauge | Validated schema version. |
| `merovingian_health_status{component,status}` | gauge | Per component (`runtime`, `listeners`, `database`, `federation`, `media`, `hardening`): `1` ok, `0` degraded, `-1` failed. |
| `users_total`, `sessions_total`, `rooms_total`, `events_total` | gauge | Row counts in the store. |
| `audit_events_appended_total`, `admin_actions_total` | counter | Durable audit and admin-action rows. |
| `merovingian_federation_outbound_rejected_total` | counter | Outbound transactions refused because the dispatch queue, the server's or its domain's share of it, or the share of the servers that did not answer last time was full, and no other transaction could give way. |
| `merovingian_federation_outbound_pending` | gauge | Outbound transactions waiting in the dispatch queue. |
| `merovingian_appservice_outbox_queued{appservice_id}` | gauge | Events queued for an application service. |
| `merovingian_appservice_outbox_dropped_total{appservice_id}`, `merovingian_appservice_ephemeral_dropped_total{appservice_id}` | counter | Items dropped at the queue caps since the process started. |
| `media_uploads_accepted_total`, `media_uploads_rejected_total`, `media_uploads_quarantined_total`, `media_downloads_served_total`, `media_downloads_blocked_total`, and the other `media_*` counters | counter | Media repository activity; `GET /_merovingian/admin/media/metrics` reports the same media figures. |
| `media_stored_blobs`, `media_stored_bytes` | gauge | Stored media. |

The two federation queue metrics exist only while the federation dispatch worker is running. Example
alert rules built only on these metrics (thresholds are examples to tune):

```yaml
groups:
  - name: merovingian
    rules:
      - alert: MerovingianScrapeFailing
        expr: up{job="merovingian"} == 0
        for: 5m
      - alert: MerovingianComponentUnhealthy
        expr: merovingian_health_status < 1
        for: 5m
      - alert: MerovingianFederationQueueRejecting
        expr: increase(merovingian_federation_outbound_rejected_total[15m]) > 0
      - alert: MerovingianFederationQueueBacklog
        expr: merovingian_federation_outbound_pending > 100
        for: 15m
      - alert: MerovingianAppserviceEventsDropped
        expr: increase(merovingian_appservice_outbox_dropped_total[1h]) > 0
```

### Log rotation

Console logging goes to standard output. Under the packaged systemd unit, which
does not pass `--log-file`, that is the journal, and the journal rotates it:
`journalctl -u merovingian-server`. This is the recommended setup.

The `--log-file` sink cannot be rotated by an external tool. The server opens
the file once at start-up, truncates it, and keeps writing to that descriptor;
it does not reopen on `SIGHUP` or on any other signal, and it opens the file
without `O_APPEND`. Moving the file away (the default `logrotate` mode) leaves
the server writing to the moved file. `copytruncate` is not safe either: after
the truncation the server keeps writing at its old offset, so the file fills
with zero bytes up to that offset. To rotate a `--log-file`, restart the server
(each start truncates it, so copy it away first). Use `--log-file` for short
diagnostic sessions rather than as the long-term log.

## Maintenance

### Backups

Back up the database, the matching master key and all deployment configuration
as one recovery set. Media bytes and delivery queues are in the database;
there is no separate media-blob directory to reconstruct. Include the private
connection files, appservice registrations and TLS files
referenced by the config, including any stored outside `/etc/merovingian`.
Without the matching master key, encrypted signing secrets cannot be recovered.
Preserve `server.name`, the signing key identity and the binary/package
version with the backup. Protect recovery sets as secrets, encrypt off-host
copies and restrict their access.

The examples below are POSIX commands for a **root shell** on a systemd
installation using the default paths and a database named `merovingian`.
Adapt service names, paths and database maintenance credentials first. For
PostgreSQL these examples use the local OS `postgres` maintenance account;
remote installations need an authorized backup/restore account and the same
explicit TLS policy as their connection configuration. Do not put passwords
on the command line or use the restricted federation-worker credential.

Stop the server and confirm its workers have exited and there are no other
writers. This gives a consistent recovery point across database state and
configuration; copying a live SQLite file is not this procedure.

```bash
set -eu
umask 077
backup="/var/backups/merovingian/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$backup"
systemctl stop merovingian
cp -a /etc/merovingian "$backup/config"
merovingian-server --version > "$backup/version.txt"
```

Copy any referenced files outside that config directory into the protected
recovery set as well, recording their original paths. Then run the appropriate
database step:

**PostgreSQL:** install PostgreSQL client tools compatible with the server.
`pg_dump` captures this database's objects, data, ownership and grants, but not
cluster roles or passwords. Retain secure, deployment-specific role definitions,
memberships and credentials separately so the restored grants name existing
roles. The role scripts under `packaging/postgresql/` describe the expected main,
migration, runtime and worker boundaries; use the definitions for the backed-up
release rather than granting the worker broad access to get a restore working.

```bash
sudo -u postgres pg_dump --format=custom --dbname=merovingian > "$backup/database.dump"
pg_restore --list "$backup/database.dump" > "$backup/database.list"
```

**SQLite:** with the server stopped, use SQLite's backup command rather than
copying a file while it may be written. The server currently pins DELETE
journal mode.

```bash
sqlite3 -readonly /var/lib/merovingian/merovingian.sqlite3 ".backup '$backup/database.sqlite3'"
test "$(sqlite3 -readonly "$backup/database.sqlite3" 'PRAGMA integrity_check;')" = ok
```

Record checksums after all files have been added, copy the recovery set to its
protected off-host destination, and restart only after the database command
succeeded. An archive listing or integrity check does not prove that a whole
homeserver can be restored.

```bash
(cd "$backup" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
systemctl start merovingian
```

### Restore and recovery validation

Restore to a fresh isolated destination using the **same release** first;
perform an upgrade separately after recovery. Keep the original instance
stopped. Never run two publicly reachable servers with the same server name
and signing identity. Keep client/federation exposure and outbound federation
blocked during validation, while allowing any database connection required.

A restore sets the server's sync streams back, so clients hold tokens from a
later point than the restored database. Unless the server can tell those tokens
apart, a client that stays offline until the server has issued as many stream
positions as the backup lost presents a token that looks current, and the
to-device messages numbered below it, E2EE room keys among them, are deleted as
already delivered. Step 3 below prevents this: `--after-restore` gives the
restored database a fresh sync token epoch, so every token issued before the
restore is served as a full initial sync and acknowledges nothing (ADR-0592).
Every client resyncs from scratch once; none loses a message. Run it once after
every restore, before the server first starts on the restored database; running
it a second time costs clients one more initial sync and nothing else. A restore
that skipped it can still be fixed by stopping the server and running it, but
messages already lost in between stay lost.

The commands below assume a root shell, `backup` pointing at the recovered
set, and no existing destination database/file; they deliberately do not drop
or overwrite a live database. Start a fresh root shell with fail-fast handling;
replace `RECOVERY_SET` with the actual recovered directory:

```bash
set -eu
umask 077
backup=/var/backups/merovingian/RECOVERY_SET
test -d "$backup"
```

Stop on any failed restore or validation command. Do not proceed to startup
until that failure is resolved.

1. Verify the recovery set with `(cd "$backup" && sha256sum --check SHA256SUMS)`.
   Install the recorded release and recreate the service account. Restore the
   saved config and its external dependencies to their original paths on the
   replacement host. Remap saved numeric ownership if the service UID changed.
   The master key, private database URI files and TLS private
   keys must be owned by the effective service UID and mode `0400`; the config
   and parent directories must also remain accessible to that account. Do not
   generate a replacement master key or change `server.name`.
2. Restore the appropriate database as below. For PostgreSQL, recreate the
   original roles, memberships and login credentials **before** restoring;
   archive ownership and grants depend on them. The provisioning scripts use
   `CREATE ROLE`, so do not blindly rerun them against roles that already exist.
   Ensure main connects to the restored database with its original privilege
   boundaries. The federation worker opens no database (ADR-0733).

   PostgreSQL, after the deployment's roles exist (the example login/database
   owner is `merovingian`):

   ```bash
   sudo -u postgres createdb --encoding=UTF8 --template=template0 --owner=merovingian merovingian
   sudo -u postgres pg_restore --exit-on-error --single-transaction --dbname=merovingian < "$backup/database.dump"
   ```

   SQLite, on a fresh destination with no existing file or sidecars:

   ```bash
   install -d -o merovingian -g merovingian -m 0700 /var/lib/merovingian
   test ! -e /var/lib/merovingian/merovingian.sqlite3
   test ! -L /var/lib/merovingian/merovingian.sqlite3
   install -o merovingian -g merovingian -m 0600 "$backup/database.sqlite3" /var/lib/merovingian/merovingian.sqlite3
   test "$(sqlite3 -readonly /var/lib/merovingian/merovingian.sqlite3 'PRAGMA integrity_check;')" = ok
   ```

3. Start a fresh sync token epoch on the restored database, as the service
   account, before anything else starts the server on it:

   ```bash
   sudo -u merovingian merovingian-server --config /etc/merovingian/merovingian.conf --after-restore
   ```

   It opens the database, replaces its epoch, logs `stream_token_epoch.restarted`
   with the previous and the replacement epoch, and exits `0`. It refuses the
   `memory` backend, and cannot be combined with `--dry-run` or
   `--bootstrap-admin`. On any failure it exits non-zero: do not start the
   server on the restored database until it has succeeded.
4. Validate configuration as the service account:
   `sudo -u merovingian merovingian-server --check-config /etc/merovingian/merovingian.conf`.
   This checks config and secret-file admission; it does **not** prove a
   database connection, migration, worker launch or successful startup.
5. Start the isolated service and inspect its startup/hardening results,
   database/schema admission and worker readiness. Compare the published server
   signing key and server name with the recovery record. Through the loopback
   client listener, check `/_matrix/client/versions`, authenticate a known test
   account, read existing room history and download an existing media item.
   Confirm main's database access works without widening grants, and that
   each federation worker reports it filled its store from main.
6. Stop the isolated instance before transferring it to the live deployment,
   then restore the intended listener/proxy exposure and network access. Keep
   the original stopped. Retain the pre-restore and pre-upgrade recovery sets;
   rollback requires a compatible binary, database and matching key/config set,
   not merely reinstalling an older binary over a migrated database.

These steps are an operator procedure, not evidence of an end-to-end recovery
certification. Rehearse them on disposable data and record the actual restore,
startup and client checks for your deployment before relying on a backup.

### TLS certificate renewal

The TLS listeners (`listeners.*.tls=true`) read the certificate chain and the
private key once, when the listeners open at start-up. The server does not watch
the files and has no reload signal or command (`listeners.*.tls_certificate_file`
and `tls_private_key_file` are "Restart required" in the
[reloadability policy](#reloadability-policy)). To pick up a renewed
certificate, replace the files and restart the service:

1. Write the new certificate chain and key to the configured paths, keeping the
   permissions the server requires: a certificate that is a regular,
   non-executable file that is not group/other-writable, and a key that is a
   regular, non-symlink file owned by the service user with mode `0400`.
2. `systemctl restart merovingian-server`.
3. Check the log for the `Listening:` lines with `tls=true`, and the certificate
   with `openssl s_client -connect host:port -servername name`.

If the new files are rejected, the restart fails before any listener opens (exit
`81`, or `79` if the file metadata check fails) and the service stays down, so
check the permissions and test the new pair with `openssl` before restarting. A
deployment where a reverse proxy terminates TLS renews the certificate in the
proxy and needs no Merovingian restart.

### TLS 1.3 on every connection

Every connection that uses TLS requires TLS 1.3 or newer (ADR-0880, ADR-0882):
the client and federation listeners, federation requests, push gateways,
identity servers, application services over `https`, LiveKit, URL previews,
SMTP relays and PostgreSQL. No setting lowers the floor. A peer that offers only
TLS 1.2 is refused:

- federation with a server, or through its proxy, that offers only TLS 1.2
  fails, and the log shows a TLS failure for that destination;
- pushes to a TLS 1.2-only push gateway, lookups at a TLS 1.2-only identity
  server and transactions to a TLS 1.2-only application service fail;
- email to a TLS 1.2-only SMTP relay is not sent, and is retried later;
- a TLS 1.2-only PostgreSQL server is not reached, so the server does not
  start (see [PostgreSQL TLS admission](#postgresql-tls-admission)).

Check a peer with `openssl s_client -connect host:port -tls1_3`. A connection
that already uses TLS 1.3 needs no change.

### Signing-key rotation

The server generates its Ed25519 federation signing key on first start and
stores it encrypted under the master key. Operators have no way to rotate it
today: the code can retire the active key and publish it under `old_verify_keys`
on `GET /_matrix/key/v2/server` (`rotate_server_signing_key` in
`src/homeserver/RoomService.cpp`), but nothing reachable by an operator calls
it. It has no admin route, command-line flag, signal or configuration key, and
only the test suite calls it. The server never regenerates a lost key silently
(ADR-0017), and a missing key with a missing or wrong master key makes start-up
fail. Back up the master key with the database (see [Backups](#backups)). A key
that is suspected leaked cannot be rotated with the released server.

### Upgrades

1. Review the [`CHANGELOG.md`](../CHANGELOG.md) for the target version.
2. Stop the server.
3. Back up the database and master key.
4. Install the new package or tarball.
5. Validate the config with `--check-config`.
6. Start the server.

Schema migrations are applied automatically on startup.

A database whose `schema_migrations` ledger records a migration this build does
not have is refused at open, and the server does not start. That covers a
database written by a newer build and a pre-1.0 database from before the 0.12.47
schema collapse (ledger rows 2 to 26). There are no upgrade or downgrade steps
for it: such a database must be recreated (`migrations/AGENTS.md`).

### Version and release metadata

The canonical version is `meson.build`. When the version changes, every file
listed in [`docs/versioning.md`](versioning.md) must be updated in the same
commit.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `duplicate configuration key` at startup | Two active `database.backend` lines or any other duplicate key. | Remove the duplicate. |
| `Config validation failure` (exit 79) | Unsafe listener bind, missing secret file, open registration without token, etc. | Read the specific message and adjust `merovingian.conf`. |
| Client shows "Failed to connect" | Proxy emits duplicate `Access-Control-Allow-Origin` headers, or `/.well-known/matrix/client` is missing/404. | Remove proxy CORS headers; serve the well-known discovery file. |
| `429 Too Many Requests` for all clients | `server.trusted_proxies` is unset behind a reverse proxy. | Set `server.trusted_proxies` and ensure the proxy overwrites `X-Forwarded-For` with the direct peer IP. |
| `502 send_join failed: timeout` | Large room join exceeds `security.federation.join_timeout` or the proxy's request timeout. | Raise `join_timeout` and `join_race_deadline`; ensure they fit inside the proxy timeout. |
| `502 send_join failed: response_too_large` | `send_join` response exceeds `security.federation.join_response_max_size`. | Raise the value and restart both main and worker processes. |
| A remote server's `send_join` into a room here is refused `503` ("retry with omit_members=true") | The room's state and auth chain are too large to send. | The remote server should retry with `omit_members=true`; raise `join_response_max_size` (restart) for servers that do not. |
| A remote server's `/state` or `/event_auth` request is refused `502 M_TOO_LARGE` | The state and auth chain of the room are over 64 MiB of events, or over the limit in events. | Nothing to do here. The other server can ask `/state_ids` and fetch the events one by one. |
| Clients get 429 on `/sync` or a key backup with many users online | The answers in progress fill their budget, or the user has two large ones already. | It passes: the client tries again. If it stays, look for a proxy that reads slowly. |
| Federation worker does not start | `merovingian-fed-worker` binary is missing or `federation.worker.binary` points to the wrong path. | Check binary location and permissions. |
| Encrypted media downloads fail | `application/octet-stream` was removed from `security.media.allowed_mime_types`. | Restore it. |
| Exit `80` with `Runtime failed to start: ...` naming the database (for example `schema ledger records a migration this build does not have`, `schema version is not compatible`, `unable to open SQLite persistent store`) | The database was written by a newer build, or by a pre-1.0 build from before the 0.12.47 schema collapse; or the database cannot be opened. The server never opens a schema it does not recognise. | Run the build that wrote the database, or restore a backup taken by the build you run. Migrations never move a schema backwards. For open failures, check `database.uri_file` or the SQLite path and the service user's access. |
| Exit `81` with `Listener ... failed to configure TLS: ...` | The certificate or key could not be loaded, the key does not match the certificate, or the key is not a regular non-symlink file owned by the service user with mode `0400`. | Fix the files named in the message (see [TLS certificate renewal](#tls-certificate-renewal)). Exit `79` instead means the file-metadata check in config validation refused them. |
| Exit `80` with `Startup refused: hardening self-check reports a disabled control: <name>` | The named hardening control (seccomp, privilege drop, `no_new_privs`, and so on) is not in effect, for example the service runs as root or the platform lacks the control. | Run as the service user under the packaged unit; see [Startup hardening self-check](#startup-hardening-self-check). The server refuses to start rather than run unhardened. |
| Exit `80` with `Federation worker failed to start`, or federation answers `503` and the log repeats `Federation worker exited` and `Federation worker restart failed` | The worker binary is missing or cannot be launched, or the worker died after start-up. The supervisor restarts a dead worker after 1 s, doubling the wait up to 30 s, and resets the wait once the worker has stayed healthy for 30 s; federation answers `503` meanwhile and local users are unaffected. | Fix the cause in the worker's log lines. On FreeBSD the restart cannot succeed after a worker death, because capability mode forbids spawning by path (ADR-0377): restart the server. |

## Security checklist

Before opening a server to real users:

- [ ] `server.name` and `server.public_baseurl` match the public DNS/TLS setup.
- [ ] A 32-byte master key is generated and stored with owner-only permissions.
- [ ] PostgreSQL is used for production; SQLite is only for evaluation.
- [ ] Database URI and TLS private keys are owner-only and
      outside web roots.
- [ ] A reverse proxy terminates public TLS, accepts TLS 1.3 only, and Merovingian binds to loopback only.
- [ ] Every SMTP relay, push gateway, identity server, `https` application service and PostgreSQL server
      this server talks to offers TLS 1.3 (see [TLS 1.3 on every connection](#tls-13-on-every-connection)).
- [ ] `server.trusted_proxies` is set so per-IP rate limits work correctly.
- [ ] The proxy overwrites `X-Forwarded-For` with the direct peer IP.
- [ ] The proxy does **not** emit `Access-Control-Allow-*` headers for
      `/_matrix/` traffic.
- [ ] Public registration is token-protected (or disabled).
- [ ] Federation deny/allow lists match your trust model.
- [ ] `security.federation.require_valid_tls` and
      `security.federation.verify_json_signatures` are `true`.
- [ ] `security.media.decode_in_sandbox` is `true`.
- [ ] `security.logging.redact_tokens` and
      `security.logging.redact_event_content` are `true`.
- [ ] Log file permissions are restricted.
- [ ] Regular database and master-key backups are configured.

For the complete security architecture and threat model, see
[`docs/threat-model.md`](threat-model.md) and
[`docs/hardening.md`](hardening.md).

### Security audit follow-up (0.12.17)

Public directory publication survives restart. Schema 18 leaves older rooms unpublished; an authorized joined user can republish them through the directory visibility endpoint. POST /_matrix/client/v3/publicRooms requires client authentication; GET remains public. Other homeservers can read the same published rooms through GET and POST /_matrix/federation/v1/publicRooms, authenticated with X-Matrix and under the per-origin request cap: publishing a room publishes it to every server this one federates with. `server.client_api.max_public_rooms_page_size` caps a page on all of these, and a page is also at most 8 MiB. Presence status messages accept at most 1024 UTF-8 bytes; invalid or oversized updates return 400 without changing presence state.
