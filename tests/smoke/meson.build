smoke_test = find_program('sh')
server_executable = meson.project_build_root() / 'src' / 'merovingian-server'
db_migrate_executable = meson.project_build_root() / 'src' / 'merovingian-db-migrate'
setup_dev_env_script = meson.project_source_root() / 'scripts' / 'setup-dev-env.sh'
build_linux_script = meson.project_source_root() / 'scripts' / 'build-linux.sh'
example_config = meson.project_source_root() / 'config' / 'merovingian.conf.example'
migrations_directory = meson.project_source_root() / 'migrations'
tmp_smoke_prefix = 'tmpdir=$(mktemp -d) && trap "rm -rf \"$tmpdir\"" EXIT HUP INT TERM && '
# The example config sets security.secrets.master_key_file, and a configured
# master key that is missing fails --check-config and --dry-run. Provision one
# the way an operator would (owner-only, 0400) and point the copy at it; every
# other line of the example is tested as shipped.
secure_example_config = (
  'example_config="$tmpdir/merovingian.conf.example" && master_key="$tmpdir/master-key"'
  + ' && (umask 077 && dd if=/dev/urandom of="$master_key" bs=32 count=1 2>/dev/null) && chmod 0400 "$master_key"'
  + ' && sed "s|^security.secrets.master_key_file=.*|security.secrets.master_key_file=$master_key|" '
  + example_config + ' > "$example_config" && chmod 0644 "$example_config" && '
)
# Without --config the server reads the installed system config when there is
# one, so a --dry-run probe that is not about the defaults names the example
# config: on a host with merovingian installed it still tests the shipped
# config, not whatever the host has (ADR-0752).
example_dry_run = tmp_smoke_prefix + secure_example_config + server_executable + ' --dry-run --config "$example_config"'

test(
  'server-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --help 2>&1 | grep -q "The Merovingian Matrix homeserver" && '
      + server_executable + ' --help 2>&1 | grep -q "Usage:" && '
      + server_executable + ' --help 2>&1 | grep -vq "bootstrap server"',
  ],
)

test(
  'server-admin-bootstrap-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --help 2>&1 | grep -q -- "--bootstrap-admin"',
  ],
)

# G3 (ADR-0887): the administrator TOTP enrolment is listed, and its two flags are refused apart and with --dry-run.
test(
  'server-admin-totp-enrolment-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --help 2>&1 | grep -q -- "--enrol-admin-totp" && '
      + server_executable + ' --help 2>&1 | grep -q -- "--admin-totp-uri-file"',
  ],
)

test(
  'server-admin-totp-enrolment-arguments-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --enrol-admin-totp ops >/dev/null 2>&1; test $? -eq 64 && '
      + server_executable + ' --admin-totp-uri-file /nonexistent/uri >/dev/null 2>&1; test $? -eq 64 && '
      + server_executable + ' --enrol-admin-totp ops --admin-totp-uri-file /nonexistent/uri --dry-run >/dev/null 2>&1;'
      + ' test $? -eq 64',
  ],
)

test(
  'server-debug-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --help 2>&1 | grep -q -- "--debug" && '
      + server_executable + ' --help 2>&1 | grep -q -- "--log-file"',
  ],
)

test(
  'setup-dev-env-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh ' + setup_dev_env_script + ' --help 2>&1 | grep -q "Usage:"',
  ],
)

test(
  'setup-dev-env-linux-dry-run-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh '
      + setup_dev_env_script
      + ' --dry-run --no-configure 2>&1 | grep -q "apt-get install -y"',
  ],
  env: {
    'MEROVINGIAN_SETUP_OS': 'Linux',
    'MEROVINGIAN_SETUP_PACKAGE_MANAGER': 'apt',
  },
)

test(
  'build-linux-help-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh ' + build_linux_script + ' --help 2>&1 | grep -q "Usage:"',
  ],
)

test(
  'build-linux-dry-run-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh '
      + build_linux_script
      + ' --dry-run --builddir build-clang22 --cc clang-22 --cxx clang++-22 --no-tests 2>&1 | grep -q "meson setup build-clang22"',
  ],
)

test(
  'setup-dev-env-freebsd-dry-run-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh '
      + setup_dev_env_script
      + ' --dry-run --no-configure 2>&1 | grep -q "pkg install -y"',
  ],
  env: {
    'MEROVINGIAN_SETUP_OS': 'FreeBSD',
    'MEROVINGIAN_SETUP_PACKAGE_MANAGER': 'pkg',
  },
)

test(
  'setup-dev-env-openbsd-dry-run-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh '
      + setup_dev_env_script
      + ' --dry-run --no-configure 2>&1 | grep -q "pkg_add"',
  ],
  env: {
    'MEROVINGIAN_SETUP_OS': 'OpenBSD',
    'MEROVINGIAN_SETUP_PACKAGE_MANAGER': 'pkg_add',
  },
)

test(
  'setup-dev-env-netbsd-dry-run-smoke-test',
  smoke_test,
  args: [
    '-c',
    'sh '
      + setup_dev_env_script
      + ' --dry-run --no-configure 2>&1 | grep -q "pkgin -y install"',
  ],
  env: {
    'MEROVINGIAN_SETUP_OS': 'NetBSD',
    'MEROVINGIAN_SETUP_PACKAGE_MANAGER': 'pkgin',
  },
)

test(
  'server-version-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --version 2>&1 | grep -q "merovingian-server ' + meson.project_version() + '"',
  ],
)

test(
  'server-invalid-arguments-smoke-test',
  smoke_test,
  args: [
    '-c',
    server_executable + ' --unknown >/dev/null 2>&1; test $? -eq 64',
  ],
)

test(
  'server-bootstrap-smoke-test',
  smoke_test,
  args: [
    '-c',
    example_dry_run + ' >/dev/null 2>&1',
  ],
)

test(
  'server-startup-version-log-smoke-test',
  smoke_test,
  args: [
    '-c',
    example_dry_run + ' 2>&1 | grep -q "Starting merovingian-server ' + meson.project_version() + '"',
  ],
)

# 0.12.45: every library the server links is logged at startup with its running version and
# whether it is linked statically or dynamically, and the thumbnail worker's libraries are
# reported, or the reason they could not be.
server_library_log_checks = []
foreach library_name : ['libsodium', 'OpenSSL', 'libpq', 'SQLite', 'libcurl', 'yyjson']
  server_library_log_checks += ('echo "$output" | grep -qE "^.*Library ' + library_name
    + ' .*\\((static|dynamic)[,;)]"')
endforeach
test(
  'server-library-versions-log-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix + secure_example_config + 'output=$(' + server_executable
      + ' --dry-run --config "$example_config" 2>&1) && '
      + ' && '.join(server_library_log_checks)
      + ' && echo "$output" | grep -qE "Thumbnail worker (library|libraries not reported)"',
  ],
)

if thumbnail_worker_available and host_machine.system() == 'netbsd'
  # NetBSD has no in-process decoder sandbox, so the worker refuses before it describes any
  # library: it prints the failed control and exits 1, and prints no report (ADR-0419).
  test(
    'thumbnail-worker-refuses-without-sandbox-smoke-test',
    smoke_test,
    args: [
      '-c',
      'output=$(' + thumbnail_worker_exe.full_path() + ' --version 2>&1); status=$?; '
        + '[ "$status" -eq 1 ] && '
        + 'echo "$output" | grep -q "hardening failed: no platform decoder sandbox" && '
        + '! echo "$output" | grep -q "^libpng"',
    ],
  )
elif thumbnail_worker_available
  # The worker prints its report inside the decoder sandbox and exits 0. A coverage build
  # (-Db_coverage=true) writes its .gcda files at exit, which the sandbox refuses (SIGSYS), so
  # there only the output is checked: the report is printed after hardening either way.
  thumbnail_worker_exit_check = get_option('b_coverage') ? '' : ' && [ "$status" -eq 0 ]'
  test(
    'thumbnail-worker-version-smoke-test',
    smoke_test,
    args: [
      '-c',
      'output=$(' + thumbnail_worker_exe.full_path() + ' --version 2>&1); status=$? && '
        + 'echo "$output" | grep -q "^merovingian-thumbnail-worker ' + meson.project_version() + '$" && '
        + 'echo "$output" | grep -qE "^libpng .*\\((static|dynamic)[,;)]" && '
        + 'echo "$output" | grep -qE "^libjpeg-turbo .*\\((static|dynamic)[,;)]"'
        + thumbnail_worker_exit_check,
    ],
  )
endif

test(
  'server-config-validation-smoke-test',
  smoke_test,
  args: [
    '-c',
    example_dry_run + ' 2>&1 | grep -q "Configuration validation passed"',
  ],
)

# The one probe of the defaults themselves: without --config the server reads
# the packaged system config when one exists, so on a host with merovingian
# installed there are no defaults to report, and it skips (exit 77) (ADR-0752).
test(
  'server-default-summary-smoke-test',
  smoke_test,
  args: [
    '-c',
    'if [ -e "' + _sysconfdir + '/merovingian/merovingian.conf" ]; then'
      + ' echo "skipped: an installed system config is read instead of the defaults"; exit 77; fi; '
      + server_executable + ' --dry-run 2>&1 | grep -q "Configuration source: defaults"',
  ],
)

test(
  'server-hardening-self-check-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix + secure_example_config + 'output=$(' + server_executable
      + ' --dry-run --config "$example_config" 2>&1) && '
      + 'echo "$output" | grep -q "Startup hardening checks:" && '
      + 'echo "$output" | grep -qE "Hardening self-check: seccomp=(enabled|unknown)" && '
      + 'echo "$output" | grep -qE "Hardening readiness: ready=false blockers=[0-9]+"',
  ],
)

test(
  'server-check-config-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + secure_example_config
      + server_executable
      + ' --check-config "$example_config"'
      + ' 2>&1 | grep -q "Configuration check passed:"',
  ],
)

test(
  'server-check-config-does-not-start-runtime-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + secure_example_config
      + server_executable
      + ' --check-config "$example_config"'
      + ' 2>&1 | grep -vq "Starting merovingian-server"',
  ],
)

test(
  'server-check-invalid-config-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'check_config="$tmpdir/check-smoke.conf" && printf "%s\n" "server.public_baseurl=http://matrix.example.org" > "$check_config"'
      + ' && chmod 0644 "$check_config"'
      + ' && '
      + server_executable
      + ' --check-config "$check_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-plan-config-reload-noop-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'current_config="$tmpdir/noop-reload-current-smoke.conf" && next_config="$tmpdir/noop-reload-next-smoke.conf"'
      + ' && printf "%s\n" "security.federation.remote_timeout=30s" > "$current_config"'
      + ' && chmod 0644 "$current_config"'
      + ' && printf "%s\n" "security.federation.remote_timeout=30s" > "$next_config"'
      + ' && chmod 0644 "$next_config"'
      + ' && output=$( '
      + server_executable
      + ' --plan-config-reload "$current_config" "$next_config"'
      + ' 2>&1 ) && echo "$output" | grep -q "Reload plan: changes=0 reloadable=0 restart_required=0" && echo "$output" | grep -q "Reload action: no changes"',
  ],
)

test(
  'server-plan-config-reload-reloadable-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'current_config="$tmpdir/reloadable-current-smoke.conf" && next_config="$tmpdir/reloadable-next-smoke.conf"'
      + ' && printf "%s\n" "security.media.local_upload_policy=allow-after-scan" > "$current_config"'
      + ' && chmod 0644 "$current_config"'
      + ' && printf "%s\n" "security.media.local_upload_policy=deny" > "$next_config"'
      + ' && chmod 0644 "$next_config"'
      + ' && output=$( '
      + server_executable
      + ' --plan-config-reload "$current_config" "$next_config"'
      + ' 2>&1 ) && echo "$output" | grep -q "Reload plan: changes=1 reloadable=1 restart_required=0" && echo "$output" | grep -q "Reload action: reloadable"',
  ],
)

test(
  'server-plan-config-reload-restart-required-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'current_config="$tmpdir/restart-current-smoke.conf" && next_config="$tmpdir/restart-next-smoke.conf"'
      + ' && printf "%s\n" "server.name=example.org" > "$current_config"'
      + ' && chmod 0644 "$current_config"'
      + ' && printf "%s\n" "server.name=new.example.org" > "$next_config"'
      + ' && chmod 0644 "$next_config"'
      + ' && output=$( '
      + server_executable
      + ' --plan-config-reload "$current_config" "$next_config"'
      + ' 2>&1 ) && echo "$output" | grep -q "server.name=restart_required" && echo "$output" | grep -q "Reload action: restart required"',
  ],
)

test(
  'server-plan-config-reload-invalid-next-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'current_config="$tmpdir/invalid-reload-current-smoke.conf" && next_config="$tmpdir/invalid-reload-next-smoke.conf"'
      + ' && printf "%s\n" "security.federation.remote_timeout=30s" > "$current_config"'
      + ' && chmod 0644 "$current_config"'
      + ' && printf "%s\n" "security.federation.remote_timeout=forever" > "$next_config"'
      + ' && chmod 0644 "$next_config"'
      + ' && '
      + server_executable
      + ' --plan-config-reload "$current_config" "$next_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-plan-config-reload-invalid-current-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'current_config="$tmpdir/invalid-current-reload-smoke.conf" && next_config="$tmpdir/valid-next-reload-smoke.conf"'
      + ' && printf "%s\n" "security.federation.remote_timeout=forever" > "$current_config"'
      + ' && chmod 0644 "$current_config"'
      + ' && printf "%s\n" "security.federation.remote_timeout=30s" > "$next_config"'
      + ' && chmod 0644 "$next_config"'
      + ' && '
      + server_executable
      + ' --plan-config-reload "$current_config" "$next_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-example-config-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + secure_example_config
      + server_executable
      + ' --dry-run --config "$example_config"'
      + ' 2>&1 | grep -q "Configuration validation passed"',
  ],
)

test(
  'server-example-config-summary-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + secure_example_config
      + server_executable
      + ' --dry-run --config "$example_config"'
      + ' 2>&1 | grep -q "Configuration source: file"',
  ],
)

test(
  'server-valid-config-file-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'valid_config="$tmpdir/valid-smoke.conf" && printf "%s\n" "server.name=matrix.example.org" "server.public_baseurl=https://matrix.example.org" > "$valid_config"'
      + ' && chmod 0644 "$valid_config"'
      + ' && '
      + server_executable
      + ' --dry-run --config "$valid_config"'
      + ' 2>&1 | grep -q "Server name: matrix.example.org"',
  ],
)

test(
  'server-invalid-config-file-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'invalid_config="$tmpdir/invalid-smoke.conf" && printf "%s\n" "server.public_baseurl=http://matrix.example.org" > "$invalid_config"'
      + ' && chmod 0644 "$invalid_config"'
      + ' && '
      + server_executable
      + ' --config "$invalid_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-oversized-config-file-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'oversized_config="$tmpdir/oversized-smoke.conf" && dd if=/dev/zero bs=1048577 count=1 2>/dev/null | tr "\\000" "#" > "$oversized_config"'
      + ' && chmod 0644 "$oversized_config"'
      + ' && '
      + server_executable
      + ' --config "$oversized_config"'
      + ' >/dev/null 2>&1; test $? -eq 78',
  ],
)

test(
  'server-unsafe-config-permissions-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'unsafe_config="$tmpdir/unsafe-smoke.conf" && printf "%s\n" "server.name=matrix.example.org" > "$unsafe_config"'
      + ' && chmod 0664 "$unsafe_config"'
      + ' && '
      + server_executable
      + ' --config "$unsafe_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-secure-existing-secret-file-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'secure_secret="$tmpdir/db-uri-secure-smoke.secret" && secure_secret_config="$tmpdir/secret-secure-smoke.conf"'
      + ' && printf "%s\n" "postgresql://merovingian@example.invalid/merovingian" > "$secure_secret"'
      + ' && chmod 0400 "$secure_secret"'
      + ' && printf "%s\n" "database.uri_file=$secure_secret" > "$secure_secret_config"'
      + ' && chmod 0644 "$secure_secret_config"'
      + ' && '
      + server_executable
      + ' --dry-run --config "$secure_secret_config"'
      + ' 2>&1 | grep -q "Configuration validation passed"',
  ],
)

test(
  'server-unsafe-existing-secret-file-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'unsafe_secret="$tmpdir/db-uri-unsafe-smoke.secret" && unsafe_secret_config="$tmpdir/secret-unsafe-smoke.conf"'
      + ' && printf "%s\n" "postgresql://merovingian@example.invalid/merovingian" > "$unsafe_secret"'
      + ' && chmod 0644 "$unsafe_secret"'
      + ' && printf "%s\n" "database.uri_file=$unsafe_secret" > "$unsafe_secret_config"'
      + ' && chmod 0644 "$unsafe_secret_config"'
      + ' && '
      + server_executable
      + ' --config "$unsafe_secret_config"'
      + ' >/dev/null 2>&1; test $? -eq 79',
  ],
)

test(
  'server-database-summary-redaction-smoke-test',
  smoke_test,
  args: [
    '-c',
    tmp_smoke_prefix
      + 'redaction_secret="$tmpdir/db-uri-redaction-smoke.secret" && redaction_config="$tmpdir/redaction-smoke.conf"'
      + ' && printf "%s\n" "postgresql://merovingian:topsecret@example.invalid/merovingian" > "$redaction_secret"'
      + ' && chmod 0400 "$redaction_secret"'
      + ' && printf "%s\n" "database.uri_file=$redaction_secret" > "$redaction_config"'
      + ' && chmod 0644 "$redaction_config"'
      + ' && output=$( '
      + server_executable
      + ' --dry-run --config "$redaction_config"'
      + ' 2>&1 ) && echo "$output" | grep -q "Database URI source file configured; pool_size=16" && ! echo "$output" | grep -q "topsecret" && ! echo "$output" | grep -q "postgresql://" && ! echo "$output" | grep -q "'
      + '$redaction_secret"',
  ],
)

# L-08 (security audit 2026-09): parse_u32 folded empty input, non-numeric text
# and overflow all into 0, so `--plan abc def` built a current=0 target=0 plan
# with no steps and exited 0 -- telling an operator that a migration they
# mistyped had nothing to do. These assert the exit codes, because the exit code
# is the only thing a deployment script reads.
test(
  'db-migrate-rejects-non-numeric-versions-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan abc def > /dev/null 2>&1; test $? -eq 64',
  ],
)

test(
  'db-migrate-rejects-empty-version-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan "" 3 > /dev/null 2>&1; test $? -eq 64',
  ],
)

test(
  'db-migrate-rejects-out-of-range-version-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 1 99999999999999999999 > /dev/null 2>&1; test $? -eq 64',
  ],
)

test(
  'db-migrate-accepts-valid-versions-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 1 1 > /dev/null 2>&1',
  ],
)

# Migration 002 (1.1.0): a plan from v1 takes the checked-in 002 file alone, never 001 again, and a plan from an
# empty database takes both (ADR-0778).
test(
  'db-migrate-plans-v1-to-v2-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 1 2 --migrations "' + migrations_directory
    + '" | grep -q "current_version=1 target_version=2 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v2-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 2 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=2 steps=2"',
  ],
)

# Migration 003 (1.1.2): a plan from v2 takes the checked-in 003 file alone, and a plan from an empty database takes
# all three (ADR-0778).
test(
  'db-migrate-plans-v2-to-v3-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 2 3 --migrations "' + migrations_directory
    + '" | grep -q "current_version=2 target_version=3 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v3-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 3 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=3 steps=3"',
  ],
)

# Migration 004: a plan from v3 takes the checked-in 004 file alone, and a plan from an empty database takes all four
# (ADR-0778).
test(
  'db-migrate-plans-v3-to-v4-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 3 4 --migrations "' + migrations_directory
    + '" | grep -q "current_version=3 target_version=4 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v4-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 4 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=4 steps=4"',
  ],
)

# Migration 005: a plan from v4 takes the checked-in 005 file alone, and a plan from an empty database takes all five
# (ADR-0854).
test(
  'db-migrate-plans-v4-to-v5-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 4 5 --migrations "' + migrations_directory
    + '" | grep -q "current_version=4 target_version=5 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v5-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 5 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=5 steps=5"',
  ],
)

test(
  'db-migrate-plans-v5-to-v6-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 5 6 --migrations "' + migrations_directory
    + '" | grep -q "current_version=5 target_version=6 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v6-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 6 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=6 steps=6"',
  ],
)

test(
  'db-migrate-plans-v6-to-v7-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 6 7 --migrations "' + migrations_directory
    + '" | grep -q "current_version=6 target_version=7 steps=1"',
  ],
)

test(
  'db-migrate-plans-empty-to-v7-from-files-smoke-test',
  smoke_test,
  args: [
    '-c',
    db_migrate_executable + ' --plan 0 7 --migrations "' + migrations_directory
    + '" | grep -q "current_version=0 target_version=7 steps=7"',
  ],
)
