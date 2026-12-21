// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::homeserver
{

// merovingian-server's first hardening step, before the logger starts its
// writer threads and before any listener binds (CASA 6.2.1, ADR-0884).
//
// Returns false, after a CRITICAL log line, when the test-only switch of
// TestOnlyProcessHardening.hpp is on: the process is then never hardened and
// run_server() exits with ExitCode::runtime_start_error. Otherwise it installs
// the seccomp-bpf syscall allowlist and, on Linux, the runtime controls
// (core-dump policy, no_new_privs, capability bounding), and returns true.
// Nothing read from the environment, a file or an argument skips them.
//
// Only run_server() calls it. It lives in the library, not main.cpp, so the
// unit test binary (whose switch is on) proves that it refuses before it
// hardens anything, and the smoke tests run the hardening path.
[[nodiscard]] auto harden_server_process() -> bool;

} // namespace merovingian::homeserver
