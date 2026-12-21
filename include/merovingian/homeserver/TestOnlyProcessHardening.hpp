// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::homeserver
{

// Test-only: the process-wide switch that keeps start_runtime() from applying
// the runtime hardening plan (CASA 6.2.1, ADR-0884).
//
// The test executables run start_runtime() many times inside one long-lived
// Catch2 process. The hardening plan (rlimits, no_new_privs, capability
// bounding, seccomp, pledge and unveil) is permanent for a process, so the
// first start would restrict every later scenario. Each Catch2 test executable
// that links the homeserver library therefore calls
// test_only_leave_process_unhardened() once, before its first scenario, from
// tests/support/UnhardenedTestProcess.cpp.
//
// Nothing under src/ calls it, and no environment variable, file or argument
// reaches it, so a production executable (merovingian-server, the federation
// worker) always applies the plan. `hardening-opt-out-tooling` fails if any
// source under src/ other than this seam's own file names it.
// merovingian-server refuses to start, at CRITICAL, if the switch is ever on
// (server_start_refused_for_unhardened_process()).
auto test_only_leave_process_unhardened() noexcept -> void;

// True once test_only_leave_process_unhardened() has been called in this
// process. start_runtime() asks it before applying the hardening plan.
[[nodiscard]] auto process_left_unhardened_for_tests() noexcept -> bool;

// merovingian-server's refusal: true, after a CRITICAL log line, when the
// switch is on. run_server() calls it first and exits with
// ExitCode::runtime_start_error on true. It lives here, not in main.cpp, so the
// unit test binary, whose switch is on, proves the refusal.
[[nodiscard]] auto server_start_refused_for_unhardened_process() -> bool;

} // namespace merovingian::homeserver
