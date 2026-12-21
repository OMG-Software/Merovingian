// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::homeserver
{

// Test-only: the process-wide switch that keeps start_runtime() from applying
// the runtime hardening plan (CASA 6.2.1, ADR-0881).
//
// The test executables run start_runtime() many times inside one long-lived
// Catch2 process. The hardening plan (rlimits, no_new_privs, capability
// bounding, seccomp, pledge and unveil) is permanent for a process, so the
// first start would restrict every later scenario. Each test executable that
// links the homeserver library therefore calls
// test_only_leave_process_unhardened() once, before its first scenario, from
// tests/support/UnhardenedTestProcess.cpp.
//
// Nothing under src/ calls it, and no environment variable, file or argument
// reaches it, so a production executable (merovingian-server, the federation
// worker) always applies the plan. `hardening-opt-out-tooling` fails if any
// source under src/ other than this seam's own file names it.
// merovingian-server refuses to start, at CRITICAL, if the switch is ever on.
auto test_only_leave_process_unhardened() noexcept -> void;

// True once test_only_leave_process_unhardened() has been called in this
// process. start_runtime() asks it before applying the hardening plan.
[[nodiscard]] auto process_left_unhardened_for_tests() noexcept -> bool;

} // namespace merovingian::homeserver
