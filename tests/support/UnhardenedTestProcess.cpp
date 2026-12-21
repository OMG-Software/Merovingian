// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Leaves this test executable's process unhardened (ADR-0881).
//
// The scenarios start the runtime many times in one Catch2 process. The runtime
// hardening plan is permanent for a process, so start_runtime() must not apply
// it here. Every Catch2 test executable that links the homeserver library lists
// this file in its sources (`hardening-opt-out-tooling` checks it). The fuzz
// targets never start the runtime, so they do not list it. The switch is
// set during static initialisation, before main() runs any scenario; its flag
// is constant-initialised, so the order of initialisation does not matter.
//
// This replaces the MEROVINGIAN_TEST_DISABLE_HARDENING environment variable,
// which the production server also honoured (CASA 6.2.1, gap G6).
#include "merovingian/homeserver/TestOnlyProcessHardening.hpp"

namespace
{

[[nodiscard]] auto leave_test_process_unhardened() noexcept -> bool
{
    merovingian::homeserver::test_only_leave_process_unhardened();
    return true;
}

[[maybe_unused]] bool const test_process_left_unhardened = leave_test_process_unhardened();

} // namespace
