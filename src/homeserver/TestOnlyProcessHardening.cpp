// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/TestOnlyProcessHardening.hpp"

#include <atomic>

namespace merovingian::homeserver
{

namespace
{

    // Constant-initialised, so a test support file may set it during static
    // initialisation, before main() and before any scenario runs.
    constinit std::atomic<bool> left_unhardened_for_tests{false}; // NOLINT(*-avoid-non-const-global-variables)

} // namespace

auto test_only_leave_process_unhardened() noexcept -> void
{
    left_unhardened_for_tests.store(true, std::memory_order_release);
}

auto process_left_unhardened_for_tests() noexcept -> bool
{
    return left_unhardened_for_tests.load(std::memory_order_acquire);
}

} // namespace merovingian::homeserver
