// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/ConsoleLogCapture.hpp"
#include "merovingian/homeserver/ServerProcessHardening.hpp"
#include "merovingian/homeserver/TestOnlyProcessHardening.hpp"

#include <catch2/catch_test_macros.hpp>

// CASA 6.2.1, ADR-0884: only a test executable may leave its process
// unhardened, and merovingian-server refuses to start if the switch is on.
// This binary lists tests/support/UnhardenedTestProcess.cpp, so the switch is
// on here, as it would be in a server that a future change wired wrongly.
SCENARIO("merovingian-server refuses to start, at CRITICAL, in a process left unhardened for tests",
         "[homeserver][hardening][casa-6.2.1]")
{
    GIVEN("a process whose test support file turned the test-only switch on")
    {
        REQUIRE(merovingian::homeserver::process_left_unhardened_for_tests());

        WHEN("the server's start-up asks whether it must refuse")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto const refused = merovingian::homeserver::server_start_refused_for_unhardened_process();

            THEN("it refuses and says why at CRITICAL")
            {
                REQUIRE(refused);
                REQUIRE(capture.has_line("CRITICAL", "test-only hardening opt-out is on in merovingian-server"));
            }
        }

        WHEN("the server's first hardening step runs")
        {
            auto const capture = merovingian::tests::ConsoleLogCapture{};
            auto const hardened = merovingian::homeserver::harden_server_process();

            THEN("it refuses before it hardens anything, so the test process keeps running unhardened")
            {
                REQUIRE_FALSE(hardened);
                REQUIRE(capture.has_line("CRITICAL", "test-only hardening opt-out is on in merovingian-server"));
            }
        }
    }
}
