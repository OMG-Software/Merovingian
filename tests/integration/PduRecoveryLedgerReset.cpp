// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Every part of every scenario starts with an empty PduRecoveryLedger, RecoveryKeyServers and RecoveryKeyQueue, as a
// server process does. All belong to the process, so without this a server that failed to answer in one scenario would
// be paused in the next.

#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

#include <cstdint>

namespace
{

class PduRecoveryLedgerReset final : public Catch::EventListenerBase
{
public:
    using Catch::EventListenerBase::EventListenerBase;

    auto testCasePartialStarting(Catch::TestCaseInfo const& /*test*/, std::uint64_t /*part*/) -> void override
    {
        merovingian::homeserver::PduRecoveryLedger::process().forget();
        merovingian::federation::RecoveryKeyServers::process().forget();
        merovingian::federation::RecoveryKeyQueue::process().forget();
    }
};

} // namespace

// NOLINTNEXTLINE(cert-err58-cpp): the macro registers through a static object; a throw there ends the test run.
CATCH_REGISTER_LISTENER(PduRecoveryLedgerReset)
