// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/WaitingPushBatch.hpp"

#include <vector>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// Sends `batches` to their gateways on background tasks, which are parked in HomeserverRuntime::orphan_futures_. A
// batch that finds no free slot waits in HomeserverRuntime::push_waiting_line_ (ADR-0978), and a task that has sent its
// batch takes the next one that may go, so nothing that waits is forgotten: what stops it is always a batch being sent.
//
// The slots: server.push.max_in_flight_deliveries in all, eight for each recipient (ADR-0140), and the shares of
// push::PushBatchAdmission for gateway hosts (ADR-0634). Never blocks on the network, and may be called with
// HomeserverRuntime::mutex held.
auto dispatch_push_batches(HomeserverRuntime& runtime, std::vector<push::WaitingPushBatch> batches) -> void;

} // namespace merovingian::homeserver
