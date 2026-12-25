// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/StopFlag.hpp"

#include <chrono>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// Asks the key servers in the process's RecoveryKeyQueue one after the other, until none is waiting that may be asked
// now, or until `stop` (ADR-0949). Each lookup goes the way of any other, with its own budget among
// security.federation.key_resolution_*, and what it finds is remembered like theirs. Returns when to come back.
//
// Must not be called with runtime.mutex held: a lookup waits for the network. Several threads may run it at once.
[[nodiscard]] auto look_up_waiting_keys(HomeserverRuntime& runtime, StopFlag const& stop) -> std::chrono::milliseconds;

} // namespace merovingian::homeserver
