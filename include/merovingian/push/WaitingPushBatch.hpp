// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/PushRetry.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace merovingian::push
{

// The notifications one event makes for one recipient: one for each of their pushers.
struct WaitingPushBatch final
{
    // Whose event it is: the user ID of a local sender, or the server name of a remote one (ADR-0978).
    std::string sent_by{};
    std::string recipient{};
    // The gateways the batch will contact, as host:port.
    std::vector<std::string> gateway_hosts{};
    // Whether each pusher's URL names a host at all.
    bool every_host_known{true};
    std::vector<PushRetry> deliveries{};
    // The sizes of the event content and the pusher data that the deliveries carry.
    std::size_t bytes{0U};
};

} // namespace merovingian::push
