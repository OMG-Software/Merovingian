// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/LocalHttpRequest.hpp"

#include <string>

namespace merovingian::ipc
{

// What the federation worker needs of a request frame before it picks a thread for it (read_worker_request).
struct WorkerRequestFrame final
{
    // The frame's "type"; empty when the frame could not be read or has none.
    std::string type{};
    // Set for the type fed_request only.
    homeserver::LocalHttpRequest fed_request{};
    // The memory to read the frame is not free now (ADR-0910). The sender must be told: the request was not looked at.
    bool memory_refused{false};
};

} // namespace merovingian::ipc
