// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/events/StateKey.hpp"

#include <string>

namespace merovingian::events
{

// A state event an auth chain shows to be newer than the one held for its key (ADR-0918).
struct AuthChainFact final
{
    StateKey key{};
    std::string event_id{};
};

} // namespace merovingian::events
