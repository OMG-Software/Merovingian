// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <string>

namespace merovingian::homeserver
{

// One stored event that an answer will carry: where it stands in database::EventTable, and what the client form needs
// from the store beside the event itself (ADR-0936).
struct StateEventRef final
{
    std::size_t position{0U};
    // The state event it replaced, for `unsigned.replaces_state`; empty when it replaced none.
    std::string replaces_state{};
};

} // namespace merovingian::homeserver
