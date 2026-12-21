// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>

namespace merovingian::net
{

enum class ListenerRole : std::uint8_t
{
    client,
    federation,
    // The operator routes' own listener (G3, ADR-0887): loopback or private, nothing else served.
    admin,
};

} // namespace merovingian::net
