// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/ClientServerRuntime.hpp"

#include <string>
#include <type_traits>

namespace merovingian::homeserver
{

struct ClientServerStartResult final
{
    bool started{false};
    std::string reason{};
    ClientServerRuntime runtime{};
};

static_assert(std::is_nothrow_move_constructible_v<ClientServerStartResult> &&
              std::is_nothrow_move_assignable_v<ClientServerStartResult>);

} // namespace merovingian::homeserver
