// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::homeserver
{

enum class HttpDispatchMode
{
    client_server,
    local_router,
    federation,
    // The admin listener (G3, ADR-0881): `handle_client_server_request` with `admin_listener`, so only the
    // operator routes are served, and no CORS header is added.
    admin,
};

} // namespace merovingian::homeserver
