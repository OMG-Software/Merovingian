// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::observability
{

enum class AdminSurface
{
    local_socket,
    loopback_http,
    // G3 (ADR-0881): HTTPS on a loopback or private (RFC 1918, IPv6 unique local) address literal.
    private_https,
};

} // namespace merovingian::observability
