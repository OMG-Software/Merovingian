// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>

namespace merovingian::config
{

// G3 (ADR-0881): the listener that alone serves the operator routes (`/_merovingian/admin/*`). Validation holds it
// to `observability::admin_surface_is_safe`: cleartext only on 127.0.0.1 or ::1, TLS on any other loopback or
// private address (10/8, 172.16/12, 192.168/16, fc00::/7), and never a bind the client or federation listener uses.
// IPv6 binds are written in brackets (`[::1]:8010`). `metrics_token_file`, when set, names an owner-only file
// holding the scrape token, which is accepted only for the health, metrics and media metrics routes on this
// listener. Every key needs a restart.
struct AdminListenerConfig final
{
    bool enabled{true};
    std::string bind{"127.0.0.1:8010"};
    bool tls{false};
    std::string tls_certificate_file{};
    std::string tls_private_key_file{};
    std::string metrics_token_file{};
};

} // namespace merovingian::config
