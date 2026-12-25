// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <string_view>

namespace merovingian::federation
{

// The part of a server name that costs something to have more of: the registered domain, in lower case. One wildcard
// DNS record gives its owner any number of server names, all with one such domain. Of a bare IP address it is the
// network, a /24 of IPv4 or a /48 of IPv6, for the same reason.
//
// Not a security boundary, only what the dispatch worker shares its queue and its turns between (ADR-0946). Without the
// public suffix list it is a guess: the last two labels, or three under the best known suffixes of country registries,
// such as "co.uk".
[[nodiscard]] auto destination_domain(std::string_view server_name) -> std::string;

} // namespace merovingian::federation
