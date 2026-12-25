// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>
#include <vector>

namespace merovingian::homeserver
{

// What a join keeps of a remote server's answer to `GET /_matrix/federation/v1/query/directory`: the room, and the
// servers a join may try. `servers` holds distinct valid server names, without this server's own, and never more than
// `security.federation.join_max_candidates` of them (ADR-0915).
// Not std::expected, which this project's toolchain does not build: `failure` says why there is no room.
struct RemoteAlias final
{
    std::string room_id{};
    std::vector<std::string> servers{};
    // Empty on success, else a fixed text that can be shown to the client.
    std::string failure{};
};

} // namespace merovingian::homeserver
