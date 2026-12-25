// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/RemoteAlias.hpp"
#include "merovingian/homeserver/RuntimeMutex.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// The most bytes of a directory answer a join reads; a longer one fails the lookup. A server answers with every
// server of the room (this one does too), so the limit is one that an honest answer for a very large room stays under:
// at about 23 bytes a name it holds some 45,000 servers. 64 KiB would refuse a join by alias to a room of about 2,800.
// The 16 MiB default for outbound calls is far more than any room needs, and all of it would be parsed.
inline constexpr std::size_t max_remote_alias_answer_bytes{1024U * 1024U};

// Asks `alias_server` which room `room_alias` names, for a join (Server-Server API, `GET /query/directory`). The
// request is signed with this server's key and the answer is the remote server's word (ADR-0349).
//
// The caller holds `runtime.mutex` through `guard`, and a client-outbound slot (ADR-0350). The mutex is released for
// the exchange and for reading the answer, and is held again on return: the size of the answer is the remote server's
// choice, so nothing that depends on it runs under the lock (ADR-0915). `deadline_seconds` is the budget for discovery
// and the request together.
[[nodiscard]] auto look_up_remote_alias(HomeserverRuntime& runtime, RuntimeLock& guard, std::string_view alias_server,
                                        std::string_view room_alias, std::uint32_t deadline_seconds) -> RemoteAlias;

} // namespace merovingian::homeserver
