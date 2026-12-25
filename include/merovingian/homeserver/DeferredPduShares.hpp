// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentDeferredPdu.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::homeserver
{

// How the senders of retained federation PDUs share the table's limits: rows in total, rows of one room and bytes of
// JSON (database::max_deferred_pdu*). ADR-0896.

// The host of a server name, without its port.
[[nodiscard]] auto server_name_host(std::string_view server_name) noexcept -> std::string_view;

// The event IDs of the rows that must go before `newcomer` fits in the limits; empty when it fits as it is, nullopt
// when it must be refused.
//
// While a limit is reached, the newest row of the registered domain that holds most of what is limited goes, provided
// that domain still holds more than the newcomer's would with it. Otherwise the same is asked of the hosts inside the
// newcomer's own domain, because servers of different owners can share one (all bare IP addresses do). The newest goes
// because a flood is newer than what it would push out.
//
// This server has answered for every row, and its sender will not send it again. So a domain's only row (of the room,
// for the limit of a room) never goes, and the newcomer is refused instead: its sender is told. What a domain for which
// `trusted` is true holds counts an eighth, and the one exception is for them: the only row of another domain gives way
// to theirs, or many domains of one row each could keep out the servers that are known to answer.
//
// Reads `rows` only; costs one pass for each row that goes.
[[nodiscard]] auto deferred_pdus_to_replace(
    std::vector<database::PersistentDeferredPdu> const& rows, database::PersistentDeferredPdu const& newcomer,
    std::function<bool(std::string_view domain)> const& trusted) -> std::optional<std::vector<std::string>>;

} // namespace merovingian::homeserver
