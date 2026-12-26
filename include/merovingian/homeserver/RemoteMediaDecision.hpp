// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentPolicyRule.hpp"
#include "merovingian/database/PersistentStore.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

// ADR-0974: an administrator's decision on a remote file is a policy rule of the scope `remote_media`, for the
// canonical name of its server and its media ID. It is stored apart from the cached copy, whose lifetime says nothing
// about it. Everything here runs with HomeserverRuntime::mutex held.

inline constexpr auto remote_media_rule_scope = std::string_view{"remote_media"};
inline constexpr auto remote_media_quarantine_action = std::string_view{"quarantine"};
inline constexpr auto remote_media_removal_action = std::string_view{"deny"};

// The one name of a server, for all spellings that this server contacts the same host and port for (ADR-0115,
// ADR-0982): lower case, no dot at the end, the port as a number and left out when it is 8448, and an IP address in its
// usual form. A name that the Matrix grammar does not allow is kept; no such server is contacted.
[[nodiscard]] auto canonical_media_server_name(std::string_view server_name) -> std::string;

// The decision on a remote file under any spelling of its server name, or nullptr.
[[nodiscard]] auto find_remote_media_decision(database::PersistentStore const& store, std::string_view server_name,
                                              std::string_view media_id) -> database::PersistentPolicyRule const*;

// The rule for the remote file that the stored record `local_media_id` is a copy of; nullopt for a local upload.
[[nodiscard]] auto remote_media_rule_for_copy(database::PersistentStore const& store, std::string_view local_media_id,
                                              std::string_view action, std::string_view reason)
    -> std::optional<database::PersistentPolicyRule>;

// Writes the rules for decisions that a version before ADR-0974 stored only with the copy. A removed copy is always an
// administrator's decision; a held one is if an administrator quarantined it. A decision whose rule an administrator
// deleted is over. Before that, stored rules get the canonical server name that lookups ask for (ADR-0982). False when
// a rule cannot be written.
[[nodiscard]] auto keep_earlier_remote_media_decisions(database::PersistentStore& store) -> bool;

} // namespace merovingian::homeserver
