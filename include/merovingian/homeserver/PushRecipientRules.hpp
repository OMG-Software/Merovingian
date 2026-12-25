// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/PushRuleset.hpp"

#include <string>
#include <unordered_set>

namespace merovingian::homeserver
{

// What a user stored that decides whether an event notifies them, parsed.
struct PushRecipientRules final
{
    // The server defaults with the user's `m.push_rules` applied (load_push_ruleset).
    push::PushRuleset ruleset{};
    // Their `m.ignored_user_list` (trust_safety::resolve_ignored_users).
    std::unordered_set<std::string> ignored_users{};
};

} // namespace merovingian::homeserver
