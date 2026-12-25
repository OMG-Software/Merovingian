// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/events/AuthChainEvents.hpp"
#include "merovingian/events/AuthChainFact.hpp"
#include "merovingian/events/StateKey.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::events
{

// The ID of the state event held for a key, or nullopt.
using HeldStateFn = std::function<std::optional<std::string>(StateKey const& key)>;

// The auth events a stored event names; none when it is not stored.
using AuthEventIdsFn = std::function<std::span<std::string const>(std::string_view event_id)>;

// Whether an event for `key` names the event it replaces among its auth_events ("Auth events selection"): memberships
// and power levels. Only for these can one tell from the events which of two is newer. Depth and time are their
// senders' to write, so for every other key nothing in an event tells it (ADR-0918).
[[nodiscard]] auto names_what_it_replaces(StateKey const& key) -> bool;

// The memberships and power levels in the auth chain of an event naming `auth_event_ids` that are newer than what
// `held` has for their key and that the auth rules allow on `held` with the facts before them, in the order they apply.
//
// An auth chain is linked by hashes, so it cannot be made up. An event is newer than the held one when an unbroken line
// of events for its key leads down to that one, and never because it claims a greater depth or time. Where nothing is
// held, any allowed event of the chain is a fact. No other key is ever taken from the chain. A rejected event is no
// fact, and the walk does not go below an event that is held or that `events` does not have.
//
// The walk starts at the event being judged. Past the limits of `events` the rest of the chain is left out, which
// leaves the facts a sender could have reached by not naming it: a line that is cut leads nowhere.
[[nodiscard]] auto newer_facts_of_auth_chain(std::vector<std::string> const& auth_event_ids, HeldStateFn const& held,
                                             AuthChainEvents& events, rooms::RoomVersionPolicy const& policy)
    -> std::vector<AuthChainFact>;

// Whether `ancestor` is among `auth_event_ids`, the auth events of one event, or in their auth chains. nullopt when it
// was not found and there are more events than are looked at. `named_by` gives the auth events of each.
[[nodiscard]] auto auth_chain_has(std::span<std::string const> auth_event_ids, std::string_view ancestor,
                                  AuthEventIdsFn const& named_by) -> std::optional<bool>;

} // namespace merovingian::events
