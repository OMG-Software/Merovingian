// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/homeserver/StoredClientEvent.hpp"

#include <cstddef>
#include <functional>
#include <optional>
#include <vector>

namespace merovingian::canonicaljson
{
class SerializedArrayWriter;
}

namespace merovingian::database
{
struct PersistentStore;
}

namespace merovingian::homeserver
{

struct HomeserverRuntime;
class StateEventRefs;

// Writes the state events of an answer (ADR-0936, security audit M-08). A reader holds `runtime.mutex` while it
// chooses the events (StateEventRefs) and never while their JSON is parsed, and one tree is in memory at a time.

// How much one hold of `runtime.mutex` copies: the size of a media chunk (ADR-0574), and as many events as keeps the
// look-ups of a hold short. An event larger than that is copied alone.
inline constexpr std::size_t state_event_batch_bytes = 256U * 1024U;
inline constexpr std::size_t state_event_batch_events = 512U;

// The next events of `refs`, from `first` on, as they are stored now. nullopt when a row was removed since they were
// chosen, for then no position can be trusted. The caller holds the lock of `store`.
[[nodiscard]] auto copy_state_event_batch(database::PersistentStore const& store, StateEventRefs const& refs,
                                          std::size_t first) -> std::optional<std::vector<StoredClientEvent>>;

// The client form of a stored event: what client_event_with_id makes. nullopt when the JSON is not an object.
[[nodiscard]] auto client_event_of(StoredClientEvent const& event) -> std::optional<canonicaljson::Value>;

// Whether an event, in its client form, goes into the answer. For what only its content tells.
using StateEventPredicate = std::function<bool(canonicaljson::Value const&)>;

// Appends the client form of every event of `refs` to `events`, or of those `wanted` accepts when it is given. An event
// redacted since then comes in its redacted form. One that cannot be read or written is left out and counted in the log
// (ADR-0913). False when the list no longer names what was chosen: the answer must then be an error.
//
// The caller has let `runtime.mutex` go (RuntimeLockRelease) and uses nothing of the runtime but this.
[[nodiscard]] auto append_state_events(HomeserverRuntime const& runtime, StateEventRefs const& refs,
                                       canonicaljson::SerializedArrayWriter& events,
                                       StateEventPredicate const& wanted = {}) -> bool;

} // namespace merovingian::homeserver
