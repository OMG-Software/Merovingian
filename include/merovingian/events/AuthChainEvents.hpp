// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/events/IndexedAuthEvent.hpp"
#include "merovingian/events/PowerLevelEncoding.hpp"
#include "merovingian/events/StateEventReference.hpp"
#include "merovingian/events/StateResolutionRequest.hpp"

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>

namespace merovingian::events
{

// The state events read to judge one event on its auth chain (ADR-0918): each read, parsed and indexed at most once, in
// one copy, and no more than `max_events` of them or `max_json_bytes` of their JSON in all. The chain's length and the
// size of its events are chosen by the servers that sent them, and the reading is done under the room's lock.
class AuthChainEvents final
{
public:
    static constexpr auto max_events = std::size_t{1000U};
    static constexpr auto max_json_bytes = std::size_t{1024U * 1024U};

    // The size of a stored event's JSON, 0 when it is not stored.
    using JsonSizeFn = std::function<std::size_t(std::string const& event_id)>;

    AuthChainEvents(EventLookupFn lookup, JsonSizeFn json_size, PowerLevelEncoding encoding);

    // nullptr when the event is not stored, is no state event, or would go past a limit. What is returned stays valid.
    [[nodiscard]] auto find(std::string const& event_id) -> StateEventReference const*;
    [[nodiscard]] auto index(std::string const& event_id) -> IndexedAuthEvent const*;

private:
    EventLookupFn m_lookup;
    JsonSizeFn m_json_size;
    PowerLevelEncoding m_encoding;
    std::size_t m_json_bytes{0U};
    std::unordered_map<std::string, std::optional<StateEventReference>> m_events{};
    std::unordered_map<std::string, IndexedAuthEvent> m_indexes{};
};

} // namespace merovingian::events
