// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/events/AuthChainEvents.hpp"

#include <utility>

namespace merovingian::events
{

AuthChainEvents::AuthChainEvents(EventLookupFn lookup, JsonSizeFn json_size, PowerLevelEncoding encoding)
    : m_lookup{std::move(lookup)}
    , m_json_size{std::move(json_size)}
    , m_encoding{encoding}
{
}

auto AuthChainEvents::find(std::string const& event_id) -> StateEventReference const*
{
    auto read = m_events.find(event_id);
    if (read == m_events.end())
    {
        auto const size = m_json_size(event_id);
        if (m_events.size() == max_events || size > max_json_bytes - m_json_bytes)
        {
            return nullptr;
        }
        m_json_bytes += size;
        read = m_events.emplace(event_id, m_lookup(event_id)).first;
    }
    return read->second.has_value() ? &*read->second : nullptr;
}

auto AuthChainEvents::index(std::string const& event_id) -> IndexedAuthEvent const*
{
    auto const* event = find(event_id);
    return event == nullptr ? nullptr : &m_indexes.try_emplace(event_id, event->event_json, m_encoding).first->second;
}

} // namespace merovingian::events
