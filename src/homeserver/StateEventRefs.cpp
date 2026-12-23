// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/StateEventRefs.hpp"

#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/RedactionView.hpp"

#include <string>
#include <utility>

namespace merovingian::homeserver
{

auto StateEventRefs::add(database::PersistentStore const& store, database::PersistentEvent const& event,
                         std::string_view event_type, std::string_view state_key) -> void
{
    auto const* const transition =
        database::find_state_transition(store, event.room_id, event_type, state_key, event.event_id);
    m_refs.push_back({store.events.position_of(store.events.find(event.event_id)),
                      transition == nullptr ? std::string{} : transition->previous_event_id});
    // The client form adds the event's ID, that of the event it replaces, and for some events the room's.
    m_text_bytes += event.json.size() + canonicaljson::json_string_bytes(event.event_id) +
                    canonicaljson::json_string_bytes(event.room_id) +
                    canonicaljson::json_string_bytes(m_refs.back().replaces_state);
    if (auto const* const redaction = database::applied_redaction_event(store, event.event_id); redaction != nullptr)
    {
        m_text_bytes += redaction->json.size() + canonicaljson::json_string_bytes(redaction->event_id);
    }
    m_removals = store.events.removals();
}

auto StateEventRefs::refs() const noexcept -> std::span<StateEventRef const>
{
    return m_refs;
}

auto StateEventRefs::empty() const noexcept -> bool
{
    return m_refs.empty();
}

auto StateEventRefs::text_bytes() const noexcept -> std::uint64_t
{
    return m_text_bytes;
}

auto StateEventRefs::removals() const noexcept -> std::uint64_t
{
    return m_removals;
}

} // namespace merovingian::homeserver
