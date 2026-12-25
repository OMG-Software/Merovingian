// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/homeserver/StateEventRef.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace merovingian::database
{
struct PersistentStore;
}

namespace merovingian::homeserver
{

// The state events an answer will carry, chosen in one hold of `runtime.mutex` and written without it (ADR-0936). It
// names the events and copies none of their text, so choosing the 50,000 members of a large room costs megabytes for
// the list and nothing for the events.
class StateEventRefs final
{
public:
    // Adds `event`, a row of `store.events` that is the value of (`event_type`, `state_key`). Every event of one list
    // is added in the same hold of the lock.
    auto add(database::PersistentStore const& store, database::PersistentEvent const& event,
             std::string_view event_type, std::string_view state_key) -> void;

    [[nodiscard]] auto refs() const noexcept -> std::span<StateEventRef const>;
    [[nodiscard]] auto empty() const noexcept -> bool;

    // The stored JSON that is read to write the events, their own and that of the redactions they carry, and the IDs
    // that are added to it, as the answer writes them (canonicaljson::json_string_bytes).
    [[nodiscard]] auto text_bytes() const noexcept -> std::uint64_t;

    // database::EventTable::removals() when the events were chosen. A row removed since would shift the positions.
    [[nodiscard]] auto removals() const noexcept -> std::uint64_t;

private:
    std::vector<StateEventRef> m_refs{};
    std::uint64_t m_text_bytes{0U};
    std::uint64_t m_removals{0U};
};

} // namespace merovingian::homeserver
