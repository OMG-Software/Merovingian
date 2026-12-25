// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/http/InFlightBudget.hpp"

#include <memory>
#include <optional>
#include <utility>

namespace merovingian::homeserver
{

// One holder's share of the slots of a request that calls another server for a client: the one of the client's address
// and the one of its account, or for a leave the one slot of the leave reserve (ADR-0927). Work a request starts can
// outlive the request, and the request goes on after that work has ended, so neither can own the slots alone. Each
// holds a share, a copy is another share, and the slots go back to their budgets when the last share is destroyed. The
// budgets must outlive them.
class OutboundSlotShare final
{
public:
    OutboundSlotShare(http::InFlightBudget::Slot address_slot, http::InFlightBudget::Slot account_slot)
        : m_slots{std::make_shared<Slots const>(std::move(address_slot), std::move(account_slot))}
    {
    }
    explicit OutboundSlotShare(http::InFlightBudget::Slot reserve_slot)
        : m_slots{std::make_shared<Slots const>(std::move(reserve_slot), std::nullopt)}
    {
    }

private:
    using Slots = std::pair<http::InFlightBudget::Slot, std::optional<http::InFlightBudget::Slot>>;
    // The request and its make_join race end in either order, so neither can own the slots alone. No cycle: a slot
    // refers to its budget and to nothing that holds a share.
    using SharedSlots = std::shared_ptr<Slots const>; // SHARED_PTR: reviewed — see above

    SharedSlots m_slots;
};

} // namespace merovingian::homeserver
