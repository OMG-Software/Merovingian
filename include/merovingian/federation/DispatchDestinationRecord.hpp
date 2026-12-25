// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/DispatchMembership.hpp"
#include "merovingian/federation/FederationDestination.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>

namespace merovingian::federation
{

// All the dispatch worker knows about one destination: its retry state and what it holds of the queue.
//
// An invite is counted apart from the `/send` transactions (ADR-0945): it is one user's request, so its failures say
// nothing about the server, and invites must not use up the places of the server's transactions.
struct DispatchDestinationRecord final
{
    FederationDestination state{};
    // destination_domain() of its name.
    std::string domain{};
    // Slots of the transactions queued or in flight, by kind.
    std::size_t send_slots{0U};
    std::size_t invite_slots{0U};
    // Those of `send_slots` whose transactions are `replaceable` (ADR-0963).
    std::size_t replaceable_slots{0U};
    // Durable rows waiting for a place in the queue, by kind. They hold no slot.
    std::size_t parked_sends{0U};
    std::size_t parked_invites{0U};
    // The stamp of the oldest parked `/send`: later invites wait for it.
    std::optional<std::uint64_t> oldest_parked_send{};
    // The admission stamps and transaction IDs of the invites queued or parked, by what they ask for, so that a `/send`
    // that ends one finds it without a search (ADR-0945).
    std::multimap<DispatchMembership, std::pair<std::optional<std::uint64_t>, std::string>> waiting_invites{};
    // Delivers, but slowly (ADR-0720).
    bool slow{false};

    // Whether a transaction to this destination has ever succeeded.
    [[nodiscard]] auto answered() const noexcept -> bool
    {
        return state.last_success_ts > 0U;
    }

    [[nodiscard]] auto failing() const noexcept -> bool
    {
        return state.consecutive_failures > 0U;
    }

    // Whether the last attempt succeeded. Only a proven destination's transactions may use the half of the queue that
    // is kept from the others (ADR-0946).
    [[nodiscard]] auto proven() const noexcept -> bool
    {
        return answered() && !failing();
    }

    [[nodiscard]] auto held_slots() const noexcept -> std::size_t
    {
        return send_slots + invite_slots;
    }

    // The slots that count against the share of the destinations that are not proven. Invites always do.
    [[nodiscard]] auto limited_slots() const noexcept -> std::size_t
    {
        return proven() ? invite_slots : held_slots();
    }

    // Those of limited_slots() whose transactions are `replaceable`.
    [[nodiscard]] auto limited_replaceable_slots() const noexcept -> std::size_t
    {
        return proven() ? 0U : replaceable_slots;
    }

    // The slots that count against the slow destinations' share.
    [[nodiscard]] auto slow_slots() const noexcept -> std::size_t
    {
        return slow ? send_slots : 0U;
    }

    [[nodiscard]] auto has_work() const noexcept -> bool
    {
        return held_slots() + parked_sends + parked_invites > 0U;
    }
};

} // namespace merovingian::federation
