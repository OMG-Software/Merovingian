// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/DispatchMembership.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace merovingian::federation
{

// The body bytes one slot of the queue pays for (ADR-0947). The queue's bounds are in slots, so with the default 4096
// slots it holds at most 128 MiB, one destination 8 MiB, and 4096 bodies of 1 MiB can no longer be queued. An event is
// at most 64 KiB and usually below 2, so a transaction normally takes one slot and at most three.
inline constexpr auto dispatch_slot_body_bytes = std::size_t{32U * 1024U};

// A transaction in the dispatch queue with all the queue needs to know of it, so that its body is read once, before it
// comes under the worker's mutex, and never again (ADR-0945).
struct DispatchQueueEntry final
{
    OutboundTransaction transaction{};
    // When it was admitted: its `origin_server_ts` as a number, or nullopt if that is not one.
    std::optional<std::uint64_t> admitted_at{};
    // Whether it is a `PUT /send/{txnId}`. Everything else in the queue is an invite.
    bool send{false};
    // Whether it is a `/send` of typing, receipts, presence or device lists only. A later one makes good for one that
    // is lost, which is not so for an event or a to-device message, so these leave a part of the queue to those
    // (ADR-0963).
    bool replaceable{false};
    // What it takes of the queue: one for each started `dispatch_slot_body_bytes` of its body.
    std::size_t slots{1U};
    // Of an invite, the membership it asks for, if its body names one. Of a `/send`, those that it ends.
    std::vector<DispatchMembership> memberships{};
};

// Reads the transaction's body, which can be large: call without the worker's mutex. A batch carries one event to many
// servers, and its sender may hold `runtime.mutex`, so `previous`, the entry made before this one, saves the reading of
// a `/send` body that is equal to its own (ADR-0945).
[[nodiscard]] auto make_dispatch_queue_entry(OutboundTransaction transaction,
                                             DispatchQueueEntry const* previous = nullptr) -> DispatchQueueEntry;

// The admission stamp written in `origin_server_ts`.
[[nodiscard]] auto admission_stamp(OutboundTransaction const& transaction) noexcept -> std::optional<std::uint64_t>;

} // namespace merovingian::federation
