// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/homeserver/ClientOutboundProxy.hpp"

#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/OutboundDeadline.hpp"
#include "merovingian/homeserver/RuntimeLockRelease.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <thread>
#include <utility>

namespace merovingian::homeserver
{

auto admit_client_outbound_proxy(HomeserverRuntime& runtime, std::string client_key)
    -> std::optional<http::InFlightBudget::Slot>
{
    auto const& policy = runtime.client_outbound_proxy_policy;
    return runtime.client_outbound_budget->try_acquire(std::move(client_key), policy.global_cap, policy.per_client_cap);
}

auto admit_membership_exchange(HomeserverRuntime& runtime, std::string client_key, std::string user_id)
    -> std::optional<OutboundSlotShare>
{
    auto address_slot = admit_client_outbound_proxy(runtime, std::move(client_key));
    if (!address_slot.has_value())
    {
        return std::nullopt;
    }
    // Counted in full by the address budget already, so this one has no global limit of its own.
    auto constexpr no_global_cap = std::numeric_limits<std::uint32_t>::max();
    auto account_slot = runtime.membership_exchange_budget->try_acquire(
        std::move(user_id), no_global_cap, runtime.client_outbound_proxy_policy.per_client_cap);
    if (!account_slot.has_value())
    {
        return std::nullopt;
    }
    return OutboundSlotShare{std::move(*address_slot), std::move(*account_slot)};
}

auto admit_leave_exchange(HomeserverRuntime& runtime, std::string client_key, std::string user_id)
    -> std::optional<OutboundSlotShare>
{
    if (auto ordinary = admit_membership_exchange(runtime, std::move(client_key), user_id); ordinary.has_value())
    {
        return ordinary;
    }
    auto reserved = runtime.leave_reserve_budget->try_acquire(
        std::move(user_id), runtime.client_outbound_proxy_policy.leave_reserve_global_cap, 1U);
    return reserved.has_value() ? std::optional{OutboundSlotShare{std::move(*reserved)}} : std::nullopt;
}

namespace
{

    // How often a waiting request looks for a free client-outbound slot (ADR-0306).
    constexpr auto client_outbound_slot_poll_interval = std::chrono::milliseconds{25};

} // namespace

auto admit_client_outbound_proxy_waiting(HomeserverRuntime& runtime, std::string const& client_key,
                                         RuntimeLock& guard, OutboundDeadline const& deadline)
    -> std::optional<http::InFlightBudget::Slot>
{
    if (auto slot = admit_client_outbound_proxy(runtime, client_key); slot.has_value())
    {
        return slot;
    }
    // A waiting request holds its thread, so it waits only from a place reserved under the same global cap as
    // the calls in flight (ADR-0310): with that population full, it is refused at once like any other. What it
    // waits for is its own client's slot.
    auto const& policy = runtime.client_outbound_proxy_policy;
    auto waiter = runtime.client_outbound_budget->try_reserve_wait(policy.global_cap);
    if (!waiter.has_value())
    {
        return std::nullopt;
    }
    while (true)
    {
        if (auto slot = runtime.client_outbound_budget->try_acquire_waiting(*waiter, client_key, policy.per_client_cap);
            slot.has_value())
        {
            return slot;
        }
        if (deadline.expired())
        {
            return std::nullopt;
        }
        auto const released = RuntimeLockRelease{guard};
        std::this_thread::sleep_for(client_outbound_slot_poll_interval);
    }
}

auto effective_client_outbound_deadline(HomeserverRuntime const& runtime, std::uint32_t requested_seconds)
    -> std::uint32_t
{
    // 0 means "not configured" for remote_timeout_seconds (see
    // perform_sync_outbound_call), so it never lowers the deadline.
    auto const configured = runtime.federation.config.remote_timeout_seconds;
    return configured > 0U ? std::min(requested_seconds, configured) : requested_seconds;
}

} // namespace merovingian::homeserver
