// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/WaitingKeyLookups.hpp"

#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/federation/RecoveryKeyServers.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string_view>

namespace merovingian::homeserver
{
namespace
{

    using federation::RecoveryKeyQueue;
    using Clock = RecoveryKeyQueue::Clock;

    // How long the threads sleep when nothing waits. A name that is queued wakes them.
    constexpr auto idle_delay = std::chrono::minutes{5};

    // Whom the lookups count for in the budget of key resolutions, which is otherwise shared by the address of the
    // request. No address is written like this.
    constexpr auto lookup_source = std::string_view{"<recovery key queue>"};

    [[nodiscard]] auto time_for(RecoveryKeyQueue::Patience patience,
                                std::uint32_t remote_timeout_seconds) -> std::chrono::seconds
    {
        // Once for .well-known and once for the key, as any other lookup has (ADR-0941).
        auto const thorough = std::max(std::chrono::seconds{remote_timeout_seconds} * 2, RecoveryKeyQueue::brief_time);
        return patience == RecoveryKeyQueue::Patience::thorough ? thorough : RecoveryKeyQueue::brief_time;
    }

    [[nodiscard]] auto look_up(HomeserverRuntime& runtime,
                               RecoveryKeyQueue::Item const& item) -> RecoveryKeyQueue::Result
    {
        auto const started = Clock::now();
        auto const scope = federation::RecoveryKeyScope{
            started + time_for(item.patience, runtime.federation.config.remote_timeout_seconds)};
        auto const resolution =
            federation::resolve_verification_key(runtime.federation, lookup_source, item.server_name, item.key_id);
        if (resolution.key.has_value())
        {
            // A retained PDU may have waited for just this key.
            auto const guard = RuntimeLock{runtime.mutex};
            if (runtime.deferred_pdu_retry_wake)
            {
                runtime.deferred_pdu_retry_wake();
            }
            return RecoveryKeyQueue::Result::finished;
        }
        if (resolution.locally_denied)
        {
            return RecoveryKeyQueue::Result::not_made;
        }
        federation::RecoveryKeyServers::process().gave_nothing(item.server_name, started, Clock::now());
        return scope.ran_out_of_time() ? RecoveryKeyQueue::Result::needs_longer : RecoveryKeyQueue::Result::finished;
    }

} // namespace

auto look_up_waiting_keys(HomeserverRuntime& runtime, StopFlag const& stop) -> std::chrono::milliseconds
{
    auto& queue = RecoveryKeyQueue::process();
    while (!stop.stop_requested())
    {
        auto const item = queue.take(Clock::now());
        if (!item.has_value())
        {
            break;
        }
        // Given back also when the lookup throws, or the name could never be queued again.
        auto result = RecoveryKeyQueue::Result::finished;
        try
        {
            result = look_up(runtime, *item);
        }
        catch (...)
        {
            queue.done(*item, result, Clock::now());
            throw;
        }
        queue.done(*item, result, Clock::now());
    }
    // One that could not be made, or a thorough one behind two others, needs no wake to be tried again.
    return queue.waiting() ? std::chrono::milliseconds{RecoveryKeyQueue::retry_delay}
                           : std::chrono::milliseconds{idle_delay};
}

} // namespace merovingian::homeserver
