// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/DeferredPduRetryJob.hpp"

#include "merovingian/federation/RecoveryKeyQueue.hpp"
#include "merovingian/homeserver/DeferredPduRetry.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/PduRecoveryPermit.hpp"
#include "merovingian/homeserver/WaitingKeyLookups.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace merovingian::homeserver
{

DeferredPduRetryJob::DeferredPduRetryJob(HomeserverRuntime& runtime)
    : runtime_{runtime}
{
    for (auto number = std::uint32_t{0U}; number < max_pdu_retry_recoveries; ++number)
    {
        jobs_.emplace_back("deferred-pdu-retry", [this](StopFlag const& /*stop*/) {
            return run_once(runtime_, stop_);
        });
    }
    for (auto number = std::size_t{0U}; number < federation::RecoveryKeyQueue::max_lookups; ++number)
    {
        key_jobs_.emplace_back("recovery-key-lookup", [this](StopFlag const& /*stop*/) {
            return look_up_waiting_keys(runtime_, stop_);
        });
    }
}

DeferredPduRetryJob::~DeferredPduRetryJob()
{
    stop();
}

auto DeferredPduRetryJob::run_once(HomeserverRuntime& runtime, StopFlag const& stop) -> std::chrono::milliseconds
{
    return std::min(retry_deferred_pdus(runtime, stop), std::chrono::milliseconds{deferred_pdu_initial_backoff});
}

auto DeferredPduRetryJob::start() -> bool
{
    {
        auto const guard = RuntimeLock{runtime_.mutex};
        runtime_.deferred_pdu_retry_wake = [this]() {
            for (auto& job : jobs_)
            {
                job.wake();
            }
        };
    }
    federation::RecoveryKeyQueue::process().set_wake([this]() {
        for (auto& job : key_jobs_)
        {
            job.wake();
        }
    });
    if (!std::ranges::all_of(jobs_, &PeriodicJob::start) || !std::ranges::all_of(key_jobs_, &PeriodicJob::start))
    {
        stop();
        return false;
    }
    return true;
}

auto DeferredPduRetryJob::stop() noexcept -> void
{
    {
        auto const guard = RuntimeLock{runtime_.mutex};
        runtime_.deferred_pdu_retry_wake = nullptr;
    }
    federation::RecoveryKeyQueue::process().set_wake(nullptr);
    // All of them first, so that none begins another retry while the others are joined.
    stop_.request_stop();
    for (auto* const jobs : {&jobs_, &key_jobs_})
    {
        for (auto& job : *jobs)
        {
            job.stop();
        }
    }
}

} // namespace merovingian::homeserver
