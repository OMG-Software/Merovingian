// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/PeriodicJob.hpp"
#include "merovingian/homeserver/StopFlag.hpp"

#include <chrono>
#include <deque>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// Runs retry_deferred_pdus on its own threads, one for each recovery the job may
// have running (max_pdu_retry_recoveries), so that a silent server holds up only
// its own PDUs, and keeps the runtime's wake hook pointing at them. Beside them
// run the threads that ask the key servers a recovery could not wait for
// (look_up_waiting_keys): threads of their own, because a lookup can take as
// long as security.federation.remote_timeout. The threads start only in start(), after process hardening (ADR-0082).
// stop() (and the destructor) clear the hooks before stopping the threads, so no request thread can wake a job that no
// longer exists; call it before the runtime is torn down.
class DeferredPduRetryJob final
{
public:
    explicit DeferredPduRetryJob(HomeserverRuntime& runtime);
    ~DeferredPduRetryJob();

    DeferredPduRetryJob(DeferredPduRetryJob const&) = delete;
    DeferredPduRetryJob(DeferredPduRetryJob&&) = delete;
    auto operator=(DeferredPduRetryJob const&) -> DeferredPduRetryJob& = delete;
    auto operator=(DeferredPduRetryJob&&) -> DeferredPduRetryJob& = delete;

    // Installs the wake hooks and starts the threads. False if one could
    // not be started (the hooks are then left unset).
    [[nodiscard]] auto start() -> bool;
    // One run of a retry thread, and how long it sleeps after it: never longer than the first back-off. Nothing wakes
    // the threads for a PDU whose recovery ran and failed, and its next try is what finds a key that was looked up
    // meanwhile (ADR-0894).
    [[nodiscard]] static auto run_once(HomeserverRuntime& runtime, StopFlag const& stop) -> std::chrono::milliseconds;
    // Clears the wake hooks, then stops and joins the threads. Idempotent.
    auto stop() noexcept -> void;

private:
    HomeserverRuntime& runtime_;
    StopFlag stop_{};
    // Deques, because a PeriodicJob cannot be moved.
    std::deque<PeriodicJob> jobs_{};
    std::deque<PeriodicJob> key_jobs_{};
};

} // namespace merovingian::homeserver
