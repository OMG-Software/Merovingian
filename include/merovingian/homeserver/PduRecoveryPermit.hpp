// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/RecoveryKeyScope.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace merovingian::homeserver
{

// The most recoveries of missing PDU history the server runs at once for inbound requests (ADR-0894). Each holds a
// relay thread of the worker, a handler thread of main and the request thread of the /send for up to
// backfill.timeout, and a parsed answer of up to backfill.response_max_bytes. Eight is a quarter of the default 32
// threads of each pool, so three quarters keep serving requests that have no gap, whatever the sending servers do.
inline constexpr std::uint32_t max_pdu_recoveries{8U};
// The retry job's places, apart from those, so that it proceeds while they are taken: one for each of its threads.
// With fewer than two for servers not known to answer, one silent server would hold up all the others' retries.
inline constexpr std::uint32_t max_pdu_retry_recoveries{4U};

// The recoveries allowed at once with `relay_threads` (federation.worker.relay_threads) threads in each pool: never
// more than a quarter of them, never more than max_pdu_recoveries, and at least one.
[[nodiscard]] constexpr auto pdu_recovery_cap(std::uint32_t relay_threads) noexcept -> std::uint32_t
{
    return std::clamp(relay_threads / 4U, std::uint32_t{1U}, max_pdu_recoveries);
}

// Leave to fetch the missing history of one PDU. It holds a place for the origin in the process's
// PduRecoveryLedger until it is destroyed, and then tells the ledger how the recovery ended: keep it until the recovery
// has ended, and no longer.
//
// From try_acquire on it also bounds the key lookups of the calling thread (federation::RecoveryKeyScope), so it must
// be destroyed on that thread. What they waited for any other server is not held against the origin, and what they
// waited outside its domain is not the time of its account.
class PduRecoveryPermit final
{
public:
    // Never waits: nullopt when the ledger has no place for the origin, or when the request that carried the
    // PDU has used up its time (PduRecoveryScope). The caller then keeps the PDU for the retry job, whose own call
    // gets the place it reserved. `timeout` is backfill.timeout, the most one recovery may take. Thread-safe.
    [[nodiscard]] static auto try_acquire(std::string const& origin, std::uint32_t relay_threads,
                                          std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>;
    // For the retry job, before it retries a PDU from `origin`: a place for the recovery the retry may need. The time
    // runs from try_acquire. If that never comes, the place is given back and nothing is held against the origin.
    [[nodiscard]] static auto reserve_for_retry(std::string const& origin,
                                                std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>;

    PduRecoveryPermit(PduRecoveryPermit&& other) noexcept;
    ~PduRecoveryPermit() noexcept;
    PduRecoveryPermit(PduRecoveryPermit const&) = delete;
    auto operator=(PduRecoveryPermit const&) -> PduRecoveryPermit& = delete;
    auto operator=(PduRecoveryPermit&&) -> PduRecoveryPermit& = delete;

    // When the recovery must stop: the time the origin was given, or the end of its request's time when that is
    // sooner.
    [[nodiscard]] auto deadline() const noexcept -> std::chrono::steady_clock::time_point;

private:
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] static auto from_ledger(std::string const& origin, PduRecoveryLedger::Work work, std::uint32_t places,
                                          std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>;
    PduRecoveryPermit(std::string origin, PduRecoveryLedger::Work work, std::chrono::milliseconds allotted) noexcept;
    auto start(Clock::time_point now, std::optional<Clock::time_point> request_deadline) -> void;

    std::string m_origin;
    PduRecoveryLedger::Work m_work;
    std::chrono::milliseconds m_allotted;
    std::optional<Clock::time_point> m_started{};
    Clock::time_point m_deadline{};
    // On the heap because the calling thread points at it and a permit can be moved.
    std::unique_ptr<federation::RecoveryKeyScope> m_key_lookups{};
    bool m_held{true};
};

} // namespace merovingian::homeserver
