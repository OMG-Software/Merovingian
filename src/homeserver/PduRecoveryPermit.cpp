// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PduRecoveryPermit.hpp"

#include "merovingian/homeserver/PduRecoveryScope.hpp"

#include <algorithm>
#include <memory>
#include <utility>

namespace merovingian::homeserver
{

PduRecoveryPermit::PduRecoveryPermit(std::string origin, PduRecoveryLedger::Work work,
                                     std::chrono::milliseconds allotted) noexcept
    : m_origin{std::move(origin)}
    , m_work{work}
    , m_allotted{allotted}
{
}

PduRecoveryPermit::PduRecoveryPermit(PduRecoveryPermit&& other) noexcept
    : m_origin{std::move(other.m_origin)}
    , m_work{other.m_work}
    , m_allotted{other.m_allotted}
    , m_started{other.m_started}
    , m_deadline{other.m_deadline}
    , m_key_lookups{std::move(other.m_key_lookups)}
    , m_held{std::exchange(other.m_held, false)}
{
}

PduRecoveryPermit::~PduRecoveryPermit() noexcept
{
    if (!m_held)
    {
        return;
    }
    auto& ledger = PduRecoveryLedger::process();
    if (!m_started.has_value())
    {
        ledger.cancel(m_origin, m_work);
        return;
    }
    auto const now = Clock::now();
    // A fetch's timeout is a whole number of seconds, so one that ran into it ends up to a second before the deadline.
    auto const time = m_deadline - *m_started;
    auto const used_up = now >= m_deadline - std::min<Clock::duration>(std::chrono::seconds{1}, time / 2);
    // Only a recovery that left the origin less than half of its time excuses it. A request's time begins a moment
    // before its first recovery, so "any less" would excuse every one.
    auto const left = time - m_key_lookups->waited_for_others();
    auto const outcome = !used_up                ? PduRecoveryLedger::Outcome::in_time
                         : left < m_allotted / 2 ? PduRecoveryLedger::Outcome::cut_short
                                                 : PduRecoveryLedger::Outcome::out_of_time;
    auto const took =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - *m_started) - m_key_lookups->waited_outside();
    ledger.finish(m_origin, m_work, outcome, std::max(took, std::chrono::milliseconds{0}), now);
}

auto PduRecoveryPermit::start(Clock::time_point now, std::optional<Clock::time_point> request_deadline) -> void
{
    m_deadline = std::min(now + m_allotted, request_deadline.value_or(now + m_allotted));
    m_key_lookups = std::make_unique<federation::RecoveryKeyScope>(m_origin, m_deadline);
    m_started = now;
}

auto PduRecoveryPermit::from_ledger(std::string const& origin, PduRecoveryLedger::Work work, std::uint32_t places,
                                    std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>
{
    auto const allotted = PduRecoveryLedger::process().try_begin(origin, work, places, timeout, Clock::now());
    if (!allotted.has_value())
    {
        return std::nullopt;
    }
    return PduRecoveryPermit{origin, work, *allotted};
}

auto PduRecoveryPermit::try_acquire(std::string const& origin, std::uint32_t relay_threads,
                                    std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>
{
    auto const now = Clock::now();
    auto const request_deadline = PduRecoveryScope::current_deadline();
    if (request_deadline.has_value() && *request_deadline <= now)
    {
        return std::nullopt;
    }
    auto permit = PduRecoveryScope::in_retry_job() ? PduRecoveryScope::take_reserved()
                                                   : from_ledger(origin, PduRecoveryLedger::Work::inbound_request,
                                                                 pdu_recovery_cap(relay_threads), timeout);
    if (permit.has_value())
    {
        permit->start(now, request_deadline);
    }
    return permit;
}

auto PduRecoveryPermit::reserve_for_retry(std::string const& origin,
                                          std::chrono::milliseconds timeout) -> std::optional<PduRecoveryPermit>
{
    return from_ledger(origin, PduRecoveryLedger::Work::retry_job, max_pdu_retry_recoveries, timeout);
}

auto PduRecoveryPermit::deadline() const noexcept -> std::chrono::steady_clock::time_point
{
    return m_deadline;
}

} // namespace merovingian::homeserver
