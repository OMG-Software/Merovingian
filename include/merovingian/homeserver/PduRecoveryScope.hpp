// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/PduRecoveryLedger.hpp"
#include "merovingian/homeserver/PduRecoveryPermit.hpp"

#include <chrono>
#include <optional>

namespace merovingian::homeserver
{

// What the calling thread is ingesting PDUs for, while the scope lives (ADR-0894). Ingestion is reached through
// federation::PduSink, which carries one PDU and says nothing of the request it came in, so the request is named
// here: all PDUs of one inbound request share one deadline for fetching missing history, however many have a gap.
//
// Opened by handle_federation_http_request for a request this process answers, by the pdu_ingest relay handler with
// the time the worker has left for the same request, and by the retry job for each retained PDU. Scopes nest; the
// innermost counts. It must be opened and closed on one thread.
class PduRecoveryScope final
{
public:
    using Work = PduRecoveryLedger::Work;

    PduRecoveryScope(Work work, std::chrono::steady_clock::time_point deadline) noexcept;
    // The retry job's, with the place it reserved for the PDU; nullopt for a PDU that misses nothing.
    PduRecoveryScope(std::optional<PduRecoveryPermit> reserved,
                     std::chrono::steady_clock::time_point deadline) noexcept;
    ~PduRecoveryScope() noexcept;

    PduRecoveryScope(PduRecoveryScope const&) = delete;
    auto operator=(PduRecoveryScope const&) -> PduRecoveryScope& = delete;
    PduRecoveryScope(PduRecoveryScope&&) = delete;
    auto operator=(PduRecoveryScope&&) -> PduRecoveryScope& = delete;

    // When the calling thread's request must stop fetching missing history; nullopt outside any scope.
    [[nodiscard]] static auto current_deadline() noexcept -> std::optional<std::chrono::steady_clock::time_point>;
    // True while the calling thread is the retry job retrying a retained PDU.
    [[nodiscard]] static auto in_retry_job() noexcept -> bool;
    // The place the innermost scope was given, once.
    [[nodiscard]] static auto take_reserved() noexcept -> std::optional<PduRecoveryPermit>;

private:
    Work m_work;
    std::chrono::steady_clock::time_point m_deadline;
    std::optional<PduRecoveryPermit> m_reserved{};
    PduRecoveryScope* m_enclosing;
};

} // namespace merovingian::homeserver
