// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PduRecoveryScope.hpp"

#include <utility>

namespace merovingian::homeserver
{
namespace
{

    // The innermost scope open on this thread. It points at an object on this thread's own stack, whose destructor
    // restores the enclosing one, so it never outlives what it names.
    thread_local PduRecoveryScope* innermost_scope{nullptr};

} // namespace

PduRecoveryScope::PduRecoveryScope(Work work, std::chrono::steady_clock::time_point deadline) noexcept
    : m_work{work}
    , m_deadline{deadline}
    , m_enclosing{std::exchange(innermost_scope, this)}
{
}

PduRecoveryScope::PduRecoveryScope(std::optional<PduRecoveryPermit> reserved,
                                   std::chrono::steady_clock::time_point deadline) noexcept
    : m_work{Work::retry_job}
    , m_deadline{deadline}
    , m_reserved{std::move(reserved)}
    , m_enclosing{std::exchange(innermost_scope, this)}
{
}

PduRecoveryScope::~PduRecoveryScope() noexcept
{
    innermost_scope = m_enclosing;
}

auto PduRecoveryScope::current_deadline() noexcept -> std::optional<std::chrono::steady_clock::time_point>
{
    if (innermost_scope == nullptr)
    {
        return std::nullopt;
    }
    return innermost_scope->m_deadline;
}

auto PduRecoveryScope::in_retry_job() noexcept -> bool
{
    return innermost_scope != nullptr && innermost_scope->m_work == Work::retry_job;
}

auto PduRecoveryScope::take_reserved() noexcept -> std::optional<PduRecoveryPermit>
{
    if (innermost_scope == nullptr)
    {
        return std::nullopt;
    }
    auto taken = std::move(innermost_scope->m_reserved);
    innermost_scope->m_reserved.reset();
    return taken;
}

} // namespace merovingian::homeserver
