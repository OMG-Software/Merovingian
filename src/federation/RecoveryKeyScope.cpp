// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/RecoveryKeyScope.hpp"

#include "merovingian/federation/RecoveryKeyQueue.hpp"

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::federation
{
namespace
{

    // The innermost scope open on this thread. It points at a scope whose destructor restores the enclosing one, so it
    // never outlives what it names.
    thread_local RecoveryKeyScope* innermost_scope{nullptr};

    // The time for the .well-known request of a lookup that has `time` in all. Rounded up: a moment has passed since
    // that time was set.
    [[nodiscard]] auto well_known_part(RecoveryKeyScope::Clock::duration time) noexcept -> std::chrono::seconds
    {
        constexpr auto least = std::chrono::seconds{2};
        return std::max(least, std::chrono::ceil<std::chrono::seconds>(time / 2));
    }

} // namespace

RecoveryKeyScope::RecoveryKeyScope(std::string_view origin, Clock::time_point deadline)
    : m_origin{RecoveryKeyServers::name_of(origin)}
    , m_deadline{deadline}
    , m_enclosing{std::exchange(innermost_scope, this)}
{
}

RecoveryKeyScope::RecoveryKeyScope(Clock::time_point deadline)
    : RecoveryKeyScope{std::string_view{}, deadline}
{
}

RecoveryKeyScope::~RecoveryKeyScope() noexcept
{
    innermost_scope = m_enclosing;
}

auto RecoveryKeyScope::waited_for_others() const noexcept -> std::chrono::milliseconds
{
    return m_for_others;
}

auto RecoveryKeyScope::waited_outside() const noexcept -> std::chrono::milliseconds
{
    return m_outside;
}

auto RecoveryKeyScope::ran_out_of_time() const noexcept -> bool
{
    return m_ran_out_of_time;
}

auto RecoveryKeyScope::made_for_recovery() noexcept -> bool
{
    return innermost_scope != nullptr && !innermost_scope->m_origin.empty();
}

auto RecoveryKeyScope::delivering_server() -> std::string
{
    return made_for_recovery() ? innermost_scope->m_origin : std::string{};
}

auto RecoveryKeyScope::delivering_domain() -> std::string
{
    return made_for_recovery() ? RecoveryKeyServers::domain_of(innermost_scope->m_origin) : std::string{};
}

auto RecoveryKeyScope::lookup_deadline() noexcept -> std::optional<Clock::time_point>
{
    return innermost_scope == nullptr ? std::nullopt : innermost_scope->m_lookup_deadline;
}

auto RecoveryKeyScope::well_known_wait() noexcept -> std::chrono::seconds
{
    return innermost_scope == nullptr ? std::chrono::seconds{0} : innermost_scope->m_well_known_wait;
}

auto RecoveryKeyScope::note_well_known_ran_out() noexcept -> void
{
    if (innermost_scope != nullptr)
    {
        innermost_scope->m_well_known_ran_out = true;
    }
}

RecoveryKeyScope::Lookup::Lookup(std::string_view server_name, std::string_view key_id)
    : m_scope{innermost_scope}
{
    if (m_scope == nullptr)
    {
        return;
    }
    m_server_name = server_name;
    m_key_id = key_id;
    m_started = Clock::now();
    m_deadline = m_scope->m_deadline;
    if (!m_scope->m_origin.empty())
    {
        m_deadline = std::min(m_started + RecoveryKeyServers::longest_wait, m_deadline);
        auto const decision = m_deadline <= m_started
                                  ? RecoveryKeyServers::Decision::paused
                                  : RecoveryKeyServers::process().try_begin(m_server_name, m_started);
        m_refused = decision != RecoveryKeyServers::Decision::ask;
        if (decision == RecoveryKeyServers::Decision::used_up)
        {
            RecoveryKeyQueue::process().push(server_name, key_id, m_scope->m_origin, m_started);
        }
    }
    m_open = !m_refused;
    if (m_open)
    {
        m_scope->m_lookup_deadline = m_deadline;
        m_scope->m_well_known_ran_out = false;
        m_scope->m_well_known_wait = well_known_part(m_deadline - m_started);
    }
}

RecoveryKeyScope::Lookup::~Lookup() noexcept
{
    if (m_open)
    {
        m_scope->m_lookup_deadline.reset();
        if (!m_scope->m_origin.empty())
        {
            RecoveryKeyServers::process().cancel(m_server_name);
        }
    }
}

auto RecoveryKeyScope::Lookup::refused() const noexcept -> bool
{
    return m_refused;
}

auto RecoveryKeyScope::Lookup::ended(bool found) -> bool
{
    if (!m_open)
    {
        return false;
    }
    m_open = false;
    m_scope->m_lookup_deadline.reset();
    auto const now = Clock::now();
    auto const time = m_deadline - m_started;
    auto const ran_out = !found && (m_scope->m_well_known_ran_out ||
                                    now >= m_started + std::min<Clock::duration>(m_scope->m_well_known_wait, time));
    m_scope->m_ran_out_of_time = m_scope->m_ran_out_of_time || ran_out;
    if (m_scope->m_origin.empty())
    {
        return ran_out;
    }
    auto const took = std::chrono::duration_cast<std::chrono::milliseconds>(now - m_started);
    using Outcome = RecoveryKeyServers::Outcome;
    auto const outcome = found || now < m_deadline                  ? Outcome::answered
                         : time >= RecoveryKeyServers::longest_wait ? Outcome::timed_out
                                                                    : Outcome::cut_short;
    RecoveryKeyServers::process().finish(m_server_name, outcome, took, now);
    if (ran_out)
    {
        RecoveryKeyQueue::process().push(m_server_name, m_key_id, m_scope->m_origin, now);
    }
    if (RecoveryKeyServers::name_of(m_server_name) != m_scope->m_origin)
    {
        m_scope->m_for_others += took;
    }
    if (RecoveryKeyServers::domain_of(m_server_name) != RecoveryKeyServers::domain_of(m_scope->m_origin))
    {
        m_scope->m_outside += took;
    }
    return ran_out;
}

} // namespace merovingian::federation
