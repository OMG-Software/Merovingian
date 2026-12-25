// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/RecoveryKeyServers.hpp"

#include "merovingian/federation/DestinationDomain.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <tuple>

namespace merovingian::federation
{
namespace
{

    using std::chrono::milliseconds;

    [[nodiscard]] auto pause_after(std::uint32_t failures_before) noexcept -> milliseconds
    {
        auto pause = milliseconds{RecoveryKeyServers::first_pause};
        for (auto count = std::uint32_t{0U}; count < failures_before && pause < RecoveryKeyServers::longest_pause;
             ++count)
        {
            pause *= 2;
        }
        return std::min(pause, milliseconds{RecoveryKeyServers::longest_pause});
    }

} // namespace

auto RecoveryKeyServers::process() -> RecoveryKeyServers&
{
    static auto servers = RecoveryKeyServers{};
    return servers;
}

auto RecoveryKeyServers::domain_of(std::string_view server_name) -> std::string
{
    // destination_domain writes a network as "<address>/<bits>", and no server name contains a slash.
    auto domain = destination_domain(server_name);
    return domain.contains('/') ? std::string{"ip"} : domain;
}

auto RecoveryKeyServers::name_of(std::string_view server_name) -> std::string
{
    auto name = std::string{server_name};
    std::ranges::transform(name, name.begin(), [](char character) {
        return character >= 'A' && character <= 'Z' ? static_cast<char>(character - 'A' + 'a') : character;
    });
    return name;
}

auto RecoveryKeyServers::Used::at(Clock::time_point now) const noexcept -> milliseconds
{
    auto const drained = std::chrono::duration_cast<milliseconds>(now - changed) / used_drain;
    return std::max(milliseconds{0}, time - drained);
}

auto RecoveryKeyServers::Used::add(milliseconds more, milliseconds most, Clock::time_point now) noexcept -> void
{
    time = std::min(at(now) + more, most + longest_wait);
    changed = now;
}

auto RecoveryKeyServers::find(std::string_view server_name) -> Name*
{
    auto const domain = m_domains.find(domain_of(server_name));
    if (domain == m_domains.end())
    {
        return nullptr;
    }
    auto const name = domain->second.names.find(name_of(server_name));
    return name == domain->second.names.end() ? nullptr : &name->second;
}

auto RecoveryKeyServers::domain_record(std::string_view server_name, Clock::time_point now) -> Domain&
{
    auto const domain = domain_of(server_name);
    if (auto const found = m_domains.find(domain); found != m_domains.end())
    {
        return found->second;
    }
    if (m_domains.size() >= max_domains)
    {
        // One without a paused name before one with, then the one that caused the least waiting: names that are
        // answered at once cost nothing and must not push out a server that is known to be silent.
        auto const least = std::ranges::min_element(m_domains, {}, [now](auto const& entry) {
            auto const& record = entry.second;
            return std::tuple{std::ranges::any_of(record.names,
                                                  [now](auto const& name) {
                                                      return now < name.second.paused_until;
                                                  }),
                              record.without_key.at(now) + record.with_key.at(now), record.changed};
        });
        m_names -= least->second.names.size();
        m_domains.erase(least);
    }
    return m_domains.emplace(domain, Domain{.changed = now}).first->second;
}

auto RecoveryKeyServers::name_record(Domain& domain, std::string_view server_name, Clock::time_point now) -> Name&
{
    auto const name = name_of(server_name);
    domain.changed = now;
    if (auto const found = domain.names.find(name); found != domain.names.end())
    {
        found->second.changed = now;
        return found->second;
    }
    if (m_names >= max_names)
    {
        // From the domain that has most, because names are free: a flood of them pushes out its own. A name with a key
        // goes last.
        auto& names = std::ranges::max_element(m_domains, {}, [](auto const& entry) {
                          return entry.second.names.size();
                      })->second.names;
        names.erase(std::ranges::min_element(names, {}, [now](auto const& entry) {
            return std::tuple{entry.second.has_key, now < entry.second.paused_until, entry.second.changed};
        }));
        --m_names;
    }
    ++m_names;
    return domain.names.emplace(name, Name{.changed = now}).first->second;
}

auto RecoveryKeyServers::pause(Name& name, Clock::time_point now) noexcept -> void
{
    // Recoveries that met the silent server at the same time are one failure: only the first of them finds no pause.
    if (now >= name.paused_until)
    {
        name.paused_until = now + pause_after(name.failures);
        ++name.failures;
    }
}

auto RecoveryKeyServers::try_begin(std::string_view server_name, Clock::time_point now) -> Decision
{
    auto const lock = std::lock_guard{m_mutex};
    auto* const name = find(server_name);
    if (name != nullptr && (name->asking || now < name->paused_until))
    {
        return Decision::paused;
    }
    if (auto const domain = m_domains.find(domain_of(server_name)); domain != m_domains.end())
    {
        auto const has_key = name != nullptr && name->has_key;
        if (has_key ? name->used.at(now) >= max_used || domain->second.with_key.at(now) >= max_used_with_key
                    : domain->second.without_key.at(now) >= max_used)
        {
            return Decision::used_up;
        }
    }
    if (name != nullptr)
    {
        name->asking = name->failures > 0U;
    }
    return Decision::ask;
}

auto RecoveryKeyServers::finish(std::string_view server_name, Outcome outcome, milliseconds took,
                                Clock::time_point now) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    auto& domain = domain_record(server_name, now);
    auto& name = name_record(domain, server_name, now);
    name.asking = false;
    if (name.has_key)
    {
        name.used.add(took, max_used, now);
        domain.with_key.add(took, max_used_with_key, now);
    }
    else
    {
        domain.without_key.add(took, max_used, now);
    }
    if (outcome == Outcome::answered)
    {
        name.failures = 0U;
        name.paused_until = Clock::time_point::min();
    }
    else if (outcome == Outcome::timed_out)
    {
        pause(name, now);
    }
}

auto RecoveryKeyServers::cancel(std::string_view server_name) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    if (auto* const name = find(server_name); name != nullptr)
    {
        name->asking = false;
    }
}

auto RecoveryKeyServers::answered(std::string_view server_name, Clock::time_point now) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    auto& name = name_record(domain_record(server_name, now), server_name, now);
    name.has_key = true;
    name.last_key = now;
    name.failures = 0U;
    name.paused_until = Clock::time_point::min();
}

auto RecoveryKeyServers::has_key(std::string_view server_name, Clock::time_point now) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    name_record(domain_record(server_name, now), server_name, now).has_key = true;
}

auto RecoveryKeyServers::gave_nothing(std::string_view server_name, Clock::time_point started,
                                      Clock::time_point now) -> void
{
    auto const lock = std::lock_guard{m_mutex};
    auto& name = name_record(domain_record(server_name, now), server_name, now);
    if (name.last_key < started)
    {
        pause(name, now);
    }
}

auto RecoveryKeyServers::domains() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_domains.size();
}

auto RecoveryKeyServers::names() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_names;
}

auto RecoveryKeyServers::forget() noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_domains.clear();
    m_names = 0U;
}

} // namespace merovingian::federation
