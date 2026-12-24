// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PduRecoveryLedger.hpp"

#include "merovingian/federation/DestinationDomain.hpp"
#include "merovingian/homeserver/DeferredPduShares.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace merovingian::homeserver
{
namespace
{

    using std::chrono::milliseconds;

    // `first` doubled `times` times, at most `most`.
    [[nodiscard]] auto doubled(milliseconds first, std::uint32_t times, milliseconds most) noexcept -> milliseconds
    {
        auto value = first;
        for (auto count = std::uint32_t{0U}; count < times && value < most; ++count)
        {
            value *= 2;
        }
        return std::min(value, most);
    }

    // Whether a host is an IPv4 address: no registered name consists of digits and dots.
    [[nodiscard]] auto is_ipv4_address(std::string_view host) noexcept -> bool
    {
        return std::ranges::all_of(host, [](char character) {
            return character == '.' || (character >= '0' && character <= '9');
        });
    }

    // Whether an account, or the domain of a server name, stands for servers named by an IP address: an IPv4 address,
    // or what federation::destination_domain calls a network ("<address>/<bits>") or an unreadable address ("ip").
    [[nodiscard]] auto is_address(std::string_view account) noexcept -> bool
    {
        return account.starts_with('[') || account.contains('/') || account == "ip" || is_ipv4_address(account);
    }

    // What every address of an IPv4 network of federation::destination_domain ("203.0.113.0/24") starts with, its last
    // dot included. Empty for any other domain.
    [[nodiscard]] auto ipv4_network_prefix(std::string_view domain) noexcept -> std::string_view
    {
        constexpr auto network_end = std::string_view{"0/24"};
        return domain.ends_with(".0/24") ? domain.substr(0U, domain.size() - network_end.size()) : std::string_view{};
    }

    // The usual form of an IPv4 address, or nullopt for any other host. One address has many names, because a resolver
    // also takes fewer than four parts and other bases.
    [[nodiscard]] auto ipv4_address(std::string_view host) -> std::optional<std::string>
    {
        auto written = std::string{host};
        written.erase(written.find_last_not_of('.') + 1U);
        auto address = in_addr{};
        auto text = std::array<char, INET_ADDRSTRLEN>{};
        if (::inet_aton(written.c_str(), &address) == 0 ||
            ::inet_ntop(AF_INET, &address, text.data(), socklen_t{INET_ADDRSTRLEN}) == nullptr)
        {
            return std::nullopt;
        }
        return std::string{text.data()};
    }

} // namespace

auto PduRecoveryLedger::process() -> PduRecoveryLedger&
{
    static auto ledger = PduRecoveryLedger{};
    return ledger;
}

auto PduRecoveryLedger::account_of(std::string_view server_name) -> std::string
{
    auto domain = federation::destination_domain(server_name);
    return is_address(domain) ? ipv4_address(server_name_host(server_name)).value_or(domain) : domain;
}

auto PduRecoveryLedger::name_of(std::string_view server_name) -> std::string
{
    auto const host = server_name_host(server_name);
    if (auto address = ipv4_address(host); address.has_value())
    {
        return address->append(server_name.substr(host.size()));
    }
    auto name = std::string{server_name};
    std::ranges::transform(name, name.begin(), [](char character) {
        return character >= 'A' && character <= 'Z' ? static_cast<char>(character - 'A' + 'a') : character;
    });
    return name;
}

auto PduRecoveryLedger::left_of(milliseconds used, Account const& account,
                                Clock::time_point now) noexcept -> milliseconds
{
    auto const drained = std::chrono::duration_cast<milliseconds>(now - account.changed) / used_drain;
    return std::max(milliseconds{0}, used - drained);
}

auto PduRecoveryLedger::standing_at(Account const& account, Name const& name,
                                    Clock::time_point now) noexcept -> Standing
{
    auto const remembered = now - name.changed <= memory;
    if ((remembered && name.failures > 0U) || left_of(account.answering, account, now) > trusted_use)
    {
        return Standing::costly;
    }
    if (remembered && name.answered)
    {
        return Standing::trusted;
    }
    return left_of(account.silent, account, now) > milliseconds{0} ? Standing::costly : Standing::unknown;
}

auto PduRecoveryLedger::has_trusted(Account const& account, Clock::time_point now) noexcept -> bool
{
    return std::ranges::any_of(account.names, [&account, now](auto const& entry) {
        return standing_at(account, entry.second, now) == Standing::trusted;
    });
}

auto PduRecoveryLedger::places_for(Work work) noexcept -> Places&
{
    return work == Work::retry_job ? m_retries : m_requests;
}

auto PduRecoveryLedger::try_begin(std::string_view server_name, Work work, std::uint32_t places, milliseconds timeout,
                                  Clock::time_point now) -> std::optional<milliseconds>
{
    auto const account_name = account_of(server_name);
    auto const name = name_of(server_name);
    auto const lock = std::lock_guard{m_mutex};
    auto& taken = places_for(work);
    auto found = m_accounts.find(account_name);
    auto const address = is_address(account_name);
    if (taken.taken >= places || (address && m_address_busy) || (found != m_accounts.end() && found->second.busy))
    {
        return std::nullopt;
    }
    auto const fresh = Name{.changed = now};
    auto known = fresh;
    auto standing = Standing::unknown;
    if (found != m_accounts.end())
    {
        if (auto const record = found->second.names.find(name);
            record != found->second.names.end() && now - record->second.changed <= memory)
        {
            known = record->second;
        }
        standing = standing_at(found->second, known, now);
    }
    auto const trusted = standing == Standing::trusted;
    if (now < known.paused_until || (standing == Standing::costly && work == Work::inbound_request) ||
        (!trusted && taken.untrusted >= std::max(places / 2U, std::uint32_t{1U})))
    {
        return std::nullopt;
    }
    if (found == m_accounts.end())
    {
        make_room_for_account(now);
        found = m_accounts.emplace(account_name, Account{.changed = now, .is_address = address}).first;
    }
    auto& account = found->second;
    // From here on make_room_for_name() leaves the account alone.
    account.busy = true;
    if (!account.names.contains(name))
    {
        make_room_for_name();
        ++m_names;
    }
    known.busy = true;
    account.names.insert_or_assign(name, known);
    account.counted_untrusted = !trusted;
    m_address_busy = m_address_busy || address;
    ++taken.taken;
    taken.untrusted += trusted ? 0U : 1U;
    return known.answered ? timeout : doubled(short_time, known.failures, timeout);
}

auto PduRecoveryLedger::release(Account& account, Name& name, Work work) noexcept -> void
{
    auto& taken = places_for(work);
    --taken.taken;
    taken.untrusted -= account.counted_untrusted ? 1U : 0U;
    name.busy = false;
    account.busy = false;
    account.counted_untrusted = false;
    m_address_busy = m_address_busy && !account.is_address;
}

auto PduRecoveryLedger::finish(std::string_view server_name, Work work, Outcome outcome, milliseconds took,
                               Clock::time_point now) noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    auto const found = m_accounts.find(account_of(server_name));
    if (found == m_accounts.end())
    {
        return;
    }
    auto& account = found->second;
    auto const record = account.names.find(name_of(server_name));
    if (record == account.names.end())
    {
        return;
    }
    auto& name = record->second;
    release(account, name, work);
    account.answering = left_of(account.answering, account, now);
    account.silent = left_of(account.silent, account, now);
    // A name that answered before pays from what it was trusted with, or an account could let one after the other of
    // its known names hold a place for the whole time.
    auto& used = outcome == Outcome::out_of_time && !name.answered ? account.silent : account.answering;
    used = std::min(used + took, milliseconds{max_used});
    account.changed = now;
    account.last_ended = now;
    name.changed = now;
    name.last_ended = now;
    switch (outcome)
    {
    case Outcome::in_time:
        name.answered = true;
        name.failures = 0U;
        break;
    case Outcome::out_of_time:
        name.answered = false;
        name.paused_until = now + doubled(first_pause, name.failures, longest_pause);
        ++name.failures;
        break;
    case Outcome::cut_short:
        break;
    }
}

auto PduRecoveryLedger::cancel(std::string_view server_name, Work work) noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    if (auto const found = m_accounts.find(account_of(server_name)); found != m_accounts.end())
    {
        if (auto const name = found->second.names.find(name_of(server_name)); name != found->second.names.end())
        {
            release(found->second, name->second, work);
        }
    }
}

auto PduRecoveryLedger::view(std::string_view server_name, Clock::time_point now) const -> View
{
    auto const account_name = account_of(server_name);
    auto const name = name_of(server_name);
    auto const lock = std::lock_guard{m_mutex};
    auto const address_busy = m_address_busy && is_address(account_name);
    auto const found = m_accounts.find(account_name);
    if (found == m_accounts.end())
    {
        return {.busy = address_busy};
    }
    auto const& account = found->second;
    auto const record = account.names.find(name);
    auto const known = record == account.names.end() ? Name{.changed = now} : record->second;
    return {.standing = standing_at(account, known, now),
            .used = left_of(account.answering, account, now) + left_of(account.silent, account, now),
            .busy = account.busy || address_busy,
            .account_last_ended = account.last_ended,
            .answered = known.answered && now - known.changed <= memory,
            .failed = known.failures > 0U,
            .last_ended = known.last_ended,
            .paused_until = known.paused_until};
}

auto PduRecoveryLedger::has_trusted_name(std::string_view domain, Clock::time_point now) const -> bool
{
    auto const prefix = ipv4_network_prefix(domain);
    auto const lock = std::lock_guard{m_mutex};
    if (auto const found = m_accounts.find(domain); found != m_accounts.end() && has_trusted(found->second, now))
    {
        return true;
    }
    if (prefix.empty())
    {
        return false;
    }
    // Each IPv4 address is an account of its own. Those of one network stand together in the map, at most 256.
    for (auto entry = m_accounts.lower_bound(prefix); entry != m_accounts.end() && entry->first.starts_with(prefix);
         ++entry)
    {
        if (has_trusted(entry->second, now))
        {
            return true;
        }
    }
    return false;
}

auto PduRecoveryLedger::accounts() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_accounts.size();
}

auto PduRecoveryLedger::names() const -> std::size_t
{
    auto const lock = std::lock_guard{m_mutex};
    return m_names;
}

auto PduRecoveryLedger::forget() noexcept -> void
{
    auto const lock = std::lock_guard{m_mutex};
    m_names = 0U;
    for (auto entry = m_accounts.begin(); entry != m_accounts.end();)
    {
        if (!entry->second.busy)
        {
            entry = m_accounts.erase(entry);
            continue;
        }
        m_names += entry->second.names.size();
        ++entry;
    }
}

auto PduRecoveryLedger::make_room_for_account(Clock::time_point now) -> void
{
    if (m_accounts.size() < max_accounts)
    {
        return;
    }
    // The account that changed longest ago; a domain with a trusted name only when no other is left, so that names
    // nobody has heard of cannot push out the servers that are known to answer. Trusted addresses are too easy to come
    // by.
    auto const least = std::ranges::min_element(m_accounts, {}, [now](auto const& entry) {
        auto const& account = entry.second;
        return std::tuple{account.busy, !account.is_address && has_trusted(account, now), account.changed};
    });
    if (!least->second.busy)
    {
        m_names -= least->second.names.size();
        m_accounts.erase(least);
    }
}

auto PduRecoveryLedger::make_room_for_name() -> void
{
    if (m_names < max_names)
    {
        return;
    }
    // From the account that has most, because names are free: a flood of them pushes out its own. There are more names
    // than accounts, so that one has several, and at most one of them is busy.
    auto const most = std::ranges::max_element(m_accounts, {}, [](auto const& entry) {
        return entry.second.names.size();
    });
    auto& names = most->second.names;
    auto const least = std::ranges::min_element(names, {}, [](auto const& entry) {
        return std::tuple{entry.second.busy, entry.second.answered, entry.second.changed};
    });
    names.erase(least);
    --m_names;
}

} // namespace merovingian::homeserver
