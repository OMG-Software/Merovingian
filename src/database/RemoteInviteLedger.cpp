// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RemoteInviteLedger.hpp"

#include "merovingian/core/DestinationDomain.hpp"

#include <algorithm>

namespace merovingian::database
{

auto RemoteInviteLedger::charge(std::string_view server, std::uint64_t bytes) -> void
{
    change(server, bytes, false);
}

auto RemoteInviteLedger::release(std::string_view server, std::uint64_t bytes) -> void
{
    change(server, bytes, true);
}

auto RemoteInviteLedger::clear() -> void
{
    m_total = 0U;
    m_domains.clear();
    m_servers.clear();
}

auto RemoteInviteLedger::total() const noexcept -> std::uint64_t
{
    return m_total;
}

auto RemoteInviteLedger::domains() const noexcept -> ByteHolders const&
{
    return m_domains;
}

auto RemoteInviteLedger::servers_of(std::string_view domain) const -> ByteHolders const&
{
    static auto const none = ByteHolders{};
    auto const found = m_servers.find(domain);
    return found == m_servers.end() ? none : found->second;
}

auto RemoteInviteLedger::change(std::string_view server, std::uint64_t bytes, bool release) -> void
{
    if (server.empty() || bytes == 0U)
    {
        return;
    }
    auto const domain = core::destination_domain(server);
    auto& servers = m_servers[domain];
    auto const held = servers.bytes_of(server);
    auto const moved = release ? std::min(held, bytes) : bytes;
    auto const of_domain = m_domains.bytes_of(domain);
    servers.set(server, release ? held - moved : held + moved);
    m_domains.set(domain, release ? of_domain - moved : of_domain + moved);
    m_total = release ? m_total - moved : m_total + moved;
    if (servers.ranking().empty())
    {
        m_servers.erase(domain);
    }
}

} // namespace merovingian::database
