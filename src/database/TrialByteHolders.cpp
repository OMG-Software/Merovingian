// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/TrialByteHolders.hpp"

namespace merovingian::database
{

TrialByteHolders::TrialByteHolders(ByteHolders const& holders) noexcept
    : m_holders{&holders}
    , m_next{holders.ranking().rbegin()}
{
}

auto TrialByteHolders::bytes_of(std::string_view name) const -> std::uint64_t
{
    if (m_emptied.contains(name))
    {
        return 0U;
    }
    auto const changed = m_changed.bytes_of(name);
    return changed > 0U ? changed : m_holders->bytes_of(name);
}

auto TrialByteHolders::largest() -> std::optional<std::pair<std::string, std::uint64_t>>
{
    auto const end = m_holders->ranking().rend();
    while (m_next != end && (m_emptied.contains(m_next->second) || m_changed.bytes_of(m_next->second) > 0U))
    {
        ++m_next;
    }
    auto const& changed = m_changed.ranking();
    if (!changed.empty() && (m_next == end || *changed.rbegin() > *m_next))
    {
        return std::pair{changed.rbegin()->second, changed.rbegin()->first};
    }
    return m_next == end ? std::nullopt
                         : std::optional{
                               std::pair{m_next->second, m_next->first}
    };
}

auto TrialByteHolders::set(std::string_view name, std::uint64_t bytes) -> void
{
    m_changed.set(name, bytes);
    if (bytes == 0U)
    {
        m_emptied.emplace(name);
    }
    else if (auto const emptied = m_emptied.find(name); emptied != m_emptied.end())
    {
        m_emptied.erase(emptied);
    }
}

} // namespace merovingian::database
