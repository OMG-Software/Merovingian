// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/ByteHolders.hpp"

namespace merovingian::database
{

auto ByteHolders::bytes_of(std::string_view name) const -> std::uint64_t
{
    auto const found = m_bytes.find(name);
    return found == m_bytes.end() ? std::uint64_t{0U} : found->second;
}

auto ByteHolders::ranking() const noexcept -> Ranking const&
{
    return m_ranking;
}

auto ByteHolders::set(std::string_view name, std::uint64_t bytes) -> void
{
    if (auto const found = m_bytes.find(name); found != m_bytes.end())
    {
        m_ranking.erase({found->second, found->first});
        m_bytes.erase(found);
    }
    if (bytes > 0U)
    {
        m_ranking.emplace(bytes, std::string{name});
        m_bytes.emplace(std::string{name}, bytes);
    }
}

auto ByteHolders::clear() -> void
{
    m_bytes.clear();
    m_ranking.clear();
}

} // namespace merovingian::database
