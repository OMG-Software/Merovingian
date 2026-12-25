// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "merovingian/database/ReceiptOrderIndex.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace merovingian::database
{

auto ReceiptOrderIndex::in_step(std::size_t row_count, std::string_view local_server_name) const noexcept -> bool
{
    return m_indexed_rows == row_count && m_indexed_server == local_server_name;
}

auto ReceiptOrderIndex::clear() -> void
{
    m_remote.clear();
    m_threaded.clear();
    m_indexed_rows = 0U;
}

auto ReceiptOrderIndex::built_for(std::size_t row_count, std::string_view local_server_name) -> void
{
    m_indexed_rows = row_count;
    m_indexed_server = local_server_name;
}

auto ReceiptOrderIndex::add(Row const& row, std::size_t position) -> void
{
    if (row.remote)
    {
        m_remote.emplace(row.stream_id, position);
    }
    if (row.threaded)
    {
        m_threaded[row.group].emplace(row.stream_id, position);
    }
}

auto ReceiptOrderIndex::remove(Row const& row, std::size_t position) -> void
{
    if (row.remote)
    {
        m_remote.erase({row.stream_id, position});
    }
    if (!row.threaded)
    {
        return;
    }
    if (auto const group = m_threaded.find(row.group); group != m_threaded.end())
    {
        group->second.erase({row.stream_id, position});
        if (group->second.empty())
        {
            m_threaded.erase(group);
        }
    }
}

auto ReceiptOrderIndex::remote() const noexcept -> Entries const&
{
    return m_remote;
}

auto ReceiptOrderIndex::threaded(std::string const& group) const -> Entries const&
{
    static auto const none = Entries{};
    auto const found = m_threaded.find(group);
    return found == m_threaded.end() ? none : found->second;
}

} // namespace merovingian::database
