// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/AccountDataRevisions.hpp"

#include <atomic>

namespace merovingian::database
{
namespace
{

    // Of the process and not of a store: a store that takes the place of another has other revisions.
    [[nodiscard]] auto next_load() noexcept -> std::uint64_t
    {
        static auto loads = std::atomic<std::uint64_t>{0U};
        return ++loads;
    }

} // namespace

AccountDataRevisions::AccountDataRevisions() noexcept
    : m_load{next_load()}
{
}

auto AccountDataRevisions::of(std::string_view user_id) const -> Revision
{
    auto const writes = m_writes.find(std::string{user_id});
    return {m_load, writes == m_writes.end() ? std::uint64_t{0U} : writes->second};
}

auto AccountDataRevisions::loaded() noexcept -> void
{
    m_load = next_load();
    m_writes.clear();
}

auto AccountDataRevisions::written(std::string const& user_id) -> void
{
    ++m_writes[user_id];
}

} // namespace merovingian::database
