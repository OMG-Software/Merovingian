// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/database/RegistrationTokenTable.hpp"

#include "merovingian/auth/Token.hpp"
#include "merovingian/crypto/ConstantTime.hpp"

#include <algorithm>
#include <functional>
#include <utility>

namespace merovingian::database
{
namespace
{

    [[nodiscard]] auto hash_digest(std::string_view token_hash) noexcept -> std::size_t
    {
        return std::hash<std::string_view>{}(token_hash);
    }

    [[nodiscard]] auto is_lower_hex(std::string_view value) noexcept -> bool
    {
        return std::ranges::all_of(value, [](char character) {
            return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
        });
    }

} // namespace

auto registration_token_is_storable(PersistentRegistrationToken const& row) noexcept -> bool
{
    auto const id_ok =
        !row.token_id.empty() && row.token_id.size() <= max_registration_token_id_bytes && is_lower_hex(row.token_id);
    auto const hash = std::string_view{row.token_hash};
    auto const hash_ok = hash.size() == auth::registration_token_hash_prefix.size() +
                                            auth::registration_token_hash_digest_hex_size &&
                         hash.starts_with(auth::registration_token_hash_prefix) &&
                         is_lower_hex(hash.substr(auth::registration_token_hash_prefix.size()));
    auto const creator_ok = !row.created_by.empty() && row.created_by.size() <= max_registration_token_creator_bytes &&
                            row.created_by.find('\0') == std::string::npos;
    auto const uses_ok = row.uses_allowed == 0U || row.uses_completed <= row.uses_allowed;
    auto const lifetime_ok =
        row.expires_ms > row.created_ms && row.expires_ms - row.created_ms <= max_registration_token_lifetime_ms;
    return id_ok && hash_ok && creator_ok && lifetime_ok && uses_ok;
}

auto registration_token_is_live(PersistentRegistrationToken const& row, std::uint64_t now_ms) noexcept -> bool
{
    return now_ms < row.expires_ms && (row.uses_allowed == 0U || row.uses_completed < row.uses_allowed);
}

auto RegistrationTokenTable::find(std::string_view token_id) const -> PersistentRegistrationToken const*
{
    auto const found = m_by_id.find(token_id);
    return found == m_by_id.end() ? nullptr : &m_rows[found->second];
}

auto RegistrationTokenTable::find_by_hash(std::string_view token_hash) const -> PersistentRegistrationToken const*
{
    // Every candidate is confirmed in constant time, so a lookup does not tell how much of a stored hash matched.
    auto const [first, last] = m_by_hash_digest.equal_range(hash_digest(token_hash));
    for (auto candidate = first; candidate != last; ++candidate)
    {
        auto const& row = m_rows[candidate->second];
        if (crypto::constant_time_equal(row.token_hash, token_hash))
        {
            return &row;
        }
    }
    return nullptr;
}

auto RegistrationTokenTable::unexpired_count(std::uint64_t now_ms) const noexcept -> std::size_t
{
    return static_cast<std::size_t>(std::ranges::count_if(m_rows, [now_ms](PersistentRegistrationToken const& row) {
        return now_ms < row.expires_ms;
    }));
}

auto RegistrationTokenTable::insert(PersistentRegistrationToken row) -> bool
{
    if (!registration_token_is_storable(row) || m_by_id.contains(row.token_id) ||
        find_by_hash(row.token_hash) != nullptr)
    {
        return false;
    }
    auto const position = m_rows.size();
    m_by_id.emplace(row.token_id, position);
    m_by_hash_digest.emplace(hash_digest(row.token_hash), position);
    m_rows.push_back(std::move(row));
    return true;
}

auto RegistrationTokenTable::set_uses_completed(std::string_view token_id, std::uint64_t uses_completed) -> bool
{
    auto const found = m_by_id.find(token_id);
    if (found == m_by_id.end())
    {
        return false;
    }
    auto& row = m_rows[found->second];
    if (row.uses_allowed != 0U && uses_completed > row.uses_allowed)
    {
        return false;
    }
    row.uses_completed = uses_completed;
    return true;
}

auto RegistrationTokenTable::erase(std::string_view token_id) -> bool
{
    auto const found = m_by_id.find(token_id);
    if (found == m_by_id.end())
    {
        return false;
    }
    m_rows.erase(m_rows.begin() + static_cast<std::ptrdiff_t>(found->second));
    reindex();
    return true;
}

auto RegistrationTokenTable::erase_expired(std::uint64_t now_ms) -> std::size_t
{
    auto const removed = std::erase_if(m_rows, [now_ms](PersistentRegistrationToken const& row) {
        return now_ms >= row.expires_ms;
    });
    if (removed != 0U)
    {
        reindex();
    }
    return removed;
}

auto RegistrationTokenTable::clear() noexcept -> void
{
    m_rows.clear();
    m_by_id.clear();
    m_by_hash_digest.clear();
}

auto RegistrationTokenTable::reindex() -> void
{
    m_by_id.clear();
    m_by_hash_digest.clear();
    for (auto position = std::size_t{0U}; position < m_rows.size(); ++position)
    {
        m_by_id.emplace(m_rows[position].token_id, position);
        m_by_hash_digest.emplace(hash_digest(m_rows[position].token_hash), position);
    }
}

} // namespace merovingian::database
