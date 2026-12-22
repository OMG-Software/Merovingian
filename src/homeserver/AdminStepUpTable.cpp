// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/AdminStepUpTable.hpp"

#include "merovingian/crypto/ConstantTime.hpp"

#include <algorithm>
#include <utility>

namespace merovingian::homeserver
{

AdminStepUpTable::AdminStepUpTable(std::size_t capacity) noexcept : capacity_{std::max(capacity, std::size_t{1U})}
{
}

auto AdminStepUpTable::grant(std::string_view token_hash, std::string_view user_id, Clock::time_point expires_at,
                             Clock::time_point now) -> void
{
    std::erase_if(entries_, [&](Entry const& entry) {
        return entry.expires_at <= now || crypto::constant_time_equal_variable_length(entry.token_hash, token_hash);
    });
    if (entries_.size() >= capacity_)
    {
        auto const nearest = std::ranges::min_element(entries_, {}, &Entry::expires_at);
        entries_.erase(nearest);
    }
    entries_.push_back(Entry{std::string{token_hash}, std::string{user_id}, expires_at});
}

auto AdminStepUpTable::holds(std::string_view token_hash, std::string_view user_id, Clock::time_point now) const
    -> bool
{
    if (token_hash.empty())
    {
        return false;
    }
    auto held = false;
    for (auto const& entry : entries_)
    {
        // No early exit: every entry is compared, whichever matches.
        auto const same = crypto::constant_time_equal_variable_length(entry.token_hash, token_hash);
        held = held || (same && entry.user_id == user_id && entry.expires_at > now);
    }
    return held;
}

auto AdminStepUpTable::revoke_user(std::string_view user_id) -> void
{
    std::erase_if(entries_, [user_id](Entry const& entry) { return entry.user_id == user_id; });
}

auto AdminStepUpTable::size() const noexcept -> std::size_t
{
    return entries_.size();
}

auto AdminStepUpTable::capacity() const noexcept -> std::size_t
{
    return capacity_;
}

} // namespace merovingian::homeserver
