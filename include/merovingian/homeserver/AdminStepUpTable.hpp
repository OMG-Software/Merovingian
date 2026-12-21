// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::homeserver
{

// G3 (ADR-0881): the administrator sessions that passed the TOTP step-up, each until a fixed expiry. An entry is bound
// to the stored hash of the session's access token, never to the user or device: a new login with the same device ID
// has a new token and has not stepped up. The token itself is never kept. In memory only, so a restart ends every
// step-up. Bounded: at `capacity` a grant drops expired entries, then the entry nearest its expiry. Not thread-safe:
// the runtime holds `runtime.mutex` around every call.
class AdminStepUpTable final
{
public:
    using Clock = std::chrono::steady_clock;

    static constexpr auto default_capacity = std::size_t{256U};

    explicit AdminStepUpTable(std::size_t capacity = default_capacity) noexcept;

    // Records that the session of `token_hash`, held by `user_id`, stepped up, until `expires_at`. Replaces an earlier
    // entry of the same session.
    auto grant(std::string_view token_hash, std::string_view user_id, Clock::time_point expires_at,
               Clock::time_point now) -> void;
    // Whether the session of `token_hash` stepped up as `user_id` and has not expired at `now`. Every entry's hash is
    // compared in constant time.
    [[nodiscard]] auto holds(std::string_view token_hash, std::string_view user_id, Clock::time_point now) const
        -> bool;
    // Ends every step-up of `user_id`.
    auto revoke_user(std::string_view user_id) -> void;

    [[nodiscard]] auto size() const noexcept -> std::size_t;
    [[nodiscard]] auto capacity() const noexcept -> std::size_t;

private:
    struct Entry final
    {
        std::string token_hash{};
        std::string user_id{};
        Clock::time_point expires_at{};
    };

    std::size_t capacity_;
    std::vector<Entry> entries_{};
};

} // namespace merovingian::homeserver
