// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

// How often a change of a user's display name or avatar is sent to their rooms by the request that makes it (ADR-0980).
// A user's first change starts a window of `window_ms`. The first `changes_per_window` changes in it are sent at once,
// and any other waits for the end of the window, when the "profile-propagation" job sends whatever the profile is then.
// So no change is lost, and one user has their rooms walked again at most once more for each window.
//
// In memory only. It holds an entry for each local user who changed their profile in the last window. Every operation
// takes the milliseconds of a clock that never goes back (`presence_limit_clock_ms`). Not thread-safe: `runtime.mutex`
// serialises every use (`HomeserverRuntime::profile_change_windows`).
class ProfileChangeWindows final
{
public:
    static constexpr auto window_ms = std::int64_t{5'000};
    // Two, because a client that sets up a profile sets the name and then the avatar.
    static constexpr auto changes_per_window = std::uint32_t{2U};

    // Notes a change of `user` at `now_ms`. True when it is to be sent now, and false when it waits for take_due(). A
    // change of a user who waits already is never sent now: take_due() would lead to the same profile once more.
    [[nodiscard]] auto note_change(std::string_view user, std::int64_t now_ms) -> bool;

    // Removes and returns the users with a change that waited and whose window ended by `now_ms`.
    [[nodiscard]] auto take_due(std::int64_t now_ms) -> std::vector<std::string>;

    // When the next user is due, or nullopt when no change waits.
    [[nodiscard]] auto next_due_ms() const -> std::optional<std::int64_t>;

    // Users held.
    [[nodiscard]] auto size() const noexcept -> std::size_t;

private:
    struct Window final
    {
        std::int64_t ends_at_ms{0};
        std::uint32_t changes{0U};
    };
    using Ends = std::set<std::pair<std::int64_t, std::string>>;

    auto close_ended(std::int64_t now_ms) -> void;

    std::map<std::string, Window, std::less<>> m_windows{};
    // The same windows, by their end.
    Ends m_open{};
    // The users with a change that waits, each once, by the end of the window that the first such change was made in.
    // take_due() leads to the profile as it is then, so a later change needs no entry of its own.
    Ends m_waiting{};
    std::set<std::string, std::less<>> m_waiting_users{};
};

} // namespace merovingian::homeserver
