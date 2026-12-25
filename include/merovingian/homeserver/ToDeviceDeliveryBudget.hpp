// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

// How many to-device deliveries each sender has asked for in the current minute. A message to "*" is one request or one
// EDU but a delivery for each device, up to 1000, so the limits on requests and EDUs do not bound the work (ADR-0961).
// A sender is a local user ID, or the name of a remote server for all its users: a server can invent users.
//
// A sender may go on until its budget is used up, so its last message is never refused for being too large; it passes
// the budget by one message at most.
//
// Not thread-safe: the runtime lock serialises access. Bounded: at most `max_senders` are held, and when a new one
// finds no place the one whose minute began first loses its count.
class ToDeviceDeliveryBudget final
{
public:
    using Clock = std::chrono::steady_clock;

    static constexpr auto window = std::chrono::milliseconds{60'000};
    // As many as the EDUs that one server may send in that time.
    static constexpr auto max_deliveries = std::size_t{12'000U};
    static constexpr auto max_senders = std::size_t{4096U};

    // How long until `sender` may ask for deliveries again. Zero when it may do so now.
    [[nodiscard]] auto wait_for(std::string_view sender, Clock::time_point now) const -> std::chrono::milliseconds;

    auto charge(std::string_view sender, std::size_t deliveries, Clock::time_point now) -> void;

    [[nodiscard]] auto senders() const noexcept -> std::size_t;

private:
    struct Count final
    {
        Clock::time_point began{};
        std::size_t deliveries{0U};
    };

    auto make_room(Clock::time_point now) -> void;

    std::map<std::string, Count, std::less<>> m_counts{};
};

} // namespace merovingian::homeserver
