// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::federation
{

// The key servers that a recovery of missing PDU history could not wait for, and that are asked outside any recovery
// instead (ADR-0949). The PDU that needs the key stays retained meanwhile, and its next try finds it.
//
// In memory only and bounded (max_brief, max_thorough). Thread-safe. The wake function is called with the queue's lock
// held.
class RecoveryKeyQueue final
{
public:
    using Clock = std::chrono::steady_clock;

    // How much time a lookup gets.
    enum class Patience : std::uint8_t
    {
        brief,    // brief_time: every name's first
        thorough, // as much as any other lookup, which is remote_timeout for .well-known and again for the key
                  // (ADR-0941): only for a name that used up the brief one
    };

    struct Item final
    {
        std::string server_name{};
        std::string key_id{};
        Patience patience{Patience::brief};
    };

    // What became of a lookup.
    enum class Result : std::uint8_t
    {
        finished,     // it found the key, or it did not and more time would not change that
        needs_longer, // it used up its time
        not_made,     // this server's own limits did not allow it now
    };

    // Lookups that run at once, each on a thread of its own.
    static constexpr auto max_lookups = std::size_t{4U};
    // Of these, thorough ones: a silent server holds one for twice security.federation.remote_timeout.
    static constexpr auto max_thorough_lookups = std::size_t{2U};
    // Enough for a server that needs seconds to answer, and for one whose port 443 drops packets.
    static constexpr auto brief_time = std::chrono::seconds{10};
    // Names that wait or are being looked up, for each kind of lookup. The last of 128 brief ones is reached within
    // some minutes. Every silent name comes to need a thorough one, which take twelve times as long, so few of those
    // are kept.
    static constexpr auto max_brief = std::size_t{128U};
    static constexpr auto max_thorough = std::size_t{16U};
    // How long a lookup that was not made waits.
    static constexpr auto retry_delay = std::chrono::seconds{5};

    // The queue of this process, as RecoveryKeyServers::process().
    [[nodiscard]] static auto process() -> RecoveryKeyQueue&;

    // Queues a name, once whatever its key IDs, because one answer has all of them. `origin` is the server that
    // delivered the event the key is for. When the queue is full, the newest name of whoever holds most of it gives
    // way, provided that one still holds more than the newcomer's holder would: the domain of the server that delivered
    // the event, then within that domain its lane (lane_of), then the domain of the name, then the name's lane.
    // Otherwise the newcomer is left out.
    auto push(std::string_view server_name, std::string_view key_id, std::string_view origin,
              Clock::time_point now) -> void;
    // The next lookup to make, if any may start. The same holders take turns, one lookup at a time for each delivering
    // domain while others wait, and whoever waited longest comes first. So a server that delivers events of ever new
    // silent names keeps only its own from being asked. Brief and thorough lookups have turns of their own. Each item
    // taken needs one done().
    [[nodiscard]] auto take(Clock::time_point now) -> std::optional<Item>;
    auto done(Item const& item, Result result, Clock::time_point now) -> void;

    // Whether the name is queued or being looked up, so that its keys may still come (ADR-0956).
    [[nodiscard]] auto holds(std::string_view server_name) const -> bool;
    // Whether a name waits that is not being looked up.
    [[nodiscard]] auto waiting() const -> bool;
    [[nodiscard]] auto size() const -> std::size_t;
    // Called for each name that is queued; empty for none.
    auto set_wake(std::function<void()> wake) -> void;
    // For tests, whose scenarios share the process.
    [[nodiscard]] auto has_wake() const -> bool;
    auto forget() -> void;

    // The part of a domain that takes turns with the others: the name one label below the domain, or the network of an
    // address (a /24, or a /32 of IPv6). The names below that and the ports are free to whoever has it.
    [[nodiscard]] static auto lane_of(std::string_view server_name) -> std::string;

private:
    // Who holds an entry, from the widest: the domain and the lane of the server that delivered the event; the domain
    // and the lane of the name.
    static constexpr auto levels = std::size_t{4U};
    using Holders = std::array<std::string, levels>;

    struct Entry final
    {
        Item item{};
        std::string name{};
        Holders holders{};
        // Since when each of the holders has waited for a turn.
        std::array<Clock::time_point, levels> since{};
        Clock::time_point not_before{};
        bool running{false};
    };

    // Whether the `count` widest holders of both are the same.
    [[nodiscard]] static auto same_holders(Holders const& left, Holders const& right, std::size_t count) -> bool;
    // Makes room for `newcomer` among the entries of its kind; false when none may give way.
    [[nodiscard]] auto make_room_for(Entry const& newcomer) -> bool;
    // The next entry of one kind.
    [[nodiscard]] auto next_of(Patience patience, Clock::time_point now) -> Entry*;

    mutable std::mutex m_mutex{};
    // In the order they were queued in.
    std::vector<Entry> m_entries{};
    std::function<void()> m_wake{};
};

} // namespace merovingian::federation
