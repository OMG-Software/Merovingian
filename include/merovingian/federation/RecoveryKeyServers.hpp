// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>

namespace merovingian::federation
{

// How long the recoveries of missing PDU history have waited for the signing keys of each server, and so whether
// another one may wait for them now (ADR-0949). Whoever writes an event chooses the server its key is asked of and the
// key ID, so a server that does not answer would otherwise hold every recovery that meets one of its events, whoever
// is asked for that history.
//
// A pause belongs to the exact name, host and port. A domain (domain_of) is a guess at who owns a name, so it only
// limits the waiting its names cause together.
//
// Only recoveries are refused here. Every other lookup, such as the one for a PDU its own server sends, is judged as if
// this did not exist. In memory only and bounded (max_domains, max_names). Thread-safe; it takes no other lock.
class RecoveryKeyServers final
{
public:
    using Clock = std::chrono::steady_clock;

    // Whether a recovery may wait for a key.
    enum class Decision : std::uint8_t
    {
        ask,     // it needs one finish or cancel
        paused,  // the name gave no key when it was asked last, or another recovery finds out whether it does now
        used_up, // nothing speaks against the name, but it or its domain has caused all the waiting it may
    };

    // How a lookup ended.
    enum class Outcome : std::uint8_t
    {
        answered,  // before its time was up, whatever the answer: a key, a 404 or a refused connection
        timed_out, // it had all of longest_wait and used it
        cut_short, // the recovery had less time left than that, so it says nothing of the server
    };

    // The most one lookup may take, discovery included.
    static constexpr auto longest_wait = std::chrono::seconds{3};
    // How long a name is not asked after a time-out; it doubles with each further one.
    static constexpr auto first_pause = std::chrono::minutes{1};
    static constexpr auto longest_pause = std::chrono::hours{1};
    // The waiting that the names of a domain without a key may cause together lately, and a name with one alone,
    // answered or not. One second of it is forgotten in used_drain seconds. The pauses alone would not do: names are
    // free, and a server that answers in just under longest_wait, or now and then, has none.
    static constexpr auto max_used = std::chrono::seconds{15};
    // The same for all names of a domain that have given a key, because a key is cheap to serve.
    static constexpr auto max_used_with_key = std::chrono::seconds{60};
    static constexpr auto used_drain = 60;
    static constexpr auto max_domains = std::size_t{1024U};
    static constexpr auto max_names = std::size_t{4096U};

    // The table of this process: the recoveries it protects are the process's too.
    [[nodiscard]] static auto process() -> RecoveryKeyServers&;

    // Whose waiting a lookup for `server_name` adds to: its registered domain (destination_domain). All servers named
    // by an address are one, because an IPv6 allocation can hold thousands of networks.
    [[nodiscard]] static auto domain_of(std::string_view server_name) -> std::string;
    // The one way to write `server_name`: in lower case.
    [[nodiscard]] static auto name_of(std::string_view server_name) -> std::string;

    // After a time-out one lookup at a time finds out whether the name answers again.
    [[nodiscard]] auto try_begin(std::string_view server_name, Clock::time_point now) -> Decision;
    auto finish(std::string_view server_name, Outcome outcome, std::chrono::milliseconds took,
                Clock::time_point now) -> void;
    // The lookup was not made: nothing was learned.
    auto cancel(std::string_view server_name) -> void;

    // Any lookup got the keys of the name: its pause is over. The time used is not forgotten, or a server that answers
    // others and not the recoveries would never be refused.
    auto answered(std::string_view server_name, Clock::time_point now) -> void;
    // This server holds a key of the name already.
    auto has_key(std::string_view server_name, Clock::time_point now) -> void;
    // A lookup made outside any recovery, in place of one that could not wait (RecoveryKeyQueue), found nothing. The
    // name is paused as after a time-out, unless it is paused or gave its keys since `started`.
    auto gave_nothing(std::string_view server_name, Clock::time_point started, Clock::time_point now) -> void;

    [[nodiscard]] auto domains() const -> std::size_t;
    [[nodiscard]] auto names() const -> std::size_t;
    // For tests, whose scenarios share the process.
    auto forget() noexcept -> void;

private:
    struct Used final
    {
        std::chrono::milliseconds time{0};
        Clock::time_point changed{}; // when `time` was last worked out

        [[nodiscard]] auto at(Clock::time_point now) const noexcept -> std::chrono::milliseconds;
        // Never more than one lookup above `most`, however many run at once.
        auto add(std::chrono::milliseconds more, std::chrono::milliseconds most,
                 Clock::time_point now) noexcept -> void;
    };

    struct Name final
    {
        Used used{}; // since it has a key
        Clock::time_point changed{};
        Clock::time_point paused_until{Clock::time_point::min()};
        Clock::time_point last_key{Clock::time_point::min()}; // when it last gave its keys
        std::uint32_t failures{0U};                           // time-outs in a row
        bool asking{false}; // a lookup finds out whether a name that timed out answers again
        bool has_key{false};
    };

    struct Domain final
    {
        Used without_key{};
        Used with_key{};
        Clock::time_point changed{};
        std::map<std::string, Name, std::less<>> names{};
    };

    [[nodiscard]] auto find(std::string_view server_name) -> Name*;
    [[nodiscard]] auto domain_record(std::string_view server_name, Clock::time_point now) -> Domain&;
    [[nodiscard]] auto name_record(Domain& domain, std::string_view server_name, Clock::time_point now) -> Name&;
    static auto pause(Name& name, Clock::time_point now) noexcept -> void;

    mutable std::mutex m_mutex{};
    std::map<std::string, Domain, std::less<>> m_domains{};
    std::size_t m_names{0U};
};

} // namespace merovingian::federation
