// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

// Whose missing PDU history is being fetched, how long that took before, and so for whom a recovery may start now
// (ADR-0949). What a server has shown, and so whether it is paused, belongs to its exact name, host and port. Places,
// recoveries and seconds are limited for its account (account_of), because a name costs nothing; an account is a guess
// at who owns a name, so it never pauses one.
//
// In memory only and bounded (max_accounts, max_names). Thread-safe; it takes no other lock.
class PduRecoveryLedger final
{
public:
    using Clock = std::chrono::steady_clock;

    // Places for requests and places for the retry job are counted apart, so neither can use up the other's.
    enum class Work : std::uint8_t
    {
        inbound_request,
        retry_job,
    };

    // What is known of a server name, the best first.
    enum class Standing : std::uint8_t
    {
        trusted, // its last recovery ended in time, and the answering names of its account have used little time lately
        unknown, // nothing speaks for it or against it
        costly,  // its last recovery used up its time, or its account has used the time it had for such a name
    };

    // How a recovery ended.
    enum class Outcome : std::uint8_t
    {
        in_time,     // before its time was up, whatever it found
        out_of_time, // it used all the time the name was given
        cut_short,   // the request it served, or the key servers of others, left the name much less time than that, so
                     // it says nothing of the name
    };

    struct View final
    {
        Standing standing{Standing::unknown};
        // Recovery time the names of the account have used lately; it drains (used_drain).
        std::chrono::milliseconds used{0};
        // A recovery of the account runs, or of any address when it is one: none may start for it.
        bool busy{false};
        // When the last recovery of the account ended, if one is remembered.
        std::optional<Clock::time_point> account_last_ended{};
        // The last recovery of this name ended in time.
        bool answered{false};
        // The last recovery of this name used up its time.
        bool failed{false};
        // When the last recovery of this name ended, if one is remembered.
        std::optional<Clock::time_point> last_ended{};
        // No recovery of this name may start before this.
        Clock::time_point paused_until{Clock::time_point::min()};
    };

    // The time of a recovery of a name that has not yet shown that it answers: ample for a server that does. It
    // doubles with each recovery that used all of it, so that a server which needs longer gets it in the end.
    static constexpr auto short_time = std::chrono::seconds{5};
    // The recovery time the answering names of an account may have used lately and still be trusted.
    static constexpr auto trusted_use = std::chrono::seconds{10};
    // One second of used time is forgotten in this many seconds: at length an account keeps its trust only while it
    // uses no more than a sixtieth of one place.
    static constexpr auto used_drain = 60;
    static constexpr auto max_used = std::chrono::seconds{300};
    // The pause after a recovery that used up its time; it doubles with each further one. The most is short, because a
    // server's turn must come round often within the 24 hours a PDU is retained.
    static constexpr auto first_pause = std::chrono::seconds{30};
    static constexpr auto longest_pause = std::chrono::minutes{4};
    static constexpr auto max_accounts = std::size_t{1024U};
    static constexpr auto max_names = std::size_t{4096U};
    // What a name has shown counts for this long.
    static constexpr auto memory = std::chrono::hours{24};

    // The ledger of this process: the threads and the memory it protects are the process's too.
    [[nodiscard]] static auto process() -> PduRecoveryLedger&;

    // Whom a recovery from `server_name` counts for: its registered domain, the network of an IPv6 address (both
    // federation::destination_domain), or an IPv4 address itself, however it is written, because
    // neighbours there seldom have one owner.
    [[nodiscard]] static auto account_of(std::string_view server_name) -> std::string;
    // The one way to write `server_name`: in lower case, an IPv4 address in its usual form.
    [[nodiscard]] static auto name_of(std::string_view server_name) -> std::string;

    // Gives `server_name` a place for one recovery, or nullopt at once. At most `places` recoveries run for `work`, and
    // one for each account whatever the work; all addresses together have one too, because an IPv6 allocation can hold
    // thousands of networks. Names that are not trusted hold at most half of the places (at least one). A costly one
    // gets none for a request, only in its turn with the retry job. The value is how long the recovery may take, at
    // most `timeout`. Each success needs one finish or cancel.
    [[nodiscard]] auto try_begin(std::string_view server_name, Work work, std::uint32_t places,
                                 std::chrono::milliseconds timeout,
                                 Clock::time_point now) -> std::optional<std::chrono::milliseconds>;
    // The recovery ended. `took` is what it used of the account's time.
    auto finish(std::string_view server_name, Work work, Outcome outcome, std::chrono::milliseconds took,
                Clock::time_point now) noexcept -> void;
    // The place was given back unused: nothing was learned.
    auto cancel(std::string_view server_name, Work work) noexcept -> void;

    [[nodiscard]] auto view(std::string_view server_name, Clock::time_point now) const -> View;
    // Whether a name of `domain`, as federation::destination_domain writes it, is trusted. For what is shared between
    // domains only. A domain is one account, or all accounts of a /24 of IPv4 addresses, and only those are looked at.
    [[nodiscard]] auto has_trusted_name(std::string_view domain, Clock::time_point now) const -> bool;
    [[nodiscard]] auto accounts() const -> std::size_t;
    [[nodiscard]] auto names() const -> std::size_t;
    // Forgets every account that has no recovery running. For tests, whose scenarios share the process.
    auto forget() noexcept -> void;

private:
    // What one server name has shown.
    struct Name final
    {
        Clock::time_point changed{};
        std::optional<Clock::time_point> last_ended{};
        Clock::time_point paused_until{Clock::time_point::min()};
        std::uint32_t failures{0U}; // in a row
        bool answered{false};       // the last recovery ended in time
        bool busy{false};
    };

    // What the names of one account hold and have used together.
    struct Account final
    {
        std::chrono::milliseconds answering{0}; // used by names that answer
        std::chrono::milliseconds silent{0};    // used up by names that had not answered
        Clock::time_point changed{};            // when both were last worked out
        std::optional<Clock::time_point> last_ended{};
        bool busy{false};
        bool counted_untrusted{false}; // the recovery that runs
        bool is_address{false};
        std::map<std::string, Name, std::less<>> names{};
    };

    // Recoveries running for one kind of work.
    struct Places final
    {
        std::uint32_t taken{0U};
        std::uint32_t untrusted{0U};
    };

    // `used`, less what has drained since `account` changed.
    [[nodiscard]] static auto left_of(std::chrono::milliseconds used, Account const& account,
                                      Clock::time_point now) noexcept -> std::chrono::milliseconds;
    [[nodiscard]] static auto standing_at(Account const& account, Name const& name,
                                          Clock::time_point now) noexcept -> Standing;
    [[nodiscard]] static auto has_trusted(Account const& account, Clock::time_point now) noexcept -> bool;
    [[nodiscard]] auto places_for(Work work) noexcept -> Places&;
    auto release(Account& account, Name& name, Work work) noexcept -> void;
    // Make room for one more. They drop what tells the least, never what is busy.
    auto make_room_for_account(Clock::time_point now) -> void;
    auto make_room_for_name() -> void;

    mutable std::mutex m_mutex{};
    std::map<std::string, Account, std::less<>> m_accounts{};
    std::size_t m_names{0U};
    Places m_requests{};
    Places m_retries{};
    bool m_address_busy{false};
};

} // namespace merovingian::homeserver
