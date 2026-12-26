// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/federation/RecoveryKeyServers.hpp"

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::federation
{

// Marks the calling thread as fetching missing PDU history from one origin, while the scope lives (ADR-0949). Key
// lookups are reached through std::function hooks that name a server and a key ID only, so the recovery they are made
// for is named here: it bounds them and learns how long they took. Outside any scope a lookup is as it always was.
//
// A lookup that the recovery may not wait for goes to the process's RecoveryKeyQueue. Whoever makes it from there opens
// a scope for that, without an origin.
//
// It must be opened and closed on one thread. Scopes nest; the innermost counts.
class RecoveryKeyScope final
{
public:
    using Clock = RecoveryKeyServers::Clock;

    // `origin` is the server asked for the history, `deadline` when the recovery must stop.
    RecoveryKeyScope(std::string_view origin, Clock::time_point deadline);
    // For lookups made in place of a recovery's, outside it. Nothing refuses them, and each may last until `deadline`.
    explicit RecoveryKeyScope(Clock::time_point deadline);
    ~RecoveryKeyScope() noexcept;

    RecoveryKeyScope(RecoveryKeyScope const&) = delete;
    auto operator=(RecoveryKeyScope const&) -> RecoveryKeyScope& = delete;
    RecoveryKeyScope(RecoveryKeyScope&&) = delete;
    auto operator=(RecoveryKeyScope&&) -> RecoveryKeyScope& = delete;

    // How long the lookups took that asked another server than the origin. It did not choose who wrote the events it
    // was asked for, and cannot make those servers answer, so that says nothing of it.
    [[nodiscard]] auto waited_for_others() const noexcept -> std::chrono::milliseconds;
    // The part of that spent on servers outside the origin's own domain.
    [[nodiscard]] auto waited_outside() const noexcept -> std::chrono::milliseconds;
    // Whether a lookup found no key and had less time than an ordinary one would have needed to tell.
    [[nodiscard]] auto ran_out_of_time() const noexcept -> bool;

    // Whether the calling thread fetches missing history for a recovery.
    [[nodiscard]] static auto made_for_recovery() noexcept -> bool;
    // The server that delivers that history; empty outside a recovery.
    [[nodiscard]] static auto delivering_server() -> std::string;
    // Its domain (RecoveryKeyServers::domain_of).
    [[nodiscard]] static auto delivering_domain() -> std::string;
    // When the lookup the calling thread is making must have ended; nullopt when it is made outside any scope.
    [[nodiscard]] static auto lookup_deadline() noexcept -> std::optional<Clock::time_point>;
    // The most the first step of that lookup, the .well-known request, may take. A server whose port 443 drops packets
    // still answers for its keys on the federation port, so that needs time of its own: half of it, or the last of the
    // three seconds a recovery has. A server that delegates needs the other half: without .well-known it is looked for
    // in the wrong place (ADR-0941).
    [[nodiscard]] static auto well_known_wait() noexcept -> std::chrono::seconds;

    // The lookup the calling thread is making uses a place that was found without an answer from .well-known, for want
    // of time. If it finds no key there, it ran out of time, however short it was: the place may come from an earlier
    // lookup, through the discovery cache.
    static auto note_well_known_ran_out() noexcept -> void;

    // One lookup of the key `key_id` of `server_name`, which may go to the network. Outside any scope it does nothing.
    class Lookup final
    {
    public:
        Lookup(std::string_view server_name, std::string_view key_id);
        // Without ended() the lookup was not made, and nothing is held against the server.
        ~Lookup() noexcept;

        Lookup(Lookup const&) = delete;
        auto operator=(Lookup const&) -> Lookup& = delete;
        Lookup(Lookup&&) = delete;
        auto operator=(Lookup&&) -> Lookup& = delete;

        // The recovery may not wait for this server now: the lookup must fail at once.
        [[nodiscard]] auto refused() const noexcept -> bool;
        // The lookup is over. True when it found no key and had less time than an ordinary one would have needed to
        // tell: its failure must not be remembered for ordinary lookups.
        [[nodiscard]] auto ended(bool found) -> bool;

    private:
        RecoveryKeyScope* m_scope;
        std::string m_server_name{};
        std::string m_key_id{};
        Clock::time_point m_started{};
        Clock::time_point m_deadline{};
        bool m_refused{false};
        bool m_open{false};
    };

private:
    // The server asked for the history; empty for lookups made outside a recovery.
    std::string m_origin{};
    Clock::time_point m_deadline;
    std::chrono::milliseconds m_for_others{0};
    std::chrono::milliseconds m_outside{0};
    std::optional<Clock::time_point> m_lookup_deadline{};
    // Of the lookup that is being made.
    std::chrono::seconds m_well_known_wait{0};
    bool m_well_known_ran_out{false};
    bool m_ran_out_of_time{false};
    RecoveryKeyScope* m_enclosing;
};

} // namespace merovingian::federation
