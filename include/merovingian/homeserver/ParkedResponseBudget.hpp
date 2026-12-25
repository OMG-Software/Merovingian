// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace merovingian::homeserver
{

// Bounds the memory of the responses that wait, on connections no thread serves, for a client to read them (ADR-0970).
//
// A response that does not fit beside the others takes the place of one that belongs to whoever holds the most, so
// clients that read nothing cannot use the budget up and have every other slow reader refused. It is turned away only
// when its own client would then hold the most. The connection that loses its place is shut down, not closed: its owner
// asks `Hold::evicted()`, or finds the socket dead, and closes it.
//
// Thread-safe. The mutex is a leaf: nothing but ::shutdown() is called while it is held.
class ParkedResponseBudget final
{
    struct Entry final
    {
        std::string client_key{};
        std::uint64_t cost{0U};
        int fd{-1};
        // Its place went to another response; the cost is no longer counted.
        bool evicted{false};
    };

public:
    // One waiting response. It must be destroyed before the descriptor it was made for is closed, because until then
    // the budget may shut that descriptor down. Move-only; the budget must outlive it.
    class Hold final
    {
    public:
        Hold(Hold const&) = delete;
        auto operator=(Hold const&) -> Hold& = delete;
        Hold(Hold&& other) noexcept;
        auto operator=(Hold&&) -> Hold& = delete;
        ~Hold();

        // Whether its place went to another response. Its connection is to be closed.
        [[nodiscard]] auto evicted() const noexcept -> bool;
        // What was taken from other clients to make room for this one.
        [[nodiscard]] auto evicted_responses() const noexcept -> std::size_t
        {
            return m_evicted_responses;
        }
        [[nodiscard]] auto evicted_bytes() const noexcept -> std::uint64_t
        {
            return m_evicted_bytes;
        }

    private:
        friend class ParkedResponseBudget;
        Hold(ParkedResponseBudget& budget, std::list<Entry>::iterator entry) noexcept;

        ParkedResponseBudget* m_budget;
        std::list<Entry>::iterator m_entry;
        std::size_t m_evicted_responses{0U};
        std::uint64_t m_evicted_bytes{0U};
    };

    explicit ParkedResponseBudget(std::uint64_t limit_bytes) noexcept;
    ParkedResponseBudget(ParkedResponseBudget const&) = delete;
    auto operator=(ParkedResponseBudget const&) -> ParkedResponseBudget& = delete;
    ParkedResponseBudget(ParkedResponseBudget&&) = delete;
    auto operator=(ParkedResponseBudget&&) -> ParkedResponseBudget& = delete;
    ~ParkedResponseBudget() = default;

    // A place for a response of `cost` bytes to the client `client_key` on `fd`; nullopt when it is to be given up.
    // One larger than the whole budget is admitted when nothing else is held.
    [[nodiscard]] auto try_hold(std::string client_key, std::uint64_t cost, int fd) -> std::optional<Hold>;

    // The bytes counted now, and how many responses count.
    [[nodiscard]] auto held_bytes() const -> std::uint64_t;
    [[nodiscard]] auto held_responses() const -> std::size_t;

private:
    // Both expect the mutex to be held.
    [[nodiscard]] auto make_room(std::string const& client_key, std::uint64_t cost) -> bool;
    auto stop_counting(Entry const& entry) noexcept -> void;

    auto release(std::list<Entry>::iterator entry) noexcept -> void;

    std::uint64_t m_limit;
    mutable std::mutex m_mutex{};
    std::list<Entry> m_entries{};
    std::unordered_map<std::string, std::uint64_t> m_held_by_client{};
    std::uint64_t m_held{0U};
    std::size_t m_counted{0U};
};

} // namespace merovingian::homeserver
