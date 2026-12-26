// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/WaitingPushBatch.hpp"

#include <cstddef>
#include <functional>
#include <list>
#include <optional>
#include <string>
#include <unordered_map>

namespace merovingian::push
{

// The batches that found no free delivery slot, waiting for one (ADR-0978).
//
// All users share the slots of one gateway host, and one event in a large room makes a batch for each member. So the
// senders take turns, and none of them can fill the line: when it is full, room is made at the expense of the sender
// who has the most waiting. Not thread-safe: HomeserverRuntime::push_schedule_mutex_ guards it.
class PushWaitingLine final
{
public:
    // What the line may hold, and the least a batch counts for: it holds at most 8,192 batches.
    static constexpr std::size_t default_capacity{64U * 1024U * 1024U};
    static constexpr std::size_t least_batch_cost{8U * 1024U};

    enum class Verdict
    {
        // The batch can go now.
        take,
        // This one cannot, another may.
        pass,
        // None can.
        stop,
    };

    explicit PushWaitingLine(std::size_t capacity = default_capacity) noexcept;
    ~PushWaitingLine() = default;
    PushWaitingLine(PushWaitingLine const&) = delete;
    PushWaitingLine(PushWaitingLine&&) = delete;
    auto operator=(PushWaitingLine const&) -> PushWaitingLine& = delete;
    auto operator=(PushWaitingLine&&) -> PushWaitingLine& = delete;

    // Puts `batch` at the end of its sender's part of the line. Returns how many batches were dropped to keep the line
    // within its capacity: the newest of the sender with the most waiting, which can be `batch` itself.
    [[nodiscard]] auto add(WaitingPushBatch batch) -> std::size_t;

    // Takes out the first batch that `judge` lets go: the senders in turn, and each sender's batches in order. A sender
    // whose batch was taken goes to the end.
    [[nodiscard]] auto take(std::function<Verdict(WaitingPushBatch const&)> const& judge)
        -> std::optional<WaitingPushBatch>;

    // Empties the line and keeps it empty: the runtime is stopping. Returns how many batches were dropped.
    auto close() noexcept -> std::size_t;

    [[nodiscard]] auto size() const noexcept -> std::size_t;

private:
    struct Sender final
    {
        std::string name{};
        std::list<WaitingPushBatch> batches{};
        std::size_t cost{0U};
    };
    using Senders = std::list<Sender>;

    auto drop_newest(Senders::iterator sender) -> void;
    auto erase_if_empty(Senders::iterator sender) -> void;

    std::size_t m_capacity;
    std::size_t m_cost{0U};
    std::size_t m_size{0U};
    bool m_closed{false};
    // In the order of their turns.
    Senders m_senders{};
    std::unordered_map<std::string, Senders::iterator> m_by_name{};
};

} // namespace merovingian::push
