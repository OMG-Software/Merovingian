// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/push/PushGatewayResult.hpp"
#include "merovingian/push/PushRetry.hpp"
#include "merovingian/push/PushRetryAdmission.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merovingian::push
{

// Spec (push-gateway-api.md): "If the endpoint returns an HTTP error code, the homeserver SHOULD
// retry for a reasonable amount of time using exponential backoff." (R14, ADR-0206.) A failed
// notification is tried again after 5 s, doubling to at most 10 minutes, and given up after 8
// retries: about 20 minutes after the first attempt.
inline constexpr auto push_retry_initial_backoff = std::chrono::seconds{5};
inline constexpr auto push_retry_max_backoff = std::chrono::minutes{10};
inline constexpr auto push_retry_max_retries = std::uint32_t{8U};
// How many notifications wait for a retry, in all and per recipient. A notification carries the
// event's content (up to 64 KiB), so the queue is bounded in memory. Past either bound the sender whose
// events have the most retries in it loses the newest of them, or the new one is dropped when that is its own
// sender (ADR-0978).
inline constexpr auto push_retry_queue_capacity = std::size_t{1024U};
inline constexpr auto push_retry_per_user_capacity = std::size_t{32U};

// The wait before the retry that follows `failed_attempts` failed attempts (at least 1).
[[nodiscard]] auto push_retry_backoff(std::uint32_t failed_attempts) noexcept -> std::chrono::milliseconds;

// Whether a notification whose attempt ended with `result` is tried again: when the gateway
// answered with an HTTP error status, or could not be reached. Not when it accepted the
// notification, when delivery is disabled, or when this server refused the URL or the response
// (a retry would be refused again). A rejected pushkey is never retried; see
// pushkey_was_rejected.
[[nodiscard]] auto push_delivery_should_retry(PushGatewayResult const& result) noexcept -> bool;

// The notifications waiting to be tried again. Thread-safe: delivery tasks schedule retries and
// drop rejected pushkeys, and the retry job takes the due ones, each under this queue's own mutex
// (never runtime.mutex). Holds no network state; the caller sends.
class PushRetryQueue final
{
public:
    PushRetryQueue() = default;
    ~PushRetryQueue() = default;
    PushRetryQueue(PushRetryQueue const&) = delete;
    PushRetryQueue(PushRetryQueue&&) = delete;
    auto operator=(PushRetryQueue const&) -> PushRetryQueue& = delete;
    auto operator=(PushRetryQueue&&) -> PushRetryQueue& = delete;

    // Queues `retry`, whose attempt number `retry.failed_attempts` has just failed, for
    // `now + push_retry_backoff(failed_attempts)`, then calls the wake hook.
    [[nodiscard]] auto schedule(PushRetry retry, std::chrono::steady_clock::time_point now) -> PushRetryAdmission;

    // Removes and returns up to `max` retries due at `now`, one recipient's at a time in turn
    // (F-81, ADR-0410): the first of each recipient with a due retry, earliest-due recipient
    // first, then the second of each, and so on. Within a recipient the earliest due comes first.
    // Senders take turns as well (ADR-0978): the next retry is the one whose recipient and sender
    // have had the fewest turns between them.
    [[nodiscard]] auto take_due(std::chrono::steady_clock::time_point now, std::size_t max) -> std::vector<PushRetry>;

    // Puts back a retry that take_due returned but that was not attempted (the batch ran out of
    // time, or the job is stopping), with its due time and attempt count unchanged. Takes no wake
    // and is not refused: it was counted against the bounds when it was queued, so the queue
    // exceeds them by at most the size of one batch until that batch has been sent.
    auto return_untried(PushRetry retry) -> void;

    // Drops the queued retries to one pusher of `user_id`, which has been removed. Returns how many.
    auto drop_pusher(std::string_view user_id, std::string_view app_id, std::string_view pushkey) -> std::size_t;

    // Drops every queued retry to (`app_id`, `pushkey`), which the gateway has rejected ("Homeservers
    // must cease sending notification requests for these pushkeys"). Returns how many were dropped.
    auto drop_pushkey(std::string_view app_id, std::string_view pushkey) -> std::size_t;

    // When the earliest queued retry is due, or nullopt when none is queued.
    [[nodiscard]] auto next_due() const -> std::optional<std::chrono::steady_clock::time_point>;

    [[nodiscard]] auto size() const -> std::size_t;

    // Called, under this queue's mutex, after each queued retry; the retry job installs its
    // PeriodicJob::wake here and clears it (an empty function) before it stops.
    auto set_wake(std::function<void()> wake) -> void;

private:
    // Drops the newest retry of the sender with the most of those `counts` accepts, if that is more than `sent_by`
    // has. Called with the mutex held.
    [[nodiscard]] auto displace_for(std::string_view sent_by, std::function<bool(PushRetry const&)> const& counts)
        -> bool;

    mutable std::mutex mutex_{};
    std::vector<PushRetry> entries_{};
    std::function<void()> wake_{};
};

} // namespace merovingian::push
