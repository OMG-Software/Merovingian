// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PushRetry.hpp"

#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <mutex>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    // Push delivery has always logged under the rooms logger (RoomService.cpp).
    auto log_push(std::string_view event, std::vector<observability::StructuredLogField> fields,
                  observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("rooms", event, fields, severity);
    }

    // The queue was full, and a retry of the sender with the most in it was dropped for `recipient`'s (ADR-0978).
    auto log_displaced_retry(std::string const& recipient) -> void
    {
        log_push("push.delivery.retry_displaced",
                 {
                     {"for_recipient", recipient, false}
        },
                 observability::LogEventSeverity::warning);
    }

    // Counts the attempt that just failed and queues the next one, or gives up.
    auto schedule_retry(HomeserverRuntime& runtime, push::PushRetry delivery, std::chrono::steady_clock::time_point now)
        -> void
    {
        ++delivery.failed_attempts;
        auto const user_id = delivery.user_id;
        auto const attempts = std::to_string(delivery.failed_attempts);
        auto const admission = runtime.push_retry_queue_ == nullptr
                                   ? push::PushRetryAdmission::queue_full
                                   : runtime.push_retry_queue_->schedule(std::move(delivery), now);
        switch (admission)
        {
        case push::PushRetryAdmission::queued_in_place_of_another:
            log_displaced_retry(user_id);
            [[fallthrough]];
        case push::PushRetryAdmission::queued:
            log_push("push.delivery.retry_scheduled",
                     {
                         {"recipient", user_id,  false},
                         {"attempts",  attempts, false}
            });
            break;
        case push::PushRetryAdmission::gave_up:
            log_push("push.delivery.gave_up",
                     {
                         {"recipient", user_id,  false},
                         {"attempts",  attempts, false}
            },
                     observability::LogEventSeverity::warning);
            break;
        case push::PushRetryAdmission::queue_full:
            log_push("push.delivery.retry_dropped",
                     {
                         {"recipient", user_id,  false},
                         {"attempts",  attempts, false}
            },
                     observability::LogEventSeverity::warning);
            break;
        }
    }

} // namespace

auto pusher_still_registered(HomeserverRuntime& runtime, push::PushRetry const& delivery) -> bool
{
    auto const guard = RuntimeLock{runtime.mutex};
    // A deactivated account keeps no pusher, and a retry queued before it was deactivated must
    // not outlive it (F-80), as EmailPush.cpp's prepare_email does not mail one.
    if (!asserted_user_is_active(runtime, delivery.user_id))
    {
        return false;
    }
    auto const pushers = database::list_pushers_for_user(runtime.database.persistent_store, delivery.user_id);
    return std::ranges::any_of(pushers, [&delivery](database::PersistentPusher const& pusher) {
        return pusher.app_id == delivery.app_id && pusher.pushkey == delivery.pushkey &&
               pusher.data_url == delivery.gateway_url;
    });
}

auto push_batch_deadline(config::PushConfig const& config) noexcept -> std::chrono::seconds
{
    return std::chrono::seconds{config.total_timeout_seconds} * 2;
}

auto push_retry_config(config::PushConfig config) noexcept -> config::PushConfig
{
    config.total_timeout_seconds =
        std::min(config.total_timeout_seconds, static_cast<std::uint32_t>(push_retry_total_timeout.count()));
    config.connect_timeout_seconds =
        std::min(config.connect_timeout_seconds, static_cast<std::uint32_t>(push_retry_connect_timeout.count()));
    return config;
}

auto defer_push_delivery(HomeserverRuntime& runtime, push::PushRetry delivery,
                         std::chrono::steady_clock::time_point now) -> void
{
    auto const user_id = delivery.user_id;
    auto const admission = runtime.push_retry_queue_ == nullptr
                               ? push::PushRetryAdmission::queue_full
                               : runtime.push_retry_queue_->schedule(std::move(delivery), now);
    if (admission == push::PushRetryAdmission::queued_in_place_of_another)
    {
        log_displaced_retry(user_id);
    }
    auto const is_queued = admission == push::PushRetryAdmission::queued ||
                           admission == push::PushRetryAdmission::queued_in_place_of_another;
    log_push(is_queued ? "push.delivery.deferred" : "push.delivery.retry_dropped",
             {
                 {"recipient", user_id, false}
    },
             observability::LogEventSeverity::warning);
}

auto attempt_push_delivery(HomeserverRuntime& runtime, push::PushGatewayClient& client, push::PushRetry delivery,
                           std::chrono::steady_clock::time_point now) -> void
{
    // A failure is scheduled from when it happened: `now` plus the time this attempt has taken. A
    // gateway can take its whole timeout to answer with an error, which would otherwise use up the
    // backoff before the retry is queued.
    auto const attempt_started = std::chrono::steady_clock::now();
    auto const failed_at = [&now, attempt_started]() {
        return now + (std::chrono::steady_clock::now() - attempt_started);
    };
    auto const& push_config = runtime.config.server().push;
    auto const breaker_policy = push::GatewayCircuitBreakerPolicy{
        push_config.gateway_failure_threshold, std::chrono::seconds{push_config.gateway_cooldown_seconds}};
    // OUT-3, ADR-0151: a host that keeps failing is skipped for a cooldown, so its stalled requests
    // stop holding delivery capacity. The skipped notification is retried like a failed one.
    auto const host = push::push_gateway_host(delivery.gateway_url);
    // CASA 7.1.2, ADR-0889: a pusher stored before its host was taken off server.push.allowed_gateway_hosts. Judged
    // before the circuit, so an open circuit never queues it. Nothing is sent, retried or counted against the host:
    // only the operator can make it deliverable again. notify() checks the same list.
    if (!push::push_gateway_host_is_allowed(delivery.gateway_url, push_config.allowed_gateway_hosts))
    {
        log_push("push.delivery.gateway_not_allowed",
                 {
                     {"gateway_host", host.value_or(std::string{}), false},
                     {"recipient",    delivery.user_id,             false}
        },
                 observability::LogEventSeverity::warning);
        return;
    }
    if (host.has_value() && runtime.push_gateway_breaker_ != nullptr &&
        !runtime.push_gateway_breaker_->allow(*host, std::chrono::steady_clock::now(), breaker_policy))
    {
        log_push("push.delivery.circuit_open",
                 {
                     {"gateway_host", *host,            false},
                     {"recipient",    delivery.user_id, false}
        },
                 observability::LogEventSeverity::warning);
        schedule_retry(runtime, std::move(delivery), failed_at());
        return;
    }
    auto const result = client.notify(delivery.gateway_url, delivery.notification);
    // ADR-0151: an unreachable host counts toward its circuit, and an HTTP answer, a 5xx included,
    // shows the shared host is reachable. ADR-0409 (F-79): unless the answer was slow, taking more
    // than half the total timeout. Such a host holds a delivery slot as long as one that never
    // answers, and a hostile gateway can answer just inside the timeout for ever; unlike a 5xx, one
    // user's pusher data cannot easily make a shared host slow.
    auto const elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - attempt_started);
    if (auto const outcome = push::gateway_circuit_outcome(result, elapsed, client.total_timeout());
        host.has_value() && runtime.push_gateway_breaker_ != nullptr &&
        outcome != push::GatewayCircuitOutcome::not_attempted)
    {
        if (outcome == push::GatewayCircuitOutcome::slow_answer)
        {
            log_push("push.delivery.slow_gateway",
                     {
                         {"gateway_host", *host,                           false},
                         {"elapsed_ms",   std::to_string(elapsed.count()), false}
            },
                     observability::LogEventSeverity::warning);
        }
        if (outcome == push::GatewayCircuitOutcome::unproven_answer)
        {
            // C48: answered, but not promptly: no failure, and no claim on the delivery budget's reserve.
            runtime.push_gateway_breaker_->record_unproven_answer(*host);
        }
        else
        {
            runtime.push_gateway_breaker_->record(*host, outcome == push::GatewayCircuitOutcome::reachable,
                                                  std::chrono::steady_clock::now(), breaker_policy);
        }
    }
    // Spec: "Homeservers must cease sending notification requests for these pushkeys and remove the
    // associated pushers." That includes the retries already queued for the pushkey.
    if (push::pushkey_was_rejected(result, delivery.pushkey))
    {
        {
            auto const guard = RuntimeLock{runtime.mutex};
            std::ignore = database::delete_pusher(runtime.database.persistent_store, delivery.user_id, delivery.app_id,
                                                  delivery.pushkey);
        }
        if (runtime.push_retry_queue_ != nullptr)
        {
            std::ignore = runtime.push_retry_queue_->drop_pushkey(delivery.app_id, delivery.pushkey);
        }
        return;
    }
    if (push::push_delivery_should_retry(result))
    {
        schedule_retry(runtime, std::move(delivery), failed_at());
    }
}

auto retry_due_push_deliveries(HomeserverRuntime& runtime, StopFlag const& stop,
                               std::chrono::steady_clock::time_point now, std::chrono::milliseconds budget)
    -> std::chrono::milliseconds
{
    auto const idle = std::chrono::milliseconds{push_retry_idle_delay};
    if (runtime.push_retry_queue_ == nullptr)
    {
        return idle;
    }
    auto due = runtime.push_retry_queue_->take_due(now, push_retry_batch);
    // A batch can take up to its size times the gateway timeout. Time spent in it is added to `now`,
    // so a failure late in the batch is scheduled from when it failed and the next wait is not cut
    // short by the time the batch took.
    auto const batch_started = std::chrono::steady_clock::now();
    auto const current = [&now, batch_started]() {
        return now + (std::chrono::steady_clock::now() - batch_started);
    };
    if (!due.empty() && (runtime.outbound_client == nullptr || runtime.cached_discovery == nullptr))
    {
        // Nothing can be sent from here: keep what was taken.
        for (auto& delivery : due)
        {
            runtime.push_retry_queue_->return_untried(std::move(delivery));
        }
    }
    else if (!due.empty())
    {
        // F-81 (ADR-0410): a retry waits no longer than push_retry_total_timeout, so a gateway that
        // answers slowly costs the one retry thread a few seconds an attempt, not 30.
        auto const retry_config = push_retry_config(runtime.config.server().push);
        auto client = push::PushGatewayClient{*runtime.outbound_client, *runtime.cached_discovery, retry_config,
                                              &runtime.test_forced_push_gateway_resolution,
                                              std::ref(*runtime.push_gateway_in_flight_)};
        for (auto& delivery : due)
        {
            // Out of time, or stopping: no more attempts start, and the retries not reached stay
            // queued (not lost) for the next call, which takes them again, earliest due first.
            if (stop.stop_requested() || std::chrono::steady_clock::now() - batch_started >= budget)
            {
                runtime.push_retry_queue_->return_untried(std::move(delivery));
                continue;
            }
            if (!pusher_still_registered(runtime, delivery))
            {
                log_push("push.delivery.retry_abandoned",
                         {
                             {"recipient", delivery.user_id,       false},
                             {"reason",    "pusher no longer set", false}
                });
                continue;
            }
            attempt_push_delivery(runtime, client, std::move(delivery), current());
        }
    }
    auto const next = runtime.push_retry_queue_->next_due();
    if (!next.has_value())
    {
        return idle;
    }
    auto const wait = std::chrono::duration_cast<std::chrono::milliseconds>(*next - current());
    return std::clamp(wait, std::chrono::milliseconds{std::chrono::seconds{1}}, idle);
}

} // namespace merovingian::homeserver
