// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PushDispatch.hpp"

#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/PushRetry.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/push/GatewayCircuitBreaker.hpp"
#include "merovingian/push/PushBatchAdmission.hpp"
#include "merovingian/push/PushGatewayClient.hpp"
#include "merovingian/push/PushWaitingLine.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace merovingian::homeserver
{
namespace
{

    // One batch counted against the whole budget and against its recipient's share of it.
    class PushDeliveryPermit final
    {
    public:
        PushDeliveryPermit(std::atomic<std::size_t>& global,
                           std::shared_ptr<std::atomic<std::size_t>> // SHARED_PTR: reviewed - permit lifetime.
                               recipient) noexcept
            : global_{global}
            , recipient_{std::move(recipient)}
        {
            ++global_.get();
            ++*recipient_;
        }

        ~PushDeliveryPermit() noexcept
        {
            if (active_)
            {
                --*recipient_;
                --global_.get();
            }
        }

        PushDeliveryPermit(PushDeliveryPermit const&) = delete;
        auto operator=(PushDeliveryPermit const&) -> PushDeliveryPermit& = delete;
        PushDeliveryPermit(PushDeliveryPermit&& other) noexcept
            : global_{other.global_}
            , recipient_{std::move(other.recipient_)}
            , active_{std::exchange(other.active_, false)}
        {
        }
        auto operator=(PushDeliveryPermit&&) -> PushDeliveryPermit& = delete;

    private:
        std::reference_wrapper<std::atomic<std::size_t>> global_;
        std::shared_ptr<std::atomic<std::size_t>> // SHARED_PTR: reviewed - permit lifetime.
            recipient_;
        bool active_{true};
    };

    // What a batch holds while it is sent.
    struct DeliverySlot final
    {
        std::optional<PushDeliveryPermit> permit{};
        std::optional<push::GatewayInFlightLimiter::Slot> hosts{};
    };

    enum class SlotRefusal
    {
        none,
        whole_budget,
        recipient,
        gateway,
    };

    struct SlotOutcome final
    {
        DeliverySlot slot{};
        SlotRefusal refusal{SlotRefusal::none};
    };

    // Only what the operator needs: never fails a stored event, or a delivery task, for a log line.
    auto log_push_drop(std::string_view scope, std::size_t batches) noexcept -> void
    {
        try
        {
            observability::log_diagnostic(
                "rooms", "push.delivery.dropped",
                {
                    {"scope",   std::string{scope},      false},
                    {"batches", std::to_string(batches), false}
            },
                observability::LogEventSeverity::warning);
        }
        // NOLINTNEXTLINE(bugprone-empty-catch): nothing is left to do, and nothing may leave a noexcept function.
        catch (...)
        {
            // Best effort: the drop was most likely an allocation failure itself.
        }
    }

    // A slot for `batch`, or what stands in its way. Called with push_schedule_mutex_ held.
    [[nodiscard]] auto acquire_slot(HomeserverRuntime& runtime, push::WaitingPushBatch const& batch) -> SlotOutcome
    {
        auto const& config = runtime.config.server().push;
        auto const max_in_flight = static_cast<std::size_t>(config.max_in_flight_deliveries);
        if (at_background_task_capacity(runtime.push_delivery_in_flight_, max_in_flight))
        {
            return {{}, SlotRefusal::whole_budget};
        }

        // OUT-3, ADR-0140: a recipient has at most eight batches in flight and, with a budget above one, never all.
        auto const recipient_cap = max_in_flight > 1U ? std::min(std::size_t{8U}, max_in_flight - 1U) : 1U;
        auto& by_user = runtime.push_delivery_in_flight_by_user_;
        std::erase_if(by_user, [](auto const& entry) {
            return entry.second->load() == 0U;
        });
        auto user = by_user.find(batch.recipient);
        if (user != by_user.end() && at_background_task_capacity(*user->second, recipient_cap))
        {
            return {{}, SlotRefusal::recipient};
        }

        // ADR-0634: a share of the budget is kept for batches whose hosts answer, and one host carries an eighth of it,
        // so gateways the pushers' owners chose cannot hold every slot.
        auto const breaker_policy = push::GatewayCircuitBreakerPolicy{
            config.gateway_failure_threshold, std::chrono::seconds{config.gateway_cooldown_seconds}};
        auto const now = std::chrono::steady_clock::now();
        auto const all_reachable =
            batch.every_host_known && runtime.push_gateway_breaker_ != nullptr &&
            std::ranges::all_of(batch.gateway_hosts, [&](std::string const& host) {
                return runtime.push_gateway_breaker_->reachable_recently(host, now, breaker_policy);
            });
        auto admission = runtime.push_batch_admission_->admit(runtime.push_delivery_in_flight_.load(), max_in_flight,
                                                              batch.gateway_hosts, all_reachable);
        if (!admission.slot.has_value())
        {
            return {{},
                    admission.refusal == push::PushBatchRefusal::global_cap ? SlotRefusal::whole_budget
                                                                            : SlotRefusal::gateway};
        }
        if (user == by_user.end())
        {
            auto counter = std::make_shared<std::atomic<std::size_t>>(0U); // SHARED_PTR: reviewed - permit lifetime.
            user = by_user.emplace(batch.recipient, std::move(counter)).first;
        }
        auto outcome = SlotOutcome{};
        outcome.slot.permit.emplace(runtime.push_delivery_in_flight_, user->second);
        outcome.slot.hosts = std::move(admission.slot);
        return outcome;
    }

    // A slot for `batch`, or nullopt after it was moved to the line.
    [[nodiscard]] auto acquire_slot_or_wait(HomeserverRuntime& runtime, push::WaitingPushBatch& batch)
        -> std::optional<DeliverySlot>
    {
        auto const schedule = std::lock_guard{runtime.push_schedule_mutex_};
        auto outcome = acquire_slot(runtime, batch);
        if (outcome.refusal == SlotRefusal::none)
        {
            return std::move(outcome.slot);
        }
        if (auto const dropped = runtime.push_waiting_line_->add(std::move(batch)); dropped > 0U)
        {
            log_push_drop("waiting_line", dropped);
        }
        return std::nullopt;
    }

    // The next waiting batch that may go, with its slot in `slot`. Called with push_schedule_mutex_ held.
    [[nodiscard]] auto take_waiting(HomeserverRuntime& runtime, std::optional<DeliverySlot>& slot)
        -> std::optional<push::WaitingPushBatch>
    {
        using Verdict = push::PushWaitingLine::Verdict;
        // What was refused once in this walk is refused for the rest of it, so a long line costs a lookup for a batch.
        auto refused_recipients = std::unordered_set<std::string>{};
        auto refused_hosts = std::unordered_set<std::string>{};
        return runtime.push_waiting_line_->take([&](push::WaitingPushBatch const& batch) {
            if (refused_recipients.contains(batch.recipient) ||
                std::ranges::any_of(batch.gateway_hosts, [&refused_hosts](std::string const& host) {
                    return refused_hosts.contains(host);
                }))
            {
                return Verdict::pass;
            }
            auto outcome = acquire_slot(runtime, batch);
            switch (outcome.refusal)
            {
            case SlotRefusal::whole_budget:
                return Verdict::stop;
            case SlotRefusal::recipient:
                refused_recipients.insert(batch.recipient);
                return Verdict::pass;
            case SlotRefusal::gateway:
                if (batch.gateway_hosts.size() == 1U)
                {
                    refused_hosts.insert(batch.gateway_hosts.front());
                }
                return Verdict::pass;
            case SlotRefusal::none:
                break;
            }
            slot.emplace(std::move(outcome.slot));
            return Verdict::take;
        });
    }

    // Sends one batch. Each delivery is one attempt_push_delivery: an open circuit, or a failure the spec says to
    // retry, goes to the retry queue (R14, ADR-0206), and a rejected pushkey loses its pusher and its queued retries.
    auto send_batch(HomeserverRuntime& runtime, push::WaitingPushBatch batch, bool has_waited) -> void
    {
        auto client = push::PushGatewayClient{
            *runtime.outbound_client, *runtime.cached_discovery, runtime.config.server().push,
            &runtime.test_forced_push_gateway_resolution, std::ref(*runtime.push_gateway_in_flight_)};
        // F-79 (ADR-0409): this batch holds a slot until it ends, and each attempt can take the whole timeout. Past the
        // deadline the pushers not yet reached are queued for retry instead of being contacted now, so the slot is held
        // for the deadline and one attempt, not for as many timeouts as the recipient has pushers.
        auto const started = std::chrono::steady_clock::now();
        auto const deadline = push_batch_deadline(runtime.config.server().push);
        for (auto& delivery : batch.deliveries)
        {
            if (has_waited && !pusher_still_registered(runtime, delivery))
            {
                continue;
            }
            auto const now = std::chrono::steady_clock::now();
            if (now - started >= deadline)
            {
                defer_push_delivery(runtime, std::move(delivery), now);
                continue;
            }
            attempt_push_delivery(runtime, client, std::move(delivery), now);
        }
    }

    // The body of a delivery task: sends `batch`, then the waiting ones that its slot, once free, lets go. The slot is
    // given back and the next batch chosen under one hold of the mutex that adds to the line, so a batch is never added
    // as the last task leaves.
    auto run_delivery_task(HomeserverRuntime& runtime, push::WaitingPushBatch batch, DeliverySlot first_slot) -> void
    {
        auto next = std::optional<push::WaitingPushBatch>{std::move(batch)};
        auto slot = std::optional<DeliverySlot>{std::move(first_slot)};
        for (auto has_waited = false; next.has_value(); has_waited = true)
        {
            try
            {
                send_batch(runtime, std::move(*next), has_waited);
            }
            catch (std::exception const&)
            {
                log_push_drop("delivery", 1U);
            }
            next.reset();
            auto const schedule = std::lock_guard{runtime.push_schedule_mutex_};
            slot.reset();
            try
            {
                next = take_waiting(runtime, slot);
            }
            catch (std::exception const&)
            {
                // Out of memory: the batches still wait, for the next task that ends or the next event.
                log_push_drop("allocation", 0U);
            }
        }
    }

    // Starts a task for `batch`, which holds `slot`. Called with orphan_futures_mutex_ held.
    auto start_delivery_task(HomeserverRuntime& runtime, push::WaitingPushBatch batch, DeliverySlot slot) -> void
    {
        // Reserved before the launch: parking the future then allocates nothing, so an allocation failure cannot wait
        // for a running task while the caller holds runtime.mutex.
        runtime.orphan_futures_.reserve(runtime.orphan_futures_.size() + 1U);
        runtime.orphan_futures_.push_back(
            std::async(std::launch::async, [&runtime, batch = std::move(batch), slot = std::move(slot)]() mutable {
                run_delivery_task(runtime, std::move(batch), std::move(slot));
            }));
    }

} // namespace

auto dispatch_push_batches(HomeserverRuntime& runtime, std::vector<push::WaitingPushBatch> batches) -> void
{
    if (runtime.push_waiting_line_ == nullptr || runtime.push_batch_admission_ == nullptr)
    {
        return;
    }
    // Lock order: orphan_futures_mutex_, then push_schedule_mutex_. A delivery task takes only the second.
    auto const orphan_lock = std::lock_guard{runtime.orphan_futures_mutex_};
    reap_completed_futures(runtime.orphan_futures_);
    for (auto& batch : batches)
    {
        try
        {
            if (auto slot = acquire_slot_or_wait(runtime, batch); slot.has_value())
            {
                start_delivery_task(runtime, std::move(batch), std::move(*slot));
            }
        }
        catch (std::exception const&)
        {
            // No memory, or no thread. The slot, if there was one, is given back as the exception passes.
            log_push_drop("admission", 1U);
        }
    }
    // Every batch that waits is stopped by one being sent, whose task will take it. A task that could not start, or
    // that found no memory, breaks that, so look once more.
    try
    {
        auto slot = std::optional<DeliverySlot>{};
        auto left_behind = std::optional<push::WaitingPushBatch>{};
        {
            auto const schedule = std::lock_guard{runtime.push_schedule_mutex_};
            left_behind = take_waiting(runtime, slot);
        }
        if (left_behind.has_value() && slot.has_value())
        {
            start_delivery_task(runtime, std::move(*left_behind), std::move(*slot));
        }
    }
    catch (std::exception const&)
    {
        log_push_drop("admission", 1U);
    }
}

} // namespace merovingian::homeserver
