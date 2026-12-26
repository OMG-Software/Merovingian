// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/federation/DispatchWorker.hpp"

#include "merovingian/core/DestinationDomain.hpp"
#include "merovingian/database/FederationDestinationStore.hpp"
#include "merovingian/federation/CachedServerDiscovery.hpp"
#include "merovingian/federation/DiscoveryCachePolicy.hpp"
#include "merovingian/federation/DispatchDestinationRecord.hpp"
#include "merovingian/federation/DispatchDomainRecord.hpp"
#include "merovingian/federation/DispatchEvictionPlan.hpp"
#include "merovingian/federation/DispatchQueueEntry.hpp"
#include "merovingian/federation/DispatchTurn.hpp"
#include "merovingian/federation/DispatchTurnState.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/DispatchWorkerSummary.hpp"
#include "merovingian/federation/OutboundCall.hpp"
#include "merovingian/federation/OutboundTransactionResult.hpp"
#include "merovingian/federation/OutboundTransactionSupport.hpp"
#include "merovingian/federation/Security.hpp"
#include "merovingian/federation/ServerDiscovery.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::federation
{
namespace
{

    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("dispatch_worker", event, fields, severity);
    }

    // Why the bounds of the queue refuse a transaction. All but the first can be helped by making room.
    constexpr auto destination_full = std::string_view{"destination queue share reached"};
    constexpr auto queue_full = std::string_view{"queue depth limit reached"};
    constexpr auto domain_full = std::string_view{"domain's queue share reached"};
    constexpr auto replaceable_share_full = std::string_view{"the share of replaceable transactions is reached"};
    constexpr auto domain_unproven_full =
        std::string_view{"domain's share of the unproven destinations' share reached"};
    constexpr auto unproven_share_full = std::string_view{"unproven destinations' share reached"};

    // What `replaceable` transactions may take of a bound: all but a quarter, which stays for events (ADR-0963).
    [[nodiscard]] constexpr auto replaceable_share_of(std::size_t bound) noexcept -> std::size_t
    {
        return bound - bound / 4U;
    }

    // How long a class of transactions waits while others go before its turn comes (ADR-0946). An event for every
    // server of a large room is delivered well within it, so ordinary load keeps the order of DispatchTurn.
    constexpr auto turn_wait_ms = std::uint64_t{60'000U};

    // How often the rows waiting for a place are looked at when no slot was given back: a destination's backoff can
    // end, or its transactions pass, without one.
    constexpr auto parked_look_interval_ms = std::uint64_t{1'000U};

    auto log_rejected(DispatchQueueEntry const& entry, std::string_view reason) -> void
    {
        log_diagnostic("enqueue.rejected", {
                                               {"transaction_id", entry.transaction.transaction_id, false},
                                               {"destination",    entry.transaction.destination,    false},
                                               {"reason",         std::string{reason},              false}
        });
    }

    // The longest server name a destination may have. An ID is at most 255 bytes, its server name included.
    constexpr auto max_destination_bytes = std::size_t{255U};

    // Whether a transaction could ever be sent to `destination`. Discovery refuses an invalid name too, but only after
    // the name has been queued, stored and remembered (ADR-0947).
    [[nodiscard]] auto destination_is_valid(std::string_view destination) noexcept -> bool
    {
        return destination.size() <= max_destination_bytes && server_name_is_valid(destination);
    }

    [[nodiscard]] auto transaction_is_well_formed(OutboundTransaction const& transaction) noexcept -> bool
    {
        return !transaction.transaction_id.empty() && !transaction.destination.empty() && !transaction.method.empty() &&
               !transaction.target.empty() && !transaction.origin.empty() && !transaction.body.empty();
    }

    [[nodiscard]] auto to_persistent_transaction(OutboundTransaction const& transaction)
        -> database::PersistentFederationTransaction
    {
        return {transaction.transaction_id, transaction.destination, transaction.method,
                transaction.target,         transaction.origin,      transaction.origin_server_ts,
                transaction.body,           transaction.retry_count, transaction.next_retry_ts};
    }

    [[nodiscard]] auto to_outbound_transaction(database::PersistentFederationTransaction const& transaction)
        -> OutboundTransaction
    {
        return {transaction.transaction_id, transaction.server_name, transaction.method,
                transaction.target,         transaction.origin,      transaction.origin_server_ts,
                transaction.body,           transaction.retry_count, transaction.next_retry_ts};
    }

    [[nodiscard]] auto to_persistent_destination(FederationDestination const& destination)
        -> database::PersistentFederationDestination
    {
        return {destination.server_name, destination.state, destination.retry_after_ts, destination.last_success_ts,
                destination.consecutive_failures};
    }

    [[nodiscard]] auto to_federation_destination(database::PersistentFederationDestination const& destination)
        -> FederationDestination
    {
        return {destination.server_name, destination.retry_after_ts, destination.last_success_ts,
                destination.consecutive_failures, destination.state};
    }

    [[nodiscard]] auto default_now_ms() -> std::uint64_t
    {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
    }

    auto default_sleep_for(std::chrono::milliseconds duration) -> void
    {
        std::this_thread::sleep_for(duration);
    }

    // A 4xx other than 408 and 429 says no, and would say no again. The rule of an invite's direct offer (ADR-0293).
    [[nodiscard]] auto is_final_refusal(OutboundTransactionResult const& result) noexcept -> bool
    {
        return result.sent && result.http_status >= 400U && result.http_status < 500U && result.http_status != 408U &&
               result.http_status != 429U;
    }

    [[nodiscard]] auto turn_of(DispatchQueueEntry const& entry,
                               DispatchDestinationRecord const& record) noexcept -> DispatchTurn
    {
        auto const invite = !entry.send;
        if (!invite && record.slow)
        {
            return DispatchTurn::slow;
        }
        if (!invite && record.proven())
        {
            return DispatchTurn::proven;
        }
        if (record.answered())
        {
            return DispatchTurn::answered;
        }
        return tried_in_vain(entry, record) ? DispatchTurn::unanswered : DispatchTurn::untried;
    }

    // Adds `more` to the ascending `positions`, which stay ascending and without a repeat.
    auto add_positions(std::vector<std::size_t>& positions, std::vector<std::size_t> const& more) -> void
    {
        if (more.empty())
        {
            return;
        }
        positions.insert(positions.end(), more.begin(), more.end());
        std::ranges::sort(positions);
        auto const repeats = std::ranges::unique(positions);
        positions.erase(repeats.begin(), repeats.end());
    }

    // The positions of the transactions with one of `ids`, ascending.
    [[nodiscard]] auto positions_of_ids(std::deque<DispatchQueueEntry> const& entries,
                                        std::unordered_set<std::string> const& ids) -> std::vector<std::size_t>
    {
        auto positions = std::vector<std::size_t>{};
        for (auto position = std::size_t{0U}; !ids.empty() && position < entries.size(); ++position)
        {
            if (ids.contains(entries[position].transaction.transaction_id))
            {
                positions.push_back(position);
            }
        }
        return positions;
    }

    // Removes the entries at `positions`, which are ascending, in one pass.
    auto erase_positions(std::deque<DispatchQueueEntry>& entries, std::vector<std::size_t> const& positions) -> void
    {
        auto next = positions.begin();
        auto kept = std::size_t{0U};
        for (auto position = std::size_t{0U}; position < entries.size(); ++position)
        {
            if (next != positions.end() && *next == position)
            {
                ++next;
                continue;
            }
            if (kept != position)
            {
                entries[kept] = std::move(entries[position]);
            }
            ++kept;
        }
        entries.resize(kept);
    }

} // namespace

DispatchWorker::DispatchWorker(DispatchWorkerConfig config, http::OutboundClient& client, DispatchResolver resolver,
                               DispatchClock now_ms, DispatchSleep sleep_for,
                               database::PersistentStore* persistent_store)
    : config_{std::move(config)}
    , client_{client}
    , resolver_{std::move(resolver)}
    , now_ms_{now_ms ? std::move(now_ms) : DispatchClock{default_now_ms}}
    , sleep_for_{sleep_for ? std::move(sleep_for) : DispatchSleep{default_sleep_for}}
    , persistent_store_{persistent_store}
{
}

DispatchWorker::~DispatchWorker()
{
    request_shutdown();
    join();
}

auto DispatchWorker::enqueue(OutboundTransaction transaction) -> bool
{
    auto batch = std::vector<OutboundTransaction>{};
    batch.push_back(std::move(transaction));
    return enqueue_batch(std::move(batch)).front();
}

auto DispatchWorker::enqueue_batch(std::vector<OutboundTransaction> batch) -> std::vector<bool>
{
    auto accepted = std::vector<bool>(batch.size(), false);
    // The batch's admissible members, each with its position in `batch`. A transaction the shape or the policy refuses
    // is refused alone, as before; only a failed commit refuses all that were admitted.
    auto admissible = std::vector<std::pair<std::size_t, DispatchQueueEntry>>{};
    for (auto position = std::size_t{0U}; position < batch.size(); ++position)
    {
        auto& transaction = batch[position];
        if (!transaction_is_well_formed(transaction))
        {
            log_diagnostic("enqueue.rejected", {
                                                   {"transaction_id", transaction.transaction_id, false},
                                                   {"destination",    transaction.destination,    false},
                                                   {"reason",         "transaction is malformed", false}
            });
            continue;
        }
        if (!destination_is_valid(transaction.destination))
        {
            // The name is not logged: it can be as long as the request that named it.
            log_diagnostic("enqueue.rejected",
                           {
                               {"transaction_id",    transaction.transaction_id,                     false},
                               {"destination_bytes", std::to_string(transaction.destination.size()), false},
                               {"reason",            "destination is not a valid server name",       false}
            });
            continue;
        }
        if (config_.destination_refusal)
        {
            if (auto const refusal = config_.destination_refusal(transaction.destination); !refusal.empty())
            {
                log_diagnostic("enqueue.rejected", {
                                                       {"transaction_id", transaction.transaction_id, false},
                                                       {"destination",    transaction.destination,    false},
                                                       {"reason",         refusal,                    false}
                });
                auto lock = std::lock_guard{mutex_};
                ++summary_.rejected;
                continue;
            }
        }
        // Reads the body, so before mutex_ is taken.
        auto entry =
            make_dispatch_queue_entry(std::move(transaction), admissible.empty() ? nullptr : &admissible.back().second);
        admissible.emplace_back(position, std::move(entry));
    }
    if (admissible.empty())
    {
        return accepted;
    }
    {
        auto lock = std::lock_guard{mutex_};
        if (shutdown_requested_.load())
        {
            for (auto const& [position, entry] : admissible)
            {
                log_rejected(entry, "worker is shutting down");
            }
            return accepted;
        }
        auto const now = now_ms_();
        // Older rows first, or a newer transaction would take the slot that one of them waits for.
        if (parked_may_fit_ && !pending_replay_.empty())
        {
            std::ignore = top_up_replay_locked();
        }
        // Each admitted member takes its slots at once, so the bounds count it for the batch's later members. They are
        // given back if it is not queued after all.
        auto taken = std::vector<std::size_t>{};
        auto given_room = std::vector<std::size_t>{};
        auto refused = std::vector<DispatchQueueEntry const*>{};
        auto const refuse = [this, &refused](DispatchQueueEntry const& entry, std::string_view reason) {
            log_rejected(entry, reason);
            ++summary_.rejected;
            refused.push_back(&entry);
        };
        auto const give_back = [this, &admissible](std::vector<std::size_t> const& members) {
            auto destinations = std::vector<std::string>{};
            for (auto const member : members)
            {
                auto const& entry = admissible[member].second;
                queued_slots_ -= entry.slots;
                release_slots_locked(entry);
                destinations.push_back(entry.transaction.destination);
            }
            forget_finished_locked(destinations);
        };
        auto plan = std::optional<DispatchEvictionPlan>{};
        for (auto member = std::size_t{0U}; member < admissible.size(); ++member)
        {
            auto& entry = admissible[member].second;
            // Read by the age limit and by the order of an invite and its withdrawal, also after a restart, so no two
            // are equal and none goes back with the clock. The transaction's body carries its own timestamp, set when
            // it is sent.
            if (entry.transaction.origin_server_ts.empty())
            {
                last_admitted_at_ = std::max(now, last_admitted_at_ + 1U);
                entry.admitted_at = last_admitted_at_;
                entry.transaction.origin_server_ts = std::to_string(last_admitted_at_);
            }
            auto refusal = admission_refusal_locked(entry, now);
            if (!refusal.empty())
            {
                refusal = make_room_locked(entry, now, plan);
                if (refusal.empty())
                {
                    given_room.push_back(member);
                }
            }
            if (!refusal.empty())
            {
                refuse(entry, refusal);
                continue;
            }
            take_slots_locked(entry);
            if (plan.has_value())
            {
                plan->count_admitted(entry, record_locked(entry.transaction.destination));
            }
            taken.push_back(member);
        }
        if (plan.has_value() && !evict_locked(*plan, "made room for a destination without a place"))
        {
            // What was to go stays, so there is no room after all.
            give_back(given_room);
            for (auto const member : given_room)
            {
                std::erase(taken, member);
                refuse(admissible[member].second, "failed to make room");
            }
        }
        // One commit for the batch (ADR-0441): every row is durable before any can be sent, and a failure leaves
        // none of them in the database or the queue.
        if (persistent_store_ != nullptr && !taken.empty())
        {
            auto rows = std::vector<database::PersistentFederationTransaction>{};
            rows.reserve(taken.size());
            for (auto const member : taken)
            {
                rows.push_back(to_persistent_transaction(admissible[member].second.transaction));
            }
            if (!database::store_federation_transactions(*persistent_store_, std::move(rows)))
            {
                give_back(taken);
                for (auto const member : taken)
                {
                    log_rejected(admissible[member].second, "failed to persist transaction");
                    refused.push_back(&admissible[member].second);
                }
                taken.clear();
            }
        }
        // What they withdraw must not be delivered either, now that the withdrawal will not be.
        std::ignore = drop_withdrawn_invites_locked(refused);
        auto swapped = false;
        for (auto const member : taken)
        {
            auto& [position, entry] = admissible[member];
            accepted[position] = true;
            auto const& record = record_locked(entry.transaction.destination);
            if (entry.send && record.oldest_parked_send.has_value())
            {
                // An older one of the same server waits for a place: it gets this one's, and this one waits in its
                // stead, so the server's transactions keep their order and no more of them are parked than before.
                queued_slots_ -= entry.slots;
                release_slots_locked(entry);
                park_locked(std::move(entry));
                swapped = true;
                continue;
            }
            insert_in_order_locked(std::move(entry));
            ++summary_.enqueued;
            ++summary_.pending;
        }
        if (swapped)
        {
            std::ignore = top_up_replay_locked();
        }
    }
    cv_.notify_all();
    return accepted;
}

auto make_dispatch_resolver(ServerDiscoveryNetwork* network, CachedServerDiscovery* cached,
                            std::uint32_t timeout_seconds) -> DispatchResolver
{
    return [network, cached, timeout_seconds](std::string_view server_name) -> std::optional<ServerDiscoveryResult> {
        if (cached == nullptr && network == nullptr)
        {
            return std::nullopt;
        }
        // ADR-0749: never a remembered failure. The backoff already paces a failing destination's lookups.
        auto result = cached != nullptr
                          ? cached->discover(server_name, timeout_seconds, DiscoveryCachePolicy::successes_only)
                          : discover_server(server_name, *network, timeout_seconds);
        if (!result.discovery_allowed)
        {
            return std::nullopt;
        }
        return result;
    };
}

auto effective_max_pending_per_destination(DispatchWorkerConfig const& config) noexcept -> std::size_t
{
    if (config.max_pending_per_destination != 0U)
    {
        return config.max_pending_per_destination;
    }
    return std::max<std::size_t>(16U, config.max_queue_depth / 16U);
}

auto effective_max_pending_failing(DispatchWorkerConfig const& config) noexcept -> std::size_t
{
    if (config.max_pending_failing_destinations != 0U)
    {
        return config.max_pending_failing_destinations;
    }
    if (config.max_queue_depth == 0U)
    {
        return std::numeric_limits<std::size_t>::max();
    }
    // Never below one destination's own share: this bound is against many dead peers together, and a single one that
    // fails once must not lose what ADR-0177 lets it hold. Only a queue too small to divide is affected.
    return std::max<std::size_t>(effective_max_pending_per_destination(config), config.max_queue_depth / 2U);
}

auto DispatchWorker::record_locked(std::string const& name) -> DispatchDestinationRecord&
{
    auto const [entry, added] = destinations_.try_emplace(name);
    if (added)
    {
        entry->second.state.server_name = name;
        entry->second.domain = core::destination_domain(name);
    }
    return entry->second;
}

template <typename Change>
auto DispatchWorker::change_record_locked(DispatchDestinationRecord& record, Change const& change) -> void
{
    auto& domain = domains_[record.domain];
    limited_slots_ -= record.limited_slots();
    slow_slots_ -= record.slow_slots();
    replaceable_slots_ -= record.replaceable_slots;
    limited_replaceable_slots_ -= record.limited_replaceable_slots();
    domain.limited_slots -= record.limited_slots();
    domain.slots -= record.held_slots();
    std::invoke(change, record);
    limited_slots_ += record.limited_slots();
    slow_slots_ += record.slow_slots();
    replaceable_slots_ += record.replaceable_slots;
    limited_replaceable_slots_ += record.limited_replaceable_slots();
    domain.limited_slots += record.limited_slots();
    domain.slots += record.held_slots();
    if (domain.slots == 0U)
    {
        domains_.erase(record.domain);
    }
    parked_may_fit_ = true;
}

auto DispatchWorker::take_slots_locked(DispatchQueueEntry const& entry) -> void
{
    change_record_locked(record_locked(entry.transaction.destination), [&entry](DispatchDestinationRecord& changed) {
        (entry.send ? changed.send_slots : changed.invite_slots) += entry.slots;
        changed.replaceable_slots += entry.replaceable ? entry.slots : 0U;
    });
    queued_slots_ += entry.slots;
}

auto DispatchWorker::release_slots_locked(DispatchQueueEntry const& entry) -> void
{
    auto const found = destinations_.find(entry.transaction.destination);
    if (found == destinations_.end())
    {
        return;
    }
    change_record_locked(found->second, [&entry](DispatchDestinationRecord& changed) {
        auto& held = entry.send ? changed.send_slots : changed.invite_slots;
        held -= std::min(held, entry.slots);
        changed.replaceable_slots -= entry.replaceable ? std::min(changed.replaceable_slots, entry.slots) : 0U;
        changed.slow = changed.slow && changed.send_slots > 0U;
    });
}

auto DispatchWorker::list_invite_locked(DispatchQueueEntry const& entry) -> void
{
    if (!entry.send && !entry.memberships.empty())
    {
        record_locked(entry.transaction.destination)
            .waiting_invites.emplace(entry.memberships.front(),
                                     std::pair{entry.admitted_at, entry.transaction.transaction_id});
    }
}

auto DispatchWorker::unlist_invite_locked(DispatchQueueEntry const& entry) -> void
{
    auto const record = destinations_.find(entry.transaction.destination);
    if (entry.send || entry.memberships.empty() || record == destinations_.end())
    {
        return;
    }
    auto& listed = record->second.waiting_invites;
    auto const [first, last] = listed.equal_range(entry.memberships.front());
    auto const same = std::find_if(first, last, [&entry](auto const& invite) {
        return invite.second.second == entry.transaction.transaction_id;
    });
    if (same != last)
    {
        listed.erase(same);
    }
}

auto DispatchWorker::insert_in_order_locked(DispatchQueueEntry entry) -> void
{
    list_invite_locked(entry);
    auto const place = std::ranges::upper_bound(queue_, entry.admitted_at, {}, &DispatchQueueEntry::admitted_at);
    queue_.insert(place, std::move(entry));
}

auto DispatchWorker::requeue_locked(DispatchQueueEntry entry) -> void
{
    // The transaction kept its slots while it was in flight; only the queue's own count takes them again. Before those
    // with an equal stamp, which a row of an older version can have: it was its destination's oldest, and stays so.
    queued_slots_ += entry.slots;
    list_invite_locked(entry);
    auto const place = std::ranges::lower_bound(queue_, entry.admitted_at, {}, &DispatchQueueEntry::admitted_at);
    queue_.insert(place, std::move(entry));
    ++summary_.pending;
}

auto DispatchWorker::requeue_durably_locked(DispatchQueueEntry entry) -> void
{
    // Persist the changed retry state before re-queuing. A persist failure
    // is a hard failure: silently re-queuing would let durable retry
    // state diverge from in-memory state, and on restart the older
    // (or missing) durable row would replace the live one.
    if (persistent_store_ != nullptr &&
        !database::store_federation_transaction(*persistent_store_, to_persistent_transaction(entry.transaction)))
    {
        ++summary_.failed;
        // Not for an invite: its row is still there, and out of the queue nothing would delete it when the invite is
        // withdrawn (ADR-0945). An older retry count does no harm.
        if (entry.send)
        {
            release_slots_locked(entry);
            forget_finished_locked({entry.transaction.destination});
            return;
        }
    }
    requeue_locked(std::move(entry));
}

auto DispatchWorker::park_locked(DispatchQueueEntry entry) -> void
{
    auto& record = record_locked(entry.transaction.destination);
    ++(entry.send ? record.parked_sends : record.parked_invites);
    list_invite_locked(entry);
    pending_replay_.push_back(std::move(entry));
}

auto DispatchWorker::unpark_locked(DispatchQueueEntry const& entry) -> void
{
    unlist_invite_locked(entry);
    if (auto const found = destinations_.find(entry.transaction.destination); found != destinations_.end())
    {
        auto& parked = entry.send ? found->second.parked_sends : found->second.parked_invites;
        parked -= std::min<std::size_t>(parked, 1U);
        if (entry.send)
        {
            found->second.oldest_parked_send.reset();
        }
    }
}

auto DispatchWorker::find_oldest_parked_sends_locked() -> void
{
    for (auto const& row : pending_replay_)
    {
        if (row.send)
        {
            auto& record = record_locked(row.transaction.destination);
            if (!record.oldest_parked_send.has_value())
            {
                record.oldest_parked_send = row.admitted_at;
            }
        }
    }
}

auto DispatchWorker::admission_refusal_locked(DispatchQueueEntry const& entry, std::uint64_t now,
                                              std::size_t given_in_domain) const -> std::string_view
{
    auto const destination_share = effective_max_pending_per_destination(config_);
    auto const limited_share = effective_max_pending_failing(config_);
    auto const found = destinations_.find(entry.transaction.destination);
    auto const unknown = DispatchDestinationRecord{};
    auto const& record = found != destinations_.end() ? found->second : unknown;
    auto const invite = !entry.send;
    if ((invite ? record.invite_slots : record.send_slots) >= destination_share)
    {
        return destination_full;
    }
    auto const limited = invite || !record.proven();
    // Past its backoff a destination that has answered before is due a try, and only a try can show it has recovered.
    // One that has a transaction queued gets its try from that. An invite does not count: it may be waiting for this.
    auto const due_a_try =
        !invite && record.answered() && record.send_slots == 0U && now >= record.state.retry_after_ts;
    // The typing, receipts, presence and device changes of one user go to hundreds of servers. An event that finds no
    // place is not sent again, so other users' events must find one whatever these take (ADR-0963). No room is made for
    // one past this: it would take the place of an older transaction. A destination due a try gets it from these too:
    // nothing else may be sent to it for a long time.
    if (entry.replaceable &&
        (record.replaceable_slots >= replaceable_share_of(destination_share) ||
         (config_.max_queue_depth != 0U && replaceable_slots_ >= replaceable_share_of(config_.max_queue_depth)) ||
         (limited && !due_a_try && limited_replaceable_slots_ >= replaceable_share_of(limited_share))))
    {
        return replaceable_share_full;
    }
    // A domain may hold as many slots as are free, so however many server names it has, the others find room; and what
    // it may hold shrinks as more domains fill the queue. The minimum lets a small queue be used at all.
    auto const domain_minimum = std::max<std::size_t>(16U, destination_share / 8U);
    auto const domain = domains_.find(
        found != destinations_.end() ? record.domain : core::destination_domain(entry.transaction.destination));
    if (domain != domains_.end() && given_in_domain < entry.slots)
    {
        auto const free_slots = [](std::size_t bound, std::size_t used) {
            return bound - std::min(bound, used);
        };
        if (config_.max_queue_depth != 0U &&
            domain->second.slots >= std::max(domain_minimum, free_slots(config_.max_queue_depth, queued_slots_)))
        {
            return domain_full;
        }
        if (limited && !due_a_try &&
            domain->second.limited_slots >= std::max(domain_minimum, free_slots(limited_share, limited_slots_)))
        {
            return domain_unproven_full;
        }
    }
    if (config_.max_queue_depth != 0U && queued_slots_ >= config_.max_queue_depth)
    {
        return queue_full;
    }
    if (limited && !due_a_try && limited_slots_ >= limited_share)
    {
        return unproven_share_full;
    }
    // C20: a destination that answers slowly keeps what it holds, but cannot take the queue.
    if (!invite && record.slow && slow_slots_ >= limited_share)
    {
        return "slow destinations' share reached";
    }
    return {};
}

auto DispatchWorker::make_room_locked(DispatchQueueEntry const& newcomer, std::uint64_t now,
                                      std::optional<DispatchEvictionPlan>& plan) -> std::string_view
{
    auto refusal = admission_refusal_locked(newcomer, now);
    auto const& destination = newcomer.transaction.destination;
    auto const found = destinations_.find(destination);
    auto const known = found != destinations_.end();
    if (known && found->second.held_slots() > 0U)
    {
        return refusal; // it has its place already
    }
    auto const domain = known ? found->second.domain : core::destination_domain(destination);
    auto const answered = known && found->second.answered();
    auto const answers = newcomer.send && known && found->second.proven();
    if (!plan.has_value())
    {
        plan.emplace(queue_, destinations_);
    }
    auto victims = std::vector<std::size_t>{};
    // A domain far above its bound gives only what the newcomer takes: each slot it gives raises the bound by one, so
    // to come below it the domain would have to give about half of what it holds.
    auto given_in_domain = std::size_t{0U};
    while (!refusal.empty())
    {
        auto victim = std::optional<std::size_t>{};
        if (refusal == queue_full || refusal == unproven_share_full)
        {
            // A name that never answered has had its try once it has failed. To hold its place against one that has not
            // would let names nobody runs keep new servers out for as long as they are retried.
            victim = plan->take_tried_in_vain();
            if (!victim.has_value() && answers)
            {
                victim = plan->take_unproven();
            }
            else if (!victim.has_value() && !domains_.contains(domain))
            {
                victim = plan->take_unproven_surplus(newcomer.slots);
            }
        }
        else if (refusal != domain_full && refusal != domain_unproven_full)
        {
            break;
        }
        // The same within its domain, which has only its own share to give: a server there would otherwise be kept out
        // by any number of names under the same domain. What was accepted for a server that answers is never given, and
        // what waits for one that answered before not to a name that never did: anybody can invent those.
        if (!victim.has_value())
        {
            victim = plan->take_tried_in_vain(domain);
        }
        if (!victim.has_value())
        {
            victim = plan->take_unproven(domain, answered);
        }
        if (!victim.has_value())
        {
            break;
        }
        auto const& given = queue_[*victim];
        victims.push_back(*victim);
        queued_slots_ -= given.slots;
        release_slots_locked(given);
        if (record_locked(given.transaction.destination).domain == domain)
        {
            given_in_domain += given.slots;
        }
        refusal = admission_refusal_locked(newcomer, now, given_in_domain);
    }
    if (!refusal.empty())
    {
        // Not enough: nobody loses a place for a newcomer that gets none.
        for (auto const position : victims)
        {
            take_slots_locked(queue_[position]);
        }
        plan->keep(victims);
    }
    return refusal;
}

auto DispatchWorker::evict_locked(DispatchEvictionPlan const& plan, std::string_view reason) -> bool
{
    auto evicted = plan.taken();
    // discard_locked gives the slots back itself, and only once the rows are gone.
    for (auto const position : evicted)
    {
        take_slots_locked(queue_[position]);
    }
    return discard_locked(std::move(evicted), {}, reason);
}

auto DispatchWorker::forget_finished_locked(std::vector<std::string> const& destinations) -> void
{
    auto stored = std::vector<std::string>{};
    for (auto const& name : destinations)
    {
        auto const found = destinations_.find(name);
        if (found == destinations_.end() || found->second.has_work() || found->second.answered())
        {
            continue;
        }
        if (found->second.failing())
        {
            stored.push_back(name); // only an attempt stores a row
        }
        destinations_.erase(found);
    }
    delete_destination_rows_locked(stored);
}

auto DispatchWorker::forget_oldest_answered_locked() -> void
{
    auto idle = std::vector<std::pair<std::uint64_t, std::string_view>>{};
    for (auto const& [name, record] : destinations_)
    {
        if (!record.has_work())
        {
            idle.emplace_back(record.state.last_success_ts, name);
        }
    }
    if (idle.size() <= config_.max_remembered_destinations)
    {
        return;
    }
    auto const surplus = idle.size() - config_.max_remembered_destinations;
    std::ranges::nth_element(idle, idle.begin() + static_cast<std::ptrdiff_t>(surplus));
    auto names = std::vector<std::string>{};
    names.reserve(surplus);
    for (auto index = std::size_t{0U}; index < surplus; ++index)
    {
        names.emplace_back(idle[index].second);
    }
    for (auto const& name : names)
    {
        destinations_.erase(name);
    }
    delete_destination_rows_locked(names);
}

auto DispatchWorker::delete_destination_rows_locked(std::vector<std::string> const& names) -> void
{
    if (persistent_store_ == nullptr || names.empty())
    {
        return;
    }
    if (!database::forget_federation_destinations(*persistent_store_, names))
    {
        // Harmless until the next start, which finds the rows without work and tries again (replay_pending).
        log_diagnostic("destination.forget_failed",
                       {
                           {"count", std::to_string(names.size()), false}
        },
                       observability::LogEventSeverity::warning);
    }
}

auto DispatchWorker::discard_locked(std::vector<std::size_t> queued, std::vector<std::size_t> parked,
                                    std::string_view reason) -> bool
{
    if (queued.empty() && parked.empty())
    {
        return true;
    }
    // A withdrawal does not go without the invite it withdraws, which would then be delivered.
    auto withdrawn = std::unordered_set<std::string>{};
    for (auto const position : queued)
    {
        add_withdrawn_locked(queue_[position], withdrawn);
    }
    for (auto const position : parked)
    {
        add_withdrawn_locked(pending_replay_[position], withdrawn);
    }
    add_positions(queued, positions_of_ids(queue_, withdrawn));
    add_positions(parked, positions_of_ids(pending_replay_, withdrawn));
    if (persistent_store_ != nullptr)
    {
        auto ids = std::vector<std::string>{};
        ids.reserve(queued.size() + parked.size());
        for (auto const position : queued)
        {
            ids.push_back(queue_[position].transaction.transaction_id);
        }
        for (auto const position : parked)
        {
            ids.push_back(pending_replay_[position].transaction.transaction_id);
        }
        // Same rule as a single drop: a row that could not be deleted would come back at the next start, so the
        // transactions stay, and the next pass tries again.
        if (!database::delete_federation_transactions(*persistent_store_, ids))
        {
            summary_.failed += ids.size();
            log_diagnostic("transaction.discard_failed",
                           {
                               {"count",  std::to_string(ids.size()), false},
                               {"reason", std::string{reason},        false}
            },
                           observability::LogEventSeverity::warning);
            return false;
        }
    }
    auto destinations = std::vector<std::string>{};
    destinations.reserve(queued.size() + parked.size());
    for (auto const position : queued)
    {
        queued_slots_ -= queue_[position].slots;
        release_slots_locked(queue_[position]);
        unlist_invite_locked(queue_[position]);
        destinations.push_back(queue_[position].transaction.destination);
    }
    for (auto const position : parked)
    {
        unpark_locked(pending_replay_[position]);
        destinations.push_back(pending_replay_[position].transaction.destination);
    }
    erase_positions(queue_, queued);
    erase_positions(pending_replay_, parked);
    if (!parked.empty())
    {
        find_oldest_parked_sends_locked();
    }
    summary_.dropped += queued.size() + parked.size();
    summary_.pending -= std::min<std::size_t>(summary_.pending, queued.size());
    log_diagnostic(
        "transaction.discarded",
        {
            {"count",  std::to_string(queued.size() + parked.size()), false},
            {"reason", std::string{reason},                           false}
    },
        observability::LogEventSeverity::warning);
    forget_finished_locked(destinations);
    return true;
}

auto DispatchWorker::shed_to_locked(std::size_t budget, std::string_view reason) -> void
{
    if (limited_slots_ <= budget)
    {
        return;
    }
    // Newest first, so each destination keeps the transactions it is retrying. A PDU that a peer misses it fetches
    // itself once it is reachable (prev_events, /get_missing_events); a to-device message is lost.
    auto plan = DispatchEvictionPlan{queue_, destinations_};
    while (limited_slots_ > budget)
    {
        auto const position = plan.take_unproven();
        if (!position.has_value())
        {
            break; // the rest is in flight
        }
        queued_slots_ -= queue_[*position].slots;
        release_slots_locked(queue_[*position]);
    }
    std::ignore = evict_locked(plan, reason);
}

auto DispatchWorker::sweep_aged_locked(std::uint64_t now) -> void
{
    if (now < next_age_sweep_ms_)
    {
        return;
    }
    next_age_sweep_ms_ = now + config_.age_sweep_interval_ms;
    forget_oldest_answered_locked();
    auto const expired = [this, now](DispatchQueueEntry const& candidate) {
        auto const record = destinations_.find(candidate.transaction.destination);
        if (candidate.send && (record == destinations_.end() || !record->second.failing()))
        {
            return false;
        }
        auto const since = candidate.admitted_at;
        return since.has_value() && now > *since && now - *since > config_.max_failing_transaction_age_ms;
    };
    auto const positions_of = [&expired](std::deque<DispatchQueueEntry> const& entries) {
        auto positions = std::vector<std::size_t>{};
        for (auto position = std::size_t{0U}; position < entries.size(); ++position)
        {
            if (expired(entries[position]))
            {
                positions.push_back(position);
            }
        }
        return positions;
    };
    std::ignore = discard_locked(positions_of(queue_), positions_of(pending_replay_), "past the age limit");
}

auto DispatchWorker::start() -> void
{
    auto already_started = started_.exchange(true, std::memory_order_acq_rel);
    if (already_started)
    {
        return;
    }
    auto const wanted = std::max<std::size_t>(1U, config_.delivery_threads);
    threads_.reserve(wanted);
    for (auto index = std::size_t{0U}; index < wanted; ++index)
    {
        try
        {
            threads_.emplace_back([this] {
                loop();
            });
        }
        catch (std::system_error const& error)
        {
            if (threads_.empty())
            {
                // Reset so a subsequent start() attempt (after the caller resolves
                // the underlying cause) can try again rather than silently no-oping.
                started_.store(false, std::memory_order_release);
                throw;
            }
            // Fewer threads still deliver; one peer can then hold a larger part of them.
            log_diagnostic("start.fewer_threads",
                           {
                               {"wanted",  std::to_string(wanted),          false},
                               {"started", std::to_string(threads_.size()), false},
                               {"reason",  error.what(),                    false}
            },
                           observability::LogEventSeverity::warning);
            return;
        }
    }
}

auto DispatchWorker::request_shutdown() noexcept -> void
{
    {
        // Set under mutex_: the idle wait reads the flag under it and then blocks, so a store
        // without the lock can land between the two and its notify wakes nobody (ADR-0312).
        auto lock = std::lock_guard{mutex_};
        shutdown_requested_.store(true);
    }
    cv_.notify_all();
}

auto DispatchWorker::join() -> void
{
    for (auto& thread : threads_)
    {
        if (thread.joinable())
        {
            thread.join();
        }
    }
}

auto DispatchWorker::next_ready_locked(std::uint64_t due_by) const
    -> std::optional<std::pair<DispatchTurn, std::size_t>>
{
    // The two transactions of a class that may go next.
    struct Candidates final
    {
        std::optional<std::size_t> longest_wait{};
        std::pair<std::uint64_t, std::uint64_t> longest_wait_since{};
        std::optional<std::size_t> latest{};
        std::pair<std::uint64_t, std::optional<std::uint64_t>> latest_answer{};
        std::uint64_t waiting_since{std::numeric_limits<std::uint64_t>::max()};
    };
    auto classes = std::array<Candidates, dispatch_turn_count>{};
    auto const threads = std::max<std::size_t>(1U, config_.delivery_threads);
    auto const others_in_flight =
        static_cast<std::size_t>(std::ranges::count_if(in_flight_destinations_, [](auto const& in_flight) {
            return in_flight.second;
        }));
    // A quarter of the threads is kept for the destinations that answer, or the others' attempts, each up to its whole
    // time limit, could hold them all.
    auto const others_may_go = others_in_flight < threads - threads / 4U;
    // The queue is in the order of admission, so the first of a kind is the destination's oldest, and an invite that
    // comes after a `/send` is newer: it waits, and never the other way round.
    auto sends_seen = std::unordered_set<std::string_view>{};
    auto invites_seen = std::unordered_set<std::string_view>{};
    auto const unknown = DispatchDestinationRecord{};
    for (auto position = std::size_t{0U}; position < queue_.size(); ++position)
    {
        auto const& candidate = queue_[position];
        auto const invite = !candidate.send;
        if (sends_seen.contains(candidate.transaction.destination) ||
            !(invite ? invites_seen : sends_seen).insert(candidate.transaction.destination).second ||
            candidate.transaction.next_retry_ts > due_by ||
            in_flight_destinations_.contains(candidate.transaction.destination))
        {
            continue;
        }
        // Both are there for anything queued. If one were not, the transaction would still get its turn.
        auto const known = destinations_.find(candidate.transaction.destination);
        auto const& record = known != destinations_.end() ? known->second : unknown;
        auto const domain = domains_.find(record.domain);
        auto const domain_turn_ms = domain != domains_.end() ? domain->second.last_turn_ms : std::uint64_t{0U};
        auto const admitted = candidate.admitted_at;
        if (invite && record.oldest_parked_send.has_value() && *record.oldest_parked_send < admitted)
        {
            continue;
        }
        auto const turn = turn_of(candidate, record);
        if (turn != DispatchTurn::proven && !others_may_go)
        {
            continue;
        }
        auto& turns = classes[std::to_underlying(turn)];
        auto const ready_since = std::max(admitted.value_or(0U), candidate.transaction.next_retry_ts);
        turns.waiting_since = std::min(turns.waiting_since, ready_since);
        auto const wait = std::pair{std::max(ready_since, domain_turn_ms), ready_since};
        if (!turns.longest_wait.has_value() || wait < turns.longest_wait_since)
        {
            turns.longest_wait = position;
            turns.longest_wait_since = wait;
        }
        auto const answer = std::pair{record.state.last_success_ts, admitted};
        if (!turns.latest.has_value() || answer > turns.latest_answer)
        {
            turns.latest = position;
            turns.latest_answer = answer;
        }
    }
    // While destinations that answer wait, the others get their turns on that many threads, not on all but that many: a
    // few dead servers would otherwise delay every large room.
    auto const proven_waits = classes[std::to_underlying(DispatchTurn::proven)].longest_wait.has_value();
    auto chosen = std::optional<std::size_t>{};
    auto chosen_since = std::uint64_t{0U};
    for (auto index = std::size_t{0U}; index < classes.size(); ++index)
    {
        if (!classes[index].longest_wait.has_value())
        {
            continue;
        }
        auto const since = std::max(classes[index].waiting_since, turns_[index].last_ms);
        // The first class with anything to send, unless a later one has waited too long for its turn; of several such
        // the one that has waited longest.
        auto const overdue = due_by >= since && due_by - since >= turn_wait_ms &&
                             (!proven_waits || others_in_flight < std::max<std::size_t>(1U, threads / 4U));
        if (!chosen.has_value() || (overdue && since < chosen_since))
        {
            chosen = index;
            chosen_since = since;
        }
    }
    if (!chosen.has_value())
    {
        return std::nullopt;
    }
    auto const& turns = classes[*chosen];
    auto const waited_long = due_by >= turns.waiting_since && due_by - turns.waiting_since >= turn_wait_ms;
    auto const turn = static_cast<DispatchTurn>(*chosen);
    return (waited_long && !turns_[*chosen].longest_wait_next ? turns.latest : turns.longest_wait)
        .transform([turn](std::size_t position) {
            return std::pair{turn, position};
        });
}

auto DispatchWorker::add_withdrawn_locked(DispatchQueueEntry const& sending,
                                          std::unordered_set<std::string>& ids) const -> void
{
    auto const record = destinations_.find(sending.transaction.destination);
    if (!sending.send || record == destinations_.end())
    {
        return;
    }
    for (auto const& membership : sending.memberships)
    {
        auto const [first, last] = record->second.waiting_invites.equal_range(membership);
        for (auto invite = first; invite != last; ++invite)
        {
            if (invite->second.first < sending.admitted_at)
            {
                ids.insert(invite->second.second);
            }
        }
    }
}

auto DispatchWorker::drop_withdrawn_invites_locked(std::vector<DispatchQueueEntry const*> const& sendings) -> bool
{
    auto withdrawn = std::unordered_set<std::string>{};
    for (auto const* sending : sendings)
    {
        add_withdrawn_locked(*sending, withdrawn);
    }
    return discard_locked(positions_of_ids(queue_, withdrawn), positions_of_ids(pending_replay_, withdrawn),
                          "invite withdrawn before it was delivered");
}

auto DispatchWorker::take_next(DispatchQueueEntry& out, std::uint64_t due_by) -> bool
{
    auto lock = std::lock_guard{mutex_};
    auto const now = now_ms_();
    if (!pending_replay_.empty() && (parked_may_fit_ || now >= next_parked_look_ms_))
    {
        std::ignore = top_up_replay_locked();
    }
    while (auto const ready = next_ready_locked(due_by))
    {
        auto const next = queue_.begin() + static_cast<std::ptrdiff_t>(ready->second);
        auto const size_before = queue_.size();
        // Before the transaction can go, and with nothing else in flight to its destination: an invite it withdraws
        // can then never be delivered after it. The invite's row goes first, or a restart would bring it back.
        if (next->send && !drop_withdrawn_invites_locked({&*next}))
        {
            next->transaction.next_retry_ts = now + compute_backoff(0U);
            continue;
        }
        if (queue_.size() != size_before)
        {
            continue; // positions have changed
        }
        out = std::move(*next);
        queue_.erase(next);
        unlist_invite_locked(out);
        queued_slots_ -= out.slots;
        auto& turn = turns_[std::to_underlying(ready->first)];
        turn.last_ms = now;
        turn.longest_wait_next = !turn.longest_wait_next;
        if (auto const domain = domains_.find(record_locked(out.transaction.destination).domain);
            domain != domains_.end())
        {
            domain->second.last_turn_ms = now;
        }
        in_flight_destinations_.emplace(out.transaction.destination, ready->first != DispatchTurn::proven);
        if (summary_.pending > 0U)
        {
            --summary_.pending;
        }
        // The next call looks at the parked rows, once for the slots freed here and for those the attempt frees.
        parked_may_fit_ = true;
        return true;
    }
    return false;
}

DispatchWorker::InFlightSlot::InFlightSlot(DispatchWorker& worker, std::string destination) noexcept
    : worker_{worker}
    , destination_{std::move(destination)}
{
}

DispatchWorker::InFlightSlot::~InFlightSlot()
{
    {
        auto lock = std::lock_guard{worker_.mutex_};
        worker_.in_flight_destinations_.erase(destination_);
    }
    worker_.cv_.notify_all();
}

auto DispatchWorker::remember_destination_locked(FederationDestination const& destination) -> void
{
    change_record_locked(record_locked(destination.server_name), [&destination](DispatchDestinationRecord& changed) {
        changed.state = destination;
        changed.slow = changed.slow && !changed.failing();
    });
    if (persistent_store_ != nullptr)
    {
        std::ignore =
            database::store_federation_destination(*persistent_store_, to_persistent_destination(destination));
    }
    shed_to_locked(effective_max_pending_failing(config_), "unproven destinations' share exceeded");
}

auto DispatchWorker::drop_for_good(DispatchQueueEntry entry, std::string_view reason) -> void
{
    auto& transaction = entry.transaction;
    log_diagnostic("transaction.dropped", {
                                              {"transaction_id", transaction.transaction_id,              false},
                                              {"destination",    transaction.destination,                 false},
                                              {"retry_count",    std::to_string(transaction.retry_count), false},
                                              {"reason",         std::string{reason},                     false}
    });
    // Hold the worker mutex while mutating durable state. The persistent
    // store helpers mutate shared vectors in-place; enqueue/run_once also
    // touch them under this same mutex, so without serialization the
    // concurrent access is a data race. If the durable delete fails we
    // surface the transaction as failed instead of dropping it cleanly,
    // so the row survives in storage and is replayed next start.
    auto lock = std::lock_guard{mutex_};
    if (persistent_store_ != nullptr &&
        !database::delete_federation_transaction(*persistent_store_, transaction.transaction_id))
    {
        ++summary_.failed;
        // An invite stays queued while its row does, or its withdrawal could go now and the row come back at the next
        // start (ADR-0945).
        if (!entry.send)
        {
            transaction.next_retry_ts = now_ms_() + compute_backoff(transaction.retry_count);
            requeue_locked(std::move(entry));
            return;
        }
    }
    else
    {
        ++summary_.dropped;
    }
    release_slots_locked(entry);
    forget_finished_locked({transaction.destination});
}

auto DispatchWorker::re_enqueue_with_backoff(DispatchQueueEntry entry, std::uint64_t now_ts) -> void
{
    auto& transaction = entry.transaction;
    transaction.retry_count += 1U;
    if (transaction.retry_count >= config_.max_retries)
    {
        drop_for_good(std::move(entry), "max retries exhausted");
        return;
    }
    transaction.next_retry_ts = now_ts + compute_backoff(transaction.retry_count);
    log_diagnostic("transaction.retried", {
                                              {"transaction_id", transaction.transaction_id,                false},
                                              {"destination",    transaction.destination,                   false},
                                              {"retry_count",    std::to_string(transaction.retry_count),   false},
                                              {"next_retry_ts",  std::to_string(transaction.next_retry_ts), false}
    });
    {
        auto lock = std::lock_guard{mutex_};
        requeue_durably_locked(std::move(entry));
    }
    cv_.notify_one();
}

auto DispatchWorker::run_once() -> bool
{
    return run_due(now_ms_());
}

auto DispatchWorker::run_due(std::uint64_t due_by) -> bool
{
    {
        auto lock = std::lock_guard{mutex_};
        sweep_aged_locked(now_ms_());
    }
    auto entry = DispatchQueueEntry{};
    if (!take_next(entry, due_by))
    {
        return false;
    }
    auto const in_flight = InFlightSlot{*this, entry.transaction.destination};
    attempt(std::move(entry));
    return true;
}

auto DispatchWorker::wait_out_open_circuit(DispatchQueueEntry entry, FederationDestination const& destination,
                                           std::uint64_t now_ts) -> void
{
    auto& transaction = entry.transaction;
    log_diagnostic("transaction.circuit_open", {
                                                   {"transaction_id", transaction.transaction_id,              false},
                                                   {"destination",    transaction.destination,                 false},
                                                   {"retry_count",    std::to_string(transaction.retry_count), false}
    });
    transaction.next_retry_ts = destination.retry_after_ts > now_ts ? destination.retry_after_ts
                                                                    : now_ts + compute_backoff(transaction.retry_count);
    {
        auto lock = std::lock_guard{mutex_};
        ++summary_.failed;
        requeue_durably_locked(std::move(entry));
    }
    cv_.notify_one();
}

auto DispatchWorker::attempt(DispatchQueueEntry entry) -> void
{
    auto const& transaction = entry.transaction;
    auto const now = now_ms_();
    // An invite says only good things about its destination (ADR-0945): one that fails is retried by its own backoff
    // and leaves the circuit alone, which would hold back the transactions of a server that takes them.
    auto const invite = !entry.send;
    auto destination = FederationDestination{};
    {
        auto lock = std::lock_guard{mutex_};
        destination = destinations_[transaction.destination].state;
    }
    // Before discovery: a destination that is backing off takes no thread at all, so a peer whose
    // discovery stalls holds one only as often as its backoff allows.
    if (!destination_should_retry(destination, now))
    {
        wait_out_open_circuit(std::move(entry), destination, now);
        return;
    }

    auto resolution = resolver_ ? resolver_(transaction.destination) : std::nullopt;
    if (!resolution.has_value() || !resolution->discovery_allowed)
    {
        log_diagnostic("transaction.discovery_failed",
                       {
                           {"transaction_id", transaction.transaction_id,              false},
                           {"destination",    transaction.destination,                 false},
                           {"retry_count",    std::to_string(transaction.retry_count), false}
        });
        // Resolver failure: surface as a transport failure so the destination
        // accounting captures it, and let the backoff curve gate the next
        // attempt. The transaction goes back on the queue with retry+1.
        // ADR-0309: the backoff runs from when the failure was known, not from when the attempt began.
        auto const failed_at = now_ms_();
        auto result = OutboundTransactionResult{};
        result.sent = false;
        result.error = "discovery_failed";
        apply_outbound_result(destination, result, failed_at);
        {
            auto lock = std::lock_guard{mutex_};
            if (!invite)
            {
                remember_destination_locked(destination);
            }
            ++summary_.failed;
        }
        re_enqueue_with_backoff(std::move(entry), failed_at);
        return;
    }

    auto call = OutboundCall{};
    call.transaction = transaction;
    call.resolved_host = resolution->resolved_host;
    // M-02: carry the certificate identity alongside the resolved target.
    call.tls_server_name = resolution->tls_server_name;
    call.resolved_port = resolution->resolved_port;
    call.pinned_addresses = resolution->pinned_addresses;
    // Take a private copy of the signing identity under the lock:
    // update_signing_identity may replace config_.secret_key while this attempt
    // is mid-flight, so OutboundCall owns its own mlocked copy.
    {
        auto lock = std::lock_guard{mutex_};
        call.key_id = config_.key_id;
        call.secret_key = core::SecretBuffer{config_.secret_key.bytes()};
        call.total_timeout_seconds = config_.attempt_timeout_seconds;
        call.trusted_ca_pem = config_.trusted_ca_pem;
    }

    auto const failures_before = destination.consecutive_failures;
    auto const result = perform_outbound_transaction(client_, call, destination, now, now_ms_);
    // ADR-0309: every retry scheduled below runs from the end of this attempt.
    auto const finished_at = now_ms_();

    if (result.sent && result.http_status >= 200U && result.http_status < 300U)
    {
        log_diagnostic("transaction.delivered", {
                                                    {"transaction_id", transaction.transaction_id,         false},
                                                    {"destination",    transaction.destination,            false},
                                                    {"http_status",    std::to_string(result.http_status), false}
        });
        // ADR-0354: answering just inside the deadline must not make a peer free to hold a thread for
        // every transaction it is sent.
        auto const past_slow_limit = finished_at > now && finished_at - now > config_.slow_attempt_ms;
        if (past_slow_limit && !invite)
        {
            apply_slow_success(destination, failures_before, finished_at);
            log_diagnostic("transaction.slow_success",
                           {
                               {"destination", transaction.destination,                          false},
                               {"elapsed_ms",  std::to_string(finished_at - now),                false},
                               {"failures",    std::to_string(destination.consecutive_failures), false}
            },
                           observability::LogEventSeverity::warning);
        }
        // Persist destination success state and drop the durable queue row.
        // If the durable delete fails, do NOT count the transaction as
        // delivered: leaving the row would cause replay-on-restart to re-send
        // a transaction this run already reported as delivered. Treat as a
        // transport failure and let the standard retry path handle it.
        auto durable_drop_failed = false;
        {
            auto lock = std::lock_guard{mutex_};
            if (!invite || !past_slow_limit)
            {
                remember_destination_locked(destination);
            }
            // C20: an answer that took more than a quarter of the slow limit marks the destination slow, a quicker one
            // clears it.
            if (!invite)
            {
                change_record_locked(destinations_[transaction.destination],
                                     [this, now, finished_at](DispatchDestinationRecord& changed) {
                                         changed.slow = !changed.failing() && finished_at > now &&
                                                        finished_at - now > config_.slow_attempt_ms / 4U;
                                     });
            }
            if (persistent_store_ != nullptr &&
                !database::delete_federation_transaction(*persistent_store_, transaction.transaction_id))
            {
                durable_drop_failed = true;
                ++summary_.failed;
            }
            if (!durable_drop_failed)
            {
                release_slots_locked(entry);
                ++summary_.delivered;
                forget_finished_locked({transaction.destination});
            }
        }
        if (durable_drop_failed)
        {
            re_enqueue_with_backoff(std::move(entry), finished_at);
        }
        return;
    }
    if (invite && is_final_refusal(result))
    {
        drop_for_good(std::move(entry), "the invite was refused");
        return;
    }
    {
        auto lock = std::lock_guard{mutex_};
        if (!invite)
        {
            remember_destination_locked(destination);
        }
        ++summary_.failed;
    }
    re_enqueue_with_backoff(std::move(entry), finished_at);
}

auto DispatchWorker::top_up_replay_locked() -> std::size_t
{
    auto const now = now_ms_();
    auto const queued_before = queue_.size();
    // A row that may not go yet keeps its place and does not hold up the rows behind it.
    auto kept = std::deque<DispatchQueueEntry>{};
    for (auto& row : pending_replay_)
    {
        if (!admission_refusal_locked(row, now).empty())
        {
            kept.push_back(std::move(row));
            continue;
        }
        unpark_locked(row);
        take_slots_locked(row);
        list_invite_locked(row);
        queue_.push_back(std::move(row));
    }
    pending_replay_ = std::move(kept);
    // Both parts are in the order of admission, so one pass puts all the new ones in their places.
    std::ranges::inplace_merge(queue_, queue_.begin() + static_cast<std::ptrdiff_t>(queued_before), {},
                               &DispatchQueueEntry::admitted_at);
    auto const promoted = queue_.size() - queued_before;
    summary_.enqueued += promoted;
    summary_.pending += promoted;
    if (promoted > 0U)
    {
        find_oldest_parked_sends_locked();
    }
    parked_may_fit_ = false;
    next_parked_look_ms_ = now + parked_look_interval_ms;
    return promoted;
}

auto DispatchWorker::replay_pending() -> std::size_t
{
    if (persistent_store_ == nullptr)
    {
        return 0U;
    }
    auto replayed = std::size_t{0U};
    // Destinations whose stored state is of no more use: a name nothing can be sent to, and, below, one that never
    // answered and has nothing queued.
    auto useless_rows = std::vector<std::string>{};
    // A row can outlive the policy it was queued under (ADR-0391), and one stored by an older version can name a
    // destination that is no server name (ADR-0947). It will never be sent, so it goes.
    auto excluded_rows = std::vector<std::string>{};
    auto stored = std::vector<OutboundTransaction>{};
    {
        auto lock = std::lock_guard{mutex_};
        for (auto const& destination : persistent_store_->federation_destinations)
        {
            if (!destination_is_valid(destination.server_name))
            {
                useless_rows.push_back(destination.server_name);
                continue;
            }
            change_record_locked(record_locked(destination.server_name),
                                 [&destination](DispatchDestinationRecord& changed) {
                                     changed.state = to_federation_destination(destination);
                                 });
        }
        auto const now = now_ms_();
        for (auto const& transaction : persistent_store_->federation_transactions)
        {
            if (!destination_is_valid(transaction.server_name) ||
                (config_.destination_refusal && !config_.destination_refusal(transaction.server_name).empty()))
            {
                excluded_rows.push_back(transaction.transaction_id);
                continue;
            }
            auto outbound = to_outbound_transaction(transaction);
            if (!transaction_is_well_formed(outbound))
            {
                continue;
            }
            auto const stamp = admission_stamp(outbound);
            if (!stamp.has_value())
            {
                outbound.origin_server_ts = std::to_string(now);
            }
            last_admitted_at_ = std::max(last_admitted_at_, stamp.value_or(now));
            stored.push_back(std::move(outbound));
        }
    }
    // Reads the bodies, so without mutex_.
    auto rows = std::vector<DispatchQueueEntry>{};
    rows.reserve(stored.size());
    for (auto& transaction : stored)
    {
        rows.push_back(make_dispatch_queue_entry(std::move(transaction)));
    }
    {
        auto lock = std::lock_guard{mutex_};
        auto const now = now_ms_();
        // PostgreSQL gives the rows back by transaction ID, which is random. Their order matters: an invite and the
        // transaction that withdraws it (ADR-0945).
        std::ranges::stable_sort(rows, {}, &DispatchQueueEntry::admitted_at);
        for (auto& row : rows)
        {
            if (!admission_refusal_locked(row, now).empty())
            {
                // Park overflow, and rows past their destination's share, in pending_replay_
                // instead of stranding them in durable storage. top_up_replay_locked() pulls
                // them in as in-flight work completes.
                park_locked(std::move(row));
                continue;
            }
            take_slots_locked(row);
            insert_in_order_locked(std::move(row));
            ++summary_.enqueued;
            ++summary_.pending;
            ++replayed;
        }
        find_oldest_parked_sends_locked();
        if (!excluded_rows.empty())
        {
            auto const deleted = database::delete_federation_transactions(*persistent_store_, excluded_rows);
            (deleted ? summary_.dropped : summary_.failed) += excluded_rows.size();
        }
        std::erase_if(destinations_, [&useless_rows](auto const& entry) {
            if (entry.second.has_work() || entry.second.answered())
            {
                return false;
            }
            useless_rows.push_back(entry.first);
            return true;
        });
        delete_destination_rows_locked(useless_rows);
        forget_oldest_answered_locked();
    }
    cv_.notify_one();
    return replayed;
}

auto DispatchWorker::loop() -> void
{
    while (!shutdown_requested_.load())
    {
        if (!run_once())
        {
            // Wait for a transaction that is due, an enqueue, or shutdown. A queue holding only
            // transactions still in backoff is no reason to wake: waking on "not empty" spun this
            // thread for the whole backoff (ADR-0309).
            auto lock = std::unique_lock{mutex_};
            cv_.wait_for(lock, config_.idle_poll, [this] {
                return shutdown_requested_.load() || next_ready_locked(now_ms_()).has_value();
            });
        }
    }
    // Drain phase: shutdown was requested. Process what was due when the drain began, so work
    // already scheduled completes. A transaction that fails during the drain is due again only
    // later, so it stays pending and durable replay handles it next start; retrying it here kept
    // a process whose peer was down alive until it was killed (ADR-0309). The budget bounds the rest:
    // what it does not reach stays durable (ADR-0354).
    auto due_by = std::uint64_t{0U};
    auto deadline = std::chrono::steady_clock::time_point{};
    {
        auto lock = std::lock_guard{mutex_};
        if (!drain_due_by_.has_value())
        {
            drain_due_by_ = now_ms_();
            drain_deadline_ = std::chrono::steady_clock::now() + config_.shutdown_drain_budget;
        }
        due_by = *drain_due_by_;
        deadline = drain_deadline_;
    }
    while (std::chrono::steady_clock::now() < deadline && run_due(due_by))
    {
    }
}

auto DispatchWorker::signing_key_id() const -> std::string
{
    auto lock = std::lock_guard{mutex_};
    return config_.key_id;
}

auto DispatchWorker::update_signing_identity(std::string key_id, core::SecretBuffer secret_key) -> void
{
    auto lock = std::lock_guard{mutex_};
    config_.key_id = std::move(key_id);
    config_.secret_key = std::move(secret_key);
}

auto DispatchWorker::summary() const noexcept -> DispatchWorkerSummary
{
    auto lock = std::lock_guard{mutex_};
    return summary_;
}

} // namespace merovingian::federation
