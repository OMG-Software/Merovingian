// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/DispatchDestinationRecord.hpp"
#include "merovingian/federation/DispatchDomainRecord.hpp"
#include "merovingian/federation/DispatchEvictionPlan.hpp"
#include "merovingian/federation/DispatchQueueEntry.hpp"
#include "merovingian/federation/DispatchTurn.hpp"
#include "merovingian/federation/DispatchTurnState.hpp"
#include "merovingian/federation/DispatchWorkerConfig.hpp"
#include "merovingian/federation/DispatchWorkerSummary.hpp"
#include "merovingian/federation/FederationDestination.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/federation/ServerDiscoveryResult.hpp"
#include "merovingian/http/OutboundClient.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::federation
{

// Wall-clock millisecond source. Injectable so deterministic tests can drive
// retry boundaries without sleeping.
using DispatchClock = std::function<std::uint64_t()>;

// Sleep hook used by the worker between idle polls and inside retry waits.
// Injectable so tests can intercept and avoid real sleeps. Default is
// std::this_thread::sleep_for.
using DispatchSleep = std::function<void(std::chrono::milliseconds)>;

// Discovery short-circuit: production wires this to the cached
// ServerDiscoveryNetwork-backed discoverer; tests can supply a
// deterministic resolver that returns synthetic addresses.
using DispatchResolver = std::function<std::optional<ServerDiscoveryResult>(std::string_view server_name)>;

// The most that discovery may take on a delivery thread (F-20, ADR-0354). The runtime's general remote
// timeout is for other callers; discovery here runs before an attempt has even started.
inline constexpr auto dispatch_discovery_timeout_seconds = std::uint32_t{10U};

class CachedServerDiscovery;
class ServerDiscoveryNetwork;

// The resolver production gives the dispatch worker: `cached` when it is given, otherwise `network`, with each lookup
// bounded by `timeout_seconds`. A failed discovery is nullopt. A remembered failure is never served
// (DiscoveryCachePolicy::successes_only). The worker's per-destination backoff already paces how often a failing
// destination is looked up. A remembered failure would refuse the first retries after the destination came back for
// the whole cache lifetime, as a sender's restart while the receiver was down showed (ADR-0749).
[[nodiscard]] auto make_dispatch_resolver(ServerDiscoveryNetwork* network, CachedServerDiscovery* cached,
                                          std::uint32_t timeout_seconds) -> DispatchResolver;

// The per-destination bound a worker with `config` enforces: max_pending_per_destination when set,
// otherwise a sixteenth of max_queue_depth and never below 16 (256 for the default 4096).
[[nodiscard]] auto effective_max_pending_per_destination(DispatchWorkerConfig const& config) noexcept -> std::size_t;

// The most slots that destinations whose last attempt did not succeed (failing, or never tried) and invites may hold
// between them (ADR-0621, ADR-0946), and the most that slow destinations may: max_pending_failing_destinations when
// set, otherwise half of max_queue_depth and never below one destination's own share. An unbounded queue has no such
// limit.
[[nodiscard]] auto effective_max_pending_failing(DispatchWorkerConfig const& config) noexcept -> std::size_t;

// Federation outbound dispatch worker.
//
// Lifecycle:
//   - `enqueue` and the worker thread are safe to use concurrently.
//   - `start` spawns config.delivery_threads background threads that drain
//     the queue. A destination has at most one transaction in flight, and
//     only its oldest can be taken, so one destination occupies at most one
//     thread and its transactions keep their order (ADR-0354). An invite waits
//     for the older transactions of its destination, but they do not wait for
//     it, and one that withdraws it takes it out of the queue (ADR-0945).
//   - `request_shutdown` signals the loop to stop pulling new work and to
//     exit after the in-flight attempts complete and the shutdown drain has
//     had its budget. The remaining queue is left intact; persisted queue rows
//     can be replayed by the next worker.
//     It takes the worker's mutex (ADR-0312), so never call it from an
//     injected callback: the clock runs inside the idle wait with it held.
//   - `drain` is the cooperative variant: the loop keeps pulling until the
//     queue is empty *and* shutdown has been requested. Tests use this to
//     synchronize against a known set of enqueues.
//   - The destructor calls request_shutdown + join. Constructing the worker
//     does not start the thread; runtime owners call `start` explicitly.
//
// Safety:
//   - The worker owns its mutex/condition_variable and never exposes them.
//   - All injected callbacks are invoked from the worker threads, at the same
//     time when delivery_threads is above one, so they must be safe to call
//     concurrently; callers must keep referenced resources (OutboundClient,
//     store, etc.) alive until the worker is joined.
class DispatchWorker final
{
public:
    DispatchWorker(DispatchWorkerConfig config, http::OutboundClient& client, DispatchResolver resolver,
                   DispatchClock now_ms, DispatchSleep sleep_for,
                   database::PersistentStore* persistent_store = nullptr);
    ~DispatchWorker();

    DispatchWorker(DispatchWorker const&) = delete;
    auto operator=(DispatchWorker const&) -> DispatchWorker& = delete;
    DispatchWorker(DispatchWorker&&) noexcept = delete;
    auto operator=(DispatchWorker&&) noexcept -> DispatchWorker& = delete;

    // Adds a transaction to the pending queue. Returns false if the queue
    // is at capacity, the worker has shut down, or the transaction is
    // malformed (missing transaction id, destination, target, origin, or body)
    // or its destination is not a valid server name of at most 255 bytes.
    [[nodiscard]] auto enqueue(OutboundTransaction transaction) -> bool;
    // Enqueues the transactions of one event, one per destination, and commits their durable rows in a single
    // transaction (ADR-0441). Each is admitted or refused by the same checks as `enqueue`, counting the batch's
    // earlier members against the depth and the destination's share. Answers one flag per transaction, in order.
    // If the commit fails, none of the admitted transactions is queued or stored and every one answers false.
    [[nodiscard]] auto enqueue_batch(std::vector<OutboundTransaction> batch) -> std::vector<bool>;

    auto start() -> void;
    auto request_shutdown() noexcept -> void;
    auto join() -> void;

    // Drives one full dispatch attempt in the calling thread. Returns true
    // when the queue was non-empty (and one item was processed) and false
    // when the queue was empty. Exposed for deterministic tests; the worker
    // thread uses the same path internally.
    [[nodiscard]] auto run_once() -> bool;

    [[nodiscard]] auto replay_pending() -> std::size_t;
    [[nodiscard]] auto summary() const noexcept -> DispatchWorkerSummary;

    // Key id the worker currently signs outbound traffic with.
    [[nodiscard]] auto signing_key_id() const -> std::string;

    // Replaces the signing identity used for subsequent attempts. The worker
    // snapshots the server signing key when it is constructed, so without this a
    // key rotation leaves it signing with the retired key while the rest of the
    // runtime has moved on — peers then reject every transaction it sends. Safe to
    // call while the worker thread is running; an attempt already in flight
    // completes with the identity it started with.
    auto update_signing_identity(std::string key_id, core::SecretBuffer secret_key) -> void;

private:
    // Every `_locked` function: call with mutex_ held.

    // Holds a destination's place as in flight for the length of one attempt, and wakes the other
    // threads when it ends: the destination's next transaction may now be taken.
    class InFlightSlot final
    {
    public:
        InFlightSlot(DispatchWorker& worker, std::string destination) noexcept;
        ~InFlightSlot();

        InFlightSlot(InFlightSlot const&) = delete;
        auto operator=(InFlightSlot const&) -> InFlightSlot& = delete;
        InFlightSlot(InFlightSlot&&) = delete;
        auto operator=(InFlightSlot&&) -> InFlightSlot& = delete;

    private:
        DispatchWorker& worker_;
        std::string destination_;
    };

    auto loop() -> void;
    // One attempt of a transaction due by `due_by` (ADR-0309): run_once passes now; the shutdown drain
    // passes the moment it started, so a transaction that fails during the drain waits for replay.
    [[nodiscard]] auto run_due(std::uint64_t due_by) -> bool;
    auto attempt(DispatchQueueEntry entry) -> void;
    // A transaction whose destination is backing off waits for it, without taking a discovery or a
    // network call.
    auto wait_out_open_circuit(DispatchQueueEntry entry, FederationDestination const& destination,
                               std::uint64_t now_ts) -> void;
    auto take_next(DispatchQueueEntry& out, std::uint64_t due_by) -> bool;
    // The next transaction that may go, as its class and its position in queue_, or nullopt. A destination offers its
    // oldest `/send`, and its oldest invite if no older `/send` waits, and only with nothing in flight. Spec
    // (Server-Server API, PUT /send/{txnId}): "The sending server must wait and retry for a 200 OK response before
    // sending a transaction with a different txnId to the receiving server."
    //
    // No class and no domain waits for ever (ADR-0946): the first class goes, but one that had no turn for turn_wait_ms
    // goes before it; and within a class the domain that has waited longest and the destination that answered most
    // recently, or else the newest transaction, take turns. A quarter of the threads is kept for the proven class.
    [[nodiscard]] auto next_ready_locked(std::uint64_t due_by) const
        -> std::optional<std::pair<DispatchTurn, std::size_t>>;
    // Adds to `ids` the transaction IDs of the waiting older invites that `sending`, a `/send`, ends (ADR-0945).
    auto add_withdrawn_locked(DispatchQueueEntry const& sending, std::unordered_set<std::string>& ids) const -> void;
    // Drops the invites that `sendings` end, durably, with one walk over the queue at most. False when the database
    // refuses: a transaction about to go must then not go yet.
    [[nodiscard]] auto drop_withdrawn_invites_locked(std::vector<DispatchQueueEntry const*> const& sendings) -> bool;
    // An invite is in its destination's waiting_invites while it is in queue_ or pending_replay_.
    auto list_invite_locked(DispatchQueueEntry const& entry) -> void;
    auto unlist_invite_locked(DispatchQueueEntry const& entry) -> void;
    auto re_enqueue_with_backoff(DispatchQueueEntry entry, std::uint64_t now_ts) -> void;
    // Attempts work on a copy of a destination's state and put it back here: only one attempt per
    // destination runs at a time, and nothing refers into destinations_ while the network is used.
    auto remember_destination_locked(FederationDestination const& destination) -> void;
    // Ends a transaction that will not be sent again: its slots, its durable row and, when nothing else is queued for
    // a destination that never answered, the destination's record. An invite whose row cannot be deleted stays queued.
    // Takes mutex_.
    auto drop_for_good(DispatchQueueEntry entry, std::string_view reason) -> void;
    // Promote replay-overflow rows into the active queue while capacity allows. Returns the number of rows promoted.
    auto top_up_replay_locked() -> std::size_t;
    // The record of a destination, made if there is none.
    [[nodiscard]] auto record_locked(std::string const& name) -> DispatchDestinationRecord&;
    // The only place a record's slots, state or slow mark change, so that limited_slots_, slow_slots_ and domains_ stay
    // the sums over all records.
    template <typename Change>
    auto change_record_locked(DispatchDestinationRecord& record, Change const& change) -> void;
    // A destination's slots count its queued AND in-flight transactions: they are taken when a transaction is admitted
    // (take_slots_locked), kept while the worker attempts it and while it waits to retry (requeue_locked), and released
    // only when it leaves for good: delivered, dropped, or failed to persist (release_slots_locked). So a concurrent
    // enqueue cannot take an in-flight transaction's slots.
    auto take_slots_locked(DispatchQueueEntry const& entry) -> void;
    auto release_slots_locked(DispatchQueueEntry const& entry) -> void;
    // Puts a transaction in its place in queue_, which is in the order of admission.
    auto insert_in_order_locked(DispatchQueueEntry entry) -> void;
    auto requeue_locked(DispatchQueueEntry entry) -> void;
    // The same after its changed retry state is stored.
    auto requeue_durably_locked(DispatchQueueEntry entry) -> void;
    auto park_locked(DispatchQueueEntry entry) -> void;
    // Leaves the destination's oldest_parked_send unknown: call find_oldest_parked_sends_locked when all are done.
    auto unpark_locked(DispatchQueueEntry const& entry) -> void;
    auto find_oldest_parked_sends_locked() -> void;
    // Why the bounds of the queue refuse a new transaction, empty when they do not. The one admission rule, for
    // enqueue, replay and promotion. `given_in_domain` slots of its domain were given up for it: with enough of them
    // the domain does not grow, so its bounds do not refuse.
    [[nodiscard]] auto admission_refusal_locked(DispatchQueueEntry const& entry, std::uint64_t now,
                                                std::size_t given_in_domain = 0U) const -> std::string_view;
    // Makes room for a newcomer the bounds refuse, if its destination holds no slot: `plan` chooses which transactions
    // give up their slots, one at a time until the newcomer fits, and none more. They stay in the queue until
    // evict_locked. Answers the refusal that is left, empty when it fits. `plan` is made when it is first needed.
    [[nodiscard]] auto make_room_locked(DispatchQueueEntry const& newcomer, std::uint64_t now,
                                        std::optional<DispatchEvictionPlan>& plan) -> std::string_view;
    // Discards what `plan` has taken. If the database refuses, all of it keeps its slots and stays; false then.
    auto evict_locked(DispatchEvictionPlan const& plan, std::string_view reason) -> bool;
    // Forgets those of `destinations` that never answered and have no transaction left, in memory and in the database.
    auto forget_finished_locked(std::vector<std::string> const& destinations) -> void;
    // Keeps max_remembered_destinations of the destinations that have nothing queued: those that answered last.
    auto forget_oldest_answered_locked() -> void;
    auto delete_destination_rows_locked(std::vector<std::string> const& names) -> void;
    // Drops the entries at ascending `queued` and `parked` positions for good, with one durable commit; false, and all
    // of them stay, if that fails. An invite that one of them withdraws goes too.
    auto discard_locked(std::vector<std::size_t> queued, std::vector<std::size_t> parked,
                        std::string_view reason) -> bool;
    // Brings the slots of the destinations that are not proven, and of the invites, down to `budget` (ADR-0621,
    // ADR-0946): each destination keeps its oldest transactions, and the largest holders, domains first, give up their
    // newest.
    auto shed_to_locked(std::size_t budget, std::string_view reason) -> void;
    // Drops failing destinations' transactions and all invites past max_failing_transaction_age_ms, at most once per
    // age_sweep_interval_ms.
    auto sweep_aged_locked(std::uint64_t now) -> void;

    DispatchWorkerConfig config_{};
    http::OutboundClient& client_;
    DispatchResolver resolver_{};
    DispatchClock now_ms_{};
    DispatchSleep sleep_for_{};
    database::PersistentStore* persistent_store_{nullptr};

    mutable std::mutex mutex_{};
    std::condition_variable cv_{};
    // In the order of admission (origin_server_ts), retried and replayed transactions too. Guarded by mutex_.
    std::deque<DispatchQueueEntry> queue_{};
    // Durable rows that didn't fit under max_queue_depth at replay time.
    // Drained into queue_ as in-flight work completes so backlog larger than
    // the in-memory cap is not stranded until the next restart. Oldest first, guarded by mutex_.
    std::deque<DispatchQueueEntry> pending_replay_{};
    // The slots of the transactions in queue_; those in flight are not counted. Guarded by mutex_.
    std::size_t queued_slots_{0U};
    // One record for each destination that has a transaction queued, parked or in flight, or that has answered before;
    // at most max_remembered_destinations of the latter have no transaction. Guarded by mutex_.
    std::unordered_map<std::string, DispatchDestinationRecord> destinations_{};
    // The slots held by invites and by destinations that are not proven, and by slow ones: the sums of limited_slots()
    // and slow_slots() over destinations_, kept by change_record_locked. Guarded by mutex_.
    std::size_t limited_slots_{0U};
    std::size_t slow_slots_{0U};
    // The slots of the `replaceable` transactions, all of them and those among limited_slots_: the sums of
    // replaceable_slots and limited_replaceable_slots(), kept in the same place (ADR-0963). Guarded by mutex_.
    std::size_t replaceable_slots_{0U};
    std::size_t limited_replaceable_slots_{0U};
    // The domains whose destinations hold a slot, by destination_domain; the sums over destinations_, kept by
    // change_record_locked. Guarded by mutex_.
    std::unordered_map<std::string, DispatchDomainRecord> domains_{};
    // The turns of each class, by DispatchTurn. Guarded by mutex_.
    std::array<DispatchTurnState, dispatch_turn_count> turns_{};
    // Whether a slot was given back since pending_replay_ was last looked at, and when to look again without that.
    // Guarded by mutex_.
    bool parked_may_fit_{false};
    std::uint64_t next_parked_look_ms_{0U};
    // Destinations with an attempt running, each with whether the attempt counts against the threads that all classes
    // but the proven one may use. Not in the record, which can end before the attempt's bookkeeping does. Guarded by
    // mutex_.
    std::map<std::string, bool, std::less<>> in_flight_destinations_{};
    // The stamp of the newest admitted transaction (its origin_server_ts), so that the next one is later. Guarded by
    // mutex_.
    std::uint64_t last_admitted_at_{0U};
    // The next time sweep_aged_locked looks at the queue, guarded by mutex_.
    std::uint64_t next_age_sweep_ms_{0U};
    DispatchWorkerSummary summary_{};

    std::atomic<bool> shutdown_requested_{false};
    std::atomic<bool> started_{false};
    std::vector<std::thread> threads_{};
    // What the shutdown drain covers and when it ends, set by the first thread to reach it, so a thread
    // finishing a long attempt does not re-try what another thread failed during the drain. Guarded by
    // mutex_.
    std::optional<std::uint64_t> drain_due_by_{};
    std::chrono::steady_clock::time_point drain_deadline_{};
};

} // namespace merovingian::federation
