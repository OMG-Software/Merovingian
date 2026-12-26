// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/DeferredPduRetry.hpp"

#include "merovingian/auth/Identity.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/homeserver/DeferredPduShares.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/LocalServices.hpp"
#include "merovingian/homeserver/PduRecoveryLedger.hpp"
#include "merovingian/homeserver/PduRecoveryPermit.hpp"
#include "merovingian/homeserver/PduRecoveryScope.hpp"
#include "merovingian/homeserver/PduRetention.hpp"
#include "merovingian/observability/AuditCategory.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{
namespace
{

    [[nodiscard]] auto wall_clock_ms() -> std::int64_t
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    [[nodiscard]] auto find_row(database::PersistentStore& store, std::string_view event_id)
    {
        return std::ranges::find_if(store.deferred_pdus, [event_id](database::PersistentDeferredPdu const& row) {
            return row.event_id == event_id;
        });
    }

    [[nodiscard]] auto over_age_or_attempt_limit(database::PersistentDeferredPdu const& row,
                                                 std::int64_t now_ms) noexcept -> bool
    {
        auto const max_age_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(database::max_deferred_pdu_age).count();
        return row.attempts >= database::max_deferred_pdu_attempts || now_ms - row.received_at_ms > max_age_ms;
    }

    // Removes a retained PDU that will not be retried again, with the audit trail
    // of why. The caller holds runtime.mutex.
    auto drop_deferral(HomeserverRuntime& runtime, database::PersistentDeferredPdu const& row, std::string_view why)
        -> void
    {
        LOG_WARNING("Dropping a retained federation PDU: " + std::string{why} + "; event_id=" + row.event_id +
                    " room_id=" + row.room_id + " attempts=" + std::to_string(row.attempts));
        append_local_audit(runtime.database, observability::AuditCategory::policy, "federation.pdu_deferral_expired",
                           row.origin, row.event_id, why);
        runtime.deferred_pdu_next_attempt.erase(row.event_id);
        if (!database::remove_deferred_pdu(runtime.database.persistent_store, row.event_id))
        {
            LOG_WARNING("Could not remove a dropped retained federation PDU; event_id=" + row.event_id);
        }
    }

    // Between two short holds of runtime.mutex in a loop. The mutex is not fair: a thread that takes it again at once
    // mostly gets it before the ones that wait for it.
    auto let_others_lock() -> void
    {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }

    // True for the outcomes after which the PDU needs no further retry: it is
    // stored (accepted, soft-failed, rejected -- each keeps the event for later
    // authorisation) or can never be placed (rejected as invalid, for instance
    // because this server has since left the room).
    [[nodiscard]] auto retry_is_finished(federation::PduIngestionStatus status) noexcept -> bool
    {
        switch (status)
        {
        case federation::PduIngestionStatus::accepted:
        case federation::PduIngestionStatus::soft_failed:
        case federation::PduIngestionStatus::rejected_auth:
        case federation::PduIngestionStatus::rejected_state_conflict:
        case federation::PduIngestionStatus::rejected_invalid:
        case federation::PduIngestionStatus::already_stored:
        case federation::PduIngestionStatus::rejected_acl:
            return true;
        case federation::PduIngestionStatus::internal_error:
        case federation::PduIngestionStatus::missing_prev_state:
        case federation::PduIngestionStatus::main_overloaded:
        case federation::PduIngestionStatus::deferred:
            return false;
        }
        return false;
    }

    // What the retry job attempts next.
    struct Turn final
    {
        database::PersistentDeferredPdu row{};
        std::string room_version{};
        // The place for fetching what the PDU misses; nullopt when it misses nothing.
        std::optional<PduRecoveryPermit> place{};
    };

    // The due PDUs of one server name that miss something.
    struct NameRows final
    {
        // What the ledger knows of the name.
        PduRecoveryLedger::View view{};
        // Of its due rows, the one with the fewest attempts, by position in store.deferred_pdus.
        std::size_t next{0U};
        // When a retry of this name last ended, as far as its rows still tell.
        std::optional<std::chrono::steady_clock::time_point> last_retry{};
        // When its oldest due row was received.
        std::chrono::steady_clock::time_point oldest_due{std::chrono::steady_clock::time_point::max()};
    };

    // Since when the name has waited for a turn. One that was tried has waited since then, so that new names cannot
    // stand before it for ever.
    [[nodiscard]] auto waiting_since(NameRows const& name) noexcept -> std::chrono::steady_clock::time_point
    {
        auto const tried = std::max(name.last_retry, name.view.last_ended);
        return tried.value_or(name.oldest_due);
    }

    // How much later than a name nothing speaks against a costly one takes its turn. Without it, everyone who let
    // recoveries run out of time once would stand before a server whose first PDU with a gap arrives after that. Within
    // one account it is how much longer a name must have waited to go before one that has answered.
    constexpr auto costly_wait = std::chrono::minutes{10};

    // The names of one account (PduRecoveryLedger::account_of) that have a due PDU.
    using AccountRows = std::map<std::string, NameRows, std::less<>>;

    // Whose turn it is within an account: names that have answered first, then the one tried longest ago. When those
    // that answer have used the account's time, one that has waited much longer goes before them.
    [[nodiscard]] auto next_name(AccountRows const& account) -> NameRows const&
    {
        return std::ranges::min_element(
                   account, {},
                   [](auto const& entry) {
                       auto const& name = entry.second;
                       auto const trusted = name.view.standing == PduRecoveryLedger::Standing::trusted;
                       return std::pair{!trusted, waiting_since(name) +
                                                      (name.view.answered ? std::chrono::minutes{0} : costly_wait)};
                   })
            ->second;
    }

    // Whose turn it is among the accounts, each with the name that is next in it. Trusted names first, the one whose
    // account has used the least time before the others. Then whoever has waited longest, since the last recovery of
    // the account or since the name's oldest due PDU arrived when that is later.
    [[nodiscard]] auto turn_of(NameRows const& name)
        -> std::tuple<bool, std::chrono::milliseconds, std::chrono::steady_clock::time_point>
    {
        auto const since = std::max(name.oldest_due, name.view.account_last_ended.value_or(name.oldest_due));
        switch (name.view.standing)
        {
        case PduRecoveryLedger::Standing::trusted:
            return {false, name.view.used, since};
        case PduRecoveryLedger::Standing::unknown:
            return {true, std::chrono::milliseconds{0}, since};
        case PduRecoveryLedger::Standing::costly:
            return {true, std::chrono::milliseconds{0}, since + costly_wait};
        }
        return {true, std::chrono::milliseconds{0}, since};
    }

    // True when the store holds everything `row` was waiting for, so that its retry needs nothing from the network.
    // The caller holds runtime.mutex and has made the index current.
    [[nodiscard]] auto misses_nothing(database::PersistentStore const& store,
                                      database::PersistentDeferredPdu const& row) -> bool
    {
        auto const awaited = store.deferred_pdu_awaits.awaited_by_row.find(row.event_id);
        return awaited == store.deferred_pdu_awaits.awaited_by_row.end() ||
               std::ranges::all_of(awaited->second, [&store](std::string const& event_id) {
                   return store.events.contains(event_id) && store.event_state_groups.contains(event_id);
               });
    }

    // Makes the index of what the retained PDUs wait for match the rows. The caller holds runtime.mutex.
    auto refresh_awaits(database::PersistentStore& store) -> void
    {
        if (store.deferred_pdu_awaits.indexed_rows != store.deferred_pdus.size())
        {
            database::rebuild_deferred_pdu_awaits(store);
        }
    }

    // When `row` may be tried again by its own back-off; `now` when it has none.
    [[nodiscard]] auto next_attempt_of(HomeserverRuntime const& runtime, database::PersistentDeferredPdu const& row,
                                       std::chrono::steady_clock::time_point now)
        -> std::chrono::steady_clock::time_point
    {
        auto const scheduled = runtime.deferred_pdu_next_attempt.find(row.event_id);
        return scheduled == runtime.deferred_pdu_next_attempt.end() ? now : scheduled->second;
    }

    // The due PDUs that miss something, for each account the name whose turn it is there. Without the names for which
    // no recovery may start now. The caller holds runtime.mutex.
    [[nodiscard]] auto next_names(HomeserverRuntime const& runtime,
                                  std::chrono::steady_clock::time_point now) -> std::vector<NameRows>
    {
        auto const now_ms = wall_clock_ms();
        auto const& rows = runtime.database.persistent_store.deferred_pdus;
        auto accounts = std::map<std::string, AccountRows, std::less<>>{};
        // The rows of a name by its origin as written, so that what it is called is worked out once.
        auto by_origin = std::map<std::string_view, NameRows*>{};
        for (auto index = std::size_t{0U}; index < rows.size(); ++index)
        {
            auto const& row = rows[index];
            auto [origin, is_new] = by_origin.try_emplace(row.origin, nullptr);
            if (is_new)
            {
                origin->second =
                    &accounts[PduRecoveryLedger::account_of(row.origin)][PduRecoveryLedger::name_of(row.origin)];
                origin->second->view = PduRecoveryLedger::process().view(row.origin, now);
            }
            auto const next_attempt = next_attempt_of(runtime, row, now);
            auto& known = *origin->second;
            if (row.attempts > 0U)
            {
                // The attempt before this one ended one back-off before the next. A row with no time (woken, or
                // loaded at start-up) was tried at most that long ago.
                auto const tried = next_attempt - deferred_pdu_backoff(row.attempts);
                known.last_retry = std::max(known.last_retry.value_or(tried), tried);
            }
            if (next_attempt > now)
            {
                continue;
            }
            auto const is_first = known.oldest_due == std::chrono::steady_clock::time_point::max();
            if (is_first || row.attempts < rows[known.next].attempts)
            {
                known.next = index;
            }
            known.oldest_due = std::min(known.oldest_due, now - std::chrono::milliseconds{now_ms - row.received_at_ms});
        }
        auto next = std::vector<NameRows>{};
        for (auto& [account, names] : accounts)
        {
            std::erase_if(names, [now](auto const& entry) {
                auto const& name = entry.second;
                return name.oldest_due == std::chrono::steady_clock::time_point::max() || name.view.busy ||
                       name.view.paused_until > now;
            });
            if (!names.empty())
            {
                next.push_back(next_name(names));
            }
        }
        return next;
    }

    // Takes the next PDU to retry, or nullopt when none may be tried now (ADR-0896). First one that misses nothing:
    // its retry costs no network. Then the accounts in turn (turn_of), and within an account its names (next_name).
    // The turn is not by room, because a sender chooses the rooms it names. The row taken is not due again until
    // `recovery_time` has passed, so no other thread of the job takes it meanwhile. The caller holds runtime.mutex.
    [[nodiscard]] auto take_turn(HomeserverRuntime& runtime, std::chrono::seconds recovery_time) -> std::optional<Turn>
    {
        auto const now = std::chrono::steady_clock::now();
        auto& store = runtime.database.persistent_store;
        refresh_awaits(store);
        auto const taken = [&](database::PersistentDeferredPdu const& row, std::optional<PduRecoveryPermit> place) {
            runtime.deferred_pdu_next_attempt[row.event_id] = now + recovery_time;
            return Turn{row,
                        runtime.federation.room_version_resolver ? runtime.federation.room_version_resolver(row.room_id)
                                                                 : std::string{},
                        std::move(place)};
        };
        for (auto const& row : store.deferred_pdus)
        {
            if (next_attempt_of(runtime, row, now) <= now && misses_nothing(store, row))
            {
                return std::invoke(taken, row, std::nullopt);
            }
        }
        auto names = next_names(runtime, now);
        std::ranges::stable_sort(names, {}, turn_of);
        for (auto const& name : names)
        {
            auto const& row = store.deferred_pdus[name.next];
            if (auto place = PduRecoveryPermit::reserve_for_retry(row.origin, recovery_time); place.has_value())
            {
                return std::invoke(taken, row, std::move(place));
            }
        }
        return std::nullopt;
    }

    // Whether a retained PDU that `current` sent is to be asked of `offered` instead, which has sent it again. The
    // server of its sender, `author`, always takes over: it is sure to have the history, and whoever else sent the PDU
    // first must not decide whether it is ever placed. Between others only when `current` could not give the history in
    // time and `offered` is known to answer, because whoever may move a row to its own name decides when it is retried
    // (ADR-0896).
    [[nodiscard]] auto origin_takes_over(std::string_view current, std::string_view offered,
                                         std::string_view author) -> bool
    {
        if (current == offered)
        {
            return false;
        }
        if (offered == author)
        {
            return true;
        }
        auto const now = std::chrono::steady_clock::now();
        auto const& ledger = PduRecoveryLedger::process();
        return ledger.view(current, now).failed &&
               ledger.view(offered, now).standing == PduRecoveryLedger::Standing::trusted;
    }

    // Makes room for `row` among the retained PDUs. False when it must be refused (ADR-0896). The caller holds
    // runtime.mutex.
    [[nodiscard]] auto make_room_for(HomeserverRuntime& runtime, database::PersistentDeferredPdu const& row) -> bool
    {
        auto& store = runtime.database.persistent_store;
        auto const now = std::chrono::steady_clock::now();
        auto const replaced = deferred_pdus_to_replace(store.deferred_pdus, row, [now](std::string_view domain) {
            return PduRecoveryLedger::process().has_trusted_name(domain, now);
        });
        if (!replaced.has_value())
        {
            return false;
        }
        for (auto const& event_id : *replaced)
        {
            if (auto const found = find_row(store, event_id); found != store.deferred_pdus.end())
            {
                // A copy, because dropping it changes the table; without the JSON, which is not logged.
                auto const gone = database::PersistentDeferredPdu{
                    found->event_id, found->room_id, found->origin, {}, found->received_at_ms, found->attempts};
                drop_deferral(runtime, gone, "replaced by a PDU of a sender that has fewer retained");
            }
        }
        return true;
    }

} // namespace

auto deferred_pdu_backoff(std::uint32_t attempts_so_far) noexcept -> std::chrono::milliseconds
{
    auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(deferred_pdu_initial_backoff);
    auto const cap = std::chrono::duration_cast<std::chrono::milliseconds>(deferred_pdu_max_backoff);
    for (auto i = std::uint32_t{1U}; i < attempts_so_far && delay < cap; ++i)
    {
        delay *= 2;
    }
    return std::min(delay, cap);
}

auto retain_pdu(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope,
                std::string const& stored_json) -> PduRetention
{
    // Without the server that sent it there is nowhere to fetch the missing
    // history from, so a retry could only fail the same way.
    if (envelope.origin.empty())
    {
        return PduRetention::refused;
    }
    auto& store = runtime.database.persistent_store;
    auto row = database::PersistentDeferredPdu{envelope.event_id, envelope.room_id, envelope.origin,
                                               stored_json,       wall_clock_ms(),  0U};
    if (auto const existing = find_row(store, envelope.event_id); existing != store.deferred_pdus.end())
    {
        row.received_at_ms = existing->received_at_ms;
        row.attempts = existing->attempts;
        auto const author = auth::user_id_server_name(envelope.sender);
        if (!origin_takes_over(existing->origin, envelope.origin, author))
        {
            row.origin = existing->origin;
        }
        else if (envelope.origin == author)
        {
            // What the others could not supply says nothing of this server: it has all the attempts, from now on.
            row.attempts = 0U;
            runtime.deferred_pdu_next_attempt.erase(row.event_id);
        }
    }
    else if (!make_room_for(runtime, row))
    {
        LOG_WARNING("Retained federation PDUs are at their limit and none may give way to this one; not retaining "
                    "event_id=" +
                    envelope.event_id + " room_id=" + envelope.room_id + " origin=" + envelope.origin);
        return PduRetention::refused;
    }
    switch (database::upsert_deferred_pdu(store, std::move(row)))
    {
    case database::DeferredPduUpsert::inserted:
    case database::DeferredPduUpsert::updated:
        return PduRetention::retained;
    case database::DeferredPduUpsert::refused_full:
        LOG_WARNING("Retained federation PDU set is full; not retaining event_id=" + envelope.event_id +
                    " room_id=" + envelope.room_id);
        return PduRetention::refused;
    case database::DeferredPduUpsert::persistence_failed:
        LOG_WARNING("Could not persist a retained federation PDU; event_id=" + envelope.event_id);
        return PduRetention::not_written;
    }
    return PduRetention::refused;
}

auto defer_unresolved_pdu(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope,
                          std::string const& stored_json) -> bool
{
    return retain_pdu(runtime, envelope, stored_json) == PduRetention::retained;
}

auto wake_deferred_pdus_waiting_for(HomeserverRuntime& runtime, std::string_view room_id, std::string_view event_id)
    -> void
{
    auto const guard = RuntimeLock{runtime.mutex};
    // The store indexes retained PDUs by the events they are missing (ADR-0326), so this costs the
    // rows that wait for `event_id`, never a search of the room's retained JSON.
    auto const woken = database::take_deferred_pdus_awaiting(runtime.database.persistent_store, room_id, event_id);
    for (auto const& woken_id : woken)
    {
        runtime.deferred_pdu_next_attempt.erase(woken_id);
    }
    if (!woken.empty() && runtime.deferred_pdu_retry_wake)
    {
        runtime.deferred_pdu_retry_wake();
    }
}

auto retry_deferred_pdus(HomeserverRuntime& runtime, StopFlag const& stop) -> std::chrono::milliseconds
{
    // Phase 1: drop what is over its limits or already stored. The table is read in place under the lock (copying it
    // would copy up to 32 MiB of JSON, every cycle), and what is to go is only noted. Each row then goes under a lock
    // of its own: a sender that filled the table at once makes it expire at once, and 2,000 deletions with their audit
    // entries under one lock would stop the server for seconds.
    struct Dropped final
    {
        std::string event_id{};
        std::string_view why{};
    };
    auto dropped = std::vector<Dropped>{};
    struct Stored final
    {
        std::string event_id{};
        std::string room_id{};
        std::string origin{};
    };
    auto stored = std::vector<Stored>{};
    {
        auto const guard = RuntimeLock{runtime.mutex};
        auto const now_ms = wall_clock_ms();
        for (auto const& row : runtime.database.persistent_store.deferred_pdus)
        {
            if (over_age_or_attempt_limit(row, now_ms))
            {
                dropped.push_back({row.event_id, row.attempts >= database::max_deferred_pdu_attempts
                                                     ? "retry attempts exhausted"
                                                     : "retained for too long"});
                continue;
            }
            // One lookup for each row. Whether it is an outlier that still waits to be judged is asked below, one row
            // for each hold of the lock, because that reads the state of the room.
            auto const& events = runtime.database.persistent_store.events;
            if (auto const event = events.find(row.event_id); event != events.end() && event->room_id == row.room_id)
            {
                stored.push_back({row.event_id, row.room_id, row.origin});
            }
        }
    }
    for (auto const& item : dropped)
    {
        if (stop.stop_requested())
        {
            break;
        }
        {
            auto const guard = RuntimeLock{runtime.mutex};
            auto& store = runtime.database.persistent_store;
            // Another thread of the job may have dropped it meanwhile, or the event's own server taken it over.
            if (auto const found = find_row(store, item.event_id);
                found != store.deferred_pdus.end() && over_age_or_attempt_limit(*found, wall_clock_ms()))
            {
                drop_deferral(runtime, {found->event_id, found->room_id, found->origin, {}, 0, found->attempts},
                              item.why);
            }
        }
        let_others_lock();
    }
    for (auto const& item : stored)
    {
        if (stop.stop_requested())
        {
            break;
        }
        {
            auto const guard = RuntimeLock{runtime.mutex};
            // Stored by some other path (backfill) since it was retained. Not an outlier that still waits to be judged
            // on this delivery (ADR-0919).
            if (pdu_event_already_stored(runtime, item.room_id, item.event_id, item.origin))
            {
                runtime.deferred_pdu_next_attempt.erase(item.event_id);
                std::ignore = database::remove_deferred_pdu(runtime.database.persistent_store, item.event_id);
            }
        }
        let_others_lock();
    }

    // Phase 2: one PDU after the other. Each is chosen under the lock, when it is its turn, and tried holding nothing:
    // ingestion takes its own locks and may go to the network for the missing history. The job's other threads do the
    // same at the same time.
    auto const recovery_time = std::chrono::seconds{runtime.federation.config.backfill_timeout_seconds};
    for (auto count = std::size_t{0U}; count < deferred_pdu_retry_batch && !stop.stop_requested(); ++count)
    {
        auto turn = std::invoke([&] {
            auto const guard = RuntimeLock{runtime.mutex};
            return take_turn(runtime, recovery_time);
        });
        if (!turn.has_value())
        {
            break;
        }
        auto const& row = turn->row;
        auto const envelope = federation::rebuild_inbound_pdu_envelope(row.pdu_json, turn->room_version, row.origin);
        if (!envelope.has_value() || envelope->event_id != row.event_id || envelope->room_id != row.room_id)
        {
            auto const guard = RuntimeLock{runtime.mutex};
            drop_deferral(runtime, row, "retained PDU no longer parses as the event it was kept for");
            continue;
        }
        // The production sink also publishes an accepted event to sync and the
        // push pipeline, which ingest_pdu_event alone does not.
        auto const refusals_before = core::ParseMemoryGate::refusals_on_this_thread();
        auto const result = std::invoke([&] {
            auto const recovery_scope =
                PduRecoveryScope{std::move(turn->place), std::chrono::steady_clock::now() + recovery_time};
            return runtime.federation.pdu_sink ? runtime.federation.pdu_sink(*envelope)
                                               : ingest_pdu_event(runtime, *envelope);
        });

        auto const guard = RuntimeLock{runtime.mutex};
        if (retry_is_finished(result.status))
        {
            LOG_INFO("Retained federation PDU resolved; event_id=" + row.event_id + " room_id=" + row.room_id +
                     " attempts=" + std::to_string(row.attempts));
            runtime.deferred_pdu_next_attempt.erase(row.event_id);
            std::ignore = database::remove_deferred_pdu(runtime.database.persistent_store, row.event_id);
            continue;
        }
        auto& store = runtime.database.persistent_store;
        auto const current = find_row(store, row.event_id);
        if (current == store.deferred_pdus.end())
        {
            runtime.deferred_pdu_next_attempt.erase(row.event_id);
            continue;
        }
        if (current->origin != row.origin)
        {
            // Another server took the PDU over meanwhile. This attempt was not one of its own.
            continue;
        }
        if (result.status == federation::PduIngestionStatus::main_overloaded ||
            core::ParseMemoryGate::refusals_on_this_thread() != refusals_before)
        {
            // This server had no room for it: for one more key lookup, say, or to read an answer about the missing
            // history while other documents held the memory (ADR-0910). That says nothing of the PDU or of its origin,
            // so it is not one of its attempts (ADR-0896); the age limit still holds. It waits as long again as it has
            // been kept, or a domain with many such PDUs would be asked for all of them every 30 seconds.
            auto const kept_for = std::chrono::milliseconds{wall_clock_ms() - row.received_at_ms};
            runtime.deferred_pdu_next_attempt[row.event_id] =
                std::chrono::steady_clock::now() +
                std::clamp<std::chrono::milliseconds>(kept_for, deferred_pdu_initial_backoff, deferred_pdu_max_backoff);
            continue;
        }
        auto next = *current;
        ++next.attempts;
        std::ignore = database::upsert_deferred_pdu(store, std::move(next));
        runtime.deferred_pdu_next_attempt[row.event_id] =
            std::chrono::steady_clock::now() + deferred_pdu_backoff(row.attempts + 1U);
    }

    // Phase 3: when to come back. A PDU that is due but found no place asks for the shortest delay.
    auto const guard = RuntimeLock{runtime.mutex};
    auto const now = std::chrono::steady_clock::now();
    auto& store = runtime.database.persistent_store;
    refresh_awaits(store);
    auto earliest = now + deferred_pdu_idle_delay;
    for (auto const& row : store.deferred_pdus)
    {
        auto next = next_attempt_of(runtime, row, now);
        if (next < earliest && !misses_nothing(store, row))
        {
            next = std::max(next, PduRecoveryLedger::process().view(row.origin, now).paused_until);
        }
        earliest = std::min(earliest, next);
    }
    auto const delay = std::chrono::duration_cast<std::chrono::milliseconds>(earliest - now);
    return std::max(delay, std::chrono::milliseconds{1000});
}

} // namespace merovingian::homeserver
