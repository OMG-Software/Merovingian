// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/SecretBuffer.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace merovingian::federation
{

struct DispatchWorkerConfig final
{
    // Identity used when signing outbound traffic. The signing identity
    // mirrors the runtime's persisted Ed25519 signing key. `secret_key` is
    // the raw 64-byte libsodium Ed25519 secret key, held in an owning,
    // mlocked, zeroised SecretBuffer so the worker never keeps an unpinned
    // std::string copy. Per-call OutboundCall objects borrow it via .bytes().
    std::string origin{};
    std::string key_id{};
    core::SecretBuffer secret_key{};
    // Bound on the in-memory queue, in slots: a transaction takes one for each started `dispatch_slot_body_bytes` of
    // its body, so the bound holds for the bytes as well as for the count (ADR-0892). Enforced fail-closed: enqueue
    // returns false once the limit is hit. Zero disables the bound for tests.
    std::size_t max_queue_depth{1024U};
    // Bound on how many slots one destination may hold, so a dead or hostile peer
    // whose circuit stays open cannot fill the queue every other peer shares (security audit
    // run-1). Past it enqueue refuses the transaction and counts it in `rejected`; the peer
    // fetches what it missed itself once it is reachable (prev_events, /get_missing_events).
    // Its invites are counted apart, against a share of the same size (ADR-0890).
    // Zero derives it from max_queue_depth: see effective_max_pending_per_destination.
    std::size_t max_pending_per_destination{0U};
    // Bound on the slots that destinations whose last attempt did not succeed, those never tried included, and all
    // invites may hold between them, so that many dead or invented peers cannot fill what one cannot (ADR-0621,
    // ADR-0891). Past it they are refused, and the largest holders give up their newest transactions. Zero derives it
    // from max_queue_depth: see effective_max_pending_failing.
    std::size_t max_pending_failing_destinations{0U};
    // A failing destination's transaction, and any invite, older than this leaves the queue and the database, however
    // few retries it has used. The peer fetches what it missed itself. The transactions of a destination that is not
    // failing are never aged out.
    std::uint64_t max_failing_transaction_age_ms{24U * 60U * 60U * 1000U};
    // How often at most the queue is walked for that age.
    std::uint64_t age_sweep_interval_ms{60U * 1000U};
    // How many destinations that have answered, but have nothing queued, are remembered between them (ADR-0892). Past
    // it the ones that answered longest ago are forgotten, at the same interval. Well above the number of servers a
    // homeserver in large public rooms talks to; forgetting one costs it only its place among the proven ones until it
    // answers again. A destination that never answered is forgotten as soon as nothing is queued for it.
    std::size_t max_remembered_destinations{16384U};
    // Why the operator's policy excludes a destination, empty when it does not (ADR-0391). Enqueue refuses such a
    // transaction and replay drops its durable row, so nothing queued can reach one: the policy cannot change
    // while the process runs. Unset excludes nothing.
    std::function<std::string(std::string_view destination)> destination_refusal{};
    // Maximum number of retry attempts before a transaction is dropped and
    // recorded as terminally failed. Matches the federation backoff curve.
    std::uint32_t max_retries{8U};
    // Threads delivering at once. One destination holds at most one of them at a time (ADR-0354).
    std::size_t delivery_threads{1U};
    // The whole of one attempt once the destination is known.
    std::uint32_t attempt_timeout_seconds{30U};
    // An attempt, discovery included, that took longer than this and then succeeded counts against
    // the destination all the same (ADR-0354).
    std::uint64_t slow_attempt_ms{10000U};
    // How long a shutdown keeps delivering what was already due. What it does not reach stays durable.
    std::chrono::milliseconds shutdown_drain_budget{std::chrono::seconds{30}};
    // Optional PEM CA bundle trusted in place of the system trust store. Only ever set by tests, as
    // with OutboundCall::trusted_ca_pem.
    std::string trusted_ca_pem{};
    // How long the worker sleeps when the queue is empty before re-checking
    // for shutdown. Smaller values shorten shutdown latency.
    std::chrono::milliseconds idle_poll{std::chrono::milliseconds{50}};
};

} // namespace merovingian::federation
