// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/HttpConnectionDispatcher.hpp"

#include "merovingian/config/Config.hpp"
#include "merovingian/config/HttpTransportConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ConnectionContext.hpp"
#include "merovingian/homeserver/HttpServerInternal.hpp"
#include "merovingian/homeserver/RoundOutcome.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/sync/ParkedPollLimits.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

namespace
{

    using detail::continue_response;
    using detail::receive_timeout_milliseconds;
    using detail::resume_parked_poll;
    using detail::serve_request_round;

    // Logged under the `http_server` module, like the rest of the transport.
    auto log_diagnostic(std::string_view event, std::vector<observability::StructuredLogField> fields,
                        observability::LogEventSeverity severity = observability::LogEventSeverity::debug) -> void
    {
        observability::log_diagnostic("http_server", event, fields, severity);
    }

    // C01: one client key may hold at most 1/16 of a process-wide parking budget (at least one connection). False
    // when the key is full. An empty key (a trusted proxy, which carries many clients over one address) and an
    // unbounded budget (cap 0) are exempt: `slot` stays empty and true is returned.
    constexpr auto per_key_divisor = std::uint32_t{16U};

    auto acquire_key_slot(http::ConnectionLimiter& limiter, std::string const& client_key, std::uint32_t cap,
                          std::optional<http::ConnectionLimiter::Slot>& slot) -> bool
    {
        slot.reset();
        if (cap == 0U || client_key.empty())
        {
            return true;
        }
        auto acquired = limiter.try_acquire(client_key, std::max(1U, cap / per_key_divisor));
        if (!acquired.has_value())
        {
            return false;
        }
        slot.emplace(std::move(*acquired));
        return true;
    }

} // namespace

auto HttpConnectionDispatcher::Impl::start() -> bool
{
    if (m_parker != nullptr)
    {
        return m_parker->running();
    }
    // At most one connection per worker is out of the parker at once, so the
    // pool's queue never holds more than its workers; and one client key may
    // hold at most a quarter of them (HTTP-1). A trusted proxy's connections
    // carry an empty key and are exempt from the second cap only.
    auto const workers = std::max<std::size_t>(1U, pool.worker_count());
    auto const limits =
        net::ConnectionParker::Limits{workers, std::max<std::size_t>(1U, workers / 4U), tuning.ready_wait_timeout};
    m_parker = std::make_unique<net::ConnectionParker>(
        limits, [weak = weak_from_this()](net::ConnectionParker::Dispatched dispatched) {
            if (auto const self = weak.lock(); self != nullptr)
            {
                self->dispatch(std::move(dispatched));
            }
        });
    if (!m_parker->start())
    {
        return false;
    }
    // Parking needs a sync pool to resume into and a notifier; otherwise long-polls keep their thread. A registry
    // already started by another dispatcher on this runtime is left to it.
    if (sync_pool != nullptr && runtime.sync_notifier != nullptr)
    {
        auto const& http_settings = runtime.homeserver.config.server().http;
        auto const park_limits =
            sync::ParkedPollLimits{http_settings.sync_max_in_flight, http_settings.sync_max_per_user};
        m_owns_poll_registry = runtime.sync_notifier->parking().start(
            park_limits, [pool = sync_pool](std::unique_ptr<sync::ParkedPoll> poll, sync::WakeReason reason) {
                resume_parked_poll(*pool, std::move(poll), reason);
            });
    }
    return true;
}

auto HttpConnectionDispatcher::Impl::parks_polls() const -> bool
{
    return m_owns_poll_registry && runtime.sync_notifier != nullptr && runtime.sync_notifier->parking().running();
}

auto HttpConnectionDispatcher::Impl::request_stop() -> void
{
    if (m_parker != nullptr)
    {
        m_parker->request_stop();
    }
    // After the parker: closes every parked long-poll and joins the registry thread before the pools stop (ADR-0569).
    if (m_owns_poll_registry)
    {
        runtime.sync_notifier->parking().request_stop();
    }
}

auto HttpConnectionDispatcher::Impl::running() const -> bool
{
    return m_parker != nullptr && m_parker->running();
}

auto HttpConnectionDispatcher::Impl::accept(core::SocketHandle socket, std::string peer_addr, HttpDispatchMode mode,
                                            ConnectionAdmission admission,
                                            std::optional<std::reference_wrapper<TlsServerContext>> tls_context) -> void
{
    ++stats.accepted_connections;
    auto owner = std::make_unique<HttpConnection>(std::move(socket), mode, std::move(peer_addr),
                                                  std::move(admission.client_key));
    auto& connection = *owner;
    if (admission.slot.has_value())
    {
        connection.connection_slot.emplace(std::move(*admission.slot));
    }
    connection.tls_handshake_owed = tls_context;
    park_awaiting_first_request(std::move(owner));
}

// A connection that has not yet sent its first request: newly accepted, or a
// TLS connection whose handshake has just completed. It must send a byte within
// the first-byte timeout, and at most listeners.max_queued_connections such
// connections wait at once (0: unbounded).
auto HttpConnectionDispatcher::Impl::park_awaiting_first_request(ConnectionOwner owner) -> void
{
    auto& connection = http_connection(owner);
    auto const cap = runtime.homeserver.config.listeners().max_queued_connections;
    auto reservation = ParkingReservation::try_acquire(m_parked_new, cap);
    if (!reservation.has_value())
    {
        log_diagnostic("connection.pending_cap_reached", {
                                                             {"cap", std::to_string(cap), false}
        });
        return; // ~owner closes it
    }
    if (!acquire_key_slot(m_pending_per_key, connection.client_key, cap, connection.parked_key_slot))
    {
        log_diagnostic("connection.pending_key_cap_reached", {
                                                                 {"cap", std::to_string(cap), false}
        });
        return; // ~owner closes it
    }
    connection.parked_reservation = std::move(reservation);
    auto key = connection.client_key;
    if (!m_parker->park(std::move(owner), std::move(key), std::chrono::steady_clock::now() + tuning.first_byte_timeout))
    {
        log_diagnostic("connection.refused_stopping", {});
    }
}

auto HttpConnectionDispatcher::Impl::reserve_keep_alive(HttpConnection& connection, std::uint32_t cap) -> bool
{
    auto reservation = ParkingReservation::try_acquire(m_parked_keep_alive, cap);
    if (!reservation.has_value())
    {
        return false;
    }
    if (!acquire_key_slot(m_keep_alive_per_key, connection.client_key, cap, connection.parked_key_slot))
    {
        return false;
    }
    connection.parked_reservation = std::move(reservation);
    return true;
}

auto HttpConnectionDispatcher::Impl::park_for_next_request(ConnectionOwner owner) -> void
{
    auto& connection = http_connection(owner);
    auto const idle = std::chrono::seconds{runtime.homeserver.config.server().http.keep_alive_idle_seconds};
    auto key = connection.client_key;
    // A stopped parker closes the connection: shutdown in progress.
    std::ignore = m_parker->park(std::move(owner), std::move(key), std::chrono::steady_clock::now() + idle);
}

auto HttpConnectionDispatcher::Impl::log_evicted_responses(std::size_t responses, std::uint64_t bytes) -> void
{
    // Clients decide how often this happens, so one line a minute carries what came since the last.
    {
        auto const lock = std::lock_guard{m_eviction_log_mutex};
        m_unlogged_evictions += responses;
        m_unlogged_evicted_bytes += bytes;
        auto const now = std::chrono::steady_clock::now();
        if (m_evictions_logged_at.has_value() && now - *m_evictions_logged_at < std::chrono::minutes{1})
        {
            return;
        }
        m_evictions_logged_at = now;
        responses = std::exchange(m_unlogged_evictions, 0U);
        bytes = std::exchange(m_unlogged_evicted_bytes, 0U);
    }
    log_diagnostic("response.parked_evicted",
                   {
                       {"responses", std::to_string(responses), false},
                       {"bytes",     std::to_string(bytes),     false}
    },
                   observability::LogEventSeverity::warning);
}

auto HttpConnectionDispatcher::Impl::park_unread_response(ConnectionOwner owner) -> void
{
    auto& connection = http_connection(owner);
    if (!connection.pending_response.has_value())
    {
        return; // ~owner closes it: there is nothing to wait for
    }
    auto const& response = *connection.pending_response;
    if (!connection.response_hold.has_value())
    {
        // Counted once for the whole response: what is left only shrinks, but for the chunks of a streamed one, which
        // are all of one size.
        auto const cost = tuning.parked_response_overhead + response.uncounted_bytes();
        auto hold = m_parked_responses.try_hold(connection.response_client_key, cost, connection.fd());
        if (!hold.has_value())
        {
            log_diagnostic("response.parked_budget_full",
                           {
                               {"bytes", std::to_string(cost), false}
            },
                           observability::LogEventSeverity::warning);
            return; // ~owner closes it
        }
        if (hold->evicted_responses() != 0U)
        {
            log_evicted_responses(hold->evicted_responses(), hold->evicted_bytes());
        }
        connection.response_hold.emplace(std::move(*hold));
    }
    auto const deadline =
        std::min(response.deadline(), std::chrono::steady_clock::now() + tuning.response_stall_timeout);
    auto key = connection.client_key;
    // A stopped parker closes the connection: shutdown in progress.
    std::ignore = m_parker->park(std::move(owner), std::move(key), deadline);
}

// On the parker thread, with no lock held. The job is shared only because pool
// tasks are copyable std::functions; exactly one task runs it.
auto HttpConnectionDispatcher::Impl::dispatch(net::ConnectionParker::Dispatched dispatched) -> void
{
    auto job = std::make_shared<net::ConnectionParker::Dispatched>( // SHARED_PTR: reviewed — copyable pool task
        std::move(dispatched));
    auto self = shared_from_this();
    if (!pool.submit([self, job] {
            self->serve(std::move(*job));
        }))
    {
        // Only when the pool is stopping: the parker never has more
        // connections out than the pool has workers. ~job closes it.
        log_diagnostic("connection.dispatch_refused", {});
    }
}

// On a pool worker. `dispatched.share` is this connection's claim on the
// worker caps; it is released when this returns, whichever way.
auto HttpConnectionDispatcher::Impl::serve(net::ConnectionParker::Dispatched dispatched) -> void
{
    auto owner = std::move(dispatched.connection);
    auto& connection = http_connection(owner);
    auto ctx = ConnectionContext{runtime, stats,           sync_pool,           media_fetch_pool, shared_from_this(),
                                 tuning,  connection.mode, connection.peer_addr};
    if (connection.pending_response.has_value())
    {
        // The parking slot stays: the head that is on its way promises to keep the connection.
        auto const outcome = continue_response(ctx, owner);
        finish_round(outcome, std::move(owner));
        return;
    }
    // No longer parked: its parking slot goes back.
    connection.parked_reservation.reset();
    connection.parked_key_slot.reset();
    if (connection.tls_handshake_owed.has_value())
    {
        // The ClientHello is readable; the handshake is bounded by the
        // handshake timeout and counts against the client's worker share.
        auto& tls_context = connection.tls_handshake_owed->get();
        connection.tls_handshake_owed.reset();
        auto accepted = accept_tls_connection(tls_context, connection.fd(), receive_timeout_milliseconds);
        if (!accepted.ok())
        {
            ++stats.rejected_requests;
            log_diagnostic("tls.handshake.rejected", {
                                                         {"reason", accepted.error, false}
            });
            return; // ~owner closes it
        }
        connection.tls.emplace(std::move(*accepted.connection));
        park_awaiting_first_request(std::move(owner));
        return;
    }
    auto const outcome = serve_request_round(ctx, connection, owner);
    finish_round(outcome, std::move(owner));
}

auto HttpConnectionDispatcher::Impl::finish_round(RoundOutcome outcome, ConnectionOwner owner) -> void
{
    switch (outcome)
    {
    case RoundOutcome::close_connection:
        return; // ~owner closes it
    case RoundOutcome::continue_keep_alive:
        park_for_next_request(std::move(owner));
        return;
    case RoundOutcome::transferred:
        return; // somebody else owns it
    }
}

HttpConnectionDispatcher::HttpConnectionDispatcher(ClientServerRuntime& runtime, HttpServeStats& stats,
                                                   net::ThreadPool& pool, net::ThreadPool* sync_pool,
                                                   HttpServeTuning tuning, net::ThreadPool* media_fetch_pool)
    : m_impl{std::make_shared<Impl>(runtime, stats, pool, sync_pool, tuning, media_fetch_pool)}
{
}

HttpConnectionDispatcher::~HttpConnectionDispatcher()
{
    m_impl->request_stop();
}

auto HttpConnectionDispatcher::start() -> bool
{
    return m_impl->start();
}

auto HttpConnectionDispatcher::request_stop() -> void
{
    m_impl->request_stop();
}

auto HttpConnectionDispatcher::running() const -> bool
{
    return m_impl->running();
}

auto HttpConnectionDispatcher::impl() noexcept -> Impl&
{
    return *m_impl;
}

} // namespace merovingian::homeserver
