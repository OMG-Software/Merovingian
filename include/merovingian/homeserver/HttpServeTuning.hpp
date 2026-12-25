// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/http/ResponseWrite.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace merovingian::homeserver
{

// Connection-level timing and limits the transport enforces (ADR-0077). The
// defaults are the production values; tests shorten them.
struct HttpServeTuning final
{
    // A new connection (and a TLS connection after its handshake) must send a
    // byte within this window, or the dispatcher closes it without a worker
    // ever touching it.
    std::chrono::milliseconds first_byte_timeout{5000};
    // A readable connection that has waited this long for a worker share (its
    // client already holds its share of the workers) is closed (audit run-3
    // C01). Zero disables the limit.
    std::chrono::milliseconds ready_wait_timeout{30000};
    // Minimum request-body rate: once `body_rate_grace` has passed since the
    // body read started, the bytes received so far must be at least
    // `body_min_bytes_per_second` x (elapsed - grace); otherwise 408 and close.
    std::chrono::milliseconds body_rate_grace{10000};
    std::size_t body_min_bytes_per_second{16U * 1024U};
    // HTTP-8: after this many requests, or once the connection is this old,
    // the next response carries Connection: close.
    std::uint32_t max_requests_per_connection{1000U};
    std::chrono::seconds max_connection_lifetime{3600};
    // The time a peer has to take a response: this, and more by its size
    // (http::response_write_allowance, ADR-0937).
    std::chrono::milliseconds response_write_grace{http::default_response_write_grace};
    std::uint64_t response_min_bytes_per_second{http::default_response_min_bytes_per_second};
    // A response that waits on a parked connection is given up when the client has made no room in the socket for this
    // long, or its own time above has run out (ADR-0970).
    std::chrono::milliseconds response_stall_timeout{30000};
    // What the responses that wait so may hold together, each counted as its bytes and `parked_response_overhead`.
    // Answers that hold a share of the budgets of ADR-0932 are counted there. Ten downloads of 50 MiB fit, which a
    // PostgreSQL database cannot stream.
    std::uint64_t parked_response_bytes{std::uint64_t{512U} * 1024U * 1024U};
    // What a waiting response costs whatever its size: the descriptor, and its bytes in the kernel's send buffer.
    // With it, at most 2048 responses wait.
    std::uint64_t parked_response_overhead{std::uint64_t{256U} * 1024U};
};

} // namespace merovingian::homeserver
