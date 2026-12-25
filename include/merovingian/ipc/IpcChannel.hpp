// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/crypto/IpcAuthKey.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace merovingian::crypto
{
class IpcStreamCipher;
} // namespace merovingian::crypto

namespace merovingian::ipc
{

// Default maximum plaintext size for a single IPC frame (24 MiB).
// Federation transactions have no hard spec limit, but a 50 MiB cap (the prior
// default) let a single oversized frame pin 50 MiB of heap and silently stall
// federation when it was dropped. 16 MiB (the immediately prior default)
// bounded the per-frame allocation but was sized as if a frame's body cost
// equalled the raw HTTP payload it carries. It doesn't: outbound_http_response
// and fed_response frames (src/ipc/FederationIpcFrames.cpp) base64-encode
// the HTTP response body before framing, a fixed 4/3 expansion. A response
// body at http::OutboundRequest::max_response_body_bytes (16 MiB by default —
// the ceiling a large room's send_join response legitimately reaches) becomes
// ~21.3 MiB once encoded plus envelope overhead, which no longer fits under a
// 16 MiB cap; the oversize-frame guard below then drops it and the caller
// sees a bare IPC timeout instead of the join succeeding. 24 MiB restores
// headroom above that ~21.3 MiB worst case while still keeping the per-frame
// allocation a compromised worker can pin tightly bounded.
inline constexpr std::uint32_t kIpcMaxFrameBytes{24U * 1024U * 1024U};

// Computes the max_frame_bytes an IpcChannel needs to carry an
// outbound_http_response/fed_response frame whose HTTP body is up to
// max_response_body_bytes (see kIpcMaxFrameBytes above for why the frame
// must be sized off the base64-encoded 4/3 expansion, not the raw body).
// Adds 2 MiB of headroom for the surrounding JSON envelope and never returns
// less than kIpcMaxFrameBytes, so callers passing the 16 MiB default get
// exactly today's behaviour. Both the supervisor (main process) and the
// worker must compute this the same way from the same config value, or the
// smaller side silently drops the other's oversize frames.
[[nodiscard]] auto frame_bytes_for_response_cap(std::uint64_t max_response_body_bytes) noexcept -> std::uint32_t;

// Compute the common bidirectional frame budget for configured federation
// traffic. Responses use the fixed base64 expansion above; requests can carry
// arbitrary body bytes nested in JSON strings, so reserve six times the body,
// header and start-line budgets plus the same envelope headroom. Arithmetic
// saturates at the uint32 frame-length limit rather than wrapping.
[[nodiscard]] auto frame_bytes_for_transport_caps(std::uint64_t max_response_body_bytes,
                                                  std::uint64_t federation_request_body_bytes,
                                                  std::uint64_t general_request_body_bytes, std::uint64_t header_bytes,
                                                  std::uint64_t start_line_bytes) noexcept -> std::uint32_t;

// Bidirectional encrypted IPC channel over an AF_UNIX socketpair fd.
//
// Security model:
//   - Ephemeral crypto_kx key exchange on construction; keys are wiped after derivation.
//   - The KX handshake is mutually authenticated: both peers derive the same
//     crypto::IpcAuthKey from the operator master-key file and MAC each other's
//     ephemeral public keys with it. A peer that cannot prove possession of the
//     master key is rejected (fail-closed). crypto_kx alone is confidentiality only.
//   - All subsequent traffic is AEAD-encrypted via crypto_secretstream_xchacha20poly1305.
//   - No filesystem socket path: fd is inherited from posix_spawn, invisible to ls/netstat.
//
// Wire format (post-handshake, all big-endian):
//   [4-byte ciphertext length][ciphertext = plaintext + ABYTES overhead]
//
// JSON framing:
//   The channel injects "id" (and "reply_to" for responses) into every frame.
//   Callers provide JSON bodies WITHOUT these fields; the channel prepends them.
//
// Thread safety:
//   - One reader thread (started by start()) owns all decryption/read state.
//     It only routes frames: responses wake their pending send_request waiter,
//     and request frames are queued for the dispatch thread. The reader never
//     runs caller code, so a blocked request handler can never stall response
//     delivery (the federation-worker drip-feed deadlock: a handler waiting on
//     a lock held by a thread that is itself blocked in send_request would
//     otherwise wedge the channel until the send_request timeout).
//   - One dispatch thread (also started by start()) invokes the request
//     handler for queued request frames, one at a time, in arrival order.
//   - Any number of threads may call send_request/send_response/send_notification;
//     a write mutex serialises their encryption/write operations.
class IpcChannel final
{
public:
    enum class Role
    {
        server, // crypto_kx server role; sends secretstream header first
        client, // crypto_kx client role; receives secretstream header first
    };

    // Invoked from the channel's dispatch thread for every inbound frame with
    // no "reply_to", one frame at a time, in arrival order.
    // id: the frame's "id". json: the full JSON frame string.
    // A handler that blocks does not stall response routing (the reader thread
    // keeps delivering send_request replies), but it does delay every later
    // request frame on this channel — still dispatch expensive work to a
    // thread pool. Handlers must never call stop() on their own channel: stop()
    // joins the dispatch thread, and a thread cannot join itself.
    using RequestHandler = std::function<void(std::uint64_t id, std::string json)>;

    // Performs the ephemeral key exchange synchronously and authenticates the
    // peer by MACing the ephemeral KX public keys with auth_key. Throws
    // std::runtime_error on failure (including authentication failure). Does not
    // start the reader thread; call start() after set_request_handler().
    explicit IpcChannel(core::FileDescriptor fd, Role role, crypto::IpcAuthKey auth_key,
                        std::uint32_t max_frame_bytes = kIpcMaxFrameBytes);
    ~IpcChannel();

    IpcChannel(IpcChannel const&) = delete;
    auto operator=(IpcChannel const&) -> IpcChannel& = delete;
    IpcChannel(IpcChannel&&) = delete;
    auto operator=(IpcChannel&&) -> IpcChannel& = delete;

    // Must be set before start().
    auto set_request_handler(RequestHandler handler) -> void;

    // Starts the reader and dispatch threads. May only be called once.
    auto start() -> void;

    // Closes the fd (unblocking any blocked read) and joins the reader and
    // dispatch threads. Request frames already queued for dispatch are still
    // handled before the dispatch thread exits. Must not be called from a
    // request handler (see RequestHandler).
    auto stop() noexcept -> void;

    // Sends a request and blocks until a matching reply_to frame arrives.
    // Returns nullopt on timeout or channel failure.
    // json_body: a JSON object WITHOUT "id" or "reply_to".
    // verified_origin is main-owned identity from signature verification, never
    // worker JSON. Empty identity cannot authorize a worker EDU relay. The
    // monotonic deadline starts before publication/write, not after a blocked write.
    // edu_digests are the digests of the EDUs the main-verified request body carries, one per occurrence
    // (F-74, ADR-0395). Like verified_origin they are main-owned and never read from worker JSON; the entry
    // owns them before it is published, and an EDU relay is admitted only against one it has not yet used.
    // relay_digests are the same for the claim and query relays the request may cause (GHSA-3p5v-vrg8-f545,
    // ADR-0595): main-owned, made by federation::verified_request_relay_digests, each admitted once.
    [[nodiscard]] auto send_request(std::string_view json_body, std::chrono::seconds timeout = std::chrono::seconds{30},
                                    std::string_view verified_origin = {}, std::vector<std::string> edu_digests = {},
                                    std::vector<std::string> relay_digests = {}) -> std::optional<std::string>;

    // EDU admission linearizes at this locked check, after the caller has acquired
    // its runtime lock. No pending lock escapes this call or covers a sink callback.
    // An already admitted operation may finish after its parent completes/stops.
    [[nodiscard]] auto matches_pending_origin(std::uint64_t parent_request_id, std::string_view claimed_origin) const
        -> bool;

    // The same admission for one relayed EDU: the parent must pass matches_pending_origin AND hold a digest equal
    // to edu_digest that no earlier relay used. The first such digest is marked used under the same lock, so an
    // EDU in the body is admitted once per occurrence. Holds the pending lock only for this call (a scan of at
    // most the transaction's EDU limit); the caller runs the sink after it returns. False for no match.
    [[nodiscard]] auto consume_pending_edu(std::uint64_t parent_request_id, std::string_view claimed_origin,
                                           std::string_view edu_digest) -> bool;

    // The admission for a claim or query relay (GHSA-3p5v-vrg8-f545, ADR-0595): the parent must be live on this
    // channel with a verified origin, and hold a relay digest equal to relay_digest that no earlier relay used. The
    // first such digest is marked used under the pending lock, so one verified request authorises each relay once.
    // The relay carries no origin of its own (the providers take none), so none is compared. Holds the pending lock
    // only for this call; the caller runs the provider after it returns. False for no match.
    [[nodiscard]] auto consume_pending_relay(std::uint64_t parent_request_id, std::string_view relay_digest) -> bool;

    // Sends a response to an inbound request. json_body: without "id"/"reply_to". A response that cannot be
    // written ends the channel (healthy() turns false, ADR-0734); one over the cap is replaced as described above.
    auto send_response(std::uint64_t reply_to, std::string_view json_body) -> void;

    // Says that the request gets no answer: its sender fails now, and not at its timeout.
    auto send_failure(std::uint64_t reply_to) -> void;

    // Sends a one-way notification (no response expected). json_body: without "id"/"reply_to". False when the frame
    // (body plus header) is over the cap or could not be written; nothing was sent then.
    [[nodiscard]] auto send_notification(std::string_view json_body) -> bool;

    // Set the maximum number of in-flight requests this channel will accept from
    // the peer. 0 means unbounded (the default). Must be called before start();
    // changing it after start() is racy and is not supported.
    auto set_max_in_flight(std::size_t cap) noexcept -> void;

    // Set the maximum number of request frames and queued bytes the reader thread
    // will hold in dispatch_queue_ before treating the channel as flooded.
    // 0 means unbounded (legacy default). Must be called before start(); changing
    // it after start() is racy and is not supported. Bounds both count and bytes
    // so a compromised peer cannot OOM the process with a flood of large frames
    // that have not yet reached the in-flight handler cap (CRY-2).
    auto set_dispatch_queue_limits(std::size_t max_count, std::uint64_t max_bytes) noexcept -> void;

    // Try to acquire an in-flight slot. Returns false if the channel is already
    // at max_in_flight. Must be paired with release_in_flight() on every path.
    [[nodiscard]] auto try_acquire_in_flight() noexcept -> bool;

    // Release a slot acquired by try_acquire_in_flight().
    auto release_in_flight() noexcept -> void;

    [[nodiscard]] auto healthy() const noexcept -> bool;

    // Assembles a wire frame: {"id":N[,"reply_to":M][,<body fields>]}.
    // body: a JSON object WITHOUT "id"/"reply_to"; "{}" contributes no fields
    // (#451). Public so framing is directly testable; sending still goes
    // through send_request/send_response/send_notification.
    [[nodiscard]] auto build_frame(std::uint64_t id, std::optional<std::uint64_t> reply_to, std::string_view body)
        -> std::string;

private:
    [[nodiscard]] auto raw_send_exact(void const* buf, std::size_t n) noexcept -> bool;
    [[nodiscard]] auto raw_recv_exact(void* buf, std::size_t n) noexcept -> bool;
    // Writes one frame. A failure after encryption ends the channel (end_after_failed_write, ADR-0734); one before
    // it (over the cap, no memory) leaves the channel as it was.
    [[nodiscard]] auto write_frame(std::string_view plaintext) noexcept -> bool;
    auto end_after_failed_write() noexcept -> void;
    [[nodiscard]] auto read_frame() noexcept -> std::optional<std::string>;
    // Logs a warning that a frame of `body.size()` bytes for the given IPC
    // message kind was dropped for exceeding the frame cap. The frame "type"
    // is extracted from the body for diagnostics. Used by the send paths so an
    // oversize frame is never silently dropped (issue #325).
    auto report_oversize_drop(std::string_view json_body, char const* kind) const noexcept -> void;
    auto reader_loop() -> void;
    auto dispatcher_loop() -> void;

    core::FileDescriptor fd_;
    std::uint32_t max_frame_bytes_{kIpcMaxFrameBytes};

    // Pimpl to the libsodium-backed stream cipher. Lives in src/crypto/ so the
    // IPC module never calls libsodium directly (crypto-boundary rule, issue #396).
    std::unique_ptr<crypto::IpcStreamCipher> cipher_;

    std::mutex write_mu_{};
    std::atomic<std::uint64_t> next_id_{1U};

    struct PendingEntry final
    {
        std::optional<std::string> response{};
        bool ready{false};
        std::string verified_origin{};
        // One per EDU occurrence in the verified body; `used` set by consume_pending_edu under pending_mu_.
        struct EduDigest final
        {
            std::string digest{};
            bool used{false};
        };
        std::vector<EduDigest> edu_digests{};
        // One per claim or query relay the verified request may cause; `used` set by consume_pending_relay under
        // pending_mu_. Kept apart from edu_digests so neither admission can spend the other's entries.
        std::vector<EduDigest> relay_digests{};
        std::chrono::steady_clock::time_point deadline{};
        std::condition_variable cv{};
    };
    // Whether the entry may authorise a relay claiming `claimed_origin` now. Caller holds pending_mu_.
    [[nodiscard]] auto pending_admits_origin(PendingEntry const& entry, std::string_view claimed_origin) const noexcept
        -> bool;
    mutable std::mutex pending_mu_{};
    // Reader thread and waiting caller each hold a reference; the map entry is
    // erased while the caller still holds its copy, so the entry is destroyed
    // only after the waiter has consumed the response.
    std::map<std::uint64_t, std::shared_ptr<PendingEntry>> pending_{}; // SHARED_PTR: reviewed — reader/caller co-own

    RequestHandler request_handler_{};
    std::thread reader_thread_{};
    std::atomic<bool> running_{false};
    std::atomic<bool> healthy_{true};

    // Request frames queued by the reader thread for the dispatch thread.
    // Keeping the reader out of handler code is what guarantees responses are
    // always routed promptly (see the thread-safety notes above).
    std::mutex dispatch_mu_{};
    std::condition_variable dispatch_cv_{};
    std::deque<std::pair<std::uint64_t, std::string>> dispatch_queue_{};
    std::thread dispatch_thread_{};

    // Per-channel cap on the reader-side dispatch queue. When either cap would
    // be exceeded the channel is marked unhealthy so the peer sees retries
    // rather than an unbounded memory sink.
    std::size_t dispatch_queue_max_count_{0U};
    std::uint64_t dispatch_queue_max_bytes_{0U};
    std::uint64_t dispatch_queue_bytes_{0U};

    // Per-channel cap on requests that have been received but not yet replied
    // to. Enforced by the request handler (main-side WorkerPool), not by the
    // channel itself, because the handler offloads real work to a thread pool.
    std::size_t max_in_flight_{0U};
    std::atomic<std::size_t> in_flight_{0U};
};

} // namespace merovingian::ipc
