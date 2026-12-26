// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/config/FederationWorkerConfig.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/homeserver/ClientOutboundProxy.hpp"
#include "merovingian/homeserver/FederationProxy.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/RoomSyncStatus.hpp"
#include "merovingian/homeserver/WorkerSnapshotService.hpp"
#include "merovingian/homeserver/WorkerSupervisor.hpp"
#include "merovingian/http/OutboundRequest.hpp"
#include "merovingian/http/OutboundResult.hpp"
#include "merovingian/ipc/IpcChannel.hpp"
#include "merovingian/net/ThreadPool.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace merovingian::homeserver
{

struct HomeserverRuntime;

// Computes the federation worker shard index for a room ID.
// Non-room requests pass an empty room_id and are always routed to shard 0.
// Uses FNV-1a 32-bit: shard = fnv1a_32(room_id) % shards.
[[nodiscard]] auto federation_worker_shard_for(std::string_view room_id, std::uint32_t shards) noexcept -> std::size_t;

// The `origin` a relayed frame names, if the request it names as its parent is one that main verified for that origin
// and that is still open on the channel the frame came over; else empty. A worker's word alone counts for nothing.
[[nodiscard]] auto verified_relay_origin(ipc::IpcChannel const& receiving_channel, std::string_view request_json)
    -> std::string;

// The three relays that carry an event, as WorkerPool calls them. Each asks verified_relay_origin() first and does
// nothing for a frame without one: main judges the origin's policy rule and the room's ACL by the frame's `origin`, so
// that must be the server whose request main verified (ADR-0991). The answer then is one that the sender tries again
// after, because the request can also have run out of time while the worker served it.
[[nodiscard]] auto handle_pdu_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                             ipc::IpcChannel const& receiving_channel)
    -> federation::PduIngestionResult;
[[nodiscard]] auto handle_membership_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                    ipc::IpcChannel const& receiving_channel) -> std::string;
[[nodiscard]] auto handle_invite_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                ipc::IpcChannel const& receiving_channel) -> std::string;

// Handles a "pdu_ingest" IPC request (a worker relaying a PDU from an inbound
// /send transaction so it is persisted through main's pdu_sink). Exposed as a
// free function for the same test-seam reason handle_membership_ingest_request
// is. Takes the wire JSON a worker sends and returns the ingestion result;
// WorkerPool serializes it and, on acceptance, notifies every shard (ADR-0758).
// `verified_origin` is verified_relay_origin() of the frame: whose share of main's key lookups it uses (ADR-0966).
[[nodiscard]] auto handle_pdu_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                             std::string_view verified_origin = {}) -> federation::PduIngestionResult;

// Handles a "membership_ingest" IPC request (a worker relaying a send_join /
// send_leave / send_knock acceptance so it persists through main's own
// PersistentStore rather than the worker's — see docs/architecture.md,
// "Federation worker room staleness"). Exposed as a free function, separate
// from WorkerPool's private per-worker request-handler lambda, so it has a
// seam tests can drive directly without spawning a real worker subprocess
// (which would additionally have to clear the unrelated "remote is unknown"
// federation-policy gate before ever reaching this code). Takes and returns
// the same wire JSON a worker sends/receives over the IPC channel.
// `verified_origin` as for handle_pdu_ingest_request.
[[nodiscard]] auto handle_membership_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                    std::string_view verified_origin = {}) -> std::string;

// The digests of the EDUs a main-verified inbound /send body carries, one per occurrence, in body order
// (F-74, ADR-0395). WorkerPool::handle hands them to the IPC channel with the request, and
// handle_edu_ingest_request admits a worker-relayed EDU only against one it has not used. Empty unless the
// request is a signature-verified PUT /_matrix/federation/v1/send/{txnId} whose body parses as a transaction,
// and empty when the body holds more than `max_edus` EDUs: the worker refuses such a transaction whole, so it
// relays none of them. Exposed for tests; takes no lock and makes no call.
[[nodiscard]] auto verified_send_edu_digests(LocalHttpRequest const& request, std::uint32_t max_edus)
    -> std::vector<std::string>;

// Handles an "edu_ingest" IPC request (a worker relaying an inbound EDU —
// m.typing, m.receipt, m.presence, m.direct_to_device, or
// m.device_list_update — so it reaches main's edu_sink instead of being
// dropped inside the worker process). See docs/architecture.md, "Federation
// worker EDU relay". Exposed as a free function for the same reason
// handle_membership_ingest_request is: a seam tests can drive directly
// without spawning a real worker subprocess. Takes and returns the same wire
// JSON a worker sends/receives over the IPC channel.
[[nodiscard]] auto handle_edu_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                             ipc::IpcChannel& receiving_channel) -> std::string;

// Handles an "invite_ingest" IPC request (a worker relaying an inbound
// PUT /_matrix/federation/{v1,v2}/invite acceptance so the invite's
// membership row, invite metadata, and event persist through main's own
// PersistentStore rather than the worker's — the same class of gap
// membership_ingest closes for send_join/send_leave/send_knock. See
// docs/architecture.md, "Federation worker invite relay"). Exposed as a free
// function for the same test-seam reason handle_membership_ingest_request
// is. Takes and returns the same wire JSON a worker sends/receives over the
// IPC channel.
// `verified_origin` as for handle_pdu_ingest_request.
[[nodiscard]] auto handle_invite_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                std::string_view verified_origin = {}) -> std::string;

// Handles an "otk_claim_ingest" IPC request (a worker relaying an inbound
// POST /_matrix/federation/v1/user/keys/claim so the claim — which deletes
// the claimed one-time key — is decided against main's own PersistentStore
// instead of a worker's, avoiding the same key being handed out twice from
// two independent per-process snapshots (breaking Olm's single-use
// guarantee) and a worker's claim view going stale once its startup-time
// snapshot is exhausted even as fresh keys are uploaded through main. See
// docs/architecture.md, "Federation worker one-time-key claim relay").
// Exposed as a free function for the same test-seam reason
// handle_membership_ingest_request is. Takes and returns the same wire JSON
// a worker sends/receives over the IPC channel.
//
// This and the three query relays below are admitted only through
// IpcChannel::consume_pending_relay on `receiving_channel`: the frame's
// parent_request_id must name a live, signature-verified request main
// forwarded on that channel, and the relayed argument (claim or query body,
// user ID) must be the one that request carried. Each permit is spent once.
// A refused frame gets the provider's empty answer (GHSA-3p5v-vrg8-f545,
// ADR-0595).
[[nodiscard]] auto handle_otk_claim_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                   ipc::IpcChannel& receiving_channel) -> std::string;

// Handles a "user_devices_ingest" IPC request (a worker relaying an inbound
// GET /_matrix/federation/v1/user/devices/{userId} so the device list is
// read from main's own PersistentStore instead of the worker's — the worker's
// copy of PersistentStore::device_keys is a snapshot taken once at worker
// startup and never learns about devices whose keys were uploaded through
// main afterward, so a query landing on the worker could 404 for a device
// that genuinely exists. See docs/architecture.md, "Federation worker
// user/device/profile/event query relay"). Exposed as a free function for the same
// test-seam reason handle_membership_ingest_request is. Takes and returns the
// same wire JSON a worker sends/receives over the IPC channel.
[[nodiscard]] auto handle_user_devices_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                      ipc::IpcChannel& receiving_channel) -> std::string;

// Handles a "device_keys_query_ingest" IPC request (a worker relaying an
// inbound POST /_matrix/federation/v1/user/keys/query), for the same reason
// and against the same stale-snapshot failure mode as
// handle_user_devices_ingest_request above. See docs/architecture.md,
// "Federation worker user/device/profile/event query relay".
[[nodiscard]] auto handle_device_keys_query_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                           ipc::IpcChannel& receiving_channel) -> std::string;

// Handles a "livekit_token_ingest" IPC request (a worker relaying an inbound
// POST /_matrix/federation/v1/rtc/livekit/get_token, ADR-0831). The frame names the `origin` the worker's request
// was verified as; it is answered only when that origin is the pending request's AND the request's one permit over
// this body is unused (ADR-0595). Otherwise the reply carries status 403 and a standard `M_FORBIDDEN` body, and the
// token service is not reached. Reply: `{"type":"livekit_token_ingest_result","status":N,"response_body":"..."}`,
// a standard Matrix error body for a failure.
[[nodiscard]] auto handle_livekit_token_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                       ipc::IpcChannel& receiving_channel) -> std::string;

// Handles a "profile_query_ingest" IPC request (a worker relaying an inbound
// GET /_matrix/federation/v1/query/profile), for the same reason and against
// the same stale-snapshot failure mode as handle_user_devices_ingest_request
// above — PersistentStore::profiles is likewise a worker-startup snapshot
// never refreshed by a later client-server profile update on main. See
// docs/architecture.md, "Federation worker user/device/profile/event query relay".
[[nodiscard]] auto handle_profile_query_ingest_request(HomeserverRuntime& runtime, std::string_view request_json,
                                                       ipc::IpcChannel& receiving_channel) -> std::string;

// Handles a "directory_query_ingest" IPC request (a worker relaying an inbound
// GET /_matrix/federation/v1/query/directory). The route carries no room ID, so a worker's
// `room_sync` reloads never refresh its alias table; main answers from its own store.
[[nodiscard]] auto handle_directory_query_ingest_request(HomeserverRuntime& runtime, std::string_view request_json)
    -> std::string;

// Handles a "public_rooms_ingest" IPC request (a worker relaying an inbound GET or POST
// /_matrix/federation/v1/publicRooms). The route carries no room ID and needs the appservice registrations
// no worker loads; main lists from its own store (ADR-0461). A malformed frame is answered with no listing
// (503 to the requesting server).
[[nodiscard]] auto handle_public_rooms_ingest_request(HomeserverRuntime& runtime, std::string_view request_json)
    -> std::string;

// Handles a "membership_template_ingest" IPC request (a worker relaying an
// inbound GET /_matrix/federation/v1/make_join). A restricted room's template
// names an authorising user only after its allow conditions are checked, and
// those name other rooms, which a shard's snapshot may not hold or may hold
// stale (audit R04, ADR-0185). Main builds the template from its own store
// with its own membership_template_provider. A malformed frame is answered
// with no template (404 to the requesting server).
[[nodiscard]] auto handle_membership_template_ingest_request(HomeserverRuntime& runtime, std::string_view request_json)
    -> std::string;

// Handles an "event_query_ingest" IPC request (a worker relaying an inbound
// GET /_matrix/federation/v1/event/{eventId}). Unlike user_devices_ingest/
// device_keys_query_ingest/profile_query_ingest above, this route's
// underlying data (PersistentStore::events) *is* room-scoped and normally
// kept fresh via notify_room_changed()/reload_room() — but the route itself
// carries only an event ID, not a room ID, so room_endpoint_prefixes() has
// no (and can have no) entry for it: it always routes to shard 0 regardless
// of which shard actually owns the room the event belongs to. A shard that
// never received that room's room_sync notifications (because it isn't the
// hash-selected owner) can therefore 404 for an event that genuinely exists
// on the shard that does own the room. Relaying through main — which
// receives every event via pdu_sink regardless of shard — sidesteps the
// routing-alignment problem entirely rather than trying to solve it. See
// docs/architecture.md, "Federation worker user/device/profile/event query
// relay". Exposed as a free function for the same test-seam reason
// handle_membership_ingest_request is. Takes and returns the same wire JSON
// a worker sends/receives over the IPC channel.
[[nodiscard]] auto handle_event_query_ingest_request(HomeserverRuntime& runtime, std::string_view request_json)
    -> std::string;

// Refuses frame types a federation worker must never send to main (ADR-0078).
// Today that is `sign_request`: the worker holds no signing capability and main
// no longer signs on its behalf. Returns true when `type` was refused, in which
// case an error response (never a signature) has already been sent on `channel`
// for `request_id`; returns false, sending nothing, for every other type so the
// caller's normal dispatch continues. It takes no HomeserverRuntime, so a refused
// frame can never take runtime.mutex or reach a crypto provider. Exposed as a free
// function so tests can drive it over a real IpcChannel pair without spawning a
// worker process.
[[nodiscard]] auto refuse_forbidden_worker_request(ipc::IpcChannel& channel, std::uint64_t request_id,
                                                   std::string_view type) -> bool;

// The most of a worker's `error_detail` that survives (F-43, ADR-0349). It reaches log lines and, for a
// failed call, client-visible error text, so a worker cannot use it to carry a payload.
inline constexpr std::size_t max_worker_outbound_error_detail_bytes{256U};

// Checks the reply a federation worker gave for an outbound request against what was asked, before main
// uses any of it (F-43, ADR-0349): the worker is the process most exposed to hostile traffic, so its frame
// is input. A success must carry an HTTP status in 100..599 and a body no larger than the request's
// `max_response_body_bytes`; one that does not becomes a failure with no body. A failure carries no body
// and no status. `error_detail` is cut to max_worker_outbound_error_detail_bytes with control and non-ASCII
// bytes replaced. Pure, and exposed so tests can drive it without a worker process.
[[nodiscard]] auto validate_worker_outbound_reply(http::OutboundRequest const& request, http::OutboundResult reply)
    -> http::OutboundResult;

// Owns N out-of-process federation worker supervisors. Routes each inbound
// federation request to the worker that owns the request's room ID.
//
// Room-ID ownership:
//   shard = fnv1a_32(room_id) % N
// Non-room requests (key queries, profile queries, etc.) route to shard 0.
//
// IPC request handlers (pdu_ingest, membership_ingest, ...) are wired against each
// worker's channel and operate on the supplied HomeserverRuntime.
class WorkerPool final
{
public:
    WorkerPool(config::FederationWorkerConfig const& cfg, HomeserverRuntime& runtime, std::string worker_path,
               std::string config_path);
    ~WorkerPool();

    WorkerPool(WorkerPool const&) = delete;
    auto operator=(WorkerPool const&) -> WorkerPool& = delete;
    WorkerPool(WorkerPool&&) = delete;
    auto operator=(WorkerPool&&) -> WorkerPool& = delete;

    // Forwards the request to the worker that owns room_id. Returns a 503
    // response if the selected worker is unhealthy and no reply is received.
    [[nodiscard]] auto handle(LocalHttpRequest const& request, std::string_view room_id) -> LocalHttpResponse;

    // Sends a pre-signed outbound HTTP request to the worker shard that owns
    // room_id for execution. The worker calls OutboundClient::perform() in its
    // own thread pool, keeping the main process handler thread free.
    // IPC timeout = request.total_timeout_seconds + `ipc_margin` (10 s by default).
    // The reply is checked by validate_worker_outbound_reply; callers still take it as unverified
    // unless they check a signature on the whole of it (OutboundAnswerTrust, ADR-0349).
    [[nodiscard]] auto send_outbound_request(http::OutboundRequest const& request, std::string_view room_id,
                                             std::chrono::seconds ipc_margin = default_worker_ipc_margin)
        -> http::OutboundResult;

    // Tells every worker shard to re-read room_id from main. A worker's PersistentStore is otherwise a snapshot taken
    // once at worker startup: it never learns about rooms created or joined by the main process afterward (see
    // docs/architecture.md, "Federation worker room staleness"). Every shard is told, not only the one that owns the
    // room, because a /send goes whole to the shard its first PDU picks and may carry PDUs for rooms other shards own
    // (ADR-0758). Fire-and-forget: no reply is expected, and a failure to deliver the notification (e.g. an unhealthy
    // shard) is not surfaced to the caller; that shard's status for the room stays pending, so main serves it.
    auto notify_room_changed(std::string_view room_id) -> void;

    // True when all configured workers are healthy.
    [[nodiscard]] auto healthy() const noexcept -> bool;

    // Stops all worker supervisors.
    auto stop() noexcept -> void;

    // Exposed for unit tests: which shard index would handle this room_id?
    [[nodiscard]] auto shard_for(std::string_view room_id) const noexcept -> std::size_t;

    // Exposed for tests: the process ID of the worker serving a shard, or -1 when it has none.
    [[nodiscard]] auto worker_pid(std::size_t shard) const noexcept -> pid_t;

    // Returns the last observed room-sync status of room_id on the shard that owns it.
    // See FederationProxy::room_sync_status for semantics.
    [[nodiscard]] auto room_sync_status(std::string_view room_id) const -> RoomSyncStatus;

    // Returns the last observed room-sync status of room_id on one shard: what the worker a request is sent to holds
    // of that room (ADR-0758). A shard outside the pool holds nothing: failed and not held.
    [[nodiscard]] auto room_sync_status(std::size_t shard, std::string_view room_id) const -> RoomSyncStatus;

private:
    config::FederationWorkerConfig cfg_{};
    HomeserverRuntime& runtime_;
    // Thread pool that runs the IPC request handlers from each worker
    // (pdu_ingest, membership_ingest, edu_ingest, invite_ingest, query
    // relays). The per-channel IPC dispatch thread only classifies
    // and enqueues; running the handlers here keeps a slow handler from
    // stalling every later queued frame on the same channel.
    net::ThreadPool handler_pool_;
    // Answers the workers' store requests (C44, ADR-0733, ADR-0735): its own pool, one thread per shard, so a room
    // read never waits behind relays and never runs under runtime.mutex. Made before any worker starts.
    std::unique_ptr<WorkerSnapshotService> snapshot_service_;
    net::ThreadPool snapshot_pool_;
    std::string worker_path_;
    std::string config_path_;
    std::vector<std::unique_ptr<WorkerSupervisor>> workers_{};

    // Room_sync tracking, guarded by room_sync_mu_. generation is monotonically increasing per room_id and assigned by
    // main when it notifies every shard of a change; each worker echoes it in its room_sync_result so main can match
    // asynchronous results to the pending entry. Status is kept per shard (one map per shard, sized at construction):
    // each worker reloads its own copy, and a request is judged on the copy of the worker it is sent to (ADR-0758).
    // Entries exist only for rooms main notified or listed to a channel, so a worker cannot grow these maps.
    mutable std::mutex room_sync_mu_{};
    std::vector<std::unordered_map<std::string, RoomSyncStatus>> room_sync_status_{};
    std::unordered_map<std::string, std::uint64_t> room_sync_generations_{};

    // Updates the tracked status of room_id on one shard. Called on the IPC dispatch
    // thread when a room_sync_result notification arrives from that shard's worker.
    auto record_room_sync_result(std::size_t shard, std::string_view room_id, std::string_view state,
                                 std::uint64_t generation) -> void;

    // Records that a shard's start-up fill left room_id out, so that worker holds no copy of it and main serves its
    // requests for the room until a reload of it succeeds (ADR-0756). A pending reload keeps its state and decides
    // when its result arrives. The caller has checked the room against the channel's listing
    // (WorkerSnapshotService::consume_fill_omission).
    auto record_room_left_out_of_fill(std::size_t shard, std::string_view room_id) -> void;
};

} // namespace merovingian::homeserver
