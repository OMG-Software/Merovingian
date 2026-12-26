// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/OutboundTransaction.hpp"
#include "merovingian/federation/ThirdPartyBindNotification.hpp"
#include "merovingian/federation/ThirdPartyInviteExchange.hpp"
#include "merovingian/homeserver/BoundedOutboundLimits.hpp"
#include "merovingian/homeserver/CreateRoomOptions.hpp"
#include "merovingian/homeserver/FetchRelationsRequest.hpp"
#include "merovingian/homeserver/FetchThreadsRequest.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/OperationResult.hpp"
#include "merovingian/homeserver/OutboundAnswerTrust.hpp"
#include "merovingian/homeserver/OutboundCallResult.hpp"
#include "merovingian/homeserver/RemoteInviteResult.hpp"
#include "merovingian/homeserver/SendJoinStateIngestResult.hpp"
#include "merovingian/homeserver/StickySendOptions.hpp"
#include "merovingian/homeserver/ValidatedMakeJoinResponse.hpp"
#include "merovingian/homeserver/ValidatedMakeLeaveResponse.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"
#include "merovingian/sync/BundledAggregations.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace merovingian::homeserver
{

[[nodiscard]] auto create_room(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult;
[[nodiscard]] auto create_room(HomeserverRuntime& runtime, std::string_view access_token,
                               CreateRoomOptions const& options) -> OperationResult;
// Joins a room. `via_servers` are candidate resident servers (from the join
// endpoint's `server_name`/`via` query parameters) to attempt federation
// make_join/send_join against. They are required to join a remote room version 12
// room, whose room ID is a bare reference hash with no `:server` suffix (MSC4291)
// and therefore cannot be routed from the room ID alone.
[[nodiscard]] auto join_room(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                             std::vector<std::string> const& via_servers = {},
                             canonicaljson::Object const* third_party_signed = nullptr,
                             std::string_view client_key = {}) -> OperationResult;
// `client_key` names the client for the ADR-0079 budget a federated join, leave or knock takes a slot of (ADR-0622).
[[nodiscard]] auto leave_room(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                              std::string_view client_key = {}) -> OperationResult;
// Invites `target_user_id`. For a user of another server the invite is first offered to that user's server
// (Server-Server API, "Inviting to a room": "a request to that homeserver to have the event signed and
// verified must be made") and only stored, and sent to the room's other servers, once that server has
// accepted it. A server that cannot be reached is asked again later by the outbound queue; one that
// refuses the invite fails the request. The offer is a client-triggered outbound call: it holds an ADR-0079
// slot of `client_key` (`rate_limit_client_key`; empty is one shared bucket), waiting for one within the
// offer's deadline, and with none the invite goes to the queue as for an unreachable server (ADR-0307).
[[nodiscard]] auto invite_user(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                               std::string_view target_user_id, std::string_view reason = {},
                               std::string_view client_key = {}) -> OperationResult;

// Sends the invite event to the invited user's server and waits for its answer. Called with
// `runtime.mutex` held through `guard`: it is released for the exchange and held again on return, so
// nothing read from the runtime before the call may be used after it without being found again. The
// event is not stored by this call. `timeout_seconds` bounds the exchange (0: the outbound default); a
// caller offering several invites in one request draws it from one deadline (ADR-0307).
[[nodiscard]] auto deliver_remote_invite(HomeserverRuntime& runtime, RuntimeLock& guard,
                                         std::string_view room_id, std::string_view invitee_server,
                                         std::string_view event_id, std::string_view event_json,
                                         std::uint32_t timeout_seconds) -> RemoteInviteResult;

// Replaces the stored copy of an invite that is already stored (createRoom stores its invites before
// they are offered) by `cosigned_event_json`, the copy `deliver_remote_invite` returned. False when the
// event is not stored in `room_id` or the write fails. Call with `runtime.mutex` held.
[[nodiscard]] auto store_cosigned_invite(HomeserverRuntime& runtime, std::string_view room_id,
                                         std::string_view event_id, std::string_view cosigned_event_json) -> bool;

// Queues the invite for the outbound dispatch worker, which retries it. For an invite whose server could
// not be reached by `deliver_remote_invite`. False when nothing was queued: no dispatch worker, or the worker
// refused it (shutting down, queue full, the destination's share full); the invite then reaches nobody, so
// the caller must not report it sent. Call with `runtime.mutex` held.
[[nodiscard]] auto queue_remote_invite(HomeserverRuntime& runtime, std::string_view room_id,
                                       std::string_view invitee_server, std::string_view event_id,
                                       std::string_view event_json) -> bool;
// Issues the invite for a third-party invite (Server-Server API, `exchange_third_party_invite`, ADR-0485) as the
// inviting server: `exchange.sender` must be a user of this server in the room, the room must hold the
// `m.room.third_party_invite` for the token, and the event composed from it must pass the authorisation rules, which
// check the signature in `signed` against that event's public keys. A user already in the room or banned is refused,
// one already invited is a success that stores nothing. For an invitee of another server the invite is offered to that
// server first, as `invite_user` does; `client_key` names the ADR-0079 outbound budget that offer draws on.
[[nodiscard]] auto exchange_third_party_invite(HomeserverRuntime& runtime,
                                               federation::ThirdPartyInviteExchange const& exchange,
                                               std::string_view client_key) -> OperationResult;

// Asks the inviting server (the server of `exchange.sender`) to issue the invite: a signed
// `PUT /exchange_third_party_invite/{roomId}` within `timeout_seconds`, with `runtime.mutex` released for the call.
[[nodiscard]] auto request_third_party_invite_exchange(HomeserverRuntime& runtime,
                                                       federation::ThirdPartyInviteExchange const& exchange,
                                                       std::uint32_t timeout_seconds) -> OperationResult;

// Acts on an identity server's `PUT /_matrix/federation/v1/3pid/onbind` (no authentication; bounds in ADR-0484): for
// each invite, the exchange runs here when the sender is a user of this server and is requested from the sender's
// server otherwise. Answers 200 whatever became of the invites, 429 when the caller's outbound budget is spent.
[[nodiscard]] auto notify_third_party_bind(HomeserverRuntime& runtime,
                                           federation::ThirdPartyBindNotification const& notification,
                                           std::string_view client_key) -> OperationResult;

// Creates a local-only third-party identifier invite. Generates a random token
// and an Ed25519 keypair, then composes and persists an
// `m.room.third_party_invite` state event whose `state_key` is the token and
// whose content carries the generated public key. The matching private key is
// held in memory only long enough to generate the keypair; callers that need
// to validate a `third_party_signed` join later must look up the public key
// from the persisted event.
[[nodiscard]] auto invite_user_by_threepid(HomeserverRuntime& runtime, std::string_view access_token,
                                           std::string_view room_id, std::string_view id_server,
                                           std::string_view medium, std::string_view address,
                                           std::string_view id_access_token, std::uint32_t max_total_seconds = 0U)
    -> OperationResult;
[[nodiscard]] auto ban_user(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                            std::string_view target_user_id, std::string_view reason = {}) -> OperationResult;
[[nodiscard]] auto kick_user(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                             std::string_view target_user_id, std::string_view reason = {}) -> OperationResult;
[[nodiscard]] auto unban_user(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                              std::string_view target_user_id) -> OperationResult;
[[nodiscard]] auto forget_room(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id)
    -> OperationResult;
// Knocks on a room. When this server is in the room, the knock is composed here;
// otherwise it goes through make_knock and send_knock to the first of
// `via_servers` (routed as a join is, ADR-0242) that offers a template, and the
// resident's verified knock_room_state is kept for the user's /sync (ADR-0243).
// `reason`, when not empty, is the knock event's content.reason. A resident that
// refuses with 403 is a 403; no server to ask, or an unknown local room, is a 404.
[[nodiscard]] auto knock_room(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                              std::vector<std::string> const& via_servers = {}, std::string_view reason = {},
                              std::string_view client_key = {}) -> OperationResult;
// The room's current state events that Server-Server API v1.19 puts in `invite_room_state` (an
// invite sent to another server) and `knock_room_state` (a send_knock answer): the stripped-state
// types of Client-Server API "Stripped state" (m.room.create, m.room.name, m.room.avatar,
// m.room.topic, m.room.join_rules, m.room.canonical_alias, m.room.encryption). Since spec v1.16 the
// entries "MUST additionally be formatted according to the room version specification" and the list
// "MUST contain the m.room.create event": each is the stored signed PDU, canonical JSON, without its
// `unsigned` object, never a stripped event. Empty for a room this server holds no create event of.
[[nodiscard]] auto stripped_state_pdus(database::PersistentStore const& store, std::string_view room_id)
    -> std::vector<std::string>;
// Parses the `server_name=` and `via=` query parameters (each may repeat) from a
// raw query string into an ordered, de-duplicated list of server names. Values are
// percent-decoded once. nullopt rejects NUL in recognized values; unrelated
// parameters remain untouched. `server_name` is legacy; `via` (MSC4156) is current.
[[nodiscard]] auto parse_join_via_servers(std::string_view query) -> std::optional<std::vector<std::string>>;
// Builds the ordered list of candidate resident servers to attempt make_join /
// Single choke point for the "room_id changed here" signal to the out-of-process
// federation worker, which answers make_join, make_leave, state and backfill
// requests from its own snapshot of the room. Every path that creates a room,
// changes a membership in it (locally, or by accepting a send_join, send_leave or
// send_knock) or stores a relayed event MUST call this, or that snapshot goes stale
// (see docs/architecture.md, "Federation worker room staleness"). Tests pin the
// contract through HomeserverRuntime::test_room_changed_log without a real worker.
auto notify_room_changed(HomeserverRuntime& runtime, std::string_view room_id) -> void;

// Sends the membership event this server, as the resident, just accepted from
// `requesting_server` through send_join, send_leave or send_knock to the room's other
// servers: those of its joined members once the event applies, never this server and never
// `requesting_server`, which already holds it. Server-Server API, "Joining Rooms": "The
// resident server must also send the event to other servers participating in the room";
// "Leaving Rooms (Rejecting Invites)": "The resident server will then send the event to
// other servers in the room". `event_json` is the stored copy (redacted after a hash
// mismatch, carrying this server's signature after authorising a restricted join), not
// the request body. Call with `runtime.mutex` held, after the roster reflects the event.
auto federate_accepted_membership_event(HomeserverRuntime& runtime, std::string_view room_id, std::string_view event_id,
                                        std::string const& event_json, std::string_view requesting_server) -> void;

// Applies a stored membership change to the live roster and records the device-list changes it causes
// (spec "Tracking the device list for a user": a user who starts sharing a room with a local user is
// `changed`, one who stops sharing any is `left`). Every path that learns a membership, local or over
// federation (send_join, send_leave, PDUs in a transaction), goes through this and never edits
// `LocalRoom::members` itself. The roster is updated even when recording a device-list change fails;
// the result is false in that case.
[[nodiscard]] auto apply_membership_to_roster(HomeserverRuntime& runtime, std::string_view room_id,
                                              std::string_view user_id, std::string_view membership) -> bool;

// The users whose long-polling /sync a new event in `room_id` can change (ADR-0437): every user whose
// membership of the room is `join` or `invite`, plus `also` (the sender and a user whose membership the
// event changes, including one it removes). Each appears once. Remote users may be named; a waiter exists
// only for a local one. Call with `runtime.mutex` held, so the set is the one the event was stored under.
[[nodiscard]] auto sync_audience_of_room(database::PersistentStore const& store, std::string_view room_id,
                                         std::initializer_list<std::string_view> also) -> std::vector<std::string>;

// send_join against. When the client names via servers, only those, in request
// order: room IDs "are not routable on their own" (appendices, Room IDs), so the
// room ID's domain never overrides the client's choice (ADR-0242). With no via
// servers, the room ID's domain when it has one (room versions < 12); a version 12
// room ID is a bare hash, so it then has no candidate at all. Our own server and
// duplicates are removed.
[[nodiscard]] auto join_candidate_servers(std::vector<std::string> const& via_servers, std::string_view room_id,
                                          std::string_view our_server) -> std::vector<std::string>;
// Truncates an ordered candidate list to at most `max_candidates` entries, preserving
// order — via lists are recommended to be ordered by likelihood of being resident, so
// the first entries are kept. Guards against an unbounded via list spawning an
// unbounded number of make_join probe threads. `max_candidates == 0` is clamped to 1.
[[nodiscard]] auto cap_join_candidates(std::vector<std::string> candidates, std::uint32_t max_candidates)
    -> std::vector<std::string>;
[[nodiscard]] auto validate_make_join_response(std::string_view requested_room_id, std::string_view requested_user_id,
                                               std::string_view body) -> ValidatedMakeJoinResponse;
// Server-Server API, "Joining Rooms": the joining server "is expected to add or
// replace the origin, origin_server_ts, and event_id on the templated event
// received by the resident server". Puts this server's name and clock on a
// validated make_join or make_leave template before it is hashed and signed, and
// drops any event_id (room versions 3 and later derive it from the event). The
// resident never chooses the timestamp this server signs. Drops `unsigned`,
// `hashes` and `signatures` too: signing adds to the signatures an event holds,
// so a template's own would be sent and stored as part of this server's event.
auto claim_membership_event_template(canonicaljson::Object& event, std::string_view our_server_name,
                                     std::int64_t now_ms) -> void;

// The content of a make_join, make_leave or make_knock template is the resident's, and this server signs it as its
// user's own event. Rebuilds it from an allow-list: `membership`, and for a join (`allow_join_authoriser`) the
// `join_authorised_via_users_server` the resident must name for a restricted join. Everything else (a `reason`,
// profile fields, any other key) is dropped, so the user's reason and profile are only what this server adds after
// (C18, ADR-0709). Returns a refusal when a join template names a user of this server as authoriser, else empty.
[[nodiscard]] auto restrict_membership_template_content(canonicaljson::Object& event, std::string_view our_server_name,
                                                        bool allow_join_authoriser) -> std::string;
[[nodiscard]] auto validate_make_leave_response(std::string_view requested_room_id, std::string_view requested_user_id,
                                                std::string_view body) -> ValidatedMakeLeaveResponse;

// Synchronous outbound federation call — signs in-process then routes by `trust`: direct outbound
// client, or, for a signature_verified answer with a federation proxy wired, the worker thread pool.
// Returns {true, body} on HTTP 2xx, {false, reason} otherwise.
// room_id is used only for worker shard routing; pass {} for non-room requests.
// `secret_key` is an owned 64-byte Ed25519 secret key in a mlocked
// core::SecretBuffer. Callers copy it from runtime.database.signing_secret_key
// while holding runtime.mutex and std::move it in; the call may release the
// mutex during the network round trip and must not dangle on the runtime buffer.
// `max_response_bytes` overrides the outbound response body cap (0 = use the
// OutboundCall default of 16 MiB); send_join passes
// runtime.federation.config.join_response_max_bytes since a large room's
// full state routinely exceeds the default.
[[nodiscard]] auto perform_sync_outbound_call(HomeserverRuntime& runtime, OutboundAnswerTrust trust,
                                              std::string_view room_id,
                                              federation::OutboundTransaction const& transaction,
                                              std::string_view key_id, core::SecretBuffer secret_key,
                                              std::string_view diagnostic_event, std::uint32_t timeout_seconds,
                                              std::uint64_t max_response_bytes = 0U) -> std::pair<bool, std::string>;
// perform_sync_outbound_call for calls a client can trigger without
// authentication (publicRooms?server=, a remote alias lookup): `deadline_seconds`
// is a total wall-clock budget for server discovery plus the request, not a
// per-step timeout, and the federation-worker round trip may exceed it by at
// most runtime.client_outbound_proxy_policy.worker_margin_seconds instead of the
// usual 10 s. A budget already used up is reported as "deadline exceeded" without
// touching the network. Callers hold a client-outbound budget slot around it
// (ADR-0079, `admit_client_outbound_proxy`).
[[nodiscard]] auto perform_bounded_outbound_call(HomeserverRuntime& runtime, OutboundAnswerTrust trust,
                                                 std::string_view room_id,
                                                 federation::OutboundTransaction const& transaction,
                                                 std::string_view key_id, core::SecretBuffer secret_key,
                                                 std::string_view diagnostic_event, std::uint32_t deadline_seconds)
    -> std::pair<bool, std::string>;

// perform_bounded_outbound_call, keeping the remote's HTTP status for a caller whose answer depends on
// it (a remote profile lookup relays the remote's 404 as its own). Same slot and deadline rules apply.
[[nodiscard]] auto perform_bounded_outbound_call_with_status(HomeserverRuntime& runtime, OutboundAnswerTrust trust,
                                                             std::string_view room_id,
                                                             federation::OutboundTransaction const& transaction,
                                                             std::string_view key_id, core::SecretBuffer secret_key,
                                                             std::string_view diagnostic_event,
                                                             std::uint32_t deadline_seconds) -> OutboundCallResult;

// The shared implementation of perform_sync_outbound_call (bounded == nullopt)
// and perform_bounded_outbound_call. Call it directly only when the remote's
// status decides the answer, as a membership call refused with 403 does.
// Server discovery and the request together take at most `timeout_seconds`, and
// end at `bounded`'s deadline when there is one (ADR-0928). 0 seconds and no
// deadline: the OutboundCall defaults.
[[nodiscard]] auto perform_outbound_call(HomeserverRuntime& runtime, OutboundAnswerTrust trust,
                                         std::string_view room_id, federation::OutboundTransaction const& transaction,
                                         std::string_view key_id, core::SecretBuffer secret_key,
                                         std::string_view diagnostic_event, std::uint32_t timeout_seconds,
                                         std::uint64_t max_response_bytes,
                                         std::optional<BoundedOutboundLimits> const& bounded) -> OutboundCallResult;

// Ingests the `state` array from a send_join response for `room_id`, the room
// being joined. Every event is stored in the persistent event graph, with
// status "outlier" (ADR-0064): these events are not (yet) reachable by walking
// prev_events from anything we hold, so they get no state group or forward
// extremity of their own — see join_room, which builds one snapshot state
// group from the returned state_entries instead. State events — identified by
// the PRESENCE of the "state_key" field in the raw JSON, even when its value
// is "" — are also written to the state table. This is the correct
// discriminator: the Matrix spec defines any event with a "state_key" field as
// a state event, regardless of whether that value is empty.
//
// FED-1 (ADR-0083): an entry that does not belong to `room_id` (see
// filter_send_join_events_for_room) is skipped — never stored, never written
// to current_state, never counted as a member. join_room filters the arrays
// before verification as well; this is the last line, at the writer.
[[nodiscard]] auto ingest_send_join_state(HomeserverRuntime& runtime, std::string_view room_id,
                                          canonicaljson::Array const& state_arr, rooms::RoomVersionPolicy const& policy)
    -> SendJoinStateIngestResult;
// FED-1 (ADR-0083): returns the entries of a send_join response's `state` or
// `auth_chain` array that belong to `room_id`, the room being joined, dropping
// every other entry. An event belongs to the room when its `room_id` equals
// `room_id`. Under a room version whose m.room.create event defines the room ID
// (v12, rooms/v12.md), the create event has no `room_id`: it belongs when
// "!" + its reference-hash event ID (sigil swapped) equals `room_id`, and a
// create event that carries a `room_id` is dropped (v12 auth rule 1.2 rejects
// it). An entry with no determinable room is dropped.
[[nodiscard]] auto filter_send_join_events_for_room(canonicaljson::Array const& events, std::string_view room_id,
                                                    rooms::RoomVersionPolicy const& policy) -> canonicaljson::Array;
// Filters a send_join response's `state` or `auth_chain` array down to the
// events whose Ed25519 signature verifies against their sender domain's
// signing key. A large room's state array carries one m.room.member per
// member — thousands of distinct sender home servers for a large room — so
// distinct (sender_domain, key_id) pairs are resolved via
// runtime.federation.remote_key_resolver with concurrent fan-out capped at
// `security.federation.join_state_key_parallelism` (default 100) rather than
// serially.
//
// An event whose sender domain is `our_server` is verified like any other
// (FED-1, ADR-0083), but against this server's OWN signing keys — the current
// key and every retired key the server still holds, read from the persisted
// server_signing_keys rows it generated — never fetched over the network. An
// own-domain event signed under a key ID we do not hold is dropped.
// Fail-closed (src/federation/AGENTS.md rule 2): an event whose key cannot be
// found, or whose signature does not verify, is silently dropped from the
// returned array rather than persisted or failing the join. Safe to call with
// runtime.mutex released: the only runtime state read is the signing-key
// snapshot, which takes its own lock.
//
// `events` is consumed: what is kept is moved, so a caller that is done with a
// large answer passes it with std::move and never holds it twice. No key fetch
// starts after `deadline` (none given: `join_timeout` from now); a key this
// server already holds is still used then, and an event without one is dropped.
[[nodiscard]] auto filter_verified_send_join_events(
    HomeserverRuntime& runtime, canonicaljson::Array events, rooms::RoomVersionPolicy const& policy,
    std::string_view our_server, std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt)
    -> canonicaljson::Array;

[[nodiscard]] auto ensure_runtime_server_signing_key(HomeserverRuntime& runtime)
    -> std::optional<database::PersistentServerSigningKey>;
// Returns every currently-active signing-key record for this server without
// loading secrets. The vector is sorted with the preferred key (greatest
// valid_until_ts) first, and is used to publish the server's verify_keys.
[[nodiscard]] auto collect_active_server_signing_keys(HomeserverRuntime const& runtime)
    -> std::vector<database::PersistentServerSigningKey>;
// Returns the preferred active server signing-key record (key_id and public_key)
// without loading or decrypting the secret. Used by federation paths that sign
// through an external provider (e.g. the out-of-process worker) where the secret
// must not enter the runtime.
[[nodiscard]] auto find_active_server_signing_key(HomeserverRuntime const& runtime)
    -> std::optional<database::PersistentServerSigningKey>;
[[nodiscard]] auto publish_server_signing_keys(HomeserverRuntime& runtime) -> OperationResult;
// Rotates this server's Ed25519 signing key. The currently active key is retired
// (its valid_until_ts is set to "now" so it is published under old_verify_keys) and
// a freshly generated key becomes active. Federation peers continue to verify events
// signed under the retired key via old_verify_keys until it expires from their cache.
// Refreshes the cached /_matrix/key/v2/server response. On success the result value
// carries the new active key_id.
[[nodiscard]] auto rotate_server_signing_key(HomeserverRuntime& runtime) -> OperationResult;
// `origin_server_ts`, when given, is stamped on the event instead of the event clock's reading
// (Application Service API, "Timestamp massaging"). The caller has validated it; ordering is unchanged.
// `sticky`, when given, makes the event a sticky event (MSC4354, ADR-0853, ADR-0854): both top-level fields are composed
// into it before it is hashed and signed, and once it is stored `record_sticky_event_of_pdu` records its row. A state
// event is never made sticky (the dispatcher refuses the request before this).
[[nodiscard]] auto send_event(HomeserverRuntime& runtime, std::string_view access_token, std::string_view room_id,
                              std::string_view event_json, std::optional<std::int64_t> origin_server_ts = std::nullopt,
                              std::optional<StickySendOptions> sticky = std::nullopt) -> OperationResult;
// The five functions below are module-internal: `DelayedEvents.cpp` (delayed events, MSC4140, ADR-0825) is their only
// caller. The caller holds runtime.mutex.
//
// `send_event`'s core with the sender already known: `event_json` is a `{"type", "content", "state_key"?}` body, and
// the event is stamped with the event clock's reading (never a caller's `origin_server_ts`). It never holds
// server-administrator authority: no request token, so no second-factor step-up, stands behind it (ADR-0628,
// ADR-0887). `sticky` is as for `send_event`: a delayed event
// scheduled with a sticky duration is sent through it, so its lifetime starts when it is sent (ADR-0854).
[[nodiscard]] auto send_event_as_resolved_user(HomeserverRuntime& runtime, std::string const& user_id,
                                               std::string_view room_id, std::string_view event_json,
                                               std::optional<StickySendOptions> sticky = std::nullopt)
    -> OperationResult;
// What `send_event_as_resolved_user` answers, with the same logging, when the room is not held (404 shape, reason
// "unknown room") or `user_id` is not joined to it (403, "not joined"); nullopt when neither. The same function
// `send_event_as_resolved_user` itself asks.
[[nodiscard]] auto room_send_refusal(HomeserverRuntime& runtime, std::string const& user_id, std::string_view room_id)
    -> std::optional<OperationResult>;
// `user_id`'s membership in `room_id`'s current state (`join`, `leave`, ...), read from its current
// `m.room.member` event by the state index, or empty when the state holds none. For a user of any server.
[[nodiscard]] auto current_state_membership(database::PersistentStore const& store, std::string_view room_id,
                                            std::string_view user_id) -> std::string;
// 403 "event authorization or signing failed": what an event the room's auth rules refuse is answered, shared with
// the delayed events' schedule-time power check.
[[nodiscard]] auto event_authorization_refusal() -> OperationResult;
// 413 M_TOO_LARGE for an event over the Matrix size limits (CSAZ-9), and 400 M_INVALID_PARAM for a state key holding a
// NUL byte: the answers `send_event_as_resolved_user` gives, for a request checked before the send.
[[nodiscard]] auto event_too_large_refusal() -> OperationResult;
[[nodiscard]] auto invalid_state_key_refusal() -> OperationResult;
// Spec (Client-Server API, "Events on Change of Profile Information"): when a user changes their
// display name or avatar URL, "an m.room.member event (with a join membership) is sent to every
// room the user is a member of, to update the displayname and avatar_url". Sends that event,
// carrying the user's current profile, to each room whose current m.room.member state for
// `access_token`'s user is a join that does not already carry it. A room the runtime member list
// names but whose state does not hold the user as joined is skipped, never joined (ADR-0182). A
// room that refuses the event (its auth rules, room version, size limits or a storage failure) is
// logged as a warning; the others still get theirs. Sends to at most
// profile_propagation_sends_per_request rooms under this hold, and queues the user for
// propagate_queued_profile when rooms may remain (F-11, ADR-0353). A user who changes their
// profile more often than ProfileChangeWindows allows is sent nothing here: the job sends it all
// when the window ends (ADR-0980). Otherwise then sends the section's
// m.presence update: the user's current presence (offline if never set) is stored again at a new
// sync stream position, and /sync adds the display name and avatar URL to it. Called after the
// profile is stored, so it succeeds whatever the rooms and presence do: only an unauthenticated
// token fails it (401). A room left behind is sent the next profile update, without duplicate
// membership events to rooms already current. Takes runtime.mutex (recursive).
[[nodiscard]] auto propagate_profile_change(HomeserverRuntime& runtime, std::string_view access_token)
    -> OperationResult;
// What one hold of runtime.mutex may do towards a profile change (F-11, ADR-0353): the rooms it may
// look at, the user's member events it may read and, for a request, the rooms it may send to. The job
// sends to one room per hold.
inline constexpr auto profile_propagation_rooms_walked_per_hold = std::size_t{1024U};
inline constexpr auto profile_propagation_member_events_read_per_hold = std::size_t{64U};
// Each send is up to four commits, so a request makes about twenty (ADR-0980).
inline constexpr auto profile_propagation_sends_per_request = std::size_t{4U};
// The least time the job leaves the lock free between holds, and how long it sleeps with nothing queued
// (queueing a user wakes it).
inline constexpr auto profile_propagation_pace = std::chrono::milliseconds{5};
inline constexpr auto profile_propagation_idle_delay = std::chrono::hours{1};
// How long the job leaves the lock free after a hold of `held`: the pace, or four times the hold when that is longer.
// So it holds the lock a fifth of the time at most, however slow the disk is and however many rooms wait (ADR-0980).
[[nodiscard]] constexpr auto profile_propagation_pause(std::chrono::steady_clock::duration held) noexcept
    -> std::chrono::milliseconds
{
    return std::max(profile_propagation_pace, std::chrono::ceil<std::chrono::milliseconds>(held * 4));
}
// The "profile-propagation" job's body (main.cpp; tests call it directly): one hold of runtime.mutex
// on behalf of the next queued user, in turn. The profile and the user's membership are read in that
// hold. A user who is now locked, suspended or deactivated is dropped from the queue. Takes in the users whose
// change waited for the end of its window (ADR-0980). Returns how long to wait before the next call. Takes
// runtime.mutex; never makes a network call under it.
[[nodiscard]] auto propagate_queued_profile(HomeserverRuntime& runtime) -> std::chrono::milliseconds;
// Evaluates push rules and dispatches push notifications (and GET
// /notifications history rows) for `envelope`, an event that was just
// accepted through federation ingestion (ingest_pdu_event) rather than
// composed locally via send_event. PDUs accepted over federation never pass
// through send_event, so without this call the push pipeline never runs for
// them at all — a remote room member's message would produce no
// /notifications row and no Push Gateway request for a local recipient (the
// normal federated-room case). Mirrors send_event's own build_pending_push_
// deliveries/dispatch_push_deliveries call. `accepted_stream_ordering` is the
// value ingest_pdu_event assigned the event (PduIngestionResult::
// accepted_stream_ordering), needed for GET /notifications pagination.
// Callers must invoke this only once per accepted PDU — see
// wire_federation_callbacks_impl's pdu_sink, the sole call site, for why that
// holds structurally. Safe to call under runtime.mutex; the actual Push
// Gateway network calls still happen off the request path (see
// dispatch_push_deliveries).
auto deliver_federation_push_notifications(HomeserverRuntime& runtime, federation::InboundPduEnvelope const& envelope,
                                           std::uint64_t accepted_stream_ordering) -> void;
// `GET /rooms/{roomId}/state`. The caller holds runtime.mutex and has published its guard (RequestLockScope): it is let
// go while the events are written, and held again on return (ADR-0936). `memory` of the result goes with its `value`.
// 429 when there is no memory for the answer now.
[[nodiscard]] auto fetch_room_state(HomeserverRuntime const& runtime, std::string_view access_token,
                                    std::string_view room_id) -> OperationResult;
// Converts a stored persistent event into a client-facing event value,
// injecting server-generated fields: event_id and, for state events,
// unsigned.replaces_state (Matrix v1.19). Used by every client-event path
// (/sync, /messages, /rooms/{roomId}/state, etc.) so the emitted shape is
// consistent.
[[nodiscard]] auto client_event_with_id(database::PersistentStore const& store, database::PersistentEvent const& event)
    -> canonicaljson::Value;

// The one builder of `unsigned.m.relations` for a request (client-server-api.md, "Aggregations of
// child events", ADR-0430): `sync::BundledAggregations` whose nested events (`latest_event`, the
// `m.replace` event) are serialized by client_event_with_id. `enabled` false for a `/sync` section
// that is not `limited`. `ignored_senders` and `visibility` must outlive the result.
[[nodiscard]] auto make_bundled_aggregations(database::PersistentStore const& store,
                                             sync::HistoryVisibility& visibility, std::string_view user_id,
                                             std::unordered_set<std::string> const& ignored_senders,
                                             bool enabled = true) -> sync::BundledAggregations;

// Retrieve child events that relate to a given parent event, optionally
// filtered by rel_type and event_type. Implements the three GET
// /_matrix/client/v1/rooms/{roomId}/relations/... endpoints from Matrix v1.19.
[[nodiscard]] auto fetch_relations(HomeserverRuntime const& runtime, std::string_view access_token,
                                   FetchRelationsRequest const& request) -> OperationResult;

// The most of a room's events one GET /threads request examines, newest first (ADR-0345). The
// spec says to bound the request ("Servers should ... impose a maximum value to avoid resource
// exhaustion"); this bounds the work, not only the page. In a room with more events, a thread whose
// children are all older than the newest `max_thread_events_examined` events is not listed, and the
// count of one with older children is of the children examined.
inline constexpr std::size_t max_thread_events_examined = 10000U;

// Lists the thread roots in a room, most recently active first, each carrying its
// bundled `m.thread` aggregation (latest_event / count / current_user_participated).
// Implements GET /_matrix/client/v1/rooms/{roomId}/threads from Matrix v1.19
// ("Querying threads in a room"). Events from users the caller ignores are excluded
// from the aggregation, and a root sent by an ignored user is returned redacted.
[[nodiscard]] auto fetch_room_threads(HomeserverRuntime const& runtime, std::string_view access_token,
                                      FetchThreadsRequest const& request) -> OperationResult;

[[nodiscard]] auto audit_event_count(HomeserverRuntime const& runtime) noexcept -> std::size_t;

} // namespace merovingian::homeserver
