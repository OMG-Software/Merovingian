// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/FederationProxy.hpp"

#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/QueryParams.hpp"
#include "merovingian/core/Utf8.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/FederationRequestRouting.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalHttpRequest.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/RoomSyncStatus.hpp"
#include "merovingian/homeserver/WorkerPool.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::homeserver
{

FederationProxy::FederationProxy(config::FederationWorkerConfig const& cfg, HomeserverRuntime& runtime,
                                 std::string worker_path, std::string config_path)
    : runtime_{runtime}
{
    pool_ = std::make_unique<WorkerPool>(cfg, runtime_, std::move(worker_path), std::move(config_path));
}

FederationProxy::~FederationProxy()
{
    if (pool_)
    {
        pool_->stop();
    }
}

auto FederationProxy::handle(LocalHttpRequest const& request) -> LocalHttpResponse
{
    auto const encoded_path = std::string_view{request.target}.substr(0U, request.target.find('?'));
    if (core::path_component_contains_nul(encoded_path))
    {
        // Main decodes the shard key before worker dispatch, so the worker's
        // own admission guard cannot protect this boundary (DB-6).
        auto refused = LocalHttpResponse{};
        refused.status = 400U;
        refused.body = matrix_error("M_INVALID_PARAM", "request path must not contain NUL");
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    // The client dispatcher's rule (ADR-0913): text no JSON can carry is refused before a handler or worker decodes it.
    if (!core::utf8_is_valid(core::percent_decode_path_component(encoded_path)))
    {
        auto refused = LocalHttpResponse{};
        refused.status = 400U;
        refused.body = matrix_error("M_INVALID_PARAM", "request path must be valid UTF-8");
        refused.errcode = "M_INVALID_PARAM";
        return refused;
    }
    // A known path used with a method it does not serve is 405 M_UNRECOGNIZED, answered before
    // any signature is demanded: the request names no endpoint this server implements.
    if (auto const allow = federation_unsupported_method_allow(request.method, request.target); allow.has_value())
    {
        return federation_method_not_allowed_response(*allow);
    }
    // GET /_matrix/key/v2/server is always served locally. Match the path
    // exactly so unrelated targets that merely contain this substring still go
    // through the worker and federation authorization path.
    if (is_federation_key_server_endpoint(request.target))
    {
        return handle_federation_http_request(runtime_, request);
    }

    // GET /_matrix/federation/v1/openid/userinfo is likewise always served
    // locally: the spec marks it unauthenticated (no X-Matrix signature to
    // verify), it carries no room_id to shard by, and the openid_tokens
    // table it consults lives only in the main process's persistent store.
    if (is_federation_openid_userinfo_endpoint(request.target))
    {
        return handle_federation_http_request(runtime_, request);
    }

    // The federation version endpoint is a required unauthenticated probe.
    // Keep it on the main process with the other non-X-Matrix endpoints.
    if (request.method == "GET" && is_federation_version_endpoint(request.target))
    {
        return handle_federation_http_request(runtime_, request);
    }

    // PUT /_matrix/federation/v1/3pid/onbind is called by an identity server, which has no server signing key: the spec
    // marks it unauthenticated. Main answers it (ADR-0484); it names no room to shard by and acts through main's
    // store and signing key.
    if (request.method == "PUT" && is_federation_3pid_onbind_endpoint(request.target))
    {
        return handle_federation_http_request(runtime_, request);
    }

    // #323: verify the inbound X-Matrix signature in the main process before
    // forwarding to the worker. Only the verified peer identity crosses the
    // (authenticated) IPC channel; the raw peer Authorization header — which
    // carries the peer's reusable origin/key/sig credential — never reaches
    // the worker, so a compromised worker cannot harvest and replay it.
    wire_federation_callbacks(runtime_);
    auto signed_request_opt = std::optional<federation::SignedFederationRequest>{};
    auto const x_matrix = federation::parse_x_matrix_authorization_header(request.access_token);
    if (x_matrix.has_value())
    {
        auto signed_request = federation::SignedFederationRequest{};
        signed_request.method = request.method;
        signed_request.target = request.target;
        signed_request.origin = x_matrix->origin;
        // Bind the destination to this server's own name; the verifier rebuilds
        // the signed payload with our name, not the untrusted header claim, so a
        // request signed for a different server does not verify here.
        signed_request.destination = runtime_.config.server().server_name;
        signed_request.key_id = x_matrix->key_id;
        signed_request.signature = x_matrix->signature;
        signed_request.now_ts = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
        signed_request.canonical_json_verified = true;
        signed_request.body = request.body;
        // Budgets pre-authentication remote-key resolution (#487). This is the
        // production path: verification happens here in the main process, before
        // anything is forwarded to the worker, so this is where the budget bites.
        //
        // Resolved through trusted_proxies rather than taken raw: behind the
        // reverse-proxy deployment the shipped example config describes, every
        // remote server's direct TCP peer is 127.0.0.1, which would collapse all
        // of them into one bucket and let ten new-peer resolutions a minute
        // reject every unrelated legitimate peer. IPv6 peers are grouped by
        // prefix (server.http.ipv6_client_prefix_length), as for the
        // client-server rate limiter.
        signed_request.remote_addr = rate_limit_client_key(request, runtime_.config.server());
        signed_request_opt = std::move(signed_request);
    }
    if (!signed_request_opt.has_value())
    {
        // Log enough to identify WHICH peer and shape of header failed, without
        // ever recording the header itself: it carries the peer's reusable
        // origin/key/signature credential. Without this the rejection is an
        // opaque 502 in the access log and a peer whose PDUs are being dropped
        // is indistinguishable from one that never called.
        observability::log_diagnostic(
            "federation_proxy", "federation_proxy.authorization_unparsed",
            {
                {"target",       observability::sanitized_http_target(request.target),                     false},
                {"header_bytes", std::to_string(request.access_token.size()),                              false},
                {"scheme_ok",    federation::has_x_matrix_scheme(request.access_token) ? "true" : "false", false}
        },
            observability::LogEventSeverity::warning);
        // 502 rather than 401: Synapse propagates 401 from federation responses
        // to the client, triggering an automatic logout. 502 signals a
        // server-side failure instead.
        return {502U, matrix_error("M_UNKNOWN", "malformed federation authorization")};
    }
    auto const verification = federation::verify_inbound_federation_signature(runtime_.federation, *signed_request_opt);
    if (!verification.accepted)
    {
        // Rejected in main (bad signature, unknown remote, policy denial): do
        // not forward to the worker. Return the verifier's error response.
        return {verification.error.status, verification.error.body};
    }

    // F-21 (ADR-0358): main is authoritative for the admin's federation policy rules. A worker's store holds
    // no rules (PostgreSQL) or a snapshot from its start (SQLite), so the rule is applied here, before any
    // branch below, including the forward to a worker. The policy server is asked once, where the request is
    // handed on: just before the worker below, or by handle_federation_http_request for what main answers.
    {
        auto const policy = evaluate_inbound_federation_policy(runtime_, verification.identity.origin, false);
        if (!policy.allowed)
        {
            observability::log_diagnostic("federation_proxy", "federation_proxy.policy_denied",
                                          {
                                              {"target", observability::sanitized_http_target(request.target), false},
                                              {"origin", verification.identity.origin,                         false},
                                              {"reason", policy.reason.code,                                   false}
            },
                                          observability::LogEventSeverity::warning);
            auto const body = policy.reason.public_summary.empty() ? policy.reason.code : policy.reason.public_summary;
            return {403U, matrix_error("M_FORBIDDEN", body)};
        }
    }

    // Forward only the verified identity to the worker. Clear access_token so
    // no raw credential accompanies the request; the IPC serializer (#323)
    // also strips any Authorization/X-Matrix header from `headers`.
    auto verified_request = request;
    verified_request.access_token.clear();
    verified_request.verified_origin = verification.identity.origin;
    verified_request.verified_key_id = verification.identity.key_id;
    verified_request.sig_verified = true;

    // ADR-0160: main's dedupe ring records every completed transaction,
    // whichever process ran it. A retry of one goes to main, whose /send
    // handler answers it as a duplicate (after its usual rate limit), rather
    // than to a worker that never saw it: a room that fell back to main while
    // its reload failed, or a worker that restarted, would run it again.
    auto const send_transaction_id =
        request.method == "PUT" ? federation::federation_send_transaction_id(request.target) : std::string{};
    auto const& origin = verification.identity.origin;
    if (!send_transaction_id.empty() &&
        federation::federation_transaction_completed(runtime_.federation, origin, send_transaction_id))
    {
        observability::log_diagnostic("federation_proxy", "federation_proxy.completed_transaction_main",
                                      {
                                          {"target", observability::sanitized_http_target(request.target), false},
        });
        return handle_federation_http_request(runtime_, verified_request);
    }

    // The routing below reads the rooms of a transaction from its body. When a parse is refused for the memory that
    // others hold (ADR-0910), no room is found, and a worker with a stale copy of one could be chosen.
    auto const refusals_before_routing = core::ParseMemoryGate::refusals_on_this_thread();
    if (federation_request_should_bypass_worker(verified_request))
    {
        observability::log_diagnostic("federation_proxy", "federation_proxy.bypass_worker",
                                      {
                                          {"target", observability::sanitized_http_target(request.target), false},
                                          {"reason", "edu_only_send",                                      false}
        });
        return handle_federation_http_request(runtime_, verified_request);
    }

    auto const room_id = federation_worker_room_id_from_request(request);
    // The shard the request goes to: the one its first room picks, shard 0 for a request with no usable room key
    // (ADR-0131). Its worker's copy of every room the request names is what answers, so that copy is judged.
    auto const selected_shard = pool_->shard_for(room_id);
    // A failed reload leaves the worker's copy of the room stale; a pending one has not yet taken in a change main
    // made, such as an event a client just sent. Main answers then (ADR-0748), and for a room the worker has never
    // loaded (ADR-0756). A /send goes whole to the selected shard and may name rooms other shards own; every shard
    // reloads every changed room, so each of those rooms is judged on the selected shard's copy (ADR-0758).
    for (auto const& concerned_room_id : federation_request_room_ids(request))
    {
        auto const status = pool_->room_sync_status(selected_shard, concerned_room_id);
        if (federation_room_request_served_by_main(verified_request, status))
        {
            auto const failed = status.state == "failed";
            observability::log_diagnostic(
                "federation_proxy",
                failed ? "federation_proxy.room_sync_failed_fallback" : "federation_proxy.room_sync_pending_main",
                {
                    {"target",     observability::sanitized_http_target(request.target), false},
                    {"room_id",    concerned_room_id,                                    false},
                    {"generation", std::to_string(status.generation),                    false},
            },
                failed ? observability::LogEventSeverity::warning : observability::LogEventSeverity::debug);
            return handle_federation_http_request(runtime_, verified_request);
        }
    }
    if (core::ParseMemoryGate::refusals_on_this_thread() != refusals_before_routing)
    {
        return {503U, matrix_error("M_UNAVAILABLE", "the server is busy with other large requests; try again later")};
    }
    // The policy server is asked now, not earlier, so a request main answers itself is asked about once, by
    // handle_federation_http_request. The rule is read again: it may have changed since the check above.
    if (auto const policy = evaluate_inbound_federation_policy(runtime_, origin, true); !policy.allowed)
    {
        auto const body = policy.reason.public_summary.empty() ? policy.reason.code : policy.reason.public_summary;
        return {403U, matrix_error("M_FORBIDDEN", body)};
    }
    auto response = pool_->handle(verified_request, room_id);
    if (!send_transaction_id.empty() && response.status == 200U)
    {
        // Only the worker knows the PDU and EDU counts, which nothing reads. Its
        // answer is kept, so a retry that reaches main is given the same one
        // (ADR-0283).
        federation::record_completed_federation_transaction(runtime_.federation,
                                                            {origin, send_transaction_id, 0U, 0U, response.body});
    }
    return response;
}

auto FederationProxy::send_outbound_request(http::OutboundRequest const& request, std::string_view room_id,
                                            std::chrono::seconds ipc_margin) -> http::OutboundResult
{
    if (!pool_)
    {
        return {false, {}, http::OutboundError::network_error, "federation worker pool not available"};
    }
    return pool_->send_outbound_request(request, room_id, ipc_margin);
}

auto FederationProxy::notify_room_changed(std::string_view room_id) -> void
{
    if (pool_)
    {
        pool_->notify_room_changed(room_id);
    }
}

auto FederationProxy::healthy() const noexcept -> bool
{
    return pool_ != nullptr && pool_->healthy();
}

// The test accessors below rely on the constructor: pool_ is set there and never cleared.
auto FederationProxy::worker_pid_for_room(std::string_view room_id) const noexcept -> pid_t
{
    return pool_->worker_pid(pool_->shard_for(room_id));
}

auto FederationProxy::room_sync_status(std::string_view room_id) const -> RoomSyncStatus
{
    if (pool_ == nullptr)
    {
        return RoomSyncStatus{"failed", 0U};
    }
    return pool_->room_sync_status(room_id);
}

auto FederationProxy::room_sync_status(std::size_t shard, std::string_view room_id) const -> RoomSyncStatus
{
    return pool_->room_sync_status(shard, room_id);
}

auto FederationProxy::shard_for_room(std::string_view room_id) const noexcept -> std::size_t
{
    return pool_->shard_for(room_id);
}

} // namespace merovingian::homeserver
