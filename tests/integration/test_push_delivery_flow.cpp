// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |            PUSH GATEWAY DELIVERY — END-TO-END INTEGRATION TESTS         |
// |                                                                         |
// |  Spec: Matrix Client-Server API v1.19 §push-notifications               |
// |  URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#push-notifications |
// |  Spec: Matrix Push Gateway API v1.19                                    |
// |  URL:  ../../docs/matrix-v1.19-spec/push-gateway-api.md                 |
// |                                                                         |
// |  Drives a real message send through the full pipeline — push rule       |
// |  evaluation, PushGatewayClient, and a real local TLS mock gateway —     |
// |  via the test_forced_push_gateway_resolution seam (mirrors             |
// |  test_identity_service_flow.cpp's test_forced_identity_resolution       |
// |  precedent). Proves: delivery is fully gated on push.enabled; a         |
// |  notify-worthy message reaches the gateway with the right fields; a     |
// |  rejected pushkey is deleted; and an unreachable gateway never blocks   |
// |  or fails the send that triggered it (delivery runs off the request     |
// |  path via HomeserverRuntime::orphan_futures_ — see RoomService.cpp's   |
// |  dispatch_push_deliveries).                                             |
// +-------------------------------------------------------------------------+

#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/RequireValue.hpp"
#include "../support/ScopedThreadJoin.hpp"
#include "../support/StallingTlsServerState.hpp"
#include "../support/TlsMockServer.hpp"
#include "../support/TlsTestCertificate.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/SocketHandle.hpp"
#include "merovingian/database/PersistentPusher.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/LocalRoom.hpp"
#include "merovingian/homeserver/PushRetry.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/net/TcpAcceptor.hpp"
#include "merovingian/push/PushGatewayClient.hpp"
#include "merovingian/push/PushRetry.hpp"
#include "merovingian/push/PusherLimits.hpp"
#include "merovingian/push/TestForcedPushGatewayResolution.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian::tests;

[[nodiscard]] auto push_test_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    // push.enabled defaults to false; scenarios that need delivery flip it on
    // explicitly against started.runtime.homeserver.config.
    // The operator allows every gateway host these scenarios use (CASA 7.1.2, ADR-0889); the
    // "gateway not allowed" scenario takes its host off the list itself.
    auto server = merovingian::config::ServerConfig{};
    server.push.allowed_gateway_hosts = {
        "push-cap-must-not-be-contacted.invalid",
        "push-custom-data.localhost.test",
        "push-f79-slow.localhost.test",
        "push-f79-stalled.localhost.test",
        "push-f79-working.localhost.test",
        "push-f80-two-bob.localhost.test",
        "push-f80-two-carol.localhost.test",
        "push-f80.localhost.test",
        "push-f81-fast.localhost.test",
        "push-f81-slow.localhost.test",
        "push-f81-stop.localhost.test",
        "push-federation.localhost.test",
        "push-ignored-invite-must-not-be-contacted.invalid",
        "push-ignored-sender-must-not-be-contacted.invalid",
        "push-invite-unreachable.localhost.test",
        "push-invite.localhost.test",
        "push-no-double.localhost.test",
        "push-out3-answering.localhost.test",
        "push-out3-breaker.localhost.test",
        "push-out3-cap.localhost.test",
        "push-out3-carol.localhost.test",
        "push-out3-must-not-be-contacted.invalid",
        "push-pusher-cap.localhost.test",
        "push-reap.localhost.test",
        "push-reject-other.localhost.test",
        "push-reject.localhost.test",
        "push-retry-reject.localhost.test",
        "push-retry-stall.localhost.test",
        "push-retry.localhost.test",
        "push-slots-bob.localhost.test",
        "push-slots-carol.localhost.test",
        "push-unreachable.localhost.test",
        "push.disabled.test",
        "push.localhost.test",
    };
    return {
        server,   merovingian::config::ListenersConfig{},        merovingian::tests::in_memory_database_config(),
        security, merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{},
    };
}

[[nodiscard]] auto register_and_login(merovingian::homeserver::ClientServerRuntime& runtime,
                                      std::string const& localpart) -> std::string
{
    auto const reg = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST",
                  "/_matrix/client/v3/register",
                  {},
                  merovingian::tests::registration_json(localpart, "CorrectHorse7!")});
    REQUIRE(reg.response.status == 200U);
    auto const login_body = std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} +
                            localpart + R"(:example.org"},"password":"CorrectHorse7!","device_id":")" + localpart +
                            R"(_DEV"})";
    auto const login = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/login", {}, login_body});
    REQUIRE(login.response.status == 200U);
    auto const body = parse_object(login.response.body);
    auto const* token = string_member(body, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

// Creates a private_chat room inviting bob and has bob join it. Returns the
// room ID. A 2-member room with a plain m.room.message event reliably fires
// the server-default `.m.rule.message` underride rule (notify:true,
// unconditional on event type) regardless of member-count-scoped rules.
[[nodiscard]] auto room_with_alice_and_bob(merovingian::homeserver::ClientServerRuntime& runtime,
                                           std::string const& alice, std::string const& bob) -> std::string
{
    auto const create = merovingian::homeserver::handle_client_server_request(
        runtime,
        {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"private_chat","invite":["@bob:example.org"]})"});
    REQUIRE(create.response.status == 200U);
    auto const create_body = parse_object(create.response.body);
    auto const* room_id = string_member(create_body, "room_id");
    REQUIRE(room_id != nullptr);
    auto const join = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/rooms/" + *room_id + "/join", bob, "{}"});
    REQUIRE(join.response.status == 200U);
    return *room_id;
}

// Registers an http pusher for `token` pointing at `url`. Returns the
// pushkey used, so callers can assert on it later.
auto register_http_pusher(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                          std::string const& app_id, std::string const& pushkey, std::string const& url) -> void
{
    auto const body = std::string{R"({"app_id":")"} + app_id + R"(","pushkey":")" + pushkey +
                      R"(","kind":"http","app_display_name":"Integration App",)" +
                      R"("device_display_name":"Integration Device","lang":"en","data":{"url":")" + url + R"("}})";
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/pushers/set", token, body});
    REQUIRE(response.response.status == 200U);
}

// Registers an http pusher for `token` pointing at `url`, whose `data` object
// also carries the custom "routing_key" (string) and "priority" (int)
// members beyond url/format — used by the custom-data round-trip scenario
// below (PR #479 review finding P1) to prove those members survive
// registration, GET /pushers, and delivery to the gateway.
auto register_http_pusher_with_extra_data(merovingian::homeserver::ClientServerRuntime& runtime,
                                          std::string const& token, std::string const& app_id,
                                          std::string const& pushkey, std::string const& url) -> void
{
    auto const body = std::string{R"({"app_id":")"} + app_id + R"(","pushkey":")" + pushkey +
                      R"(","kind":"http","app_display_name":"Integration App",)" +
                      R"("device_display_name":"Integration Device","lang":"en",)" + R"("data":{"url":")" + url +
                      R"(","routing_key":"custom-routing-value","priority":5}})";
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/pushers/set", token, body});
    REQUIRE(response.response.status == 200U);
}

// GET /pushers for `token`, returning the `data` object of the entry whose
// `pushkey` matches, or nullopt if no such pusher is registered. Parses each
// pusher's own fields structurally rather than substring-searching the
// serialized response.
[[nodiscard]] auto pusher_data_object(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                      std::string const& pushkey) -> std::optional<merovingian::canonicaljson::Object>
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});
    REQUIRE(response.response.status == 200U);
    auto const body = parse_object(response.response.body);
    auto const* pushers = object_member_as_array(body, "pushers");
    REQUIRE(pushers != nullptr);
    for (auto const& entry : *pushers)
    {
        auto const* entry_object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        if (entry_object == nullptr)
        {
            continue;
        }
        auto const* found_pushkey = string_member(*entry_object, "pushkey");
        if (found_pushkey == nullptr || *found_pushkey != pushkey)
        {
            continue;
        }
        auto const* data = object_member_as_object(*entry_object, "data");
        if (data == nullptr)
        {
            return std::nullopt;
        }
        return *data;
    }
    return std::nullopt;
}

// PUT /rooms/{roomId}/send/m.room.message/{txnId} — a plain text message.
[[nodiscard]] auto send_text_message(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                     std::string const& room_id, std::string const& txn_id, std::string const& body)
    -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/" + txn_id, token,
                  R"({"msgtype":"m.text","body":")" + body + R"("})"});
}

// Deterministic wait: blocks on every future queued in orphan_futures_
// instead of sleeping. Waiting does not consume/invalidate a std::future.
//
// The mutex is held only long enough to move the futures out of
// orphan_futures_, mirroring HomeserverRuntime::~HomeserverRuntime(); it must
// never be held across the blocking wait() below. A push-delivery task's
// final action (decrementing push_delivery_in_flight_) does not need this
// mutex, but holding it across the wait would still needlessly block a
// concurrent dispatch_push_deliveries call trying to reap or park a future.
auto wait_for_background_tasks(merovingian::homeserver::HomeserverRuntime& runtime) -> void
{
    auto drained = std::vector<std::future<void>>{};
    {
        auto const lock = std::lock_guard{runtime.orphan_futures_mutex_};
        drained = std::move(runtime.orphan_futures_);
    }
    for (auto& future : drained)
    {
        if (future.valid())
        {
            future.wait();
        }
    }
    // Merge back rather than overwrite: nothing else runs concurrently with
    // wait_for_background_tasks() in these tests, but appending instead of
    // reassigning means a future dispatch_push_deliveries call parking a new
    // entry during the wait window can never be clobbered.
    {
        auto const lock = std::lock_guard{runtime.orphan_futures_mutex_};
        for (auto& future : drained)
        {
            runtime.orphan_futures_.push_back(std::move(future));
        }
    }
}

[[nodiscard]] auto pusher_count(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> std::size_t
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"GET", "/_matrix/client/v3/pushers", token, {}});
    REQUIRE(response.response.status == 200U);
    auto const body = parse_object(response.response.body);
    auto const* pushers = object_member_as_array(body, "pushers");
    REQUIRE(pushers != nullptr);
    return pushers->size();
}

// Creates a private_chat room with only alice as a member — deliberately
// does NOT invite bob, so the room's membership state (and LocalRoom::members)
// never includes him until the WHEN clause invites him. Returns the room ID.
[[nodiscard]] auto room_with_alice_only(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& alice)
    -> std::string
{
    auto const create = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/createRoom", alice, R"({"preset":"private_chat"})"});
    REQUIRE(create.response.status == 200U);
    auto const create_body = parse_object(create.response.body);
    auto const* room_id = string_member(create_body, "room_id");
    REQUIRE(room_id != nullptr);
    return *room_id;
}

// POST /rooms/{roomId}/invite — invites `user_id` (a full mxid) into the room.
// Named _via_http to avoid any ambiguity with merovingian::homeserver::invite_user
// (the RoomService.cpp entry point this HTTP call ultimately dispatches to).
[[nodiscard]] auto invite_user_via_http(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                                        std::string const& room_id, std::string const& user_id)
    -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(
        runtime,
        {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", token, R"({"user_id":")" + user_id + R"("})"});
}

// PUT the caller's own m.ignored_user_list account-data event. Spec:
// docs/matrix-v1.19-spec/client-server-api.md#ignoring-users.
// `percent_encoded_user_id` is the caller's own mxid, percent-encoded for
// the path segment (PUT /user/{userId}/account_data/{type} requires userId
// == the authenticated caller).
auto set_ignored_users(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                       std::string const& percent_encoded_user_id, std::string const& ignored_users_body) -> void
{
    auto const resp = merovingian::homeserver::handle_client_server_request(
        runtime, {"PUT", "/_matrix/client/v3/user/" + percent_encoded_user_id + "/account_data/m.ignored_user_list",
                  token, ignored_users_body});
    REQUIRE(resp.response.status == 200U);
}

// GET /_matrix/client/v3/notifications, parsed into an object.
[[nodiscard]] auto get_notifications(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token)
    -> merovingian::canonicaljson::Object
{
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"GET", "/_matrix/client/v3/notifications", token, {}});
    REQUIRE(response.response.status == 200U);
    return parse_object(response.response.body);
}

// Whether `notifications` contains an entry whose own `event.event_id` field
// equals `event_id`. Parses each element's `event` object rather than
// substring-searching the serialized response, so a value that merely
// appears elsewhere (e.g. quoted inside another event's prev_events) cannot
// produce a false positive.
[[nodiscard]] auto notifications_contain_event(merovingian::canonicaljson::Array const& notifications,
                                               std::string const& event_id) -> bool
{
    for (auto const& entry : notifications)
    {
        auto const* entry_object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        if (entry_object == nullptr)
        {
            continue;
        }
        auto const* event_object = object_member_as_object(*entry_object, "event");
        auto const* found_event_id = event_object == nullptr ? nullptr : string_member(*event_object, "event_id");
        if (found_event_id != nullptr && *found_event_id == event_id)
        {
            return true;
        }
    }
    return false;
}

// Whether the notifications-history entry for `event_id` carries a
// `{"set_tweak":"highlight","value":true}` action — i.e. whether push rule
// evaluation actually chose the highlight tweak for that event. Parses each
// entry's own `actions` array rather than substring-searching the response,
// per this file's structural-assertion discipline (see
// notifications_contain_event above).
[[nodiscard]] auto notification_actions_have_highlight(merovingian::canonicaljson::Array const& notifications,
                                                       std::string const& event_id) -> bool
{
    for (auto const& entry : notifications)
    {
        auto const* entry_object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        if (entry_object == nullptr)
        {
            continue;
        }
        auto const* event_object = object_member_as_object(*entry_object, "event");
        auto const* found_event_id = event_object == nullptr ? nullptr : string_member(*event_object, "event_id");
        if (found_event_id == nullptr || *found_event_id != event_id)
        {
            continue;
        }
        auto const* actions_array = object_member_as_array(*entry_object, "actions");
        if (actions_array == nullptr)
        {
            return false;
        }
        for (auto const& action : *actions_array)
        {
            auto const* action_object = std::get_if<merovingian::canonicaljson::Object>(&action.storage());
            if (action_object == nullptr)
            {
                continue;
            }
            auto const* set_tweak = string_member(*action_object, "set_tweak");
            if (set_tweak == nullptr || *set_tweak != "highlight")
            {
                continue;
            }
            auto const* highlight_value = bool_member(*action_object, "value");
            return highlight_value != nullptr && *highlight_value;
        }
        return false;
    }
    return false;
}

// A federation-enabled variant of push_test_config() — used by the
// federation-delivery scenarios below, which need security.federation.enabled
// so wire_federation_callbacks() actually wires runtime.federation.pdu_sink
// (see wire_federation_callbacks_impl's early-return guard in
// LocalHttpRouter.cpp).
[[nodiscard]] auto push_federation_test_config() -> merovingian::config::Config
{
    auto config = push_test_config();
    config.security().federation.enabled = true;
    return config;
}

// Directly seeds `remote_user` as an already-joined member of `room_id`,
// without driving a real make_join/send_join handshake (out of scope here —
// see test_join_room_flow.cpp for that path). Mirrors the seeding technique
// tests/integration/test_federation_pdu_ingest_concurrency_flow.cpp uses for its
// remote-member fixture: writes LocalRoom::members, the PersistentMembership
// row, and a real (state-key, event) pair so build_pdu_auth_event_map finds a
// sender_member entry when a later PDU from this sender is authorized.
auto seed_remote_member(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& room_id,
                        std::string const& remote_user) -> void
{
    namespace canonicaljson = merovingian::canonicaljson;
    auto& homeserver = runtime.homeserver;
    auto& store = homeserver.database.persistent_store;

    auto room_it =
        std::ranges::find_if(homeserver.database.rooms, [&](merovingian::homeserver::LocalRoom const& candidate) {
            return candidate.room_id == room_id;
        });
    REQUIRE(room_it != homeserver.database.rooms.end());
    room_it->members.push_back(remote_user);
    store.memberships.push_back({room_id, remote_user, "join", 0U});

    auto content = canonicaljson::Object{};
    content.push_back(canonicaljson::make_member("membership", canonicaljson::Value{std::string{"join"}}));

    auto event_obj = canonicaljson::Object{};
    event_obj.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"m.room.member"}}));
    event_obj.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{room_id}));
    event_obj.push_back(canonicaljson::make_member("sender", canonicaljson::Value{remote_user}));
    event_obj.push_back(canonicaljson::make_member("state_key", canonicaljson::Value{remote_user}));
    event_obj.push_back(canonicaljson::make_member("content", canonicaljson::Value{std::move(content)}));
    event_obj.push_back(
        canonicaljson::make_member("origin_server_ts", canonicaljson::Value{static_cast<std::int64_t>(500)}));
    event_obj.push_back(canonicaljson::make_member("depth", canonicaljson::Value{static_cast<std::int64_t>(2)}));
    event_obj.push_back(canonicaljson::make_member("prev_events", canonicaljson::Value{canonicaljson::Array{}}));
    event_obj.push_back(canonicaljson::make_member("auth_events", canonicaljson::Value{canonicaljson::Array{}}));

    auto const hash = merovingian::events::make_content_hash(canonicaljson::Value{event_obj});
    REQUIRE(hash.error.empty());
    auto hashes = canonicaljson::Object{};
    hashes.push_back(canonicaljson::make_member("sha256", canonicaljson::Value{hash.sha256}));
    event_obj.push_back(canonicaljson::make_member("hashes", canonicaljson::Value{std::move(hashes)}));

    auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{event_obj});
    REQUIRE(serialized.error == canonicaljson::CanonicalJsonError::none);

    auto const member_event_id = room_id + ":seeded-remote-member:" + remote_user;
    store.events.push_back({member_event_id, room_id, remote_user, serialized.output, 2U, 0U, {}, {}, {}});
    store.state.push_back({room_id, "m.room.member", remote_user, member_event_id});

    // ADR-0064 phase B2: ingest_pdu_event now also authorises a later PDU
    // from this remote member against the state immediately before it
    // (spec step 5), which is resolved from the room's real state-group
    // graph — not the naive store.state row above. Without this, the
    // remote member is invisible to compute_state_before (their
    // membership row above never reached a state group), so any PDU they
    // send would be rejected at step 5 ("sender is not joined"). Give the
    // seeded join a real after-state group chained off the room's current
    // (sole) extremity, and make it the new sole extremity, exactly as
    // homeserver::store_local_event would for a real join.
    auto const* policy = merovingian::rooms::find_room_version_policy("12");
    REQUIRE(policy != nullptr);
    auto const tip = [&]() -> std::string {
        auto const extremities = merovingian::database::find_forward_extremities(store, room_id);
        REQUIRE(extremities.size() == 1U);
        return extremities.front();
    }();
    auto const state_before = merovingian::homeserver::compute_state_before(store, room_id, *policy, {tip});
    REQUIRE(state_before.ok);
    auto const state_after =
        merovingian::homeserver::compute_state_after(state_before.state, member_event_id, "m.room.member", remote_user);
    auto const group = merovingian::homeserver::record_event_state(store, room_id, member_event_id, {tip}, state_after);
    REQUIRE(group.has_value());
    REQUIRE(merovingian::homeserver::recompute_current_state(store, room_id, *policy));
}

// Builds an already-signed-shaped (content-hash-correct, but not
// Ed25519-signed — ingest_pdu_event/PduSink never re-verify the signature;
// that already happened once upstream at authorize_federation_pdu, see
// LocalHttpRouter.cpp's #450 TRUST BOUNDARY comment) m.room.message PDU
// envelope from `sender`, mirroring test_federation_pdu_ingest_concurrency.
// cpp's make_message_pdu. Used to drive the wired federation pdu_sink
// directly, standing in for a real inbound /_matrix/federation/v1/send/{txn}
// transaction (which would additionally need X-Matrix request auth and a
// verifiable Ed25519 event signature — orthogonal to what this file tests).
// ADR-0064 phase B2: ingest_pdu_event now authorises against the PDU's own
// named auth_events (spec step 4) and against the state before the event
// (step 5), so this fixture needs the room's real, state-group-backed
// power_levels event and a real prev_event — `runtime` supplies both,
// and `remote_member_event_id` is seed_remote_member's seeded (but
// state-group-less) member event, a legal auth_events selection entry even
// though it cannot anchor prev_events itself. m.room.create is deliberately
// NOT named: this room is v12 (MSC4291, create_room's default), where the
// create event is implicit in the room ID and naming it is itself a
// selection violation; ingest_pdu_event resolves it separately for v12.
[[nodiscard]] auto make_federation_message_envelope(merovingian::homeserver::ClientServerRuntime const& runtime,
                                                    std::string const& room_id, std::string const& sender,
                                                    std::string const& remote_member_event_id, std::string const& body,
                                                    std::string const& event_id)
    -> merovingian::federation::InboundPduEnvelope
{
    namespace canonicaljson = merovingian::canonicaljson;
    auto const& store = runtime.homeserver.database.persistent_store;

    auto const tip = [&]() -> std::string {
        auto const extremities = merovingian::database::find_forward_extremities(store, room_id);
        REQUIRE(extremities.size() == 1U);
        return extremities.front();
    }();
    auto const pl_event_id = [&]() -> std::string {
        for (auto const& s : store.state)
        {
            if (s.room_id == room_id && s.event_type == "m.room.power_levels" && s.state_key.empty())
            {
                return s.event_id;
            }
        }
        return {};
    }();
    REQUIRE_FALSE(pl_event_id.empty());
    auto const auth_event_ids = std::vector<std::string>{pl_event_id, remote_member_event_id};

    auto content = canonicaljson::Object{};
    content.push_back(canonicaljson::make_member("body", canonicaljson::Value{body}));
    content.push_back(canonicaljson::make_member("msgtype", canonicaljson::Value{std::string{"m.text"}}));

    auto event_obj = canonicaljson::Object{};
    event_obj.push_back(canonicaljson::make_member("type", canonicaljson::Value{std::string{"m.room.message"}}));
    event_obj.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{room_id}));
    event_obj.push_back(canonicaljson::make_member("sender", canonicaljson::Value{sender}));
    event_obj.push_back(canonicaljson::make_member("content", canonicaljson::Value{std::move(content)}));
    event_obj.push_back(
        canonicaljson::make_member("origin_server_ts", canonicaljson::Value{static_cast<std::int64_t>(1000)}));
    event_obj.push_back(canonicaljson::make_member("depth", canonicaljson::Value{static_cast<std::int64_t>(3)}));
    auto prev_arr = canonicaljson::Array{};
    prev_arr.push_back(canonicaljson::Value{tip});
    event_obj.push_back(canonicaljson::make_member("prev_events", canonicaljson::Value{std::move(prev_arr)}));
    auto auth_arr = canonicaljson::Array{};
    for (auto const& id : auth_event_ids)
    {
        auth_arr.push_back(canonicaljson::Value{id});
    }
    event_obj.push_back(canonicaljson::make_member("auth_events", canonicaljson::Value{std::move(auth_arr)}));

    auto const hash = merovingian::events::make_content_hash(canonicaljson::Value{event_obj});
    REQUIRE(hash.error.empty());
    auto hashes = canonicaljson::Object{};
    hashes.push_back(canonicaljson::make_member("sha256", canonicaljson::Value{hash.sha256}));
    event_obj.push_back(canonicaljson::make_member("hashes", canonicaljson::Value{std::move(hashes)}));

    auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{event_obj});
    REQUIRE(serialized.error == canonicaljson::CanonicalJsonError::none);

    auto env = merovingian::federation::InboundPduEnvelope{};
    env.event_id = event_id;
    env.room_id = room_id;
    env.room_version = "12";
    env.sender = sender;
    env.event_type = "m.room.message";
    env.origin_server_ts = 1000;
    env.depth = 3U;
    env.prev_event_ids = {tip};
    env.auth_event_ids = auth_event_ids;
    env.json = serialized.output;
    return env;
}

} // namespace

// Spec: Matrix Client-Server API v1.19 §push-notifications
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#push-notifications
//
// Merovingian-specific gate (docs/todos/capability-gaps.md): push.enabled
// defaults to false so merging delivery cannot cause an existing deployment
// to start sending gateway traffic on upgrade. This proves the gate is
// load-bearing at the RoomService.cpp call site, not just inside
// PushGatewayClient::notify().
SCENARIO("push delivery is never attempted while push.enabled is false", "[integration][push]")
{
    GIVEN("alice and bob in a room, bob has an http pusher, and push delivery is disabled (the default)")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        REQUIRE_FALSE(started.runtime.homeserver.config.server().push.enabled);

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-disabled",
                             "https://push.disabled.test/_matrix/push/v1/notify");

        WHEN("alice sends a message")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-disabled", "hello bob");

            THEN("the send succeeds and no background push task was ever queued")
            {
                REQUIRE(send.response.status == 200U);
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.empty());
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// Spec MUST: the homeserver "include[s] all of the event-related fields in
// the /notify request" for a non-event_id_only pusher. This proves the
// message send succeeds immediately (delivery is async) and that the
// dispatched notification, once the background task drains, reaches the
// mock gateway with the expected event_id/room_id/sender/type.
SCENARIO("an enabled gateway receives a notify request for a message that matches a push rule", "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob's pusher pointed at a real mock gateway")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-notify"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);

        auto captured_request = std::string{};
        auto const notify_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                  &captured_request);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message that matches the default .m.rule.message rule")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-notify", "hello bob");
            REQUIRE(send.response.status == 200U);
            auto const send_body = parse_object(send.response.body);
            auto const* event_id = string_member(send_body, "event_id");
            REQUIRE(event_id != nullptr);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the mock gateway received exactly one notify request naming bob's pushkey and the sent event")
            {
                REQUIRE_FALSE(captured_request.empty());
                REQUIRE(captured_request.find(pushkey) != std::string::npos);
                REQUIRE(captured_request.find(*event_id) != std::string::npos);
                REQUIRE(captured_request.find(room_id) != std::string::npos);
                REQUIRE(captured_request.find("\"sender\":\"@alice:example.org\"") != std::string::npos);
                REQUIRE(captured_request.find("\"type\":\"m.room.message\"") != std::string::npos);
            }

            THEN("bob's pusher is still registered (the gateway did not reject it)")
            {
                REQUIRE(pusher_count(started.runtime, bob) == 1U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, Device object's `data` field —
// "the data dictionary passed in at pusher creation minus the url key".
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// PR #479 review finding P1: parse_pusher_set_body in ClientServerRuntime.cpp
// discarded every member of the registration's `data` object beyond
// url/format, even though PersistentPusher::data_extra_json (migration
// 011_pushers_data_extra.sql) and PushGatewayDevice::data_extra already
// existed to carry them all the way to the gateway. This is the full round
// trip that closes that gap: registration captures a custom string
// ("routing_key") and integer ("priority") member, GET /pushers echoes them
// back, and the mock gateway's notify request actually receives them.
SCENARIO("custom pusher data members survive registration, GET /pushers, and reach the push gateway's notify request",
         "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob's pusher registered with custom data members")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-custom-data.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-custom-data"};
        register_http_pusher_with_extra_data(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);

        // GET /pushers already echoes the custom data members back to the
        // registering client — checked here as an unconditional precondition
        // (matching this file's "REQUIRE(pusher_count(...))" convention)
        // rather than as a sibling THEN section, so the mock-server setup
        // below is not pointlessly spun up and timed out on this leaf run
        // too.
        auto const registered_data = pusher_data_object(started.runtime, bob, pushkey);
        REQUIRE(registered_data.has_value());
        auto const* registered_routing_key = string_member(*registered_data, "routing_key");
        auto const* registered_priority = int_member(*registered_data, "priority");
        REQUIRE(registered_routing_key != nullptr);
        REQUIRE(*registered_routing_key == "custom-routing-value");
        REQUIRE(registered_priority != nullptr);
        REQUIRE(*registered_priority == 5);

        auto captured_request = std::string{};
        auto const notify_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                  &captured_request);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message that matches the default .m.rule.message rule")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-custom-data", "hello bob");
            REQUIRE(send.response.status == 200U);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the mock gateway's notify request carries the custom data members verbatim")
            {
                REQUIRE_FALSE(captured_request.empty());
                REQUIRE(captured_request.find(pushkey) != std::string::npos);
                REQUIRE(captured_request.find(R"("routing_key":"custom-routing-value")") != std::string::npos);
                REQUIRE(captured_request.find(R"("priority":5)") != std::string::npos);
            }
        }
    }
}

// Every message copies the pushers of its recipients, so what a client may register beside the pushkey is limited.
SCENARIO("a pusher holds a limited amount of data, and a larger stored one still wakes its device",
         "[integration][push][security][adr-0978]")
{
    GIVEN("push delivery enabled, and alice and bob in a room")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(runtime, "alice");
        auto const bob = register_and_login(runtime, "bob");
        auto const room_id = room_with_alice_and_bob(runtime, alice, bob);
        auto const gateway_host = std::string{"push-custom-data.localhost.test"};
        auto const pushkey = std::string{"bob-pushkey-large-data"};
        auto const set_pusher = [&](std::string const& url, std::string const& name, std::string const& data) {
            return merovingian::homeserver::handle_client_server_request(
                       runtime, {"POST", "/_matrix/client/v3/pushers/set", bob,
                                 R"({"app_id":"org.matrix.integration","pushkey":")" + pushkey +
                                     R"(","kind":"http","app_display_name":")" + name +
                                     R"(","device_display_name":"Phone","lang":"en","data":{"url":")" + url +
                                     R"(","format":"event_id_only")" + data + "}}"})
                .response.status;
        };
        auto const url = "https://" + gateway_host + "/_matrix/push/v1/notify";

        WHEN("pushers are registered with what a client sends, with extra data at the limit and with too much")
        {
            // {"x":"..."} takes eight bytes beside the text.
            auto const at_limit = std::string(merovingian::push::max_pusher_extra_data_bytes - 8U, 'x');
            auto const ordinary = set_pusher(
                url, "App",
                R"(,"default_payload":{"aps":{"mutable-content":1,"alert":{"loc-key":"SINGLE_UNREAD","loc-args":[]}}})");
            auto const largest = set_pusher(url, "App", R"(,"x":")" + at_limit + '"');
            auto const too_large = set_pusher(url, "App", R"(,"x":")" + at_limit + "x\"");
            auto const long_name =
                set_pusher(url, std::string(merovingian::push::max_pusher_text_bytes + 1U, 'n'), std::string{});
            auto const long_url = set_pusher(url + '/' + std::string(merovingian::push::max_pusher_text_bytes, 'u'),
                                             "App", std::string{});

            THEN("only those with too much are refused")
            {
                REQUIRE(ordinary == 200U);
                REQUIRE(largest == 200U);
                REQUIRE(too_large == 400U);
                REQUIRE(long_name == 400U);
                REQUIRE(long_url == 400U);
            }
        }

        WHEN("an earlier version stored a pusher with a megabyte of extra data, and alice writes")
        {
            auto const cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
            auto tls_ctx =
                merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
            REQUIRE(tls_ctx.ok());
            auto acceptor = merovingian::net::TcpAcceptor{};
            REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
            runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
                merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
            REQUIRE(set_pusher("https://" + gateway_host + ":" + std::to_string(acceptor.bound_port()) +
                                   "/_matrix/push/v1/notify",
                               "App", R"(,"routing_key":"first")") == 200U);
            auto& store = runtime.homeserver.database.persistent_store;
            auto stored = merovingian::tests::require_value(
                merovingian::database::find_pusher(store, "@bob:example.org", "org.matrix.integration", pushkey));
            stored.data_extra_json = R"({"routing_key":")" + std::string(1'048'576U, 'r') + R"("})";
            REQUIRE(merovingian::database::store_pusher(store, stored));

            auto captured_request = std::string{};
            auto const notify_response =
                merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
            auto server_thread = std::thread{[&] {
                merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                      &captured_request);
            }};
            auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
            REQUIRE(send_text_message(runtime, alice, room_id, "txn-large", "hello bob").response.status == 200U);
            wait_for_background_tasks(runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the gateway is told of the event, without the extra data")
            {
                REQUIRE(captured_request.contains(pushkey));
                REQUIRE(captured_request.contains(R"("format":"event_id_only")"));
                REQUIRE_FALSE(captured_request.contains("routing_key"));
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify — 200 response
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// Spec MUST: "Homeservers must cease sending notification requests for these
// pushkeys and remove the associated pushers."
SCENARIO("a pushkey the gateway rejects is removed from the recipient's pushers", "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and a mock gateway that rejects bob's pushkey")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-reject.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-rejected"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);
        REQUIRE(pusher_count(started.runtime, bob) == 1U);

        auto const notify_response =
            merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[")" + pushkey + R"("]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message and the background delivery drains")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-reject", "hello bob");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("bob's rejected pusher was deleted")
            {
                REQUIRE(pusher_count(started.runtime, bob) == 0U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify — 200 response
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// `rejected` lists "all pushkeys given in the notification request that are not
// valid". Only a pusher whose own pushkey is listed is removed (PR #509 review:
// any non-empty list used to delete the pusher that made the request).
SCENARIO("a gateway rejecting a pushkey this request did not carry leaves the recipient's pusher",
         "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and a mock gateway that rejects some other pushkey")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-reject-other.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-valid", gateway_url);
        REQUIRE(pusher_count(started.runtime, bob) == 1U);

        auto const notify_response =
            merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":["someone-elses-pushkey"]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message and the background delivery drains")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-reject-other", "hello bob");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("bob's pusher is kept")
            {
                REQUIRE(pusher_count(started.runtime, bob) == 1U);
            }
        }
    }
}

// This is the core resilience guarantee behind the delivery design: gateway
// I/O runs entirely off the request path (see RoomService.cpp's
// dispatch_push_deliveries), so a slow, hostile, or unreachable gateway
// cannot block or fail the message send that triggered it.
SCENARIO("message sending succeeds even when the recipient's push gateway is unreachable", "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob's pusher pointed at a closed local port")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        // Reserve a loopback port, then let the acceptor close before any
        // client connects — the port refuses connections, standing in for an
        // unreachable gateway without depending on external network access.
        auto closed_port = std::uint16_t{0U};
        {
            auto reservation = merovingian::net::TcpAcceptor{};
            REQUIRE(reservation.bind("127.0.0.1", 0U).ok);
            closed_port = reservation.bound_port();
            REQUIRE(closed_port > 0U);
        }
        auto const gateway_host = std::string{"push-unreachable.localhost.test"};
        auto const gateway_url =
            "https://" + gateway_host + ":" + std::to_string(closed_port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, {}};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-unreachable", gateway_url);

        WHEN("alice sends a message")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-unreachable", "hello bob");

            THEN("the send still succeeds, and the background delivery attempt completes without hanging")
            {
                REQUIRE(send.response.status == 200U);
                wait_for_background_tasks(started.runtime.homeserver);

                // The pusher is untouched: an unreachable gateway is a transport
                // failure, not a `rejected` pushkey, so it must not be deleted.
                REQUIRE(pusher_count(started.runtime, bob) == 1U);
            }
        }
    }
}

// This is the resource-exhaustion fix behind dispatch_push_deliveries (0.11.11
// gap audit): without reaping, HomeserverRuntime::orphan_futures_ grows by one
// entry per notify-worthy event for the life of the runtime. See
// reap_completed_futures (HomeserverRuntime.hpp/.cpp), shared with join_room's
// make_join race reaping so the reap-before-park policy is defined once.
SCENARIO("a completed push-delivery task is reaped before the next one is parked", "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob's pusher pointed at a real mock gateway")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-reap.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-reap", gateway_url);

        // Two accepts, one per message sent below.
        auto const ok_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto const path_responses = std::vector<std::pair<std::string, std::string>>{
            {"/_matrix/push/v1/notify", ok_response},
            {"/_matrix/push/v1/notify", ok_response},
        };
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls_ctx.context, path_responses);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a first message, its delivery drains, and alice sends a second message")
        {
            auto const first_send = send_text_message(started.runtime, alice, room_id, "txn-reap-1", "first");
            REQUIRE(first_send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);

            THEN("the first, now-completed task is still parked — nothing reaps it until the next dispatch")
            {
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.size() == 1U);
            }

            auto const second_send = send_text_message(started.runtime, alice, room_id, "txn-reap-2", "second");
            REQUIRE(second_send.response.status == 200U);

            THEN("the completed first task was reaped before the second was parked — the vector does not grow")
            {
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.size() == 1U);
            }

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }
        }
    }
}

// The other half of the 0.11.11 resource-exhaustion fix: bounding thread
// creation itself. Directly saturates HomeserverRuntime::push_delivery_
// in_flight_ (guarded by orphan_futures_mutex_, same as reap_completed_
// futures above) rather than spawning the real cap's worth of concurrent
// deliveries — see the configured max_in_flight_deliveries.
SCENARIO("exceeding the in-flight push-delivery cap drops the notification instead of spawning it",
         "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, bob has a pusher, and the in-flight counter is saturated")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        started.runtime.homeserver.config.server().push.max_in_flight_deliveries = 1U;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        // A pusher URL that must never actually be contacted by this test: if
        // dispatch_push_deliveries's cap check failed to drop the delivery, a
        // background task would try to reach this host. No mock server or
        // forced resolution is set up for it — the assertions below catch
        // whether a task was ever spawned at all, not how a hypothetical
        // connection attempt would resolve.
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-cap",
                             "https://push-cap-must-not-be-contacted.invalid/_matrix/push/v1/notify");

        // Simulate the configured cap already being reached, without
        // spawning (and waiting out) that many concurrent tasks.
        {
            auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
            started.runtime.homeserver.push_delivery_in_flight_ = 1U;
        }

        WHEN("alice sends a message that would otherwise notify bob")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-cap", "hello bob");

            THEN("the send still succeeds and no background task was queued for the dropped delivery")
            {
                REQUIRE(send.response.status == 200U);
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.empty());
            }

            THEN("the saturated counter is untouched by the dropped delivery — it was never incremented")
            {
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.push_delivery_in_flight_ == 1U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19 §push-notifications, default rule
// `.m.rule.invite_for_me` — "notify" for an m.room.member event whose
// content.membership is "invite" and state_key names the receiving user.
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#push-notifications
//
// 0.11.11 gap audit: membership-mutating endpoints (invite/join/leave/kick/
// ban, and the 3PID invite) previously never reached the delivery pipeline
// at all, so this default, enabled-by-default rule — whose entire purpose is
// to notify a user they were invited — could never actually fire. Proves the
// fix: bob is registered with a pusher but is NOT a member of the room (so
// he is absent from LocalRoom::members) when alice invites him; the
// notification must still reach his gateway. See RoomService.cpp's
// persist_membership_transition and dispatch_membership_push_notification.
SCENARIO("inviting a user delivers a notification to the invitee's pusher", "[integration][push]")
{
    GIVEN("push delivery enabled, alice has a room, and bob (not a member of it) has a pusher")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_only(started.runtime, alice);

        auto const gateway_host = std::string{"push-invite.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";

        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-invite"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);

        auto captured_request = std::string{};
        auto const notify_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                  &captured_request);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice invites bob")
        {
            auto const invite = invite_user_via_http(started.runtime, alice, room_id, "@bob:example.org");
            REQUIRE(invite.response.status == 200U);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("bob's pusher received a notify request naming him as the invite target")
            {
                REQUIRE_FALSE(captured_request.empty());
                REQUIRE(captured_request.find(pushkey) != std::string::npos);
                REQUIRE(captured_request.find(room_id) != std::string::npos);
                REQUIRE(captured_request.find("\"type\":\"m.room.member\"") != std::string::npos);
                REQUIRE(captured_request.find("\"sender\":\"@alice:example.org\"") != std::string::npos);
                REQUIRE(captured_request.find("\"user_is_target\":true") != std::string::npos);
            }
        }
    }
}

// Mirrors "message sending succeeds even when the recipient's push gateway is
// unreachable" above, but for the invite path specifically: proves that
// dispatch_membership_push_notification's background delivery cannot fail or
// block the /invite request itself, matching the same off-request-path
// guarantee send_event already had.
SCENARIO("inviting a user succeeds even when the invitee's push gateway is unreachable", "[integration][push]")
{
    GIVEN("push delivery enabled, alice has a room, and bob has a pusher pointed at a closed local port")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_only(started.runtime, alice);

        // Reserve a loopback port, then let the acceptor close before any
        // client connects — the port refuses connections, standing in for an
        // unreachable gateway without depending on external network access.
        auto closed_port = std::uint16_t{0U};
        {
            auto reservation = merovingian::net::TcpAcceptor{};
            REQUIRE(reservation.bind("127.0.0.1", 0U).ok);
            closed_port = reservation.bound_port();
            REQUIRE(closed_port > 0U);
        }
        auto const gateway_host = std::string{"push-invite-unreachable.localhost.test"};
        auto const gateway_url =
            "https://" + gateway_host + ":" + std::to_string(closed_port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, {}};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-invite-unreachable",
                             gateway_url);

        WHEN("alice invites bob")
        {
            auto const invite = invite_user_via_http(started.runtime, alice, room_id, "@bob:example.org");

            THEN("the invite still succeeds, and the background delivery attempt completes without hanging")
            {
                REQUIRE(invite.response.status == 200U);
                wait_for_background_tasks(started.runtime.homeserver);

                // The pusher is untouched: an unreachable gateway is a transport
                // failure, not a `rejected` pushkey, so it must not be deleted.
                REQUIRE(pusher_count(started.runtime, bob) == 1U);
            }
        }
    }
}

// ── Ignoring Users (spec: docs/matrix-v1.19-spec/client-server-api.md
// #ignoring-users) — the most user-visible failure mode of an unenforced
// ignore list: a push notification arriving from someone the user ignored.
// Proven the same way as the "push.enabled false" and "in-flight cap
// exceeded" scenarios above — build_pending_push_deliveries's ignore check
// runs before it ever looks up the recipient's pushers, so a suppressed
// delivery never reaches dispatch_push_deliveries and no background task is
// queued at all. The registered pusher URL is deliberately unreachable
// nonsense: if suppression were not wired in, a background task would try to
// contact it and the test would hang or fail via the orphan_futures_ probe
// below, not silently pass.
SCENARIO("a message from an ignored sender never queues a push notification for the ignoring recipient",
         "[integration][push][ignoring-users]")
{
    GIVEN("push delivery enabled, alice and bob in a room, bob has ignored alice, and bob has an http pusher")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        set_ignored_users(started.runtime, bob, "%40bob%3Aexample.org",
                          R"({"ignored_users":{"@alice:example.org":{}}})");
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-ignored-sender",
                             "https://push-ignored-sender-must-not-be-contacted.invalid/_matrix/push/v1/notify");

        WHEN("alice (whom bob ignores) sends a message that would otherwise notify bob")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-ignored-sender", "hello bob");

            THEN("the send still succeeds and no background push task was ever queued for bob")
            {
                REQUIRE(send.response.status == 200U);
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.empty());
            }
        }
    }
}

// Spec MUST: "Servers must not send room invites from ignored users to
// clients." — proves the invite path (dispatch_membership_push_notification,
// which also funnels through build_pending_push_deliveries) is covered by
// the same suppression, not just the plain message path above.
SCENARIO("an invite from an ignored sender never queues a push notification for the ignoring invitee",
         "[integration][push][ignoring-users]")
{
    GIVEN("push delivery enabled, alice ignores bob, alice has a pusher, and bob has his own room to invite her into")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const bob_room = room_with_alice_only(started.runtime, bob); // bob-owned, alice not a member yet

        set_ignored_users(started.runtime, alice, "%40alice%3Aexample.org",
                          R"({"ignored_users":{"@bob:example.org":{}}})");
        register_http_pusher(started.runtime, alice, "org.matrix.integration", "alice-pushkey-ignored-invite",
                             "https://push-ignored-invite-must-not-be-contacted.invalid/_matrix/push/v1/notify");

        WHEN("bob invites alice, whom he does not know has ignored him")
        {
            auto const invite = invite_user_via_http(started.runtime, bob, bob_room, "@alice:example.org");

            THEN("the invite still succeeds and no background push task was ever queued for alice")
            {
                REQUIRE(invite.response.status == 200U);
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.empty());
            }
        }
    }
}

// ── GET /_matrix/client/v3/notifications × Ignoring Users ─────────────────
// Spec (spec: docs/matrix-v1.19-spec/client-server-api.md#ignoring-users):
// an ignored sender's events must not reach the ignoring user through any
// client-facing delivery surface, and GET /notifications is exactly that —
// it is fed by the same build_pending_push_deliveries evaluation the push
// gateway path uses (see RoomService.cpp), gated by the same
// trust_safety::is_delivery_suppressed check, so a suppressed event is never
// recorded as a notification in the first place.
SCENARIO("a message from an ignored sender never appears in the ignoring recipient's GET /notifications",
         "[integration][push][ignoring-users]")
{
    GIVEN("alice and bob in a room, and bob has ignored alice")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        // push.enabled deliberately left at its default (false): notification
        // history recording must not depend on it (see the "no pusher, push
        // disabled" scenario below) -- this proves the ignore suppression
        // holds under that same condition.
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        set_ignored_users(started.runtime, bob, "%40bob%3Aexample.org",
                          R"({"ignored_users":{"@alice:example.org":{}}})");

        WHEN("alice (whom bob ignores) sends a message, and someone else (charlie) also messages bob")
        {
            auto const ignored_send = send_text_message(started.runtime, alice, room_id, "txn-notif-ignored", "hi bob");
            REQUIRE(ignored_send.response.status == 200U);
            auto const ignored_body = parse_object(ignored_send.response.body);
            auto const* ignored_event_id = string_member(ignored_body, "event_id");
            REQUIRE(ignored_event_id != nullptr);

            auto const charlie = register_and_login(started.runtime, "charlie");
            // room_with_alice_and_bob creates a private_chat room (join_rule
            // "invite"), so charlie must be invited before he can join it --
            // unlike the ignored sender above, who is already a member.
            auto const charlie_invite = invite_user_via_http(started.runtime, alice, room_id, "@charlie:example.org");
            REQUIRE(charlie_invite.response.status == 200U);
            auto const charlie_join = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", charlie, "{}"});
            REQUIRE(charlie_join.response.status == 200U);
            auto const visible_send =
                send_text_message(started.runtime, charlie, room_id, "txn-notif-visible", "hi from charlie too");
            REQUIRE(visible_send.response.status == 200U);
            auto const visible_body = parse_object(visible_send.response.body);
            auto const* visible_event_id = string_member(visible_body, "event_id");
            REQUIRE(visible_event_id != nullptr);

            THEN("bob's GET /notifications does not contain alice's event but does contain charlie's")
            {
                auto const body = get_notifications(started.runtime, bob);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);

                // Structural absence check: alice's event_id must not appear
                // as any entry's own event.event_id (not a substring search
                // over the serialized response).
                REQUIRE_FALSE(notifications_contain_event(*notifications, *ignored_event_id));
                // Positive counterpart: an otherwise-identical notification
                // from a non-ignored sender in the same room does appear, so
                // the absence above is not just an empty-array vacuous pass.
                REQUIRE(notifications_contain_event(*notifications, *visible_event_id));
            }
        }
    }
}

// The core judgement call behind recording notification history in
// build_pending_push_deliveries: recording must not be gated on
// server.push.enabled or on the recipient having a registered pusher --
// only actual Push Gateway delivery is gated on those. A user who never
// configured a pusher, on a server that never turned push.enabled on, must
// still see their notifications when they open the client.
SCENARIO("a notification is recorded even when push.enabled is false and the recipient has no pusher",
         "[integration][push]")
{
    GIVEN("push delivery disabled (the default), alice and bob in a room, and bob has no pusher")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        REQUIRE_FALSE(started.runtime.homeserver.config.server().push.enabled);

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        REQUIRE(pusher_count(started.runtime, bob) == 0U);

        WHEN("alice sends a message that matches the default .m.rule.message rule")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-notif-no-push", "hello bob");
            REQUIRE(send.response.status == 200U);
            auto const send_body = parse_object(send.response.body);
            auto const* event_id = string_member(send_body, "event_id");
            REQUIRE(event_id != nullptr);

            THEN("no background push task was queued, but the notification still appears in GET /notifications")
            {
                {
                    auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                    REQUIRE(started.runtime.homeserver.orphan_futures_.empty());
                }
                auto const body = get_notifications(started.runtime, bob);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);
                REQUIRE(notifications_contain_event(*notifications, *event_id));
            }
        }
    }
}

// ── Federation-accepted events reach the push pipeline (0.11.11 gap audit,
// PR #479 review finding P1) ──────────────────────────────────────────────
// Spec: Matrix Server-Server API v1.19 §PDUs; Client-Server API v1.19
// §push-notifications
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#pdus
//       ../../docs/matrix-v1.19-spec/client-server-api.md#push-notifications
//
// Before this fix, push delivery was wired only into send_event() — the
// locally-composed-event path. Events accepted over federation persist
// through ingest_pdu_event() (called from the runtime.federation.pdu_sink
// callback wired by wire_federation_callbacks_impl in LocalHttpRouter.cpp)
// and only ever published the sync token, never reaching build_pending_push_
// deliveries/dispatch_push_deliveries. A message from a remote room member —
// the ordinary federated-room case — therefore produced no /notifications
// row and no Push Gateway request for a local recipient. This is the
// regression test for the fix (deliver_federation_push_notifications,
// RoomService.cpp, called from the pdu_sink lambda).
SCENARIO("an event accepted via federation from a remote sender delivers a push notification and a "
         "notifications-history row to a local recipient",
         "[integration][push][federation]")
{
    GIVEN("push and federation delivery enabled, bob (local) has a room and a pusher, and alice (remote) is already "
          "a joined member of it")
    {
        auto started = merovingian::homeserver::start_client_server(push_federation_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_only(started.runtime, bob); // bob is the room's only local member
        auto const remote_sender = std::string{"@alice:remote.example.org"};
        seed_remote_member(started.runtime, room_id, remote_sender);

        auto const gateway_host = std::string{"push-federation.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-federation"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);

        merovingian::homeserver::wire_federation_callbacks(started.runtime.homeserver);
        REQUIRE(started.runtime.homeserver.federation.pdu_sink != nullptr);

        auto const event_id = room_id + ":federation-msg-1";
        auto const remote_member_event_id = room_id + ":seeded-remote-member:" + remote_sender;
        auto const envelope = make_federation_message_envelope(
            started.runtime, room_id, remote_sender, remote_member_event_id, "hello from federation", event_id);

        auto captured_request = std::string{};
        auto const notify_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                  &captured_request);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("the remote message PDU is accepted through the wired federation pdu_sink")
        {
            auto const result = started.runtime.homeserver.federation.pdu_sink(envelope);
            REQUIRE(result.status == merovingian::federation::PduIngestionStatus::accepted);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("bob's pusher received a notify request naming alice as sender and the federated event")
            {
                REQUIRE_FALSE(captured_request.empty());
                REQUIRE(captured_request.find(pushkey) != std::string::npos);
                REQUIRE(captured_request.find(event_id) != std::string::npos);
                REQUIRE(captured_request.find(room_id) != std::string::npos);
                REQUIRE(captured_request.find("\"sender\":\"" + remote_sender + "\"") != std::string::npos);
                REQUIRE(captured_request.find("\"type\":\"m.room.message\"") != std::string::npos);
            }

            THEN("exactly one push-delivery task was queued for this event")
            {
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.size() == 1U);
            }

            THEN("bob's GET /notifications contains the federated event")
            {
                auto const body = get_notifications(started.runtime, bob);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);
                REQUIRE(notifications_contain_event(*notifications, event_id));
            }
        }
    }
}

// The other half of the P1 fix: deliver_federation_push_notifications is
// wired into the federation pdu_sink, a code path send_event() never touches
// (they are structurally disjoint — send_event() persists locally-composed
// events, pdu_sink only ever runs for PDUs accepted from a remote server —
// see RoomService.hpp's doc comment on deliver_federation_push_
// notifications). This proves a locally composed event, sent the ordinary
// way, is still delivered exactly once now that the federation path also
// dispatches push notifications: not zero (a regression in the other
// direction), not two (a double-dispatch bug).
SCENARIO("a locally composed event is still delivered exactly once now that federation-accepted events also "
         "dispatch push notifications",
         "[integration][push][federation]")
{
    GIVEN("push and federation delivery enabled, alice and bob in a room, and bob has a pusher pointed at a mock "
          "gateway that only serves one connection")
    {
        auto started = merovingian::homeserver::start_client_server(push_federation_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        merovingian::homeserver::wire_federation_callbacks(started.runtime.homeserver);

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-no-double.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        auto const pushkey = std::string{"bob-pushkey-no-double"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);

        // Serves exactly one connection: if send_event's local-event path
        // somehow triggered a second delivery attempt, that attempt would
        // find no listener and the test would fail (via the request-count/
        // task-count checks below) rather than silently passing.
        auto captured_request = std::string{};
        auto const notify_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, notify_response,
                                                                  &captured_request);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends one local message")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-no-double", "hello bob");
            REQUIRE(send.response.status == 200U);
            auto const send_body = parse_object(send.response.body);
            auto const* event_id = string_member(send_body, "event_id");
            REQUIRE(event_id != nullptr);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("exactly one push-delivery task was queued for the send")
            {
                auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
                REQUIRE(started.runtime.homeserver.orphan_futures_.size() == 1U);
            }

            THEN("the mock gateway received exactly one notify request, for that event")
            {
                REQUIRE_FALSE(captured_request.empty());
                REQUIRE(captured_request.find(*event_id) != std::string::npos);
            }
        }
    }
}

// ── Per-recipient pusher bound (0.11.11 gap audit, PR #479 review finding
// P1) ────────────────────────────────────────────────────────────────────
// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// POST /pushers/set has no per-user limit on distinct (app_id, pushkey)
// pairs, and build_pending_push_deliveries used to copy and process every one
// of a recipient's pushers sequentially inside a single background task —
// unbounded by the configured task in-flight cap, which only bounds the number of
// *tasks*, not the work inside one. Fixed by RoomService.cpp's
// configured max_pushers_per_delivery: only the configured number of a
// recipient's pushers are contacted per event; the rest are skipped (with a
// push.pushers.truncated warning log, not silently).
SCENARIO("a recipient with more pushers than the per-delivery cap only has the capped number actually contacted "
         "for one event",
         "[integration][push]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob has more http pushers than the per-delivery cap, "
          "all pointed at the same mock gateway")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        started.runtime.homeserver.config.server().push.max_pushers_per_delivery = 3U;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-pusher-cap.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};

        // Five distinct pushers for bob exercise a custom cap of three.
        auto constexpr registered_pusher_count = 5U;
        for (auto i = 0U; i < registered_pusher_count; ++i)
        {
            register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-pushkey-cap-" + std::to_string(i),
                                 gateway_url);
        }
        REQUIRE(pusher_count(started.runtime, bob) == registered_pusher_count);

        auto constexpr expected_processed = 3U;
        auto const ok_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto path_responses = std::vector<std::pair<std::string, std::string>>{};
        for (auto i = 0U; i < expected_processed; ++i)
        {
            path_responses.emplace_back("/_matrix/push/v1/notify", ok_response);
        }
        auto captured_requests = std::vector<std::string>{};
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls_ctx.context, path_responses,
                                                                       &captured_requests);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message that matches the default .m.rule.message rule")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-pusher-cap", "hello bob");
            REQUIRE(send.response.status == 200U);

            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("exactly the configured number of pushers were contacted, not all five")
            {
                REQUIRE(captured_requests.size() == expected_processed);
            }
        }
    }
}

// ── a message body naming the recipient never highlights via a default rule
// (0.11.11 gap audit, PR #479 review findings P2 + follow-on P2) ───────────
// Spec: Matrix Client-Server API v1.19 §push-notifications, "Predefined
// Rules" -- "[Changed in v1.17]: the legacy default push rules that looked
// for mentions in the body of the event were removed."
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#push-notifications
//
// This scenario used to prove `.m.rule.contains_display_name` (a server
// default at the time) read bob's room-specific membership displayname
// rather than his stale account-wide profile name, using the highlight
// tweak as the observable signal. Per the spec text above,
// `.m.rule.contains_display_name` is not one of the ten rules the current
// spec's "Default Override Rules" list defines and has been removed from
// DefaultPushRuleset.cpp (see src/homeserver/DefaultPushRuleset.cpp and
// tests/unit/test_default_push_ruleset.cpp) -- it was exactly the kind of
// body-text-mention-scanning rule that list's v1.17 change removed, and
// caused a real false positive: a message merely containing someone's name
// as ordinary prose highlighted them regardless of the sender's actual
// `m.mentions` intent. This scenario now proves the inverse: neither bob's
// room-specific membership displayname nor his stale account-wide profile
// name, appearing as plain body text, ever produces a highlight -- while
// the message itself is still delivered and recorded as a normal
// (non-highlighted) notification via the underride rules, so the fix is
// "no more false-positive highlight", not "no more delivery at all". The
// room-membership-vs-account-profile distinction this scenario's setup
// exercises (RoomService.cpp's room_member_display_name) remains live
// infrastructure feeding PushEvaluationContext::receiving_user_display_name
// on every evaluation, ready for any future rule (default or user-defined)
// that references the contains_display_name condition kind, even though no
// current default rule consumes it.
SCENARIO("a message body naming the recipient (room-specific or stale account-wide) never highlights, "
         "only via a default rule",
         "[integration][push]")
{
    GIVEN("alice and bob in a room, and bob's account profile displayname differs from his current room-membership "
          "displayname")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        // Account-wide profile: a name that will not appear anywhere in the
        // room's current membership state below.
        auto const profile_update = merovingian::homeserver::handle_client_server_request(
            started.runtime, {"PUT", "/_matrix/client/v3/profile/%40bob%3Aexample.org/displayname", bob,
                              R"({"displayname":"StaleAccountBob"})"});
        REQUIRE(profile_update.response.status == 200U);

        // Room-specific membership displayname: overwrite bob's current
        // m.room.member state event content directly, simulating what a
        // per-room display-name override would leave behind, distinct from
        // the account profile above.
        auto& store = started.runtime.homeserver.database.persistent_store;
        auto const state_it =
            std::ranges::find_if(store.state, [&](merovingian::database::PersistentStateEvent const& state) {
                return state.room_id == room_id && state.event_type == "m.room.member" &&
                       state.state_key == "@bob:example.org";
            });
        REQUIRE(state_it != store.state.end());

        auto content = merovingian::canonicaljson::Object{};
        content.push_back(merovingian::canonicaljson::make_member(
            "membership", merovingian::canonicaljson::Value{std::string{"join"}}));
        content.push_back(merovingian::canonicaljson::make_member(
            "displayname", merovingian::canonicaljson::Value{std::string{"RoomOnlyBob"}}));
        auto event_obj = merovingian::canonicaljson::Object{};
        event_obj.push_back(merovingian::canonicaljson::make_member(
            "type", merovingian::canonicaljson::Value{std::string{"m.room.member"}}));
        event_obj.push_back(
            merovingian::canonicaljson::make_member("room_id", merovingian::canonicaljson::Value{room_id}));
        event_obj.push_back(merovingian::canonicaljson::make_member(
            "sender", merovingian::canonicaljson::Value{std::string{"@bob:example.org"}}));
        event_obj.push_back(merovingian::canonicaljson::make_member(
            "state_key", merovingian::canonicaljson::Value{std::string{"@bob:example.org"}}));
        event_obj.push_back(
            merovingian::canonicaljson::make_member("content", merovingian::canonicaljson::Value{std::move(content)}));
        event_obj.push_back(merovingian::canonicaljson::make_member(
            "origin_server_ts", merovingian::canonicaljson::Value{static_cast<std::int64_t>(500)}));
        auto const serialized =
            merovingian::canonicaljson::serialize_canonical(merovingian::canonicaljson::Value{event_obj});
        REQUIRE(serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);
        auto const overridden_member_event_id = room_id + ":bob-room-displayname-override";
        store.events.push_back(
            {overridden_member_event_id, room_id, "@bob:example.org", serialized.output, 0U, 0U, {}, {}, {}});
        state_it->event_id = overridden_member_event_id;

        WHEN("alice sends a message containing bob's room-specific display name")
        {
            auto const send_room_name =
                send_text_message(started.runtime, alice, room_id, "txn-displayname-room", "hey RoomOnlyBob");
            REQUIRE(send_room_name.response.status == 200U);
            auto const room_name_body = parse_object(send_room_name.response.body);
            auto const* room_name_event_id = string_member(room_name_body, "event_id");
            REQUIRE(room_name_event_id != nullptr);

            THEN("the notification is recorded but NOT highlighted -- no default rule scans the body for a name")
            {
                auto const body = get_notifications(started.runtime, bob);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);
                // Positive counterpart: the event IS present in the history
                // (delivered via .m.rule.room_one_to_one/.m.rule.message),
                // so the highlight absence below cannot vacuously pass
                // because the whole entry was missing.
                REQUIRE(notifications_contain_event(*notifications, *room_name_event_id));
                REQUIRE_FALSE(notification_actions_have_highlight(*notifications, *room_name_event_id));
            }
        }

        WHEN("alice sends a message containing only bob's stale account-wide profile name")
        {
            auto const send_stale_name =
                send_text_message(started.runtime, alice, room_id, "txn-displayname-stale", "hey StaleAccountBob");
            REQUIRE(send_stale_name.response.status == 200U);
            auto const stale_body = parse_object(send_stale_name.response.body);
            auto const* stale_event_id = string_member(stale_body, "event_id");
            REQUIRE(stale_event_id != nullptr);

            THEN("the notification is recorded but NOT highlighted, exactly as for the room-specific name")
            {
                auto const body = get_notifications(started.runtime, bob);
                auto const* notifications = object_member_as_array(body, "notifications");
                REQUIRE(notifications != nullptr);
                REQUIRE(notifications_contain_event(*notifications, *stale_event_id));
                REQUIRE_FALSE(notification_actions_have_highlight(*notifications, *stale_event_id));
            }
        }
    }
}

// ── OUT-3 (29 Sep 2026 audit): one user's gateways cannot exhaust delivery ──
// A user's pusher registrations are capped, a gateway host that keeps failing
// is skipped for a cooldown, and each recipient has an in-flight cap of their
// own, so one user's stalled gateways never consume every user's deliveries.

// Spec: Matrix CS API v1.19 POST /_matrix/client/v3/pushers/set — 400 "One or
// more of the pusher values were invalid." The spec sets no per-user limit;
// this server caps distinct pushers per user (server.push.max_pushers_per_user,
// default 20, ADR-0151) and updating an existing pusher stays allowed.
SCENARIO("a user cannot register more pushers than server.push.max_pushers_per_user", "[integration][push][out3]")
{
    GIVEN("bob, who has registered the default maximum of 20 pushers")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto const bob = register_and_login(started.runtime, "bob");
        auto const carol = register_and_login(started.runtime, "carol");
        auto const url = std::string{"https://push-out3-cap.localhost.test/_matrix/push/v1/notify"};
        for (auto i = 0U; i < 20U; ++i)
        {
            register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-out3-" + std::to_string(i), url);
        }
        auto const pusher_body = [&url](std::string const& pushkey, std::string const& display) {
            return std::string{R"({"app_id":"org.matrix.integration","pushkey":")"} + pushkey +
                   R"(","kind":"http","app_display_name":"Integration App","device_display_name":")" + display +
                   R"(","lang":"en","data":{"url":")" + url + R"("}})";
        };

        WHEN("he registers a 21st distinct pusher")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/pushers/set", bob, pusher_body("bob-out3-20", "New")});

            THEN("it is refused with 400 M_INVALID_PARAM and he still has 20")
            {
                CHECK(response.response.status == 400U);
                CHECK(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
                CHECK(pusher_count(started.runtime, bob) == 20U);
            }
        }

        WHEN("he updates one of his existing pushers, and carol registers her first")
        {
            auto const update = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"POST", "/_matrix/client/v3/pushers/set", bob, pusher_body("bob-out3-0", "Renamed")});
            auto const other = merovingian::homeserver::handle_client_server_request(
                started.runtime,
                {"POST", "/_matrix/client/v3/pushers/set", carol, pusher_body("carol-out3-0", "Carol")});

            THEN("both succeed: the cap counts distinct pushers per user")
            {
                CHECK(update.response.status == 200U);
                CHECK(other.response.status == 200U);
                CHECK(pusher_count(started.runtime, bob) == 20U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19 POST /_matrix/push/v1/notify. A gateway
// host that cannot be reached server.push.gateway_failure_threshold (3) times in
// a row is not contacted again until server.push.gateway_cooldown_seconds (300)
// pass (OUT-3, ADR-0151).
SCENARIO("a push gateway host that cannot be reached is skipped for a cooldown", "[integration][push][out3]")
{
    GIVEN("alice and bob in a room, and bob's only pusher on a gateway host that drops every connection")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-out3-breaker.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-out3-breaker", gateway_url);

        // Accepts each connection and closes it before the TLS handshake: a
        // transport failure, not an HTTP answer. Stops once nobody connects.
        auto constexpr events_sent = 5U;
        auto connections = std::atomic<unsigned>{0U};
        auto server_thread = std::thread{[&] {
            for (auto i = 0U; i < events_sent; ++i)
            {
                auto const client_fd = merovingian::tests::tls_mock::accept_loopback(acceptor, 3000);
                if (client_fd < 0)
                {
                    return;
                }
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                connections.fetch_add(1U);
            }
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends five messages, each delivery finishing before the next")
        {
            for (auto i = 0U; i < events_sent; ++i)
            {
                auto const send = send_text_message(started.runtime, alice, room_id, "txn-out3-" + std::to_string(i),
                                                    "hello " + std::to_string(i));
                REQUIRE(send.response.status == 200U);
                wait_for_background_tasks(started.runtime.homeserver);
            }
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("only the first three reached the host; the circuit was open for the rest")
            {
                CHECK(connections.load() == 3U);
            }
        }
    }
}

// ADR-0151: an HTTP answer, even a 5xx, shows the host is reachable. The
// error is about one notification, so a gateway shared by many users is not
// closed to all of them by one pusher it keeps refusing (PR #509 review).
SCENARIO("a push gateway that answers with server errors is still contacted for every delivery",
         "[integration][push][out3]")
{
    GIVEN("alice and bob in a room, and bob's only pusher on a gateway that answers every notify with 500")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-out3-answering.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-out3-answering", gateway_url);

        auto constexpr events_sent = 5U;
        auto const failure = merovingian::tests::tls_mock::json_http_response("500 Internal Server Error", "{}");
        auto path_responses = std::vector<std::pair<std::string, std::string>>{};
        for (auto i = 0U; i < events_sent; ++i)
        {
            path_responses.emplace_back("/_matrix/push/v1/notify", failure);
        }
        auto captured_requests = std::vector<std::string>{};
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls_ctx.context, path_responses,
                                                                       &captured_requests);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends five messages, each delivery finishing before the next")
        {
            for (auto i = 0U; i < events_sent; ++i)
            {
                auto const send = send_text_message(started.runtime, alice, room_id,
                                                    "txn-out3-500-" + std::to_string(i), "hello " + std::to_string(i));
                REQUIRE(send.response.status == 200U);
                wait_for_background_tasks(started.runtime.homeserver);
            }
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("every delivery reached the gateway")
            {
                CHECK(captured_requests.size() == events_sent);
            }
        }
    }
}

// The per-recipient in-flight cap: a recipient whose deliveries are all stuck
// (here, a saturated counter) is dropped alone; another recipient of the same
// event is still dispatched.
SCENARIO("one recipient's stalled deliveries do not stop another recipient's", "[integration][push][out3]")
{
    GIVEN("alice, bob and carol in a room, bob at his in-flight cap and carol with a working gateway")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const carol = register_and_login(started.runtime, "carol");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                                      R"({"user_id":"@carol:example.org"})"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", carol, "{}"})
                    .response.status == 200U);

        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-out3-stalled",
                             "https://push-out3-must-not-be-contacted.invalid/_matrix/push/v1/notify");
        auto const gateway_host = std::string{"push-out3-carol.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, carol, "org.matrix.integration", "carol-out3", gateway_url);

        // Bob's eight in-flight deliveries are stuck: his counter sits at the
        // per-recipient cap (min(8, max_in_flight_deliveries - 1)).
        auto const bob_in_flight = std::make_shared<std::atomic<std::size_t>>(8U);
        {
            auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
            started.runtime.homeserver.push_delivery_in_flight_ = 8U;
            started.runtime.homeserver.push_delivery_in_flight_by_user_["@bob:example.org"] = bob_in_flight;
        }

        auto const ok_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto path_responses = std::vector<std::pair<std::string, std::string>>{
            {"/_matrix/push/v1/notify", ok_response}
        };
        auto captured_requests = std::vector<std::string>{};
        auto server_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls_ctx.context, path_responses,
                                                                       &captured_requests);
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message that notifies both")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-out3-iso", "hello both");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("carol's gateway was notified and bob's delivery was dropped without touching his counter")
            {
                CHECK(captured_requests.size() == 1U);
                CHECK(bob_in_flight->load() == 8U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// "If the endpoint returns an HTTP error code, the homeserver SHOULD retry for a reasonable amount
// of time using exponential backoff." (R14, ADR-0206.) The retry job's body is driven directly
// with a clock past the backoff, as main.cpp's PushRetryJob would after the wait.
SCENARIO("a notification the gateway answers with an HTTP error is sent again after its backoff",
         "[integration][push][r14]")
{
    GIVEN("push delivery enabled, alice and bob in a room, and bob's gateway failing the first request")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-retry.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-retry-pushkey", gateway_url);

        auto first_request = std::string{};
        {
            auto const failure =
                merovingian::tests::tls_mock::json_http_response("503 Service Unavailable", R"({"error":"busy"})");
            auto server_thread = std::thread{[&] {
                merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, failure,
                                                                      &first_request);
            }};
            auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-retry", "hello bob");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
        }
        auto& queue = *started.runtime.homeserver.push_retry_queue_;

        WHEN("the retry job runs before the backoff has passed, then after it")
        {
            auto const stop = merovingian::homeserver::StopFlag{};
            auto const early_wait = merovingian::homeserver::retry_due_push_deliveries(
                started.runtime.homeserver, stop, std::chrono::steady_clock::now());
            auto const queued_after_early_run = queue.size();

            auto retried_request = std::string{};
            {
                auto const accepted = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
                auto server_thread = std::thread{[&] {
                    merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, accepted,
                                                                          &retried_request);
                }};
                auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
                std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                    started.runtime.homeserver, stop, std::chrono::steady_clock::now() + std::chrono::hours{1});
            }

            THEN("the failed notification waited for its backoff, was sent again, and left the queue")
            {
                REQUIRE_FALSE(first_request.empty());
                // Spec SHOULD: retry "using exponential backoff", so not before the first backoff.
                REQUIRE(queued_after_early_run == 1U);
                REQUIRE(early_wait >= std::chrono::seconds{1});
                REQUIRE(retried_request.find("POST /_matrix/push/v1/notify") != std::string::npos);
                REQUIRE(queue.size() == 0U);
                REQUIRE(pusher_count(started.runtime, bob) == 1U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify (200 response)
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// `rejected`: "Homeservers must cease sending notification requests for these pushkeys and remove
// the associated pushers." A rejection on a retry ends the retries for that pushkey (R14), and a
// retry whose pusher has been removed is not sent.
SCENARIO("a retry stops when its pushkey is rejected or its pusher removed", "[integration][push][r14]")
{
    GIVEN("bob's notification failed once and waits for a retry")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;

        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-retry-reject.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        auto const pushkey = std::string{"bob-retry-rejected"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", pushkey, gateway_url);
        {
            auto const failure = merovingian::tests::tls_mock::json_http_response("500 Internal Server Error", "{}");
            auto server_thread = std::thread{[&] {
                merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, failure);
            }};
            auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
            REQUIRE(
                send_text_message(started.runtime, alice, room_id, "txn-retry-reject", "hello bob").response.status ==
                200U);
            wait_for_background_tasks(started.runtime.homeserver);
        }
        REQUIRE(started.runtime.homeserver.push_retry_queue_->size() == 1U);

        WHEN("the retry is answered with the pushkey rejected")
        {
            {
                auto const rejected = merovingian::tests::tls_mock::json_http_response(
                    "200 OK", std::string{R"({"rejected":[")"} + pushkey + R"("]})");
                auto server_thread = std::thread{[&] {
                    merovingian::tests::tls_mock::run_one_shot_tls_server(acceptor, *tls_ctx.context, rejected);
                }};
                auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
                std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                    started.runtime.homeserver, merovingian::homeserver::StopFlag{},
                    std::chrono::steady_clock::now() + std::chrono::hours{1});
            }

            THEN("the pusher is removed and nothing is left to retry")
            {
                // Spec MUST: "remove the associated pushers".
                REQUIRE(pusher_count(started.runtime, bob) == 0U);
                REQUIRE(started.runtime.homeserver.push_retry_queue_->size() == 0U);
            }
        }

        WHEN("bob removes the pusher before the retry is due")
        {
            auto const removal = std::string{R"({"app_id":"org.matrix.integration","pushkey":")"} + pushkey +
                                 R"(","kind":null,"app_display_name":"x","device_display_name":"x","lang":"en",)" +
                                 R"("data":{}})";
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        started.runtime, {"POST", "/_matrix/client/v3/pushers/set", bob, removal})
                        .response.status == 200U);
            std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                started.runtime.homeserver, merovingian::homeserver::StopFlag{},
                std::chrono::steady_clock::now() + std::chrono::hours{1});

            THEN("the retry is dropped without contacting the gateway")
            {
                REQUIRE(pusher_count(started.runtime, bob) == 0U);
                REQUIRE(started.runtime.homeserver.push_retry_queue_->size() == 0U);
            }
        }
    }
}

// Spec: Matrix Push Gateway API v1.19, POST /_matrix/push/v1/notify
// URL: ../../docs/matrix-v1.19-spec/push-gateway-api.md#post_matrixpushv1notify
//
// "If the endpoint returns an HTTP error code, the homeserver SHOULD retry for a reasonable amount
// of time using exponential backoff." The backoff runs from when the attempt failed: a gateway
// that answers slowly must not use up the wait before the retry is queued (R14, ADR-0206; PR #523
// review). The gateway stalls for two seconds before answering 503.
SCENARIO("a slow gateway's error is retried one full backoff after it answers", "[integration][push][r14]")
{
    GIVEN("bob's pusher on a gateway that answers 503 after a two-second stall")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const bob = register_and_login(started.runtime, "bob");

        auto const gateway_host = std::string{"push-retry-stall.localhost.test"};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto tls_ctx = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
        REQUIRE(tls_ctx.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-stall-pushkey", gateway_url);

        auto& homeserver = started.runtime.homeserver;
        REQUIRE(homeserver.outbound_client != nullptr);
        REQUIRE(homeserver.cached_discovery != nullptr);
        auto delivery = merovingian::push::PushRetry{};
        delivery.user_id = "@bob:example.org";
        delivery.app_id = "org.matrix.integration";
        delivery.pushkey = "bob-stall-pushkey";
        delivery.gateway_url = gateway_url;
        delivery.notification.event_id = "$stalled";
        delivery.notification.room_id = "!room:example.org";

        WHEN("one attempt is made")
        {
            auto const stall = std::chrono::seconds{2};
            auto state = merovingian::tests::tls_mock::StallingTlsServerState{};
            auto const failure =
                merovingian::tests::tls_mock::json_http_response("503 Service Unavailable", R"({"error":"busy"})");
            auto const attempt_started = std::chrono::steady_clock::now();
            {
                auto server_thread = std::thread{[&] {
                    merovingian::tests::tls_mock::run_stalling_tls_server(acceptor, *tls_ctx.context, state, failure,
                                                                          stall);
                }};
                auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
                auto client = merovingian::push::PushGatewayClient{
                    *homeserver.outbound_client, *homeserver.cached_discovery, homeserver.config.server().push,
                    &homeserver.test_forced_push_gateway_resolution};
                merovingian::homeserver::attempt_push_delivery(homeserver, client, std::move(delivery),
                                                               attempt_started);
            }
            auto const attempt_ended = std::chrono::steady_clock::now();
            auto const due = homeserver.push_retry_queue_->next_due();

            THEN("the retry is due one full backoff after the gateway answered, not after the attempt began")
            {
                // Fixture: the gateway took the whole stall to answer.
                REQUIRE(attempt_ended - attempt_started >= stall);
                REQUIRE(due.has_value());
                // Spec SHOULD: retry "using exponential backoff"; the first backoff is 5 s.
                REQUIRE(*due >= attempt_started + merovingian::push::push_retry_backoff(1U) + stall);
                REQUIRE(*due <= attempt_ended + merovingian::push::push_retry_backoff(1U));
            }
        }
    }
}

namespace
{

// A gateway the test can point pushers at: a TLS certificate for `host`, a bound loopback
// acceptor, and the URL of its notify endpoint. The host resolves to loopback through the
// test seam, never through DNS.
struct MockGateway final
{
    std::string host;
    merovingian::tests::tls_mock::TlsTestCertificate cert;
    merovingian::homeserver::TlsServerContextResult tls;
    merovingian::net::TcpAcceptor acceptor;
    std::string url;
};

[[nodiscard]] auto start_mock_gateway(merovingian::homeserver::ClientServerRuntime& runtime, std::string host)
    -> std::unique_ptr<MockGateway>
{
    auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(host);
    auto tls = merovingian::homeserver::make_tls_server_context(cert.certificate_file, cert.private_key_file);
    REQUIRE(tls.ok());
    auto acceptor = merovingian::net::TcpAcceptor{};
    REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
    REQUIRE(acceptor.bound_port() > 0U);
    auto url = "https://" + host + ":" + std::to_string(acceptor.bound_port()) + "/_matrix/push/v1/notify";
    runtime.homeserver.test_forced_push_gateway_resolution[host] =
        merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
    return std::make_unique<MockGateway>(std::move(host), std::move(cert), std::move(tls), std::move(acceptor),
                                         std::move(url));
}

// POST /account/deactivate with the password UIA stage in the same request.
auto deactivate_account(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& token,
                        std::string const& localpart) -> void
{
    auto const body = std::string{R"({"auth":{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} +
                      localpart + R"(:example.org"},"password":"CorrectHorse7!"}})";
    auto const response = merovingian::homeserver::handle_client_server_request(
        runtime, {"POST", "/_matrix/client/v3/account/deactivate", token, body});
    REQUIRE(response.response.status == 200U);
}

[[nodiscard]] auto retry_for_pusher(std::string user, std::string app_id, std::string pushkey, std::string url,
                                    std::string event_id) -> merovingian::push::PushRetry
{
    auto retry = merovingian::push::PushRetry{};
    retry.user_id = std::move(user);
    retry.app_id = std::move(app_id);
    retry.pushkey = std::move(pushkey);
    retry.gateway_url = std::move(url);
    retry.notification.event_id = std::move(event_id);
    retry.notification.room_id = "!room:example.org";
    retry.failed_attempts = 1U;
    return retry;
}

} // namespace

// Project rule (EmailPush.cpp): a deactivated account keeps no way to be notified, because nobody
// can sign in to turn a pusher off. The Matrix spec says nothing of pushers on deactivation.
SCENARIO("a deactivated account's pushers are removed and nothing more is sent to them", "[integration][push][f80]")
{
    GIVEN("alice and bob in a room, bob's pusher on a working gateway, and a retry queued for it")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        auto const gateway = start_mock_gateway(started.runtime, "push-f80.localhost.test");
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f80", gateway->url);
        auto& queue = *started.runtime.homeserver.push_retry_queue_;
        REQUIRE(queue.schedule(
                    retry_for_pusher("@bob:example.org", "org.matrix.integration", "bob-f80", gateway->url, "$queued"),
                    std::chrono::steady_clock::now()) == merovingian::push::PushRetryAdmission::queued);

        // Counts connections: accepts each and closes it, stopping once nobody connects.
        auto connections = std::atomic<unsigned>{0U};
        auto server_thread = std::thread{[&] {
            for (;;)
            {
                auto const client_fd = merovingian::tests::tls_mock::accept_loopback(gateway->acceptor, 1500);
                if (client_fd < 0)
                {
                    return;
                }
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                connections.fetch_add(1U);
            }
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("bob deactivates his account and alice then sends a message")
        {
            deactivate_account(started.runtime, bob, "bob");
            REQUIRE(send_text_message(started.runtime, alice, room_id, "txn-f80", "hello bob").response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("bob has no pusher, no retry waits for him, and the gateway was never contacted")
            {
                CHECK(merovingian::database::list_pushers_for_user(started.runtime.homeserver.database.persistent_store,
                                                                   "@bob:example.org")
                          .empty());
                CHECK(queue.size() == 0U);
                CHECK(connections.load() == 0U);
            }
        }

        WHEN("bob deactivates and a pusher of his is nevertheless found stored, and alice sends a message")
        {
            deactivate_account(started.runtime, bob, "bob");
            auto pusher = merovingian::database::PersistentPusher{};
            pusher.user_id = "@bob:example.org";
            pusher.app_id = "org.matrix.integration";
            pusher.pushkey = "bob-f80-stale";
            pusher.kind = "http";
            pusher.data_url = gateway->url;
            REQUIRE(merovingian::database::store_pusher(started.runtime.homeserver.database.persistent_store, pusher));
            REQUIRE(queue.schedule(retry_for_pusher("@bob:example.org", "org.matrix.integration", "bob-f80-stale",
                                                    gateway->url, "$stale"),
                                   std::chrono::steady_clock::now()) == merovingian::push::PushRetryAdmission::queued);
            REQUIRE(
                send_text_message(started.runtime, alice, room_id, "txn-f80-stale", "hello again").response.status ==
                200U);
            wait_for_background_tasks(started.runtime.homeserver);
            std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                started.runtime.homeserver, merovingian::homeserver::StopFlag{},
                std::chrono::steady_clock::now() + std::chrono::hours{1});
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("no delivery is built and the queued retry is abandoned without a connection")
            {
                CHECK(connections.load() == 0U);
                CHECK(queue.size() == 0U);
            }
        }
    }
}

// A gateway that answers just inside the timeout holds a delivery slot as long as one that never
// answers (F-79, ADR-0409), so a slow answer counts against the host's circuit.
SCENARIO("a push gateway that answers slowly has its circuit opened", "[integration][push][f79]")
{
    GIVEN("a gateway that answers 200 after 1.5 s against a 2 s total timeout, and a threshold of one")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto& push_config = started.runtime.homeserver.config.server().push;
        push_config.enabled = true;
        push_config.total_timeout_seconds = 2U;
        push_config.gateway_failure_threshold = 1U;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        auto const gateway = start_mock_gateway(started.runtime, "push-f79-slow.localhost.test");
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f79-slow", gateway->url);
        auto const policy = merovingian::push::GatewayCircuitBreakerPolicy{1U, std::chrono::seconds{300}};
        auto const host_key = merovingian::push::push_gateway_host(gateway->url);
        REQUIRE(host_key.has_value());

        WHEN("a message is delivered through the slow gateway")
        {
            auto state = merovingian::tests::tls_mock::StallingTlsServerState{};
            auto const accepted = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
            {
                auto server_thread = std::thread{[&] {
                    merovingian::tests::tls_mock::run_stalling_tls_server(
                        gateway->acceptor, *gateway->tls.context, state, accepted, std::chrono::milliseconds{1500});
                }};
                auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
                REQUIRE(
                    send_text_message(started.runtime, alice, room_id, "txn-f79-slow", "hello bob").response.status ==
                    200U);
                wait_for_background_tasks(started.runtime.homeserver);
            }

            THEN("the host is skipped, though every answer was a 200")
            {
                REQUIRE(started.runtime.homeserver.push_gateway_breaker_ != nullptr);
                CHECK_FALSE(started.runtime.homeserver.push_gateway_breaker_->allow(
                    *host_key, std::chrono::steady_clock::now(), policy));
            }
        }

        WHEN("a message is delivered through a gateway that answers at once")
        {
            auto const accepted = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
            {
                auto server_thread = std::thread{[&] {
                    merovingian::tests::tls_mock::run_one_shot_tls_server(gateway->acceptor, *gateway->tls.context,
                                                                          accepted);
                }};
                auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};
                REQUIRE(
                    send_text_message(started.runtime, alice, room_id, "txn-f79-fast", "hello bob").response.status ==
                    200U);
                wait_for_background_tasks(started.runtime.homeserver);
            }

            THEN("the host stays open")
            {
                CHECK(started.runtime.homeserver.push_gateway_breaker_->allow(
                    *host_key, std::chrono::steady_clock::now(), policy));
            }
        }
    }
}

// F-79 (ADR-0409): a recipient batch holds one delivery slot, and its time there is bounded by a
// deadline, not by the number of pushers times the timeout.
SCENARIO("a recipient batch past its deadline queues the pushers it has not reached", "[integration][push][f79]")
{
    GIVEN("bob with three pushers on a gateway that never answers and a fourth on a working one")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto& push_config = started.runtime.homeserver.config.server().push;
        push_config.enabled = true;
        // One second to answer, so the batch deadline is two seconds; a high threshold keeps the
        // circuit closed, so only the deadline can hold back the fourth pusher.
        push_config.total_timeout_seconds = 1U;
        push_config.gateway_failure_threshold = 100U;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        auto const stalled = start_mock_gateway(started.runtime, "push-f79-stalled.localhost.test");
        auto const working = start_mock_gateway(started.runtime, "push-f79-working.localhost.test");
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f79-1", stalled->url);
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f79-2", stalled->url);
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f79-3", stalled->url);
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f79-4", working->url);

        auto state = merovingian::tests::tls_mock::StallingTlsServerState{};
        auto const never = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto stalled_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_stalling_tls_server(stalled->acceptor, *stalled->tls.context, state,
                                                                  never, std::chrono::milliseconds{4500});
        }};
        auto const stalled_join = merovingian::tests::tls_mock::ScopedThreadJoin{stalled_thread};
        auto working_connections = std::atomic<unsigned>{0U};
        auto working_thread = std::thread{[&] {
            auto const client_fd = merovingian::tests::tls_mock::accept_loopback(working->acceptor, 5000);
            if (client_fd >= 0)
            {
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                working_connections.fetch_add(1U);
            }
        }};
        auto const working_join = merovingian::tests::tls_mock::ScopedThreadJoin{working_thread};

        WHEN("a message notifies bob and his batch has run past the deadline")
        {
            REQUIRE(
                send_text_message(started.runtime, alice, room_id, "txn-f79-deadline", "hello bob").response.status ==
                200U);
            wait_for_background_tasks(started.runtime.homeserver);
            auto queued = started.runtime.homeserver.push_retry_queue_->take_due(
                std::chrono::steady_clock::now() + std::chrono::hours{1}, 32U);
            auto const fourth = std::ranges::find_if(queued, [](merovingian::push::PushRetry const& retry) {
                return retry.pushkey == "bob-f79-4";
            });

            THEN("the fourth pusher was queued unattempted, not contacted, and the slot was freed")
            {
                CHECK(working_connections.load() == 0U);
                REQUIRE(fourth != queued.end());
                CHECK(fourth->failed_attempts == 0U);
                CHECK(started.runtime.homeserver.push_delivery_in_flight_.load() == 0U);
            }
        }
    }
}

// F-81 (ADR-0410): the one retry thread is not held by one account's slow gateway.
SCENARIO("one account's slow-failing gateway does not hold up another account's retry", "[integration][push][f81]")
{
    GIVEN("mallory with four retries to a gateway that fails after 1.2 s, and the victim with one to a working one")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const mallory = register_and_login(started.runtime, "mallory");
        auto const victim = register_and_login(started.runtime, "victim");
        auto const slow = start_mock_gateway(started.runtime, "push-f81-slow.localhost.test");
        auto const fast = start_mock_gateway(started.runtime, "push-f81-fast.localhost.test");
        register_http_pusher(started.runtime, mallory, "org.matrix.integration", "mallory-f81", slow->url);
        register_http_pusher(started.runtime, victim, "org.matrix.integration", "victim-f81", fast->url);
        auto& queue = *started.runtime.homeserver.push_retry_queue_;
        auto const queued_at = std::chrono::steady_clock::now();
        for (auto i = 0; i < 4; ++i)
        {
            REQUIRE(queue.schedule(retry_for_pusher("@mallory:example.org", "org.matrix.integration", "mallory-f81",
                                                    slow->url, "$m" + std::to_string(i)),
                                   queued_at + std::chrono::milliseconds{i}) ==
                    merovingian::push::PushRetryAdmission::queued);
        }
        REQUIRE(queue.schedule(
                    retry_for_pusher("@victim:example.org", "org.matrix.integration", "victim-f81", fast->url, "$v0"),
                    queued_at + std::chrono::seconds{2}) == merovingian::push::PushRetryAdmission::queued);

        // The slow gateway serves two connections, each answered 500 after 1.2 s. A third attempt
        // would find nobody to answer it and wait out the retry timeout, so the count is exact.
        auto slow_served = std::atomic<unsigned>{0U};
        auto slow_thread = std::thread{[&] {
            auto const failure = merovingian::tests::tls_mock::json_http_response("500 Internal Server Error", "{}");
            for (auto i = 0; i < 2; ++i)
            {
                auto state = merovingian::tests::tls_mock::StallingTlsServerState{};
                merovingian::tests::tls_mock::run_stalling_tls_server(slow->acceptor, *slow->tls.context, state,
                                                                      failure, std::chrono::milliseconds{1200});
                slow_served.fetch_add(1U);
            }
        }};
        auto const slow_join = merovingian::tests::tls_mock::ScopedThreadJoin{slow_thread};
        auto victim_request = std::string{};
        auto fast_thread = std::thread{[&] {
            auto const accepted = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
            merovingian::tests::tls_mock::run_one_shot_tls_server(fast->acceptor, *fast->tls.context, accepted,
                                                                  &victim_request);
        }};
        auto const fast_join = merovingian::tests::tls_mock::ScopedThreadJoin{fast_thread};

        WHEN("the retry job runs with a two-second budget")
        {
            std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                started.runtime.homeserver, merovingian::homeserver::StopFlag{},
                std::chrono::steady_clock::now() + std::chrono::hours{1}, std::chrono::milliseconds{2000});
            if (slow_thread.joinable())
            {
                slow_thread.join();
            }
            if (fast_thread.joinable())
            {
                fast_thread.join();
            }

            THEN("the victim's retry was sent after one of mallory's, and the two not reached are still queued")
            {
                CHECK(victim_request.find("POST /_matrix/push/v1/notify") != std::string::npos);
                CHECK(slow_served.load() == 2U);
                // Two of mallory's failed again and were rescheduled, two were put back untried.
                CHECK(queue.size() == 4U);
                auto const waiting = queue.take_due(std::chrono::steady_clock::now() + std::chrono::hours{1}, 32U);
                CHECK(std::ranges::count_if(waiting, [](merovingian::push::PushRetry const& retry) {
                          return retry.failed_attempts == 1U;
                      }) == 2);
                CHECK(std::ranges::count_if(waiting, [](merovingian::push::PushRetry const& retry) {
                          return retry.user_id == "@victim:example.org";
                      }) == 0);
            }
        }
    }
}

SCENARIO("a stopping retry job sends nothing and keeps every retry it had taken", "[integration][push][f81]")
{
    GIVEN("two retries queued and a stop already requested")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const bob = register_and_login(started.runtime, "bob");
        auto const gateway = start_mock_gateway(started.runtime, "push-f81-stop.localhost.test");
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-f81", gateway->url);
        auto& queue = *started.runtime.homeserver.push_retry_queue_;
        for (auto i = 0; i < 2; ++i)
        {
            REQUIRE(queue.schedule(retry_for_pusher("@bob:example.org", "org.matrix.integration", "bob-f81",
                                                    gateway->url, "$e" + std::to_string(i)),
                                   std::chrono::steady_clock::now()) == merovingian::push::PushRetryAdmission::queued);
        }
        auto stop = merovingian::homeserver::StopFlag{};
        stop.request_stop();

        WHEN("the retry job runs")
        {
            auto const started_at = std::chrono::steady_clock::now();
            std::ignore = merovingian::homeserver::retry_due_push_deliveries(
                started.runtime.homeserver, stop, std::chrono::steady_clock::now() + std::chrono::hours{1});
            auto const took = std::chrono::steady_clock::now() - started_at;

            THEN("it returns at once and both retries are still queued")
            {
                CHECK(took < std::chrono::seconds{1});
                CHECK(queue.size() == 2U);
            }
        }
    }
}

// The recipients' accounts are judged from one pass over the user table per event, not one scan per
// recipient (ADR-0411): a deactivated recipient with a stored pusher is skipped, an active one is not.
SCENARIO("one message reaches an active recipient's pusher and skips a deactivated recipient's",
         "[integration][push][f80]")
{
    GIVEN("alice, bob and carol in a room, bob deactivated yet with a pusher stored, and carol with a working one")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const carol = register_and_login(started.runtime, "carol");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                                      R"({"user_id":"@carol:example.org"})"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", carol, "{}"})
                    .response.status == 200U);
        auto const bob_gateway = start_mock_gateway(started.runtime, "push-f80-two-bob.localhost.test");
        auto const carol_gateway = start_mock_gateway(started.runtime, "push-f80-two-carol.localhost.test");
        deactivate_account(started.runtime, bob, "bob");
        auto stale = merovingian::database::PersistentPusher{};
        stale.user_id = "@bob:example.org";
        stale.app_id = "org.matrix.integration";
        stale.pushkey = "bob-f80-two";
        stale.kind = "http";
        stale.data_url = bob_gateway->url;
        REQUIRE(merovingian::database::store_pusher(started.runtime.homeserver.database.persistent_store, stale));
        register_http_pusher(started.runtime, carol, "org.matrix.integration", "carol-f80-two", carol_gateway->url);

        auto bob_connections = std::atomic<unsigned>{0U};
        auto bob_thread = std::thread{[&] {
            for (;;)
            {
                auto const client_fd = merovingian::tests::tls_mock::accept_loopback(bob_gateway->acceptor, 1500);
                if (client_fd < 0)
                {
                    return;
                }
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                bob_connections.fetch_add(1U);
            }
        }};
        auto const bob_join = merovingian::tests::tls_mock::ScopedThreadJoin{bob_thread};
        auto carol_request = std::string{};
        auto carol_thread = std::thread{[&] {
            auto const accepted = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
            merovingian::tests::tls_mock::run_one_shot_tls_server(carol_gateway->acceptor, *carol_gateway->tls.context,
                                                                  accepted, &carol_request);
        }};
        auto const carol_join = merovingian::tests::tls_mock::ScopedThreadJoin{carol_thread};

        WHEN("alice sends a message")
        {
            REQUIRE(send_text_message(started.runtime, alice, room_id, "txn-f80-two", "hello both").response.status ==
                    200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (carol_thread.joinable())
            {
                carol_thread.join();
            }
            if (bob_thread.joinable())
            {
                bob_thread.join();
            }

            THEN("carol's gateway was notified and bob's was never contacted")
            {
                CHECK(carol_request.find("POST /_matrix/push/v1/notify") != std::string::npos);
                CHECK(bob_connections.load() == 0U);
            }
        }
    }
}

// ADR-0634: a share of the delivery budget is kept for recipients whose gateway host has answered promptly lately, so
// gateways that never answer cannot hold every slot. The budget is set to 8 and 7 batches are marked in flight: the
// reserved share (2) is out of reach of a recipient whose host this server has never reached, and not of one whose
// host is known to answer.
SCENARIO("a recipient on an unproven gateway cannot take the share of the delivery budget kept for reachable ones",
         "[integration][push][gate-l][push-slots]")
{
    GIVEN("a budget of 8 with 7 batches in flight, bob on a gateway never reached and carol on one that answers")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        started.runtime.homeserver.config.server().push.max_in_flight_deliveries = 8U;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const carol = register_and_login(started.runtime, "carol");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                                      R"({"user_id":"@carol:example.org"})"})
                    .response.status == 200U);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    started.runtime, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", carol, "{}"})
                    .response.status == 200U);

        auto const bob_host = std::string{"push-slots-bob.localhost.test"};
        auto bob_cert = merovingian::tests::tls_mock::write_test_tls_certificate(bob_host);
        auto bob_acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(bob_acceptor.bind("127.0.0.1", 0U).ok);
        started.runtime.homeserver.test_forced_push_gateway_resolution[bob_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, bob_cert.certificate_pem};
        register_http_pusher(
            started.runtime, bob, "org.matrix.integration", "bob-slots",
            "https://" + bob_host + ":" + std::to_string(bob_acceptor.bound_port()) + "/_matrix/push/v1/notify");

        auto const carol_host = std::string{"push-slots-carol.localhost.test"};
        auto carol_cert = merovingian::tests::tls_mock::write_test_tls_certificate(carol_host);
        auto carol_tls = merovingian::homeserver::make_tls_server_context(carol_cert.certificate_file,
                                                                          carol_cert.private_key_file);
        REQUIRE(carol_tls.ok());
        auto carol_acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(carol_acceptor.bind("127.0.0.1", 0U).ok);
        started.runtime.homeserver.test_forced_push_gateway_resolution[carol_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, carol_cert.certificate_pem};
        register_http_pusher(
            started.runtime, carol, "org.matrix.integration", "carol-slots",
            "https://" + carol_host + ":" + std::to_string(carol_acceptor.bound_port()) + "/_matrix/push/v1/notify");
        auto const breaker_policy = merovingian::push::GatewayCircuitBreakerPolicy{};
        started.runtime.homeserver.push_gateway_breaker_->record(
            carol_host + ":" + std::to_string(carol_acceptor.bound_port()), true, std::chrono::steady_clock::now(),
            breaker_policy);
        {
            auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
            started.runtime.homeserver.push_delivery_in_flight_ = 7U;
        }

        auto const ok_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto path_responses = std::vector<std::pair<std::string, std::string>>{
            {"/_matrix/push/v1/notify", ok_response}
        };
        auto carol_requests = std::vector<std::string>{};
        auto carol_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(carol_acceptor, *carol_tls.context,
                                                                       path_responses, &carol_requests);
        }};
        auto const carol_join = merovingian::tests::tls_mock::ScopedThreadJoin{carol_thread};
        auto bob_connections = std::atomic<unsigned>{0U};
        auto bob_thread = std::thread{[&] {
            auto const client_fd = merovingian::tests::tls_mock::accept_loopback(bob_acceptor, 3000);
            if (client_fd >= 0)
            {
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                bob_connections.fetch_add(1U);
            }
        }};
        auto const bob_join = merovingian::tests::tls_mock::ScopedThreadJoin{bob_thread};

        WHEN("alice sends a message that notifies both")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-slots", "hello both");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (carol_thread.joinable())
            {
                carol_thread.join();
            }
            if (bob_thread.joinable())
            {
                bob_thread.join();
            }

            THEN("carol's reachable gateway was notified and bob's unproven one was never contacted")
            {
                CHECK(carol_requests.size() == 1U);
                CHECK(bob_connections.load() == 0U);
            }
        }
    }
}

// CASA 7.1.2 (G8), ADR-0889: a pusher stored before its gateway host was taken off
// server.push.allowed_gateway_hosts is never sent to. Nothing is resolved or connected, and the
// notification is neither queued for a retry nor counted against the host's circuit.
SCENARIO("a stored pusher whose gateway host the operator no longer allows is never contacted",
         "[integration][push][g8]")
{
    GIVEN("alice and bob in a room, bob's pusher set on an allowed host, and that host then taken off the list")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const gateway_host = std::string{"push-g8-removed.localhost.test"};
        started.runtime.homeserver.config.server().push.allowed_gateway_hosts = {gateway_host};
        auto cert = merovingian::tests::tls_mock::write_test_tls_certificate(gateway_host);
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        auto const port = acceptor.bound_port();
        REQUIRE(port > 0U);
        auto const gateway_url = "https://" + gateway_host + ":" + std::to_string(port) + "/_matrix/push/v1/notify";
        started.runtime.homeserver.test_forced_push_gateway_resolution[gateway_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-g8-removed", gateway_url);
        started.runtime.homeserver.config.server().push.allowed_gateway_hosts = {"matrix.org"};

        auto connections = std::atomic<unsigned>{0U};
        auto server_thread = std::thread{[&] {
            auto const client_fd = merovingian::tests::tls_mock::accept_loopback(acceptor, 1000);
            if (client_fd >= 0)
            {
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                connections.fetch_add(1U);
            }
        }};
        auto const server_join = merovingian::tests::tls_mock::ScopedThreadJoin{server_thread};

        WHEN("alice sends a message that would notify bob")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-g8-removed", "hello bob");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (server_thread.joinable())
            {
                server_thread.join();
            }

            THEN("the gateway was never connected to and nothing was queued to send again")
            {
                CHECK(connections.load() == 0U);
                REQUIRE(started.runtime.homeserver.push_retry_queue_ != nullptr);
                CHECK(started.runtime.homeserver.push_retry_queue_->size() == 0U);
            }

            THEN("bob's pusher is kept, so it delivers again if the operator lists the host again")
            {
                CHECK(pusher_count(started.runtime, bob) == 1U);
            }

            THEN("the message was still recorded as a notification for bob")
            {
                auto const notifications = get_notifications(started.runtime, bob);
                auto const* entries = object_member_as_array(notifications, "notifications");
                REQUIRE(entries != nullptr);
                CHECK(entries->size() == 1U);
            }
        }
    }
}

// CASA 7.1.2 (G8), ADR-0889, ADR-0634: a pusher on a gateway host the operator no longer allows is
// left out of its recipient's batch before admission. Otherwise its host, never proven reachable,
// would put the batch in the unproven share and could keep the recipient's allowed pusher from
// being notified while the reserved share of the budget is free.
SCENARIO("a pusher on a gateway host no longer allowed takes no part in its recipient's batch admission",
         "[integration][push][g8][push-slots]")
{
    GIVEN("a budget of 8 with 6 batches in flight, and bob with a pusher on a reachable allowed host and one on a "
          "host taken off the list")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        started.runtime.homeserver.config.server().push.max_in_flight_deliveries = 8U;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);

        auto const allowed_host = std::string{"push-g8-mixed-allowed.localhost.test"};
        auto const removed_host = std::string{"push-g8-mixed-removed.localhost.test"};
        started.runtime.homeserver.config.server().push.allowed_gateway_hosts = {allowed_host, removed_host};

        auto allowed_cert = merovingian::tests::tls_mock::write_test_tls_certificate(allowed_host);
        auto allowed_tls = merovingian::homeserver::make_tls_server_context(allowed_cert.certificate_file,
                                                                            allowed_cert.private_key_file);
        REQUIRE(allowed_tls.ok());
        auto allowed_acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(allowed_acceptor.bind("127.0.0.1", 0U).ok);
        started.runtime.homeserver.test_forced_push_gateway_resolution[allowed_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, allowed_cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-g8-mixed-allowed",
                             "https://" + allowed_host + ":" + std::to_string(allowed_acceptor.bound_port()) +
                                 "/_matrix/push/v1/notify");

        auto removed_cert = merovingian::tests::tls_mock::write_test_tls_certificate(removed_host);
        auto removed_acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(removed_acceptor.bind("127.0.0.1", 0U).ok);
        started.runtime.homeserver.test_forced_push_gateway_resolution[removed_host] =
            merovingian::push::TestForcedPushGatewayResolution{{"127.0.0.1"}, removed_cert.certificate_pem};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-g8-mixed-removed",
                             "https://" + removed_host + ":" + std::to_string(removed_acceptor.bound_port()) +
                                 "/_matrix/push/v1/notify");
        started.runtime.homeserver.config.server().push.allowed_gateway_hosts = {allowed_host};

        auto const breaker_policy = merovingian::push::GatewayCircuitBreakerPolicy{};
        started.runtime.homeserver.push_gateway_breaker_->record(
            allowed_host + ":" + std::to_string(allowed_acceptor.bound_port()), true, std::chrono::steady_clock::now(),
            breaker_policy);
        {
            // 6 of 8: a batch whose hosts are all reachable is admitted, any other is past the unproven share.
            auto const lock = std::lock_guard{started.runtime.homeserver.orphan_futures_mutex_};
            started.runtime.homeserver.push_delivery_in_flight_ = 6U;
        }

        auto const ok_response = merovingian::tests::tls_mock::json_http_response("200 OK", R"({"rejected":[]})");
        auto path_responses = std::vector<std::pair<std::string, std::string>>{
            {"/_matrix/push/v1/notify", ok_response}
        };
        auto allowed_requests = std::vector<std::string>{};
        auto allowed_thread = std::thread{[&] {
            merovingian::tests::tls_mock::run_path_dispatch_tls_server(allowed_acceptor, *allowed_tls.context,
                                                                       path_responses, &allowed_requests);
        }};
        auto const allowed_join = merovingian::tests::tls_mock::ScopedThreadJoin{allowed_thread};
        auto removed_connections = std::atomic<unsigned>{0U};
        auto removed_thread = std::thread{[&] {
            auto const client_fd = merovingian::tests::tls_mock::accept_loopback(removed_acceptor, 3000);
            if (client_fd >= 0)
            {
                auto const dropped = merovingian::core::SocketHandle{client_fd};
                removed_connections.fetch_add(1U);
            }
        }};
        auto const removed_join = merovingian::tests::tls_mock::ScopedThreadJoin{removed_thread};

        WHEN("alice sends a message that would notify bob")
        {
            auto const send = send_text_message(started.runtime, alice, room_id, "txn-g8-mixed", "hello bob");
            REQUIRE(send.response.status == 200U);
            wait_for_background_tasks(started.runtime.homeserver);
            if (allowed_thread.joinable())
            {
                allowed_thread.join();
            }
            if (removed_thread.joinable())
            {
                removed_thread.join();
            }

            THEN("the allowed gateway was notified and the removed host was never contacted or queued")
            {
                CHECK(allowed_requests.size() == 1U);
                CHECK(removed_connections.load() == 0U);
                REQUIRE(started.runtime.homeserver.push_retry_queue_ != nullptr);
                CHECK(started.runtime.homeserver.push_retry_queue_->size() == 0U);
            }
        }
    }
}

// CASA 7.1.2 (G8), ADR-0889: a delivery to a gateway host no longer allowed ends before the circuit
// breaker is consulted, so an open circuit never queues it for a retry that could be sent if the
// operator lists the host again.
SCENARIO("a delivery to a gateway host no longer allowed is dropped even while that host's circuit is open",
         "[integration][push][g8]")
{
    GIVEN("a delivery to a host whose circuit is open and which the operator has taken off the list")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        started.runtime.homeserver.config.server().push.enabled = true;
        auto& homeserver = started.runtime.homeserver;
        REQUIRE(homeserver.outbound_client != nullptr);
        REQUIRE(homeserver.cached_discovery != nullptr);
        REQUIRE(homeserver.push_gateway_breaker_ != nullptr);

        auto const gateway_host = std::string{"push-g8-open-circuit.localhost.test"};
        auto const gateway_url = "https://" + gateway_host + ":8448/_matrix/push/v1/notify";
        auto const& push_config = homeserver.config.server().push;
        auto const breaker_policy = merovingian::push::GatewayCircuitBreakerPolicy{
            push_config.gateway_failure_threshold, std::chrono::seconds{push_config.gateway_cooldown_seconds}};
        for (auto failure = 0U; failure < push_config.gateway_failure_threshold; ++failure)
        {
            homeserver.push_gateway_breaker_->record(gateway_host + ":8448", false, std::chrono::steady_clock::now(),
                                                     breaker_policy);
        }
        REQUIRE_FALSE(homeserver.push_gateway_breaker_->allow(gateway_host + ":8448", std::chrono::steady_clock::now(),
                                                              breaker_policy));
        homeserver.config.server().push.allowed_gateway_hosts = {"matrix.org"};

        auto delivery = merovingian::push::PushRetry{};
        delivery.user_id = "@bob:example.org";
        delivery.app_id = "org.matrix.integration";
        delivery.pushkey = "bob-g8-open-circuit";
        delivery.gateway_url = gateway_url;
        delivery.notification.event_id = "$g8-open-circuit";
        delivery.notification.room_id = "!room:example.org";

        WHEN("one attempt is made")
        {
            auto client = merovingian::push::PushGatewayClient{
                *homeserver.outbound_client, *homeserver.cached_discovery, homeserver.config.server().push,
                &homeserver.test_forced_push_gateway_resolution};
            merovingian::homeserver::attempt_push_delivery(homeserver, client, std::move(delivery),
                                                           std::chrono::steady_clock::now());

            THEN("nothing is queued to send again")
            {
                REQUIRE(homeserver.push_retry_queue_ != nullptr);
                CHECK(homeserver.push_retry_queue_->size() == 0U);
            }
        }
    }
}

// Audit finding resource-exhaustion.push-badge.unread-walk-has-no-byte-budget (ADR-0904): a profile change sends to
// several rooms under one hold of runtime.mutex, so the badges of all those events share one budget.
SCENARIO("the push badges of one profile change share one byte budget", "[integration][push][push-badge][security]")
{
    GIVEN("bob, notified of member events, in three rooms with alice and with 2.4 MB of unread messages")
    {
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto& homeserver = started.runtime.homeserver;
        homeserver.config.server().push.enabled = true;
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto rooms = std::vector<std::string>{};
        for (auto index = 0; index < 3; ++index)
        {
            rooms.push_back(room_with_alice_and_bob(started.runtime, alice, bob));
        }
        auto const rule = merovingian::homeserver::handle_client_server_request(
            started.runtime,
            {"PUT", "/_matrix/client/v3/pushrules/global/override/members", bob,
             R"({"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.member"}],"actions":["notify"]})"});
        REQUIRE(rule.response.status == 200U);

        // An open circuit sends every delivery to the retry queue, where the test reads its count.
        auto const gateway_host = std::string{"push.localhost.test"};
        register_http_pusher(started.runtime, bob, "org.matrix.integration", "bob-profile-badge",
                             "https://" + gateway_host + ":8448/_matrix/push/v1/notify");
        REQUIRE(homeserver.push_gateway_breaker_ != nullptr);
        REQUIRE(homeserver.push_retry_queue_ != nullptr);
        auto const& push_config = homeserver.config.server().push;
        for (auto failure = 0U; failure < push_config.gateway_failure_threshold; ++failure)
        {
            homeserver.push_gateway_breaker_->record(
                gateway_host + ":8448", false, std::chrono::steady_clock::now(),
                merovingian::push::GatewayCircuitBreakerPolicy{
                    push_config.gateway_failure_threshold, std::chrono::seconds{push_config.gateway_cooldown_seconds}});
        }

        auto& store = homeserver.database.persistent_store;
        for (auto number = 0; number < 40; ++number)
        {
            auto event = merovingian::database::PersistentEvent{};
            event.event_id = "$large" + std::to_string(number);
            event.room_id = rooms.front();
            event.sender_user_id = "@alice:example.org";
            event.json = R"({"content":{"body":")" + std::string(60000U, 'x') +
                         R"(","msgtype":"m.text"},"origin_server_ts":1,"room_id":")" + rooms.front() +
                         R"(","sender":"@alice:example.org","type":"m.room.message"})";
            event.stream_ordering = merovingian::homeserver::allocate_stream_ordering(homeserver.database);
            store.events.push_back(std::move(event));
        }

        WHEN("alice changes her display name")
        {
            auto const changed = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"PUT", "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname", alice,
                                  R"({"displayname":"Alice"})"});
            REQUIRE(changed.response.status == 200U);
            wait_for_background_tasks(homeserver);

            THEN("bob is notified of all three events, and only the first carries a count")
            {
                auto const queued = homeserver.push_retry_queue_->take_due(
                    std::chrono::steady_clock::now() + std::chrono::hours{1}, 100U);
                REQUIRE(queued.size() == 3U);
                REQUIRE(std::ranges::count_if(queued, [](merovingian::push::PushRetry const& retry) {
                            return retry.notification.counts.unread.has_value();
                        }) == 1);
            }
        }
    }
}

namespace
{

// What one walk of GET /notifications, from the newest to the last page, returned.
struct ListedNotifications final
{
    std::vector<std::string> event_ids{};
    std::vector<bool> read{};
    std::vector<std::size_t> page_rows{};
    std::vector<std::size_t> page_bytes{};
};

[[nodiscard]] auto list_all_notifications(merovingian::homeserver::ClientServerRuntime& runtime,
                                          std::string const& token, std::size_t limit) -> ListedNotifications
{
    auto listed = ListedNotifications{};
    auto from = std::string{};
    do
    {
        auto const response = merovingian::homeserver::handle_client_server_request(
            runtime,
            {"GET", "/_matrix/client/v3/notifications?limit=" + std::to_string(limit) + from, token, std::string{}});
        REQUIRE(response.response.status == 200U);
        auto const body = parse_object(response.response.body);
        auto const* rows = object_member_as_array(body, "notifications");
        REQUIRE(rows != nullptr);
        for (auto const& entry : *rows)
        {
            auto const* object = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
            REQUIRE(object != nullptr);
            auto const* flag = bool_member(*object, "read");
            REQUIRE(flag != nullptr);
            listed.read.push_back(*flag);
            listed.event_ids.push_back(*string_member(*object_member_as_object(*object, "event"), "event_id"));
        }
        listed.page_rows.push_back(rows->size());
        listed.page_bytes.push_back(response.response.body.size());
        auto const* next = string_member(body, "next_token");
        from = next == nullptr ? std::string{} : "&from=" + *next;
    } while (!from.empty() && listed.page_rows.size() < 100U);
    return listed;
}

// Stores an event of bob's with `content` in `room_id`, and a notification of alice for it when `notify`.
auto store_event_of_bob(merovingian::homeserver::ClientServerRuntime& runtime, std::string const& room_id,
                        std::string const& event_id, std::string const& content, bool notify) -> void
{
    auto& store = runtime.homeserver.database.persistent_store;
    auto event = merovingian::database::PersistentEvent{};
    event.event_id = event_id;
    event.room_id = room_id;
    event.sender_user_id = "@bob:example.org";
    event.json = R"({"content":{)" + content + R"(,"msgtype":"m.text"},"origin_server_ts":1,"room_id":")" + room_id +
                 R"(","sender":"@bob:example.org","type":"m.room.message"})";
    event.stream_ordering = merovingian::homeserver::allocate_stream_ordering(runtime.homeserver.database);
    auto const ordering = event.stream_ordering;
    store.events.push_back(std::move(event));
    if (notify)
    {
        store.notifications.push_back(
            {"@alice:example.org", room_id, event_id, ordering, 1U, R"(["notify"])", std::string{}, false});
    }
}

} // namespace

// ADR-0923: the sender chooses how large an event is, so the rows of a page do not bound what it parses and holds.
SCENARIO("a page of GET /notifications ends at about two mebibytes of events and says where to go on",
         "[integration][push][notifications][security][adr-0923]")
{
    GIVEN("alice with 100 notifications of messages of 62,000 bytes")
    {
        constexpr auto rows = std::size_t{100U};
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        started.runtime.homeserver.database.persistent_store.notifications.clear();
        auto newest_first = std::vector<std::string>{};
        for (auto number = std::size_t{0U}; number < rows; ++number)
        {
            auto const event_id = "$large" + std::to_string(number);
            store_event_of_bob(started.runtime, room_id, event_id, R"("body":")" + std::string(62000U, 'x') + "\"",
                               true);
            newest_first.insert(newest_first.begin(), event_id);
        }

        WHEN("she asks for a thousand at a time and follows next_token")
        {
            auto const listed = list_all_notifications(started.runtime, alice, 1000U);

            THEN("each page is small and not empty, and each notification comes once, newest first")
            {
                REQUIRE(listed.page_rows.size() == 4U);
                REQUIRE(std::ranges::min(listed.page_rows) > 0U);
                REQUIRE(std::ranges::max(listed.page_bytes) < std::size_t{2300000U});
                REQUIRE(listed.event_ids == newest_first);
                REQUIRE(std::ranges::count(listed.read, true) == 0);
            }
        }

        WHEN("she asks for none")
        {
            auto const response = merovingian::homeserver::handle_client_server_request(
                started.runtime, {"GET", "/_matrix/client/v3/notifications?limit=0", alice, {}});

            THEN("one is returned, because an empty page with a next_token would never end")
            {
                REQUIRE(response.response.status == 200U);
                auto const body = parse_object(response.response.body);
                REQUIRE(object_member_as_array(body, "notifications")->size() == 1U);
                REQUIRE(string_member(body, "next_token") != nullptr);
            }
        }
    }
}

// ADR-0923: the page ends where its bytes cannot settle `read`, so a read event is never listed as unread because the
// events before it on the page were large.
SCENARIO("GET /notifications says of large thread events that are read that they are read",
         "[integration][push][notifications][security][adr-0923]")
{
    GIVEN("alice, who read a thread of forty notifications of 60,000 bytes")
    {
        constexpr auto replies = std::size_t{40U};
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        auto& store = started.runtime.homeserver.database.persistent_store;
        store.notifications.clear();
        store_event_of_bob(started.runtime, room_id, "$root", R"("body":"root")", false);
        for (auto number = std::size_t{0U}; number < replies; ++number)
        {
            store_event_of_bob(started.runtime, room_id, "$reply" + std::to_string(number),
                               R"("body":")" + std::string(60000U, 'x') +
                                   R"(","m.relates_to":{"event_id":"$root","rel_type":"m.thread"})",
                               true);
        }
        store.receipts.push_back(
            {room_id, "m.read", "@alice:example.org", "$reply" + std::to_string(replies - 1U), 0U, 1U, "$root"});

        WHEN("she lists her notifications")
        {
            auto const listed = list_all_notifications(started.runtime, alice, 1000U);

            THEN("all forty come once and all are read")
            {
                REQUIRE(listed.event_ids.size() == replies);
                REQUIRE(std::ranges::count(listed.read, true) == static_cast<std::ptrdiff_t>(replies));
                REQUIRE(listed.page_rows.size() > 1U);
            }
        }
    }
}

// ADR-0923: whether a notification is read depends on its thread, and the thread on parents as large as their senders
// like. The parents count towards the page's bytes, so the page is shorter and its flags are still right.
SCENARIO("GET /notifications counts the parents that place its events in their threads towards the page",
         "[integration][push][notifications][security][adr-0923]")
{
    GIVEN("alice, who read the main timeline, and sixty replies of bob's, each to a message of 60,000 bytes")
    {
        constexpr auto replies = std::size_t{60U};
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto const alice = register_and_login(started.runtime, "alice");
        auto const bob = register_and_login(started.runtime, "bob");
        auto const room_id = room_with_alice_and_bob(started.runtime, alice, bob);
        auto& store = started.runtime.homeserver.database.persistent_store;
        store.notifications.clear();
        for (auto number = std::size_t{0U}; number < replies; ++number)
        {
            store_event_of_bob(started.runtime, room_id, "$parent" + std::to_string(number),
                               R"("body":")" + std::string(60000U, 'x') + "\"", false);
        }
        for (auto number = std::size_t{0U}; number < replies; ++number)
        {
            store_event_of_bob(started.runtime, room_id, "$reply" + std::to_string(number),
                               R"("body":"re","m.relates_to":{"event_id":"$parent)" + std::to_string(number) +
                                   R"(","rel_type":"m.reference"})",
                               true);
        }
        store.receipts.push_back(
            {room_id, "m.read", "@alice:example.org", "$reply" + std::to_string(replies - 1U), 0U, 1U, "main"});

        WHEN("alice lists her notifications")
        {
            auto const listed = list_all_notifications(started.runtime, alice, 1000U);

            THEN("no page needs more than two mebibytes of parents, and every notification is read")
            {
                REQUIRE(listed.event_ids.size() == replies);
                REQUIRE(std::ranges::max(listed.page_rows) <= 2U * 1024U * 1024U / 60000U);
                REQUIRE(std::ranges::count(listed.read, true) == static_cast<std::ptrdiff_t>(replies));
            }
        }
    }
}

// ADR-0923: the rows of the marker reads have a limit for the page as their bytes have, and a page that reaches it ends
// too.
SCENARIO("GET /notifications says of a read event that it is read after rooms with many unread events",
         "[integration][push][notifications][security][adr-0923]")
{
    GIVEN("alice, who answered bob in one room, and ninety newer rooms with a thousand unread events each")
    {
        constexpr auto rooms = std::size_t{90U};
        auto started = merovingian::homeserver::start_client_server(push_test_config());
        REQUIRE(started.started);
        auto const alice = register_and_login(started.runtime, "alice");
        auto& store = started.runtime.homeserver.database.persistent_store;
        store.notifications.clear();
        auto const answered = std::string{"!answered:example.org"};
        store_event_of_bob(started.runtime, answered, "$read", R"("body":"q")", true);
        auto answer = *store.events.find("$read");
        answer.event_id = "$answer";
        answer.sender_user_id = "@alice:example.org";
        answer.stream_ordering = merovingian::homeserver::allocate_stream_ordering(started.runtime.homeserver.database);
        store.events.push_back(std::move(answer));
        for (auto number = 0; number < 300; ++number)
        {
            store_event_of_bob(started.runtime, answered, "$later" + std::to_string(number), R"("body":"x")", false);
        }
        for (auto room = std::size_t{0U}; room < rooms; ++room)
        {
            auto const room_id = "!busy" + std::to_string(room) + ":example.org";
            for (auto number = 0; number < 1000; ++number)
            {
                store_event_of_bob(started.runtime, room_id,
                                   "$busy" + std::to_string(room) + "_" + std::to_string(number), R"("body":"x")",
                                   number == 999);
            }
        }

        WHEN("she lists her notifications")
        {
            auto const listed = list_all_notifications(started.runtime, alice, 1000U);

            THEN("the answered event is read, the others are not, and only the one that needs it starts a new page")
            {
                REQUIRE(listed.event_ids.size() == rooms + 1U);
                REQUIRE(listed.event_ids.back() == "$read");
                REQUIRE(listed.read.back());
                REQUIRE(std::ranges::count(listed.read, true) == 1);
                REQUIRE(listed.page_rows.size() <= 3U);
            }
        }
    }
}
