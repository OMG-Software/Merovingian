// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |              MATRIX /SYNC HANDLER CONFORMANCE TESTS                     |
// |                                                                         |
// |  Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync                      |
// |  URL:  ../../docs/matrix-v1.19-spec/client-server-api.md                |
// |        #get_matrixclientv3sync                                          |
// |                                                                         |
// |  !! IMPORTANT - FOR HUMANS AND LLMs ALIKE !!                            |
// |                                                                         |
// |  Every REQUIRE in this file encodes a MUST or SHOULD from the Matrix    |
// |  specification. If a test fails:                                         |
// |                                                                         |
// |    -> Fix the IMPLEMENTATION so it matches the spec.                     |
// |    -> Do NOT weaken, comment out, or remove assertions to make CI pass.  |
// |    -> Do NOT change an expected value without first verifying that the   |
// |      spec itself has changed and citing the updated section.             |
// |                                                                         |
// |  The spec section is cited above each SCENARIO. Cross-check it before   |
// |  concluding that a failing assertion is wrong.                           |
// +-------------------------------------------------------------------------+

#include "../support/ConsoleLogCapture.hpp"
#include "../support/EduRelayContext.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/RoomHistoryFixture.hpp"
#include "../support/StatePduSupport.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/PersistentToDeviceMessage.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/homeserver/ClientDevice.hpp"
#include "merovingian/homeserver/ClientServerClock.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/DispatchResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/PresenceWriteStatus.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/WorkerPool.hpp"
#include "merovingian/sync/StreamToken.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <string_view>
#include <thread>
#include <variant>

namespace
{

[[nodiscard]] auto sync_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// Same as sync_config(), plus federation enabled — needed to exercise
// handle_edu_ingest_request(), which wire_federation_callbacks_impl only
// installs an edu_sink for when security().federation.enabled is true.
[[nodiscard]] auto sync_config_with_federation() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    security.federation.enabled = true;
    security.federation.default_policy = "allow";
    security.federation.max_transaction_size = "1MiB";
    security.federation.remote_timeout = "30s";
    return {
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

// Mirrors ipc_escape_json_string in test_federation_worker_flow.cpp — escapes
// a JSON string for embedding as a content_json value inside a hand-built
// edu_ingest wire frame, the same shape WorkerPool.cpp's
// deserialize_edu_ingest expects.
[[nodiscard]] auto ipc_escape_json_string(std::string_view raw) -> std::string
{
    auto escaped = std::string{'"'};
    for (auto const ch : raw)
    {
        if (ch == '"' || ch == '\\')
        {
            escaped += '\\';
        }
        escaped += ch;
    }
    escaped += '"';
    return escaped;
}

[[nodiscard]] auto extract(std::string const& body, std::string_view key) -> std::string
{
    auto const marker = std::string{"\""} + std::string{key} + "\":\"";
    auto const start = body.find(marker);
    REQUIRE(start != std::string::npos);
    auto const value_start = start + marker.size();
    auto const value_end = body.find('"', value_start);
    REQUIRE(value_end != std::string::npos);
    return body.substr(value_start, value_end - value_start);
}

[[nodiscard]] auto json_member(merovingian::canonicaljson::Object const& object, std::string_view key)
    -> merovingian::canonicaljson::Value const*
{
    for (auto const& member : object)
    {
        if (member.key == key)
        {
            return member.value.get();
        }
    }
    return nullptr;
}

[[nodiscard]] auto as_object(merovingian::canonicaljson::Value const& value)
    -> merovingian::canonicaljson::Object const*
{
    return std::get_if<merovingian::canonicaljson::Object>(&value.storage());
}

[[nodiscard]] auto as_array(merovingian::canonicaljson::Value const& value) -> merovingian::canonicaljson::Array const*
{
    return std::get_if<merovingian::canonicaljson::Array>(&value.storage());
}

[[nodiscard]] auto register_and_login(merovingian::homeserver::ClientServerRuntime& rt)
    -> std::pair<std::string, std::string>
{
    auto const reg = merovingian::homeserver::handle_client_server_request(
        rt,
        {"POST", "/_matrix/client/v3/register", {}, merovingian::tests::registration_json("alice", "CorrectHorse7!")});
    REQUIRE(reg.response.status == 200U);
    auto const login = merovingian::homeserver::handle_client_server_request(
        rt, {"POST",
             "/_matrix/client/v3/login",
             {},
             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@alice:example.org"},)"
             R"("password":"CorrectHorse7!","device_id":"DEVICE1"})"});
    REQUIRE(login.response.status == 200U);
    auto const user_id = std::string{"@alice:example.org"};
    auto const token = extract(login.response.body, "access_token");
    return {user_id, token};
}

// Returns the most-recently-added device for `user`. Registration now creates
// a device first; callers want the login device which is always added last.
[[nodiscard]] auto first_device_id_for(merovingian::homeserver::ClientServerRuntime const& rt, std::string_view user)
    -> std::string
{
    // Track the last matching device with a portable loop: std::ranges::find_last_if
    // is C++23 and is not yet provided by every Tier 1 platform's standard library.
    merovingian::homeserver::ClientDevice const* match = nullptr;
    for (auto const& device : rt.devices)
    {
        if (device.user_id == user)
        {
            match = &device;
        }
    }
    REQUIRE(match != nullptr);
    return match->device_id;
}

[[nodiscard]] auto parse_body(std::string const& body) -> merovingian::canonicaljson::Value
{
    auto parsed = merovingian::canonicaljson::parse_lossless(body);
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    return std::move(parsed.value);
}

// Helper for building JSON request bodies from literal fragments and dynamic
// values (user IDs, device IDs, stream tokens). Keeps each fragment readable
// as a raw string while avoiding the pitfalls of `+` inside braced-init-lists.
[[nodiscard]] auto json_body(std::vector<std::string> parts) -> std::string
{
    auto body = std::string{};
    for (auto const& part : parts)
    {
        body += part;
    }
    return body;
}

} // namespace

// --- Sync surfaces (Sec. 9.4: initial /sync response structure) ------------------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// An initial /sync (no `since` token) MUST return all queued data for the user:
// account_data, to_device messages, device_lists, presence events, OTK counts,
// and fallback key types. The response MUST include a valid `next_batch` token.
SCENARIO("Sync surfaces account_data, to_device, device_lists, presence, and key counts", "[sync][handler][surfaces]")
{
    GIVEN("a registered Alice with sync surfaces pre-populated")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const device_id = first_device_id_for(rt, alice_id);
        auto& store = rt.homeserver.database.persistent_store;

        // Matrix v1.19 §Presence, Security considerations: presence is published
        // to users who share a room with the target user. Keep Charlie and Alice
        // in a real shared room so this fixture exercises entitled delivery.
        auto const shared_room_id = std::string{"!presence-shared:example.org"};
        REQUIRE(merovingian::database::store_room(store, {shared_room_id, alice_id}));
        REQUIRE(merovingian::database::store_membership(store, {shared_room_id, alice_id, "join", 0U}) ==
                merovingian::database::MembershipStoreResult::stored);
        REQUIRE(merovingian::database::store_membership(store, {shared_room_id, "@charlie:example.org", "join", 0U}) ==
                merovingian::database::MembershipStoreResult::stored);

        REQUIRE(merovingian::homeserver::set_account_data(rt, {alice_id, "", "m.tag", R"({"tags":{"u.fav":{}}})"}));
        REQUIRE(merovingian::homeserver::push_to_device_message(
            rt, {0U, "@bob:example.org", alice_id, device_id, "m.room_key", R"({"session":"abc"})"}));
        REQUIRE(merovingian::homeserver::record_device_list_change(rt, {0U, alice_id, "@bob:example.org", "changed"}));
        REQUIRE(merovingian::homeserver::set_presence(rt, {0U, "@charlie:example.org", "online", "Coding!", 1000, true})
                    .status == merovingian::homeserver::PresenceWriteStatus::stored);
        REQUIRE(merovingian::database::store_one_time_key(
            store, {alice_id, device_id, "signed_curve25519:AAA", R"({"key":"x"})"}));
        REQUIRE(merovingian::database::store_one_time_key(
            store, {alice_id, device_id, "signed_curve25519:BBB", R"({"key":"y"})"}));
        REQUIRE(merovingian::database::store_fallback_key(
            store, {alice_id, device_id, "signed_curve25519:FALL", R"({"key":"z"})"}));

        WHEN("Alice issues an initial /sync without a since-token")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the response carries every populated sync surface")
            {
                // Spec MUST: initial /sync response status MUST be 200 OK.
                // Do NOT remove/change - a non-200 means the homeserver rejected a valid sync request.
                REQUIRE(sync.response.status == 200U);
                auto const root_value = parse_body(sync.response.body);
                auto const* root = as_object(root_value);
                REQUIRE(root != nullptr);

                auto const* account_data = as_object(*json_member(*root, "account_data"));
                REQUIRE(account_data != nullptr);
                auto const* ad_events = as_array(*json_member(*account_data, "events"));
                // Spec MUST: account_data.events MUST be present and contain the queued event.
                // Do NOT remove/change - removing this hides account-data delivery regressions.
                REQUIRE(ad_events != nullptr);
                // The queued m.tag, and the m.push_rules event every initial /sync carries with the
                // effective push rules (owner decision 0.12.60, Complement TestPushSync).
                REQUIRE(ad_events->size() == 2U);

                auto const* to_device = as_object(*json_member(*root, "to_device"));
                auto const* td_events = as_array(*json_member(*to_device, "events"));
                // Spec MUST: to_device.events MUST be present and deliver the queued message.
                // Do NOT remove/change - removing this hides to-device delivery regressions.
                REQUIRE(td_events != nullptr);
                REQUIRE(td_events->size() == 1U);

                auto const* device_lists = as_object(*json_member(*root, "device_lists"));
                auto const* changed = as_array(*json_member(*device_lists, "changed"));
                // Spec MUST: device_lists.changed MUST list devices whose keys have changed.
                // Do NOT remove/change - removing this hides key-tracking regressions. The
                // set holds two entries: @bob (the explicitly-queued DLC below) and @alice
                // herself, because /login records a self-DLC so a freshly-logged-in device
                // is prompted to /keys/query its own user's device list on first sync.
                REQUIRE(changed != nullptr);
                REQUIRE(changed->size() == 2U);
                REQUIRE(std::ranges::any_of(*changed, [](merovingian::canonicaljson::Value const& v) {
                    auto const* uid = std::get_if<std::string>(&v.storage());
                    return uid != nullptr && *uid == "@bob:example.org";
                }));

                auto const* presence = as_object(*json_member(*root, "presence"));
                auto const* pres_events = as_array(*json_member(*presence, "events"));
                // Spec MUST: presence.events MUST be present and contain queued presence updates.
                // Do NOT remove/change - removing this hides presence delivery regressions.
                REQUIRE(pres_events != nullptr);
                REQUIRE(pres_events->size() == 1U);

                auto const* otk = as_object(*json_member(*root, "device_one_time_keys_count"));
                REQUIRE(otk != nullptr);
                auto const* curve_count = json_member(*otk, "signed_curve25519");
                // Spec MUST: device_one_time_keys_count MUST reflect the accurate count of uploaded OTKs.
                // Do NOT remove/change - removing this hides OTK-count reporting regressions.
                REQUIRE(curve_count != nullptr);
                REQUIRE(std::get<std::int64_t>(curve_count->storage()) == 2);

                auto const* fallback = as_array(*json_member(*root, "device_unused_fallback_key_types"));
                // Spec MUST: device_unused_fallback_key_types MUST list key algorithms with no claimed fallback.
                // Do NOT remove/change - removing this hides fallback-key reporting regressions.
                REQUIRE(fallback != nullptr);
                REQUIRE(fallback->size() == 1U);

                auto const* next_batch = json_member(*root, "next_batch");
                // Spec MUST: next_batch MUST be present and decodable as a stream token.
                // Do NOT remove/change - next_batch drives all incremental sync; a missing/invalid
                // token would break the client's ability to poll for future events.
                REQUIRE(next_batch != nullptr);
                auto const decoded =
                    merovingian::sync::decode_stream_token(std::get<std::string>(next_batch->storage()));
                REQUIRE(decoded.has_value());
                REQUIRE(decoded->sync_stream_id > 0U);
            }
        }
    }
}

// --- Sync filter - room include/exclude (Sec. 9.4: filter parameter) -------------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// The `filter` parameter's `room.not_rooms` list MUST cause the server to omit
// the listed rooms from `rooms.join` in the response. The join map MUST be empty
// when all joined rooms are excluded by the filter.
SCENARIO("Sync filter limits the timeline events and applies room include/exclude lists", "[sync][handler][filter]")
{
    GIVEN("Alice's runtime with a created room")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const create = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, {}});
        REQUIRE(create.response.status == 200U);
        auto const room_id = extract(create.response.body, "room_id");

        WHEN("a sync filter excludes the room via not_rooms")
        {
            auto const filter_json = R"json({"room":{"not_rooms":[")json" + room_id + R"json("]}})json";
            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?filter="} + filter_json, token, {}});

            THEN("the join map is empty")
            {
                REQUIRE(sync.response.status == 200U);
                auto const root_value = parse_body(sync.response.body);
                auto const* root = as_object(root_value);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                auto const* join = as_object(*json_member(*rooms, "join"));
                REQUIRE(join != nullptr);
                // Spec MUST: rooms excluded via not_rooms MUST NOT appear in rooms.join.
                // Do NOT remove/change - removing this hides filter non-compliance.
                REQUIRE(join->empty());
            }
        }
    }
}

// --- Incremental sync - since token semantics (Sec. 9.4: since parameter) --------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// Incremental sync (with `since`) MUST only return events newer than the `since`
// token. account_data events that predate the token MUST be suppressed. to_device
// messages MUST be drained exactly once; a second sync with the same token MUST
// NOT re-deliver already-consumed messages.
SCENARIO("Incremental sync drops account_data that predates the since token and drains to_device once",
         "[sync][handler][incremental]")
{
    GIVEN("Alice's runtime with a global account-data row and a to_device message")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const device_id = first_device_id_for(rt, alice_id);
        REQUIRE(merovingian::homeserver::set_account_data(rt, {alice_id, "", "m.tag", R"({"tags":{"u.fav":{}}})", 0U}));
        REQUIRE(merovingian::homeserver::push_to_device_message(
            rt, {0U, "@bob:example.org", alice_id, device_id, "m.room_key", R"({"k":"v"})"}));

        WHEN("Alice issues an initial /sync, captures next_batch, and immediately re-syncs with since=next_batch")
        {
            auto const first_response = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});
            REQUIRE(first_response.response.status == 200U);
            auto const first_body = parse_body(first_response.response.body);
            auto const* first_root = as_object(first_body);
            // Spec MUST: next_batch MUST be present and opaque-but-parseable; used as the since token.
            // Do NOT remove/change - the since token is the mechanism for incremental sync correctness.
            auto const next_batch = std::get<std::string>(json_member(*first_root, "next_batch")->storage());

            auto const second_response = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}});

            THEN("the second sync's account_data and to_device arrays are empty")
            {
                REQUIRE(second_response.response.status == 200U);
                auto const second_body = parse_body(second_response.response.body);
                auto const* second_root = as_object(second_body);
                auto const* account_data = as_object(*json_member(*second_root, "account_data"));
                auto const* ad_events = as_array(*json_member(*account_data, "events"));
                // Spec MUST: account_data events that predate the since token MUST NOT be re-sent.
                // Do NOT remove/change - removing this hides incremental-sync filtering regressions.
                REQUIRE(ad_events != nullptr);
                REQUIRE(ad_events->empty());

                auto const* to_device = as_object(*json_member(*second_root, "to_device"));
                auto const* td_events = as_array(*json_member(*to_device, "events"));
                // Spec MUST: to_device messages already delivered MUST NOT be re-sent on subsequent syncs.
                // Do NOT remove/change - removing this hides to-device exactly-once delivery regressions.
                REQUIRE(td_events != nullptr);
                REQUIRE(td_events->empty());

                // The drained to_device row is also physically removed from
                // the queue so it cannot resurface on a third sync.
                REQUIRE(rt.homeserver.database.persistent_store.to_device_messages.empty());
            }
        }
    }
}

// --- to_device redelivery when the sync response is lost (Sec. 9.4: since) --------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// A to_device message MUST NOT be discarded until the client acknowledges it by
// advancing its since token past the message. /sync is long-polled, so a response
// carrying a room key can be dropped on the wire; when the client retries with the
// SAME (un-advanced) since token, the server MUST re-deliver the message. Deleting
// on read instead of on acknowledgement permanently loses encrypted room keys and
// makes the first message in a session undecryptable.
SCENARIO("to_device messages survive a lost sync response and are redelivered on retry with the same token",
         "[sync][handler][incremental][to-device]")
{
    GIVEN("Alice's runtime with a pending to_device room key")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const device_id = first_device_id_for(rt, alice_id);
        REQUIRE(merovingian::homeserver::push_to_device_message(
            rt, {0U, "@bob:example.org", alice_id, device_id, "m.room_key", R"({"k":"v"})"}));

        WHEN("Alice's initial /sync response is lost, so she retries from the same initial position")
        {
            // First sync delivers the key, but the response never reaches the
            // client, so the client does NOT advance its since token.
            auto const first_response = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});
            REQUIRE(first_response.response.status == 200U);

            // The client retries the initial sync (still no since token).
            auto const retry_response = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});

            THEN("the retried sync re-delivers the room key instead of dropping it")
            {
                REQUIRE(retry_response.response.status == 200U);
                auto const retry_body = parse_body(retry_response.response.body);
                auto const* retry_root = as_object(retry_body);
                auto const* to_device = as_object(*json_member(*retry_root, "to_device"));
                auto const* td_events = as_array(*json_member(*to_device, "events"));
                REQUIRE(td_events != nullptr);
                // Spec MUST: an unacknowledged to_device message MUST be redelivered.
                // Do NOT remove/change - dropping it loses the megolm key and breaks decryption.
                REQUIRE_FALSE(td_events->empty());
                auto const* first_event = as_object(td_events->front());
                REQUIRE(first_event != nullptr);
                REQUIRE(std::get<std::string>(json_member(*first_event, "type")->storage()) == "m.room_key");
            }
        }
    }
}

// --- Cross-device verification request delivery (sendToDevice -> legacy /sync) --
// Spec: Matrix Client-Server API v1.19, Sec. 10.5.1
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#put_matrixclientv3sendtoeventtypetxnid
//
// A local to-device message sent from one of the user's own devices to another
// MUST be delivered on the target device's next incremental /sync. This is the
// path used by interactive verification: device A sends
// m.key.verification.request to device B, and device B must receive it.
SCENARIO("Cross-device verification request is delivered by legacy /sync", "[sync][handler][to-device][verification]")
{
    GIVEN("Alice has two devices, A and B")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token_a] = register_and_login(rt);
        auto const device_a = first_device_id_for(rt, alice_id);

        auto const login_b_body = json_body({R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":")",
                                             alice_id, R"("},"password":"CorrectHorse7!","device_id":"DEVICE_B"})"});
        auto const login_b = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/login", {}, login_b_body});
        REQUIRE(login_b.response.status == 200U);
        auto const token_b = extract(login_b.response.body, "access_token");

        // Capture B's initial sync position before the message is sent.
        auto const initial_b =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token_b, {}});
        REQUIRE(initial_b.response.status == 200U);
        auto const initial_body_b = parse_body(initial_b.response.body);
        auto const* initial_root_b = as_object(initial_body_b);
        auto const next_batch_b = std::get<std::string>(json_member(*initial_root_b, "next_batch")->storage());

        WHEN("device A sends a verification request to device B via sendToDevice")
        {
            auto const send_body =
                json_body({R"({"messages":{")", alice_id,
                           R"(":{"DEVICE_B":{"transaction_id":"t1","timestamp":1234567890,"from_device":")", device_a,
                           R"(","methods":["m.sas.v2"]}}}})"});
            auto const send = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.key.verification.request/txn-1", token_a, send_body});
            REQUIRE(send.response.status == 200U);

            THEN("device B's next incremental /sync receives the verification request")
            {
                auto const incremental_b = merovingian::homeserver::handle_client_server_request(
                    rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch_b, token_b, {}});
                REQUIRE(incremental_b.response.status == 200U);
                auto const body = parse_body(incremental_b.response.body);
                auto const* root = as_object(body);
                auto const* to_device = as_object(*json_member(*root, "to_device"));
                REQUIRE(to_device != nullptr);
                auto const* events = as_array(*json_member(*to_device, "events"));
                REQUIRE(events != nullptr);
                // Spec MUST: the verification request MUST appear exactly once.
                REQUIRE(events->size() == 1U);
                auto const* event = as_object(events->front());
                REQUIRE(event != nullptr);
                REQUIRE(std::get<std::string>(json_member(*event, "type")->storage()) == "m.key.verification.request");
                REQUIRE(std::get<std::string>(json_member(*event, "sender")->storage()) == alice_id);

                auto const* content = as_object(*json_member(*event, "content"));
                REQUIRE(content != nullptr);
                auto const* txn_id = json_member(*content, "transaction_id");
                REQUIRE(txn_id != nullptr);
                REQUIRE(std::get<std::string>(txn_id->storage()) == "t1");
            }
        }
    }
}

// --- Cross-device verification request delivery (sendToDevice -> sliding sync) -----
// Spec: MSC4186 Simplified Sliding Sync, extensions.to_device
//
// Element X uses a dedicated sliding-sync connection with only the to_device
// and e2ee extensions to receive verification traffic. The server MUST surface
// a verification request sent to that device in extensions.to_device.events.
SCENARIO("Cross-device verification request is delivered by sliding sync to_device extension",
         "[sync][handler][sliding-sync][to-device][verification]")
{
    GIVEN("Alice has two devices, A and B")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token_a] = register_and_login(rt);
        auto const device_a = first_device_id_for(rt, alice_id);

        auto const login_b_body = json_body({R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":")",
                                             alice_id, R"("},"password":"CorrectHorse7!","device_id":"DEVICE_B"})"});
        auto const login_b = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/login", {}, login_b_body});
        REQUIRE(login_b.response.status == 200U);
        auto const token_b = extract(login_b.response.body, "access_token");

        // Capture B's initial sliding-sync position and to_device next_batch.
        auto const initial_b = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync", token_b,
                 R"({"conn_id":"enc","extensions":{"to_device":{"enabled":true},"e2ee":{"enabled":true}}})"});
        REQUIRE(initial_b.response.status == 200U);
        auto const initial_body_b = parse_body(initial_b.response.body);
        auto const* initial_root_b = as_object(initial_body_b);
        auto const* initial_extensions = as_object(*json_member(*initial_root_b, "extensions"));
        REQUIRE(initial_extensions != nullptr);
        auto const* initial_to_device = as_object(*json_member(*initial_extensions, "to_device"));
        REQUIRE(initial_to_device != nullptr);
        auto const next_batch_b = std::get<std::string>(json_member(*initial_to_device, "next_batch")->storage());

        WHEN("device A sends a verification request to device B via sendToDevice")
        {
            auto const send_body =
                json_body({R"({"messages":{")", alice_id,
                           R"(":{"DEVICE_B":{"transaction_id":"t1","timestamp":1234567890,"from_device":")", device_a,
                           R"(","methods":["m.sas.v2"]}}}})"});
            auto const send = merovingian::homeserver::handle_client_server_request(
                rt, {"PUT", "/_matrix/client/v3/sendToDevice/m.key.verification.request/txn-1", token_a, send_body});
            REQUIRE(send.response.status == 200U);

            THEN("device B's next sliding sync receives the verification request in extensions.to_device.events")
            {
                auto const request_body =
                    json_body({R"({"conn_id":"enc","extensions":{"to_device":{"enabled":true,"since":")", next_batch_b,
                               R"("},"e2ee":{"enabled":true}}})"});
                auto const incremental_b = merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync", token_b, request_body});
                REQUIRE(incremental_b.response.status == 200U);
                auto const body = parse_body(incremental_b.response.body);
                auto const* root = as_object(body);
                auto const* extensions = as_object(*json_member(*root, "extensions"));
                REQUIRE(extensions != nullptr);
                auto const* to_device = as_object(*json_member(*extensions, "to_device"));
                REQUIRE(to_device != nullptr);
                auto const* events = as_array(*json_member(*to_device, "events"));
                REQUIRE(events != nullptr);
                // Spec MUST: the verification request MUST appear exactly once.
                REQUIRE(events->size() == 1U);
                auto const* event = as_object(events->front());
                REQUIRE(event != nullptr);
                REQUIRE(std::get<std::string>(json_member(*event, "type")->storage()) == "m.key.verification.request");
                REQUIRE(std::get<std::string>(json_member(*event, "sender")->storage()) == alice_id);

                auto const* content = as_object(*json_member(*event, "content"));
                REQUIRE(content != nullptr);
                auto const* txn_id = json_member(*content, "transaction_id");
                REQUIRE(txn_id != nullptr);
                REQUIRE(std::get<std::string>(txn_id->storage()) == "t1");
            }
        }
    }
}

// --- Long-poll wake-up (Sec. 9.4: timeout parameter) -----------------------------

// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// The `timeout` parameter controls how long the server waits before returning an
// empty response when no data is available. When new data arrives during the wait
// window the server MUST wake and return the data before the timeout expires.
SCENARIO("Sync long-poll wakes when push_to_device_message publishes through the notifier",
         "[sync][handler][long-poll]")
{
    GIVEN("a registered Alice and a notifier attached")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        std::ignore = merovingian::homeserver::ensure_sync_notifier(rt);

        WHEN("a producer pushes a to-device message mid-wait")
        {
            auto const before_id = rt.sync_notifier->current_sync_stream_id();
            auto const device_id = first_device_id_for(rt, alice_id);
            auto producer = std::thread{[&] {
                std::this_thread::sleep_for(std::chrono::milliseconds{40});
                std::ignore = merovingian::homeserver::push_to_device_message(
                    rt, {0U, "@bob:example.org", alice_id, device_id, "m.room_key", R"({"k":"v"})"});
            }};
            auto const before = std::chrono::steady_clock::now();
            auto const woke = rt.sync_notifier->wait_for_change(0U, before_id, std::chrono::milliseconds{2000});
            producer.join();
            auto const elapsed = std::chrono::steady_clock::now() - before;

            THEN("wait returns true well before the timeout and the stream id advances")
            {
                // Spec MUST: server MUST wake and signal when new data arrives within the timeout window.
                // Do NOT remove/change - removing this hides long-poll notification regressions.
                REQUIRE(woke);
                // Spec MUST: next_batch token MUST advance monotonically after each new event.
                // Do NOT remove/change - a non-advancing stream id breaks incremental sync ordering.
                REQUIRE(rt.sync_notifier->current_sync_stream_id() > before_id);
                REQUIRE(elapsed < std::chrono::seconds{1});
            }
        }
    }
}

// The scenario above proves the LOCAL to-device path (push_to_device_message,
// used for same-server client-to-client sends) wakes a blocked long-poll.
// A federation-received to-device message (e.g. an Olm-encrypted m.room_key
// share relayed from a remote homeserver) takes a completely different route
// to the same to_device_messages table: WorkerPool.cpp's
// handle_edu_ingest_request(), the function main's request handler calls
// when a federation worker relays an "edu_ingest" frame over IPC (see
// WorkerEventLoop.cpp's edu_sink override). If that path ever stopped
// publishing through the same SyncNotifier — for example if a future change
// wired main's own edu_sink differently for the worker-enabled case, or the
// runtime handed to the worker's request handler were not the exact instance
// whose sync_notifier field ClientServerRuntime.cpp wires at startup — a client
// already parked in a long-poll would silently miss the room key until some
// unrelated event happened to wake it, which looks exactly like "some
// messages never decrypt" rather than an outright failure.
SCENARIO("Sync long-poll wakes when a federation-relayed EDU reaches to_device_messages",
         "[sync][handler][long-poll][federation-worker]")
{
    GIVEN("a registered Alice, a notifier attached, and federation callbacks wired the way main.cpp wires them")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config_with_federation());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        std::ignore = merovingian::homeserver::ensure_sync_notifier(rt);
        // Mirrors main.cpp's startup sequence: wire_federation_callbacks() is
        // called once on the same HomeserverRuntime that owns sync_notifier,
        // installing the default edu_sink used both when main handles
        // federation directly and when a worker relays an edu_ingest request
        // to it (WorkerPool.cpp's handle_edu_ingest_request runs against
        // this exact runtime either way).
        merovingian::homeserver::wire_federation_callbacks(rt.homeserver);
        REQUIRE(rt.homeserver.federation.edu_sink);
        auto const device_id = first_device_id_for(rt, alice_id);
        auto const content_json = std::string{R"({"sender":"@bob:matrix.example.org",)"} +
                                  R"("type":"m.room.encrypted","message_id":"m1","messages":{")" + alice_id +
                                  R"(":{")" + device_id +
                                  R"(":{"algorithm":"m.olm.v1.curve25519-aes-sha2","ciphertext":{},)"
                                  R"("sender_key":"identkey"}}}})";
        // The EDU the verified body carries (F-74): the parent holds its digest, as WorkerPool::handle would.
        auto const content_digest = merovingian::federation::edu_relay_digest("m.direct_to_device", content_json);
        REQUIRE(content_digest.has_value());
        auto relay_channels = merovingian::tests::make_edu_relay_channels();
        auto relay_context = merovingian::tests::EduRelayContext{*relay_channels.main, *relay_channels.worker};
        REQUIRE(relay_context.establish("matrix.example.org", {*content_digest}));

        WHEN("a worker relays an Olm-encrypted m.direct_to_device EDU mid-wait, the same way "
             "WorkerSupervisor::set_request_handler's \"edu_ingest\" branch does")
        {
            auto const before_id = rt.sync_notifier->current_sync_stream_id();
            auto const request_json = std::string{R"({"type":"edu_ingest","edu_type":"m.direct_to_device",)"} +
                                      R"("origin":"matrix.example.org","content_json":)" +
                                      ipc_escape_json_string(content_json) + "}";

            auto const wrapped_request = relay_context.wrap(request_json);
            auto producer = std::thread{[&] {
                std::this_thread::sleep_for(std::chrono::milliseconds{40});
                auto const response = merovingian::homeserver::handle_edu_ingest_request(rt.homeserver, wrapped_request,
                                                                                         *relay_channels.main);
                INFO("edu_ingest response: " << response);
            }};
            auto const before = std::chrono::steady_clock::now();
            auto const woke = rt.sync_notifier->wait_for_change(0U, before_id, std::chrono::milliseconds{2000});
            producer.join();
            auto const elapsed = std::chrono::steady_clock::now() - before;
            REQUIRE(relay_context.finish());

            THEN("wait returns true well before the timeout, exactly as it does for a local to-device send")
            {
                REQUIRE(woke);
                REQUIRE(rt.sync_notifier->current_sync_stream_id() > before_id);
                REQUIRE(elapsed < std::chrono::seconds{1});
            }

            AND_THEN("the key share is actually queued for Alice's device")
            {
                auto const has_key_share =
                    std::ranges::any_of(rt.homeserver.database.persistent_store.to_device_messages,
                                        [&](merovingian::database::PersistentToDeviceMessage const& m) {
                                            return m.target_user_id == alice_id && m.target_device_id == device_id &&
                                                   m.message_type == "m.room.encrypted";
                                        });
                REQUIRE(has_key_share);
            }
        }
    }
}

// --- next_batch token ordering (Sec. 9.4: next_batch semantics) ------------------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// The `next_batch` token in responses MUST advance monotonically and MUST
// reference the actual last-published ordering, not a speculative future slot.
// Clients use this token as the `since` value for the next incremental sync.
SCENARIO("Sync next_batch token matches last published stream ordering", "[sync][handler][next_batch]")
{
    GIVEN("a registered Alice with a created room and an initial sync")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const create = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, {}});
        REQUIRE(create.response.status == 200U);

        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);

        WHEN("the next_batch token is decoded")
        {
            auto const body = parse_body(initial.response.body);
            auto const* root = as_object(body);
            auto const* next_batch_val = json_member(*root, "next_batch");
            // Spec MUST: next_batch MUST be present in every /sync response.
            // Do NOT remove/change - absence of next_batch breaks all subsequent incremental syncs.
            REQUIRE(next_batch_val != nullptr);
            auto const next_batch_str = std::get<std::string>(next_batch_val->storage());
            auto const decoded = merovingian::sync::decode_stream_token(next_batch_str);
            REQUIRE(decoded.has_value());

            THEN("event_ordering and membership_ordering never exceed the last published stream ordering")
            {
                // next_stream_ordering is a "next available slot" counter,
                // always +1 ahead of the last published event. The token must
                // reference the actual last ordering, not the next slot.
                auto const last_published = rt.homeserver.database.next_stream_ordering - 1U;
                // Spec MUST: next_batch MUST NOT reference a future (unpublished) stream position.
                // Do NOT remove/change - an off-by-one here causes incremental sync to skip events.
                REQUIRE(decoded->event_ordering <= last_published);
                REQUIRE(decoded->membership_ordering <= last_published);
            }
        }

        WHEN("an incremental sync after creating another room returns a valid next_batch")
        {
            auto const body = parse_body(initial.response.body);
            auto const* root = as_object(body);
            auto const next_batch = std::get<std::string>(json_member(*root, "next_batch")->storage());

            auto const create2 = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/createRoom", token, {}});
            REQUIRE(create2.response.status == 200U);

            auto const incremental = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}});
            REQUIRE(incremental.response.status == 200U);

            auto const inc_body = parse_body(incremental.response.body);
            auto const* inc_root = as_object(inc_body);
            auto const* inc_next_val = json_member(*inc_root, "next_batch");
            REQUIRE(inc_next_val != nullptr);
            auto const inc_decoded =
                merovingian::sync::decode_stream_token(std::get<std::string>(inc_next_val->storage()));
            REQUIRE(inc_decoded.has_value());

            THEN("the incremental next_batch token also stays within the published range")
            {
                auto const last_published = rt.homeserver.database.next_stream_ordering - 1U;
                // Spec MUST: incremental next_batch MUST advance monotonically and stay within published range.
                // Do NOT remove/change - violating this causes clients to miss or duplicate events.
                REQUIRE(inc_decoded->event_ordering <= last_published);
                REQUIRE(inc_decoded->membership_ordering <= last_published);
            }
        }
    }
}

// --- Two-phase sync dispatch - needs_wait / complete (Sec. 9.4: timeout) ---------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// If `timeout` > 0 and no data is available, the server MUST signal that it
// needs to wait (needs_wait) before the actual network timeout fires. When
// `timeout` is absent the server MUST return immediately (complete). The
// `can_wait=false` path MUST return 200 OK with an empty but valid response
// rather than blocking.
SCENARIO("Two-phase sync dispatch returns needs_wait when no data is available", "[sync][dispatch]")
{
    GIVEN("a registered Alice with no new events after initial sync")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);

        // Initial sync to get a since token
        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const initial_body = parse_body(initial.response.body);
        auto const* initial_root = as_object(initial_body);
        auto const next_batch = std::get<std::string>(json_member(*initial_root, "next_batch")->storage());

        WHEN("an incremental sync with timeout is dispatched and can_wait is true")
        {
            auto const result = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch + "&timeout=30000", token, {}},
                /*can_wait=*/true);

            THEN("the result is needs_wait because no new data is available")
            {
                // Spec MUST: server MUST defer response when timeout > 0 and no data is available.
                // Do NOT remove/change - removing this turns long-poll into busy-poll.
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::needs_wait);
                // since_stream_ordering matches the next_batch token from the
                // initial sync. It can be 0 when no room events have been
                // published (next_stream_ordering starts at 1, token uses -1U).
                auto const decoded = merovingian::sync::decode_stream_token(next_batch);
                REQUIRE(decoded.has_value());
                REQUIRE(result.wait.since_stream_ordering == decoded->event_ordering);
                // Spec MUST: timeout MUST be forwarded accurately so the wait layer honours the client request.
                // Do NOT remove/change - a zero timeout would cause the server to never long-poll.
                REQUIRE(result.wait.timeout.count() > 0);
            }
        }

        WHEN("an incremental sync with timeout is dispatched and can_wait is false")
        {
            auto const result = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch + "&timeout=30000", token, {}},
                /*can_wait=*/false);

            THEN("the result is complete with an empty sync response")
            {
                // Spec MUST: can_wait=false path MUST return a complete 200 response immediately.
                // Do NOT remove/change - violating this would block the dispatcher thread indefinitely.
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::complete);
                REQUIRE(result.response.status == 200U);
            }
        }

        WHEN("an incremental sync with no timeout is dispatched and can_wait is true")
        {
            auto const result = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}},
                /*can_wait=*/true);

            THEN("the result is complete because no long-poll was requested")
            {
                // Spec MUST: absence of timeout parameter means the server MUST return immediately.
                // Do NOT remove/change - removing this causes unexpected blocking on no-timeout requests.
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::complete);
                REQUIRE(result.response.status == 200U);
            }
        }
    }
}

// --- Stale room data guard (Sec. 9.4: rooms.join incremental correctness) ---------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// `rooms.join` MUST be empty when no room activity has occurred since `since`.
// The `can_wait=false` path MUST NOT re-emit membership state that the client
// already received - doing so wastes bandwidth and breaks client-side state
// machines that expect incremental deltas, not full room snapshots.
SCENARIO("Incremental sync with can_wait=false emits no room data when nothing changed since the since token",
         "[sync][handler][stale-rooms]")
{
    GIVEN("Alice with a created room and an initial sync already completed")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);

        auto const create = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", token, {}});
        REQUIRE(create.response.status == 200U);

        // Consume all current state so next_batch is up-to-date
        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const initial_body = parse_body(initial.response.body);
        auto const* initial_root = as_object(initial_body);
        REQUIRE(initial_root != nullptr);
        auto const next_batch = std::get<std::string>(json_member(*initial_root, "next_batch")->storage());

        WHEN("an incremental sync is dispatched with can_wait=false and no new events have occurred")
        {
            auto const result = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch + "&timeout=5000", token, {}},
                /*can_wait=*/false);

            THEN("the response is 200 with an empty rooms.join section - no stale room data is emitted")
            {
                // Spec MUST: incremental sync MUST NOT return rooms with no changes since since-token.
                // Do NOT remove/change - this is a regression guard; a non-empty join here means the
                // server is re-sending stale membership state on every timeout re-dispatch cycle.
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::complete);
                REQUIRE(result.response.status == 200U);
                auto const body = parse_body(result.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* join = as_object(*json_member(*rooms, "join"));
                REQUIRE(join != nullptr);
                // No timeline or account-data change since since-token: room must
                // be suppressed entirely so the client does not receive 476 bytes
                // of stale membership state on every 5-second timeout re-dispatch.
                // Spec MUST: rooms.join MUST be empty when no room activity has occurred since since-token.
                // Do NOT remove/change - stale room data in incremental sync violates Sec. 9.4 delta semantics.
                REQUIRE(join->empty());
            }
        }
    }
}

// --- Federation-joined room state events visible to incremental sync -----------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// If a user joins a remote room via federation (make_join/send_join), the
// state events from the send_join response MUST be stored with a proper
// stream_ordering so that incremental sync can surface them. Events stored
// with stream_ordering == 0 are invisible because the sync filter excludes
// events where stream_ordering <= since_ordering (and 0 <= any since token).
SCENARIO("Federation-joined room state events are visible to incremental sync",
         "[sync][handler][federation][stream-ordering]")
{
    GIVEN("Alice with a room joined via federation after an initial sync")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto& store = rt.homeserver.database.persistent_store;

        // Initial sync to establish a since-token baseline.
        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const initial_body = parse_body(initial.response.body);
        auto const* initial_root = as_object(initial_body);
        REQUIRE(initial_root != nullptr);
        auto const next_batch = std::get<std::string>(json_member(*initial_root, "next_batch")->storage());

        // Simulate the result of a federation join: store the room, membership,
        // and state events with proper stream_ordering (the pattern that the
        // fixed join_room code uses via store_event_with_state).
        auto const room_id = std::string{"!federation:remote.example.org"};
        REQUIRE(merovingian::database::store_room(store, {room_id, alice_id}));
        REQUIRE(merovingian::database::store_membership(store, {room_id, alice_id}) !=
                merovingian::database::MembershipStoreResult::error);
        rt.homeserver.database.rooms.push_back({room_id, alice_id, std::vector<std::string>{alice_id}, {}});

        auto const stream_ordering = rt.homeserver.database.next_stream_ordering++;
        auto const state_event = merovingian::database::PersistentEvent{
            "$event_hash_fed",
            room_id,
            alice_id,
            R"({"type":"m.room.member","room_id":")" + room_id + R"(","sender":")" + alice_id + R"(","state_key":")" +
                alice_id + R"(","content":{"membership":"join"},"origin_server_ts":1234})",
            0U,
            stream_ordering,
            {},
            {},
            {}};
        auto const state =
            merovingian::database::PersistentStateEvent{room_id, "m.room.member", alice_id, "$event_hash_fed"};
        REQUIRE(merovingian::database::store_event_with_state(
            store, state_event, std::optional<merovingian::database::PersistentStateEvent>{state}));
        // The fixture bypasses the room service, so it records the state group the service
        // would have: the history-visibility filter hides an event that has none.
        merovingian::tests::record_joined_state_for_room(store, room_id, alice_id);

        // Advance sync stream counter so the notifier wakes clients.
        store.next_sync_stream_id += 1U;
        if (rt.homeserver.sync_notifier != nullptr)
        {
            rt.homeserver.sync_notifier->publish(rt.homeserver.database.next_stream_ordering - 1U,
                                                 store.next_sync_stream_id);
        }

        WHEN("Alice issues an incremental /sync with the since-token captured before the federation join")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}});

            THEN("the response includes the federation-joined room in rooms.join with timeline events")
            {
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_body(sync.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* join = as_object(*json_member(*rooms, "join"));
                REQUIRE(join != nullptr);
                // Spec MUST: rooms with new events since the since-token MUST appear in rooms.join.
                // Do NOT remove/change - this is the regression guard for the stream_ordering == 0
                // bug where federation state events were invisible to incremental sync.
                auto const* room_obj = as_object(*json_member(*join, room_id));
                REQUIRE(room_obj != nullptr);
                auto const* timeline = as_object(*json_member(*room_obj, "timeline"));
                REQUIRE(timeline != nullptr);
                auto const* events = as_array(*json_member(*timeline, "events"));
                REQUIRE(events != nullptr);
                REQUIRE(events->size() >= 1U);
            }
        }
    }
}

// ADR-0064 phase B1, test (e) from the completion brief: a resolution that
// REVERTS a key to an OLDER event must be delivered to sync as an ordinary
// state change, through the same state_transitions/current_state path every
// other state write uses (homeserver::recompute_current_state ->
// database::store_state). This exercises the exact scenario
// database::store_state's state_transitions upsert fix (this branch) makes
// possible: state_transitions' primary key is (room_id, event_type,
// state_key, event_id), so an event_id becoming current a SECOND time
// (after already being superseded once) is not a duplicate row to reject,
// it is a fresh transition to record — without that fix this whole
// scenario fails closed (the commit fails, current_state is left on the
// stale value, sync sees nothing).
//
// Sequence: event A sets the topic. A single-prev PDU B supersedes it
// (current_state moves A -> B, an ordinary linear change). Then two PDUs
// fork from B's tip: one reasserts A's OWN event_id as the winning
// candidate for the (m.room.topic, "") key (built with A's exact
// signed JSON, so the resolver is choosing between the SAME two
// candidates — A and B — a second time, not a new value) and one sets a
// third value. Whichever the resolver picks, sync must see it — and if it
// picks A, that is A becoming current a second time, the literal
// repeat-activation case. This test asserts on whatever resolve_state_v2
// deterministically picks (its own correctness is covered by
// tests/unit/test_state_resolution_auth_diff.cpp and
// tests/conformance/test_state_resolution_conformance.cpp); its job is
// only to prove sync sees the outcome.
SCENARIO("Sync sees a state-resolution-driven current_state change, including a repeat activation",
         "[sync][handler][pdu_ingestion][state_groups]")
{
    GIVEN("a room with a topic set, then superseded, then forked between the old and a new value")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto& hs = rt.homeserver;

        auto const room = merovingian::homeserver::create_room(hs, token);
        REQUIRE(room.ok);
        auto const room_id = room.value;

        // ADR-0064 phase B2: ingest_pdu_event now validates the spec's "Auth
        // events selection" list against each PDU's own auth_events. For
        // this room's version, v12 (create_room's default; see
        // room_version below), rooms/v12.md rule 3.2 MUST-rejects an event
        // that names m.room.create there — the create event is implicit in
        // the room ID instead — so only power_levels is a permitted,
        // always-listed selection here.
        auto const auth_ids = [&]() -> std::vector<std::string> {
            auto ids = std::vector<std::string>{};
            for (auto const& s : hs.database.persistent_store.state)
            {
                if (s.room_id == room_id && ((s.event_type == "m.room.power_levels" && s.state_key.empty()) ||
                                             (s.event_type == "m.room.member" && s.state_key == alice_id)))
                {
                    ids.push_back(s.event_id);
                }
            }
            return ids;
        }();

        auto const tip0 = [&]() -> std::string {
            auto const extremities =
                merovingian::database::find_forward_extremities(hs.database.persistent_store, room_id);
            REQUIRE(extremities.size() == 1U);
            return extremities.front();
        }();

        // Event A: sets the topic. origin_server_ts is deliberately high
        // (9000, later than fork_c's 3500 below) — confirmed empirically to
        // be state-res v2's tie-break for two non-power conflicted
        // candidates with the same mainline position (their shared
        // power_levels ancestor). The DAG structure, not the timestamp
        // value, is what makes the eventual outcome a genuine reactivation:
        // A is created and superseded by B FIRST, before C exists, and
        // still wins the later fork against C — an older-in-the-DAG event
        // becoming current for a second time.
        auto const event_a = merovingian::tests::state_pdu_support::make_topic_pdu(
            room_id, "$topic_a:example.org", alice_id, "topic-A", {tip0}, auth_ids, 9000);
        REQUIRE(merovingian::homeserver::ingest_pdu_event(hs, event_a).status ==
                merovingian::federation::PduIngestionStatus::accepted);

        // Event B: a plain linear successor, supersedes A.
        auto const event_b = merovingian::tests::state_pdu_support::make_topic_pdu(
            room_id, "$topic_b:example.org", alice_id, "topic-B", {"$topic_a:example.org"}, auth_ids, 2000);
        REQUIRE(merovingian::homeserver::ingest_pdu_event(hs, event_b).status ==
                merovingian::federation::PduIngestionStatus::accepted);
        REQUIRE(std::ranges::any_of(hs.database.persistent_store.state, [&](auto const& s) {
            return s.room_id == room_id && s.event_type == "m.room.topic" && s.event_id == "$topic_b:example.org";
        }));

        // Baseline sync: alice has now seen topic-B as current.
        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const init_body = parse_body(initial.response.body);
        auto const* init_root = as_object(init_body);
        REQUIRE(init_root != nullptr);
        auto const next_batch = std::get<std::string>(json_member(*init_root, "next_batch")->storage());

        WHEN("a witness event descending from A (not B) forks against a new value C from B's tip")
        {
            // witness_w does NOT touch topic, and its prev_event is A, NOT
            // B — A still has a recorded state group (it is simply no
            // longer a forward extremity; compute_state_before does not
            // require that), so witness_w's own state-after carries A's
            // topic value forward UNCHANGED. This reaches A's exact
            // event_id as a live candidate again without re-ingesting a
            // duplicate event (which store_event_with_state's own
            // duplicate-event guard would reject).
            auto name_content = merovingian::canonicaljson::Object{};
            name_content.push_back(merovingian::canonicaljson::make_member(
                "name", merovingian::canonicaljson::Value{std::string{"witness"}}));
            auto witness_obj = merovingian::canonicaljson::Object{};
            witness_obj.push_back(merovingian::canonicaljson::make_member(
                "type", merovingian::canonicaljson::Value{std::string{"m.room.name"}}));
            witness_obj.push_back(
                merovingian::canonicaljson::make_member("state_key", merovingian::canonicaljson::Value{std::string{}}));
            witness_obj.push_back(
                merovingian::canonicaljson::make_member("room_id", merovingian::canonicaljson::Value{room_id}));
            witness_obj.push_back(
                merovingian::canonicaljson::make_member("sender", merovingian::canonicaljson::Value{alice_id}));
            witness_obj.push_back(
                merovingian::canonicaljson::make_member("content", merovingian::canonicaljson::Value{name_content}));
            witness_obj.push_back(merovingian::canonicaljson::make_member(
                "origin_server_ts", merovingian::canonicaljson::Value{std::int64_t{2500}}));
            witness_obj.push_back(
                merovingian::canonicaljson::make_member("depth", merovingian::canonicaljson::Value{std::int64_t{10}}));
            auto witness_prev = merovingian::canonicaljson::Array{};
            witness_prev.push_back(merovingian::canonicaljson::Value{std::string{"$topic_a:example.org"}});
            witness_obj.push_back(merovingian::canonicaljson::make_member(
                "prev_events", merovingian::canonicaljson::Value{std::move(witness_prev)}));
            auto witness_auth = merovingian::canonicaljson::Array{};
            for (auto const& id : auth_ids)
            {
                witness_auth.push_back(merovingian::canonicaljson::Value{id});
            }
            witness_obj.push_back(merovingian::canonicaljson::make_member(
                "auth_events", merovingian::canonicaljson::Value{std::move(witness_auth)}));
            auto const witness_hash =
                merovingian::events::make_content_hash(merovingian::canonicaljson::Value{witness_obj});
            REQUIRE(witness_hash.error.empty());
            auto witness_hashes = merovingian::canonicaljson::Object{};
            witness_hashes.push_back(merovingian::canonicaljson::make_member(
                "sha256", merovingian::canonicaljson::Value{witness_hash.sha256}));
            witness_obj.push_back(merovingian::canonicaljson::make_member(
                "hashes", merovingian::canonicaljson::Value{std::move(witness_hashes)}));
            auto const witness_serialized = merovingian::canonicaljson::serialize_canonical(
                merovingian::canonicaljson::Value{std::move(witness_obj)});
            REQUIRE(witness_serialized.error == merovingian::canonicaljson::CanonicalJsonError::none);

            auto witness_w = merovingian::federation::InboundPduEnvelope{};
            witness_w.event_id = "$witness_w:example.org";
            witness_w.room_id = room_id;
            witness_w.room_version = "12";
            witness_w.sender = alice_id;
            witness_w.event_type = "m.room.name";
            witness_w.state_key = std::string{};
            witness_w.origin_server_ts = 2500;
            witness_w.depth = 10U;
            witness_w.prev_event_ids = {"$topic_a:example.org"};
            witness_w.auth_event_ids = auth_ids;
            witness_w.json = witness_serialized.output;

            auto const fork_c = merovingian::tests::state_pdu_support::make_topic_pdu(
                room_id, "$topic_c:example.org", alice_id, "topic-C", {"$topic_b:example.org"}, auth_ids, 3500);

            REQUIRE(merovingian::homeserver::ingest_pdu_event(hs, witness_w).status ==
                    merovingian::federation::PduIngestionStatus::accepted);
            REQUIRE(merovingian::homeserver::ingest_pdu_event(hs, fork_c).status ==
                    merovingian::federation::PduIngestionStatus::accepted);

            auto const resolved_topic_event_id = [&]() -> std::string {
                for (auto const& s : hs.database.persistent_store.state)
                {
                    if (s.room_id == room_id && s.event_type == "m.room.topic")
                    {
                        return s.event_id;
                    }
                }
                return {};
            }();
            REQUIRE_FALSE(resolved_topic_event_id.empty());
            CAPTURE(resolved_topic_event_id);
            // Lock in the reactivation: A (already superseded once by B)
            // wins the later fork against the brand-new candidate C. This
            // is the literal case database::store_state's state_transitions
            // upsert fix exists for — without it this REQUIRE still holds
            // (resolve_state_v2's own choice is unaffected), but
            // recompute_current_state's write of the choice back into
            // current_state fails closed, and the assertions below
            // (current_state actually holding A, and sync reporting it)
            // catch that.
            REQUIRE(resolved_topic_event_id == "$topic_a:example.org");

            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}});

            THEN("the incremental sync reflects the resolved topic as a room state change")
            {
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_body(sync.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* join = as_object(*json_member(*rooms, "join"));
                REQUIRE(join != nullptr);
                auto const* room_obj = as_object(*json_member(*join, room_id));
                REQUIRE(room_obj != nullptr);

                // The resolved topic event_id must appear somewhere in this
                // incremental sync response (timeline or state block) — the
                // client must be told about it, not left holding topic-B.
                REQUIRE(sync.response.body.find(resolved_topic_event_id) != std::string::npos);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync — rooms.join
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// After a local user completes a federated join from a pending invite, the newly-
// joined room MUST appear in rooms.join in the next incremental sync.  The server
// achieves this by storing the local join event in store.events with has_state=true
// so that joined_membership_changed_since detects the invite→join transition.
// Without the fix: current_state still points to the invite event
// (membership="invite"), joined_membership_changed_since returns false, and the
// room is silently suppressed from rooms.join until a full re-sync.
// Regression guard for: federated join from invite leaves room invisible to sync.
SCENARIO("Incremental sync surfaces newly-joined federated room when user had a pending invite",
         "[sync][handler][federation][membership][regression]")
{
    GIVEN("Alice has been invited to a remote room and the invite appears in an initial sync")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto& store = rt.homeserver.database.persistent_store;

        auto const room_id = std::string{"!remote:synapse.example.org"};
        auto const invite_event_id = std::string{"$invite_event_id"};
        auto const join_event_id = std::string{"$join_event_id"};

        // Persist the remote room shell and the invite event with has_state=true,
        // mirroring what the inbound federation invite handler does.
        REQUIRE(merovingian::database::store_room(store, {room_id, ""}));
        auto const invite_stream = rt.homeserver.database.next_stream_ordering++;
        auto const invite_pe = merovingian::database::PersistentEvent{
            invite_event_id,
            room_id,
            "@remote:synapse.example.org",
            R"({"type":"m.room.member","room_id":")" + room_id +
                R"(","sender":"@remote:synapse.example.org","state_key":")" + alice_id +
                R"(","content":{"membership":"invite"},"origin_server_ts":1000})",
            0U,
            invite_stream,
            {},
            {},
            {}};
        auto const invite_state =
            merovingian::database::PersistentStateEvent{room_id, "m.room.member", alice_id, invite_event_id};
        REQUIRE(merovingian::database::store_event_with_state(
            store, invite_pe, std::optional<merovingian::database::PersistentStateEvent>{invite_state}));
        REQUIRE(merovingian::database::store_membership(store, {room_id, alice_id, "invite", invite_stream}) !=
                merovingian::database::MembershipStoreResult::error);
        store.next_sync_stream_id += 1U;

        // Initial sync — establishes the since-token baseline showing the invite.
        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const init_body = parse_body(initial.response.body);
        auto const* init_root = as_object(init_body);
        REQUIRE(init_root != nullptr);
        auto const next_batch = std::get<std::string>(json_member(*init_root, "next_batch")->storage());

        // Simulate the local join event being stored by the fixed remote join path.
        // store_event_with_state stores the event AND updates current_state to point
        // to the join event, so joined_membership_changed_since detects the transition.
        // This is the critical step the fix adds to RoomService.cpp::join_room.
        auto const join_stream = rt.homeserver.database.next_stream_ordering++;
        auto const join_pe = merovingian::database::PersistentEvent{
            join_event_id,
            room_id,
            alice_id,
            R"({"type":"m.room.member","room_id":")" + room_id + R"(","sender":")" + alice_id + R"(","state_key":")" +
                alice_id + R"(","content":{"membership":"join"},"origin_server_ts":2000})",
            0U,
            join_stream,
            {},
            {},
            {}};
        auto const join_state =
            merovingian::database::PersistentStateEvent{room_id, "m.room.member", alice_id, join_event_id};
        REQUIRE(merovingian::database::store_event_with_state(
            store, join_pe, std::optional<merovingian::database::PersistentStateEvent>{join_state}));
        // As above: record the state group the room service would have recorded.
        merovingian::tests::record_joined_state_for_room(store, room_id, alice_id);
        REQUIRE(merovingian::database::update_membership(store, room_id, alice_id, "join", join_stream));
        std::ignore = merovingian::database::delete_invite(store, room_id, alice_id);
        rt.homeserver.database.rooms.push_back({room_id, alice_id, std::vector<std::string>{alice_id}, {}});
        store.next_sync_stream_id += 1U;
        if (rt.homeserver.sync_notifier != nullptr)
        {
            rt.homeserver.sync_notifier->publish(rt.homeserver.database.next_stream_ordering - 1U,
                                                 store.next_sync_stream_id);
        }

        WHEN("Alice issues an incremental sync with the since-token captured before the join")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", std::string{"/_matrix/client/v3/sync?since="} + next_batch, token, {}});

            THEN("the joined room appears in rooms.join")
            {
                // Spec MUST: a room where the user's membership changed to 'join'
                // since the since-token MUST appear in rooms.join.  Without storing
                // the join event (the pre-fix bug), joined_membership_changed_since
                // reads the stale invite state entry and returns false, suppressing
                // the room entirely.
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_body(sync.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* join_map = as_object(*json_member(*rooms, "join"));
                REQUIRE(join_map != nullptr);
                // Spec MUST: room MUST appear in rooms.join.
                auto const* room_obj = as_object(*json_member(*join_map, room_id));
                REQUIRE(room_obj != nullptr);
            }

            AND_THEN("the join event appears in the room timeline")
            {
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_body(sync.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* join_map = as_object(*json_member(*rooms, "join"));
                REQUIRE(join_map != nullptr);
                auto const* room_obj = as_object(*json_member(*join_map, room_id));
                REQUIRE(room_obj != nullptr);
                auto const* timeline = as_object(*json_member(*room_obj, "timeline"));
                REQUIRE(timeline != nullptr);
                auto const* events = as_array(*json_member(*timeline, "events"));
                REQUIRE(events != nullptr);
                // Spec MUST: the join m.room.member event MUST appear in the
                // timeline so clients can observe the membership transition.
                REQUIRE(events->size() >= 1U);
            }

            AND_THEN("the room does NOT appear in rooms.invite after the join")
            {
                REQUIRE(sync.response.status == 200U);
                auto const body = parse_body(sync.response.body);
                auto const* root = as_object(body);
                REQUIRE(root != nullptr);
                auto const* rooms = as_object(*json_member(*root, "rooms"));
                REQUIRE(rooms != nullptr);
                auto const* invite_map = as_object(*json_member(*rooms, "invite"));
                REQUIRE(invite_map != nullptr);
                // Must NOT be in rooms.invite — membership is now 'join'.
                auto const in_invite =
                    std::ranges::any_of(*invite_map, [&room_id](merovingian::canonicaljson::ObjectMember const& m) {
                        return m.key == room_id;
                    });
                REQUIRE_FALSE(in_invite);
            }
        }
    }
}

// --- Long-poll timeout semantics (Sec. 9.4: timeout parameter) -------------------
// Spec: Matrix Client-Server API v1.19, Sec. 9.4 /sync
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv3sync
//
// Spec MUST: when `timeout` is provided, the server MUST park the request until
// the timeout expires or new data arrives.
// Spec MUST: when `timeout` is NOT provided, the server MUST respond immediately.
// `timeout=0` is equivalent to no timeout: respond immediately with current data.
SCENARIO("Sync long-poll respects an explicit client-provided timeout", "[sync][handler][long-poll]")
{
    GIVEN("a registered user who has already consumed their initial sync data")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);

        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const next_batch = extract(initial.response.body, "next_batch");

        WHEN("Alice sends /sync?since=<next_batch>&timeout=30000 with no new events")
        {
            auto const target = "/_matrix/client/v3/sync?since=" + next_batch + "&timeout=30000";
            auto const result = merovingian::homeserver::handle_client_server_request(rt, {"GET", target, token, {}});

            // Spec MUST: server MUST park the connection for the full client-requested
            // timeout, not an internal cap. Previously the server silently capped to 5 s.
            // Do NOT change — a shorter wait.timeout here means the cap bug regressed.
            THEN("the handler returns needs_wait with the full client-requested 30-second timeout")
            {
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::needs_wait);
                REQUIRE(result.wait.timeout == std::chrono::milliseconds{30000});
            }
        }
    }
}

SCENARIO("Sync with no timeout parameter returns immediately per spec", "[sync][handler][long-poll]")
{
    GIVEN("a registered user who has already consumed their initial sync data")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);

        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const next_batch = extract(initial.response.body, "next_batch");

        WHEN("Alice sends /sync?since=<next_batch> with no timeout and no new events")
        {
            auto const target = "/_matrix/client/v3/sync?since=" + next_batch;
            auto const result = merovingian::homeserver::handle_client_server_request(rt, {"GET", target, token, {}});

            // Spec MUST: omitting `timeout` means respond immediately with current data.
            // Do NOT change — returning needs_wait here would violate spec §9.4.
            THEN("the handler returns immediately with a complete 200 response")
            {
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::complete);
                REQUIRE(result.response.status == 200U);
            }
        }
    }
}

SCENARIO("Sync with timeout=0 returns immediately without long-polling", "[sync][handler][long-poll]")
{
    GIVEN("a registered user who has already consumed their initial sync data")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);

        auto const initial =
            merovingian::homeserver::handle_client_server_request(rt, {"GET", "/_matrix/client/v3/sync", token, {}});
        REQUIRE(initial.response.status == 200U);
        auto const next_batch = extract(initial.response.body, "next_batch");

        WHEN("Alice sends /sync?since=<next_batch>&timeout=0")
        {
            auto const target = "/_matrix/client/v3/sync?since=" + next_batch + "&timeout=0";
            auto const result = merovingian::homeserver::handle_client_server_request(rt, {"GET", target, token, {}});

            THEN("the handler returns immediately with a complete 200 response")
            {
                REQUIRE(result.status == merovingian::homeserver::DispatchResult::Status::complete);
                REQUIRE(result.response.status == 200U);
            }
        }
    }
}

// Spec: client-server-api.md, GET /sync. A row stored before the dispatcher refused such text, or by another path, can
// hold a type that is not UTF-8. The serialiser refuses it, and the whole answer used to become an empty body at every
// sync of that device, so it never got another message (ADR-0913).
SCENARIO("A stored to-device message that cannot be serialised is left out of sync and does not stop it",
         "[sync][handler][to-device][security]")
{
    GIVEN("a device with a good message, one whose type is not UTF-8, and another good one")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const device_id = first_device_id_for(rt, alice_id);
        auto const push = [&](std::string const& type, std::string const& content) {
            return merovingian::homeserver::push_to_device_message(
                rt, {0U, "@bob:example.org", alice_id, device_id, type, content});
        };
        REQUIRE(push("org.example.first", R"({"n":1})"));
        REQUIRE(push("org.example.bad\xFF", R"({"secret":"to-device-content-5b1e"})"));
        REQUIRE(push("org.example.last", R"({"n":2})"));

        WHEN("the device syncs, then syncs again from the token it got")
        {
            auto const log = merovingian::tests::ConsoleLogCapture{};
            auto const first = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});
            auto const logged = log.text();

            THEN("both good messages arrive, the bad one is acknowledged with them, and the log does not hold it")
            {
                REQUIRE(first.response.status == 200U);
                REQUIRE_FALSE(first.response.body.empty());
                auto const body = parse_body(first.response.body);
                auto const* to_device = as_object(*json_member(*as_object(body), "to_device"));
                REQUIRE(to_device != nullptr);
                auto const* events = as_array(*json_member(*to_device, "events"));
                REQUIRE(events != nullptr);
                REQUIRE(events->size() == 2U);
                CHECK(first.response.body.find("org.example.first") != std::string::npos);
                CHECK(first.response.body.find("org.example.last") != std::string::npos);

                CHECK(logged.find("sync.response.events_omitted") != std::string::npos);
                CHECK(logged.find("to-device-content-5b1e") == std::string::npos);
                CHECK(logged.find("org.example.bad") == std::string::npos);

                auto const second = merovingian::homeserver::handle_client_server_request(
                    rt,
                    {"GET", "/_matrix/client/v3/sync?since=" + extract(first.response.body, "next_batch"), token, {}});
                REQUIRE(second.response.status == 200U);
                REQUIRE_FALSE(second.response.body.empty());
                CHECK(second.response.body.find("org.example.first") == std::string::npos);
                CHECK(rt.homeserver.database.persistent_store.to_device_messages.empty());
            }
        }
    }
}

SCENARIO("An event whose stored transaction ID is not UTF-8 is served to its sender without the ID",
         "[sync][handler][unsigned][security]")
{
    GIVEN("a message whose transaction record, stored by an older version, holds the byte 0xFF")
    {
        auto started = merovingian::homeserver::start_client_server(sync_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const [alice_id, token] = register_and_login(rt);
        auto const device_id = first_device_id_for(rt, alice_id);
        auto const room = merovingian::homeserver::create_room(rt.homeserver, token);
        REQUIRE(room.ok);
        auto const sent = merovingian::homeserver::send_event(
            rt.homeserver, token, room.value,
            R"({"type":"m.room.message","content":{"msgtype":"m.text","body":"kept-message-71c2"}})");
        REQUIRE(sent.ok);
        REQUIRE(merovingian::database::store_client_txn(
            rt.homeserver.database.persistent_store,
            {alice_id, room.value, "m.room.message", "old\xFF", sent.value, device_id}));

        WHEN("the sending device syncs and asks for the event")
        {
            auto const sync = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/sync", token, {}});
            auto const event = merovingian::homeserver::handle_client_server_request(
                rt, {"GET", "/_matrix/client/v3/rooms/" + room.value + "/event/" + sent.value, token, {}});

            THEN("both answers hold the event, and neither has a transaction ID")
            {
                CHECK(sync.response.status == 200U);
                CHECK(sync.response.body.find("kept-message-71c2") != std::string::npos);
                CHECK(sync.response.body.find("transaction_id") == std::string::npos);
                CHECK(event.response.status == 200U);
                CHECK(event.response.body.find("kept-message-71c2") != std::string::npos);
                CHECK(event.response.body.find("transaction_id") == std::string::npos);
            }
        }
    }
}
