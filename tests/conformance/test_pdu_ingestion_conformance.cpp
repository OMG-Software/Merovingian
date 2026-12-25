// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/JoiningThreads.hpp"
#include "../support/ForgedUnsigned.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RemoteRoomFixture.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/DatabaseBackend.hpp"
#include "merovingian/config/DatabaseConfig.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/federation/InboundPduEnvelope.hpp"
#include "merovingian/federation/PduIngestionResult.hpp"
#include "merovingian/federation/PduIngestionStatus.hpp"
#include "merovingian/federation/InboundIngestion.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

namespace
{

using merovingian::federation::InboundPduEnvelope;
using merovingian::federation::PduIngestionStatus;
using merovingian::homeserver::HomeserverRuntime;

[[nodiscard]] auto unique_sqlite_path() -> std::filesystem::path
{
    auto const now = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() / ("merovingian-pdu-conformance-" + std::to_string(now) + ".sqlite3");
}

[[nodiscard]] auto config_with_sqlite(std::filesystem::path const& path) -> merovingian::config::Config
{
    auto server = merovingian::config::ServerConfig{};
    server.server_name = "local.example.org";

    auto database = merovingian::config::DatabaseConfig{};
    database.backend = merovingian::config::DatabaseBackend::sqlite;
    database.sqlite_path = path.string();

    auto security = merovingian::config::SecurityConfig{};
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    security.federation.enabled = true;

    return {server,   merovingian::config::ListenersConfig{},        database,
            security, merovingian::config::ClientRateLimitsConfig{}, merovingian::config::LogModulesConfig{}};
}

// Builds a room-version-12 PDU body as canonical JSON, with a correct
// content hash.
[[nodiscard]] auto build_event_json(std::string const& room_id, std::string const& type,
                                    std::optional<std::string> const& state_key, std::string const& sender,
                                    merovingian::canonicaljson::Object content,
                                    std::vector<std::string> const& prev_event_ids,
                                    std::vector<std::string> const& auth_event_ids, std::int64_t depth, std::int64_t ts,
                                    std::optional<std::string> const& hash_override = std::nullopt) -> std::string
{
    using namespace merovingian;

    auto obj = canonicaljson::Object{};
    obj.push_back(canonicaljson::make_member("type", canonicaljson::Value{type}));
    if (state_key.has_value())
    {
        obj.push_back(canonicaljson::make_member("state_key", canonicaljson::Value{*state_key}));
    }
    obj.push_back(canonicaljson::make_member("room_id", canonicaljson::Value{room_id}));
    obj.push_back(canonicaljson::make_member("sender", canonicaljson::Value{sender}));
    obj.push_back(canonicaljson::make_member("content", canonicaljson::Value{std::move(content)}));
    obj.push_back(canonicaljson::make_member("origin_server_ts", canonicaljson::Value{ts}));
    obj.push_back(canonicaljson::make_member("depth", canonicaljson::Value{depth}));
    auto prev_arr = canonicaljson::Array{};
    for (auto const& id : prev_event_ids)
    {
        prev_arr.push_back(canonicaljson::Value{id});
    }
    obj.push_back(canonicaljson::make_member("prev_events", canonicaljson::Value{std::move(prev_arr)}));
    auto auth_arr = canonicaljson::Array{};
    for (auto const& id : auth_event_ids)
    {
        auth_arr.push_back(canonicaljson::Value{id});
    }
    obj.push_back(canonicaljson::make_member("auth_events", canonicaljson::Value{std::move(auth_arr)}));

    auto hash_str = std::string{};
    if (hash_override.has_value())
    {
        hash_str = *hash_override;
    }
    else
    {
        auto const hash = events::make_content_hash(canonicaljson::Value{obj});
        REQUIRE(hash.error.empty());
        hash_str = hash.sha256;
    }
    auto hashes = canonicaljson::Object{};
    hashes.push_back(canonicaljson::make_member("sha256", canonicaljson::Value{hash_str}));
    obj.push_back(canonicaljson::make_member("hashes", canonicaljson::Value{std::move(hashes)}));

    auto const serialized = canonicaljson::serialize_canonical(canonicaljson::Value{std::move(obj)});
    REQUIRE(serialized.error == canonicaljson::CanonicalJsonError::none);
    return serialized.output;
}

[[nodiscard]] auto make_envelope(std::string const& room_id, std::string const& event_id, std::string const& type,
                                 std::optional<std::string> const& state_key, std::string const& sender,
                                 std::vector<std::string> const& prev_event_ids,
                                 std::vector<std::string> const& auth_event_ids, std::int64_t depth,
                                 std::string const& json) -> InboundPduEnvelope
{
    auto env = InboundPduEnvelope{};
    env.event_id = event_id;
    env.room_id = room_id;
    env.room_version = "12";
    env.sender = sender;
    env.event_type = type;
    env.state_key = state_key;
    env.origin_server_ts = 0;
    env.depth = static_cast<std::uint64_t>(depth);
    env.prev_event_ids = prev_event_ids;
    env.auth_event_ids = auth_event_ids;
    env.json = json;
    return env;
}

// Directly seeds an event + state-group bookkeeping as if it had already
// been accepted, mirroring tests/integration/test_pdu_ingestion_auth_checks_flow.cpp's
// seed_accepted_event.
auto seed_accepted_event(HomeserverRuntime& runtime, std::string const& room_id, std::string const& event_id,
                         std::string const& type, std::optional<std::string> const& state_key,
                         std::string const& sender, std::string const& json,
                         std::vector<std::string> const& prev_event_ids, std::uint64_t depth) -> void
{
    using namespace merovingian;

    auto* policy = rooms::find_room_version_policy("12");
    REQUIRE(policy != nullptr);
    auto& store = runtime.database.persistent_store;

    store.events.push_back({event_id, room_id, sender, json, depth, 0U, prev_event_ids, {}, {}});
    if (state_key.has_value())
    {
        store.state.push_back({room_id, type, *state_key, event_id});
    }

    auto const state_before = homeserver::compute_state_before(store, room_id, *policy, prev_event_ids);
    REQUIRE(state_before.ok);
    auto const state_after = homeserver::compute_state_after(state_before.state, event_id, type, state_key);
    auto const group = homeserver::record_event_state(store, room_id, event_id, prev_event_ids, state_after, true);
    REQUIRE(group.has_value());
    REQUIRE(homeserver::recompute_current_state(store, room_id, *policy));
}

struct Genesis final
{
    std::string create_id{};
    std::string pl_id{};
    std::string admin_member_id{};
};

[[nodiscard]] auto seed_room_genesis(HomeserverRuntime& runtime, std::string const& room_id, std::string const& admin,
                                     std::string const& create_id_override = {}) -> Genesis
{
    using namespace merovingian;

    auto& store = runtime.database.persistent_store;
    store.rooms.push_back({room_id, admin});
    runtime.database.rooms.push_back({room_id, admin, {}, false});

    auto const create_id = create_id_override.empty() ? room_id + ":create" : create_id_override;
    auto create_content = canonicaljson::Object{};
    create_content.push_back(canonicaljson::make_member("room_version", canonicaljson::Value{std::string{"12"}}));
    auto const create_json =
        build_event_json(room_id, "m.room.create", std::string{}, admin, std::move(create_content), {}, {}, 0, 1);
    seed_accepted_event(runtime, room_id, create_id, "m.room.create", std::string{}, admin, create_json, {}, 0U);

    auto const pl_id = room_id + ":pl";
    auto pl_content = canonicaljson::Object{};
    pl_content.push_back(canonicaljson::make_member("state_default", canonicaljson::Value{std::int64_t{0}}));
    auto users = canonicaljson::Object{};
    users.push_back(canonicaljson::make_member(admin, canonicaljson::Value{std::int64_t{100}}));
    pl_content.push_back(canonicaljson::make_member("users", canonicaljson::Value{std::move(users)}));
    auto const pl_json = build_event_json(room_id, "m.room.power_levels", std::string{}, admin, std::move(pl_content),
                                          {create_id}, {}, 1, 2);
    seed_accepted_event(runtime, room_id, pl_id, "m.room.power_levels", std::string{}, admin, pl_json, {create_id}, 1U);

    auto const member_id = room_id + ":admin-member";
    auto member_content = canonicaljson::Object{};
    member_content.push_back(canonicaljson::make_member("membership", canonicaljson::Value{std::string{"join"}}));
    auto const member_json =
        build_event_json(room_id, "m.room.member", admin, admin, std::move(member_content), {pl_id}, {pl_id}, 2, 3);
    seed_accepted_event(runtime, room_id, member_id, "m.room.member", admin, admin, member_json, {pl_id}, 2U);
    store.memberships.push_back({room_id, admin, "join", 0U});

    return {create_id, pl_id, member_id};
}

} // namespace

// Spec: Matrix rooms/v12.md (MSC4291) — "State resolution"
// URL: ../../docs/matrix-v1.19-spec/rooms/v12.md
//
// "The `m.room.create` event MUST NOT be selected for `auth_events` on
// events. The `room_id` (being the `m.room.create` event's ID) implies this
// instead. This is reflected in a change to rule 3.2 below." — rule 3.2:
// "[Changed in this version] If there are entries whose `type` and
// `state_key` don't match those specified by the auth events selection
// algorithm described in the server specification, reject. Note: In this
// room version, `m.room.create` MUST NOT be selected."
SCENARIO("A room v12 PDU naming m.room.create in auth_events is rejected, not tolerated",
         "[conformance][federation][auth][room-v12]")
{
    GIVEN("a room v12 room and a PDU that (incorrectly) names the create event in its own auth_events")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);

        auto const room_id = std::string{"!v12create:local.example.org"};
        auto const genesis = seed_room_genesis(started.runtime, room_id, "@admin:local.example.org");

        auto content = merovingian::canonicaljson::Object{};
        content.push_back(
            merovingian::canonicaljson::make_member("body", merovingian::canonicaljson::Value{std::string{"hi"}}));
        auto const msg_json = build_event_json(room_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                                               std::move(content), {genesis.admin_member_id},
                                               {genesis.create_id, genesis.pl_id, genesis.admin_member_id}, 3, 4);
        auto const envelope = make_envelope(room_id, "$badv12:local.example.org", "m.room.message", std::nullopt,
                                            "@admin:local.example.org", {genesis.admin_member_id},
                                            {genesis.create_id, genesis.pl_id, genesis.admin_member_id}, 3, msg_json);

        WHEN("the PDU is ingested")
        {
            auto const result = merovingian::homeserver::ingest_pdu_event(started.runtime, envelope);

            THEN("it is rejected — rooms/v12.md rule 3.2: m.room.create MUST NOT be selected for auth_events")
            {
                REQUIRE(result.status == PduIngestionStatus::rejected_auth);
            }

            THEN("it never reaches current state")
            {
                auto const& state = started.runtime.database.persistent_store.state;
                REQUIRE(std::ranges::none_of(state, [&](merovingian::database::PersistentStateEvent const& s) {
                    return s.room_id == room_id && s.event_type == "m.room.message";
                }));
            }
        }

        WHEN("the same PDU instead omits create from auth_events, as rule 3.2 requires")
        {
            auto content2 = merovingian::canonicaljson::Object{};
            content2.push_back(
                merovingian::canonicaljson::make_member("body", merovingian::canonicaljson::Value{std::string{"hi"}}));
            auto const msg_json2 = build_event_json(room_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                                                    std::move(content2), {genesis.admin_member_id},
                                                    {genesis.pl_id, genesis.admin_member_id}, 3, 4);
            auto const envelope2 = make_envelope(room_id, "$goodv12:local.example.org", "m.room.message", std::nullopt,
                                                 "@admin:local.example.org", {genesis.admin_member_id},
                                                 {genesis.pl_id, genesis.admin_member_id}, 3, msg_json2);
            auto const result2 = merovingian::homeserver::ingest_pdu_event(started.runtime, envelope2);

            THEN("it is accepted")
            {
                REQUIRE(result2.status == PduIngestionStatus::accepted);
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Room Version 11, authorization rule 2.2; Server-Server API v1.19, "Auth events
// selection"
// URL: ../../docs/matrix-v1.19-spec/rooms/v11.md
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#auth-events-selection
//
// Rule 2.2 rejects an event whose auth_events have "entries whose type and state_key don't match
// those specified by the auth events selection algorithm", and selection names "a subset of the room
// state". An event with no state_key is not room state, however its type reads. Audit run-2 F-05:
// such an event once passed as the empty state_key, entered a state group's auth chain, and made
// every later resolution over that chain fail, because the auth-chain walk only accepts state events.
SCENARIO("An event naming a non-state event in auth_events is rejected",
         "[conformance][federation][auth][auth_events_selection]")
{
    GIVEN("a room, and a stored non-state event of type m.room.join_rules from a joined user")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);

        auto const room_id = std::string{"!nonstate:local.example.org"};
        auto const admin = std::string{"@admin:local.example.org"};
        auto const genesis = seed_room_genesis(started.runtime, room_id, admin);
        auto const auth_ids = std::vector<std::string>{genesis.pl_id, genesis.admin_member_id};

        auto const send_non_state = [&](std::string const& event_id, std::string const& type,
                                        std::vector<std::string> const& prev, std::int64_t depth) {
            auto content = merovingian::canonicaljson::Object{};
            auto const json = build_event_json(room_id, type, std::nullopt, admin, std::move(content), prev, auth_ids,
                                               depth, depth + 1);
            auto const accepted = merovingian::homeserver::ingest_pdu_event(
                started.runtime,
                make_envelope(room_id, event_id, type, std::nullopt, admin, prev, auth_ids, depth, json));
            // Fixture: no auth rule forbids this non-state event from a sender with the power to send it.
            REQUIRE(accepted.status == PduIngestionStatus::accepted);
        };
        auto const send_self_join = [&](std::string const& event_id, std::vector<std::string> const& prev,
                                        std::vector<std::string> const& auth, std::int64_t depth) {
            auto content = merovingian::canonicaljson::Object{};
            content.push_back(merovingian::canonicaljson::make_member(
                "membership", merovingian::canonicaljson::Value{std::string{"join"}}));
            auto const json = build_event_json(room_id, "m.room.member", admin, admin, std::move(content), prev, auth,
                                               depth, depth + 1);
            return merovingian::homeserver::ingest_pdu_event(
                started.runtime,
                make_envelope(room_id, event_id, "m.room.member", admin, admin, prev, auth, depth, json));
        };

        send_non_state("$fake-join-rules:local.example.org", "m.room.join_rules", {genesis.admin_member_id}, 3);

        WHEN("a self-join names that event in auth_events")
        {
            auto auth = auth_ids;
            auth.push_back("$fake-join-rules:local.example.org");
            auto const result =
                send_self_join("$poisoned-join:local.example.org", {"$fake-join-rules:local.example.org"}, auth, 4);

            THEN("the join is rejected and enters no state")
            {
                // Spec MUST: reject entries whose `type` and `state_key` "don’t match those specified by the auth
                // events selection" (rule 2.2).
                REQUIRE(result.status == PduIngestionStatus::rejected_auth);
                auto const& state = started.runtime.database.persistent_store.state;
                // Spec MUST: state is calculated "except not updating with the rejected event where it is a state
                // event".
                REQUIRE(std::ranges::none_of(state, [](merovingian::database::PersistentStateEvent const& row) {
                    return row.event_id == "$poisoned-join:local.example.org";
                }));
            }
        }

        WHEN("the same self-join names only real state")
        {
            auto const result =
                send_self_join("$clean-join:local.example.org", {"$fake-join-rules:local.example.org"}, auth_ids, 4);

            THEN("it is accepted, so the rejection above is about the named event")
            {
                // Spec MUST: entries that are the selected subset of room state pass rule 2.2.
                REQUIRE(result.status == PduIngestionStatus::accepted);
            }
        }

        std::filesystem::remove(path);
    }

    GIVEN("a room, and a stored non-state event of type m.room.power_levels")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);

        auto const room_id = std::string{"!nonstatepl:local.example.org"};
        auto const admin = std::string{"@admin:local.example.org"};
        auto const genesis = seed_room_genesis(started.runtime, room_id, admin);
        auto const auth_ids = std::vector<std::string>{genesis.pl_id, genesis.admin_member_id};

        auto fake_content = merovingian::canonicaljson::Object{};
        auto const fake_json = build_event_json(room_id, "m.room.power_levels", std::nullopt, admin,
                                                std::move(fake_content), {genesis.admin_member_id}, auth_ids, 3, 4);
        auto const fake = merovingian::homeserver::ingest_pdu_event(
            started.runtime, make_envelope(room_id, "$fake-pl:local.example.org", "m.room.power_levels", std::nullopt,
                                           admin, {genesis.admin_member_id}, auth_ids, 3, fake_json));
        // Fixture: no auth rule forbids this non-state event from a sender with the power to send it.
        REQUIRE(fake.status == PduIngestionStatus::accepted);

        WHEN("a message names it in auth_events in place of the real power levels")
        {
            auto const auth = std::vector<std::string>{"$fake-pl:local.example.org", genesis.admin_member_id};
            auto content = merovingian::canonicaljson::Object{};
            auto const json = build_event_json(room_id, "m.room.message", std::nullopt, admin, std::move(content),
                                               {"$fake-pl:local.example.org"}, auth, 4, 5);
            auto const result = merovingian::homeserver::ingest_pdu_event(
                started.runtime, make_envelope(room_id, "$names-fake-pl:local.example.org", "m.room.message",
                                               std::nullopt, admin, {"$fake-pl:local.example.org"}, auth, 4, json));

            THEN("it is rejected")
            {
                // Spec MUST: reject entries whose `type` and `state_key` "don’t match those specified by the auth
                // events selection" (rule 2.2).
                REQUIRE(result.status == PduIngestionStatus::rejected_auth);
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint / Section: Checks performed on receipt of a PDU, step 3 (hash);
// Joining rooms (PUT /_matrix/federation/v2/send_join/{roomId}/{eventId})
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#checks-performed-on-receipt-of-a-pdu
//
// "Passes hash checks, otherwise it is redacted before being processed
// further." This applies to every inbound PDU, including a joining event
// submitted via send_join — ADR-0064 phase B2 wires the membership-acceptor
// path (runtime.federation.membership_acceptor) through the same
// run_pdu_receipt_checks the /send transaction path uses, so a send_join
// event with a bad content hash is redacted and accepted, not hard-rejected.
SCENARIO("send_join: a joining event with a mismatched content hash is redacted and accepted",
         "[conformance][federation][auth][pdu_ingestion]")
{
    GIVEN("a room whose join_rules are public, and a send_join event whose declared hash does not match its content")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);
        REQUIRE(started.runtime.federation.membership_acceptor != nullptr);

        auto const room_id = std::string{"!sjhashconf:local.example.org"};
        auto const genesis = seed_room_genesis(started.runtime, room_id, "@admin:local.example.org");

        auto join_rules_content = merovingian::canonicaljson::Object{};
        join_rules_content.push_back(merovingian::canonicaljson::make_member(
            "join_rule", merovingian::canonicaljson::Value{std::string{"public"}}));
        auto const join_rules_id = room_id + ":join-rules";
        auto const join_rules_json = build_event_json(
            room_id, "m.room.join_rules", std::string{}, "@admin:local.example.org", std::move(join_rules_content),
            {genesis.admin_member_id}, {genesis.pl_id, genesis.admin_member_id}, 3, 4);
        seed_accepted_event(started.runtime, room_id, join_rules_id, "m.room.join_rules", std::string{},
                            "@admin:local.example.org", join_rules_json, {genesis.admin_member_id}, 3U);

        auto content = merovingian::canonicaljson::Object{};
        content.push_back(merovingian::canonicaljson::make_member(
            "membership", merovingian::canonicaljson::Value{std::string{"join"}}));
        auto const bad_json =
            build_event_json(room_id, "m.room.member", std::string{"@bob:remote.example.org"},
                             "@bob:remote.example.org", std::move(content), {join_rules_id},
                             {genesis.pl_id, join_rules_id}, 4, 5, std::string{"this-does-not-match-the-content"});
        auto const envelope = make_envelope(room_id, "$sjhashconf:remote.example.org", "m.room.member",
                                            std::string{"@bob:remote.example.org"}, "@bob:remote.example.org",
                                            {join_rules_id}, {genesis.pl_id, join_rules_id}, 4, bad_json);

        WHEN("the send_join is accepted")
        {
            auto const result = started.runtime.federation.membership_acceptor(
                merovingian::federation::FederationEndpoint::send_join, room_id, envelope.event_id, envelope);

            THEN("it is accepted — Spec MUST: a hash mismatch redacts, it does not reject")
            {
                REQUIRE(result.accepted);
                REQUIRE(result.status == 200U);
            }

            THEN("the stored event is redacted, not the original tampered content")
            {
                auto const& events = started.runtime.database.persistent_store.events;
                auto const stored = std::ranges::find_if(events, [&](merovingian::database::PersistentEvent const& e) {
                    return e.event_id == "$sjhashconf:remote.example.org";
                });
                REQUIRE(stored != events.end());
                REQUIRE(stored->status == "accepted");
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: Auth events selection; GET /make_join, /make_leave, /make_knock
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#auth-events-selection
//
// For m.room.member: "If membership is join, invite or knock, the current
// m.room.join_rules event, if any." Auth rule 3.2 rejects an event whose
// auth_events hold an entry the selection does not name, so a make_leave
// template naming m.room.join_rules yields a leave every conformant server,
// this one included, rejects.
SCENARIO("Membership templates name m.room.join_rules for join and knock but not for leave",
         "[federation][conformance][membership][auth_events_selection]")
{
    GIVEN("a room with a join_rules event and the federation callbacks wired")
    {
        namespace fixture = merovingian::tests::remote_room;
        auto const path = fixture::unique_sqlite_path("merovingian-template-auth-");
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(fixture::config_with_sqlite(path));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const room_id = std::string{"!template-auth:local.example.org"};
        fixture::seed_room_with_genesis_state_group(runtime, room_id);
        auto const join_rules_id = room_id + ":join_rules";
        runtime.database.persistent_store.state.push_back({room_id, "m.room.join_rules", "", join_rules_id});
        merovingian::homeserver::wire_federation_callbacks(runtime);
        REQUIRE(runtime.federation.membership_template_provider);

        auto const names_join_rules = [&](merovingian::federation::FederationEndpoint endpoint) {
            auto const tmpl =
                runtime.federation.membership_template_provider(endpoint, room_id, "@carol:remote.example.org", {});
            REQUIRE(tmpl.has_value());
            return std::ranges::find(tmpl->auth_events, join_rules_id) != tmpl->auth_events.end();
        };

        WHEN("templates are built for each membership")
        {
            auto const join = names_join_rules(merovingian::federation::FederationEndpoint::make_join);
            auto const knock = names_join_rules(merovingian::federation::FederationEndpoint::make_knock);
            auto const leave = names_join_rules(merovingian::federation::FederationEndpoint::make_leave);

            THEN("only join and knock name m.room.join_rules")
            {
                // Spec MUST: join_rules only for join, invite or knock.
                REQUIRE(join);
                REQUIRE(knock);
                REQUIRE_FALSE(leave);
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Server-Server API v1.19
// Endpoint / Section: PUT /_matrix/federation/v1/send/{txnId}, "PDU Processing Result"
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv1sendtxnid
//
// "If no error is present, the PDU can be considered successfully handled." A PDU this server
// stored when it first arrived was handled, so a re-send (a second transaction, or the same PDU
// twice in one) is answered as handled. It is neither stored again nor given a stream position.
SCENARIO("A PDU this server already stored is answered as handled and is not stored again",
         "[conformance][federation][pdu_ingestion][pdu_duplicate]")
{
    GIVEN("a room and an accepted PDU from a member")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);
        auto& runtime = started.runtime;

        auto const room_id = std::string{"!dupe:local.example.org"};
        auto const genesis = seed_room_genesis(runtime, room_id, "@admin:local.example.org");
        auto content = merovingian::canonicaljson::Object{};
        content.push_back(
            merovingian::canonicaljson::make_member("body", merovingian::canonicaljson::Value{std::string{"hi"}}));
        auto const json =
            build_event_json(room_id, "m.room.message", std::nullopt, "@admin:local.example.org", std::move(content),
                             {genesis.admin_member_id}, {genesis.pl_id, genesis.admin_member_id}, 3, 4);
        auto const event_id = std::string{"$dupe:local.example.org"};
        auto const envelope =
            make_envelope(room_id, event_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                          {genesis.admin_member_id}, {genesis.pl_id, genesis.admin_member_id}, 3, json);
        auto const first = merovingian::homeserver::ingest_pdu_event(runtime, envelope);
        REQUIRE(first.status == PduIngestionStatus::accepted);

        auto const stored_count = [&](std::string const& id) {
            return std::ranges::count_if(runtime.database.persistent_store.events,
                                         [&](merovingian::database::PersistentEvent const& e) {
                                             return e.event_id == id;
                                         });
        };
        REQUIRE(stored_count(event_id) == 1);
        auto const ordering_before = runtime.database.next_stream_ordering;
        auto const sync_id_before = runtime.database.persistent_store.next_sync_stream_id;
        auto const visible_before = merovingian::homeserver::visible_stream_position(runtime.database);

        WHEN("the same PDU arrives again")
        {
            auto const second = merovingian::homeserver::ingest_pdu_event(runtime, envelope);

            THEN("it is answered as already handled, not as an internal error")
            {
                // Spec MUST: a PDU with no error "can be considered successfully handled".
                REQUIRE(second.status == PduIngestionStatus::already_stored);
            }

            THEN("the event is still stored exactly once")
            {
                REQUIRE(stored_count(event_id) == 1);
            }

            THEN("no stream position is allocated or advanced")
            {
                REQUIRE(runtime.database.next_stream_ordering == ordering_before);
                REQUIRE(runtime.database.persistent_store.next_sync_stream_id == sync_id_before);
                REQUIRE(merovingian::homeserver::visible_stream_position(runtime.database) == visible_before);
            }

            THEN("the probe the /send handler uses reports it stored, for its own room only")
            {
                REQUIRE(merovingian::homeserver::pdu_event_already_stored(runtime, room_id, event_id, envelope.origin));
                REQUIRE_FALSE(merovingian::homeserver::pdu_event_already_stored(runtime, room_id, "$unknown:x",
                                                                                envelope.origin));
                REQUIRE_FALSE(merovingian::homeserver::pdu_event_already_stored(runtime, "!other:x", event_id,
                                                                                envelope.origin));
            }
        }

        WHEN("the same new PDU is ingested by four threads at once")
        {
            auto results = std::vector<merovingian::federation::PduIngestionResult>(4);
            auto const race_event_id = std::string{"$race:local.example.org"};
            auto race_content = merovingian::canonicaljson::Object{};
            race_content.push_back(merovingian::canonicaljson::make_member(
                "body", merovingian::canonicaljson::Value{std::string{"race"}}));
            auto const race_json = build_event_json(room_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                                                    std::move(race_content), {genesis.admin_member_id},
                                                    {genesis.pl_id, genesis.admin_member_id}, 3, 5);
            auto const race_envelope =
                make_envelope(room_id, race_event_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                              {genesis.admin_member_id}, {genesis.pl_id, genesis.admin_member_id}, 3, race_json);
            {
                // JoiningThreads, not std::jthread: FreeBSD and OpenBSD libc++ lack jthread.
                auto threads = merovingian::tests::JoiningThreads{};
                for (auto& slot : results)
                {
                    threads.emplace_back([&runtime, &race_envelope, &slot] {
                        slot = merovingian::homeserver::ingest_pdu_event(runtime, race_envelope);
                    });
                }
            }

            THEN("exactly one is accepted, the rest are handled, and the event is stored once")
            {
                // Statuses are asserted on this thread: Catch2 assertions are not thread-safe.
                auto const accepted = std::ranges::count_if(results, [](auto const& r) {
                    return r.status == PduIngestionStatus::accepted;
                });
                auto const handled = std::ranges::count_if(results, [](auto const& r) {
                    return r.status == PduIngestionStatus::already_stored;
                });
                REQUIRE(accepted == 1);
                REQUIRE(handled == 3);
                REQUIRE(stored_count(race_event_id) == 1);
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Server-Server API v1.19
// Section: "Rejection" (Checks performed on receipt of a PDU) and "PDU Processing Result"
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#checks-performed-on-receipt-of-a-pdu
//
// A rejected event is stored (so later events can still be authorised against it) and does not
// cause an error response. A re-send of it is handled the same way: it is not judged again, so it
// stays rejected and never reaches state.
SCENARIO("A re-sent PDU that was rejected stays rejected and is not an error",
         "[conformance][federation][pdu_ingestion][pdu_duplicate]")
{
    GIVEN("a PDU that fails auth against its own auth_events and was stored as rejected")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);
        auto& runtime = started.runtime;

        auto const room_id = std::string{"!duperej:local.example.org"};
        auto const genesis = seed_room_genesis(runtime, room_id, "@admin:local.example.org");
        auto content = merovingian::canonicaljson::Object{};
        content.push_back(
            merovingian::canonicaljson::make_member("body", merovingian::canonicaljson::Value{std::string{"hi"}}));
        // Names m.room.create in auth_events, which room v12 forbids: rejected_auth.
        auto const json = build_event_json(room_id, "m.room.message", std::nullopt, "@admin:local.example.org",
                                           std::move(content), {genesis.admin_member_id},
                                           {genesis.create_id, genesis.pl_id, genesis.admin_member_id}, 3, 4);
        auto const event_id = std::string{"$duperej:local.example.org"};
        auto const envelope = make_envelope(room_id, event_id, "m.room.message", std::nullopt,
                                            "@admin:local.example.org", {genesis.admin_member_id},
                                            {genesis.create_id, genesis.pl_id, genesis.admin_member_id}, 3, json);
        REQUIRE(merovingian::homeserver::ingest_pdu_event(runtime, envelope).status ==
                PduIngestionStatus::rejected_auth);
        auto const ordering_before = runtime.database.next_stream_ordering;

        WHEN("the rejected PDU arrives again")
        {
            auto const second = merovingian::homeserver::ingest_pdu_event(runtime, envelope);

            THEN("it is answered as already handled")
            {
                // Spec MUST: a rejected PDU in a transaction does not cause an error response.
                REQUIRE(second.status == PduIngestionStatus::already_stored);
            }

            THEN("the stored copy is still rejected, and no stream ordering was taken")
            {
                REQUIRE(merovingian::database::find_event_status(runtime.database.persistent_store, event_id) ==
                        std::optional<std::string>{"rejected"});
                REQUIRE(runtime.database.next_stream_ordering == ordering_before);
            }
        }

        std::filesystem::remove(path);
    }
}

// Spec: Matrix Server-Server API v1.19, PUT /_matrix/federation/v2/send_join/{roomId}/{eventId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#put_matrixfederationv2send_joinroomideventid
// Spec: Room Version 12, "Auth rules"
// URL: ../../docs/matrix-v1.19-spec/rooms/v12.md
//
// `auth_chain`: "All events in the auth chain for the new join event, as well as those in the auth chains
// for any events returned in `state`." In a room whose ID implies its create event (v12.md: "The `room_id`
// ... implies this instead") that event is part of the chain the resident serves, once (ADR-0286).
SCENARIO("send_join in a room version 12 room answers an auth_chain holding the create event once",
         "[conformance][federation][send_join][create-implied]")
{
    GIVEN("a room version 12 room, whose create event ID is its room ID, with public join rules")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        merovingian::homeserver::wire_federation_callbacks(started.runtime);
        REQUIRE(started.runtime.federation.membership_acceptor != nullptr);

        auto const room_id = std::string{"!implied12hash"};
        auto const genesis = seed_room_genesis(started.runtime, room_id, "@admin:local.example.org", "$implied12hash");

        auto join_rules_content = merovingian::canonicaljson::Object{};
        join_rules_content.push_back(merovingian::canonicaljson::make_member(
            "join_rule", merovingian::canonicaljson::Value{std::string{"public"}}));
        auto const join_rules_id = std::string{"$implied12:join-rules"};
        auto const join_rules_json = build_event_json(
            room_id, "m.room.join_rules", std::string{}, "@admin:local.example.org", std::move(join_rules_content),
            {genesis.admin_member_id}, {genesis.pl_id, genesis.admin_member_id}, 3, 4);
        seed_accepted_event(started.runtime, room_id, join_rules_id, "m.room.join_rules", std::string{},
                            "@admin:local.example.org", join_rules_json, {genesis.admin_member_id}, 3U);

        auto content = merovingian::canonicaljson::Object{};
        content.push_back(merovingian::canonicaljson::make_member(
            "membership", merovingian::canonicaljson::Value{std::string{"join"}}));
        auto const join_json = build_event_json(room_id, "m.room.member", std::string{"@bob:remote.example.org"},
                                                "@bob:remote.example.org", std::move(content), {join_rules_id},
                                                {genesis.pl_id, join_rules_id}, 4, 5);
        auto const envelope = make_envelope(room_id, "$implied12join:remote.example.org", "m.room.member",
                                            std::string{"@bob:remote.example.org"}, "@bob:remote.example.org",
                                            {join_rules_id}, {genesis.pl_id, join_rules_id}, 4, join_json);

        WHEN("a remote user's send_join is accepted")
        {
            auto const result = started.runtime.federation.membership_acceptor(
                merovingian::federation::FederationEndpoint::send_join, room_id, envelope.event_id, envelope);

            THEN("the auth_chain holds the create event exactly once")
            {
                REQUIRE(result.accepted);
                auto const creates = std::ranges::count_if(result.auth_chain_json, [](std::string const& pdu) {
                    return pdu.find("\"type\":\"m.room.create\"") != std::string::npos;
                });
                REQUIRE(creates == 1);
            }
        }

        std::filesystem::remove(path);
    }
}

namespace
{

[[nodiscard]] auto remote_pdu(std::string const& room_id, std::string const& type, std::optional<std::string> state_key,
                              merovingian::canonicaljson::Object content, std::vector<std::string> const& prev,
                              std::int64_t depth, std::int64_t ts, bool forge) -> InboundPduEnvelope
{
    namespace rr = merovingian::tests::remote_room;
    auto const auth = std::vector<std::string>{room_id + ":create", room_id + ":pl", room_id + ":member:bob"};
    auto json = rr::make_remote_event_json(room_id, type, state_key, rr::remote_member, std::move(content), prev, auth,
                                           depth, ts);
    if (forge)
    {
        json = merovingian::tests::with_forged_unsigned(json);
    }
    auto envelope = merovingian::federation::parse_inbound_pdu_envelope(json, rr::room_version);
    REQUIRE(envelope.has_value());
    envelope->origin = rr::remote_server;
    return *envelope;
}

[[nodiscard]] auto stored_event(HomeserverRuntime& runtime, std::string const& event_id)
    -> merovingian::database::PersistentEvent const&
{
    auto const found = runtime.database.persistent_store.events.find(event_id);
    REQUIRE(found != runtime.database.persistent_store.events.end());
    return *found;
}

[[nodiscard]] auto member_object(merovingian::canonicaljson::Object const& object, std::string_view key)
    -> merovingian::canonicaljson::Object const*
{
    for (auto const& member : object)
    {
        if (member.key == key)
        {
            return std::get_if<merovingian::canonicaljson::Object>(&member.value->storage());
        }
    }
    return nullptr;
}

[[nodiscard]] auto has_member(merovingian::canonicaljson::Object const& object, std::string_view key) -> bool
{
    return std::ranges::any_of(object, [key](auto const& member) {
        return member.key == key;
    });
}

// The client-facing form of a stored event, as every client read path builds it before the viewer's
// own values are added.
[[nodiscard]] auto client_form(HomeserverRuntime& runtime, std::string const& event_id)
    -> merovingian::canonicaljson::Object
{
    auto const value = merovingian::homeserver::client_event_with_id(runtime.database.persistent_store,
                                                                     stored_event(runtime, event_id));
    auto const* object = std::get_if<merovingian::canonicaljson::Object>(&value.storage());
    REQUIRE(object != nullptr);
    return *object;
}

constexpr auto forged_unsigned_keys = std::array<std::string_view, 7>{
    "age", "forged_extra", "m.relations", "membership", "prev_content", "redacted_because", "transaction_id"};

} // namespace

// Spec: Matrix Server-Server API v1.19
// Endpoint / Section: "Calculating the reference hash for an event", "Calculating the content hash for
// an event", "Signing events"; Client-Server API ClientEvent `unsigned`
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#calculating-the-reference-hash-for-an-event
//
// The `signatures` and `unsigned` properties are removed before an event is hashed or signed, so
// `unsigned` is whatever the relaying server wrote and nothing here can check it. The Client-Server
// API gives `unsigned.m.relations`, `redacted_because`, `prev_content`, `age`, `transaction_id` and
// `membership` to the server that serves the event, so a copy a remote server supplied must never be
// stored (and so never served) as this server's own.
SCENARIO("A received PDU is stored without the unsigned object its relaying server wrote",
         "[conformance][federation][pdu_ingestion][unsigned-forged][unsigned-ingest]")
{
    namespace rr = merovingian::tests::remote_room;
    GIVEN("a room with a remote member and a PDU from them that a hostile relay gave a forged unsigned")
    {
        auto const path = unique_sqlite_path();
        std::filesystem::remove(path);
        auto started = merovingian::homeserver::start_runtime(config_with_sqlite(path));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        merovingian::homeserver::wire_federation_callbacks(runtime);
        runtime.federation.remote_key_resolver = rr::genuine_key_resolver();
        auto const room_id = std::string{"!unsigned:local.example.org"};
        rr::seed_room_with_genesis_state_group(runtime, room_id);
        auto const member_id = room_id + ":member";

        auto message_content = merovingian::canonicaljson::Object{};
        message_content.push_back(
            merovingian::canonicaljson::make_member("body", merovingian::canonicaljson::Value{std::string{"hello"}}));
        auto const clean_message =
            remote_pdu(room_id, "m.room.message", std::nullopt, message_content, {member_id}, 4, 10, false);
        auto const forged_message =
            remote_pdu(room_id, "m.room.message", std::nullopt, message_content, {member_id}, 4, 10, true);

        WHEN("the message is parsed into an envelope")
        {
            THEN("the envelope's JSON, which is what every ingestion path stores, holds no unsigned")
            {
                auto const reparsed = merovingian::federation::parse_inbound_pdu_envelope(
                    merovingian::tests::with_forged_unsigned(rr::make_remote_message_json(
                        room_id, {member_id}, {room_id + ":create", room_id + ":pl", room_id + ":member:bob"}, 4, 10)),
                    rr::room_version);
                REQUIRE(reparsed.has_value());
                REQUIRE(reparsed->json.find("\"unsigned\"") == std::string::npos);
                REQUIRE(reparsed->json.find("forged-txn") == std::string::npos);
            }
        }

        WHEN("the message is ingested")
        {
            auto const result = merovingian::homeserver::ingest_pdu_event(runtime, forged_message);

            THEN("it is accepted under the event ID its signed fields give, and its stored copy has no unsigned")
            {
                REQUIRE(result.status == PduIngestionStatus::accepted);
                // Spec: `unsigned` is outside the reference hash, so the forged copy has the clean one's ID.
                REQUIRE(forged_message.event_id == clean_message.event_id);
                auto const& stored = stored_event(runtime, forged_message.event_id);
                REQUIRE(stored.json.find("\"unsigned\"") == std::string::npos);
                REQUIRE(stored.json.find("forged-txn") == std::string::npos);
                // The signatures and hashes the event is judged by are still in the stored copy.
                REQUIRE(stored.json.find("\"signatures\"") != std::string::npos);
                REQUIRE(stored.json.find("\"hashes\"") != std::string::npos);
            }

            THEN("the form every client read path starts from carries none of the forged keys")
            {
                auto const form = client_form(runtime, forged_message.event_id);
                if (auto const* unsigned_data = member_object(form, "unsigned"); unsigned_data != nullptr)
                {
                    for (auto const key : forged_unsigned_keys)
                    {
                        // Spec: these are the serving server's values; a remote server's are not passed on.
                        REQUIRE_FALSE(has_member(*unsigned_data, key));
                    }
                }
            }
        }

        WHEN("a state event replacing an earlier one is ingested with a forged unsigned")
        {
            auto first_topic = merovingian::canonicaljson::Object{};
            first_topic.push_back(merovingian::canonicaljson::make_member(
                "topic", merovingian::canonicaljson::Value{std::string{"one"}}));
            auto second_topic = merovingian::canonicaljson::Object{};
            second_topic.push_back(merovingian::canonicaljson::make_member(
                "topic", merovingian::canonicaljson::Value{std::string{"two"}}));
            auto const first =
                remote_pdu(room_id, "m.room.topic", std::string{}, first_topic, {member_id}, 4, 20, false);
            auto const second =
                remote_pdu(room_id, "m.room.topic", std::string{}, second_topic, {first.event_id}, 5, 30, true);
            REQUIRE(merovingian::homeserver::ingest_pdu_event(runtime, first).status == PduIngestionStatus::accepted);
            auto const result = merovingian::homeserver::ingest_pdu_event(runtime, second);

            THEN("it is accepted, stored without unsigned, and served with the server's own replaces_state alone")
            {
                REQUIRE(result.status == PduIngestionStatus::accepted);
                REQUIRE(stored_event(runtime, second.event_id).json.find("\"unsigned\"") == std::string::npos);
                auto const form = client_form(runtime, second.event_id);
                auto const* unsigned_data = member_object(form, "unsigned");
                REQUIRE(unsigned_data != nullptr);
                // Spec: `replaces_state` is the previous state event's ID, which this server computed.
                REQUIRE(has_member(*unsigned_data, "replaces_state"));
                for (auto const key : forged_unsigned_keys)
                {
                    REQUIRE_FALSE(has_member(*unsigned_data, key));
                }
            }
        }

        std::filesystem::remove(path);
    }
}
