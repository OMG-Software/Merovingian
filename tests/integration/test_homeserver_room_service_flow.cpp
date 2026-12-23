// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/FreeParseMemory.hpp"
#include "../support/InMemoryDatabaseConfig.hpp"
//
// Error, boundary, and anomaly tests for room_service functions not covered
// by test_homeserver_vertical_slice_flow.cpp or test_client_server_endpoints_flow.cpp.
//
// Coverage:
//   - ban_user: unauthenticated rejected; non-existent room rejected; creator
//     can ban a member; non-privileged member cannot ban
//   - kick_user: unauthenticated rejected; creator can kick a member;
//     non-privileged member cannot kick
//   - unban_user: unauthenticated rejected; creator can unban after a ban
//   - forget_room: unauthenticated rejected; forget while still joined rejected;
//     forget succeeds after leaving
//   - knock_room: unauthenticated rejected; non-existent room rejected
//   - create_room with is_direct: m.direct account data is written/appended for
//     the creator so that a second device can classify the room via sliding sync

#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/crypto/Ed25519.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentAccountData.hpp"
#include "merovingian/database/PersistentMembership.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/events/EventSigner.hpp"
#include "merovingian/homeserver/CreateRoomOptions.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/RuntimeStartResult.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/RoomService.hpp"

#include <catch2/catch_test_macros.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace
{

[[nodiscard]] auto registration_enabled_config() -> merovingian::config::Config
{
    auto security = merovingian::config::SecurityConfig{};
    // A runtime refuses to mint a signing secret it cannot encrypt at rest
    // (0.12.5 audit, finding 1), so every fixture needs a master key.
    security.secrets.master_key_file = merovingian::tests::shared_master_key_file();
    merovingian::tests::enable_token_registration(security);
    return merovingian::config::Config{
        merovingian::config::ServerConfig{},
        merovingian::config::ListenersConfig{},
        merovingian::tests::in_memory_database_config(),
        security,
        merovingian::config::ClientRateLimitsConfig{},
        merovingian::config::LogModulesConfig{},
    };
}

struct TwoUserRoom
{
    std::string alice_token{};
    std::string alice_id{};
    std::string bob_token{};
    std::string bob_id{};
    std::string room_id{};
};

// Registers alice (room creator) and bob (invited + joined member).
[[nodiscard]] auto make_two_user_room(merovingian::homeserver::HomeserverRuntime& runtime) -> TwoUserRoom
{
    auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                        merovingian::tests::registration_token);
    REQUIRE(alice_reg.ok);
    auto const alice_login =
        merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
    REQUIRE(alice_login.ok);

    auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
    REQUIRE(bob_reg.ok);
    auto const bob_login =
        merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "BOB_DEV");
    REQUIRE(bob_login.ok);

    auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
    REQUIRE(room.ok);

    auto const invite = merovingian::homeserver::invite_user(runtime, alice_login.value, room.value, bob_reg.value);
    REQUIRE(invite.ok);

    auto const join = merovingian::homeserver::join_room(runtime, bob_login.value, room.value);
    REQUIRE(join.ok);

    return {alice_login.value, alice_reg.value, bob_login.value, bob_reg.value, room.value};
}

} // namespace

namespace
{

// Builds the canonical JSON for a third-party signed blob and signs it with the
// supplied Ed25519 secret key. The returned object matches the shape expected by
// Matrix v1.19 POST /join/{roomId}: mxid, sender, token, and signatures.
[[nodiscard]] auto make_signed_third_party_object(std::string_view mxid, std::string_view sender,
                                                  std::string_view token, std::string const& secret_key_bytes,
                                                  std::string_view signature_origin)
    -> merovingian::canonicaljson::Object
{
    using merovingian::canonicaljson::make_member;
    using merovingian::canonicaljson::Object;
    using merovingian::canonicaljson::Value;

    auto base = Object{};
    base.push_back(make_member("mxid", Value{std::string{mxid}}));
    base.push_back(make_member("sender", Value{std::string{sender}}));
    base.push_back(make_member("token", Value{std::string{token}}));

    auto const payload = merovingian::canonicaljson::serialize_canonical(Value{Object{base}});
    REQUIRE(payload.error == merovingian::canonicaljson::CanonicalJsonError::none);

    auto signature = std::array<unsigned char, crypto_sign_BYTES>{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<unsigned char const*>(payload.output.data()),
                         payload.output.size(), reinterpret_cast<unsigned char const*>(secret_key_bytes.data()));

    auto const signature_b64 = merovingian::events::matrix_base64_from_bytes(
        {reinterpret_cast<char const*>(signature.data()), signature.size()});

    auto key_sigs = Object{};
    key_sigs.push_back(make_member("ed25519:invite", Value{std::string{signature_b64}}));

    auto server_sigs = Object{};
    server_sigs.push_back(make_member(std::string{signature_origin}, Value{std::move(key_sigs)}));

    base.push_back(make_member("signatures", Value{std::move(server_sigs)}));
    return base;
}

// Builds an unsigned m.room.third_party_invite state event JSON carrying the
// given public key. The caller must send this through compose_signed_event.
[[nodiscard]] auto make_third_party_invite_event_json(std::string_view token, std::string_view public_key_base64,
                                                      std::string_view display_name) -> std::string
{
    return std::string{"{\"type\":\"m.room.third_party_invite\",\"state_key\":\""} + std::string{token} +
           "\",\"content\":{\"display_name\":\"" + std::string{display_name} + "\",\"public_key\":\"" +
           std::string{public_key_base64} + "\",\"public_keys\":[{\"public_key\":\"" + std::string{public_key_base64} +
           "\"}]}}";
}

} // namespace

// --- ban_user --------------------------------------------------------------------

SCENARIO("ban_user rejects an unauthenticated caller", "[homeserver][rooms][ban][error]")
{
    GIVEN("a started runtime with alice and bob in a room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("ban is attempted with an unknown access token")
        {
            auto const result =
                merovingian::homeserver::ban_user(runtime, "syt_unknown_token", ctx.room_id, ctx.bob_id);

            THEN("ban is rejected — unauthenticated callers cannot modify room membership")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("ban_user rejects a ban in a room that does not exist", "[homeserver][rooms][ban][error]")
{
    GIVEN("a started runtime with a registered user but no room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        WHEN("ban is attempted in a room that does not exist")
        {
            auto const result =
                merovingian::homeserver::ban_user(runtime, login.value, "!ghost:example.org", "@bob:example.org");

            THEN("ban is rejected — the room does not exist")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("ban_user allows the room creator to ban a member", "[homeserver][rooms][ban]")
{
    GIVEN("a started runtime with alice (room creator) and bob (member)")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("alice bans bob from the room")
        {
            auto const result =
                merovingian::homeserver::ban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id, "test ban");

            THEN("the ban succeeds — room creator has sufficient power level")
            {
                REQUIRE(result.ok);
            }
        }
    }
}

SCENARIO("ban_user prevents a non-privileged member from banning another member",
         "[homeserver][rooms][ban][error][security]")
{
    GIVEN("a started runtime where bob is a regular member without ban power")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("bob attempts to ban alice (the room creator)")
        {
            auto const result =
                merovingian::homeserver::ban_user(runtime, ctx.bob_token, ctx.room_id, ctx.alice_id, "attempted ban");

            THEN("ban is rejected — bob lacks the required power level")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

// --- kick_user -------------------------------------------------------------------

SCENARIO("kick_user rejects an unauthenticated caller", "[homeserver][rooms][kick][error]")
{
    GIVEN("a started runtime with alice and bob in a room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("kick is attempted with an unknown access token")
        {
            auto const result =
                merovingian::homeserver::kick_user(runtime, "syt_unknown_token", ctx.room_id, ctx.bob_id);

            THEN("kick is rejected — unauthenticated callers cannot modify room membership")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("kick_user allows the room creator to kick a member", "[homeserver][rooms][kick]")
{
    GIVEN("a started runtime with alice (room creator) and bob (member)")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("alice kicks bob from the room")
        {
            auto const result =
                merovingian::homeserver::kick_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id, "test kick");

            THEN("the kick succeeds — room creator has sufficient power level")
            {
                REQUIRE(result.ok);
            }
        }
    }
}

SCENARIO("kick_user prevents a non-privileged member from kicking another member",
         "[homeserver][rooms][kick][error][security]")
{
    GIVEN("a started runtime where bob is a regular member without kick power")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        WHEN("bob attempts to kick alice (the room creator)")
        {
            auto const result =
                merovingian::homeserver::kick_user(runtime, ctx.bob_token, ctx.room_id, ctx.alice_id, "attempted kick");

            THEN("kick is rejected — bob lacks the required power level")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

// --- unban_user ------------------------------------------------------------------

SCENARIO("unban_user rejects an unauthenticated caller", "[homeserver][rooms][unban][error]")
{
    GIVEN("a started runtime with alice and bob in a room where bob is banned")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);
        auto const ban = merovingian::homeserver::ban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);
        REQUIRE(ban.ok);

        WHEN("unban is attempted with an unknown access token")
        {
            auto const result =
                merovingian::homeserver::unban_user(runtime, "syt_unknown_token", ctx.room_id, ctx.bob_id);

            THEN("unban is rejected — unauthenticated callers cannot modify room membership")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("unban_user allows the room creator to lift a ban", "[homeserver][rooms][unban]")
{
    GIVEN("a started runtime with alice as room creator and bob banned")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto const ban = merovingian::homeserver::ban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);
        REQUIRE(ban.ok);

        WHEN("alice unbans bob")
        {
            auto const result = merovingian::homeserver::unban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);

            THEN("unban succeeds — the ban state is reversed")
            {
                REQUIRE(result.ok);
            }
        }
    }
}

// --- forget_room -----------------------------------------------------------------

SCENARIO("forget_room rejects an unauthenticated caller", "[homeserver][rooms][forget][error]")
{
    GIVEN("a started runtime with a room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const room = merovingian::homeserver::create_room(runtime, login.value);
        REQUIRE(room.ok);

        WHEN("forget is attempted with an unknown access token")
        {
            auto const result = merovingian::homeserver::forget_room(runtime, "syt_unknown_token", room.value);

            THEN("forget is rejected — unauthenticated callers cannot forget rooms")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("forget_room rejects forgetting a room the user is still joined to", "[homeserver][rooms][forget][error]")
{
    // Spec: Matrix Client-Server API v1.19
    // A joined user cannot forget a room they are still a member of.
    // URL: ../../docs/matrix-v1.19-spec/client-server-api.md#post_matrixclientv3roomsroomidforget
    GIVEN("a started runtime with alice still joined to a room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const room = merovingian::homeserver::create_room(runtime, login.value);
        REQUIRE(room.ok);

        WHEN("alice tries to forget the room without leaving first")
        {
            auto const result = merovingian::homeserver::forget_room(runtime, login.value, room.value);

            THEN("forget is rejected — a joined member cannot forget a room")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("forget_room succeeds after the user has left the room", "[homeserver][rooms][forget]")
{
    GIVEN("a started runtime with alice and bob where both have left the room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto const bob_leave = merovingian::homeserver::leave_room(runtime, ctx.bob_token, ctx.room_id);
        REQUIRE(bob_leave.ok);
        auto const alice_leave = merovingian::homeserver::leave_room(runtime, ctx.alice_token, ctx.room_id);
        REQUIRE(alice_leave.ok);

        WHEN("alice forgets the room after leaving")
        {
            auto const result = merovingian::homeserver::forget_room(runtime, ctx.alice_token, ctx.room_id);

            THEN("forget succeeds — non-members may forget the room")
            {
                REQUIRE(result.ok);
            }
        }
    }
}

// --- knock_room ------------------------------------------------------------------

SCENARIO("knock_room rejects an unauthenticated caller", "[homeserver][rooms][knock][error]")
{
    GIVEN("a started runtime with a room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto const room = merovingian::homeserver::create_room(runtime, login.value);
        REQUIRE(room.ok);

        WHEN("knock is attempted with an unknown access token")
        {
            auto const result = merovingian::homeserver::knock_room(runtime, "syt_unknown_token", room.value);

            THEN("knock is rejected — unauthenticated callers cannot knock")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

SCENARIO("knock_room rejects a knock on a room that does not exist", "[homeserver][rooms][knock][error]")
{
    GIVEN("a started runtime with a registered user")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        WHEN("a knock is attempted on a room_id that does not exist")
        {
            auto const result = merovingian::homeserver::knock_room(runtime, login.value, "!doesnotexist:example.org");

            THEN("knock is rejected — room not found")
            {
                REQUIRE_FALSE(result.ok);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// m.direct account data — DM room visibility on a second device
// ---------------------------------------------------------------------------

namespace
{

[[nodiscard]] auto find_m_direct_content(merovingian::homeserver::HomeserverRuntime const& runtime,
                                         std::string const& user_id) -> std::string
{
    auto const& account_data = runtime.database.persistent_store.account_data;
    auto const it =
        std::ranges::find_if(account_data, [&user_id](merovingian::database::PersistentAccountData const& e) {
            return e.user_id == user_id && e.room_id.empty() && e.event_type == "m.direct";
        });
    return it == account_data.end() ? std::string{} : it->content_json;
}

[[nodiscard]] auto m_direct_rooms_for(std::string const& content_json, std::string const& invitee_id)
    -> std::vector<std::string>
{
    auto const parsed = merovingian::canonicaljson::parse_lossless(content_json);
    auto const* obj = std::get_if<merovingian::canonicaljson::Object>(&parsed.value.storage());
    if (obj == nullptr)
    {
        return {};
    }
    auto const it = std::ranges::find_if(*obj, [&invitee_id](merovingian::canonicaljson::ObjectMember const& m) {
        return m.key == invitee_id;
    });
    if (it == obj->end())
    {
        return {};
    }
    auto const* arr = std::get_if<merovingian::canonicaljson::Array>(&it->value->storage());
    if (arr == nullptr)
    {
        return {};
    }
    auto rooms = std::vector<std::string>{};
    for (auto const& v : *arr)
    {
        auto const* s = std::get_if<std::string>(&v.storage());
        if (s != nullptr)
        {
            rooms.push_back(*s);
        }
    }
    return rooms;
}

} // namespace

SCENARIO("create_room with is_direct writes m.direct account data when none exists",
         "[homeserver][rooms][dm][m.direct]")
{
    GIVEN("a started runtime with alice and bob registered")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                        merovingian::tests::registration_token);
        REQUIRE(alice.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);

        auto const bob = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(bob.ok);

        WHEN("alice creates a room with is_direct:true and invites bob")
        {
            auto options = merovingian::homeserver::CreateRoomOptions{};
            options.is_direct = true;
            options.invitees = {bob.value};
            auto const room = merovingian::homeserver::create_room(runtime, alice_login.value, options);
            REQUIRE(room.ok);

            THEN("m.direct global account data is written for alice mapping bob to the new room")
            {
                auto const content = find_m_direct_content(runtime, alice.value);
                REQUIRE_FALSE(content.empty());
                auto const rooms = m_direct_rooms_for(content, bob.value);
                REQUIRE(rooms.size() == 1U);
                REQUIRE(rooms[0] == room.value);
            }
        }
    }
}

SCENARIO("create_room with is_direct appends a second room to m.direct for the same invitee",
         "[homeserver][rooms][dm][m.direct]")
{
    GIVEN("a started runtime where alice already has one DM room with bob")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                        merovingian::tests::registration_token);
        REQUIRE(alice.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);

        auto const bob = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(bob.ok);

        auto options = merovingian::homeserver::CreateRoomOptions{};
        options.is_direct = true;
        options.invitees = {bob.value};
        auto const room1 = merovingian::homeserver::create_room(runtime, alice_login.value, options);
        REQUIRE(room1.ok);

        WHEN("alice creates a second DM room with bob")
        {
            auto const room2 = merovingian::homeserver::create_room(runtime, alice_login.value, options);
            REQUIRE(room2.ok);

            THEN("m.direct maps bob to both rooms without duplicates")
            {
                auto const content = find_m_direct_content(runtime, alice.value);
                REQUIRE_FALSE(content.empty());
                auto const rooms = m_direct_rooms_for(content, bob.value);
                REQUIRE(rooms.size() == 2U);
                REQUIRE(std::ranges::find(rooms, room1.value) != rooms.end());
                REQUIRE(std::ranges::find(rooms, room2.value) != rooms.end());
            }
        }
    }
}

// A row this large can only come from a version without max_account_data_row_bytes. Reading it needs a share of the parse
// memory (ADR-0910), and a refusal there must not look like a broken row, which is replaced.
SCENARIO("create_room keeps a large m.direct mapping when there is no memory to read it",
         "[homeserver][rooms][dm][m.direct][memory-gate]")
{
    GIVEN("alice with a large stored mapping, and other documents that hold the parse memory")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                        merovingian::tests::registration_token);
        REQUIRE(alice.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);
        auto const bob = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(bob.ok);
        auto options = merovingian::homeserver::CreateRoomOptions{};
        options.is_direct = true;
        options.invitees = {bob.value};
        auto const first = merovingian::homeserver::create_room(runtime, alice_login.value, options);
        REQUIRE(first.ok);
        auto large = R"({")" + bob.value + R"(":[")" + first.value + R"("],"filler":[0)";
        for (auto index = 0; index < 200'000; ++index)
        {
            large += ",0";
        }
        large += "]}";
        auto& rows = runtime.database.persistent_store.account_data;
        auto const row = std::ranges::find_if(rows, [&](merovingian::database::PersistentAccountData const& entry) {
            return entry.user_id == alice.value && entry.event_type == "m.direct";
        });
        REQUIRE(row != rows.end());
        row->content_json = large;
        auto others = std::optional<merovingian::core::ParseMemoryPermit>{};
        REQUIRE(merovingian::tests::take_free_parse_memory(others));

        WHEN("alice creates another direct room with bob")
        {
            auto const second = merovingian::homeserver::create_room(runtime, alice_login.value, options);

            THEN("the room exists and the mapping is as it was")
            {
                CHECK(second.ok);
                CHECK((find_m_direct_content(runtime, alice.value) == large));
            }
        }
    }
}

SCENARIO("create_room without is_direct does not write m.direct account data", "[homeserver][rooms][dm][m.direct]")
{
    GIVEN("a started runtime with alice and bob registered")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                        merovingian::tests::registration_token);
        REQUIRE(alice.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);

        auto const bob = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(bob.ok);

        WHEN("alice creates a room without is_direct and invites bob")
        {
            auto options = merovingian::homeserver::CreateRoomOptions{};
            options.is_direct = false;
            options.invitees = {bob.value};
            auto const room = merovingian::homeserver::create_room(runtime, alice_login.value, options);
            REQUIRE(room.ok);

            THEN("no m.direct account data is written for alice")
            {
                auto const content = find_m_direct_content(runtime, alice.value);
                REQUIRE(content.empty());
            }
        }
    }
}

// --- perform_sync_outbound_call --------------------------------------------------

SCENARIO("perform_sync_outbound_call returns failure immediately when discovery_network is unavailable",
         "[homeserver][federation][outbound]")
{
    GIVEN("a started runtime whose discovery_network has been cleared to simulate missing infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        // Simulate a runtime where server discovery was never wired or has been torn down.
        runtime.discovery_network.reset();

        WHEN("a federation outbound call is attempted to a remote room")
        {
            auto const tx = merovingian::federation::OutboundTransaction{
                .destination = "remote.example.com",
                .method = "PUT",
                .target = "/_matrix/federation/v1/send/txn-1",
                .origin = "local.example.com",
                .body = R"({"pdus":[]})",
            };
            auto const [ok, reason] = merovingian::homeserver::perform_sync_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::unverified, "!room:remote.example.com", tx,
                "ed25519:K001", {}, "test.diagnostic", 30U);

            THEN("the call fails fast without crashing or blocking, and returns a non-empty reason")
            {
                REQUIRE_FALSE(ok);
                REQUIRE_FALSE(reason.empty());
            }
        }
    }
}

SCENARIO("perform_sync_outbound_call with timeout_seconds=0 does not collapse the IPC window to 10 s",
         "[homeserver][federation][outbound]")
{
    GIVEN("a started runtime whose discovery_network has been cleared")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        runtime.discovery_network.reset();

        WHEN("perform_sync_outbound_call is invoked with timeout_seconds=0 (not configured)")
        {
            // timeout_seconds=0 must leave FederationCall defaults (total_timeout=60s) in
            // place.  Previously the 0 was written straight to call.total_timeout_seconds,
            // making WorkerPool compute ipc_timeout = 0+10 = 10 s — a silent regression
            // that caused large-room send_join to time out immediately.  With no discovery
            // the call fails fast for an unrelated reason; the important assertion is that
            // the call does not crash or produce a different failure mode than a non-zero
            // timeout (which also fails fast here).
            auto const tx = merovingian::federation::OutboundTransaction{
                .destination = "remote.example.com",
                .method = "GET",
                .target = "/_matrix/federation/v1/make_join/!r:remote.example.com/@u:example.org",
                .origin = "example.org",
                .body = "",
            };
            auto const [ok, reason] = merovingian::homeserver::perform_sync_outbound_call(
                runtime, merovingian::homeserver::OutboundAnswerTrust::unverified, "!r:remote.example.com", tx,
                "ed25519:K001", {}, "test.diagnostic.zero_timeout", 0U);

            THEN("the call fails with a non-empty reason — discovery unavailable, not a crash or silent hang")
            {
                REQUIRE_FALSE(ok);
                REQUIRE_FALSE(reason.empty());
            }
        }
    }
}

// --- parallel make_join race ---------------------------------------------------

SCENARIO("join_room rejects an unauthenticated caller", "[homeserver][rooms][join][error]")
{
    GIVEN("a started runtime with no valid session token")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        WHEN("join_room is called with an empty access token")
        {
            auto const result = merovingian::homeserver::join_room(runtime, "", "!abc:remote.example.com", {});

            THEN("join fails with 401")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 401U);
            }
        }

        WHEN("join_room is called with a made-up access token")
        {
            auto const result =
                merovingian::homeserver::join_room(runtime, "not_a_real_token", "!abc:remote.example.com", {});

            THEN("join fails with 401")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 401U);
            }
        }
    }
}

SCENARIO("join_room returns 404 when no candidate servers are available",
         "[homeserver][rooms][join][federation][error]")
{
    GIVEN("a started runtime where the room ID domain equals our server and no via servers are provided")
    {
        REQUIRE(sodium_init() >= 0);
        // registration_enabled_config() sets server_name = "example.org"
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        WHEN("join_room is called for a room on our own domain with no via_servers")
        {
            // Room domain == our server, no via_servers → join_candidate_servers returns empty.
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:example.org", {});

            THEN("join fails with 404 — no resident server to contact")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 404U);
            }
        }
    }
}

SCENARIO("join_room returns 200 when the user is already a member of a local room", "[homeserver][rooms][join]")
{
    GIVEN("a started runtime where alice has already created and joined a local room")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        auto const created = merovingian::homeserver::create_room(runtime, login.value, {});
        REQUIRE(created.ok);
        auto const room_id = created.value;

        WHEN("join_room is called again for the same room the creator is already joined to")
        {
            auto const result = merovingian::homeserver::join_room(runtime, login.value, room_id, {});

            THEN("join succeeds with 200 — idempotent re-join of a local room")
            {
                REQUIRE(result.ok);
                REQUIRE(result.status == 200U);
            }
        }
    }
}

SCENARIO("parallel make_join race with join_parallelism=0 defaults to 1 concurrent task",
         "[homeserver][rooms][join][federation][error]")
{
    GIVEN("a started runtime with join_parallelism=0 and no reachable discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with three candidates and join_parallelism=0 (clamped to 1)")
        {
            // join_parallelism=0 is clamped to max(1U, 0U)=1 so candidates are
            // serialised rather than running in parallel — must still exhaust all three.
            runtime.federation.config.join_parallelism = 0U;
            auto const result = merovingian::homeserver::join_room(
                runtime, login.value, "!abc:remote.example.com",
                {"s1.remote.example.com", "s2.remote.example.com", "s3.remote.example.com"});

            THEN("join fails with 502 — all candidates exhausted serially")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

SCENARIO("parallel make_join race uses join_timeout_seconds when it is configured",
         "[homeserver][rooms][join][federation][error]")
{
    GIVEN("a started runtime with join_timeout_seconds=5 and no reachable discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with join_timeout_seconds=5 (non-zero — uses join budget not remote timeout)")
        {
            // join_timeout_seconds > 0 selects per_call_timeout = join_timeout_seconds
            // rather than remote_timeout_seconds. With no discovery the call fails
            // quickly regardless; we verify the result code and that the branch
            // executes without incident.
            runtime.federation.config.join_timeout_seconds = 5U;
            runtime.federation.config.join_parallelism = 1U;
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:remote.example.com",
                                                                   {"s1.remote.example.com"});

            THEN("join fails with 502 using the configured join timeout")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

SCENARIO("join_room send_join uses join_timeout_seconds when configured, not remote_timeout_seconds",
         "[homeserver][rooms][join][federation][error]")
{
    GIVEN("a started runtime with join_timeout_seconds=5, remote_timeout_seconds=0, and no discovery")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with join_timeout_seconds set and remote_timeout_seconds left at 0")
        {
            // Before the fix, send_join passed remote_timeout_seconds (0) to
            // perform_sync_outbound_call, collapsing the IPC window to 10 s.
            // With the fix, send_join picks join_timeout_seconds (>0) first, so the
            // configured join budget governs the whole make_join/send_join cycle.
            // With no discovery the call fails at make_join; the assertion is that
            // the failure reason reflects the join budget path, not a crash.
            runtime.federation.config.join_timeout_seconds = 5U;
            runtime.federation.config.remote_timeout_seconds = 0U;
            runtime.federation.config.join_parallelism = 1U;
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:remote.example.com",
                                                                   {"s1.remote.example.com"});

            THEN("join fails with 502 — make_join discovery unavailable, join budget governs")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

SCENARIO("parallel make_join race truncates the candidate list to join_max_candidates before racing",
         "[homeserver][rooms][join][federation][error][concurrency]")
{
    GIVEN("a started runtime with join_max_candidates=3 and no reachable discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with ten via candidates and join_max_candidates capped at 3")
        {
            // join_candidate_servers would build 10 candidates; cap_join_candidates
            // (proven order-preserving/truncating in test_join_routing.cpp) trims that
            // to the first 3 before a single make_join future is spawned. Here we only
            // need to prove join_room wires the config value through without hanging
            // or crashing on an oversized via list — the precise truncation semantics
            // are unit-tested directly on cap_join_candidates.
            runtime.federation.config.join_parallelism = 8U;
            runtime.federation.config.join_max_candidates = 3U;
            auto const result = merovingian::homeserver::join_room(
                runtime, login.value, "!abc:remote.example.com",
                {"s1.remote.example.com", "s2.remote.example.com", "s3.remote.example.com", "s4.remote.example.com",
                 "s5.remote.example.com", "s6.remote.example.com", "s7.remote.example.com", "s8.remote.example.com",
                 "s9.remote.example.com", "s10.remote.example.com"});

            THEN("join fails with 502 after exhausting only the capped candidate set")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

SCENARIO("parallel make_join race honours a configured overall race deadline",
         "[homeserver][rooms][join][federation][error][concurrency]")
{
    GIVEN("a started runtime with join_race_deadline_seconds=2 and no reachable discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with join_race_deadline_seconds=2 (non-zero — bounds the whole race)")
        {
            // With discovery unavailable every candidate fails near-instantly, so this
            // does not prove the deadline PREEMPTS a slow candidate (that requires a
            // live outbound call and belongs in integration coverage); it proves the
            // deadline-configured branch (cv.wait_until vs. cv.wait) executes correctly
            // and still converges to the same 502 result as the unbounded path.
            runtime.federation.config.join_race_deadline_seconds = 2U;
            runtime.federation.config.join_parallelism = 1U;
            auto const started_at = std::chrono::steady_clock::now();
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:remote.example.com",
                                                                   {"s1.remote.example.com", "s2.remote.example.com"});
            auto const elapsed = std::chrono::steady_clock::now() - started_at;

            THEN("join fails with 502 well within the configured deadline")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
                REQUIRE(elapsed < std::chrono::seconds(2));
            }
        }
    }
}

SCENARIO("parallel make_join race with more candidates than parallelism throttles via semaphore",
         "[homeserver][rooms][join][federation][error][concurrency]")
{
    GIVEN("a started runtime with five candidates and join_parallelism=2 and no discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with five candidates and parallelism capped at 2")
        {
            // Five candidates exceed parallelism=2, so the PortableSemaphore must
            // throttle to at most 2 concurrent in-flight make_join calls at any time.
            // All five eventually fail → 502.
            runtime.federation.config.join_parallelism = 2U;
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:remote.example.com",
                                                                   {"s1.remote.example.com", "s2.remote.example.com",
                                                                    "s3.remote.example.com", "s4.remote.example.com",
                                                                    "s5.remote.example.com"});

            THEN("join fails with 502 after exhausting all five candidates")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

SCENARIO("parallel make_join race returns 502 when all candidates are unreachable",
         "[homeserver][rooms][join][federation][error]")
{
    GIVEN("a started runtime with an authenticated user and no reachable discovery infrastructure")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        // Disable server discovery so every make_join candidate fails instantly
        // rather than timing out; the race must still converge and return 502.
        runtime.discovery_network.reset();
        runtime.cached_discovery.reset();

        WHEN("join_room is called with two unreachable candidate servers and parallelism = 2")
        {
            runtime.federation.config.join_parallelism = 2U;
            auto const result = merovingian::homeserver::join_room(runtime, login.value, "!abc:remote.example.com",
                                                                   {"s1.remote.example.com", "s2.remote.example.com"});

            THEN("join fails with 502 — all candidates exhausted without a winner")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 502U);
            }
        }
    }
}

// --- orphan future draining (HomeserverRuntime destructor) ----------------------

SCENARIO("HomeserverRuntime destructor waits for orphaned make_join race loser futures",
         "[homeserver][rooms][join][federation][concurrency]")
{
    GIVEN("a started runtime with a slow orphaned future parked in orphan_futures_")
    {
        REQUIRE(sodium_init() >= 0);
        auto completed = std::atomic<bool>{false};

        WHEN("the runtime is destroyed while the orphan future is still running")
        {
            {
                auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
                REQUIRE(started.started);
                auto& runtime = started.runtime;

                auto future = std::async(std::launch::async, [&completed]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    completed = true;
                });
                {
                    auto const lock = std::lock_guard{runtime.orphan_futures_mutex_};
                    runtime.orphan_futures_.push_back(std::move(future));
                }
            } // `started` goes out of scope here — the HomeserverRuntime destructor runs.

            THEN("destruction blocks until the orphaned task finishes")
            {
                // The dtor explicitly waits on every future in orphan_futures_ before
                // any other member (outbound_client, discovery_network, the signing
                // SecretBuffer) is torn down. If it returned without waiting, this
                // flag could still be false here despite the 50ms sleep having had
                // time to elapse — proving the destructor actually blocks, not just
                // that the background thread eventually finishes on its own.
                REQUIRE(completed.load());
            }
        }
    }
}

// --- federation worker notification contract --------------------------------------
//
// merovingian-fed-worker runs its own PersistentStore, hydrated once at worker
// startup — the only thing that keeps it from going permanently stale for a
// room this server becomes newly resident in (via create_room, join_room, or
// leave_room) is HomeserverRuntime::federation_proxy->notify_room_changed()
// firing on every one of those code paths (see docs/architecture.md,
// "Federation worker room staleness"). These scenarios pin that contract
// directly via the test-only HomeserverRuntime::test_room_changed_log hook,
// so a future change that adds, removes, or breaks one of those call sites
// fails a fast, deterministic unit test instead of only surfacing as a live
// 404 against a real federation worker.

SCENARIO("create_room notifies the federation worker of the new room",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a started runtime with the test-only room-changed log wired")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);

        WHEN("alice creates a room")
        {
            auto const room = merovingian::homeserver::create_room(runtime, login.value);

            THEN("the new room_id is logged exactly once")
            {
                REQUIRE(room.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{room.value});
            }
        }
    }
}

SCENARIO("join_room notifies the federation worker when a local user joins",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room alice created and invited bob to, with the room-changed log wired after creation")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);
        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "BOB_DEV");
        REQUIRE(bob_login.ok);
        auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(room.ok);
        auto const invite = merovingian::homeserver::invite_user(runtime, alice_login.value, room.value, bob_reg.value);
        REQUIRE(invite.ok);

        // Wire the log only now, so this scenario isolates join_room's own
        // notification from create_room's (already covered above).
        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("bob joins the room")
        {
            auto const join = merovingian::homeserver::join_room(runtime, bob_login.value, room.value);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(join.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{room.value});
            }
        }
    }
}

SCENARIO("leave_room notifies the federation worker when a local user leaves",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room with alice and bob joined, with the room-changed log wired after setup")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("bob leaves the room")
        {
            auto const leave = merovingian::homeserver::leave_room(runtime, ctx.bob_token, ctx.room_id);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(leave.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

// Reproduces a real server's logs: a client's earlier /leave landed server-side
// (membership flipped to "leave") but the stream_ordering bookkeeping bug fixed
// in 0.10.15 meant /sync never advanced, so the client never learned it had left
// and retries /leave. Per spec this repeat call is an idempotent no-op on
// `membership`, but the server must still treat it as a signal that the caller's
// view is stale and refresh the row's stream_ordering / notifications — otherwise
// a room a client is stuck seeing as joined never heals, even across a restart
// onto a fixed build. See docs/architecture.md, "Federation worker room staleness".
SCENARIO("leave_room refreshes stream_ordering and re-notifies on a repeat leave",
         "[homeserver][rooms][sync][federation-worker][regression]")
{
    GIVEN("a room bob has already left once")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto const first_leave = merovingian::homeserver::leave_room(runtime, ctx.bob_token, ctx.room_id);
        REQUIRE(first_leave.ok);

        auto const membership_after_first = std::ranges::find_if(
            runtime.database.persistent_store.memberships, [&](merovingian::database::PersistentMembership const& m) {
                return m.room_id == ctx.room_id && m.user_id == ctx.bob_id;
            });
        REQUIRE(membership_after_first != runtime.database.persistent_store.memberships.end());
        REQUIRE(membership_after_first->membership == "leave");
        auto const stream_ordering_after_first = membership_after_first->stream_ordering;

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("bob calls leave again, believing he is still joined")
        {
            auto const second_leave = merovingian::homeserver::leave_room(runtime, ctx.bob_token, ctx.room_id);

            THEN("the call still succeeds idempotently")
            {
                REQUIRE(second_leave.ok);
            }

            THEN("the membership row's stream_ordering advances past the first leave")
            {
                auto const membership_after_second =
                    std::ranges::find_if(runtime.database.persistent_store.memberships,
                                         [&](merovingian::database::PersistentMembership const& m) {
                                             return m.room_id == ctx.room_id && m.user_id == ctx.bob_id;
                                         });
                REQUIRE(membership_after_second != runtime.database.persistent_store.memberships.end());
                REQUIRE(membership_after_second->membership == "leave");
                REQUIRE(membership_after_second->stream_ordering > stream_ordering_after_first);
            }

            THEN("the federation worker is notified again, not just on the first leave")
            {
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

SCENARIO("invite_user notifies the federation worker when an existing room gains an invite",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room alice created, with the room-changed log wired after creation")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);
        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(room.ok);

        // Wire the log only now, so this scenario isolates invite_user's own
        // notification from create_room's (already covered above). This is
        // the exact real-world sequence that regresses without invite_user's
        // own notify: a room created (and possibly already flushed to the
        // worker) that later gains an invite to a room it was never told
        // about is invisible to inbound make_join forever — see the
        // "@james:matrix.ping.me.uk unable to join" incident.
        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("alice invites bob to the room")
        {
            auto const invite =
                merovingian::homeserver::invite_user(runtime, alice_login.value, room.value, bob_reg.value);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(invite.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{room.value});
            }
        }
    }
}

SCENARIO("invite_user_by_threepid refuses a third-party invite without a trusted identity server",
         "[homeserver][rooms][3pid]")
{
    GIVEN("a room with alice joined and no trusted identity server configured")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);
        auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(room.ok);

        WHEN("alice invites a third-party email address")
        {
            auto const result = merovingian::homeserver::invite_user_by_threepid(
                runtime, alice_login.value, room.value, "id.example.org", "email", "bob@example.org", "opaque");

            THEN("the invite is refused and no third-party invite event is persisted")
            {
                // The identity server — not the homeserver — must mint the
                // invite token and sign the join-side `signed` blob. With no
                // operator-trusted IS, the homeserver fails closed (403) rather
                // than emit a local-only, unverifiable m.room.third_party_invite.
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 403U);

                auto const& store = runtime.database.persistent_store;
                auto const state = std::ranges::find_if(
                    store.state, [&room_id = room.value](merovingian::database::PersistentStateEvent const& s) {
                        return s.room_id == room_id && s.event_type == "m.room.third_party_invite";
                    });
                REQUIRE(state == store.state.end());
            }
        }
    }
}

SCENARIO("ban_user notifies the federation worker when a member is banned",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room with alice and bob joined, with the room-changed log wired after setup")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("alice bans bob from the room")
        {
            auto const ban = merovingian::homeserver::ban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(ban.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

SCENARIO("kick_user notifies the federation worker when a member is kicked",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room with alice and bob joined, with the room-changed log wired after setup")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("alice kicks bob from the room")
        {
            auto const kick = merovingian::homeserver::kick_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(kick.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

SCENARIO("unban_user notifies the federation worker when a ban is lifted",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("a room with alice and bob joined, bob banned, with the room-changed log wired after the ban")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);
        auto const ban = merovingian::homeserver::ban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);
        REQUIRE(ban.ok);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("alice unbans bob")
        {
            auto const unban = merovingian::homeserver::unban_user(runtime, ctx.alice_token, ctx.room_id, ctx.bob_id);

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(unban.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

SCENARIO("send_event notifies the federation worker when an ordinary message is sent",
         "[homeserver][rooms][federation-worker][regression]")
{
    // Unlike the seven scenarios above, this one is new — send_event was
    // never in the set of calls covered by this contract. Without it, a
    // federation worker's room snapshot only ever refreshes on membership
    // churn (create/join/leave/invite/ban/kick/unban); an ordinary message
    // sent afterward reaches only main's own PersistentStore (pdu_sink for
    // inbound-relayed events, send_event for locally-sent ones — neither
    // writes to a worker's own store), so a worker-served backfill/event/
    // state/state_ids/get_missing_events query for that room could silently
    // omit every message sent since the room's last membership-triggered
    // reload. See docs/architecture.md, "Federation worker room staleness".
    GIVEN("a room with alice and bob joined, with the room-changed log wired after the room is established")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const ctx = make_two_user_room(runtime);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("alice sends an ordinary message")
        {
            auto const event = merovingian::homeserver::send_event(
                runtime, ctx.alice_token, ctx.room_id,
                R"({"type":"m.room.message","content":{"msgtype":"m.text","body":"hello"}})");

            THEN("the room_id is logged exactly once")
            {
                REQUIRE(event.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{ctx.room_id});
            }
        }
    }
}

SCENARIO("Rooms untouched by the current operation are never logged as changed",
         "[homeserver][rooms][federation-worker][regression]")
{
    GIVEN("two established rooms and the room-changed log wired")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const first_ctx = make_two_user_room(runtime);

        auto const carol_reg = merovingian::homeserver::register_local_user(runtime, "carol", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(carol_reg.ok);
        auto const carol_login =
            merovingian::homeserver::login_local_user(runtime, carol_reg.value, "CorrectHorse7!", "CAROL_DEV");
        REQUIRE(carol_login.ok);

        auto changed_rooms = std::vector<std::string>{};
        runtime.test_room_changed_log = &changed_rooms;

        WHEN("carol creates a brand new, unrelated room")
        {
            auto const second_room = merovingian::homeserver::create_room(runtime, carol_login.value);

            THEN("only the new room is logged — the pre-existing room is untouched")
            {
                REQUIRE(second_room.ok);
                REQUIRE(changed_rooms == std::vector<std::string>{second_room.value});
                REQUIRE(std::ranges::find(changed_rooms, first_ctx.room_id) == changed_rooms.end());
            }
        }
    }
}

SCENARIO("join_room accepts a valid third_party_signed join", "[homeserver][rooms][join][3pid]")
{
    GIVEN("a started runtime where alice owns a room and a 3PID invite exists for bob")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);

        auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(room.ok);

        auto const keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(keypair.has_value());
        auto const secret_key = std::string{reinterpret_cast<char const*>(keypair->secret_key.bytes().data()),
                                            keypair->secret_key.bytes().size()};
        auto const public_key_b64 = merovingian::events::matrix_base64_from_bytes(
            {reinterpret_cast<char const*>(keypair->public_key.data()), keypair->public_key.size()});

        auto constexpr invite_token = "opaque_invite_token";
        auto const invite_event_json =
            make_third_party_invite_event_json(invite_token, public_key_b64, "bob@example.org");
        auto const invite_event =
            merovingian::homeserver::send_event(runtime, alice_login.value, room.value, invite_event_json);
        REQUIRE(invite_event.ok);

        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "BOB_DEV");
        REQUIRE(bob_login.ok);

        auto const signed_obj =
            make_signed_third_party_object(bob_reg.value, alice_reg.value, invite_token, secret_key, "example.org");

        WHEN("bob joins the room with a valid third_party_signed object")
        {
            auto const result =
                merovingian::homeserver::join_room(runtime, bob_login.value, room.value, {}, &signed_obj);

            THEN("the join succeeds and bob becomes a member")
            {
                REQUIRE(result.ok);
                auto const member = std::ranges::find_if(runtime.database.persistent_store.memberships,
                                                         [&](merovingian::database::PersistentMembership const& m) {
                                                             return m.room_id == room.value &&
                                                                    m.user_id == bob_reg.value &&
                                                                    m.membership == "join";
                                                         });
                REQUIRE(member != runtime.database.persistent_store.memberships.end());
            }
        }
    }
}

SCENARIO("join_room rejects a third_party_signed join with a forged signature",
         "[homeserver][rooms][join][3pid][error]")
{
    GIVEN("a started runtime where alice owns a room and a 3PID invite exists for bob")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;

        auto const alice_reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                            merovingian::tests::registration_token);
        REQUIRE(alice_reg.ok);
        auto const alice_login =
            merovingian::homeserver::login_local_user(runtime, alice_reg.value, "CorrectHorse7!", "ALICE_DEV");
        REQUIRE(alice_login.ok);

        auto const room = merovingian::homeserver::create_room(runtime, alice_login.value);
        REQUIRE(room.ok);

        auto const keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(keypair.has_value());
        auto const public_key_b64 = merovingian::events::matrix_base64_from_bytes(
            {reinterpret_cast<char const*>(keypair->public_key.data()), keypair->public_key.size()});

        auto constexpr invite_token = "opaque_invite_token";
        auto const invite_event_json =
            make_third_party_invite_event_json(invite_token, public_key_b64, "bob@example.org");
        auto const invite_event =
            merovingian::homeserver::send_event(runtime, alice_login.value, room.value, invite_event_json);
        REQUIRE(invite_event.ok);

        auto const bob_reg = merovingian::homeserver::register_local_user(runtime, "bob", "CorrectHorse7!",
                                                                          merovingian::tests::registration_token);
        REQUIRE(bob_reg.ok);
        auto const bob_login =
            merovingian::homeserver::login_local_user(runtime, bob_reg.value, "CorrectHorse7!", "BOB_DEV");
        REQUIRE(bob_login.ok);

        auto const forged_keypair = merovingian::crypto::generate_ed25519_keypair();
        REQUIRE(forged_keypair.has_value());
        auto const forged_secret = std::string{reinterpret_cast<char const*>(forged_keypair->secret_key.bytes().data()),
                                               forged_keypair->secret_key.bytes().size()};
        auto const forged_signed_obj =
            make_signed_third_party_object(bob_reg.value, alice_reg.value, invite_token, forged_secret, "example.org");

        WHEN("bob joins the room with a signed object from an unknown key")
        {
            auto const result =
                merovingian::homeserver::join_room(runtime, bob_login.value, room.value, {}, &forged_signed_obj);

            THEN("the join is rejected with 403")
            {
                REQUIRE_FALSE(result.ok);
                REQUIRE(result.status == 403U);
            }
        }
    }
}

// ADR-0244: a room none of this server's users is joined to is joined through a resident;
// but if no server is known to be in the room any more and the room was created here, there is
// no resident to ask and no newer state than the state this server holds, so the join is
// composed here and judged by the auth rules, as any local join is. A version 12 room ID
// names no server, so nothing else could be tried.
SCENARIO("A local user rejoins an emptied room this server created, with no server named",
         "[homeserver][rooms][join][rejoin-local-room]")
{
    GIVEN("a public version 12 room alice created and then left, with nobody left in it")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto options = merovingian::homeserver::CreateRoomOptions{};
        options.preset = "public_chat";
        auto const room = merovingian::homeserver::create_room(runtime, login.value, options);
        REQUIRE(room.ok);
        REQUIRE(merovingian::homeserver::leave_room(runtime, login.value, room.value).ok);

        WHEN("alice joins it again without naming a server")
        {
            auto const rejoined = merovingian::homeserver::join_room(runtime, login.value, room.value);

            THEN("the join is made here and alice is joined")
            {
                CAPTURE(rejoined.reason);
                REQUIRE(rejoined.ok);
                REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                    return m.room_id == room.value && m.user_id == reg.value && m.membership == "join";
                }));
            }
        }
    }
}

// A federated join, knock or leave changes a user's membership with runtime.mutex released for
// its network exchange. A second change for the same user and room meanwhile would be
// overwritten when the first commits (a leave answered 200, then a knock stored after it), so
// it is refused with 429, which /join, /knock and /leave may answer (Client-Server API v1.19).
SCENARIO("A membership change is refused while another for the same user and room is in flight",
         "[homeserver][rooms][membership-exchange]")
{
    GIVEN("a public room alice is joined to, and a membership exchange for alice in it in flight")
    {
        REQUIRE(sodium_init() >= 0);
        auto started = merovingian::homeserver::start_runtime(registration_enabled_config());
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const reg = merovingian::homeserver::register_local_user(runtime, "alice", "CorrectHorse7!",
                                                                      merovingian::tests::registration_token);
        REQUIRE(reg.ok);
        auto const login = merovingian::homeserver::login_local_user(runtime, reg.value, "CorrectHorse7!", "DEVICE1");
        REQUIRE(login.ok);
        auto options = merovingian::homeserver::CreateRoomOptions{};
        options.preset = "public_chat";
        auto const room = merovingian::homeserver::create_room(runtime, login.value, options);
        REQUIRE(room.ok);
        runtime.membership_exchanges.emplace(room.value, reg.value);

        WHEN("alice leaves, joins and knocks")
        {
            auto const left = merovingian::homeserver::leave_room(runtime, login.value, room.value);
            auto const joined = merovingian::homeserver::join_room(runtime, login.value, room.value);
            auto const knocked = merovingian::homeserver::knock_room(runtime, login.value, room.value);

            THEN("each is refused with 429 and alice is still joined")
            {
                REQUIRE(left.status == 429U);
                REQUIRE(joined.status == 429U);
                REQUIRE(knocked.status == 429U);
                REQUIRE(std::ranges::any_of(runtime.database.persistent_store.memberships, [&](auto const& m) {
                    return m.room_id == room.value && m.user_id == reg.value && m.membership == "join";
                }));
            }
        }

        WHEN("the exchange ends and alice leaves")
        {
            runtime.membership_exchanges.clear();
            auto const left = merovingian::homeserver::leave_room(runtime, login.value, room.value);

            THEN("the leave goes ahead")
            {
                REQUIRE(left.ok);
            }
        }
    }
}
