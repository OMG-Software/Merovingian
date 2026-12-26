// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// An invite that another server sends again (ADR-0964).
//
// Spec: server-server-api.md, PUT /_matrix/federation/v2/invite/{roomId}/{eventId}, and "Inviting to a room". A sender
// that did not get the first answer sends the same request again. An answer of 500 makes it do so for ever.

#include "../support/E2eeCapsSupport.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/InviteRequest.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"

#include <catch2/catch_test_macros.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
namespace hs = merovingian::homeserver;

constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto room = std::string_view{"!room:remote.example.org"};

[[nodiscard]] auto invite_event(std::string_view membership) -> std::string
{
    return std::string{R"({"auth_events":[],"content":{"membership":")"} + std::string{membership} +
           R"("},"depth":7,"origin_server_ts":1,"prev_events":[],"room_id":")" + std::string{room} +
           R"(","sender":"@a:remote.example.org","state_key":")" + std::string{alice} + R"(","type":"m.room.member"})";
}

[[nodiscard]] auto invite_request(std::string_view event_id = "$invite:remote.example.org")
    -> merovingian::federation::InviteRequest
{
    auto request = merovingian::federation::InviteRequest{};
    request.room_id = std::string{room};
    request.event_id = std::string{event_id};
    request.room_version = "12";
    request.origin = "remote.example.org";
    request.invite_event_json = invite_event("invite");
    return request;
}

struct Fixture final
{
    Fixture()
    {
        REQUIRE(m_started.started);
        std::ignore = merovingian::tests::register_and_login_alice(m_started.runtime);
        hs::wire_federation_callbacks(m_started.runtime.homeserver);
        REQUIRE(m_started.runtime.homeserver.federation.invite_handler);
    }

    [[nodiscard]] auto store() -> db::PersistentStore&
    {
        return m_started.runtime.homeserver.database.persistent_store;
    }

    [[nodiscard]] auto send(merovingian::federation::InviteRequest const& request)
        -> merovingian::federation::InviteAcceptResult
    {
        return m_started.runtime.homeserver.federation.invite_handler(request);
    }

    // Alice's membership becomes `membership`, as a leave or a ban recorded by this server does it.
    auto record_membership(std::string membership) -> void
    {
        auto const stored = db::store_membership_projection(
            store(), room,
            {std::string{alice}, std::move(membership),
             hs::allocate_stream_ordering(m_started.runtime.homeserver.database), std::nullopt});
        REQUIRE(stored);
    }

    [[nodiscard]] auto membership() -> std::string
    {
        auto const* const row = db::find_membership_row(store(), room, alice);
        return row == nullptr ? std::string{} : row->membership;
    }

private:
    hs::ClientServerStartResult m_started{hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U))};
};

} // namespace

SCENARIO("An invite that arrives again is answered as the first time and changes nothing",
         "[federation][invite][security][repeated-invite][adr-0964]")
{
    GIVEN("a local user who was invited by another server to a room this server does not hold")
    {
        auto fixture = Fixture{};
        auto const first = fixture.send(invite_request());
        CAPTURE(first.reason);
        REQUIRE(first.accepted);
        REQUIRE(fixture.membership() == "invite");
        auto const events_before = fixture.store().events.size();

        WHEN("the same invite arrives a second and a third time")
        {
            auto const position = db::find_membership_row(fixture.store(), room, alice)->stream_ordering;
            auto const second = fixture.send(invite_request());
            auto const third = fixture.send(invite_request());

            THEN("each answer is 200 with the same signed event, and the stored invite is untouched")
            {
                CAPTURE(second.reason);
                REQUIRE(second.accepted);
                REQUIRE(second.status == 200U);
                REQUIRE(second.signed_event_json == first.signed_event_json);
                REQUIRE(third.accepted);
                REQUIRE(third.signed_event_json == first.signed_event_json);
                REQUIRE(fixture.store().events.size() == events_before);
                REQUIRE(fixture.store().invites.size() == 1U);
                REQUIRE(db::find_membership_row(fixture.store(), room, alice)->stream_ordering == position);
            }
        }

        WHEN("the user rejected the invite before it arrives again")
        {
            fixture.record_membership("leave");
            REQUIRE(fixture.store().invites.empty());
            auto const again = fixture.send(invite_request());

            THEN("it is answered 200 and the rejection stands")
            {
                CAPTURE(again.reason);
                REQUIRE(again.accepted);
                REQUIRE(again.status == 200U);
                REQUIRE(fixture.membership() == "leave");
                REQUIRE(fixture.store().invites.empty());
            }
        }

        WHEN("the user was banned before it arrives again")
        {
            fixture.record_membership("ban");
            auto const again = fixture.send(invite_request());

            THEN("it is refused as any invite of a banned user is")
            {
                REQUIRE_FALSE(again.accepted);
                REQUIRE(again.status == 403U);
                REQUIRE(fixture.membership() == "ban");
            }
        }

        WHEN("the user has no room left for more invites when it arrives again")
        {
            fixture.record_membership("leave");
            fixture.store().max_remote_invite_bytes_total = 1U;
            auto const again = fixture.send(invite_request());

            THEN("the limits do not matter to an invite that is not stored again")
            {
                REQUIRE(again.accepted);
                REQUIRE(fixture.store().invites.empty());
            }
        }
    }
}

SCENARIO("An invite whose event this server knows from elsewhere still reaches the invited user",
         "[federation][invite][security][repeated-invite][adr-0964]")
{
    GIVEN("an invite event that is stored, as the history of a room brings it, with no membership of the user")
    {
        auto fixture = Fixture{};
        auto known = db::PersistentEvent{};
        known.event_id = "$invite:remote.example.org";
        known.room_id = std::string{room};
        known.sender_user_id = "@a:remote.example.org";
        known.json = invite_event("invite");
        known.status = "outlier";
        auto const known_stored = fixture.store().events.push_back(std::move(known));
        REQUIRE(known_stored);

        WHEN("the invite itself arrives")
        {
            auto const answer = fixture.send(invite_request());

            THEN("it is answered 200 and the user holds the invite")
            {
                CAPTURE(answer.reason);
                REQUIRE(answer.accepted);
                REQUIRE(fixture.membership() == "invite");
                REQUIRE(fixture.store().invites.size() == 1U);
            }
        }
    }

    GIVEN("another event that is stored under the ID the invite names")
    {
        auto fixture = Fixture{};
        auto known = db::PersistentEvent{};
        known.event_id = "$invite:remote.example.org";
        known.room_id = std::string{room};
        known.sender_user_id = "@a:remote.example.org";
        known.json = invite_event("leave");
        known.status = "outlier";
        auto const known_stored = fixture.store().events.push_back(std::move(known));
        REQUIRE(known_stored);

        WHEN("the invite arrives")
        {
            auto const answer = fixture.send(invite_request());

            THEN("it is refused for good, so that the sender does not try again")
            {
                REQUIRE_FALSE(answer.accepted);
                REQUIRE(answer.status == 400U);
                REQUIRE(fixture.membership().empty());
            }
        }
    }
}
