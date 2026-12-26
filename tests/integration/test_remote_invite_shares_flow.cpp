// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Stored invites of other servers, through the federation invite handler and the client API (ADR-0965).
//
// Spec: server-server-api.md, PUT /_matrix/federation/v2/invite and "Leaving Rooms (Rejecting Invites)";
// client-server-api.md, GET /sync: `rooms.leave` is "the rooms that the user has left or been banned from".

#include "../support/E2eeCapsSupport.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/RegistrationToken.hpp"
#include "../support/TlsMockServer.hpp"
#include "../support/TlsTestCertificate.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/InviteAcceptResult.hpp"
#include "merovingian/federation/InviteRequest.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/DeactivationAudit.hpp"
#include "merovingian/homeserver/LocalHttpRouter.hpp"
#include "merovingian/homeserver/RemoteInviteEnding.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/Tls.hpp"
#include "merovingian/homeserver/TlsServerContextResult.hpp"
#include "merovingian/net/TcpAcceptor.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <poll.h>

#include <algorithm>
#include <cstddef>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;
namespace hs = merovingian::homeserver;

constexpr auto alice = std::string_view{"@alice:example.org"};
constexpr auto inviter_server = std::string_view{"inviter.example.net"};

[[nodiscard]] auto invite_from(std::string_view server, std::size_t number, std::size_t padding)
    -> merovingian::federation::InviteRequest
{
    auto request = merovingian::federation::InviteRequest{};
    request.room_id = "!r" + std::to_string(number) + ":" + std::string{server};
    request.event_id = "$invite" + std::to_string(number) + ":" + std::string{server};
    request.room_version = "12";
    request.origin = std::string{server};
    request.invite_event_json =
        std::string{R"({"auth_events":[],"content":{"membership":"invite"},"depth":7,"origin_server_ts":1,)"} +
        R"("prev_events":[],"room_id":")" + request.room_id + R"(","sender":"@a:)" + std::string{server} +
        R"(","state_key":")" + std::string{alice} + R"(","type":"m.room.member"})";
    // No signature covers the room state of versions 1 to 11, and it counts as the event does.
    request.invite_room_state_json = {R"({"content":{"name":")" + std::string(padding, 'x') + R"("},"sender":"@a:)" +
                                      std::string{server} + R"(","state_key":"","type":"m.room.name"})"};
    return request;
}

struct Fixture final
{
    Fixture()
    {
        REQUIRE(m_started.started);
        m_token = merovingian::tests::register_and_login_alice(m_started.runtime);
        hs::wire_federation_callbacks(m_started.runtime.homeserver);
        REQUIRE(m_started.runtime.homeserver.federation.invite_handler);
    }

    [[nodiscard]] auto homeserver() -> hs::HomeserverRuntime&
    {
        return m_started.runtime.homeserver;
    }

    [[nodiscard]] auto store() -> db::PersistentStore&
    {
        return homeserver().database.persistent_store;
    }

    [[nodiscard]] auto send(merovingian::federation::InviteRequest const& request)
        -> merovingian::federation::InviteAcceptResult
    {
        return homeserver().federation.invite_handler(request);
    }

    [[nodiscard]] auto call(std::string method, std::string target, std::string body = {}) -> hs::DispatchResult
    {
        return call_as(m_token, std::move(method), std::move(target), std::move(body));
    }

    [[nodiscard]] auto call_as(std::string const& token, std::string method, std::string target, std::string body)
        -> hs::DispatchResult
    {
        return hs::handle_client_server_request(m_started.runtime,
                                                {std::move(method), std::move(target), token, std::move(body)});
    }

    [[nodiscard]] auto membership(std::string_view room_id) -> std::string
    {
        auto const* const row = db::find_membership_row(store(), room_id, alice);
        return row == nullptr ? std::string{} : row->membership;
    }

private:
    hs::ClientServerStartResult m_started{hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U))};
    std::string m_token{};
};

// The room IDs of one section of `rooms` in a /sync answer.
[[nodiscard]] auto rooms_in(std::string const& sync_body, std::string_view section)
    -> merovingian::canonicaljson::Object
{
    auto const body = merovingian::tests::parse_object(sync_body);
    auto const* const rooms = merovingian::tests::object_member_as_object(body, "rooms");
    auto const* const found = rooms == nullptr ? nullptr : merovingian::tests::object_member_as_object(*rooms, section);
    return found == nullptr ? merovingian::canonicaljson::Object{} : *found;
}

[[nodiscard]] auto make_leave_body(std::string_view room_id, std::string_view event_extra = {}) -> std::string
{
    return std::string{R"({"room_version":"12","event":{"type":"m.room.member","state_key":")"} + std::string{alice} +
           R"(","room_id":")" + std::string{room_id} + R"(","sender":")" + std::string{alice} + R"(",)" +
           std::string{event_extra} + R"("origin_server_ts":1100,"prev_events":[],"auth_events":[],)" +
           R"("content":{"membership":"leave"}}})";
}

// Registers a second user, who creates a room with a name and invites alice to it. The room's ID.
[[nodiscard]] auto room_that_invites_alice(Fixture& fixture) -> std::string
{
    auto const registered = fixture.call("POST", "/_matrix/client/v3/register",
                                         merovingian::tests::registration_json("bob", "CorrectHorse7!"));
    REQUIRE(registered.response.status == 200U);
    auto const bobs_token = merovingian::tests::access_token_from(registered.response.body);
    auto const created =
        fixture.call_as(bobs_token, "POST", "/_matrix/client/v3/createRoom",
                        R"({"preset":"private_chat","name":"Tea","invite":[")" + std::string{alice} + R"("]})");
    REQUIRE(created.response.status == 200U);
    auto room_id = merovingian::tests::string_field(created.response.body, "room_id");
    REQUIRE(fixture.membership(room_id) == "invite");
    return room_id;
}

// Another server's invite of alice to a room this server is in, as the invite endpoint stores it: the record is there,
// and the room's state does not have the event until a transaction brings it (ADR-0301).
auto store_second_invite(Fixture& fixture, std::string const& room_id) -> void
{
    auto const request = invite_from("remote.example.net", 2U, 10U);
    auto const stored = db::store_membership_projection(
        fixture.store(), room_id,
        {
            std::string{alice},
            "invite", fixture.homeserver().database.next_stream_ordering++,
            db::PersistentInvite{room_id, std::string{alice}, "@a:remote.example.net", request.event_id,
                        request.invite_event_json, request.invite_room_state_json, 0U}
    });
    REQUIRE(stored);
}

// What the user's member event in the room's current state says.
[[nodiscard]] auto membership_in_room_state(Fixture& fixture, std::string const& room_id) -> std::string
{
    return hs::current_state_membership(fixture.store(), room_id, alice);
}

} // namespace

SCENARIO("A second invite does not hide that the room's state holds the first",
         "[integration][federation][invite][reject-invite][security][adr-0965]")
{
    GIVEN("a user invited to a room of this server, and a second invite that has not reached the room")
    {
        auto fixture = Fixture{};
        auto const room_id = room_that_invites_alice(fixture);
        store_second_invite(fixture, room_id);

        WHEN("the user rejects the invite")
        {
            auto const left = fixture.call("POST", "/_matrix/client/v3/rooms/" + room_id + "/leave", "{}");

            THEN("the room learns of it")
            {
                CAPTURE(left.response.body);
                REQUIRE(left.response.status == 200U);
                REQUIRE(fixture.membership(room_id) == "leave");
                REQUIRE(membership_in_room_state(fixture, room_id) == "leave");
                REQUIRE(fixture.store().invites.empty());
            }
        }

        WHEN("the second one gives way to another invite")
        {
            {
                auto const lock = std::lock_guard{fixture.homeserver().mutex};
                REQUIRE(hs::end_remote_invites(fixture.homeserver(), {
                                                                         {room_id, std::string{alice}}
                }));
            }

            THEN("the user is still invited, as the room says")
            {
                REQUIRE(fixture.store().invites.empty());
                REQUIRE(fixture.membership(room_id) == "invite");
            }
        }
    }
}

SCENARIO("An invite whose stored copy gave way is shown and withheld as before",
         "[integration][federation][invite][sync][sliding-sync][security][adr-0965]")
{
    GIVEN("an invite that only the room's state holds")
    {
        auto fixture = Fixture{};
        auto const room_id = room_that_invites_alice(fixture);
        {
            auto const lock = std::lock_guard{fixture.homeserver().mutex};
            REQUIRE(hs::end_remote_invites(fixture.homeserver(), {
                                                                     {room_id, std::string{alice}}
            }));
        }
        REQUIRE(fixture.store().invites.empty());
        auto const sliding_target =
            std::string{"/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0"};
        auto const sliding_body =
            std::string{R"({"lists":{"all":{"ranges":[[0,9]],"timeline_limit":1,"required_state":[]}}})"};

        WHEN("the user syncs")
        {
            auto const synced = fixture.call("GET", "/_matrix/client/v3/sync");
            auto const slid = fixture.call("POST", sliding_target, sliding_body);

            THEN("both forms of sync give the room's name and the invite itself")
            {
                REQUIRE(synced.response.status == 200U);
                auto const invited = rooms_in(synced.response.body, "invite");
                auto const* const room = merovingian::tests::object_member_as_object(invited, room_id);
                REQUIRE(room != nullptr);
                auto const shown =
                    merovingian::canonicaljson::serialize_canonical(merovingian::canonicaljson::Value{*room}).output;
                CAPTURE(shown);
                CHECK(shown.contains(R"("name":"Tea")"));
                CHECK(shown.contains(R"("membership":"invite")"));
                CAPTURE(slid.response.body);
                REQUIRE(slid.response.status == 200U);
                CHECK(slid.response.body.contains(room_id));
                CHECK(slid.response.body.contains(R"("membership":"invite")"));
                CHECK(slid.response.body.contains(R"("name":"Tea")"));
            }
        }

        WHEN("the user ignores the inviter and syncs")
        {
            REQUIRE(fixture
                        .call("PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.ignored_user_list",
                              R"({"ignored_users":{"@bob:example.org":{}}})")
                        .response.status == 200U);
            auto const synced = fixture.call("GET", "/_matrix/client/v3/sync");
            auto const slid = fixture.call("POST", sliding_target, sliding_body);

            THEN("neither shows the invite")
            {
                REQUIRE(synced.response.status == 200U);
                CHECK(rooms_in(synced.response.body, "invite").empty());
                REQUIRE(slid.response.status == 200U);
                CHECK_FALSE(slid.response.body.contains(room_id));
            }
        }
    }
}

SCENARIO("A server that sends little can invite when others have used up the room for all invites",
         "[integration][federation][invite][security][adr-0965]")
{
    GIVEN("five domains whose invites hold all the bytes there are for the invites of other servers")
    {
        auto fixture = Fixture{};
        auto& store = fixture.store();
        // 0 is no limit for one user, so only the limits of a server, a domain and all servers decide here. Five
        // domains may hold more than the total between them, so they use it up.
        store.max_remote_invites_per_user = 0U;
        store.max_remote_invite_bytes_per_user = 0U;
        store.max_remote_invite_bytes_per_origin = 65536U;
        store.max_remote_invite_bytes_per_domain = 65536U;
        store.max_remote_invite_bytes_total = 262144U;
        auto number = std::size_t{0U};
        // Each domain invites until it is refused. Every invite is for a room of its own.
        for (auto holder = std::size_t{0U}; holder < 5U; ++holder)
        {
            while (fixture.send(invite_from("s.attacker" + std::to_string(holder) + ".net", number, 4096U)).accepted)
            {
                ++number;
                REQUIRE(number < 200U);
            }
        }
        REQUIRE(store.invites.size() > 40U);
        auto const before = fixture.call("GET", "/_matrix/client/v3/sync");
        REQUIRE(before.response.status == 200U);
        auto const since = merovingian::tests::string_field(before.response.body, "next_batch");
        auto const held_before = store.invites.size();

        WHEN("a server that holds nothing invites a user")
        {
            auto const answer = fixture.send(invite_from("honest.org", 1000U, 4096U));
            auto const next = fixture.call("GET", "/_matrix/client/v3/sync?since=" + since);

            THEN("the invite is stored and shown, and the invite that made room has ended for its user")
            {
                CAPTURE(answer.reason);
                REQUIRE(answer.accepted);
                REQUIRE(fixture.membership("!r1000:honest.org") == "invite");
                // The user's client is told of each invite that ended, and of none that did not.
                REQUIRE(store.invites.size() <= held_before);
                REQUIRE(next.response.status == 200U);
                auto const invited = rooms_in(next.response.body, "invite");
                REQUIRE(merovingian::tests::object_member(invited, "!r1000:honest.org") != nullptr);
                auto const left = rooms_in(next.response.body, "leave");
                REQUIRE(left.size() == held_before + 1U - store.invites.size());
                for (auto const& room : left)
                {
                    REQUIRE(fixture.membership(room.key) == "leave");
                    REQUIRE(merovingian::tests::object_member(invited, room.key) == nullptr);
                }
            }
        }

        WHEN("the invite of a server that holds nothing cannot be stored")
        {
            auto held = std::vector<std::string>{};
            for (auto const& invite : store.invites)
            {
                held.push_back(invite.room_id);
            }
            // The transaction fails at the new invite, after the statements that end the others.
            db::force_persist_failure_for_statement(store, "upsert_invite");
            auto const answer = fixture.send(invite_from("honest.org", 1000U, 4096U));
            auto const next = fixture.call("GET", "/_matrix/client/v3/sync?since=" + since);

            THEN("it is refused, and no other invite has ended for it")
            {
                REQUIRE_FALSE(answer.accepted);
                REQUIRE(answer.status == 500U);
                REQUIRE(fixture.membership("!r1000:honest.org").empty());
                REQUIRE(store.invites.size() == held_before);
                REQUIRE(std::ranges::all_of(held, [&fixture](std::string const& room_id) {
                    return fixture.membership(room_id) == "invite";
                }));
                REQUIRE(next.response.status == 200U);
                REQUIRE(rooms_in(next.response.body, "leave").empty());

                AND_THEN("the same invite is accepted when it comes again")
                {
                    REQUIRE(fixture.send(invite_from("honest.org", 1000U, 4096U)).accepted);
                    REQUIRE(fixture.membership("!r1000:honest.org") == "invite");
                }
            }
        }

        WHEN("an invite that ended to make room arrives again")
        {
            auto held = std::vector<std::string>{};
            for (auto const& invite : store.invites)
            {
                held.push_back(invite.room_id);
            }
            REQUIRE(fixture.send(invite_from("honest.org", 1000U, 4096U)).accepted);
            auto const ended = std::ranges::find_if(held, [&fixture](std::string const& room_id) {
                return fixture.membership(room_id) == "leave";
            });
            REQUIRE(ended != held.end());
            // "!r<number>:<server>", as invite_from writes it.
            auto const colon = ended->find(':');
            auto const again = invite_from(ended->substr(colon + 1U), std::stoul(ended->substr(2U, colon - 2U)), 4096U);
            REQUIRE(again.room_id == *ended);
            auto const invites_before = store.invites.size();
            auto const answer = fixture.send(again);

            THEN("it is answered as the first time, stays ended, and pushes no other invite out")
            {
                CAPTURE(answer.reason);
                REQUIRE(answer.accepted);
                REQUIRE(answer.status == 200U);
                REQUIRE(fixture.membership(*ended) == "leave");
                REQUIRE(db::find_invite_row(store, *ended, alice) == nullptr);
                REQUIRE(store.invites.size() == invites_before);
                REQUIRE(fixture.membership("!r1000:honest.org") == "invite");
            }
        }

        WHEN("one of the holders sends one more")
        {
            // Its domain holds as much as any, so nobody makes room for it.
            auto const answer = fixture.send(invite_from("s.attacker0.net", 1000U, 4096U));

            THEN("it is refused, and no invite ends for it")
            {
                REQUIRE_FALSE(answer.accepted);
                REQUIRE(answer.status == 403U);
                REQUIRE(store.invites.size() == held_before);
            }
        }
    }
}

SCENARIO("Other servers cannot invite a deactivated account, and its pending invites end with it",
         "[integration][federation][invite][security][adr-0965]")
{
    GIVEN("a user with a pending invite from another server")
    {
        auto fixture = Fixture{};
        REQUIRE(fixture.send(invite_from("remote.example.net", 1U, 10U)).accepted);

        WHEN("the account is deactivated and another invite arrives")
        {
            {
                auto const lock = std::lock_guard{fixture.homeserver().mutex};
                REQUIRE(
                    hs::deactivate_user_account(fixture.homeserver(), alice,
                                                hs::DeactivationAudit{std::string{alice}, std::string{alice}, "test"})
                        .ok);
            }
            auto const answer = fixture.send(invite_from("remote.example.net", 2U, 10U));

            THEN("it is refused as for a user who does not exist, and neither invite is stored")
            {
                REQUIRE_FALSE(answer.accepted);
                REQUIRE(answer.status == 404U);
                REQUIRE(fixture.store().invites.empty());
                REQUIRE(fixture.membership("!r1:remote.example.net") == "leave");
                REQUIRE(fixture.membership("!r2:remote.example.net").empty());
            }
        }
    }
}

SCENARIO("Ending an invite to a room this server is in removes the stored copy, not the room's invite",
         "[integration][federation][invite][security][adr-0965]")
{
    GIVEN("an invite from another server to a room with a local member, and whether the room's state holds it")
    {
        auto const placed = GENERATE(true, false);
        auto fixture = Fixture{};
        auto& store = fixture.store();
        auto const request = invite_from("remote.example.net", 1U, 10U);
        REQUIRE(fixture.send(request).accepted);
        auto const lock = std::lock_guard{fixture.homeserver().mutex};
        auto create = db::PersistentEvent{};
        create.event_id = "$create:remote.example.net";
        create.room_id = request.room_id;
        create.sender_user_id = "@a:remote.example.net";
        create.json = R"({"content":{"room_version":"11"},"type":"m.room.create","state_key":""})";
        create.status = "accepted";
        auto const create_stored = store.events.push_back(std::move(create));
        REQUIRE(create_stored);
        store.state.push_back({request.room_id, "m.room.create", "", "$create:remote.example.net"});
        REQUIRE(
            db::store_membership_projection(store, request.room_id, {"@bob:example.org", "join", 5U, std::nullopt}));
        if (!placed)
        {
            std::erase_if(store.state, [](db::PersistentStateEvent const& row) {
                return row.event_type == "m.room.member";
            });
        }

        WHEN("the invite is ended to make room")
        {
            REQUIRE(hs::end_remote_invites(fixture.homeserver(), {
                                                                     {request.room_id, std::string{alice}}
            }));

            THEN("the user has left only if the room itself does not say that the user is invited")
            {
                CAPTURE(placed);
                REQUIRE(store.invites.empty());
                REQUIRE(store.remote_invite_ledger.total() == 0U);
                REQUIRE(fixture.membership(request.room_id) == (placed ? "invite" : "leave"));
            }
        }
    }
}

SCENARIO("A user is rid of an invite whatever the server that sent it answers",
         "[integration][federation][invite][reject-invite][security][adr-0965]")
{
    GIVEN("a user with a pending invite, and the inviter's server")
    {
        auto fixture = Fixture{};
        auto const request = invite_from(inviter_server, 1U, 10U);
        REQUIRE(fixture.send(request).accepted);
        auto const certificate = merovingian::tests::tls_mock::write_test_tls_certificate();
        auto tls = hs::make_tls_server_context(certificate.certificate_file, certificate.private_key_file);
        REQUIRE(tls.ok());
        auto acceptor = merovingian::net::TcpAcceptor{};
        REQUIRE(acceptor.bind("127.0.0.1", 0U).ok);
        // The inviter's server is played by this process, so each case decides what it answers and whether it is asked.
        fixture.homeserver().test_forced_outbound_resolution[std::string{inviter_server}] =
            hs::TestOnlyForcedOutboundResolution{
                "localhost", acceptor.bound_port(), {"127.0.0.1"}, certificate.certificate_pem};
        auto const leave_target = std::string{"/_matrix/client/v3/rooms/%21r1%3Ainviter.example.net/leave"};
        using merovingian::tests::tls_mock::json_http_response;

        WHEN("that server refuses the connection")
        {
            acceptor.close();
            auto const left = fixture.call("POST", leave_target, "{}");

            THEN("the invite has ended")
            {
                CAPTURE(left.response.body);
                REQUIRE(left.response.status == 200U);
                REQUIRE(fixture.membership(request.room_id) == "leave");
                REQUIRE(fixture.store().invites.empty());
            }
        }

        WHEN("that server fails in make_leave or in send_leave")
        {
            auto const fails_first = GENERATE(true, false);
            auto server = std::thread{[&] {
                auto const failure = json_http_response("500 Internal Server Error", R"({"errcode":"M_UNKNOWN"})");
                if (fails_first)
                {
                    merovingian::tests::tls_mock::run_path_dispatch_tls_server(acceptor, *tls.context,
                                                                               {
                                                                                   {"/make_leave/", failure}
                    });
                    return;
                }
                merovingian::tests::tls_mock::run_path_dispatch_tls_server(
                    acceptor, *tls.context,
                    {
                        {"/make_leave/",
                         json_http_response("200 OK", make_leave_body(request.room_id, R"("depth":8,)"))},
                        {"/send_leave/", failure}
                });
            }};
            auto const left = fixture.call("POST", leave_target, "{}");
            server.join();

            THEN("the invite has ended, and an authored leave is kept for /sync")
            {
                CAPTURE(fails_first, left.response.body);
                REQUIRE(left.response.status == 200U);
                REQUIRE(fixture.membership(request.room_id) == "leave");
                REQUIRE(fixture.store().invites.empty());
                auto const current =
                    db::find_current_state_event_id(fixture.store(), request.room_id, "m.room.member", alice);
                REQUIRE(current.has_value());
                // Without a make_leave answer there is no leave event, and the invite stays the last thing in the
                // room's state.
                REQUIRE((current.value_or(std::string{}) != request.event_id) == !fails_first);
            }
        }

        WHEN("that server answers with a template that must not be signed, and the user rejects the invite again")
        {
            auto server = std::thread{[&] {
                merovingian::tests::tls_mock::run_path_dispatch_tls_server(
                    acceptor, *tls.context,
                    {
                        {"/make_leave/", json_http_response("200 OK", make_leave_body(request.room_id))}
                });
            }};
            auto const first = fixture.call("POST", leave_target, "{}");
            server.join();
            auto const membership_after_first = fixture.membership(request.room_id);
            auto const second = fixture.call("POST", leave_target, "{}");
            // A connection would wait in the listener's queue: nobody accepts it any more.
            auto asked_again = pollfd{acceptor.fd(), POLLIN, 0};
            auto const connections = ::poll(&asked_again, 1, 0);

            THEN("the first is refused as F-13 requires, and the second ends the invite without asking")
            {
                REQUIRE(connections == 0);
                REQUIRE(first.response.status == 502U);
                REQUIRE(membership_after_first == "invite");
                CAPTURE(second.response.body);
                REQUIRE(second.response.status == 200U);
                REQUIRE(fixture.membership(request.room_id) == "leave");
                REQUIRE(fixture.store().invites.empty());
            }
        }

        WHEN("that happens, and another invite to the same room arrives before the user rejects again")
        {
            auto const refuse_once = [&] {
                merovingian::tests::tls_mock::run_path_dispatch_tls_server(
                    acceptor, *tls.context,
                    {
                        {"/make_leave/", json_http_response("200 OK", make_leave_body(request.room_id))}
                });
            };
            auto first_server = std::thread{refuse_once};
            auto const first = fixture.call("POST", leave_target, "{}");
            first_server.join();
            // The refusal was about the first invite's template and says nothing about a later invite.
            auto later = request;
            later.event_id = "$later:" + std::string{inviter_server};
            REQUIRE(fixture.send(later).accepted);
            auto server = std::thread{[&] {
                merovingian::tests::tls_mock::run_path_dispatch_tls_server(
                    acceptor, *tls.context,
                    {
                        {"/make_leave/",
                         json_http_response("200 OK", make_leave_body(request.room_id, R"("depth":8,)"))},
                        {"/send_leave/", json_http_response("200 OK", "{}")}
                });
            }};
            auto const second = fixture.call("POST", leave_target, "{}");
            auto const authored =
                db::find_current_state_event_id(fixture.store(), request.room_id, "m.room.member", alice);
            server.join();

            THEN("the inviter's server is asked about the later one")
            {
                REQUIRE(first.response.status == 502U);
                CAPTURE(second.response.body);
                REQUIRE(second.response.status == 200U);
                REQUIRE(fixture.membership(request.room_id) == "leave");
                // The leave that was authored with its template.
                REQUIRE(authored.has_value());
                REQUIRE(authored != later.event_id);
            }
        }
    }
}
