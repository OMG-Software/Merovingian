// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Behaviour tests for who may see which room in a space hierarchy.
//
// Coverage:
//   - suggested_only narrows a space's children_state, not just the rooms walked
//   - a restricted child is shown to a user who meets one of its allow conditions
//   - the federation hierarchy answers a restricted room only to a server that has
//     a user joined to an allowed room, and lists what it withholds as inaccessible
//   - the rooms an allow list names are read once each for a request, and only as many entries count as for a join

#include "../support/JsonTestSupport.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/RestrictedJoin.hpp"
#include "merovingian/homeserver/SpaceHierarchy.hpp"
#include "merovingian/homeserver/SpaceHierarchyRequest.hpp"
#include "merovingian/homeserver/SpaceHierarchyResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace canonicaljson = merovingian::canonicaljson;

namespace
{

// A state event with a deterministic event ID, so a scenario can build a room's
// state in a few lines.
std::uint64_t event_counter{0U};

// A later event for the same (type, state key) replaces the earlier one in the
// room's current state, as a membership change does.
auto add_state_event(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view sender,
                     std::string_view event_type, std::string_view state_key, std::string_view content_json) -> void
{
    auto const event_id = std::string{"$e"} + std::to_string(++event_counter);
    auto const json = std::string{"{\"type\":\""} + std::string{event_type} + "\",\"sender\":\"" + std::string{sender} +
                      "\",\"origin_server_ts\":5000,\"content\":" + std::string{content_json} + "}";
    store.events.push_back({event_id, std::string{room_id}, std::string{sender}, json, 0U, 0U, {}, {}, {}});
    for (auto& state : store.state)
    {
        if (state.room_id == room_id && state.event_type == event_type && state.state_key == state_key)
        {
            state.event_id = event_id;
            return;
        }
    }
    store.state.push_back({std::string{room_id}, std::string{event_type}, std::string{state_key}, event_id});
}

auto add_room(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view creator,
              std::string_view create_content, std::string_view join_rules_content) -> void
{
    store.rooms.push_back({std::string{room_id}, std::string{creator}});
    add_state_event(store, room_id, creator, "m.room.create", "", create_content);
    add_state_event(store, room_id, creator, "m.room.join_rules", "", join_rules_content);
    add_state_event(store, room_id, creator, "m.room.member", creator, R"({"membership":"join"})");
}

auto add_member(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view user_id,
                std::string_view membership = "join") -> void
{
    add_state_event(store, room_id, user_id, "m.room.member", user_id,
                    std::string{R"({"membership":")"} + std::string{membership} + R"("})");
}

auto add_child_link(merovingian::database::PersistentStore& store, std::string_view parent, std::string_view child,
                    bool suggested) -> void
{
    add_state_event(store, parent, "@alice:example.org", "m.space.child", child,
                    suggested ? R"({"via":["example.org"],"suggested":true})"
                              : R"({"via":["example.org"],"suggested":false})");
}

[[nodiscard]] auto room_ids_of(merovingian::homeserver::SpaceHierarchyResult const& result) -> std::vector<std::string>
{
    REQUIRE(result.status == 200U);
    auto const body = merovingian::tests::parse_object(result.body);
    auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
    REQUIRE(rooms != nullptr);
    auto ids = std::vector<std::string>{};
    for (auto const& room : *rooms)
    {
        auto const* object = std::get_if<canonicaljson::Object>(&room.storage());
        REQUIRE(object != nullptr);
        ids.push_back(*merovingian::tests::string_member(*object, "room_id"));
    }
    return ids;
}

[[nodiscard]] auto contains(std::vector<std::string> const& ids, std::string_view wanted) -> bool
{
    return std::ranges::find(ids, wanted) != ids.end();
}

constexpr auto restricted_to_space = std::string_view{
    R"({"join_rule":"restricted","allow":[{"type":"m.room_membership","room_id":"!space:example.org"}]})"};

// A public space with one restricted child that allows members of the space.
// @alice is in the space, @bob is not, @carol is in an unrelated room only.
[[nodiscard]] auto setup_restricted_runtime() -> merovingian::homeserver::HomeserverRuntime
{
    auto runtime = merovingian::homeserver::HomeserverRuntime{};
    auto& store = runtime.database.persistent_store;
    add_room(store, "!space:example.org", "@alice:example.org", R"({"type":"m.space","room_version":"10"})",
             R"({"join_rule":"public"})");
    add_room(store, "!restricted:example.org", "@alice:example.org", R"({"room_version":"10"})", restricted_to_space);
    add_room(store, "!unrelated:example.org", "@carol:example.org", R"({"room_version":"10"})",
             R"({"join_rule":"public"})");
    add_child_link(store, "!space:example.org", "!restricted:example.org", false);
    return runtime;
}

} // namespace

// Spec: Matrix Client-Server API v1.19, GET /_matrix/client/v1/rooms/{roomId}/hierarchy
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidhierarchy
//
// "suggested_only: ... flag to indicate whether or not the server should only consider suggested
// rooms." A room that is not considered is not linked to either: the space's `children_state`
// carries the `m.space.child` events of the suggested children only.
SCENARIO("suggested_only leaves the unsuggested links out of children_state",
         "[homeserver][space-hierarchy][suggested]")
{
    GIVEN("a space with one suggested and one unsuggested child")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_room(store, "!space:example.org", "@alice:example.org", R"({"type":"m.space"})",
                 R"({"join_rule":"public"})");
        add_room(store, "!liked:example.org", "@alice:example.org", "{}", R"({"join_rule":"public"})");
        add_room(store, "!plain:example.org", "@alice:example.org", "{}", R"({"join_rule":"public"})");
        add_child_link(store, "!space:example.org", "!liked:example.org", true);
        add_child_link(store, "!space:example.org", "!plain:example.org", false);

        WHEN("alice asks for the suggested rooms only")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            request.suggested_only = true;
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);

            THEN("the space lists only its suggested child as a child")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE_FALSE(rooms->empty());
                auto const* root = std::get_if<canonicaljson::Object>(&rooms->at(0).storage());
                REQUIRE(root != nullptr);
                auto const* children_state = merovingian::tests::object_member_as_array(*root, "children_state");
                REQUIRE(children_state != nullptr);
                REQUIRE(children_state->size() == 1U);
                auto const* link = std::get_if<canonicaljson::Object>(&children_state->at(0).storage());
                REQUIRE(link != nullptr);
                REQUIRE(*merovingian::tests::string_member(*link, "state_key") == "!liked:example.org");
            }
        }

        WHEN("alice asks for every room")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);

            THEN("the space still lists both children")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                auto const* root = std::get_if<canonicaljson::Object>(&rooms->at(0).storage());
                REQUIRE(root != nullptr);
                auto const* children_state = merovingian::tests::object_member_as_array(*root, "children_state");
                REQUIRE(children_state != nullptr);
                REQUIRE(children_state->size() == 2U);
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19, GET /_matrix/client/v1/rooms/{roomId}/hierarchy, 200 `rooms`
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#get_matrixclientv1roomsroomidhierarchy
//
// "The server should return any rooms where at least one of the following conditions is true: ...
// The room's join rules are set to `restricted`, provided the user meets one of the specified
// conditions."
SCENARIO("a restricted child appears only for a user who meets one of its conditions",
         "[homeserver][space-hierarchy][restricted]")
{
    GIVEN("a space whose child is restricted to members of the space")
    {
        auto runtime = setup_restricted_runtime();
        auto& store = runtime.database.persistent_store;

        WHEN("bob, who is not in the space, asks for the hierarchy")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request));

            THEN("he sees the space and not the restricted room")
            {
                REQUIRE(contains(ids, "!space:example.org"));
                REQUIRE_FALSE(contains(ids, "!restricted:example.org"));
            }
        }

        WHEN("carol, who is in an unrelated room only, asks for the hierarchy")
        {
            add_member(store, "!unrelated:example.org", "@carol:example.org");
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@carol:example.org", request));

            THEN("she does not see the restricted room")
            {
                REQUIRE_FALSE(contains(ids, "!restricted:example.org"));
            }
        }

        WHEN("alice, who is joined to the space, asks for the hierarchy")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request));

            THEN("she sees the space and the restricted room")
            {
                REQUIRE(contains(ids, "!space:example.org"));
                REQUIRE(contains(ids, "!restricted:example.org"));
            }
        }

        WHEN("bob joins the space")
        {
            add_member(store, "!space:example.org", "@bob:example.org");
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request));

            THEN("the restricted room appears for him")
            {
                REQUIRE(contains(ids, "!restricted:example.org"));
            }
        }

        WHEN("bob only has an invite to the space")
        {
            add_member(store, "!space:example.org", "@bob:example.org", "invite");
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request));

            THEN("the restricted room stays hidden, as an invite is not membership")
            {
                REQUIRE_FALSE(contains(ids, "!restricted:example.org"));
            }
        }

        WHEN("bob asks for the hierarchy of the restricted room itself")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!restricted:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("he is refused, and alice is not")
            {
                REQUIRE(result.status == 403U);
                auto const allowed =
                    merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
                REQUIRE(allowed.status == 200U);
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, GET /_matrix/federation/v1/hierarchy/{roomId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1hierarchyroomid
//
// "all the space-room's children the requesting server could feasibly peek/join are returned";
// `children`: "Rooms which the requesting server cannot peek/join will be excluded";
// `inaccessible_children` (required): "The list of room IDs the requesting server doesn't have a
// viable way to peek/join. Rooms which the responding server cannot provide details on will be
// outright excluded from the response instead."
SCENARIO("the federation hierarchy answers a restricted room only to a server with a member of an allowed room",
         "[homeserver][space-hierarchy][federation][restricted]")
{
    GIVEN("a space with a restricted child and a child this server does not hold")
    {
        auto runtime = setup_restricted_runtime();
        auto& store = runtime.database.persistent_store;
        add_member(store, "!space:example.org", "@carol:remote.example.org");
        add_state_event(store, "!space:example.org", "@alice:example.org", "m.space.child", "!ghost:example.org",
                        R"({"via":["example.org"]})");

        WHEN("a server with a user in the space asks for the space")
        {
            auto const body = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!space:example.org", false, "remote.example.org");
            REQUIRE_FALSE(body.empty());
            auto const response = merovingian::tests::parse_object(body);
            auto const* children = merovingian::tests::object_member_as_array(response, "children");
            auto const* inaccessible = merovingian::tests::object_member_as_array(response, "inaccessible_children");

            THEN("the restricted child is returned and nothing is listed as inaccessible")
            {
                REQUIRE(children != nullptr);
                REQUIRE(children->size() == 1U);
                auto const* child = std::get_if<canonicaljson::Object>(&children->at(0).storage());
                REQUIRE(child != nullptr);
                REQUIRE(*merovingian::tests::string_member(*child, "room_id") == "!restricted:example.org");
                // Spec: allowed_room_ids: "the room IDs which are specified by the join rules".
                REQUIRE(merovingian::tests::object_member_as_array(*child, "allowed_room_ids") != nullptr);
                REQUIRE(inaccessible != nullptr);
                REQUIRE(inaccessible->empty());
            }
        }

        WHEN("a server with no user in the space asks for the space")
        {
            auto const body = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!space:example.org", false, "stranger.example.org");
            REQUIRE_FALSE(body.empty());
            auto const response = merovingian::tests::parse_object(body);
            auto const* children = merovingian::tests::object_member_as_array(response, "children");
            auto const* inaccessible = merovingian::tests::object_member_as_array(response, "inaccessible_children");

            THEN("the restricted child is withheld and named as inaccessible")
            {
                REQUIRE(children != nullptr);
                REQUIRE(children->empty());
                REQUIRE(inaccessible != nullptr);
                REQUIRE(inaccessible->size() == 1U);
                auto const* id = std::get_if<std::string>(&inaccessible->at(0).storage());
                REQUIRE(id != nullptr);
                REQUIRE(*id == "!restricted:example.org");
            }

            AND_THEN("a room this server does not hold is in neither list")
            {
                // Spec: "Rooms which the responding server cannot provide details on will be outright
                // excluded from the response instead." (children_state still names the link.)
                REQUIRE(inaccessible != nullptr);
                for (auto const& id : *inaccessible)
                {
                    REQUIRE(*std::get_if<std::string>(&id.storage()) != "!ghost:example.org");
                }
            }
        }

        WHEN("each server asks for the restricted room itself")
        {
            auto const for_member = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!restricted:example.org", false, "remote.example.org");
            auto const for_stranger = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!restricted:example.org", false, "stranger.example.org");

            THEN("only the server with a user in an allowed room is answered")
            {
                REQUIRE_FALSE(for_member.empty());
                REQUIRE(for_stranger.empty());
            }
        }

        WHEN("the only user of a server in the space has left")
        {
            add_member(store, "!space:example.org", "@carol:remote.example.org", "leave");
            auto const body = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!restricted:example.org", false, "remote.example.org");

            THEN("the restricted room is no longer served to that server")
            {
                REQUIRE(body.empty());
            }
        }
    }
}

// Spec: Matrix Server-Server API v1.19, GET /_matrix/federation/v1/hierarchy/{roomId}
// URL: ../../docs/matrix-v1.19-spec/server-server-api.md#get_matrixfederationv1hierarchyroomid
//
// `inaccessible_children`: "The list of room IDs the requesting server doesn't have a viable way to
// peek/join." A server with a user already joined to a room is in it, whatever its join rule.
SCENARIO("the federation hierarchy shows a room to a server that already has a user joined to it",
         "[homeserver][space-hierarchy][federation][resident-origin]")
{
    GIVEN("a public space with an invite-only child that a user of remote.example.org has joined")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_room(store, "!space:example.org", "@alice:example.org", R"({"type":"m.space","room_version":"10"})",
                 R"({"join_rule":"public"})");
        add_room(store, "!private:example.org", "@alice:example.org", R"({"room_version":"10"})",
                 R"({"join_rule":"invite"})");
        add_member(store, "!private:example.org", "@carol:remote.example.org");
        add_child_link(store, "!space:example.org", "!private:example.org", false);

        WHEN("that server asks for the space")
        {
            auto const body = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!space:example.org", false, "remote.example.org");
            REQUIRE_FALSE(body.empty());
            auto const response = merovingian::tests::parse_object(body);
            auto const* children = merovingian::tests::object_member_as_array(response, "children");
            auto const* inaccessible = merovingian::tests::object_member_as_array(response, "inaccessible_children");

            THEN("the child it is in is returned, not listed as inaccessible")
            {
                REQUIRE(children != nullptr);
                REQUIRE(children->size() == 1U);
                auto const* child = std::get_if<canonicaljson::Object>(&children->at(0).storage());
                REQUIRE(child != nullptr);
                REQUIRE(*merovingian::tests::string_member(*child, "room_id") == "!private:example.org");
                REQUIRE(inaccessible != nullptr);
                REQUIRE(inaccessible->empty());
            }
        }

        WHEN("that server and a server with no user in it each ask for the child itself")
        {
            auto const for_resident = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!private:example.org", false, "remote.example.org");
            auto const for_stranger = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!private:example.org", false, "stranger.example.org");

            THEN("only the server already in the room is answered")
            {
                REQUIRE_FALSE(for_resident.empty());
                REQUIRE(for_stranger.empty());
            }
        }
    }
}

namespace
{

// `entries` equal conditions that name one room.
[[nodiscard]] auto allow_list_of(std::string_view room_id, std::size_t entries) -> std::string
{
    auto rules = std::string{R"({"join_rule":"restricted","allow":[)"};
    for (auto entry = std::size_t{0U}; entry < entries; ++entry)
    {
        rules += (entry == 0U ? "" : ",") + std::string{R"({"type":"m.room_membership","room_id":")"} +
                 std::string{room_id} + R"("})";
    }
    return rules + "]}";
}

// A member event near the 64 KiB event limit.
auto add_padded_leave(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view user_id)
    -> void
{
    add_state_event(store, room_id, user_id, "m.room.member", user_id,
                    R"({"membership":"leave","x":")" + std::string(60'000U, 'x') + R"("})");
}

constexpr auto named_room = std::string_view{"!named:example.org"};

// A public space with `children` rooms, each restricted by 700 entries that name one room.
[[nodiscard]] auto setup_repeated_allow_list(std::size_t children) -> merovingian::homeserver::HomeserverRuntime
{
    auto runtime = merovingian::homeserver::HomeserverRuntime{};
    auto& store = runtime.database.persistent_store;
    add_room(store, "!space:example.org", "@alice:example.org", R"({"type":"m.space","room_version":"10"})",
             R"({"join_rule":"public"})");
    add_room(store, named_room, "@alice:example.org", R"({"room_version":"10"})", R"({"join_rule":"invite"})");
    for (auto position = std::size_t{0U}; position < children; ++position)
    {
        auto const child = "!restricted" + std::to_string(position) + ":example.org";
        add_room(store, child, "@alice:example.org", R"({"room_version":"10"})", allow_list_of(named_room, 700U));
        add_child_link(store, "!space:example.org", child, false);
    }
    return runtime;
}

} // namespace

// Spec: Matrix Client-Server API v1.19, GET /_matrix/client/v1/rooms/{roomId}/hierarchy, 200 `rooms`: a room whose join
// rules are `restricted` is returned "provided the user meets one of the specified conditions". The list is room state
// another user or server writes, so judging it must not cost one read for each entry (ADR-0185, ADR-0902).
SCENARIO("a join rule that names one room many times is judged by one read of the user's membership there",
         "[homeserver][space-hierarchy][restricted][allow-list]")
{
    GIVEN("five rooms restricted by 700 equal entries, and bob's large leave event in the room they name")
    {
        auto runtime = setup_repeated_allow_list(5U);
        auto& store = runtime.database.persistent_store;
        add_padded_leave(store, named_room, "@bob:example.org");
        merovingian::database::rebuild_state_index(store);
        auto const rows_before = store.state_rows_examined.value();

        WHEN("bob asks for the space")
        {
            auto const request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("no restricted room is listed, and his membership was read once for all of them")
            {
                REQUIRE(room_ids_of(result) == std::vector<std::string>{"!space:example.org"});
                // One lookup for each of 3,500 entries would be 3,500 rows more.
                REQUIRE(store.state_rows_examined.value() - rows_before < 100U);
                // Five join rules of about 45 KB, one member event of 60 KB, and small events.
                REQUIRE(result.state_bytes_read > 60'000U);
                REQUIRE(result.state_bytes_read < 5U * 50'000U + 70'000U);
            }
        }

        WHEN("bob asks for the summary of one of them")
        {
            auto const result = merovingian::homeserver::handle_client_room_summary(
                runtime, "@bob:example.org", "!restricted0:example.org", {}, "client");

            THEN("he is refused after one read of his membership")
            {
                REQUIRE(result.status == 404U);
                REQUIRE(store.state_rows_examined.value() - rows_before < 20U);
                REQUIRE(result.state_bytes_read < 50'000U + 70'000U);
            }
        }

        WHEN("bob joins the named room and asks again")
        {
            add_member(store, named_room, "@bob:example.org");
            auto const request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("he sees every restricted room")
            {
                REQUIRE(room_ids_of(result).size() == 6U);
            }
        }
    }
}

SCENARIO("a peer's answer judges a repeated join rule by one read of each of the peer's members",
         "[homeserver][space-hierarchy][federation][restricted][allow-list]")
{
    GIVEN("a room restricted by 700 equal entries, and eight users of a server who left the room they name")
    {
        auto runtime = setup_repeated_allow_list(1U);
        auto& store = runtime.database.persistent_store;
        for (auto position = 0; position < 8; ++position)
        {
            add_padded_leave(store, named_room, "@left" + std::to_string(position) + ":remote.example.org");
        }

        WHEN("that server asks for the restricted room")
        {
            merovingian::database::rebuild_state_index(store);
            auto const rows_before = store.state_rows_examined.value();
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!restricted0:example.org", false, "remote.example.org");

            THEN("it is refused, and each leave event was read once")
            {
                REQUIRE(result.status == 404U);
                REQUIRE(result.body.empty());
                REQUIRE(store.state_rows_examined.value() - rows_before < 100U);
                REQUIRE(result.state_bytes_read > 8U * 60'000U);
                REQUIRE(result.state_bytes_read < 9U * 65'536U);
            }
        }

        WHEN("a ninth user of that server is joined to the named room")
        {
            add_member(store, named_room, "@joined:remote.example.org");
            merovingian::database::rebuild_state_index(store);
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!restricted0:example.org", false, "remote.example.org");

            THEN("the room is described to that server")
            {
                REQUIRE(result.status == 200U);
            }
        }

        WHEN("forty users have left and the membership table names the one who is joined")
        {
            for (auto position = 8; position < 40; ++position)
            {
                add_padded_leave(store, named_room, "@left" + std::to_string(position) + ":remote.example.org");
            }
            add_member(store, named_room, "@joined:remote.example.org");
            store.memberships.push_back({std::string{named_room}, "@joined:remote.example.org", "join", 1U});
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!restricted0:example.org", false, "remote.example.org");

            THEN("the joined user is read first, so the users who left cannot use up the budget")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.state_bytes_read < 2U * 65'536U);
            }
        }

        WHEN("the membership table says a user is joined and the room's state says they left")
        {
            store.memberships.push_back({std::string{named_room}, "@left0:remote.example.org", "join", 1U});
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!restricted0:example.org", false, "remote.example.org");

            THEN("the state decides and the server is refused")
            {
                REQUIRE(result.status == 404U);
            }
        }
    }
}

SCENARIO("the hierarchy judges a restricted room by the same entries as a join",
         "[homeserver][space-hierarchy][restricted][allow-list]")
{
    GIVEN("two rooms whose join rules name bob's room as entry 32 and as entry 33")
    {
        auto runtime = setup_restricted_runtime();
        auto& store = runtime.database.persistent_store;
        auto const rules_with_last_entry = [](std::size_t position) {
            auto rules = std::string{R"({"join_rule":"restricted","allow":[)"};
            for (auto entry = std::size_t{1U}; entry < position; ++entry)
            {
                rules +=
                    R"({"type":"m.room_membership","room_id":"!other)" + std::to_string(entry) + R"(:example.org"},)";
            }
            return rules + R"({"type":"m.room_membership","room_id":"!bobs:example.org"}]})";
        };
        static_assert(merovingian::homeserver::max_restricted_join_conditions == 32U);
        add_room(store, "!bobs:example.org", "@bob:example.org", "{}", R"({"join_rule":"invite"})");
        add_room(store, "!judged:example.org", "@alice:example.org", "{}", rules_with_last_entry(32U));
        add_room(store, "!past:example.org", "@alice:example.org", "{}", rules_with_last_entry(33U));
        add_child_link(store, "!space:example.org", "!judged:example.org", false);
        add_child_link(store, "!space:example.org", "!past:example.org", false);

        WHEN("bob asks for the space")
        {
            auto const request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const ids = room_ids_of(
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request));

            THEN("the first is listed and the second is not, as he could join the first only")
            {
                REQUIRE(contains(ids, "!judged:example.org"));
                REQUIRE_FALSE(contains(ids, "!past:example.org"));
            }
        }
    }
}
