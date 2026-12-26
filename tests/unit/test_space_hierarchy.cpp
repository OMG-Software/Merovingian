// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Behaviour tests for Matrix space hierarchy endpoints.
//
// Coverage:
//   - Client GET /_matrix/client/v1/rooms/{roomId}/hierarchy (module handler)
//   - Federation GET /_matrix/federation/v1/hierarchy/{roomId} response builder
//   - Depth-first traversal, pagination tokens, suggested_only filter, max_depth
//   - The byte budget of a request (ADR-0902), and that paging still reaches every room and link

#include "../support/JsonTestSupport.hpp"
#include "../support/RequireValue.hpp"
#include "merovingian/crypto/Encoding.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/SpaceHierarchy.hpp"
#include "merovingian/homeserver/SpaceHierarchyRequest.hpp"
#include "merovingian/homeserver/SpaceHierarchyResult.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace canonicaljson = merovingian::canonicaljson;

namespace
{

[[nodiscard]] auto make_room_json(std::string_view event_type, std::string_view sender, std::int64_t origin_server_ts,
                                  std::string_view content) -> std::string
{
    return std::string{"{\"type\":\""} + std::string{event_type} + "\",\"sender\":\"" + std::string{sender} +
           "\",\"origin_server_ts\":" + std::to_string(origin_server_ts) + ",\"content\":" + std::string{content} + "}";
}

auto append_event(merovingian::database::PersistentStore& store, std::string_view event_id, std::string_view room_id,
                  std::string_view sender, std::int64_t origin_server_ts, std::string_view event_type,
                  std::string_view content_json) -> void
{
    store.events.push_back({
        std::string{event_id},
        std::string{room_id},
        std::string{sender},
        make_room_json(event_type, sender, origin_server_ts, content_json),
        0U,
        0U,
        {},
        {},
        {},
    });
}

auto append_state(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view event_type,
                  std::string_view state_key, std::string_view event_id) -> void
{
    store.state.push_back(
        {std::string{room_id}, std::string{event_type}, std::string{state_key}, std::string{event_id}});
}

[[nodiscard]] auto setup_space_runtime() -> merovingian::homeserver::HomeserverRuntime
{
    auto runtime = merovingian::homeserver::HomeserverRuntime{};
    auto& store = runtime.database.persistent_store;

    // Three rooms: a space with two children, one of which is itself a space.
    store.rooms = {
        {"!space:example.org",      "@alice:example.org"},
        {"!child1:example.org",     "@alice:example.org"},
        {"!child2:example.org",     "@alice:example.org"},
        {"!grandchild:example.org", "@alice:example.org"},
    };

    auto constexpr alice = std::string_view{"@alice:example.org"};

    // Root space.
    append_event(store, "$space-create", "!space:example.org", alice, 1'000, "m.room.create", R"({"type":"m.space"})");
    append_state(store, "!space:example.org", "m.room.create", "", "$space-create");
    append_event(store, "$space-join", "!space:example.org", alice, 1'001, "m.room.member", R"({"membership":"join"})");
    append_state(store, "!space:example.org", "m.room.member", "@alice:example.org", "$space-join");
    append_event(store, "$space-rules", "!space:example.org", alice, 1'002, "m.room.join_rules",
                 R"({"join_rule":"public"})");
    append_state(store, "!space:example.org", "m.room.join_rules", "", "$space-rules");

    // Child 1 — normal room.
    append_event(store, "$child1-create", "!child1:example.org", alice, 2'000, "m.room.create", "{}");
    append_state(store, "!child1:example.org", "m.room.create", "", "$child1-create");
    append_event(store, "$child1-join", "!child1:example.org", alice, 2'001, "m.room.member",
                 R"({"membership":"join"})");
    append_state(store, "!child1:example.org", "m.room.member", "@alice:example.org", "$child1-join");
    append_event(store, "$child1-rules", "!child1:example.org", alice, 2'002, "m.room.join_rules",
                 R"({"join_rule":"public"})");
    append_state(store, "!child1:example.org", "m.room.join_rules", "", "$child1-rules");
    append_event(store, "$child1-name", "!child1:example.org", alice, 2'003, "m.room.name", R"({"name":"Child One"})");
    append_state(store, "!child1:example.org", "m.room.name", "", "$child1-name");

    // Child 2 — another space.
    append_event(store, "$child2-create", "!child2:example.org", alice, 3'000, "m.room.create",
                 R"({"type":"m.space"})");
    append_state(store, "!child2:example.org", "m.room.create", "", "$child2-create");
    append_event(store, "$child2-join", "!child2:example.org", alice, 3'001, "m.room.member",
                 R"({"membership":"join"})");
    append_state(store, "!child2:example.org", "m.room.member", "@alice:example.org", "$child2-join");
    append_event(store, "$child2-rules", "!child2:example.org", alice, 3'002, "m.room.join_rules",
                 R"({"join_rule":"public"})");
    append_state(store, "!child2:example.org", "m.room.join_rules", "", "$child2-rules");

    // Grandchild — nested under child2.
    append_event(store, "$grandchild-create", "!grandchild:example.org", alice, 4'000, "m.room.create", "{}");
    append_state(store, "!grandchild:example.org", "m.room.create", "", "$grandchild-create");
    append_event(store, "$grandchild-join", "!grandchild:example.org", alice, 4'001, "m.room.member",
                 R"({"membership":"join"})");
    append_state(store, "!grandchild:example.org", "m.room.member", "@alice:example.org", "$grandchild-join");
    append_event(store, "$grandchild-rules", "!grandchild:example.org", alice, 4'002, "m.room.join_rules",
                 R"({"join_rule":"public"})");
    append_state(store, "!grandchild:example.org", "m.room.join_rules", "", "$grandchild-rules");

    // Space child events linking the tree.
    append_event(store, "$root-child1", "!space:example.org", alice, 1'100, "m.space.child",
                 R"({"via":["example.org"],"suggested":true,"order":"a"})");
    append_state(store, "!space:example.org", "m.space.child", "!child1:example.org", "$root-child1");
    append_event(store, "$root-child2", "!space:example.org", alice, 1'101, "m.space.child",
                 R"({"via":["example.org"],"suggested":false})");
    append_state(store, "!space:example.org", "m.space.child", "!child2:example.org", "$root-child2");

    append_event(store, "$child2-grandchild", "!child2:example.org", alice, 3'100, "m.space.child",
                 R"({"via":["example.org"],"suggested":true})");
    append_state(store, "!child2:example.org", "m.space.child", "!grandchild:example.org", "$child2-grandchild");

    return runtime;
}

} // namespace

SCENARIO("handle_client_space_hierarchy returns 404 for a missing room", "[homeserver][space-hierarchy][error]")
{
    GIVEN("a runtime with no rooms")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        WHEN("alice requests the hierarchy of a non-existent room")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!missing:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("the request is rejected with M_NOT_FOUND")
            {
                REQUIRE(result.status == 404U);
                auto const body = merovingian::tests::parse_object(result.body);
                REQUIRE(merovingian::tests::string_member(body, "errcode") != nullptr);
                REQUIRE(*merovingian::tests::string_member(body, "errcode") == "M_NOT_FOUND");
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy returns 403 for an inaccessible room", "[homeserver][space-hierarchy][error]")
{
    GIVEN("a private room alice is not in")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        store.rooms = {
            {"!private:example.org", "@bob:example.org"}
        };
        append_event(store, "$create", "!private:example.org", "@bob:example.org", 1'000, "m.room.create", "{}");
        append_state(store, "!private:example.org", "m.room.create", "", "$create");
        append_event(store, "$rules", "!private:example.org", "@bob:example.org", 1'001, "m.room.join_rules",
                     R"({"join_rule":"invite"})");
        append_state(store, "!private:example.org", "m.room.join_rules", "", "$rules");
        WHEN("alice requests the hierarchy")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!private:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("the request is rejected with M_FORBIDDEN")
            {
                REQUIRE(result.status == 403U);
                auto const body = merovingian::tests::parse_object(result.body);
                REQUIRE(*merovingian::tests::string_member(body, "errcode") == "M_FORBIDDEN");
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy returns rooms depth-first", "[homeserver][space-hierarchy]")
{
    GIVEN("a public space tree with two levels")
    {
        auto runtime = setup_space_runtime();
        WHEN("alice requests the full hierarchy")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("it succeeds and returns rooms in depth-first order")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 4U);

                auto const room_id = [](canonicaljson::Value const& value) -> std::string {
                    auto const* obj = std::get_if<canonicaljson::Object>(&value.storage());
                    REQUIRE(obj != nullptr);
                    auto const* id = merovingian::tests::string_member(*obj, "room_id");
                    REQUIRE(id != nullptr);
                    return *id;
                };
                REQUIRE(room_id(rooms->at(0)) == "!space:example.org");
                REQUIRE(room_id(rooms->at(1)) == "!child1:example.org");
                REQUIRE(room_id(rooms->at(2)) == "!child2:example.org");
                REQUIRE(room_id(rooms->at(3)) == "!grandchild:example.org");

                auto const* root = std::get_if<canonicaljson::Object>(&rooms->at(0).storage());
                REQUIRE(root != nullptr);
                auto const* children_state = merovingian::tests::object_member_as_array(*root, "children_state");
                REQUIRE(children_state != nullptr);
                REQUIRE(children_state->size() == 2U);
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy paginates with next_batch", "[homeserver][space-hierarchy]")
{
    GIVEN("a public space tree")
    {
        auto runtime = setup_space_runtime();
        WHEN("alice requests one room per page")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 1U};
            auto const first =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("the first page contains only the root and a next_batch token")
            {
                REQUIRE(first.status == 200U);
                auto const first_body = merovingian::tests::parse_object(first.body);
                auto const* rooms = merovingian::tests::object_member_as_array(first_body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 1U);
                auto const* next = merovingian::tests::string_member(first_body, "next_batch");
                REQUIRE(next != nullptr);
                REQUIRE(!next->empty());

                WHEN("the next page is requested with the token")
                {
                    auto next_request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", *next, 1U};
                    auto const second = merovingian::homeserver::handle_client_space_hierarchy(
                        runtime, "@alice:example.org", next_request);
                    THEN("the second page contains the next depth-first room")
                    {
                        REQUIRE(second.status == 200U);
                        auto const second_body = merovingian::tests::parse_object(second.body);
                        auto const* second_rooms = merovingian::tests::object_member_as_array(second_body, "rooms");
                        REQUIRE(second_rooms != nullptr);
                        REQUIRE(second_rooms->size() == 1U);
                        auto const* obj = std::get_if<canonicaljson::Object>(&second_rooms->at(0).storage());
                        REQUIRE(obj != nullptr);
                        REQUIRE(*merovingian::tests::string_member(*obj, "room_id") == "!child1:example.org");
                    }
                }
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy applies the caller's configured room ceiling",
         "[homeserver][space-hierarchy][limits]")
{
    GIVEN("a space tree and a configured maximum of two rooms")
    {
        auto runtime = setup_space_runtime();
        auto request = merovingian::homeserver::SpaceHierarchyRequest{};
        request.room_id = "!space:example.org";
        request.limit = 4U;
        request.max_rooms = 2U;

        WHEN("the client hierarchy is built")
        {
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);

            THEN("the explicit ceiling bounds the response even when the requested page is larger")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 2U);
                REQUIRE(merovingian::tests::string_member(body, "next_batch") != nullptr);
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy honours suggested_only", "[homeserver][space-hierarchy]")
{
    GIVEN("a public space tree with one suggested child")
    {
        auto runtime = setup_space_runtime();
        WHEN("alice requests only suggested rooms")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            request.suggested_only = true;
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("only the root and directly suggested children appear")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 2U);
                auto const ids = std::vector<std::string>{
                    *merovingian::tests::string_member(*std::get_if<canonicaljson::Object>(&rooms->at(0).storage()),
                                                       "room_id"),
                    *merovingian::tests::string_member(*std::get_if<canonicaljson::Object>(&rooms->at(1).storage()),
                                                       "room_id"),
                };
                REQUIRE(ids[0] == "!space:example.org");
                REQUIRE(ids[1] == "!child1:example.org");
            }
        }
    }
}

SCENARIO("handle_client_space_hierarchy honours max_depth", "[homeserver][space-hierarchy]")
{
    GIVEN("a public two-level space tree")
    {
        auto runtime = setup_space_runtime();
        WHEN("max_depth is limited to one")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            request.max_depth = 1U;
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
            THEN("only the root and its immediate children are returned")
            {
                REQUIRE(result.status == 200U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms != nullptr);
                REQUIRE(rooms->size() == 3U);
                auto const* last = std::get_if<canonicaljson::Object>(&rooms->at(2).storage());
                REQUIRE(*merovingian::tests::string_member(*last, "room_id") == "!child2:example.org");
                REQUIRE(merovingian::tests::object_member_as_array(body, "next_batch") == nullptr);
            }
        }
    }
}

SCENARIO("build_federation_space_hierarchy_response returns the room and immediate children",
         "[homeserver][space-hierarchy][federation]")
{
    GIVEN("a public space with children")
    {
        auto runtime = setup_space_runtime();
        WHEN("the federation response is built for the root space")
        {
            auto const body = merovingian::homeserver::build_federation_space_hierarchy_response(
                runtime, "!space:example.org", false, "remote.example.org");
            THEN("it contains the root room and both children")
            {
                REQUIRE(!body.empty());
                auto const response = merovingian::tests::parse_object(body);
                auto const* room = merovingian::tests::object_member_as_object(response, "room");
                REQUIRE(room != nullptr);
                REQUIRE(*merovingian::tests::string_member(*room, "room_id") == "!space:example.org");

                auto const* children = merovingian::tests::object_member_as_array(response, "children");
                REQUIRE(children != nullptr);
                REQUIRE(children->size() == 2U);
            }
        }
    }
}

namespace
{

// A public space with `children` public child rooms, each linked by an m.space.child event whose
// `via` names this server. Rows are pushed straight into the store, so the state index is rebuilt
// when `index` is set and left behind the rows (lookups scan) when it is not.
[[nodiscard]] auto setup_wide_space_runtime(std::size_t children, bool index)
    -> merovingian::homeserver::HomeserverRuntime
{
    auto runtime = merovingian::homeserver::HomeserverRuntime{};
    auto& store = runtime.database.persistent_store;
    auto constexpr alice = std::string_view{"@alice:example.org"};

    auto const add_room = [&](std::string const& room_id, std::string_view create_content) {
        store.rooms.push_back({room_id, std::string{alice}});
        append_event(store, "$create-" + room_id, room_id, alice, 1'000, "m.room.create", create_content);
        append_state(store, room_id, "m.room.create", "", "$create-" + room_id);
        append_event(store, "$join-" + room_id, room_id, alice, 1'001, "m.room.member", R"({"membership":"join"})");
        append_state(store, room_id, "m.room.member", "@alice:example.org", "$join-" + room_id);
        append_event(store, "$rules-" + room_id, room_id, alice, 1'002, "m.room.join_rules",
                     R"({"join_rule":"public"})");
        append_state(store, room_id, "m.room.join_rules", "", "$rules-" + room_id);
    };
    add_room("!space:example.org", R"({"type":"m.space"})");
    for (auto position = std::size_t{0U}; position < children; ++position)
    {
        auto const child = "!child" + std::to_string(position) + ":example.org";
        add_room(child, "{}");
        append_event(store, "$link-" + child, "!space:example.org", alice, 2'000, "m.space.child",
                     R"({"via":["example.org"]})");
        append_state(store, "!space:example.org", "m.space.child", child, "$link-" + child);
    }
    if (index)
    {
        merovingian::database::rebuild_state_index(store);
    }
    return runtime;
}

[[nodiscard]] auto room_ids_of(merovingian::homeserver::SpaceHierarchyResult const& result) -> std::vector<std::string>
{
    auto ids = std::vector<std::string>{};
    auto const body = merovingian::tests::parse_object(result.body);
    auto const* rooms = merovingian::tests::object_member_as_array(body, "rooms");
    REQUIRE(rooms != nullptr);
    for (auto const& room : *rooms)
    {
        auto const* object = std::get_if<canonicaljson::Object>(&room.storage());
        REQUIRE(object != nullptr);
        ids.push_back(*merovingian::tests::string_member(*object, "room_id"));
    }
    return ids;
}

} // namespace

// Security audit run-2 (F-32, ADR-0345). Spec: Matrix v1.19 Client-Server API, "GET /hierarchy"
// (docs/matrix-v1.19-spec/client-server-api.md, "Discovering rooms within spaces"): the walk is
// depth-first; `limit` is "the maximum number of rooms to include per response"; `from` is "a
// pagination token from a previous result". A page is built from the rooms up to its end, not from
// the whole tree.
SCENARIO("A hierarchy page walks only as far as the page reaches", "[homeserver][space-hierarchy][f32]")
{
    GIVEN("a space with 40 child rooms, with and without the state index in step")
    {
        {
            auto const index = GENERATE(true, false);
            auto runtime = setup_wide_space_runtime(40U, index);

            WHEN("the first page asks for two rooms")
            {
                auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 2U};
                auto const first =
                    merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);

                THEN("two rooms come back with a next_batch, and the walk looked at three rooms, not 41")
                {
                    REQUIRE(first.status == 200U);
                    REQUIRE(room_ids_of(first) ==
                            std::vector<std::string>{"!space:example.org", "!child0:example.org"});
                    auto const body = merovingian::tests::parse_object(first.body);
                    REQUIRE(merovingian::tests::string_member(body, "next_batch") != nullptr);
                    REQUIRE(first.rooms_visited == 3U);
                }
            }

            WHEN("every page of five rooms is followed to the end")
            {
                auto collected = std::vector<std::string>{};
                auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 5U};
                auto pages = std::size_t{0U};
                auto bounded = true;
                while (true)
                {
                    auto const page =
                        merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
                    REQUIRE(page.status == 200U);
                    ++pages;
                    // A page walks to the end of itself and one room more, never the whole tree.
                    bounded = bounded && page.rooms_visited <= pages * 5U + 1U;
                    for (auto& id : room_ids_of(page))
                    {
                        collected.push_back(std::move(id));
                    }
                    auto const body = merovingian::tests::parse_object(page.body);
                    auto const* next = merovingian::tests::string_member(body, "next_batch");
                    if (next == nullptr)
                    {
                        break;
                    }
                    request.from = *next;
                    REQUIRE(pages < 20U);
                }

                THEN("the pages hold each of the 41 rooms once, in the order of one whole page")
                {
                    auto whole_request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 100U};
                    auto const whole = merovingian::homeserver::handle_client_space_hierarchy(
                        runtime, "@alice:example.org", whole_request);
                    REQUIRE(collected.size() == 41U);
                    REQUIRE(collected == room_ids_of(whole));
                    REQUIRE(bounded);
                }
            }

            WHEN("a later page changes max_depth")
            {
                auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 2U};
                request.max_depth = 3U;
                auto const first =
                    merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", request);
                auto const body = merovingian::tests::parse_object(first.body);
                auto next_request = merovingian::homeserver::SpaceHierarchyRequest{
                    "!space:example.org", *merovingian::tests::string_member(body, "next_batch"), 2U};
                next_request.max_depth = 2U;
                auto const second =
                    merovingian::homeserver::handle_client_space_hierarchy(runtime, "@alice:example.org", next_request);

                THEN("it is refused with 400 M_INVALID_PARAM")
                {
                    // Spec 400: "suggested_only or max_depth changed during pagination."
                    REQUIRE(second.status == 400U);
                    REQUIRE(second.body.find("M_INVALID_PARAM") != std::string::npos);
                }
            }
        }
    }
}

namespace
{

constexpr auto tree_owner = std::string_view{"@alice:example.org"};

auto add_tree_state(merovingian::database::PersistentStore& store, std::string const& room_id,
                    std::string_view event_type, std::string const& state_key, std::string const& content) -> void
{
    auto const event_id = "$" + std::to_string(store.events.size()) + "-tree";
    append_event(store, event_id, room_id, tree_owner, 1'000, event_type, content);
    append_state(store, room_id, event_type, state_key, event_id);
}

auto add_tree_room(merovingian::database::PersistentStore& store, std::string const& room_id, bool space,
                   std::string_view join_rule = "public") -> void
{
    store.rooms.push_back({room_id, std::string{tree_owner}});
    add_tree_state(store, room_id, "m.room.create", {}, space ? R"({"type":"m.space"})" : "{}");
    add_tree_state(store, room_id, "m.room.join_rules", {}, R"({"join_rule":")" + std::string{join_rule} + R"("})");
}

auto add_tree_link(merovingian::database::PersistentStore& store, std::string const& space, std::string const& child,
                   std::size_t padding = 0U) -> void
{
    add_tree_state(store, space, "m.space.child", child,
                   R"({"via":["example.org"])" +
                       (padding == 0U ? std::string{} : R"(,"x":")" + std::string(padding, 'x') + R"(")") + "}");
}

[[nodiscard]] auto links_of(canonicaljson::Object const& room) -> std::vector<std::string>
{
    auto keys = std::vector<std::string>{};
    auto const* links = merovingian::tests::object_member_as_array(room, "children_state");
    REQUIRE(links != nullptr);
    for (auto const& link : *links)
    {
        auto const* event = std::get_if<canonicaljson::Object>(&link.storage());
        REQUIRE(event != nullptr);
        keys.push_back(*merovingian::tests::string_member(*event, "state_key"));
    }
    return keys;
}

// Every page of a walk, followed to its end.
struct FollowedPages final
{
    // How often each room was listed.
    std::map<std::string, std::size_t> listed{};
    // The links of each room, over all its chunks.
    std::map<std::string, std::set<std::string>> links{};
    std::size_t pages{0U};
    std::size_t most_state_bytes{0U};
    std::size_t largest_body{0U};
    std::uint64_t most_rows_examined{0U};
    // The longest `next_batch`, with its padding percent-encoded.
    std::size_t longest_token{0U};
    // Every `next_batch`, decoded.
    std::vector<std::string> tokens{};
};

[[nodiscard]] auto follow_pages(merovingian::homeserver::HomeserverRuntime& runtime,
                                merovingian::homeserver::SpaceHierarchyRequest request, std::string_view user_id,
                                std::size_t most_pages) -> FollowedPages
{
    auto followed = FollowedPages{};
    while (true)
    {
        auto const& rows = runtime.database.persistent_store.state_rows_examined;
        auto const rows_before = rows.value();
        auto const page = merovingian::homeserver::handle_client_space_hierarchy(runtime, user_id, request);
        REQUIRE(page.status == 200U);
        ++followed.pages;
        followed.most_rows_examined = std::max(followed.most_rows_examined, rows.value() - rows_before);
        followed.most_state_bytes = std::max(followed.most_state_bytes, page.state_bytes_read);
        followed.largest_body = std::max(followed.largest_body, page.body.size());
        auto const body = merovingian::tests::parse_object(page.body);
        for (auto const& room : *merovingian::tests::object_member_as_array(body, "rooms"))
        {
            auto const& object = std::get<canonicaljson::Object>(room.storage());
            auto const& room_id = *merovingian::tests::string_member(object, "room_id");
            ++followed.listed[room_id];
            for (auto& key : links_of(object))
            {
                followed.links[room_id].insert(std::move(key));
            }
        }
        auto const* next = merovingian::tests::string_member(body, "next_batch");
        if (next == nullptr)
        {
            return followed;
        }
        request.from = *next;
        followed.longest_token = std::max(
            followed.longest_token, next->size() + 2U * static_cast<std::size_t>(std::ranges::count(*next, '=')));
        followed.tokens.push_back(merovingian::tests::require_value(merovingian::crypto::base64_urlsafe_decode(*next)));
        REQUIRE(followed.pages < most_pages);
    }
}

// A link of about 62 KB, near the 64 KiB event limit.
constexpr auto link_padding = std::size_t{62'000U};
constexpr auto padded_links = std::size_t{60U};

// A public space with 60 large links to rooms no server holds, and a small room linked after every third.
[[nodiscard]] auto setup_padded_space() -> merovingian::homeserver::HomeserverRuntime
{
    auto runtime = merovingian::homeserver::HomeserverRuntime{};
    auto& store = runtime.database.persistent_store;
    add_tree_room(store, "!space:example.org", true);
    for (auto position = std::size_t{0U}; position < padded_links; ++position)
    {
        add_tree_link(store, "!space:example.org", "!ghost" + std::to_string(position) + ":example.org", link_padding);
        if (position % 3U == 0U)
        {
            auto const child = "!small" + std::to_string(position) + ":example.org";
            add_tree_room(store, child, false);
            add_tree_link(store, "!space:example.org", child);
        }
    }
    merovingian::database::rebuild_state_index(store);
    return runtime;
}

constexpr auto space_budget = merovingian::homeserver::max_hierarchy_state_bytes;

} // namespace

// Spec: Matrix v1.19 Client-Server API, GET /_matrix/client/v1/rooms/{roomId}/hierarchy: `limit` "Servers should apply
// a default value, and impose a maximum value to avoid resource exhaustion"; `next_batch` "Not present when there are
// no further results"; "a given child room might appear multiple times in the response". ADR-0902.
SCENARIO("A hierarchy page reads a bounded number of bytes of a space with large links",
         "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space with 60 links of 62 KB and 20 small rooms among them")
    {
        auto runtime = setup_padded_space();

        WHEN("a user asks for the space alone")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 1U, 0U};
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("the page reads and answers no more than the budget, and says there is more")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.state_bytes_read > 0U);
                REQUIRE(result.state_bytes_read <= space_budget);
                REQUIRE(result.body.size() < space_budget + 65'536U);
                auto const body = merovingian::tests::parse_object(result.body);
                REQUIRE(merovingian::tests::string_member(body, "next_batch") != nullptr);
            }
        }

        WHEN("the space alone is followed to its last page")
        {
            auto const followed =
                follow_pages(runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 1U, 0U},
                             "@bob:example.org", 20U);

            THEN("its chunks together carry every link")
            {
                REQUIRE(followed.listed.size() == 1U);
                REQUIRE(followed.links.at("!space:example.org").size() == padded_links + 20U);
                REQUIRE(followed.most_state_bytes <= space_budget);
            }
        }

        WHEN("the whole tree is followed")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 40U);

            THEN("every small room is listed once, whatever stands before it, and no page passes the budget")
            {
                REQUIRE(followed.listed.size() == 21U);
                for (auto const& [room_id, times] : followed.listed)
                {
                    REQUIRE((times == 1U || room_id == "!space:example.org"));
                }
                REQUIRE(followed.most_state_bytes <= space_budget);
                REQUIRE(followed.largest_body < space_budget + 65'536U);
            }
        }
    }
}

SCENARIO("One event larger than the whole budget does not end the paging", "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space whose first link and first room are each larger than the budget")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        add_tree_link(store, "!space:example.org", "!ghost:example.org", 2U * space_budget);
        add_tree_room(store, "!large:example.org", false);
        add_tree_state(store, "!large:example.org", "m.room.topic", {},
                       R"({"topic":")" + std::string(2U * space_budget, 't') + R"("})");
        add_tree_link(store, "!space:example.org", "!large:example.org");
        add_tree_room(store, "!last:example.org", false);
        add_tree_link(store, "!space:example.org", "!last:example.org");

        WHEN("the tree is followed page by page")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 10U);

            THEN("each room and each link is reached")
            {
                REQUIRE(followed.listed.contains("!large:example.org"));
                REQUIRE(followed.listed.contains("!last:example.org"));
                REQUIRE(followed.links.at("!space:example.org").size() == 3U);
            }
        }
    }
}

SCENARIO("Rooms the user may not see cannot hide the rooms after them", "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space with 30 private rooms of 180 KB of state each, and a public room after them")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = std::size_t{0U}; position < 30U; ++position)
        {
            auto const child = "!private" + std::to_string(position) + ":example.org";
            auto const padding = R"("x":")" + std::string(60'000U, 'x') + R"("})";
            store.rooms.push_back({child, std::string{tree_owner}});
            add_tree_state(store, child, "m.room.create", {}, "{" + padding);
            add_tree_state(store, child, "m.room.join_rules", {}, R"({"join_rule":"invite",)" + padding);
            add_tree_state(store, child, "m.room.history_visibility", {},
                           R"({"history_visibility":"shared",)" + padding);
            add_tree_link(store, "!space:example.org", child);
        }
        add_tree_room(store, "!last:example.org", false);
        add_tree_link(store, "!space:example.org", "!last:example.org");
        merovingian::database::rebuild_state_index(store);

        WHEN("the tree is followed page by page")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 20U);

            THEN("the public room is listed, no private one is, and each page stays in the budget")
            {
                REQUIRE(followed.listed.size() == 2U);
                REQUIRE(followed.listed.contains("!last:example.org"));
                REQUIRE(followed.pages > 1U);
                REQUIRE(followed.most_state_bytes <= space_budget);
            }
        }
    }
}

SCENARIO("A space with more links than one chunk carries is listed with the rest on the next page",
         "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space with one link more than the cap")
    {
        constexpr auto cap = merovingian::homeserver::max_hierarchy_links_per_chunk;
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = std::size_t{0U}; position < cap; ++position)
        {
            add_tree_link(store, "!space:example.org", "!ghost" + std::to_string(position) + ":example.org");
        }
        add_tree_room(store, "!last:example.org", false);
        add_tree_link(store, "!space:example.org", "!last:example.org");
        merovingian::database::rebuild_state_index(store);

        WHEN("the tree is followed page by page")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const first =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);
            auto const followed = follow_pages(runtime, request, "@bob:example.org", 10U);

            THEN("the first page holds the cap, and the pages together hold every link and the last room")
            {
                auto const body = merovingian::tests::parse_object(first.body);
                auto const& rooms = *merovingian::tests::object_member_as_array(body, "rooms");
                REQUIRE(rooms.size() == 1U);
                REQUIRE(links_of(std::get<canonicaljson::Object>(rooms.front().storage())).size() == cap);
                REQUIRE(followed.links.at("!space:example.org").size() == cap + 1U);
                REQUIRE(followed.listed.at("!last:example.org") == 1U);
            }
        }
    }
}

SCENARIO("Paging through spaces that link to each other ends, and enters each space once",
         "[homeserver][space-hierarchy][pagination]")
{
    GIVEN("six spaces that all link to each other, each with one room of its own")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        auto const space = [](int position) {
            return "!space" + std::to_string(position) + ":example.org";
        };
        for (auto from = 0; from < 6; ++from)
        {
            add_tree_room(store, space(from), true);
            for (auto to = 0; to < 6; ++to)
            {
                add_tree_link(store, space(from), space(to));
            }
            auto const child = "!room" + std::to_string(from) + ":example.org";
            add_tree_room(store, child, false);
            add_tree_link(store, space(from), child);
        }

        WHEN("the tree is followed one and two rooms at a time")
        {
            auto const limit = GENERATE(std::size_t{1U}, std::size_t{2U});
            auto request = merovingian::homeserver::SpaceHierarchyRequest{space(0), {}, limit, 10U};
            auto const followed = follow_pages(runtime, request, "@bob:example.org", 13U);

            THEN("each of the twelve rooms is listed once")
            {
                REQUIRE(followed.listed.size() == 12U);
                REQUIRE(std::ranges::all_of(followed.listed, [](auto const& room) {
                    return room.second == 1U;
                }));
            }
        }
    }
}

SCENARIO("A pagination token gives no more access than the user has", "[homeserver][space-hierarchy][pagination]")
{
    GIVEN("a public space, and a private space that links to a public room")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        add_tree_room(store, "!private:example.org", true, "invite");
        add_tree_room(store, "!first:example.org", false);
        add_tree_room(store, "!second:example.org", false);
        add_tree_link(store, "!private:example.org", "!first:example.org");
        add_tree_link(store, "!private:example.org", "!second:example.org");
        auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
        // A stack of spaces, and what follows it.
        auto const token = [](std::string_view stack, std::string_view rest) {
            return merovingian::crypto::base64_urlsafe_encode(
                       R"({"max_depth":3,"room_id":"!space:example.org","spaces":"","suggested_only":false,"visits":1,)"
                       R"("stack":)" +
                       std::string{stack} + std::string{rest} + "}")
                .value();
        };
        constexpr auto root = std::string_view{R"([{"room_id":"!space:example.org","via":[]})"};

        WHEN("a user writes a token that points into the private space")
        {
            request.from = token(std::string{root} + R"(,{"room_id":"!private:example.org","via":[],"link":0}])", "");
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("no room is listed through it")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(room_ids_of(result).empty());
            }
        }

        WHEN("the token asks for the rest of the private space's links")
        {
            request.from =
                token(std::string{root} + "]", R"(,"at":{"room_id":"!private:example.org","via":[],"link":1})");
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("nothing of it is listed")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(room_ids_of(result).empty());
            }
        }

        WHEN("a token is deeper than the request, incomplete, or says nothing that can be done")
        {
            auto const place = std::string{R"(,{"room_id":"!a:x","via":[]})"};
            auto const broken =
                GENERATE_COPY(token(std::string{root} + place + place + place + "]", ""), token("[]", ""),
                              token(R"([{"room_id":"!private:example.org","via":[],"link":0}])", ""),
                              token("[]", R"(,"at":{"room_id":"!private:example.org","via":[]})"), token("[1]", ""),
                              token(std::string{root} + "]", R"(,"at":{"room_id":"!a:x"})"),
                              token(std::string{root} + "]", R"(,"at":{"room_id":"no sigil","via":[]})"),
                              token(std::string{root} + "]", R"(,"at":{"room_id":"!a:x","via":[],"link":-1})"),
                              token(std::string{root} + "]", R"(,"at":{"room_id":"!a:x","via":["a","b","c","d"]})"),
                              std::string{"not a token"});
            request.from = broken;
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("it is refused with 400 M_INVALID_PARAM")
            {
                // Spec 400: "The `from` token is unknown to the server."
                REQUIRE(result.status == 400U);
                REQUIRE(result.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }
    }
}

// Spec: Matrix v1.19 Server-Server API, GET /_matrix/federation/v1/hierarchy/{roomId}: the endpoint "does not
// paginate". `inaccessible_children`: "Rooms which the responding server cannot provide details on will be outright
// excluded from the response instead"; the rooms listed there "should not be re-requested". The chunk of a child has no
// `children_state` in the specification. ADR-0902.
SCENARIO("A peer's hierarchy answer reads a bounded number of bytes and hides no room for good",
         "[homeserver][space-hierarchy][federation][byte-budget]")
{
    GIVEN("a space with 60 links of 62 KB and 20 small rooms among them")
    {
        auto runtime = setup_padded_space();

        WHEN("a server asks for the space")
        {
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!space:example.org", false, "remote.example.org");

            THEN("the answer stays in the budget, and every ordinary link is in it")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.state_bytes_read > 0U);
                REQUIRE(result.state_bytes_read <= space_budget);
                REQUIRE(result.body.size() < space_budget + 65'536U);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const links = links_of(*merovingian::tests::object_member_as_object(body, "room"));
                for (auto position = std::size_t{0U}; position < padded_links; position += 3U)
                {
                    auto const child = "!small" + std::to_string(position) + ":example.org";
                    REQUIRE(std::ranges::find(links, child) != links.end());
                }
            }

            AND_THEN("a room left out for the budget is not called inaccessible")
            {
                auto const body = merovingian::tests::parse_object(result.body);
                REQUIRE(merovingian::tests::object_member_as_array(body, "children")->size() < 20U);
                REQUIRE(merovingian::tests::object_member_as_array(body, "inaccessible_children")->empty());
            }
        }
    }

    GIVEN("a small space with a child space whose links do not fit the budget")
    {
        auto runtime = setup_padded_space();
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!parent:example.org", true);
        add_tree_link(store, "!parent:example.org", "!space:example.org");

        WHEN("a server asks for the parent")
        {
            auto const result = merovingian::homeserver::answer_federation_space_hierarchy(
                runtime, "!parent:example.org", false, "remote.example.org");

            THEN("the child space is described without a `children_state`, so that the server asks for it")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.state_bytes_read <= space_budget);
                auto const body = merovingian::tests::parse_object(result.body);
                auto const& children = *merovingian::tests::object_member_as_array(body, "children");
                REQUIRE(children.size() == 1U);
                auto const& child = std::get<canonicaljson::Object>(children.front().storage());
                REQUIRE(*merovingian::tests::string_member(child, "room_type") == "m.space");
                REQUIRE(merovingian::tests::object_member(child, "children_state") == nullptr);
            }
        }
    }
}

// Spec: Matrix v1.19 Client-Server API, GET /_matrix/client/v1/room_summary/{roomIdOrAlias}; it answers without a
// token.
SCENARIO("A room summary reads each of the room's state events once", "[homeserver][room-summary][byte-budget]")
{
    GIVEN("a public room whose nine state events are 60 KB each")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        store.rooms.push_back({"!room:example.org", std::string{tree_owner}});
        auto const add_padded = [&store](std::string_view event_type, std::string const& members) {
            add_tree_state(store, "!room:example.org", event_type, {},
                           "{" + members + R"(,"x":")" + std::string(60'000U, 'x') + R"("})");
        };
        add_padded("m.room.create", R"("type":"m.space","room_version":"10")");
        add_padded("m.room.join_rules", R"("join_rule":"public")");
        add_padded("m.room.history_visibility", R"("history_visibility":"shared")");
        add_padded("m.room.guest_access", R"("guest_access":"can_join")");
        add_padded("m.room.name", R"("name":"Name")");
        add_padded("m.room.topic", R"("topic":"Topic")");
        add_padded("m.room.canonical_alias", R"("alias":"#room:example.org")");
        add_padded("m.room.avatar", R"("url":"mxc://example.org/a")");
        add_padded("m.room.encryption", R"("algorithm":"m.megolm.v1.aes-sha2")");

        WHEN("a caller without a token asks for the summary")
        {
            auto const result =
                merovingian::homeserver::handle_client_room_summary(runtime, {}, "!room:example.org", {}, "client");

            THEN("nine events are read, and the summary has every field")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.state_bytes_read > 9U * 60'000U);
                REQUIRE(result.state_bytes_read < 10U * 60'000U);
                REQUIRE(result.body ==
                        R"({"avatar_url":"mxc://example.org/a","canonical_alias":"#room:example.org",)"
                        R"("encryption":"m.megolm.v1.aes-sha2","guest_can_join":true,"join_rule":"public",)"
                        R"("name":"Name","num_joined_members":0,"room_id":"!room:example.org","room_type":"m.space",)"
                        R"("room_version":"10","topic":"Topic","world_readable":false})");
            }
        }
    }
}

SCENARIO("A summary of an unchanged room parses nothing again, and one of many small values is cut short",
         "[homeserver][room-summary][byte-budget][security][adr-0981]")
{
    GIVEN("a public room of whose state one event names two rooms in its join rule")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        store.rooms.push_back({"!room:example.org", std::string{tree_owner}});
        add_tree_state(store, "!room:example.org", "m.room.create", {}, R"({"room_version":"10"})");
        add_tree_state(store, "!room:example.org", "m.room.join_rules", {},
                       R"({"join_rule":"knock_restricted","allow":[{"type":"m.room_membership","room_id":"!a:x.org"},)"
                       R"({"type":"m.room_membership","room_id":"!b:x.org"}]})");
        add_tree_state(store, "!room:example.org", "m.room.history_visibility", {},
                       R"({"history_visibility":"world_readable"})");
        auto const summary = [&runtime] {
            return merovingian::homeserver::handle_client_room_summary(runtime, {}, "!room:example.org", {}, "client");
        };

        WHEN("its summary is asked for twice")
        {
            auto const first = summary();
            auto const parsed = runtime.public_room_summaries.parsed_events();
            auto const second = summary();

            THEN("the same is answered, and the second answer parsed no event and cost less")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(first.body.contains(R"("allowed_room_ids":["!a:x.org","!b:x.org"])"));
                REQUIRE(first.body == second.body);
                REQUIRE(parsed == 3U);
                REQUIRE(runtime.public_room_summaries.parsed_events() == parsed);
                REQUIRE(second.state_bytes_read < first.state_bytes_read);
            }
        }

        WHEN("five of its state events are 60 KB of empty lists each, and the summary is asked for")
        {
            auto lists = std::string{"[]"};
            while (lists.size() < 60'000U)
            {
                lists += ",[]";
            }
            for (auto const& [event_type, member] : {
                     std::pair{"m.room.guest_access",    "guest_access"},
                     std::pair{"m.room.name",            "name"        },
                     std::pair{"m.room.topic",           "topic"       },
                     std::pair{"m.room.avatar",          "url"         },
                     std::pair{"m.room.canonical_alias", "alias"       }
            })
            {
                add_tree_state(store, "!room:example.org", event_type, {},
                               R"({")" + std::string{member} + R"(":"text","x":[)" + lists + "]}");
            }
            auto const result = summary();

            THEN("the values run out long before the bytes, and what was left out is not there")
            {
                REQUIRE(result.status == 200U);
                REQUIRE(result.body.contains(R"("name":"text")"));
                REQUIRE_FALSE(result.body.contains("avatar_url"));
                REQUIRE(result.state_bytes_read < merovingian::homeserver::max_hierarchy_state_bytes / 4U);
            }
        }
    }
}

SCENARIO("A listed link keeps the whole content of its event", "[homeserver][space-hierarchy]")
{
    GIVEN("a space with a link that carries a key of its sender's own")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        add_tree_state(store, "!space:example.org", "m.space.child", "!child:example.org",
                       R"({"via":["example.org"],"order":"a","org.example.note":{"text":"\"quoted\""}})");

        WHEN("a user and a server ask for the space")
        {
            auto const request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            auto const client =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);
            auto const peer = merovingian::homeserver::answer_federation_space_hierarchy(runtime, "!space:example.org",
                                                                                         false, "remote.example.org");

            THEN("both get the stripped state event with its content unchanged")
            {
                auto const link = std::string_view{
                    R"("children_state":[{"content":{"order":"a","org.example.note":{"text":"\"quoted\""},)"
                    R"("via":["example.org"]},"origin_server_ts":1000,"sender":"@alice:example.org",)"
                    R"("state_key":"!child:example.org","type":"m.space.child"}])"};
                REQUIRE(client.body.find(link) != std::string::npos);
                REQUIRE(peer.body.find(link) != std::string::npos);
            }
        }
    }
}

// A removed link has no `via`. Spec: "When not present or invalid (not an array), the child room is not considered to
// be part of the space."
SCENARIO("A pagination token does not name a room the space no longer links to",
         "[homeserver][space-hierarchy][pagination]")
{
    GIVEN("a space with large links, and a public space after them that has removed one of its links")
    {
        // The budget ends inside the second space, and for some of these sizes at the removed link.
        auto const padding = GENERATE(range(std::size_t{40'000U}, std::size_t{60'000U}, std::size_t{1'000U}));
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = 0; position < 16; ++position)
        {
            add_tree_link(store, "!space:example.org", "!ghost" + std::to_string(position) + ":example.org",
                          link_padding);
        }
        add_tree_link(store, "!space:example.org", "!other:example.org", padding);
        add_tree_room(store, "!other:example.org", true);
        add_tree_link(store, "!other:example.org", "!first:example.org");
        add_tree_state(store, "!other:example.org", "m.space.child", "!removed:example.org",
                       R"({"x":")" + std::string(2'000U, 'x') + R"("})");
        add_tree_link(store, "!other:example.org", "!last:example.org");

        WHEN("a user follows the pages")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 20U);

            THEN("no token holds the removed room's ID, and the links that are left are all listed")
            {
                REQUIRE(std::ranges::none_of(followed.tokens, [](std::string const& token) {
                    return token.find("removed") != std::string::npos;
                }));
                REQUIRE(followed.links.at("!other:example.org") ==
                        std::set<std::string>{"!first:example.org", "!last:example.org"});
            }
        }
    }
}

SCENARIO("A token cannot make the server follow the links of a room that is not a space",
         "[homeserver][space-hierarchy][pagination]")
{
    GIVEN("a space, and a public room that is no space but holds an m.space.child event")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        add_tree_room(store, "!plain:example.org", false);
        add_tree_room(store, "!other:example.org", false);
        add_tree_link(store, "!plain:example.org", "!other:example.org");

        WHEN("a user writes a token that goes on inside that room")
        {
            // In the form of this version, and in the one that named links by their room.
            auto const place = GENERATE(
                std::string_view{
                    R"("stack":[{"room_id":"!space:example.org","via":[]},{"link":0,"room_id":"!plain:example.org","via":[]}])"},
                std::string_view{R"("after":false,"path":["!plain:example.org","!x"])"});
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"};
            request.from = merovingian::crypto::base64_urlsafe_encode(
                R"({"max_depth":3,"room_id":"!space:example.org","spaces":"","suggested_only":false,"visits":0,)" +
                std::string{place} + "}");
            auto const result =
                merovingian::homeserver::handle_client_space_hierarchy(runtime, "@bob:example.org", request);

            THEN("the room it links to is not listed")
            {
                REQUIRE(result.body.find("!other:example.org") == std::string::npos);
            }
        }
    }
}

SCENARIO("A space that fits a page is listed once, with all its links, wherever the page before it ends",
         "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space whose links use up most of the budget, and a smaller space after them")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = 0; position < 15; ++position)
        {
            add_tree_link(store, "!space:example.org", "!ghost" + std::to_string(position) + ":example.org",
                          link_padding);
        }
        add_tree_room(store, "!small:example.org", true);
        for (auto position = 0; position < 6; ++position)
        {
            add_tree_link(store, "!small:example.org", "!child" + std::to_string(position) + ":example.org", 30'000U);
        }
        add_tree_link(store, "!space:example.org", "!small:example.org");

        WHEN("the tree is followed page by page")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 10U);

            THEN("the smaller space has one chunk, and it is complete")
            {
                REQUIRE(followed.listed.at("!small:example.org") == 1U);
                REQUIRE(followed.links.at("!small:example.org").size() == 6U);
                REQUIRE(followed.listed.at("!space:example.org") == 1U);
            }
        }
    }
}

SCENARIO("Links that lead nowhere do not make one page look at the state of a space again and again",
         "[homeserver][space-hierarchy][byte-budget]")
{
    GIVEN("a space with 20,000 m.space.child events whose key is no room ID, and a room linked after them")
    {
        constexpr auto rows = std::size_t{20'000U};
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = std::size_t{0U}; position < rows; ++position)
        {
            add_tree_link(store, "!space:example.org", "x" + std::to_string(position));
        }
        add_tree_room(store, "!last:example.org", false);
        add_tree_link(store, "!space:example.org", "!last:example.org");
        merovingian::database::rebuild_state_index(store);

        WHEN("the tree is followed page by page")
        {
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org"}, "@bob:example.org", 30U);

            THEN("no page looks at the rows of the space more than twice, and the room is found")
            {
                REQUIRE(followed.most_rows_examined < 2U * rows + 100U);
                REQUIRE(followed.listed.at("!last:example.org") == 1U);
            }
        }
    }
}

// The request line may have 8,192 bytes (http::RequestLimits). The rest of it is the path with the room ID, at most 765
// bytes when percent-encoded, and a few short parameters.
constexpr auto longest_usable_token = std::size_t{7'200U};

SCENARIO("A pagination token fits a request line, whatever the rooms are called",
         "[homeserver][space-hierarchy][pagination]")
{
    GIVEN("a space with 130 spaces, nine nested spaces whose IDs are long and need escaping, and a room after them")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        add_tree_room(store, "!space:example.org", true);
        for (auto position = 0; position < 130; ++position)
        {
            auto const child = "!s" + std::to_string(position) + ":example.org";
            add_tree_room(store, child, true);
            add_tree_link(store, "!space:example.org", child);
        }
        auto parent = std::string{"!space:example.org"};
        for (auto level = 0; level < 9; ++level)
        {
            auto const child = "!" + std::string(240U, '\x01') + std::to_string(level) + ":x";
            add_tree_room(store, child, true);
            add_tree_link(store, parent, child);
            parent = child;
        }
        add_tree_room(store, "!last:example.org", false);
        add_tree_link(store, "!space:example.org", "!last:example.org");

        WHEN("the tree is followed ten rooms at a time and one at a time")
        {
            auto const limit = GENERATE(std::size_t{10U}, std::size_t{1U});
            auto const followed = follow_pages(
                runtime, merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, limit, 10U},
                "@bob:example.org", 200U);

            THEN("every token can be sent back, and the room after the long names is reached")
            {
                REQUIRE(followed.longest_token <= longest_usable_token);
                REQUIRE(followed.listed.contains("!last:example.org"));
                REQUIRE(followed.listed.contains("!s129:example.org"));
            }
        }
    }

    GIVEN("eight nested spaces, and a token that holds three long server names for each")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        auto via = std::string{};
        for (auto const* letter : {"a", "b", "c"})
        {
            via += (via.empty() ? "\"" : ",\"") + std::string{letter} + std::string(230U, 'x') + "\"";
        }
        add_tree_room(store, "!space:example.org", true);
        auto parent = std::string{"!space:example.org"};
        auto stack = std::string{R"({"room_id":"!space:example.org","via":[],"link":1})"};
        for (auto level = 0; level < 8; ++level)
        {
            auto const child = "!level" + std::to_string(level) + ":example.org";
            add_tree_room(store, child, true);
            add_tree_link(store, parent, child);
            stack += R"(,{"room_id":")" + child + R"(","link":0,"via":[)" + via + "]}";
            parent = child;
        }
        for (auto const* child : {"!first:example.org", "!second:example.org"})
        {
            add_tree_room(store, child, false);
            add_tree_link(store, parent, child);
        }

        WHEN("a page ends in the innermost space")
        {
            auto request = merovingian::homeserver::SpaceHierarchyRequest{"!space:example.org", {}, 1U, 10U};
            request.from = merovingian::crypto::base64_urlsafe_encode(
                R"({"max_depth":10,"room_id":"!space:example.org","spaces":"","suggested_only":false,"visits":0,"stack":[)" +
                stack + "]}");
            auto const followed = follow_pages(runtime, request, "@bob:example.org", 20U);

            THEN("its token keeps the first server of each, and the walk goes on where it was")
            {
                REQUIRE(followed.longest_token <= longest_usable_token);
                REQUIRE(followed.tokens.front().find("axxx") != std::string::npos);
                REQUIRE(followed.tokens.front().find("bxxx") == std::string::npos);
                REQUIRE(followed.listed.at("!first:example.org") == 1U);
                REQUIRE(followed.listed.at("!second:example.org") == 1U);
            }
        }
    }
}
