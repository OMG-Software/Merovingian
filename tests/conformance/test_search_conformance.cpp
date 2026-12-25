// SPDX-License-Identifier: GPL-3.0-or-later
#include "../support/InMemoryDatabaseConfig.hpp"
//
// +-------------------------------------------------------------------------+
// |            POST /_matrix/client/v3/search — CONFORMANCE                 |
// |                                                                         |
// |  Spec: Matrix Client-Server API v1.19 §Server Side Search               |
// |  URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#server-side-search |
// |                                                                         |
// |  The most important scenarios here are the access-control ones: search  |
// |  scans every event the caller is joined to across every room, so a      |
// |  membership mistake is a server-wide disclosure rather than a           |
// |  single-room bug. Every "must not appear" assertion is paired with a    |
// |  "must appear" assertion in the same scenario so a vacuously empty      |
// |  result set cannot pass the negative check by accident.                 |
// +-------------------------------------------------------------------------+

#include "../support/JsonTestSupport.hpp"
#include "../support/MasterKey.hpp"
#include "../support/RegistrationToken.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/config/ClientRateLimitsConfig.hpp"
#include "merovingian/config/Config.hpp"
#include "merovingian/config/ListenersConfig.hpp"
#include "merovingian/config/LogModulesConfig.hpp"
#include "merovingian/config/SecurityConfig.hpp"
#include "merovingian/config/ServerConfig.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace
{

using namespace merovingian::tests;

[[nodiscard]] auto search_config() -> merovingian::config::Config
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

[[nodiscard]] auto register_and_login(merovingian::homeserver::ClientServerRuntime& rt, std::string const& localpart)
    -> std::string
{
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                rt, {"POST",
                     "/_matrix/client/v3/register",
                     {},
                     merovingian::tests::registration_json(localpart, "CorrectHorse7!")})
                .response.status == 200U);
    auto const login = merovingian::homeserver::handle_client_server_request(
        rt, {"POST",
             "/_matrix/client/v3/login",
             {},
             std::string{R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)"} + localpart +
                 R"(:example.org"},"password":"CorrectHorse7!","device_id":")" + localpart + R"(_DEV"})"});
    REQUIRE(login.response.status == 200U);
    auto const body = parse_object(login.response.body);
    auto const* token = string_member(body, "access_token");
    REQUIRE(token != nullptr);
    return *token;
}

// Reads a JSON number member as a double regardless of how it round-tripped.
// JSON draws no int/float distinction, and the canonical serializer emits the
// shortest form that round-trips -- so an integral rank such as 1.0 is written
// as `1` and parsed back as an integer. Asserting purely on the double
// alternative would therefore fail for correct integral ranks. Returns nullopt
// when the member is absent or not a number at all.
[[nodiscard]] auto number_member(merovingian::canonicaljson::Object const& object, std::string_view key)
    -> std::optional<double>
{
    if (auto const* as_double = double_member(object, key); as_double != nullptr)
    {
        return *as_double;
    }
    if (auto const* as_int = int_member(object, key); as_int != nullptr)
    {
        return static_cast<double>(*as_int);
    }
    return std::nullopt;
}

// Creates a room with `preset` and optionally invites `invitee_user_id`
// (does not join them). `preset == "private_chat"` auto-enables
// m.room.encryption (see RoomService.cpp); `preset == "public_chat"` never
// does.
[[nodiscard]] auto create_room(merovingian::homeserver::ClientServerRuntime& rt, std::string const& owner_token,
                               std::string const& preset, std::string const& invitee_user_id = {}) -> std::string
{
    auto body = std::string{"{\"preset\":\""} + preset + "\"";
    if (!invitee_user_id.empty())
    {
        body += ",\"invite\":[\"" + invitee_user_id + "\"]";
    }
    body += "}";
    auto const resp = merovingian::homeserver::handle_client_server_request(
        rt, {"POST", "/_matrix/client/v3/createRoom", owner_token, body});
    REQUIRE(resp.response.status == 200U);
    auto const parsed = parse_object(resp.response.body);
    auto const* room_id = string_member(parsed, "room_id");
    REQUIRE(room_id != nullptr);
    return *room_id;
}

auto join_room(merovingian::homeserver::ClientServerRuntime& rt, std::string const& token, std::string const& room_id)
    -> void
{
    REQUIRE(merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/join", token, "{}"})
                .response.status == 200U);
}

[[nodiscard]] auto send_text_message(merovingian::homeserver::ClientServerRuntime& rt, std::string const& token,
                                     std::string const& room_id, std::string const& txn_id, std::string const& body)
    -> std::string
{
    auto const resp = merovingian::homeserver::handle_client_server_request(
        rt, {"PUT", "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/" + txn_id, token,
             "{\"msgtype\":\"m.text\",\"body\":\"" + body + "\"}"});
    REQUIRE(resp.response.status == 200U);
    auto const parsed = parse_object(resp.response.body);
    auto const* event_id = string_member(parsed, "event_id");
    REQUIRE(event_id != nullptr);
    return *event_id;
}

auto set_ignored_users(merovingian::homeserver::ClientServerRuntime& rt, std::string const& token,
                       std::string const& percent_encoded_user_id, std::string const& ignored_users_body) -> void
{
    auto const resp = merovingian::homeserver::handle_client_server_request(
        rt, {"PUT", "/_matrix/client/v3/user/" + percent_encoded_user_id + "/account_data/m.ignored_user_list", token,
             ignored_users_body});
    REQUIRE(resp.response.status == 200U);
}

// POSTs /search and returns the raw DispatchResult, for scenarios that need
// to inspect the status code themselves (unauthenticated / malformed body).
[[nodiscard]] auto raw_search(merovingian::homeserver::ClientServerRuntime& rt, std::string const& token,
                              std::string const& request_body, std::string const& query = {})
    -> merovingian::homeserver::DispatchResult
{
    return merovingian::homeserver::handle_client_server_request(
        rt, {"POST", "/_matrix/client/v3/search" + query, token, request_body});
}

// POSTs /search, requires 200, and returns the parsed
// `search_categories.room_events` object.
[[nodiscard]] auto search(merovingian::homeserver::ClientServerRuntime& rt, std::string const& token,
                          std::string const& request_body, std::string const& query = {})
    -> merovingian::canonicaljson::Object
{
    auto const resp = raw_search(rt, token, request_body, query);
    REQUIRE(resp.response.status == 200U);
    auto const body = parse_object(resp.response.body);
    auto const* categories = object_member_as_object(body, "search_categories");
    REQUIRE(categories != nullptr);
    auto const* room_events = object_member_as_object(*categories, "room_events");
    REQUIRE(room_events != nullptr);
    return *room_events;
}

// Builds a minimal request body: {"search_categories":{"room_events":{"search_term":"<term>"[,<extra>]}}}
[[nodiscard]] auto body_for_term(std::string const& term, std::string const& extra_fields = {}) -> std::string
{
    auto out = std::string{"{\"search_categories\":{\"room_events\":{\"search_term\":\""} + term + "\"";
    if (!extra_fields.empty())
    {
        out += "," + extra_fields;
    }
    out += "}}}";
    return out;
}

// True when some element of `results` (the `results` array from a search
// response) is a result for `event_id`. Checked via the element's own
// `result.event_id` field, never a substring search over serialized JSON —
// prev_events/auth_events on a *different*, legitimately-returned event can
// quote a suppressed event's id verbatim.
[[nodiscard]] auto results_contain_event(merovingian::canonicaljson::Array const& results, std::string const& event_id)
    -> bool
{
    return std::ranges::any_of(results, [&](merovingian::canonicaljson::Value const& entry) {
        auto const* entry_obj = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        auto const* result_obj = entry_obj != nullptr ? object_member_as_object(*entry_obj, "result") : nullptr;
        auto const* id = result_obj != nullptr ? string_member(*result_obj, "event_id") : nullptr;
        return id != nullptr && *id == event_id;
    });
}

[[nodiscard]] auto find_result(merovingian::canonicaljson::Array const& results, std::string const& event_id)
    -> merovingian::canonicaljson::Object const*
{
    for (auto const& entry : results)
    {
        auto const* entry_obj = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
        auto const* result_obj = entry_obj != nullptr ? object_member_as_object(*entry_obj, "result") : nullptr;
        auto const* id = result_obj != nullptr ? string_member(*result_obj, "event_id") : nullptr;
        if (id != nullptr && *id == event_id)
        {
            return entry_obj;
        }
    }
    return nullptr;
}

} // namespace

// ── Basic match shape ───────────────────────────────────────────────────────

// Spec MUST: a search result carries `rank` and `result` (the matched
// ClientEvent, with its required event_id/type/sender/room_id/content
// fields). `context` is "Context for result, if requested": it is present when the request carried
// `event_context` and absent otherwise (F-31, ADR-0333; before 0.12.70 it was always built).
SCENARIO("a matching event is returned with rank and result fields, and context only when requested",
         "[search][conformance]")
{
    GIVEN("alice has sent a message in her own room")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        auto const event_id = send_text_message(rt, alice, room_id, "txn-basic", "the quick brown fox");

        WHEN("alice searches for a word that appears in the message")
        {
            auto const room_events = search(rt, alice, body_for_term("quick"));

            THEN("count is 1 and the result carries the spec-required fields")
            {
                auto const* count = int_member(room_events, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1); // Spec: "approximate count of the total number of results found"

                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 1U);

                auto const* result_entry = find_result(*results, event_id);
                REQUIRE(result_entry != nullptr); // Spec: "result: The event that matched."

                auto const rank = number_member(*result_entry, "rank");
                REQUIRE(rank.has_value()); // Spec: rank is a "number"
                REQUIRE(*rank > 0.0);      // Spec: "Higher is closer."

                auto const* result_obj = object_member_as_object(*result_entry, "result");
                REQUIRE(result_obj != nullptr);
                auto const* type = string_member(*result_obj, "type");
                REQUIRE(type != nullptr);
                REQUIRE(*type == "m.room.message");
                auto const* sender = string_member(*result_obj, "sender");
                REQUIRE(sender != nullptr);
                REQUIRE(*sender == "@alice:example.org");
                auto const* returned_room_id = string_member(*result_obj, "room_id");
                REQUIRE(returned_room_id != nullptr);
                REQUIRE(*returned_room_id == room_id);

                // Spec: "context: Context for result, if requested." This request did not ask for it.
                REQUIRE(object_member(*result_entry, "context") == nullptr);
            }
        }

        WHEN("alice searches for the same word and asks for event_context")
        {
            auto const room_events = search(rt, alice, body_for_term("quick", "\"event_context\":{}"));

            THEN("the result carries a context with its events and pagination tokens")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                auto const* result_entry = find_result(*results, event_id);
                REQUIRE(result_entry != nullptr);
                auto const* context = object_member_as_object(*result_entry, "context");
                REQUIRE(context != nullptr); // Spec: "context: Context for result, if requested."
                REQUIRE(object_member_as_array(*context, "events_before") != nullptr);
                REQUIRE(object_member_as_array(*context, "events_after") != nullptr);
                REQUIRE(string_member(*context, "start") != nullptr);
                REQUIRE(string_member(*context, "end") != nullptr);
            }
        }

        WHEN("alice searches for a term that appears nowhere")
        {
            auto const room_events = search(rt, alice, body_for_term("giraffeunicorn"));

            THEN("no results are returned and count is zero")
            {
                auto const* count = int_member(room_events, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 0);
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->empty());
                REQUIRE(object_member(room_events, "next_batch") == nullptr); // Spec: absent when no more results
            }
        }
    }
}

// Spec MUST: "An approximate count of the total number of results found."
SCENARIO("count reflects the number of matching events found", "[search][conformance]")
{
    GIVEN("a room with three matching messages and two non-matching ones")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        std::ignore = send_text_message(rt, alice, room_id, "txn-c1", "irrelevant message one");
        auto const id_a = send_text_message(rt, alice, room_id, "txn-c2", "banana split please");
        std::ignore = send_text_message(rt, alice, room_id, "txn-c3", "irrelevant message two");
        auto const id_b = send_text_message(rt, alice, room_id, "txn-c4", "another banana story");
        auto const id_c = send_text_message(rt, alice, room_id, "txn-c5", "banana bread recipe");

        WHEN("alice searches for the common word")
        {
            auto const room_events = search(rt, alice, body_for_term("banana"));

            THEN("count is exactly 3 and all three matching events are present")
            {
                auto const* count = int_member(room_events, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 3);
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 3U);
                REQUIRE(results_contain_event(*results, id_a));
                REQUIRE(results_contain_event(*results, id_b));
                REQUIRE(results_contain_event(*results, id_c));
            }
        }
    }
}

// ── Access control ──────────────────────────────────────────────────────────

// The most important scenario in this file: search must never surface an
// event from a room the caller is not joined to, even when the term matches
// perfectly. Paired with a positive assertion (alice's own matching event IS
// found) so an implementation bug that made search return nothing at all
// could not pass this scenario by accident.
SCENARIO("search never returns an event from a room the caller is not a member of", "[search][conformance][security]")
{
    GIVEN("alice and bob each have their own room, and alice is not a member of bob's room")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const bob = register_and_login(rt, "bob");
        auto const alice_room = create_room(rt, alice, "public_chat");
        auto const bob_room = create_room(rt, bob, "public_chat");

        auto const alice_event =
            send_text_message(rt, alice, alice_room, "txn-alice-secret", "the topsecretword is safe here");
        auto const bob_event = send_text_message(rt, bob, bob_room, "txn-bob-secret", "the topsecretword leaks here");

        WHEN("alice searches for the shared term")
        {
            auto const room_events = search(rt, alice, body_for_term("topsecretword"));

            THEN("only alice's own event is returned; bob's event from the room she is not in is absent")
            {
                auto const* count = int_member(room_events, "count");
                REQUIRE(count != nullptr);
                REQUIRE(*count == 1); // Spec: "Only events that the user is allowed to see will be searched."

                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results_contain_event(*results, alice_event)); // positive counterpart
                REQUIRE_FALSE(results_contain_event(*results, bob_event));
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Server Side Search
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#server-side-search
//
// "The search API allows clients to perform full text search across events in all rooms that
// the user has been in, including those that they have left. Only events that the user is
// allowed to see will be searched, e.g. it won't include events in rooms that happened after you
// left." Room History Visibility: "After a user has left a room, they may see any events which
// they were allowed to see before they left the room, but no events received after they left."
// Conformance audit R16.
SCENARIO("search covers a room the caller has left, up to the point they left", "[search][conformance][security][r16]")
{
    GIVEN("bob joined alice's room, saw a message and a room name, and left before more of both")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        // Fixture: the homeserver must start.
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const bob = register_and_login(rt, "bob");
        auto const room = create_room(rt, alice, "public_chat");
        join_room(rt, bob, room);
        // Fixture: alice names the room before bob leaves.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"PUT", "/_matrix/client/v3/rooms/" + room + "/state/m.room.name/", alice,
                         R"({"name":"Name bob saw"})"})
                    .response.status == 200U);
        auto const before_leave =
            send_text_message(rt, alice, room, "txn-before-leave", "the lighthouseword before bob left");
        // Fixture: bob must leave the room.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/leave", bob, "{}"})
                    .response.status == 200U);
        auto const after_leave =
            send_text_message(rt, alice, room, "txn-after-leave", "the lighthouseword after bob left");
        // Fixture: alice renames the room after bob left.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"PUT", "/_matrix/client/v3/rooms/" + room + "/state/m.room.name/", alice,
                         R"({"name":"Name after bob left"})"})
                    .response.status == 200U);

        WHEN("bob searches for the term both messages share, asking for room state")
        {
            auto const room_events = search(rt, bob, body_for_term("lighthouseword", R"("include_state":true)"));

            THEN("the message from before he left is found, the one from after is not")
            {
                auto const* results = object_member_as_array(room_events, "results");
                // Spec MUST: room_events carries a results array.
                REQUIRE(results != nullptr);
                // Spec MUST: search covers "all rooms that the user has been in, including those that they have left".
                REQUIRE(results_contain_event(*results, before_leave));
                // Spec MUST: only visible events are searched, so nothing that "happened after you left".
                REQUIRE_FALSE(results_contain_event(*results, after_leave));
                auto const* count = int_member(room_events, "count");
                // Spec MUST: room_events carries count, the number of results.
                REQUIRE(count != nullptr);
                // Spec MUST: only the event bob was allowed to see is counted.
                REQUIRE(*count == 1);
            }

            THEN("the room state returned is the state as he left it, not the room's current state")
            {
                auto const* state = object_member_as_object(room_events, "state");
                // Spec MUST: include_state returns a state object keyed by room ID.
                REQUIRE(state != nullptr);
                auto const* room_state = object_member_as_array(*state, room);
                // Spec MUST: include_state covers the rooms in the results, including a left room.
                REQUIRE(room_state != nullptr);
                auto name = std::optional<std::string>{};
                for (auto const& event : *room_state)
                {
                    auto const* object = std::get_if<merovingian::canonicaljson::Object>(&event.storage());
                    auto const* type = object == nullptr ? nullptr : string_member(*object, "type");
                    if (type == nullptr || *type != "m.room.name")
                    {
                        continue;
                    }
                    auto const* content = object_member_as_object(*object, "content");
                    // Spec MUST: a state event carries content.
                    REQUIRE(content != nullptr);
                    auto const* value = string_member(*content, "name");
                    // Spec MUST: m.room.name content carries name.
                    REQUIRE(value != nullptr);
                    name = *value;
                }
                // Spec MUST: a user who left "may see any events which they were allowed to see before they left", not
                // later state.
                REQUIRE(name == std::optional<std::string>{"Name bob saw"});
            }
        }

        WHEN("bob forgets the room and searches again")
        {
            // Fixture: bob forgets the room he left.
            REQUIRE(merovingian::homeserver::handle_client_server_request(
                        rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/forget", bob, "{}"})
                        .response.status == 200U);
            auto const room_events = search(rt, bob, body_for_term("lighthouseword"));
            auto const alice_events = search(rt, alice, body_for_term("lighthouseword"));

            THEN("nothing from the forgotten room is returned to him, while alice still finds both")
            {
                auto const* results = object_member_as_array(room_events, "results");
                // Spec MUST: room_events carries a results array.
                REQUIRE(results != nullptr);
                // Spec MUST: after /forget the user "will no longer be able to retrieve history for this room".
                REQUIRE(results->empty());
                auto const* alice_results = object_member_as_array(alice_events, "results");
                // Spec MUST: room_events carries a results array.
                REQUIRE(alice_results != nullptr);
                // Spec MUST: a joined member still finds the message sent before bob left.
                REQUIRE(results_contain_event(*alice_results, before_leave));
                // Spec MUST: a joined member still finds the message sent after bob left.
                REQUIRE(results_contain_event(*alice_results, after_leave));
            }
        }
    }
}

// Spec: Matrix Client-Server API v1.19
// Endpoint / Section: Server Side Search; Room History Visibility, Server Behaviour
// URL: ../../docs/matrix-v1.19-spec/client-server-api.md#room-history-visibility
//
// Search returns "Only events that the user is allowed to see". The server behaviour's first
// rule is "If the history_visibility was set to world_readable, allow", for any user, joined or
// not: "In all cases except world_readable, a user needs to join a room to view events". A user
// who left a world_readable room is therefore allowed to see what was sent after, as anyone is,
// and search must not hide it behind the departure boundary that applies to the other values
// (ADR-0084: HistoryVisibility is the one rule; PR #522 review).
SCENARIO("search of a left world_readable room follows the world_readable rule", "[search][conformance][security][r16]")
{
    GIVEN("bob joined alice's world_readable room and left it, and alice wrote after he left")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        // Fixture: the homeserver must start.
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const bob = register_and_login(rt, "bob");
        auto const room = create_room(rt, alice, "public_chat");
        // Fixture: alice makes the room's history world_readable before bob joins.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"PUT", "/_matrix/client/v3/rooms/" + room + "/state/m.room.history_visibility/", alice,
                         R"({"history_visibility":"world_readable"})"})
                    .response.status == 200U);
        join_room(rt, bob, room);
        auto const before_leave = send_text_message(rt, alice, room, "txn-wr-before", "the beaconword before bob left");
        // Fixture: bob must leave the room.
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/rooms/" + room + "/leave", bob, "{}"})
                    .response.status == 200U);
        auto const after_leave = send_text_message(rt, alice, room, "txn-wr-after", "the beaconword after bob left");

        WHEN("bob searches for the term both messages share")
        {
            auto const room_events = search(rt, bob, body_for_term("beaconword"));

            THEN("both are returned, as world_readable allows anyone to see them")
            {
                auto const* results = object_member_as_array(room_events, "results");
                // Spec MUST: room_events carries a results array.
                REQUIRE(results != nullptr);
                // Spec MUST: search covers rooms the user has left, so the earlier message is found.
                REQUIRE(results_contain_event(*results, before_leave));
                // Spec MUST: "If the history_visibility was set to world_readable, allow."
                REQUIRE(results_contain_event(*results, after_leave));
            }
        }
    }
}

// Spec: "The search will not include rooms that are end to end encrypted."
SCENARIO("search excludes events from end-to-end encrypted rooms", "[search][conformance][security]")
{
    GIVEN("alice has a plaintext room and an encrypted room, both with a matching message")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const plain_room = create_room(rt, alice, "public_chat");
        auto const encrypted_room = create_room(rt, alice, "private_chat"); // auto-enables m.room.encryption

        auto const plain_event =
            send_text_message(rt, alice, plain_room, "txn-plain", "the encryptedword appears here too");
        auto const encrypted_event =
            send_text_message(rt, alice, encrypted_room, "txn-encrypted", "the encryptedword appears here");

        WHEN("alice searches for the shared term")
        {
            auto const room_events = search(rt, alice, body_for_term("encryptedword"));

            THEN("only the plaintext room's event is returned")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results_contain_event(*results, plain_event)); // positive counterpart
                REQUIRE_FALSE(results_contain_event(*results, encrypted_event));
            }
        }
    }
}

// Spec: "Servers must not send events sent by ignored users to clients"
// (Ignoring Users module); search reuses the same
// merovingian::trust_safety::ignore_list suppression /messages and /context
// already apply.
SCENARIO("search never returns an event from an ignored sender", "[search][conformance][security][ignoring-users]")
{
    GIVEN("alice has ignored bob, and both bob and carol send a matching message in a shared room")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const bob = register_and_login(rt, "bob");
        auto const carol = register_and_login(rt, "carol");
        auto const room_id = create_room(rt, alice, "public_chat");
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                         "{\"user_id\":\"@bob:example.org\"}"})
                    .response.status == 200U);
        join_room(rt, bob, room_id);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"POST", "/_matrix/client/v3/rooms/" + room_id + "/invite", alice,
                         "{\"user_id\":\"@carol:example.org\"}"})
                    .response.status == 200U);
        join_room(rt, carol, room_id);

        set_ignored_users(rt, alice, "%40alice%3Aexample.org", "{\"ignored_users\":{\"@bob:example.org\":{}}}");

        auto const bob_event = send_text_message(rt, bob, room_id, "txn-ignored-bob", "the shibboleth is bob's");
        auto const carol_event =
            send_text_message(rt, carol, room_id, "txn-ignored-carol", "the shibboleth is carol's");

        WHEN("alice searches for the shared term")
        {
            auto const room_events = search(rt, alice, body_for_term("shibboleth"));

            THEN("carol's matching event is returned but bob's (ignored) is not")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results_contain_event(*results, carol_event)); // positive counterpart
                REQUIRE_FALSE(results_contain_event(*results, bob_event));
            }
        }
    }
}

// ── order_by ────────────────────────────────────────────────────────────────

// Spec: "rank, which returns the most relevant results first" (default) vs.
// "recent, which returns the most recent results first."
SCENARIO("order_by selects rank-first or recency-first ordering", "[search][conformance]")
{
    GIVEN("three messages sent oldest to newest, with the middle one repeating the search term the most")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        [[maybe_unused]] auto const oldest = send_text_message(rt, alice, room_id, "txn-order-1", "alpha");
        auto const highest_rank = send_text_message(rt, alice, room_id, "txn-order-2", "alpha alpha alpha");
        auto const newest = send_text_message(rt, alice, room_id, "txn-order-3", "alpha alpha");

        WHEN("alice searches with the default order (rank)")
        {
            auto const room_events = search(rt, alice, body_for_term("alpha"));

            THEN("the highest-rank message (three occurrences) is first")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 3U);
                auto const* first = std::get_if<merovingian::canonicaljson::Object>(&(*results)[0].storage());
                REQUIRE(first != nullptr);
                auto const* first_result = object_member_as_object(*first, "result");
                REQUIRE(first_result != nullptr);
                auto const* first_id = string_member(*first_result, "event_id");
                REQUIRE(first_id != nullptr);
                REQUIRE(*first_id == highest_rank);
            }
        }

        WHEN("alice searches with order_by=recent")
        {
            auto const room_events = search(rt, alice, body_for_term("alpha", "\"order_by\":\"recent\""));

            THEN("the most recently sent message is first")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 3U);
                auto const* first = std::get_if<merovingian::canonicaljson::Object>(&(*results)[0].storage());
                REQUIRE(first != nullptr);
                auto const* first_result = object_member_as_object(*first, "result");
                REQUIRE(first_result != nullptr);
                auto const* first_id = string_member(*first_result, "event_id");
                REQUIRE(first_id != nullptr);
                REQUIRE(*first_id == newest);
            }
        }
    }
}

// ── event_context ────────────────────────────────────────────────────────────

// Spec: event_context.before_limit/after_limit bound events_before/events_after.
SCENARIO("event_context honours before_limit and after_limit", "[search][conformance]")
{
    GIVEN("five messages in a room, with the middle one matching the search term")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        [[maybe_unused]] auto const id1 = send_text_message(rt, alice, room_id, "txn-ctx-1", "context one");
        auto const id2 = send_text_message(rt, alice, room_id, "txn-ctx-2", "context two");
        auto const target = send_text_message(rt, alice, room_id, "txn-ctx-3", "the quasar target message");
        auto const id4 = send_text_message(rt, alice, room_id, "txn-ctx-4", "context four");
        [[maybe_unused]] auto const id5 = send_text_message(rt, alice, room_id, "txn-ctx-5", "context five");

        WHEN("alice searches with before_limit=1, after_limit=1")
        {
            auto const room_events =
                search(rt, alice, body_for_term("quasar", "\"event_context\":{\"before_limit\":1,\"after_limit\":1}"));

            THEN("events_before contains exactly the immediately preceding message and events_after the following one")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                auto const* entry = find_result(*results, target);
                REQUIRE(entry != nullptr);
                auto const* context = object_member_as_object(*entry, "context");
                REQUIRE(context != nullptr);

                auto const* before = object_member_as_array(*context, "events_before");
                REQUIRE(before != nullptr);
                REQUIRE(before->size() == 1U);
                auto const* before_obj = std::get_if<merovingian::canonicaljson::Object>(&(*before)[0].storage());
                REQUIRE(before_obj != nullptr);
                auto const* before_id = string_member(*before_obj, "event_id");
                REQUIRE(before_id != nullptr);
                REQUIRE(*before_id == id2); // the message immediately before the target, not id1

                auto const* after = object_member_as_array(*context, "events_after");
                REQUIRE(after != nullptr);
                REQUIRE(after->size() == 1U);
                auto const* after_obj = std::get_if<merovingian::canonicaljson::Object>(&(*after)[0].storage());
                REQUIRE(after_obj != nullptr);
                auto const* after_id = string_member(*after_obj, "event_id");
                REQUIRE(after_id != nullptr);
                REQUIRE(*after_id == id4); // the message immediately after the target, not id5
            }
        }
    }
}

// ── Pagination ───────────────────────────────────────────────────────────────

// Spec: "the client should send the same request ... with a next_batch query
// parameter." No result should be skipped (a gap) or repeated (an overlap)
// across the full page sequence.
SCENARIO("pagination via next_batch returns each matching event exactly once", "[search][conformance]")
{
    GIVEN("five matching messages and a page size of two, ordered by recency for a deterministic sequence")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        auto ids = std::vector<std::string>{};
        for (auto i = 1; i <= 5; ++i)
        {
            ids.push_back(send_text_message(rt, alice, room_id, "txn-page-" + std::to_string(i),
                                            "needle number " + std::to_string(i)));
        }

        WHEN("alice pages through with limit=2, order_by=recent")
        {
            auto const extra = std::string{"\"order_by\":\"recent\",\"filter\":{\"limit\":2}"};
            auto const request_body = body_for_term("needle", extra);

            auto collected = std::vector<std::string>{};
            auto query = std::string{};
            auto pages = 0;
            for (; pages < 10; ++pages)
            {
                auto const room_events = search(rt, alice, request_body, query);
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                for (auto const& entry : *results)
                {
                    auto const* entry_obj = std::get_if<merovingian::canonicaljson::Object>(&entry.storage());
                    REQUIRE(entry_obj != nullptr);
                    auto const* result_obj = object_member_as_object(*entry_obj, "result");
                    REQUIRE(result_obj != nullptr);
                    auto const* id = string_member(*result_obj, "event_id");
                    REQUIRE(id != nullptr);
                    collected.push_back(*id);
                }
                auto const* next_batch = string_member(room_events, "next_batch");
                if (next_batch == nullptr)
                {
                    break;
                }
                query = "?next_batch=" + *next_batch;
            }

            THEN("every matching event was returned exactly once, with no gap or overlap")
            {
                REQUIRE(collected.size() == ids.size());
                for (auto const& id : ids)
                {
                    REQUIRE(std::ranges::count(collected, id) == 1);
                }
            }
        }
    }
}

// ── Request validation ──────────────────────────────────────────────────────

// Spec: "Requires authentication: Yes"
SCENARIO("unauthenticated search is rejected", "[search][conformance]")
{
    GIVEN("no access token")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        WHEN("a search request is made without a token")
        {
            auto const resp = raw_search(rt, {}, body_for_term("anything"));

            THEN("the server responds 401")
            {
                REQUIRE(resp.response.status == 401U); // Spec §5.7.2: missing token
            }
        }
    }
}

// Spec: "400: Part of the request was invalid."
SCENARIO("a malformed search body is rejected", "[search][conformance]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = register_and_login(rt, "alice");

        WHEN("search_categories is missing entirely")
        {
            auto const resp = raw_search(rt, alice, "{}");

            THEN("the server responds 400")
            {
                REQUIRE(resp.response.status == 400U);
            }
        }

        WHEN("search_categories.room_events.search_term is missing")
        {
            auto const resp =
                raw_search(rt, alice, "{\"search_categories\":{\"room_events\":{\"keys\":[\"content.body\"]}}}");

            THEN("the server responds 400")
            {
                REQUIRE(resp.response.status == 400U); // Spec: search_term is Required
            }
        }
    }
}

// ── Context across rooms (F-31, ADR-0333) ───────────────────────────────────

// Spec: "context: Context for result, if requested", with events_before/events_after bounded by
// event_context.before_limit/after_limit. A result's context is the neighbours in its own room, whichever
// other rooms' events were stored between them.
SCENARIO("each result's context holds the neighbours in its own room when several rooms match",
         "[search][conformance][search-context]")
{
    GIVEN("two rooms whose messages were sent interleaved, each holding a matching message")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;

        auto const alice = register_and_login(rt, "alice");
        auto const room_one = create_room(rt, alice, "public_chat");
        auto const room_two = create_room(rt, alice, "public_chat");
        auto const one_before = send_text_message(rt, alice, room_one, "t1", "one before");
        std::ignore = send_text_message(rt, alice, room_two, "t2", "two before");
        auto const one_target = send_text_message(rt, alice, room_one, "t3", "one has the nebula");
        auto const two_target = send_text_message(rt, alice, room_two, "t4", "two has the nebula");
        auto const one_after = send_text_message(rt, alice, room_one, "t5", "one after");
        auto const two_after = send_text_message(rt, alice, room_two, "t6", "two after");

        WHEN("alice searches with before_limit=1 and after_limit=1")
        {
            auto const room_events =
                search(rt, alice, body_for_term("nebula", "\"event_context\":{\"before_limit\":1,\"after_limit\":1}"));

            THEN("each context names only events of the result's own room, the nearest on each side")
            {
                auto const* results = object_member_as_array(room_events, "results");
                REQUIRE(results != nullptr);
                REQUIRE(results->size() == 2U);

                auto const only_id = [](merovingian::canonicaljson::Array const& events) -> std::string {
                    REQUIRE(events.size() == 1U);
                    auto const* event = std::get_if<merovingian::canonicaljson::Object>(&events[0].storage());
                    REQUIRE(event != nullptr);
                    auto const* id = string_member(*event, "event_id");
                    REQUIRE(id != nullptr);
                    return *id;
                };

                auto const* one = find_result(*results, one_target);
                REQUIRE(one != nullptr);
                auto const* one_context = object_member_as_object(*one, "context");
                REQUIRE(one_context != nullptr);
                REQUIRE(only_id(*object_member_as_array(*one_context, "events_before")) == one_before);
                REQUIRE(only_id(*object_member_as_array(*one_context, "events_after")) == one_after);

                auto const* two = find_result(*results, two_target);
                REQUIRE(two != nullptr);
                auto const* two_context = object_member_as_object(*two, "context");
                REQUIRE(two_context != nullptr);
                REQUIRE(only_id(*object_member_as_array(*two_context, "events_after")) == two_after);
            }
        }
    }
}

// ── Term and list caps (F-28, F-29, F-30, F-34; ADR-0330, ADR-0332) ──────────

// Spec: "search_term" (and "generic_search_term") have no stated length limit; M_TOO_LARGE is "The request or
// entity was too large". The server refuses a term past `core::max_search_term_bytes` (1024 bytes) rather
// than truncate it, because a truncated term would return the wrong results.
SCENARIO("a search term over the cap is refused on all three search endpoints", "[search][conformance][search-cap]")
{
    GIVEN("a logged-in user")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = register_and_login(rt, "alice");
        auto const at_cap = std::string(1024U, 'a');
        auto const over_cap = std::string(1025U, 'a');

        auto const errcode_of = [](merovingian::homeserver::DispatchResult const& resp) -> std::string {
            auto const body = parse_object(resp.response.body);
            auto const* errcode = string_member(body, "errcode");
            return errcode != nullptr ? *errcode : std::string{};
        };
        auto const post = [&](std::string const& path, std::string const& body) {
            return merovingian::homeserver::handle_client_server_request(rt, {"POST", path, alice, body});
        };

        WHEN("POST /search is sent a term of 1025 bytes")
        {
            auto const resp = raw_search(rt, alice, body_for_term(over_cap));

            THEN("it is refused 400 M_TOO_LARGE")
            {
                REQUIRE(resp.response.status == 400U);
                REQUIRE(errcode_of(resp) == "M_TOO_LARGE");
            }
        }

        WHEN("POST /search is sent a term of exactly 1024 bytes")
        {
            auto const resp = raw_search(rt, alice, body_for_term(at_cap));

            THEN("it is searched")
            {
                REQUIRE(resp.response.status == 200U);
            }
        }

        WHEN("POST /publicRooms is sent a generic_search_term of 1025 bytes")
        {
            auto const resp =
                post("/_matrix/client/v3/publicRooms", R"({"filter":{"generic_search_term":")" + over_cap + R"("}})");

            THEN("it is refused 400 M_TOO_LARGE")
            {
                REQUIRE(resp.response.status == 400U);
                REQUIRE(errcode_of(resp) == "M_TOO_LARGE");
            }
        }

        WHEN("POST /publicRooms is sent a generic_search_term of exactly 1024 bytes")
        {
            auto const resp =
                post("/_matrix/client/v3/publicRooms", R"({"filter":{"generic_search_term":")" + at_cap + R"("}})");

            THEN("it is searched")
            {
                REQUIRE(resp.response.status == 200U);
            }
        }

        WHEN("POST /user_directory/search is sent a term of 1025 bytes")
        {
            auto const resp =
                post("/_matrix/client/v3/user_directory/search", R"({"search_term":")" + over_cap + R"("})");

            THEN("it is refused 400 M_TOO_LARGE")
            {
                REQUIRE(resp.response.status == 400U);
                REQUIRE(errcode_of(resp) == "M_TOO_LARGE");
            }
        }

        WHEN("POST /user_directory/search is sent a term of exactly 1024 bytes")
        {
            auto const resp =
                post("/_matrix/client/v3/user_directory/search", R"({"search_term":")" + at_cap + R"("})");

            THEN("it is searched")
            {
                REQUIRE(resp.response.status == 200U);
            }
        }
    }
}

// Long text and a term built so that a quadratic matcher would take about a billion comparisons per field
// give the right answers. Nothing here times anything: the matcher's step bound is asserted in the
// FoldedSubstringMatcher unit tests; this holds the three endpoints to the same answers.
SCENARIO("a near-matching term finds nothing in a long body, room name and display name",
         "[search][conformance][search-cap]")
{
    GIVEN("a room named, a message sent and a display name set with 60000 a's")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = register_and_login(rt, "alice");
        auto const long_a = std::string(60000U, 'a');
        auto const created = merovingian::homeserver::handle_client_server_request(
            rt, {"POST", "/_matrix/client/v3/createRoom", alice,
                 R"({"preset":"public_chat","visibility":"public","name":")" + long_a + R"("})"});
        REQUIRE(created.response.status == 200U);
        auto const room_id = *string_member(parse_object(created.response.body), "room_id");
        std::ignore = send_text_message(rt, alice, room_id, "t1", long_a);
        REQUIRE(merovingian::homeserver::handle_client_server_request(
                    rt, {"PUT", "/_matrix/client/v3/profile/@alice:example.org/displayname", alice,
                         R"({"displayname":")" + long_a + R"("})"})
                    .response.status == 200U);
        auto const nearly = std::string(900U, 'a') + "b";
        auto const exactly = std::string(900U, 'a');

        WHEN("each endpoint is searched for 900 a's then b")
        {
            auto const found_in_search = search(rt, alice, body_for_term(nearly));
            auto const public_rooms = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/publicRooms", alice,
                     R"({"filter":{"generic_search_term":")" + nearly + R"("}})"});
            auto const directory = merovingian::homeserver::handle_client_server_request(
                rt,
                {"POST", "/_matrix/client/v3/user_directory/search", alice, R"({"search_term":")" + nearly + R"("})"});

            THEN("none finds anything")
            {
                REQUIRE(*int_member(found_in_search, "count") == 0);
                REQUIRE(public_rooms.response.status == 200U);
                REQUIRE(object_member_as_array(parse_object(public_rooms.response.body), "chunk")->empty());
                REQUIRE(directory.response.status == 200U);
                REQUIRE(object_member_as_array(parse_object(directory.response.body), "results")->empty());
            }
        }

        WHEN("each endpoint is searched for 900 a's")
        {
            auto const found_in_search = search(rt, alice, body_for_term(exactly));
            auto const public_rooms = merovingian::homeserver::handle_client_server_request(
                rt, {"POST", "/_matrix/client/v3/publicRooms", alice,
                     R"({"filter":{"generic_search_term":")" + exactly + R"("}})"});
            auto const directory = merovingian::homeserver::handle_client_server_request(
                rt,
                {"POST", "/_matrix/client/v3/user_directory/search", alice, R"({"search_term":")" + exactly + R"("})"});

            THEN("each finds alice's data")
            {
                REQUIRE(*int_member(found_in_search, "count") >= 1);
                REQUIRE(object_member_as_array(parse_object(public_rooms.response.body), "chunk")->size() == 1U);
                REQUIRE(object_member_as_array(parse_object(directory.response.body), "results")->size() == 1U);
            }
        }
    }
}

// Spec: the RoomEventFilter's `not_rooms` and `not_senders` lists and the search `keys` list have no stated
// maximum, so a long list is a valid request and must give the answer a short one does.
SCENARIO("very long filter and keys lists give the same results as short ones", "[search][conformance][search-cap]")
{
    GIVEN("a room holding a message, and lists of 20000 entries that do not name it")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        auto const event_id = send_text_message(rt, alice, room_id, "t1", "a lone pulsar");

        // A JSON array of 20000 strings, `prefix` + number + `tail`, plus any `extra` raw entries after them.
        auto const list_of = [](std::string const& prefix, std::string const& tail, std::string const& extra = {}) {
            auto out = std::string{"["};
            for (auto i = 0; i < 20000; ++i)
            {
                out += (i == 0 ? "\"" : ",\"") + prefix + std::to_string(i) + tail + "\"";
            }
            return out + extra + "]";
        };

        WHEN("the search carries long not_rooms and not_senders lists and a keys list ending in content.body")
        {
            auto const filter = std::string{"\"filter\":{\"not_rooms\":"} + list_of("!none", ":x") +
                                ",\"not_senders\":" + list_of("@none", ":x") + "}";
            auto const keys = list_of("not.a.key", "", ",\"content.body\"");
            auto const room_events = search(rt, alice, body_for_term("pulsar", filter + ",\"keys\":" + keys));

            THEN("the message is still found")
            {
                REQUIRE(*int_member(room_events, "count") == 1);
                REQUIRE(results_contain_event(*object_member_as_array(room_events, "results"), event_id));
            }
        }

        WHEN("the not_rooms list names the room among 20000 others")
        {
            auto const list = list_of("!none", ":x", ",\"" + room_id + "\"");
            auto const room_events =
                search(rt, alice, body_for_term("pulsar", "\"filter\":{\"not_rooms\":" + list + "}"));

            THEN("nothing is found")
            {
                REQUIRE(*int_member(room_events, "count") == 0);
            }
        }

        WHEN("the keys list holds only unknown keys")
        {
            auto const room_events = search(rt, alice, body_for_term("pulsar", "\"keys\":" + list_of("not.a.key", "")));

            THEN("nothing is found, as for a keys list that names no searchable field")
            {
                REQUIRE(*int_member(room_events, "count") == 0);
            }
        }
    }
}

// ── Bounded work ─────────────────────────────────────────────────────────────

// ADR-0922: a pattern with a '*' before its last character is tried against every event a search judges. /messages,
// /context and /sync have the same limit.
SCENARIO("a search filter holds at most 16 patterns with an inner wildcard",
         "[search][conformance][security][adr-0922]")
{
    GIVEN("a room holding a message")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        auto const event_id = send_text_message(rt, alice, room_id, "t1", "a lone pulsar");
        // A JSON array of `count` patterns such as "*x7*".
        auto const patterns = [](int count, std::string const& extra = {}) {
            auto out = std::string{"["};
            for (auto i = 0; i < count; ++i)
            {
                out += (i == 0 ? "\"*x" : ",\"*x") + std::to_string(i) + "*\"";
            }
            return out + extra + "]";
        };
        auto const filter = [](std::string const& types, std::string const& not_types) {
            return "\"event_context\":{},\"filter\":{\"types\":" + types + ",\"not_types\":" + not_types + "}";
        };

        WHEN("types holds 17 such patterns")
        {
            auto const response = raw_search(rt, alice, body_for_term("pulsar", filter(patterns(17), "[]")));

            THEN("the search is refused with 400 M_INVALID_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        WHEN("types and not_types hold 17 such patterns between them")
        {
            auto const response =
                raw_search(rt, alice, body_for_term("pulsar", filter(patterns(9, ",\"m.room.message\""), patterns(8))));

            THEN("the search is refused with 400 M_INVALID_PARAM")
            {
                REQUIRE(response.response.status == 400U);
                REQUIRE(response.response.body.find("M_INVALID_PARAM") != std::string::npos);
            }
        }

        WHEN("they hold 16 such patterns, and exact types and prefixes besides")
        {
            auto const lists = filter(patterns(8, R"(,"m.room.message","org.*")"), patterns(8, R"(,"a","b*")"));
            auto const room_events = search(rt, alice, body_for_term("pulsar", lists));

            THEN("the message is found")
            {
                REQUIRE(*int_member(room_events, "count") == 1);
                REQUIRE(results_contain_event(*object_member_as_array(room_events, "results"), event_id));
            }
        }
    }
}

// ADR-0922: a search reads a bounded number of bytes under the runtime lock. Spec: `next_batch` is "Token that can be
// used to get the next batch of results", and a context's `start` and `end` are pagination tokens.
SCENARIO("a search among large events stops within its byte budgets and says where to go on",
         "[search][conformance][security][adr-0922]")
{
    GIVEN("a room with a matching message, 300 events of 60000 bytes after it, and a second matching message")
    {
        auto started = merovingian::homeserver::start_client_server(search_config());
        REQUIRE(started.started);
        auto& rt = started.runtime;
        auto& database = rt.homeserver.database;
        auto const alice = register_and_login(rt, "alice");
        auto const room_id = create_room(rt, alice, "public_chat");
        auto const old_match = send_text_message(rt, alice, room_id, "t1", "a lone pulsar");
        for (auto index = 0; index < 300; ++index)
        {
            auto event = merovingian::database::PersistentEvent{};
            event.event_id = "$large" + std::to_string(index);
            event.room_id = room_id;
            event.sender_user_id = "@alice:example.org";
            event.json = R"({"content":{"k":")" + std::string(60000U, 'x') + R"("},"origin_server_ts":1,"room_id":")" +
                         room_id + R"(","sender":"@alice:example.org","type":"org.example.large"})";
            event.stream_ordering = merovingian::homeserver::allocate_stream_ordering(database);
            database.persistent_store.events.push_back(std::move(event));
        }
        auto const new_match = send_text_message(rt, alice, room_id, "t2", "another pulsar");
        auto const ordering_of = [&database](std::string const& event_id) {
            return database.persistent_store.events.find(event_id)->stream_ordering;
        };
        auto const body = body_for_term(
            "pulsar", "\"event_context\":{\"before_limit\":5},\"filter\":{\"types\":[\"m.room.message\"]}");

        WHEN("alice searches, and follows next_batch to the end")
        {
            auto const first = search(rt, alice, body);
            auto const* const next = string_member(first, "next_batch");
            REQUIRE(next != nullptr);
            auto const second = search(rt, alice, body, "?next_batch=" + *next);

            THEN("the first page has only the new match, and the second has the old one")
            {
                auto const* const first_results = object_member_as_array(first, "results");
                REQUIRE(first_results->size() == 1U);
                REQUIRE(results_contain_event(*first_results, new_match));
                auto const* const second_results = object_member_as_array(second, "results");
                REQUIRE(second_results->size() == 1U);
                REQUIRE(results_contain_event(*second_results, old_match));
                REQUIRE(string_member(second, "next_batch") == nullptr);
            }

            THEN("the context of the new match ends at the last row its budget allowed")
            {
                auto const* const entry = find_result(*object_member_as_array(first, "results"), new_match);
                REQUIRE(entry != nullptr);
                auto const* const context = object_member_as_object(*entry, "context");
                REQUIRE(context != nullptr);
                REQUIRE(object_member_as_array(*context, "events_before")->empty());
                auto const start = std::stoull(*string_member(*context, "start"));
                REQUIRE(start < ordering_of(new_match));
                REQUIRE(start > ordering_of(old_match));
            }
        }
    }
}
