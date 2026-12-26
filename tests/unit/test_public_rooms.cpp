// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// The directory request parser, its relay frames, the page limits of the listing, and the project's rules for
// the handler that the spec does not state. What the spec requires of the endpoints is covered by
// tests/conformance/test_federation_public_rooms_conformance.cpp.

#include "../FederationSigningTestSupport.hpp"
#include "../support/JsonTestSupport.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/federation/FederationEndpoint.hpp"
#include "merovingian/federation/FederationRemoteRuntime.hpp"
#include "merovingian/federation/FederationRuntimeState.hpp"
#include "merovingian/federation/InboundRequest.hpp"
#include "merovingian/federation/PublicRooms.hpp"
#include "merovingian/federation/PublicRoomsFilter.hpp"
#include "merovingian/federation/PublicRoomsRequest.hpp"
#include "merovingian/federation/SignedFederationRequest.hpp"
#include "merovingian/federation/Transactions.hpp"
#include "merovingian/homeserver/LocalDatabase.hpp"
#include "merovingian/homeserver/LocalRoom.hpp"
#include "merovingian/homeserver/PublicRoomSummaryCache.hpp"
#include "merovingian/homeserver/PublicRooms.hpp"
#include "merovingian/homeserver/PublicRoomsScope.hpp"
#include "merovingian/ipc/FederationIpcFrames.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace
{

using merovingian::federation::PublicRoomsRequest;
using merovingian::tests::object_member_as_array;
using merovingian::tests::parse_object;
using merovingian::tests::string_member;

[[nodiscard]] auto database_with_published_rooms(std::size_t count) -> merovingian::homeserver::LocalDatabase
{
    auto database = merovingian::homeserver::LocalDatabase{};
    for (auto index = std::size_t{0U}; index < count; ++index)
    {
        auto room = merovingian::homeserver::LocalRoom{};
        room.room_id = "!room" + std::to_string(index) + ":example.org";
        room.directory_public = true;
        database.rooms.push_back(std::move(room));
    }
    return database;
}

// Gives every room the eight state events that a directory entry is made from, each padded by `padding` bytes.
auto add_directory_state(merovingian::homeserver::LocalDatabase& database, std::size_t padding) -> void
{
    auto& store = database.persistent_store;
    for (auto const& room : database.rooms)
    {
        for (auto const* type :
             {"m.room.create", "m.room.name", "m.room.topic", "m.room.canonical_alias", "m.room.join_rules",
              "m.room.history_visibility", "m.room.guest_access", "m.room.avatar"})
        {
            auto event = merovingian::database::PersistentEvent{};
            event.event_id = "$" + std::string{type} + room.room_id;
            event.room_id = room.room_id;
            event.json = R"({"type":")" + std::string{type} + R"(","state_key":"","content":{"padding":")" +
                         std::string(padding, 'x') + R"("}})";
            store.state.push_back({room.room_id, type, "", event.event_id});
            store.events.push_back(std::move(event));
        }
    }
}

// A page of the directory for a server that has read none of its rooms yet.
[[nodiscard]] auto page_of(
    merovingian::homeserver::LocalDatabase const& database, merovingian::federation::PublicRoomsFilter const& filter,
    std::size_t limit, std::size_t since_offset, merovingian::homeserver::PublicRoomsScope const& scope = {},
    std::size_t max_page_bytes = merovingian::homeserver::max_public_rooms_page_bytes,
    std::uint64_t max_examined_bytes = merovingian::homeserver::max_public_rooms_examined_bytes,
    std::uint64_t max_page_state_bytes = merovingian::homeserver::max_public_rooms_page_state_bytes) -> std::string
{
    auto summaries = merovingian::homeserver::PublicRoomSummaryCache{};
    return merovingian::homeserver::public_rooms_response_json(database, summaries, filter, limit, since_offset, scope,
                                                               max_page_bytes, max_examined_bytes,
                                                               max_page_state_bytes);
}

auto const remote_origin = std::string{"remote.example.org"};
auto const remote_key_id = std::string{"ed25519:public-rooms-unit"};
auto const remote_key_seed = std::string{"public-rooms-unit-seed"};
auto const public_rooms_path = std::string{"/_matrix/federation/v1/publicRooms"};

// The handler alone, with one remote server it trusts and no directory provider.
[[nodiscard]] auto inbound_state() -> merovingian::federation::FederationRuntimeState
{
    auto config = merovingian::federation::RuntimeFederationConfig{};
    config.enabled = true;
    config.default_policy = "allow";
    config.require_valid_tls = true;
    config.verify_json_signatures = true;
    config.max_transaction_bytes = 65536U;
    config.remote_timeout_seconds = 30U;
    config.server_name = "example.org";
    auto state = merovingian::federation::make_federation_runtime_state(config);

    auto remote = merovingian::federation::FederationRemoteRuntime{};
    remote.server_name = remote_origin;
    remote.signing_key = {remote_origin, remote_key_id, 2000U,
                          merovingian::federation::test::keypair_from_seed(remote_key_seed).public_key};
    remote.discovery.server_name = remote_origin;
    remote.discovery.well_known_host = remote_origin;
    remote.discovery.resolved_host = remote_origin;
    remote.discovery.resolved_addresses = {"203.0.113.10"};
    remote.discovery.tls_required = true;
    remote.trust.reputation_score = 100U;
    merovingian::federation::upsert_remote(state, remote);
    return state;
}

[[nodiscard]] auto signed_request(std::string method, std::string body)
    -> merovingian::federation::SignedFederationRequest
{
    auto request = merovingian::federation::SignedFederationRequest{};
    request.method = std::move(method);
    request.target = public_rooms_path;
    request.origin = remote_origin;
    request.destination = "example.org";
    request.key_id = remote_key_id;
    request.now_ts = 1000U;
    request.canonical_json_verified = true;
    request.body = std::move(body);
    request.signature = merovingian::federation::make_federation_signature(
        remote_origin, request.destination, request.method, request.target, request.body,
        merovingian::federation::test::keypair_from_seed(remote_key_seed).secret_key);
    return request;
}

[[nodiscard]] auto rooms_in(std::string const& body) -> std::size_t
{
    auto const answer = parse_object(body);
    auto const* chunk = object_member_as_array(answer, "chunk");
    REQUIRE(chunk != nullptr);
    return chunk->size();
}

} // namespace

SCENARIO("The publicRooms route is matched for GET and POST and relayed to main", "[federation][public_rooms]")
{
    GIVEN("the inbound federation route table")
    {
        WHEN("each method is matched, with and without a query string")
        {
            auto const get =
                merovingian::federation::match_federation_route("GET", "/_matrix/federation/v1/publicRooms?limit=1");
            auto const post =
                merovingian::federation::match_federation_route("POST", "/_matrix/federation/v1/publicRooms");
            auto const put =
                merovingian::federation::match_federation_route("PUT", "/_matrix/federation/v1/publicRooms");

            THEN("GET and POST reach the endpoint, X-Matrix signed, on a worker's relay pool")
            {
                REQUIRE(get.matched);
                REQUIRE(post.matched);
                REQUIRE(get.route.endpoint == merovingian::federation::FederationEndpoint::public_rooms);
                REQUIRE(post.route.endpoint == merovingian::federation::FederationEndpoint::public_rooms);
                REQUIRE(get.route.requires_request_signature);
                REQUIRE(post.route.requires_request_signature);
                REQUIRE(merovingian::federation::federation_endpoint_requires_main_relay(
                    merovingian::federation::FederationEndpoint::public_rooms));
            }

            THEN("no other method does")
            {
                REQUIRE_FALSE(put.matched);
            }
        }
    }
}

SCENARIO("A worker relays a directory request as a frame main reads back with the same checks",
         "[federation][public_rooms][ipc]")
{
    GIVEN("a request using every field")
    {
        auto request = PublicRoomsRequest{};
        request.filter.generic_search_term = "chëese \"quoted\"";
        request.filter.room_types = std::vector<std::optional<std::string>>{std::nullopt, "m.space"};
        request.limit = 7U;
        request.since_offset = 42U;
        request.third_party_instance_id = "irc:freenode:0";

        WHEN("it crosses the relay frame")
        {
            auto const read = merovingian::ipc::deserialize_public_rooms_ingest(
                merovingian::ipc::serialize_public_rooms_ingest(request));

            THEN("main reads an equal request")
            {
                REQUIRE(read.has_value());
                REQUIRE(read->filter.generic_search_term == request.filter.generic_search_term);
                // A null entry and a named type both survive: `null` is the spec's way to ask for rooms without a type.
                REQUIRE(read->filter.room_types == request.filter.room_types);
                REQUIRE(read->limit == request.limit);
                REQUIRE(read->since_offset == request.since_offset);
                REQUIRE(read->third_party_instance_id == request.third_party_instance_id);
                // Left unset, so it can sit beside third_party_instance_id, which requires it to be false.
                REQUIRE_FALSE(read->include_all_networks);
            }
        }
    }

    GIVEN("an empty request, with a filter of no types")
    {
        auto request = PublicRoomsRequest{};
        request.filter.room_types = std::vector<std::optional<std::string>>{};

        WHEN("it crosses the relay frame")
        {
            auto const read = merovingian::ipc::deserialize_public_rooms_ingest(
                merovingian::ipc::serialize_public_rooms_ingest(request));

            THEN("the empty list stays a list, which lists nothing, and does not become no filter")
            {
                REQUIRE(read.has_value());
                REQUIRE(read->filter.room_types.has_value());
                // The frame must keep this apart from "no filter", which lists every room rather than none.
                REQUIRE(read->filter.room_types->empty());
            }
        }
    }

    // A GET's `limit` and `since` can be any size_t, but a JSON integer stops at 2^53 - 1. Refusing the frame
    // would turn a request main answers into a 503 on a server with workers.
    GIVEN("a GET whose limit and since are the largest values the parser accepts")
    {
        auto const parsed =
            merovingian::federation::parse_public_rooms_query("18446744073709551615", "18446744073709551615", {}, {});
        REQUIRE(std::holds_alternative<PublicRoomsRequest>(parsed));
        auto const& request = std::get<PublicRoomsRequest>(parsed);

        WHEN("it crosses the relay frame")
        {
            auto const read = merovingian::ipc::deserialize_public_rooms_ingest(
                merovingian::ipc::serialize_public_rooms_ingest(request));

            THEN("main reads a request, with since unchanged and the limit still above any page size")
            {
                REQUIRE(read.has_value());
                REQUIRE(read->since_offset == request.since_offset);
                REQUIRE(read->limit.has_value());
                REQUIRE(*read->limit == std::size_t{9007199254740991U});
            }
        }
    }

    // Main treats a worker's frame as untrusted input (ADR-0071), so each of these must end in no request at all.
    GIVEN("frames a compromised worker could send")
    {
        auto const frames = std::vector<std::string>{
            "not json",
            R"({"type":"public_rooms_ingest"})",
            R"({"type":"public_rooms_ingest","request":"not json"})",
            R"({"type":"public_rooms_ingest","request":"{\"since\":\"not-a-token\"}"})",
            R"({"type":"public_rooms_ingest","request":"{\"limit\":-1}"})",
            R"({"type":"public_rooms_ingest","request":"{\"include_all_networks\":true,\"third_party_instance_id\":\"x\"}"})",
        };

        WHEN("main reads each")
        {
            THEN("none becomes a request")
            {
                for (auto const& frame : frames)
                {
                    INFO("frame: " << frame);
                    REQUIRE_FALSE(merovingian::ipc::deserialize_public_rooms_ingest(frame).has_value());
                }
            }
        }
    }

    GIVEN("main's answers")
    {
        WHEN("a listing crosses the result frame")
        {
            auto const body = std::string{R"({"chunk":[{"name":"quoted \"name\""}]})"};
            auto const read = merovingian::ipc::deserialize_public_rooms_ingest_result(
                merovingian::ipc::serialize_public_rooms_ingest_result(body));
            THEN("the worker gets the same bytes")
            {
                // The listing is a JSON text, so quotes in a room name must survive the frame's own escaping.
                REQUIRE(read == body);
            }
        }

        WHEN("main refused the frame, or answered with its overload frame")
        {
            auto const refused = merovingian::ipc::deserialize_public_rooms_ingest_result(
                merovingian::ipc::serialize_public_rooms_ingest_result(std::nullopt));
            auto const overloaded = merovingian::ipc::deserialize_public_rooms_ingest_result(
                R"({"type":"error","status":503,"reason":"main at per-channel in-flight cap"})");
            THEN("the worker has no listing, never an empty one")
            {
                REQUIRE_FALSE(refused.has_value());
                REQUIRE_FALSE(overloaded.has_value());
            }
        }
    }
}

// A remote server chooses `limit` and `since`, and a room's name and topic can reach 64 KiB each.
SCENARIO("A directory page is bounded in rooms and in bytes, and paging always advances",
         "[federation][public_rooms][paging]")
{
    GIVEN("five published rooms and one unpublished")
    {
        auto database = database_with_published_rooms(5U);
        auto hidden = merovingian::homeserver::LocalRoom{};
        hidden.room_id = "!hidden:example.org";
        database.rooms.push_back(std::move(hidden));

        WHEN("a page's byte ceiling is smaller than one room")
        {
            auto const first = page_of(database, {}, 100U, 0U, {}, 1U);
            THEN("the page still holds one room, with next_batch reaching the next")
            {
                REQUIRE(rooms_in(first) == 1U);
                auto const answer = parse_object(first);
                REQUIRE(*string_member(answer, "next_batch") == "1");
            }
        }

        WHEN("a byte ceiling is walked to the end")
        {
            auto seen = std::size_t{0U};
            auto since = std::size_t{0U};
            auto pages = std::size_t{0U};
            auto more = true;
            while (more && pages < 10U)
            {
                auto const body = page_of(database, {}, 100U, since, {}, 1U);
                seen += rooms_in(body);
                ++pages;
                auto const answer = parse_object(body);
                auto const* next = string_member(answer, "next_batch");
                more = next != nullptr;
                if (more)
                {
                    since = std::stoul(*next);
                }
            }
            THEN("every published room arrives once and paging stops")
            {
                REQUIRE(seen == 5U);
                REQUIRE(pages == 5U);
                REQUIRE_FALSE(more);
            }
        }

        // This server has an exact count, which the spec does not require of a server: the estimate is present
        // "if the server has an estimate". What it counts is the spec's "total number of published rooms".
        WHEN("a page is asked for with no filter, past the end, and with a filter that selects nothing")
        {
            auto const whole = page_of(database, {}, 2U, 0U);
            auto const past_end = page_of(database, {}, 2U, std::size_t{1000U});
            auto none_selected = merovingian::federation::PublicRoomsFilter{};
            none_selected.room_types = std::vector<std::optional<std::string>>{};
            auto const filtered = page_of(database, none_selected, 2U, 0U);

            THEN("each estimate counts the five published rooms and leaves the unpublished one out")
            {
                for (auto const& body : {whole, past_end, filtered})
                {
                    auto const answer = parse_object(body);
                    auto const* const estimate = merovingian::tests::int_member(answer, "total_room_count_estimate");
                    REQUIRE(estimate != nullptr);
                    REQUIRE(*estimate == 5);
                }
                REQUIRE(rooms_in(filtered) == 0U);
            }
        }

        WHEN("the limit is 0, which no caller should pass")
        {
            auto const body = page_of(database, {}, 0U, 0U);
            THEN("the page holds one room rather than none, so paging cannot stand still")
            {
                REQUIRE(rooms_in(body) == 1U);
            }
        }

        WHEN("since is the largest number the parser accepts")
        {
            auto const body = page_of(database, {}, 2U, static_cast<std::size_t>(-1));
            THEN("the page is empty, ends paging, and prev_batch leads back into the directory")
            {
                REQUIRE(rooms_in(body) == 0U);
                auto const answer = parse_object(body);
                REQUIRE(string_member(answer, "next_batch") == nullptr);
                REQUIRE(*string_member(answer, "prev_batch") == "3");
            }
        }
    }
}

// ADR-0461: a worker whose relay to main brings back no listing has no answer to give. An empty `chunk` is a valid
// answer that says this server publishes nothing, so that case must not look like one.
SCENARIO("The publicRooms handler answers with an error when no listing can be had",
         "[federation][public_rooms][unavailable]")
{
    GIVEN("a directory provider that gives no listing, as a worker's does when main refuses the relay")
    {
        auto state = inbound_state();
        state.public_rooms_provider = [](PublicRoomsRequest const&) -> std::optional<std::string> {
            return std::nullopt;
        };

        WHEN("a GET and a POST are handled")
        {
            auto const get =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("GET", ""));
            auto const post =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("POST", "{}"));

            THEN("both are 503 M_UNAVAILABLE, never an empty directory")
            {
                for (auto const& response : {get, post})
                {
                    REQUIRE(response.status == 503U);
                    REQUIRE(response.body.find("M_UNAVAILABLE") != std::string::npos);
                    REQUIRE(response.body.find("chunk") == std::string::npos);
                }
            }
        }
    }

    GIVEN("no directory provider at all")
    {
        auto state = inbound_state();

        WHEN("a GET is handled")
        {
            auto const response =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("GET", ""));

            THEN("it is 501, with no directory in the answer")
            {
                REQUIRE(response.status == 501U);
                REQUIRE(response.body.find("chunk") == std::string::npos);
            }
        }
    }
}

// Project rule (src/federation/AGENTS.md): every non-/send endpoint counts against the per-origin request cap, keyed
// by the origin X-Matrix proved. The spec marks this endpoint "Rate-limited: No", which tells a requester not to
// expect 429; it does not require a server to accept a flood.
SCENARIO("GET and POST /publicRooms count against the per-origin request cap", "[federation][public_rooms][rate_limit]")
{
    GIVEN("a per-origin cap of two requests a minute and a provider that counts its calls")
    {
        auto state = inbound_state();
        state.config.per_origin_request_rate = {2U, 60U};
        auto listings = std::size_t{0U};
        state.public_rooms_provider = [&listings](PublicRoomsRequest const&) -> std::optional<std::string> {
            ++listings;
            return std::string{R"({"chunk":[]})"};
        };

        WHEN("three requests arrive from one origin")
        {
            auto const first =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("GET", ""));
            auto const second =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("POST", "{}"));
            auto const third =
                merovingian::federation::handle_inbound_federation_request(state, signed_request("GET", ""));

            THEN("the first two are answered and the third is refused before anything is listed")
            {
                REQUIRE(first.status == 200U);
                REQUIRE(second.status == 200U);
                REQUIRE(third.status == 429U);
                REQUIRE(third.body.find("M_LIMIT_EXCEEDED") != std::string::npos);
                REQUIRE(listings == 2U);
            }
        }
    }
}

// C24 (ADR-0724): a search used to parse the name and topic of every published room, whatever the page size.
SCENARIO("A search over a large directory parses a bounded number of bytes", "[public_rooms][c24]")
{
    GIVEN("40 published rooms whose topics are 60 KB each, and one 'needle' in the last room")
    {
        auto database = database_with_published_rooms(40U);
        auto& store = database.persistent_store;
        for (auto index = std::size_t{0U}; index < 40U; ++index)
        {
            auto const room_id = database.rooms[index].room_id;
            auto topic = std::string(60U * 1024U, 'x');
            if (index == 39U)
            {
                topic += " needle";
            }
            auto event = merovingian::database::PersistentEvent{};
            event.event_id = "$topic" + std::to_string(index);
            event.room_id = room_id;
            event.json = R"({"type":"m.room.topic","state_key":"","content":{"topic":")" + topic + R"("}})";
            store.events.push_back(std::move(event));
            store.state.push_back({room_id, "m.room.topic", "", "$topic" + std::to_string(index)});
        }
        auto filter = merovingian::federation::PublicRoomsFilter{};
        filter.generic_search_term = "needle";

        WHEN("it is searched with a budget of 300 KB")
        {
            auto const body =
                page_of(database, filter, 10U, 0U, {}, merovingian::homeserver::max_public_rooms_page_bytes,
                        std::uint64_t{300U} * 1024U);
            auto const answer = parse_object(body);

            THEN("it stops examining rooms before reaching the match, and still counts every published room")
            {
                REQUIRE(rooms_in(body) == 0U);
                REQUIRE(body.find(R"("total_room_count_estimate":40)") != std::string::npos);
            }
        }

        WHEN("it is searched with the default budget")
        {
            auto const body = page_of(database, filter, 10U, 0U);

            THEN("the 2.4 MB of topics fit and the match is found")
            {
                REQUIRE(rooms_in(body) == 1U);
            }
        }
    }
}

// Security audit run-1 (ADR-0976): the state of the rooms on a page was parsed without a limit, eight events of up to
// 64 KiB for each room, for a request that needs no account.
SCENARIO("A page of the directory parses a bounded number of bytes, and paging still lists every room",
         "[public_rooms][security]")
{
    GIVEN("100 published rooms that each hold eight state events of 62 KB")
    {
        constexpr auto room_count = std::size_t{100U};
        constexpr auto event_bytes = std::size_t{62'000U};
        auto database = database_with_published_rooms(room_count);
        add_directory_state(database, event_bytes);

        WHEN("the pages are followed to the end with the default limits")
        {
            auto pages = std::vector<std::size_t>{};
            auto listed = std::set<std::string>{};
            auto since = std::size_t{0U};
            while (pages.size() <= room_count)
            {
                auto const answer = parse_object(page_of(database, {}, 1'000U, since));
                auto const* chunk = object_member_as_array(answer, "chunk");
                REQUIRE(chunk != nullptr);
                pages.push_back(chunk->size());
                for (auto const& room : *chunk)
                {
                    auto const* entry = std::get_if<merovingian::canonicaljson::Object>(&room.storage());
                    REQUIRE(entry != nullptr);
                    auto const* room_id = string_member(*entry, "room_id");
                    REQUIRE(room_id != nullptr);
                    listed.insert(*room_id);
                }
                auto const* next = string_member(answer, "next_batch");
                if (next == nullptr)
                {
                    break;
                }
                REQUIRE(std::stoul(*next) > since);
                since = std::stoul(*next);
            }

            THEN("no page read more than the budget, and every room was listed")
            {
                auto const largest = std::ranges::max(pages);
                REQUIRE(largest >= 1U);
                REQUIRE(largest * 8U * event_bytes <= 4U * 1024U * 1024U);
                REQUIRE(listed.size() == room_count);
            }
        }

        WHEN("the budget does not pay for one room")
        {
            auto const body =
                page_of(database, {}, 1'000U, 7U, {}, merovingian::homeserver::max_public_rooms_page_bytes,
                        merovingian::homeserver::max_public_rooms_examined_bytes, 1'000U);

            THEN("the first room of the page is still served, and the next page starts after it")
            {
                REQUIRE(rooms_in(body) == 1U);
                REQUIRE(body.find("!room7:example.org") != std::string::npos);
                REQUIRE(body.find(R"("next_batch":"8")") != std::string::npos);
            }
        }
    }

    GIVEN("1,000 published rooms with eight ordinary state events each")
    {
        auto database = database_with_published_rooms(1'000U);
        add_directory_state(database, 350U);

        THEN("one page holds them all")
        {
            REQUIRE(rooms_in(page_of(database, {}, 1'000U, 0U)) == 1'000U);
        }
    }
}

SCENARIO("A type filter over a large directory parses a bounded number of bytes", "[public_rooms][c24]")
{
    GIVEN("40 published spaces whose create events are 60 KB each")
    {
        auto database = database_with_published_rooms(40U);
        auto& store = database.persistent_store;
        for (auto const& room : database.rooms)
        {
            auto event = merovingian::database::PersistentEvent{};
            event.event_id = "$create" + room.room_id;
            event.room_id = room.room_id;
            event.json = R"({"type":"m.room.create","state_key":"","content":{"type":"m.space","padding":")" +
                         std::string(std::size_t{60U} * 1024U, 'x') + R"("}})";
            store.state.push_back({room.room_id, "m.room.create", "", event.event_id});
            store.events.push_back(std::move(event));
        }
        auto filter = merovingian::federation::PublicRoomsFilter{};
        filter.room_types = std::vector<std::optional<std::string>>{std::string{"m.space"}};

        WHEN("the spaces are asked for with a budget of 300 KB")
        {
            auto const body =
                page_of(database, filter, 100U, 0U, {}, merovingian::homeserver::max_public_rooms_page_bytes,
                        std::uint64_t{300U} * 1024U);

            THEN("only the rooms whose type was read are listed, and every published room is counted")
            {
                REQUIRE(rooms_in(body) == 4U);
                REQUIRE(body.find(R"("total_room_count_estimate":40)") != std::string::npos);
            }
        }
    }
}
