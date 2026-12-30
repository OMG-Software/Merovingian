// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// What it costs to answer with a room's state and its events (security audit M-08).
//
// ADR-0936: a room may hold any number of events of up to 64 KiB, and an answer that carries them was built as trees of
// 23 to 64 times that size with runtime.mutex held. The events are now only chosen then, the memory for the answer is
// asked for, and each event is written as text and freed before the next.
//
// Spec: Matrix Client-Server API v1.19, "Syncing" and "Getting events for a room"
// URL:  ../../docs/matrix-v1.19-spec/client-server-api.md#syncing

#include "../support/AllocatedBytes.hpp"
#include "../support/E2eeCapsSupport.hpp"
#include "../support/JoiningThreads.hpp"
#include "../support/RequireValue.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/PersistentProfile.hpp"
#include "merovingian/database/PersistentStateGroup.hpp"
#include "merovingian/database/PersistentStickyEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/StickyEventStore.hpp"
#include "merovingian/homeserver/AuthService.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"
#include "merovingian/homeserver/PublishedStreamOrdering.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/homeserver/StoredRoomVersion.hpp"
#include "merovingian/sync/StreamToken.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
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

namespace hs = merovingian::homeserver;
using merovingian::core::ParseMemoryGate;

constexpr auto padding_bytes = std::size_t{50000U};
// More than an answer may take without a permit (core::unmetered_answer_cost), at twice its text.
constexpr auto padded_events = std::size_t{40U};
constexpr auto padded_bytes = std::uint64_t{padded_events * padding_bytes};

[[nodiscard]] auto call(hs::ClientServerRuntime& runtime, std::string const& token, std::string method,
                        std::string target, std::string body = {}) -> hs::LocalHttpResponse
{
    return hs::handle_client_server_request(runtime, {std::move(method), std::move(target), token, std::move(body)})
        .response;
}

[[nodiscard]] auto login(hs::ClientServerRuntime& runtime, std::string const& name) -> std::string
{
    REQUIRE(call(runtime, {}, "POST", "/_matrix/client/v3/register",
                 merovingian::tests::registration_json(name, "CorrectHorse7!"))
                .status == 200U);
    auto const answer = call(runtime, {}, "POST", "/_matrix/client/v3/login",
                             R"({"type":"m.login.password","identifier":{"type":"m.id.user","user":"@)" + name +
                                 R"(:example.org"},"password":"CorrectHorse7!","device_id":"DEVICE1"})");
    REQUIRE(answer.status == 200U);
    return merovingian::tests::access_token_from(answer.body);
}

[[nodiscard]] auto create_room(hs::ClientServerRuntime& runtime, std::string const& token) -> std::string
{
    auto const created = call(runtime, token, "POST", "/_matrix/client/v3/createRoom", R"({"preset":"public_chat"})");
    REQUIRE(created.status == 200U);
    return merovingian::tests::string_field(created.body, "room_id");
}

auto send(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
          std::string const& event) -> std::string
{
    auto const sent = hs::send_event(runtime.homeserver, token, room_id, event);
    REQUIRE(sent.ok);
    return sent.value;
}

[[nodiscard]] auto padded_content(std::string const& name) -> std::string
{
    return R"("content":{"n":")" + name + R"(","p":")" + std::string(padding_bytes, 'x') + R"("})";
}

// Pads the state of a room with `padded_events` events; their content names them `<name>0`, `<name>1` and so on.
auto pad_state(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
               std::string const& name) -> void
{
    for (auto index = std::size_t{0U}; index < padded_events; ++index)
    {
        auto const id = name + std::to_string(index);
        send(runtime, token, room_id,
             R"({"type":"org.example.pad","state_key":")" + id + "\"," + padded_content(id) + "}");
    }
}

auto pad_timeline(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
                  std::string const& name) -> void
{
    for (auto index = std::size_t{0U}; index < padded_events; ++index)
    {
        send(runtime, token, room_id,
             R"({"type":"org.example.message",)" + padded_content(name + std::to_string(index)) + "}");
    }
}

[[nodiscard]] auto count(std::string const& text, std::string const& part) -> std::size_t
{
    auto found = std::size_t{0U};
    for (auto at = text.find(part); at != std::string::npos; at = text.find(part, at + part.size()))
    {
        ++found;
    }
    return found;
}

// Whether `body` holds each event that `name` padded a room with, and holds it once.
[[nodiscard]] auto holds_each_once(std::string const& body, std::string const& name) -> bool
{
    for (auto index = std::size_t{0U}; index < padded_events; ++index)
    {
        if (count(body, R"("n":")" + name + std::to_string(index) + "\"") != 1U)
        {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto held_bytes(hs::LocalHttpResponse const& response) -> std::uint64_t
{
    return response.memory == nullptr ? 0U : response.memory->held_bytes();
}

[[nodiscard]] auto is_refused(hs::LocalHttpResponse const& response) -> bool
{
    return response.status == 429U && response.body.find("M_LIMIT_EXCEEDED") != std::string::npos &&
           std::ranges::any_of(response.headers, [](auto const& header) {
               return header.first == "Retry-After";
           });
}

// The filter `json` as a query value.
[[nodiscard]] auto encoded(std::string_view json) -> std::string
{
    constexpr auto digits = std::string_view{"0123456789ABCDEF"};
    auto text = std::string{};
    for (auto const character : json)
    {
        auto const byte = static_cast<unsigned char>(character);
        text += '%';
        text += digits[byte >> 4U];
        text += digits[byte & 15U];
    }
    return text;
}

constexpr auto sync_path = std::string_view{"/_matrix/client/v3/sync?timeout=0"};

[[nodiscard]] auto sync_target(std::string const& parameters = {}) -> std::string
{
    return std::string{sync_path} + parameters;
}

} // namespace

SCENARIO("a sync carries the whole state of every room, and its memory is asked for before it is taken",
         "[integration][sync][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in two rooms with much state, with a message for her device")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const rooms = std::vector<std::string>{create_room(runtime, token), create_room(runtime, token)};
        pad_state(runtime, token, rooms[0], "a");
        pad_state(runtime, token, rooms[1], "b");
        // A to-device message is delivered once, so it shows that a refused sync takes nothing from the queue.
        REQUIRE(hs::push_to_device_message(
            runtime, {0U, "@alice:example.org", "@alice:example.org", "DEVICE1", "org.example.note", R"({"n":1})"}));
        // Few enough timeline events that the padding is in the state.
        auto const parameters = "&filter=" + encoded(R"({"room":{"timeline":{"limit":1}}})");
        auto& gate = ParseMemoryGate::for_answers();

        WHEN("she syncs for the first time")
        {
            auto answer = call(runtime, token, "GET", sync_target(parameters));
            auto const held = held_bytes(answer);
            answer.memory.reset();

            THEN("every event of both rooms is there once, and the answer holds memory for all of them")
            {
                REQUIRE(answer.status == 200U);
                REQUIRE(holds_each_once(answer.body, "a"));
                REQUIRE(holds_each_once(answer.body, "b"));
                REQUIRE(answer.body.size() >= 2U * padded_bytes);
                REQUIRE(held == answer.body.size());
                REQUIRE(gate.held_bytes() == 0U);
            }
        }

        WHEN("she syncs with `full_state` and `state_after` from the token of a first sync")
        {
            auto const first = call(runtime, token, "GET", sync_target(parameters));
            auto const since = "&since=" + merovingian::tests::string_field(first.body, "next_batch");
            auto const full =
                call(runtime, token, "GET", sync_target(parameters + since + "&full_state=true&use_state_after=true"));
            auto const delta = call(runtime, token, "GET", sync_target(parameters + since + "&use_state_after=true"));

            THEN("the first has all of the state again and the second none of it")
            {
                REQUIRE(full.status == 200U);
                REQUIRE(holds_each_once(full.body, "a"));
                REQUIRE(holds_each_once(full.body, "b"));
                REQUIRE(delta.status == 200U);
                REQUIRE(count(delta.body, "org.example.pad") == 0U);
            }
        }

        WHEN("she syncs while other answers hold all of the memory, and again once it is free")
        {
            auto holder = gate.try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = call(runtime, token, "GET", sync_target(parameters));
            // Only the create event of each room: so small an answer needs no memory permit (ADR-0936).
            auto const few =
                call(runtime, token, "GET",
                     sync_target("&filter=" +
                                 encoded(R"({"room":{"timeline":{"limit":0},"state":{"types":["m.room.create"]}}})")));
            holder.reset();
            auto const answered = call(runtime, token, "GET", sync_target(parameters));

            THEN("she is asked to come back, loses nothing, and could always read a few events")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(few.status == 200U);
                REQUIRE(count(few.body, R"("type":"m.room.create")") == 2U);
                REQUIRE(count(few.body, "org.example.pad") == 0U);
                REQUIRE(answered.status == 200U);
                REQUIRE(holds_each_once(answered.body, "a"));
                REQUIRE(holds_each_once(answered.body, "b"));
                REQUIRE(count(answered.body, "org.example.note") == 1U);
            }
        }

        WHEN("she leaves a room, and asks for the rooms she left")
        {
            REQUIRE(hs::leave_room(runtime.homeserver, token, rooms[0]).ok);
            auto const answer = call(
                runtime, token, "GET",
                sync_target("&filter=" +
                            encoded(R"({"room":{"include_leave":true,"timeline":{"limit":1,"types":["none"]}}})")));

            THEN("the room's state as of her leave is there whole, her leave in it once")
            {
                REQUIRE(answer.status == 200U);
                REQUIRE(holds_each_once(answer.body, "a"));
                REQUIRE(holds_each_once(answer.body, "b"));
                REQUIRE(count(answer.body, R"("membership":"leave")") == 1U);
            }
        }

        WHEN("she leaves both rooms, and asks for them while other answers hold all of the memory")
        {
            REQUIRE(hs::leave_room(runtime.homeserver, token, rooms[0]).ok);
            REQUIRE(hs::leave_room(runtime.homeserver, token, rooms[1]).ok);
            auto const holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = call(
                runtime, token, "GET",
                sync_target("&filter=" +
                            encoded(R"({"room":{"include_leave":true,"timeline":{"limit":1,"types":["none"]}}})")));

            THEN("the state of rooms she left needs memory like that of others")
            {
                REQUIRE(is_refused(refused));
            }
        }
    }
}

SCENARIO("a refused sync marks no lazily loaded member as sent",
         "[integration][sync][lazy-load][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, who has synced with lazy loading before carol, a member since then, says anything")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const carol = login(runtime, "carol");
        auto const room_id = create_room(runtime, token);
        pad_state(runtime, token, room_id, "a");
        REQUIRE(hs::join_room(runtime.homeserver, carol, room_id).ok);
        send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"hello"}})");
        auto const parameters =
            "&filter=" + encoded(R"({"room":{"timeline":{"limit":1},"state":{"lazy_load_members":true}}})");
        auto first = call(runtime, token, "GET", sync_target(parameters));
        first.memory.reset();
        REQUIRE(first.status == 200U);
        auto const carols_member = std::string{R"("state_key":"@carol:example.org")"};
        REQUIRE(count(first.body, carols_member) == 0U);
        auto const speak = [&] {
            send(runtime, carol, room_id, R"({"type":"m.room.message","content":{"body":"one"}})");
            send(runtime, carol, room_id, R"({"type":"m.room.message","content":{"body":"two"}})");
        };
        speak();

        WHEN("the sync that would bring carol's member event is refused, and is sent again")
        {
            auto const since = "&since=" + merovingian::tests::string_field(first.body, "next_batch");
            auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = call(runtime, token, "GET", sync_target(parameters + since));
            holder.reset();
            auto const answered = call(runtime, token, "GET", sync_target(parameters + since));
            speak();
            auto const later = call(
                runtime, token, "GET",
                sync_target(parameters + "&since=" + merovingian::tests::string_field(answered.body, "next_batch")));

            THEN("the member event comes with the answer, and not again with the next one")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(count(answered.body, carols_member) == 1U);
                REQUIRE(later.status == 200U);
                REQUIRE(count(later.body, carols_member) == 0U);
            }
        }
    }
}

// The same bytes as messages would otherwise do what they did as state.
SCENARIO("a sync asks for the memory of its timelines too", "[integration][sync][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in a room with many long messages")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        pad_timeline(runtime, token, room_id, "m");

        WHEN("she syncs, once with the memory free and once while others hold it")
        {
            auto answer = call(runtime, token, "GET", sync_target());
            auto const held = held_bytes(answer);
            answer.memory.reset();
            auto const holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = call(runtime, token, "GET", sync_target());

            THEN("every message is there once, in memory that was asked for, or the answer is refused")
            {
                REQUIRE(answer.status == 200U);
                REQUIRE(holds_each_once(answer.body, "m"));
                REQUIRE(count(answer.body, R"("unsigned":{"membership":"join")") >= padded_events);
                REQUIRE(held == answer.body.size());
                REQUIRE(is_refused(refused));
            }
        }
    }
}

SCENARIO("each endpoint that carries a room's events asks for memory before it takes it",
         "[integration][rooms][search][sliding-sync][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in a room with much state and then many long messages")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        pad_state(runtime, token, room_id, "a");
        send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"needle"}})");
        pad_timeline(runtime, token, room_id, "m");
        auto const last =
            send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"the last one"}})");

        struct Request final
        {
            std::string method{};
            std::string target{};
            std::string body{};
            // Whether the answer carries the state, and whether it carries the messages.
            bool state{false};
            bool messages{false};
        };
        auto const room = "/_matrix/client/v3/rooms/" + room_id;
        auto const requests = std::vector<Request>{
            {"GET",  room + "/state",                                                         {},       true,  false},
            {"GET",  room + "/initialSync?limit=1",                                           {},       true,  false},
            {"GET",  room + "/context/" + last + "?limit=0",                                  {},       true,  false},
            // The page ends where the state events begin: they are in its `state` and not in its chunk.
            {"GET",  room + "/messages?dir=b&limit=41",                                       {},       true,  true },
            {"POST", "/_matrix/client/v3/search",
             R"({"search_categories":{"room_events":{"search_term":"needle","include_state":true}}})",  true,  false},
            {"POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0",
             R"({"lists":{"all":{"ranges":[[0,9]],"timeline_limit":1,"required_state":[["*","*"]]}}})", true,  false},
            {"POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0",
             R"({"lists":{"all":{"ranges":[[0,9]],"timeline_limit":41,"required_state":[]}}})",         false, true },
        };

        WHEN("each is asked for while other answers hold all of the memory, and again once it is free")
        {
            THEN("it is refused, then carries each event once, in memory that was asked for")
            {
                for (auto const& request : requests)
                {
                    INFO(request.method << ' ' << request.target << ' ' << request.body);
                    auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
                    REQUIRE(holder.has_value());
                    auto const refused = call(runtime, token, request.method, request.target, request.body);
                    CHECK(is_refused(refused));
                    holder.reset();
                    auto answer = call(runtime, token, request.method, request.target, request.body);
                    auto const held = held_bytes(answer);
                    answer.memory.reset();
                    REQUIRE(answer.status == 200U);
                    CHECK((!request.state || holds_each_once(answer.body, "a")));
                    CHECK((!request.messages || holds_each_once(answer.body, "m")));
                    CHECK(held == answer.body.size());
                    CHECK(ParseMemoryGate::for_answers().held_bytes() == 0U);
                }
            }
        }
    }
}

SCENARIO("each endpoint that carries a room's messages asks for memory for them too",
         "[integration][rooms][search][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in a room with many long messages and next to no state")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        for (auto index = std::size_t{0U}; index < padded_events; ++index)
        {
            send(runtime, token, room_id,
                 R"({"type":"m.room.message","content":{"body":"needle","n":"m)" + std::to_string(index) +
                     R"(","p":")" + std::string(padding_bytes, 'x') + R"("}})");
        }
        auto const last =
            send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"the last one"}})");
        auto const room = "/_matrix/client/v3/rooms/" + room_id;
        auto const read = [&] {
            return std::vector<hs::LocalHttpResponse>{
                call(runtime, token, "GET", room + "/messages?dir=b&limit=41"),
                call(runtime, token, "GET", room + "/context/" + last + "?limit=80"),
                call(runtime, token, "GET", room + "/initialSync?limit=41"),
                call(runtime, token, "POST", "/_matrix/client/v3/search",
                     R"({"search_categories":{"room_events":{"search_term":"needle","filter":{"limit":41}}}})")};
        };

        WHEN("each is asked for while other answers hold all of the memory, and again once it is free")
        {
            auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = read();
            holder.reset();
            // One after the other: a user has two costly answers at a time (ADR-0937).
            auto messages = call(runtime, token, "GET", room + "/messages?dir=b&limit=41");

            THEN("it is refused, and carries each message once later")
            {
                for (auto index = std::size_t{0U}; index < refused.size(); ++index)
                {
                    CAPTURE(index);
                    CHECK(is_refused(refused[index]));
                }
                REQUIRE(messages.status == 200U);
                REQUIRE(holds_each_once(messages.body, "m"));
            }
        }
    }
}

// ADR-0936: each event of a page becomes text at once, and the events around a search result are no exception. The
// trees of all of them used to live until the answer was made.
SCENARIO("a search that shows what is around its result holds the tree of one event at a time",
         "[integration][rooms][search][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in a room with a message after 25 events whose trees take many times their text")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        constexpr auto neighbours = std::size_t{25U};
        constexpr auto zeros = std::size_t{29000U};
        auto dense = std::string{"[0"};
        for (auto value = std::size_t{1U}; value < zeros; ++value)
        {
            dense += ",0";
        }
        dense += "]";
        for (auto index = std::size_t{0U}; index < neighbours; ++index)
        {
            send(runtime, token, room_id, R"({"type":"org.example.dense","content":{"k":)" + dense + "}}");
        }
        send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"needle"}})");

        WHEN("she searches for the message with all of them as its context")
        {
            auto const body =
                R"({"search_categories":{"room_events":{"search_term":"needle","event_context":{"before_limit":)" +
                std::to_string(neighbours) + R"(,"after_limit":0}}}})";
            auto done = std::atomic<bool>{false};
            auto highest = std::int64_t{0};
            auto answer = hs::LocalHttpResponse{};
            auto const before = merovingian::tests::allocated_bytes();
            {
                auto threads = merovingian::tests::JoiningThreads{};
                threads.emplace_back([&] {
                    while (!done)
                    {
                        highest = std::max(highest, merovingian::tests::allocated_bytes());
                        std::this_thread::yield();
                    }
                });
                answer = call(runtime, token, "POST", "/_matrix/client/v3/search", body);
                done = true;
            }

            THEN("the answer holds each of them, and never took more than a small multiple of their text")
            {
                REQUIRE(answer.status == 200U);
                REQUIRE(count(answer.body, dense) == neighbours);
                // One tree takes about 45 times its text. As text there are a few copies of each event.
                constexpr auto limit = std::int64_t{neighbours * 2U * zeros * 12U};
                CHECK(highest - before < limit);
            }
        }
    }
}

SCENARIO("the events around a search result are byte for byte those of GET /context",
         "[integration][rooms][search][room-state-bound][adr-0936]")
{
    GIVEN("alice, in a room with two matches that share neighbours, one of them edited and one in other alphabets")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        auto const message = [&](std::string const& content) {
            return send(runtime, token, room_id, R"({"type":"m.room.message","content":)" + content + "}");
        };
        auto const edited = message(R"({"body":"first","msgtype":"m.text"})");
        auto const one = message(R"({"body":"needle one","msgtype":"m.text"})");
        message(R"({"body":"\"\u00e4\" \ud83d\ude00 \u0001 \\ /","z":[1,{"b":null,"a":true}],"msgtype":"m.text"})");
        auto const two = message(R"({"body":"needle two","msgtype":"m.text"})");
        message(R"({"body":"* second","msgtype":"m.text","m.new_content":{"body":"second","msgtype":"m.text"},)"
                R"("m.relates_to":{"rel_type":"m.replace","event_id":")" +
                edited + R"("}})");

        WHEN("she searches for them, and asks for the context of each by itself")
        {
            auto const answer = call(runtime, token, "POST", "/_matrix/client/v3/search",
                                     R"({"search_categories":{"room_events":{"search_term":"needle",)"
                                     R"("event_context":{"before_limit":3,"after_limit":3}}}})");
            // `"events_after":[...],"events_before":[...],"start":"..."`, which both endpoints write in this order.
            auto const events_around = [&](std::string const& event_id) {
                auto const context = call(runtime, token, "GET",
                                          "/_matrix/client/v3/rooms/" + room_id + "/context/" + event_id + "?limit=6");
                REQUIRE(context.status == 200U);
                auto const begin = context.body.find(R"("events_after":)");
                auto const end = context.body.find(R"(,"state":)", begin);
                REQUIRE(begin != std::string::npos);
                REQUIRE(end != std::string::npos);
                return context.body.substr(begin, end - begin);
            };
            auto const around_one = events_around(one);
            auto const around_two = events_around(two);

            THEN("each context has the same bytes, the bundled edit among them")
            {
                REQUIRE(answer.status == 200U);
                CHECK(count(answer.body, around_one) == 1U);
                CHECK(count(answer.body, around_two) == 1U);
                CHECK(count(around_one, R"("m.replace":)") == 1U);
                CHECK(count(around_two, R"("m.replace":)") == 1U);
            }
        }
    }
}

SCENARIO("a damaged state event costs the reader of a room's state that event", "[integration][rooms][adr-0936]")
{
    GIVEN("a room of alice's in which the stored JSON of one state event is damaged")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = login(runtime, "alice");
        auto const room_id = create_room(runtime, alice);
        auto const damaged =
            send(runtime, alice, room_id, R"({"type":"org.example.a","state_key":"","content":{"n":"a"}})");
        send(runtime, alice, room_id, R"({"type":"org.example.b","state_key":"","content":{"n":"b"}})");
        REQUIRE(merovingian::database::replace_event_json(runtime.homeserver.database.persistent_store, damaged, "{"));

        WHEN("she reads the state of the room")
        {
            auto const state = call(runtime, alice, "GET", "/_matrix/client/v3/rooms/" + room_id + "/state");

            THEN("every other event is there, and nothing stands in its place")
            {
                REQUIRE(state.status == 200U);
                REQUIRE(count(state.body, R"("n":"b")") == 1U);
                REQUIRE(count(state.body, R"("type":"m.room.create")") == 1U);
                REQUIRE(count(state.body, ",{}") + count(state.body, "[{}") == 0U);
            }
        }
    }
}

// Which events an invite may show is decided on the room's state rows, so the others are not parsed for it.
SCENARIO("an invite carries the events that its room's state names, and reads no other", "[integration][rooms][adr-0936]")
{
    GIVEN("a room of alice's with a state event of a private type, whose stored JSON calls it a topic")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = login(runtime, "alice");
        auto const bob = login(runtime, "bob");
        auto const room_id = create_room(runtime, alice);
        send(runtime, alice, room_id, R"({"type":"m.room.name","state_key":"","content":{"name":"the name"}})");
        auto const secret =
            send(runtime, alice, room_id, R"({"type":"org.example.private","state_key":"","content":{"n":"private"}})");
        REQUIRE(merovingian::database::replace_event_json(
            runtime.homeserver.database.persistent_store, secret,
            R"({"type":"m.room.topic","state_key":"","sender":"@alice:example.org","content":{"n":"private"}})"));

        WHEN("she invites bob, and he syncs")
        {
            REQUIRE(call(runtime, alice, "POST", "/_matrix/client/v3/rooms/" + room_id + "/invite",
                         R"({"user_id":"@bob:example.org"})")
                        .status == 200U);
            auto const synced = call(runtime, bob, "GET", sync_target());

            THEN("he sees the name of the room and his invite, and not the private event")
            {
                REQUIRE(synced.status == 200U);
                REQUIRE(count(synced.body, "the name") == 1U);
                REQUIRE(count(synced.body, R"("membership":"invite")") == 1U);
                REQUIRE(count(synced.body, "private") == 0U);
            }
        }
    }
}

SCENARIO("a room's members ask for memory when they take much of it",
         "[integration][rooms][room-state-bound][security][adr-0936]")
{
    GIVEN("a room whose members have long member events, and alice with a long name")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = login(runtime, "alice");
        auto const room_id = create_room(runtime, alice);
        auto const room = "/_matrix/client/v3/rooms/" + room_id;
        constexpr auto others = std::size_t{22U};
        static_assert(others * padding_bytes * 2U > merovingian::core::unmetered_answer_cost);
        for (auto index = std::size_t{0U}; index < others; ++index)
        {
            auto const name = "member" + std::to_string(index);
            // Not through the endpoints, which let one address in only a few times a minute.
            auto const user = hs::register_local_user(runtime.homeserver, name, "CorrectHorse7!",
                                                      merovingian::tests::registration_token);
            REQUIRE(user.ok);
            auto const session = hs::login_local_user(runtime.homeserver, user.value, "CorrectHorse7!", "DEVICE1");
            REQUIRE(session.ok);
            auto const& token = session.value;
            REQUIRE(hs::join_room(runtime.homeserver, token, room_id).ok);
            REQUIRE(call(runtime, token, "PUT", room + "/state/m.room.member/@" + name + ":example.org",
                         R"({"membership":"join","p":")" + std::string(padding_bytes, 'x') + R"("})")
                        .status == 200U);
        }
        // A profile field cannot be this long. It stands for many members with ordinary ones. At three times its text
        // and 384 bytes for each member's names it is a little under what needs no permit, and the members' IDs are the
        // rest.
        constexpr auto long_name_bytes =
            (merovingian::core::unmetered_answer_cost - ((others + 1U) * 384U) - 5000U) / 3U;
        auto& profiles = runtime.homeserver.database.persistent_store.profiles;
        auto const profile = std::ranges::find(profiles, std::string{"@alice:example.org"},
                                               &merovingian::database::PersistentProfile::user_id);
        REQUIRE(profile != profiles.end());
        profile->displayname = std::string(long_name_bytes, 'x');

        WHEN("they are asked for while other answers hold all of the memory, and again once it is free")
        {
            auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const members_refused = call(runtime, alice, "GET", room + "/members");
            auto const names_refused = call(runtime, alice, "GET", room + "/joined_members");
            holder.reset();
            auto const members = call(runtime, alice, "GET", room + "/members");
            auto const names = call(runtime, alice, "GET", room + "/joined_members");

            THEN("they are refused, and there in full later")
            {
                REQUIRE(is_refused(members_refused));
                REQUIRE(is_refused(names_refused));
                REQUIRE(members.status == 200U);
                REQUIRE(count(members.body, R"("type":"m.room.member")") == others + 1U);
                REQUIRE(names.status == 200U);
                REQUIRE(count(names.body, "\"display_name\"") >= 1U);
            }
        }
    }
}

SCENARIO("a refused sliding sync leaves the connection where it was",
         "[integration][sliding-sync][lazy-load][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, whose connection has never been sent the room")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        pad_state(runtime, token, room_id, "a");
        send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"the last one"}})");
        auto const target = std::string{"/_matrix/client/unstable/org.matrix.simplified_msc3575/sync?timeout=0"};
        auto const body =
            std::string{R"({"conn_id":"c","lists":{"all":{"ranges":[[0,9]],"timeline_limit":1,"required_state":[)"
                        R"(["org.example.pad","*"],["m.room.member","$LAZY"],["m.room.member","$ME"]]}}})"};

        WHEN("the first request is refused, is sent again, and its answer is followed up")
        {
            auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = call(runtime, token, "POST", target, body);
            holder.reset();
            auto const answered = call(runtime, token, "POST", target, body);
            auto const next = call(runtime, token, "POST",
                                   target + "&pos=" + merovingian::tests::string_field(answered.body, "pos"), body);

            THEN("the room still comes whole and as a new one, and is not sent twice")
            {
                auto const member = std::string{R"("state_key":"@alice:example.org")"};
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(count(answered.body, R"("initial":true)") == 1U);
                REQUIRE(holds_each_once(answered.body, "a"));
                REQUIRE(count(answered.body, member) == 1U);
                REQUIRE(next.status == 200U);
                REQUIRE(count(next.body, "org.example.pad") == 0U);
            }
        }
    }
}

SCENARIO("a room's members are read from the state that is asked for, and its other state is not read",
         "[integration][rooms][room-state-bound][security][adr-0936]")
{
    GIVEN("a padded room with alice in it, bob who left, and carol who is invited")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = login(runtime, "alice");
        auto const bob = login(runtime, "bob");
        REQUIRE(!login(runtime, "carol").empty());
        auto const room_id = create_room(runtime, alice);
        REQUIRE(hs::join_room(runtime.homeserver, bob, room_id).ok);
        REQUIRE(hs::leave_room(runtime.homeserver, bob, room_id).ok);
        REQUIRE(hs::invite_user(runtime.homeserver, alice, room_id, "@carol:example.org").ok);
        pad_state(runtime, alice, room_id, "a");
        auto const room = "/_matrix/client/v3/rooms/" + room_id;

        WHEN("they are asked for while other answers hold all of the memory")
        {
            auto const holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const all = call(runtime, alice, "GET", room + "/members");
            auto const joined = call(runtime, alice, "GET", room + "/members?membership=join");
            auto const not_left = call(runtime, alice, "GET", room + "/members?not_membership=leave");
            auto const for_bob = call(runtime, bob, "GET", room + "/members");
            auto const names = call(runtime, alice, "GET", room + "/joined_members");
            auto const one = call(runtime, alice, "GET", room + "/state/m.room.member/@bob:example.org");
            auto const ones_event = call(runtime, bob, "GET", room + "/state/m.room.create");

            THEN("the few member events need no permit, and each member comes once")
            {
                auto const member = std::string{R"("type":"m.room.member")"};
                REQUIRE(all.status == 200U);
                REQUIRE(count(all.body, member) == 3U);
                REQUIRE(joined.status == 200U);
                REQUIRE(count(joined.body, member) == 1U);
                REQUIRE(count(joined.body, R"("state_key":"@alice:example.org")") == 1U);
                REQUIRE(not_left.status == 200U);
                REQUIRE(count(not_left.body, member) == 2U);
                REQUIRE(count(not_left.body, R"("state_key":"@bob:example.org")") == 0U);
                // Bob sees the room as he left it: alice and himself, and not carol's later invite.
                REQUIRE(for_bob.status == 200U);
                REQUIRE(count(for_bob.body, member) == 2U);
                REQUIRE(count(for_bob.body, "@carol:example.org") == 0U);
                REQUIRE(names.status == 200U);
                REQUIRE(count(names.body, R"("@alice:example.org":{)") == 1U);
                REQUIRE(count(names.body, "@bob:example.org") == 0U);
                REQUIRE(one.status == 200U);
                REQUIRE(count(one.body, R"("membership":"leave")") == 1U);
                REQUIRE(ones_event.status == 200U);
            }
        }
    }
}

namespace
{

// Makes an older event of the room a forward extremity again, as an event of another server that cites it would.
auto fork_at(hs::ClientServerRuntime& runtime, std::string const& room_id, std::string const& event_id) -> void
{
    REQUIRE(merovingian::database::update_forward_extremities(runtime.homeserver.database.persistent_store, room_id,
                                                              event_id, {}, true));
}

// The IDs of the state before `event_id`, as resolving its prev_events gives it.
[[nodiscard]] auto resolved_state_before(hs::ClientServerRuntime& runtime, std::string const& room_id,
                                         std::string const& event_id) -> std::vector<std::string>
{
    auto const& store = runtime.homeserver.database.persistent_store;
    auto const* const policy = hs::stored_room_version_policy(store, room_id);
    REQUIRE(policy != nullptr);
    auto const event = store.events.find(event_id);
    REQUIRE(event->prev_event_ids.size() == 2U);
    auto const before = hs::compute_state_before(store, room_id, *policy, event->prev_event_ids);
    REQUIRE(before.ok);
    REQUIRE(before.resolved_group_ids.size() == 2U);
    auto ids = std::vector<std::string>{};
    for (auto const& entry : before.state)
    {
        ids.push_back(entry.event_id);
    }
    return ids;
}

[[nodiscard]] auto names_each_once(std::string const& body, std::vector<std::string> const& event_ids) -> bool
{
    return std::ranges::all_of(event_ids, [&body](std::string const& id) {
        return count(body, R"("event_id":")" + id + "\"") == 1U;
    });
}

} // namespace

// The state before an event on two branches was resolved for each sync that began with it: every state event of both
// branches parsed and kept, with the mutex held and before the answer could be refused.
SCENARIO("a sync that begins at an event on two branches resolves nothing for it",
         "[integration][sync][state_groups][room-state-bound][security][adr-0936]")
{
    GIVEN("alice, in a room with much state and two branches, one of which has a topic")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const& parsed = runtime.homeserver.database.persistent_store.state_events_parsed;
        auto const token = login(runtime, "alice");
        auto const room_id = create_room(runtime, token);
        pad_state(runtime, token, room_id, "a");
        auto const kept =
            send(runtime, token, room_id, R"({"type":"org.example.kept","state_key":"","content":{"n":"kept"}})");
        auto const topic =
            send(runtime, token, room_id, R"({"type":"m.room.topic","state_key":"","content":{"topic":"one"}})");
        // The next event sent names both `kept` and the latest event as its `prev_events`.
        fork_at(runtime, room_id, kept);
        auto const sync = [&](int limit) {
            return call(
                runtime, token, "GET",
                sync_target("&filter=" + encoded(R"({"room":{"timeline":{"limit":)" + std::to_string(limit) + "}}}")));
        };

        WHEN("she sends a message on both and syncs, first while other answers hold all of the memory")
        {
            auto const message =
                send(runtime, token, room_id, R"({"type":"m.room.message","content":{"body":"on both"}})");
            auto const expected = resolved_state_before(runtime, room_id, message);
            auto const parsed_before = parsed.value();
            auto holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            auto const refused = sync(1);
            holder.reset();
            auto const answered = sync(1);

            THEN("the state is that of both branches, and it was not resolved")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(parsed.value() == parsed_before);
                REQUIRE(names_each_once(answered.body, expected));
                REQUIRE(count(answered.body, "on both") == 1U);
            }
        }

        WHEN("she changes on both an event that both have, and syncs")
        {
            auto const changed = send(runtime, token, room_id,
                                      R"({"type":"org.example.kept","state_key":"","content":{"n":"changed"}})");
            auto const expected = resolved_state_before(runtime, room_id, changed);
            auto const parsed_before = parsed.value();
            auto const answered = sync(1);

            THEN("the state has the event before the change, and it was not resolved")
            {
                REQUIRE(answered.status == 200U);
                REQUIRE(parsed.value() == parsed_before);
                REQUIRE(std::ranges::count(expected, kept) != 0);
                REQUIRE(names_each_once(answered.body, expected));
                REQUIRE(count(answered.body, R"("n":"changed")") == 1U);
            }
        }

        WHEN("she changes on both the topic that one has, and syncs")
        {
            auto const changed =
                send(runtime, token, room_id, R"({"type":"m.room.topic","state_key":"","content":{"topic":"two"}})");
            auto expected = resolved_state_before(runtime, room_id, changed);
            auto const parsed_before = parsed.value();
            auto const answered = sync(1);

            THEN("the state has all but the topic, whose new value the timeline has, and it was not resolved")
            {
                REQUIRE(answered.status == 200U);
                REQUIRE(parsed.value() == parsed_before);
                REQUIRE(std::erase(expected, topic) == 1U);
                REQUIRE(names_each_once(answered.body, expected));
                REQUIRE(count(answered.body, R"("type":"m.room.topic")") == 1U);
                REQUIRE(count(answered.body, R"("topic":"two")") == 1U);
            }
        }

        // The levels are among the auth_events of the event that replaces them, so it tells which they were.
        WHEN("she changes on both the power levels that one has, and syncs")
        {
            auto const levels = [&](std::string const& invite) {
                return send(runtime, token, room_id,
                            R"({"type":"m.room.power_levels","state_key":"","content":{"invite":)" + invite + "}}");
            };
            auto const on_one = levels("10");
            fork_at(runtime, room_id, kept);
            auto const changed = levels("20");
            auto const expected = resolved_state_before(runtime, room_id, changed);
            auto const parsed_before = parsed.value();
            auto const answered = sync(1);

            THEN("the state has the levels before the change, and it was not resolved")
            {
                REQUIRE(answered.status == 200U);
                REQUIRE(parsed.value() == parsed_before);
                REQUIRE(std::ranges::count(expected, on_one) != 0);
                REQUIRE(names_each_once(answered.body, expected));
            }
        }

        // Until an earlier event is stored, a sync ends before it, and before every later one (ADR-0247).
        WHEN("she changes an event on both while an earlier event is still being stored, and syncs with no timeline")
        {
            auto pending = std::optional<hs::PublishedStreamOrdering>{};
            {
                auto const lock = std::lock_guard{runtime.homeserver.mutex};
                pending.emplace(runtime.homeserver, hs::allocate_stream_ordering(runtime.homeserver.database));
            }
            auto const changed = send(runtime, token, room_id,
                                      R"({"type":"org.example.kept","state_key":"","content":{"n":"changed"}})");
            auto const expected = resolved_state_before(runtime, room_id, changed);
            auto const parsed_before = parsed.value();
            auto const answered = sync(0);
            {
                auto const lock = std::lock_guard{runtime.homeserver.mutex};
                pending.reset();
            }

            THEN("the state is the one before the change, and it was not resolved")
            {
                REQUIRE(answered.status == 200U);
                REQUIRE(parsed.value() == parsed_before);
                REQUIRE(names_each_once(answered.body, expected));
                REQUIRE(count(answered.body, R"("n":"changed")") == 0U);
            }
        }
    }
}

SCENARIO("a sync asks for the memory of its sticky events and of what it shows of invites",
         "[integration][sync][sticky][room-state-bound][security][adr-0936]")
{
    GIVEN("alice in a room with next to no state, and bob, whom nobody has invited yet")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto& store = runtime.homeserver.database.persistent_store;
        auto const alice = login(runtime, "alice");
        auto const bob = login(runtime, "bob");
        // No joined room of these users has a timeline or a state in the answer.
        auto const target =
            sync_target("&filter=" + encoded(R"({"room":{"timeline":{"limit":0},"state":{"types":["none"]}}})"));
        auto const refused_sync = [&](std::string const& token) {
            auto const holder = ParseMemoryGate::for_answers().try_acquire(merovingian::core::answer_memory_budget);
            REQUIRE(holder.has_value());
            return call(runtime, token, "GET", target);
        };

        WHEN("the room has many long sticky events, and she syncs while other answers hold all of the memory")
        {
            constexpr auto now = std::int64_t{1'700'000'000'000};
            store.test_sticky_clock_ms = now;
            auto const room_id = create_room(runtime, alice);
            for (auto index = std::size_t{0U}; index < padded_events; ++index)
            {
                auto const id =
                    send(runtime, alice, room_id,
                         R"({"type":"org.example.message",)" + padded_content("s" + std::to_string(index)) + "}");
                REQUIRE(merovingian::database::record_sticky_event(
                            store, {id, room_id, "@alice:example.org", now, now + 3'600'000}, {100U, 1000U}, now)
                            .recorded);
            }
            auto const refused = refused_sync(alice);
            auto const answered = call(runtime, alice, "GET", target);

            THEN("she is asked to come back, and then they are there")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(count(answered.body, R"("n":"s39")") >= 1U);
            }
        }

        WHEN("he is invited to rooms with long names, and syncs while other answers hold all of the memory")
        {
            constexpr auto rooms = std::size_t{8U};
            constexpr auto shown = std::size_t{3U};
            static_assert(rooms * shown * padding_bytes * 2U > merovingian::core::unmetered_answer_cost);
            for (auto index = std::size_t{0U}; index < rooms; ++index)
            {
                auto const room_id = create_room(runtime, alice);
                for (auto const* const type : {"m.room.name", "m.room.topic", "m.room.avatar"})
                {
                    send(runtime, alice, room_id,
                         std::string{R"({"type":")"} + type + R"(","state_key":"",)" + padded_content("i") + "}");
                }
                REQUIRE(hs::invite_user(runtime.homeserver, alice, room_id, "@bob:example.org").ok);
            }
            auto const refused = refused_sync(bob);
            auto const answered = call(runtime, bob, "GET", target);

            THEN("he is asked to come back, and then the invites are there")
            {
                REQUIRE(is_refused(refused));
                REQUIRE(answered.status == 200U);
                REQUIRE(count(answered.body, R"("n":"i")") == rooms * shown);
            }
        }
    }
}

SCENARIO("what a user who left reads of the room is told apart from what cannot be read",
         "[integration][rooms][sync][lazy-load][adr-0936]")
{
    GIVEN("bob, who left a room of alice's after his last sync")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const alice = login(runtime, "alice");
        auto const bob = login(runtime, "bob");
        auto const room_id = create_room(runtime, alice);
        REQUIRE(hs::join_room(runtime.homeserver, bob, room_id).ok);
        auto const parameters =
            "&filter=" + encoded(R"({"room":{"timeline":{"limit":1},"state":{"lazy_load_members":true}}})");
        auto const first = call(runtime, bob, "GET", sync_target(parameters));
        send(runtime, alice, room_id, R"({"type":"m.room.message","content":{"body":"in the gap"}})");
        auto const before_leave =
            send(runtime, alice, room_id, R"({"type":"m.room.message","content":{"body":"before he left"}})");
        REQUIRE(hs::leave_room(runtime.homeserver, bob, room_id).ok);
        auto& store = runtime.homeserver.database.persistent_store;
        auto const read = [&](std::string const& key) {
            return call(runtime, bob, "GET", "/_matrix/client/v3/rooms/" + room_id + "/state/" + key);
        };

        WHEN("he reads an event the room never had, and then one the room had when its state can no longer be read")
        {
            auto const unset = read("org.example.none");
            auto const set = read("m.room.create");
            std::ignore = store.state_groups.erase_if([](merovingian::database::PersistentStateGroup const&) {
                return true;
            });
            auto const unreadable = read("m.room.create");

            THEN("the first is not found, and the second is refused")
            {
                REQUIRE(unset.status == 404U);
                REQUIRE(unset.body.find("M_NOT_FOUND") != std::string::npos);
                REQUIRE(set.status == 200U);
                REQUIRE(unreadable.status == 403U);
                REQUIRE(unreadable.body.find("M_FORBIDDEN") != std::string::npos);
            }
        }

        WHEN("he syncs, and of the state at his leave only the room's current one can be read")
        {
            auto const leave =
                merovingian::database::find_current_state_event_id(store, room_id, "m.room.member", "@bob:example.org");
            REQUIRE(leave.has_value());
            REQUIRE(store.event_state_groups.erase_if([&](merovingian::database::PersistentEventStateGroup const& row) {
                return row.event_id == before_leave || row.event_id == *leave;
            }) == 2U);
            auto const synced =
                call(runtime, bob, "GET",
                     sync_target(parameters + "&since=" + merovingian::tests::string_field(first.body, "next_batch")));

            THEN("his leave, which the timeline has, is not in the state as well")
            {
                REQUIRE(synced.status == 200U);
                REQUIRE(count(synced.body, R"("limited":true)") == 1U);
                REQUIRE(count(synced.body, R"("membership":"leave")") >= 1U);
                REQUIRE(count(synced.body, R"("state":{"events":[]})") == 1U);
            }
        }
    }
}

// ADR-0873: what a sync itself adds to the stream, the user's own presence, is no news to the user.
SCENARIO("the token of a sync is past the presence row that the sync wrote", "[integration][sync][presence][adr-0873]")
{
    GIVEN("alice, who has not been online yet")
    {
        auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
        REQUIRE(started.started);
        auto& runtime = started.runtime;
        auto const token = login(runtime, "alice");
        auto const& store = runtime.homeserver.database.persistent_store;
        auto const before = store.next_sync_stream_id;

        WHEN("she syncs as online")
        {
            auto const answered = call(runtime, token, "GET", sync_target("&set_presence=online"));
            auto const next =
                merovingian::sync::decode_stream_token(merovingian::tests::string_field(answered.body, "next_batch"));

            THEN("her presence took a place in the stream, and the token is at it")
            {
                REQUIRE(store.next_sync_stream_id > before);
                REQUIRE(merovingian::tests::require_value(next).sync_stream_id == store.next_sync_stream_id);
            }
        }
    }
}
