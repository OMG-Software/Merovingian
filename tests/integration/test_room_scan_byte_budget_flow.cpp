// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// Security audit run-1, M-45: a request that looks for events in a room parses a bounded number of bytes under
// runtime.mutex, however large the events are, and paging still reaches the oldest event (ADR-0977).
//
// Spec: client-server-api.md, GET /rooms/{roomId}/messages: `end` is "a token corresponding to the end of `chunk`. This
// token can be passed back to this endpoint to request further events. If no further events are available ... this
// property is omitted". GET /sync: `limited` is "True if the number of events returned was limited by the limit on the
// filter", and `prev_batch` is what a client paginates from.

#include "../support/E2eeCapsSupport.hpp"
#include "../support/JsonTestSupport.hpp"
#include "../support/SyncStateAfterSupport.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/ClientServerStartResult.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

namespace
{

namespace hs = merovingian::homeserver;
namespace json = merovingian::canonicaljson;
using merovingian::tests::object_member;
using merovingian::tests::object_member_as_object;
using merovingian::tests::parse_object;
using merovingian::tests::string_member;

constexpr auto large_events = std::size_t{100U};
constexpr auto large_event_bytes = std::size_t{60000U};
// The rows of that size that 2 MiB hold, and one more.
constexpr auto page_rows = std::size_t{36U};
// The same for the 512 KiB a room has in one sync.
constexpr auto sync_rows = std::size_t{10U};

[[nodiscard]] auto make_runtime() -> hs::ClientServerStartResult
{
    auto started = hs::start_client_server(merovingian::tests::caps_config(100U, 100U, 100U));
    REQUIRE(started.started);
    return started;
}

[[nodiscard]] auto call(hs::ClientServerRuntime& runtime, std::string const& method, std::string const& target,
                        std::string const& token, std::string const& body = {}) -> std::string
{
    auto const answer = hs::handle_client_server_request(runtime, {method, target, token, body}, false);
    INFO(method << " " << target.substr(0U, 200U) << ": " << answer.response.body.substr(0U, 200U));
    REQUIRE(answer.response.status == 200U);
    return answer.response.body;
}

[[nodiscard]] auto create_room(hs::ClientServerRuntime& runtime, std::string const& token) -> std::string
{
    return merovingian::tests::string_field(
        call(runtime, "POST", "/_matrix/client/v3/createRoom", token, R"({"preset":"public_chat"})"), "room_id");
}

[[nodiscard]] auto room_path(std::string const& room_id) -> std::string
{
    return "/_matrix/client/v3/rooms/" + room_id;
}

// The event ID.
auto send(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
          std::string const& type, std::string const& transaction, std::string const& content) -> std::string
{
    return merovingian::tests::string_field(
        call(runtime, "PUT", room_path(room_id) + "/send/" + type + "/" + transaction, token, content), "event_id");
}

auto send_large(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
                std::size_t count, std::string const& more = {}) -> void
{
    for (auto number = std::size_t{0U}; number < count; ++number)
    {
        send(runtime, token, room_id, "org.example.large", "large" + std::to_string(number),
             R"({"pad":")" + std::string(large_event_bytes, 'x') + "\"" + more + "}");
    }
}

// What one page of GET /messages says.
struct Page final
{
    std::size_t events{0U};
    std::optional<std::uint64_t> end{};
    std::string body{};
};

[[nodiscard]] auto messages(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& room_id,
                            std::string const& query) -> Page
{
    auto page = Page{};
    page.body = call(runtime, "GET", room_path(room_id) + "/messages?dir=b&" + query, token);
    auto const parsed = parse_object(page.body);
    page.events = std::get<json::Array>(object_member(parsed, "chunk")->storage()).size();
    if (auto const* end = string_member(parsed, "end"); end != nullptr)
    {
        page.end = std::stoull(*end);
    }
    return page;
}

// Rows of `room_id` at or above `from` and below `to`.
[[nodiscard]] auto rows_between(hs::ClientServerRuntime& runtime, std::string const& room_id, std::uint64_t from,
                                std::uint64_t to) -> std::size_t
{
    auto rows = std::size_t{0U};
    for (auto const& event : runtime.homeserver.database.persistent_store.events.room_in_stream_order(room_id))
    {
        rows += event.stream_ordering >= from && event.stream_ordering < to ? 1U : 0U;
    }
    return rows;
}

[[nodiscard]] auto ordering_of(hs::ClientServerRuntime& runtime, std::string const& event_id) -> std::uint64_t
{
    return runtime.homeserver.database.persistent_store.events.find(event_id)->stream_ordering;
}

} // namespace

SCENARIO("a page of a room's messages parses a bounded number of bytes, and paging reaches the oldest event",
         "[messages][filter][security][adr-0977]")
{
    GIVEN("a room with one old event and then a hundred events of 60 KB")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        auto const oldest = send(runtime, token, room_id, "org.example.oldest", "oldest", R"({"url":"mxc://a/b"})");
        send_large(runtime, token, room_id, large_events);
        auto const newest = send(runtime, token, room_id, "org.example.newest", "newest", "{}");
        auto const past_newest = ordering_of(runtime, newest) + 1U;

        for (auto const* const filter : {R"({"types":["org.example.oldest"]})", R"({"contains_url":true})"})
        {
            WHEN("they are paged through with a filter that only the old event passes: " + std::string{filter})
            {
                auto rows_of_pages = std::vector<std::size_t>{};
                auto found = std::size_t{0U};
                auto from = past_newest;
                auto more = true;
                // The rows between two tokens are those that the page looked at: the filter passes none of them, so the
                // answer itself would not show it.
                while (more && rows_of_pages.size() < large_events)
                {
                    auto const page = messages(runtime, token, room_id,
                                               "from=" + std::to_string(from) + "&filter=" + std::string{filter});
                    found += page.body.find(oldest) == std::string::npos ? 0U : 1U;
                    more = page.end.has_value();
                    if (more)
                    {
                        REQUIRE(*page.end < from);
                        rows_of_pages.push_back(rows_between(runtime, room_id, *page.end, from));
                        from = *page.end;
                    }
                }

                THEN("no page reads more than its bytes allow, and the old event is found once")
                {
                    REQUIRE(rows_of_pages.size() >= 2U);
                    for (auto const rows : rows_of_pages)
                    {
                        REQUIRE(rows <= page_rows);
                    }
                    REQUIRE(found == 1U);
                }
            }
        }

        WHEN("a page of all of them is asked for, with no filter")
        {
            auto const page = messages(runtime, token, room_id, "limit=100");

            THEN("it holds as many as its bytes allow, and names where to go on")
            {
                REQUIRE(page.events > 10U);
                REQUIRE(page.events <= page_rows);
                REQUIRE(page.end.has_value());
            }
        }

        WHEN("the filter names only senders, none of them in the room")
        {
            // The sender is a column of the row, so such a filter needs no JSON and no byte of the budget.
            auto const page = messages(runtime, token, room_id, R"(filter={"senders":["@nobody:example.org"]})");

            THEN("no event is parsed, so one page reaches the start of the room")
            {
                REQUIRE(page.events == 0U);
                REQUIRE_FALSE(page.end.has_value());
            }
        }

        WHEN("the context of the old event is asked for with a filter that nothing passes")
        {
            auto const context = parse_object(
                call(runtime, "GET",
                     room_path(room_id) + "/context/" + oldest + R"(?limit=10&filter={"types":["org.example.none"]})",
                     token));

            THEN("the walk after it ends early, and its token carries on from there")
            {
                auto const end = std::stoull(*string_member(context, "end"));
                REQUIRE(end > ordering_of(runtime, oldest));
                REQUIRE(rows_between(runtime, room_id, ordering_of(runtime, oldest), end) <= page_rows);
            }
        }

        WHEN("the context of the newest event is asked for with a filter that nothing passes")
        {
            auto const context = parse_object(
                call(runtime, "GET",
                     room_path(room_id) + "/context/" + newest + R"(?limit=10&filter={"types":["org.example.none"]})",
                     token));

            THEN("the walk before it ends early, and its token carries on from there")
            {
                auto const start = std::stoull(*string_member(context, "start"));
                REQUIRE(start < ordering_of(runtime, newest));
                REQUIRE(start > ordering_of(runtime, oldest));
                REQUIRE(rows_between(runtime, room_id, start, ordering_of(runtime, newest)) <= page_rows);
            }
        }
    }
}

// Whether a user may see an event from before they joined depends on their newest join alone, so the walk's budget must
// not be spent on the others.
SCENARIO("a user who changed their large member event many times still reads the history before their join",
         "[messages][security][adr-0977]")
{
    GIVEN("a public room with a message from before bob joined, and forty member events of 60 KB by bob")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const bob = merovingian::tests::state_after_support::register_user(runtime, "bob");
        auto const room_id = create_room(runtime, token);
        auto const before =
            send(runtime, token, room_id, "m.room.message", "before", R"({"body":"b","msgtype":"m.text"})");
        std::ignore = call(runtime, "POST", room_path(room_id) + "/join", bob, "{}");
        auto const joined = runtime.homeserver.database.persistent_store.events.back().stream_ordering;
        for (auto number = 0; number < 40; ++number)
        {
            std::ignore = call(runtime, "PUT", room_path(room_id) + "/state/m.room.member/%40bob%3Aexample.org", bob,
                               R"({"membership":"join","number":)" + std::to_string(number) + R"(,"pad":")" +
                                   std::string(large_event_bytes, 'x') + "\"}");
        }

        WHEN("bob asks for the messages before his join")
        {
            auto const page = messages(runtime, bob, room_id, "from=" + std::to_string(joined));

            THEN("the message is on the page")
            {
                REQUIRE(page.body.find(before) != std::string::npos);
            }
        }
    }
}

SCENARIO("the filtered timeline of a sync parses a bounded number of bytes for a room",
         "[sync][filter][security][adr-0977]")
{
    GIVEN("a room with one old event and then a hundred events of 60 KB")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        auto const oldest = send(runtime, token, room_id, "org.example.oldest", "oldest", "{}");
        send_large(runtime, token, room_id, large_events);
        auto const newest = runtime.homeserver.database.persistent_store.events.back().stream_ordering;

        WHEN("a sync asks for the type of the old event only")
        {
            auto const synced = parse_object(call(
                runtime, "GET",
                R"(/_matrix/client/v3/sync?filter={"room":{"timeline":{"types":["org.example.oldest"]}}})", token));
            auto const* const rooms = object_member_as_object(synced, "rooms");
            auto const* const joined = object_member_as_object(*rooms, "join");
            auto const* const room = object_member_as_object(*joined, room_id);
            REQUIRE(room != nullptr);
            auto const* const timeline = object_member_as_object(*room, "timeline");
            auto const prev_batch = std::stoull(*string_member(*timeline, "prev_batch"));

            THEN("the timeline is limited after the rows its bytes hold")
            {
                REQUIRE(std::get<bool>(object_member(*timeline, "limited")->storage()));
                REQUIRE(std::get<json::Array>(object_member(*timeline, "events")->storage()).empty());
                REQUIRE(rows_between(runtime, room_id, prev_batch, newest + 1U) <= sync_rows);
            }

            THEN("paging back from prev_batch finds the old event")
            {
                auto from = prev_batch;
                auto found = false;
                for (auto pages = 0; pages < 20 && !found; ++pages)
                {
                    auto const page =
                        messages(runtime, token, room_id,
                                 "from=" + std::to_string(from) + R"(&filter={"types":["org.example.oldest"]})");
                    found = page.body.find(oldest) != std::string::npos;
                    from = page.end.value_or(0U);
                }
                REQUIRE(found);
            }
        }
    }
}

SCENARIO("a sliding sync timeline parses a bounded number of bytes for a room",
         "[sync][sliding-sync][security][adr-0977]")
{
    GIVEN("a room where a user alice ignores sent sixty events of 60 KB that must be parsed to be told from state")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const bob = merovingian::tests::state_after_support::register_user(runtime, "bob");
        auto const room_id = create_room(runtime, token);
        std::ignore = call(runtime, "POST", room_path(room_id) + "/join", bob, "{}");
        send_large(runtime, bob, room_id, 60U, R"(,"state_key":"")");
        std::ignore =
            call(runtime, "PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.ignored_user_list",
                 token, R"({"ignored_users":{"@bob:example.org":{}}})");
        auto const newest = runtime.homeserver.database.persistent_store.events.back().stream_ordering;

        WHEN("alice starts a sliding sync that shows the room")
        {
            auto const synced =
                parse_object(call(runtime, "POST", "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync", token,
                                  R"({"lists":{"all":{"ranges":[[0,9]],"timeline_limit":5,"required_state":[]}}})"));
            auto const* const rooms = object_member_as_object(synced, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* const room = object_member_as_object(*rooms, room_id);
            REQUIRE(room != nullptr);

            THEN("the walk ends after the rows its bytes hold, limited, with a token to go on from")
            {
                REQUIRE(std::get<bool>(object_member(*room, "limited")->storage()));
                auto const prev_batch = std::stoull(*string_member(*room, "prev_batch"));
                REQUIRE(rows_between(runtime, room_id, prev_batch, newest + 1U) <= sync_rows);
            }
        }
    }
}

// The answer's `next_batch` or `pos` passes the events the walk did not reach, so a room that is left out of it hides
// them for good.
SCENARIO("an incremental sync tells the client of the messages its budget did not reach",
         "[sync][sliding-sync][security][adr-0977]")
{
    GIVEN("a message by carol, and then twenty events of 60 KB by bob, whom alice ignores, since alice last synced")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const bob = merovingian::tests::state_after_support::register_user(runtime, "bob");
        auto const carol = merovingian::tests::state_after_support::register_user(runtime, "carol");
        auto const room_id = create_room(runtime, token);
        for (auto const& member : {bob, carol})
        {
            std::ignore = call(runtime, "POST", room_path(room_id) + "/join", member, "{}");
        }
        std::ignore =
            call(runtime, "PUT", "/_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.ignored_user_list",
                 token, R"({"ignored_users":{"@bob:example.org":{}}})");
        auto const sliding_path = std::string{"/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"};
        auto const sliding_body =
            std::string{R"({"lists":{"all":{"ranges":[[0,9]],"timeline_limit":5,"required_state":[]}}})"};
        auto const pos =
            merovingian::tests::string_field(call(runtime, "POST", sliding_path, token, sliding_body), "pos");
        auto const classic_path =
            std::string{R"(/_matrix/client/v3/sync?use_state_after=true&filter={"room":{"state":{"types":[]}}})"};
        auto const since = merovingian::tests::string_field(call(runtime, "GET", classic_path, token), "next_batch");
        auto const message = send(runtime, carol, room_id, "m.room.message", "missed",
                                  R"({"msgtype":"m.text","body":"did you see this?"})");
        send_large(runtime, bob, room_id, 20U, R"(,"state_key":"")");

        auto const pages_back_to_the_message = [&](std::string const& prev_batch) {
            auto from = std::stoull(prev_batch);
            for (auto pages = 0; pages < 20; ++pages)
            {
                auto const page = messages(runtime, token, room_id, "from=" + std::to_string(from));
                if (page.body.contains(message))
                {
                    return true;
                }
                if (!page.end.has_value())
                {
                    return false;
                }
                from = *page.end;
            }
            return false;
        };

        WHEN("she syncs from there with a sliding sync")
        {
            auto const synced = parse_object(call(runtime, "POST", sliding_path + "?pos=" + pos, token, sliding_body));
            auto const* const rooms = object_member_as_object(synced, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* const room = object_member_as_object(*rooms, room_id);

            THEN("the room is there, limited, with a token that leads to carol's message")
            {
                REQUIRE(room != nullptr);
                REQUIRE(std::get<bool>(object_member(*room, "limited")->storage()));
                REQUIRE(pages_back_to_the_message(*string_member(*room, "prev_batch")));
            }
        }

        WHEN("she syncs from there with /sync and use_state_after")
        {
            auto const synced = parse_object(call(runtime, "GET", classic_path + "&since=" + since, token));
            auto const* const rooms = object_member_as_object(synced, "rooms");
            REQUIRE(rooms != nullptr);
            auto const* const joined = object_member_as_object(*rooms, "join");
            REQUIRE(joined != nullptr);
            auto const* const room = object_member_as_object(*joined, room_id);

            THEN("the room is there, limited, with a token that leads to carol's message")
            {
                REQUIRE(room != nullptr);
                auto const* const timeline = object_member_as_object(*room, "timeline");
                REQUIRE(timeline != nullptr);
                REQUIRE(std::get<bool>(object_member(*timeline, "limited")->storage()));
                REQUIRE(pages_back_to_the_message(*string_member(*timeline, "prev_batch")));
            }
        }
    }
}

SCENARIO("the messages of a room's initial sync parse a bounded number of bytes", "[messages][security][adr-0977]")
{
    GIVEN("a room whose history visibility was set sixty times, with 60 KB each time")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        for (auto number = 0; number < 60; ++number)
        {
            std::ignore = call(runtime, "PUT", room_path(room_id) + "/state/m.room.history_visibility/", token,
                               R"({"history_visibility":"shared","number":)" + std::to_string(number) + R"(,"pad":")" +
                                   std::string(large_event_bytes, 'x') + "\"}");
        }

        WHEN("its initial sync is asked for with a page of 100")
        {
            auto const answer =
                parse_object(call(runtime, "GET", room_path(room_id) + "/initialSync?limit=100", token));
            auto const* const page = object_member_as_object(answer, "messages");
            REQUIRE(page != nullptr);
            auto const events = std::get<json::Array>(object_member(*page, "chunk")->storage()).size();

            THEN("the page holds what its bytes allow: each event, and the visibility it was judged by")
            {
                REQUIRE(events > 5U);
                REQUIRE(events <= page_rows);
            }
        }
    }
}

namespace
{

// What the pages of a listing hold, followed from `next_batch` to `next_batch`.
struct Listing final
{
    std::vector<std::string> event_ids{};
    std::vector<std::size_t> page_sizes{};
};

[[nodiscard]] auto follow_pages(hs::ClientServerRuntime& runtime, std::string const& token, std::string const& target)
    -> Listing
{
    auto listing = Listing{};
    auto from = std::string{};
    for (auto pages = 0; pages < 100; ++pages)
    {
        auto const page = parse_object(call(runtime, "GET", target + from, token));
        auto const& chunk = std::get<json::Array>(object_member(page, "chunk")->storage());
        listing.page_sizes.push_back(chunk.size());
        for (auto const& event : chunk)
        {
            listing.event_ids.push_back(*string_member(std::get<json::Object>(event.storage()), "event_id"));
        }
        auto const* const next = string_member(page, "next_batch");
        if (next == nullptr)
        {
            return listing;
        }
        from = "&from=" + *next;
    }
    FAIL("the listing has no end");
    return listing;
}

} // namespace

// Both read every event of the room before, so a room of large events cost the server its size for each page.
SCENARIO("the relations of an event and the threads of a room come in pages of a bounded number of bytes",
         "[relations][threads][security][adr-0990]")
{
    GIVEN("a room with sixty messages, each with a thread reply of 60 KB, and sixty references of 60 KB to the first")
    {
        auto started = make_runtime();
        auto& runtime = started.runtime;
        auto const token = merovingian::tests::register_and_login_alice(runtime);
        auto const room_id = create_room(runtime, token);
        auto const related = [&](std::string const& target, std::string const& rel_type, std::string const& name) {
            return send(runtime, token, room_id, "org.example.large", name,
                        R"({"m.relates_to":{"event_id":")" + target + R"(","rel_type":")" + rel_type + R"("},"pad":")" +
                            std::string(large_event_bytes, 'x') + "\"}");
        };
        constexpr auto count = std::size_t{60U};
        auto roots = std::vector<std::string>{};
        for (auto number = std::size_t{0U}; number < count; ++number)
        {
            roots.push_back(send(runtime, token, room_id, "m.room.message", "root" + std::to_string(number),
                                 R"({"body":"b","msgtype":"m.text"})"));
        }
        for (auto const& root : roots)
        {
            std::ignore = related(root, "m.thread", "reply" + root.substr(1U));
        }
        auto references = std::vector<std::string>{};
        for (auto number = std::size_t{0U}; number < count; ++number)
        {
            references.push_back(related(roots.front(), "m.reference", "reference" + std::to_string(number)));
        }
        auto const relations_path = "/_matrix/client/v1/rooms/" + room_id + "/relations/" + roots.front();

        WHEN("the references are paged through, oldest first and newest first")
        {
            auto const forward = follow_pages(runtime, token, relations_path + "/m.reference?dir=f&limit=100");
            auto backward = follow_pages(runtime, token, relations_path + "/m.reference?dir=b&limit=100");

            THEN("no page holds more than its bytes allow, and each reference is listed once, in order")
            {
                CHECK(std::ranges::max(forward.page_sizes) <= page_rows);
                CHECK(std::ranges::max(backward.page_sizes) <= page_rows);
                REQUIRE(forward.event_ids == references);
                std::ranges::reverse(backward.event_ids);
                REQUIRE(backward.event_ids == references);
            }
        }

        WHEN("the threads are paged through")
        {
            auto threads = follow_pages(runtime, token, "/_matrix/client/v1/rooms/" + room_id + "/threads?limit=100");

            THEN("no page holds more than its bytes allow, and each thread is listed once, the latest first")
            {
                CHECK(std::ranges::max(threads.page_sizes) <= page_rows);
                std::ranges::reverse(threads.event_ids);
                REQUIRE(threads.event_ids == roots);
            }
        }
    }
}
