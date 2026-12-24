// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
//
// How the state events of an answer are written (ADR-0936, security audit M-08): chosen as references while
// runtime.mutex is held, then copied in small batches under short locks and turned into JSON text without it, one tree
// at a time. Before, every event was parsed and kept as a tree under one hold of the lock.

#include "../support/RequireValue.hpp"
#include "merovingian/canonicaljson/SerializedArrayWriter.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/database/PersistentEvent.hpp"
#include "merovingian/database/PersistentStateEvent.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/StickyEventStore.hpp"
#include "merovingian/homeserver/AnswerCost.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/RoomService.hpp"
#include "merovingian/homeserver/StateEventRefs.hpp"
#include "merovingian/homeserver/StateEventRendering.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>

namespace
{

namespace cj = merovingian::canonicaljson;
namespace db = merovingian::database;
namespace hs = merovingian::homeserver;

constexpr auto room = "!room:example.org";
constexpr auto alice = "@alice:example.org";

auto store_event(db::PersistentStore& store, std::string event_id, std::string json) -> db::EventTable::const_iterator
{
    auto event = db::PersistentEvent{};
    event.event_id = event_id;
    event.room_id = room;
    event.sender_user_id = alice;
    event.json = std::move(json);
    event.stream_ordering = store.events.size() + 1U;
    auto const inserted = store.events.insert(std::move(event));
    REQUIRE(inserted);
    return store.events.find(event_id);
}

// The stored JSON of a state event with `padding` bytes in its content.
[[nodiscard]] auto state_json(std::string_view type, std::string_view key, std::size_t padding) -> std::string
{
    return std::string{R"({"content":{"p":")"} + std::string(padding, 'x') + R"("},"room_id":")" + room +
           R"(","sender":")" + alice + R"(","state_key":")" + std::string{key} + R"(","type":")" + std::string{type} +
           R"(","unsigned":{"membership":"chosen by a relay"}})";
}

auto make_current(db::PersistentStore& store, std::string_view type, std::string_view key, std::string event_id) -> void
{
    auto const stored = db::store_state(store, {room, std::string{type}, std::string{key}, std::move(event_id)});
    REQUIRE(stored);
}

auto redact(db::PersistentStore& store, std::string const& target, std::string const& type) -> void
{
    auto const redaction_id = "$redaction-of-" + target.substr(1U);
    std::ignore = store_event(store, redaction_id,
                              std::string{R"({"content":{"reason":"spam"},"redacts":")"} + target + R"(","room_id":")" +
                                  room + R"(","sender":")" + alice + R"(","type":"m.room.redaction"})");
    REQUIRE(db::replace_event_json(store, target,
                                   std::string{R"({"content":{},"room_id":")"} + room + R"(","sender":")" + alice +
                                       R"(","state_key":"","type":")" + type + "\"}"));
    db::mark_redaction_applied(store, redaction_id, target);
}

[[nodiscard]] auto array_of(cj::Value event) -> std::string
{
    auto events = cj::Array{};
    events.push_back(std::move(event));
    return cj::serialize_canonical(cj::Value{std::move(events)}).output;
}

[[nodiscard]] auto rendered(hs::HomeserverRuntime const& runtime, hs::StateEventRefs const& refs) -> std::string
{
    auto writer = cj::SerializedArrayWriter{};
    REQUIRE(hs::append_state_events(runtime, refs, writer));
    return std::string{writer.finish().text()};
}

} // namespace

SCENARIO("a state event written from a reference has the client form every other reader gives it",
         "[homeserver][state-events][adr-0936]")
{
    GIVEN("a runtime with one stored event of each kind")
    {
        auto runtime = hs::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;

        WHEN("the event replaced another and came with an unsigned member of its own")
        {
            std::ignore = store_event(store, "$old", state_json("m.room.topic", "", 1U));
            make_current(store, "m.room.topic", "", "$old");
            // It takes the same place in the state, so the store records that it replaced $old.
            auto const& event = *store_event(store, "$new", state_json("m.room.topic", "", 2U));
            make_current(store, "m.room.topic", "", "$new");
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "m.room.topic", "");

            THEN("the text names the event it replaced and nothing the relay added")
            {
                auto const text = rendered(runtime, refs);
                REQUIRE(text == array_of(hs::client_event_with_id(store, *store.events.find("$new"))));
                REQUIRE(text.find(R"("replaces_state":"$old")") != std::string::npos);
                REQUIRE(text.find("chosen by a relay") == std::string::npos);
            }
        }
        WHEN("it is the create event of a version 12 room, which names no room")
        {
            auto const& event = *store_event(
                store, "$create", R"({"content":{"room_version":"12"},"state_key":"","type":"m.room.create"})");
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "m.room.create", "");

            THEN("the text names the room")
            {
                auto const text = rendered(runtime, refs);
                REQUIRE(text == array_of(hs::client_event_with_id(store, *store.events.find("$create"))));
                REQUIRE(text.find(R"("room_id":"!room:example.org")") != std::string::npos);
            }
        }
        WHEN("its JSON names an event ID, as that of an old room version may")
        {
            auto const& event = *store_event(
                store, "$own", R"({"content":{},"event_id":"$forged","state_key":"","type":"m.room.topic"})");
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "m.room.topic", "");

            THEN("the text has the one it is stored under, once")
            {
                auto const text = rendered(runtime, refs);
                REQUIRE(text.find(R"("event_id":"$own")") != std::string::npos);
                REQUIRE(text.find(R"("event_id")") == text.rfind(R"("event_id")"));
            }
        }
        WHEN("it is sticky")
        {
            // The clock stands at 10 s and the event stays sticky until 12.5 s, hence the 2500 ms below.
            store.test_sticky_clock_ms = 10'000;
            auto const& event = *store_event(store, "$sticky", state_json("org.example.sticky", "", 1U));
            REQUIRE(db::record_sticky_event(store, {"$sticky", room, alice, 10'000, 12'500}, {60U, 1000U}, 10'000)
                        .recorded);
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "org.example.sticky", "");

            THEN("the text has the time it stays sticky")
            {
                auto const text = rendered(runtime, refs);
                REQUIRE(text == array_of(hs::client_event_with_id(store, *store.events.find("$sticky"))));
                REQUIRE(text.find(R"("sticky_duration_remaining_ms":2500)") != std::string::npos);
            }
        }
        WHEN("it is redacted after it was chosen")
        {
            auto const& event = *store_event(store, "$topic", state_json("m.room.topic", "", 100U));
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "m.room.topic", "");
            // The list holds a position and no copy, so what is written is the row as it is at that time.
            redact(store, "$topic", "m.room.topic");

            THEN("the text is the redacted form")
            {
                auto const text = rendered(runtime, refs);
                REQUIRE(text == array_of(hs::client_event_with_id(store, *store.events.find("$topic"))));
                REQUIRE(text.find("xxxx") == std::string::npos);
                REQUIRE(text.find(R"("redacted_because")") != std::string::npos);
            }
        }
        WHEN("the JSON of one of three events is damaged")
        {
            auto refs = hs::StateEventRefs{};
            refs.add(store, *store_event(store, "$a", state_json("org.example.a", "", 1U)), "org.example.a", "");
            // The JSON of $b stops in the middle of its object, so it cannot be parsed.
            refs.add(store, *store_event(store, "$b", R"({"type":)"), "org.example.b", "");
            refs.add(store, *store_event(store, "$c", state_json("org.example.c", "", 1U)), "org.example.c", "");

            THEN("the other two are written")
            {
                auto writer = cj::SerializedArrayWriter{};
                REQUIRE(hs::append_state_events(runtime, refs, writer));
                REQUIRE(writer.size() == 2U);
            }
        }
    }
}

// An event ID of an old room version is chosen by the server that sent the event.
SCENARIO("chosen state events are counted with their IDs as the JSON writes them",
         "[homeserver][state-events][security][adr-0932]")
{
    GIVEN("a runtime with two small events whose IDs are control characters, the second in place of the first")
    {
        auto runtime = hs::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        auto const first = "$1" + std::string(250U, '\x01');
        auto const second = "$2" + std::string(250U, '\x01');
        std::ignore = store_event(store, first, state_json("m.room.topic", "", 1U));
        make_current(store, "m.room.topic", "", first);
        auto const& event = *store_event(store, second, state_json("m.room.topic", "", 1U));
        make_current(store, "m.room.topic", "", second);

        WHEN("the second is chosen, counted and written")
        {
            auto refs = hs::StateEventRefs{};
            refs.add(store, event, "m.room.topic", "");
            auto cost = hs::AnswerCost{};
            cost.add_state_events(refs);
            auto const text = rendered(runtime, refs);

            THEN("the count covers what is written")
            {
                REQUIRE(text.size() > 2U * 250U * 6U);
                REQUIRE(cost.body_bytes() >= text.size());
                REQUIRE(cost.bytes() >= 2U * text.size());
            }
        }
    }
}

SCENARIO("the text of chosen state events is copied a bounded batch at a time", "[homeserver][state-events][adr-0936]")
{
    GIVEN("a runtime with 40 events of 60 KB, one of 300 KB and 600 small ones, all chosen")
    {
        auto runtime = hs::HomeserverRuntime{};
        auto& store = runtime.database.persistent_store;
        auto refs = hs::StateEventRefs{};
        auto stored_bytes = std::uint64_t{0U};
        auto const add = [&](std::size_t count, std::size_t padding) {
            for (auto index = std::size_t{0U}; index < count; ++index)
            {
                auto const key = std::to_string(padding) + "-" + std::to_string(index);
                auto const& event = *store_event(store, "$" + key, state_json("org.example.row", key, padding));
                stored_bytes += event.json.size() + event.event_id.size() + event.room_id.size();
                refs.add(store, event, "org.example.row", key);
            }
        };
        add(40U, 60'000U);
        add(1U, 300'000U);
        add(600U, 10U);

        WHEN("the batches are taken one after the other")
        {
            auto within_limits = true;
            auto alone = std::size_t{0U};
            auto taken = std::size_t{0U};
            while (taken < refs.refs().size())
            {
                auto const batch = hs::copy_state_event_batch(store, refs, taken);
                auto const& events = merovingian::tests::require_value(batch);
                REQUIRE(!events.empty());
                auto bytes = std::size_t{0U};
                for (auto const& event : events)
                {
                    bytes += event.json.size();
                }
                alone += bytes > hs::state_event_batch_bytes ? events.size() : 0U;
                within_limits = within_limits && (bytes <= hs::state_event_batch_bytes || events.size() == 1U) &&
                                events.size() <= hs::state_event_batch_events;
                taken += events.size();
            }

            THEN("none passes the limits but the one event that is larger than a batch, and every event is in one")
            {
                REQUIRE(within_limits);
                REQUIRE(alone == 1U);
                REQUIRE(taken == 641U);
                REQUIRE(refs.text_bytes() == stored_bytes);
            }
        }
        WHEN("a row is removed after the events were chosen")
        {
            REQUIRE(store.events.erase_if([](db::PersistentEvent const& event) {
                return event.event_id == "$60000-0";
            }) == 1U);

            THEN("nothing is written, for every position could name another event now")
            {
                auto writer = cj::SerializedArrayWriter{};
                REQUIRE(!hs::copy_state_event_batch(store, refs, 0U).has_value());
                REQUIRE(!hs::append_state_events(runtime, refs, writer));
                REQUIRE(writer.size() == 0U);
            }
        }
        WHEN("another thread wants runtime.mutex while the events are written")
        {
            auto taken = std::atomic<std::size_t>{0U};
            auto finished = std::atomic<bool>{false};
            auto other = std::thread{[&] {
                while (!finished.load())
                {
                    {
                        auto const lock = std::lock_guard<hs::RuntimeMutex const>{runtime.mutex};
                        taken.fetch_add(1U);
                    }
                    std::this_thread::yield();
                }
            }};
            while (taken.load() == 0U)
            {
                std::this_thread::yield();
            }
            auto const before = taken.load();
            auto writer = cj::SerializedArrayWriter{};
            auto const written = hs::append_state_events(runtime, refs, writer);
            auto const meanwhile = taken.load() - before;
            finished.store(true);
            other.join();

            THEN("it gets the mutex again and again")
            {
                REQUIRE(written);
                REQUIRE(writer.size() == 641U);
                // One hold for all events would let it in once at most, before that hold began.
                REQUIRE(meanwhile > 1U);
            }
        }
    }
}
