// SPDX-License-Identifier: GPL-3.0-or-later

#include "../support/RequireValue.hpp"
#include "../support/RoomHistoryFixture.hpp"
#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/database/ExaminedRows.hpp"
#include "merovingian/database/PersistentReceipt.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/KeyServerCache.hpp"
#include "merovingian/homeserver/PushRuleUnreadClassifier.hpp"
#include "merovingian/homeserver/StateEventRendering.hpp"
#include "merovingian/homeserver/StoredPushRules.hpp"
#include "merovingian/sync/EventReadBudget.hpp"
#include "merovingian/sync/HistoryVisibility.hpp"
#include "merovingian/sync/RoomReadAccess.hpp"
#include "merovingian/sync/RoomReadKind.hpp"
#include "merovingian/sync/SlidingSyncList.hpp"
#include "merovingian/sync/SlidingSyncRoomBuilder.hpp"
#include "merovingian/sync/SlidingSyncRoomSubscription.hpp"
#include "merovingian/sync/UnreadEventClassifier.hpp"
#include "merovingian/sync/UnreadEventOutcome.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace
{

// The events of a response's required_state as an answer writes them.
[[nodiscard]] auto required_state_texts(merovingian::database::PersistentStore const& store,
                                        merovingian::sync::SlidingSyncRoomResponse const& response)
    -> std::vector<std::string>
{
    auto const batch = merovingian::homeserver::copy_state_event_batch(store, response.required_state, 0U);
    auto texts = std::vector<std::string>{};
    for (auto const& stored : merovingian::tests::require_value(batch))
    {
        auto const event = merovingian::homeserver::client_event_of(stored);
        texts.push_back(
            merovingian::canonicaljson::serialize_response(merovingian::tests::require_value(event)).output);
    }
    return texts;
}

// Alice's m.room.member join at `stream_ordering`: unread counts start after the user's current
// join (R15, ADR-0205).
auto append_alice_join(merovingian::database::PersistentStore& store, std::uint64_t stream_ordering) -> void
{
    store.events.push_back({"$alice_join",
                            "!room:example.org",
                            "@alice:example.org",
                            R"({"type":"m.room.member","sender":"@alice:example.org","state_key":"@alice:example.org",)"
                            R"("content":{"membership":"join"}})",
                            1U,
                            stream_ordering,
                            {},
                            {},
                            {}});
}

// Counts what it is told to: every m.room.message notifies, and highlights when its body is
// "loud". Counting starts after `after`.
class StubClassifier final : public merovingian::sync::UnreadEventClassifier
{
public:
    explicit StubClassifier(std::optional<std::uint64_t> after)
        : after_{after}
    {
    }

    [[nodiscard]] auto counted_after(std::string_view /*room_id*/, std::uint64_t /*floor*/,
                                     merovingian::sync::EventReadBudget& /*reads*/)
        -> std::optional<std::uint64_t> override
    {
        return after_;
    }

    [[nodiscard]] auto classify(std::string_view /*room_id*/, merovingian::canonicaljson::Value const& event,
                                merovingian::sync::EventReadBudget& /*reads*/)
        -> merovingian::sync::UnreadEventOutcome override
    {
        ++calls_;
        auto const& object = std::get<merovingian::canonicaljson::Object>(event.storage());
        auto is_message = false;
        auto is_loud = false;
        for (auto const& member : object)
        {
            if (member.key == "type")
            {
                is_message = std::get<std::string>(member.value->storage()) == "m.room.message";
            }
            if (member.key == "content")
            {
                for (auto const& field : std::get<merovingian::canonicaljson::Object>(member.value->storage()))
                {
                    is_loud =
                        is_loud || (field.key == "body" && std::get<std::string>(field.value->storage()) == "loud");
                }
            }
        }
        return {is_message, is_message && is_loud};
    }

    [[nodiscard]] auto visible(merovingian::database::PersistentEvent const& /*event*/,
                               merovingian::sync::EventReadBudget& /*reads*/)
        -> bool override
    {
        return true;
    }

    // How many events the walk asked about.
    [[nodiscard]] auto calls() const noexcept -> std::size_t
    {
        return calls_;
    }

private:
    std::optional<std::uint64_t> after_;
    std::size_t calls_{0U};
};

// `count` messages from bob in !room:example.org at stream positions from `first`.
auto append_bob_messages(merovingian::database::PersistentStore& store, std::size_t count, std::uint64_t first,
                         std::string_view body = "hi") -> void
{
    for (auto i = std::size_t{0U}; i < count; ++i)
    {
        store.events.push_back({"$m" + std::to_string(first + i),
                                "!room:example.org",
                                "@bob:example.org",
                                std::string{R"({"type":"m.room.message","sender":"@bob:example.org",)"} +
                                    R"("room_id":"!room:example.org","content":{"body":")" + std::string{body} +
                                    R"("}})",
                                1U,
                                first + i,
                                {},
                                {},
                                {}});
    }
}

auto append_event(merovingian::database::PersistentStore& store, std::string_view event_id, std::string_view room_id,
                  std::string_view json, std::uint64_t stream_ordering) -> void
{
    store.events.push_back({
        std::string{event_id},
        std::string{room_id},
        "@alice:example.org",
        std::string{json},
        1U,
        stream_ordering,
        {},
        {},
        {},
    });
}

auto append_state(merovingian::database::PersistentStore& store, std::string_view room_id, std::string_view event_type,
                  std::string_view state_key, std::string_view event_id) -> void
{
    store.state.push_back({
        std::string{room_id},
        std::string{event_type},
        std::string{state_key},
        std::string{event_id},
    });
}

} // namespace

// ── required_state: initial vs. incremental filtering ────────────────────────

SCENARIO("Sliding sync room builder includes all matching required_state on initial sync",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with two state events — create (ordering=3) and name (ordering=5)")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$create", "!room:example.org", R"({"type":"m.room.create","content":{}})", 3U);
        append_state(store, "!room:example.org", "m.room.create", "", "$create");

        append_event(store, "$name", "!room:example.org", R"({"type":"m.room.name","content":{"name":"Test Room"}})",
                     5U);
        append_state(store, "!room:example.org", "m.room.name", "", "$name");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.create", ""},
            {"m.room.name",   ""}
        };

        WHEN("build_room_response is called with is_initial=true and since_event_ordering=0")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("required_state contains both state events")
            {
                REQUIRE(resp.required_state.refs().size() == 2U);
                REQUIRE(resp.initial == true);
            }
        }
    }
}

SCENARIO("Sliding sync room builder omits required_state that has not changed since the pos",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with a name state event at ordering=5 and since_event_ordering=10")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$name", "!room:example.org", R"({"type":"m.room.name","content":{"name":"Old Name"}})",
                     5U);
        append_state(store, "!room:example.org", "m.room.name", "", "$name");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.name", ""}
        };

        WHEN("build_room_response is called with is_initial=false and since_event_ordering=10")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 10U, false, store);

            THEN("required_state is empty because the state predates the pos")
            {
                REQUIRE(resp.required_state.empty());
                REQUIRE(resp.initial == false);
            }
        }
    }
}

SCENARIO("Sliding sync room builder includes only state events that changed after the pos",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with a name event at ordering=5 (old) and a topic event at ordering=15 (new)")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$name", "!room:example.org", R"({"type":"m.room.name","content":{"name":"Old Name"}})",
                     5U);
        append_state(store, "!room:example.org", "m.room.name", "", "$name");

        append_event(store, "$topic", "!room:example.org", R"({"type":"m.room.topic","content":{"topic":"New Topic"}})",
                     15U);
        append_state(store, "!room:example.org", "m.room.topic", "", "$topic");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.name",  ""},
            {"m.room.topic", ""}
        };

        WHEN("build_room_response is called with is_initial=false and since_event_ordering=10")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 10U, false, store);

            THEN("required_state contains only the topic event (ordering > pos) not the name event")
            {
                REQUIRE(resp.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, resp).front().find("m.room.topic") != std::string::npos);
            }
        }
    }
}

SCENARIO("Sliding sync room builder produces no updates when nothing changed since the pos",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with all events and state at ordering <= 10 and since_event_ordering=10")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$create", "!room:example.org", R"({"type":"m.room.create","content":{}})", 3U);
        append_state(store, "!room:example.org", "m.room.create", "", "$create");

        append_event(store, "$name", "!room:example.org", R"({"type":"m.room.name","content":{"name":"Unchanged"}})",
                     5U);
        append_state(store, "!room:example.org", "m.room.name", "", "$name");

        store.memberships = {
            {"!room:example.org", "@alice:example.org", "join", 3U}
        };

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"*", "*"}
        };
        sub.timeline_limit = 50U;

        WHEN("build_room_response is called with is_initial=false and since_event_ordering=10")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 10U, false, store);

            THEN("the response has no updates: empty required_state, empty timeline, zero counts")
            {
                REQUIRE(resp.required_state.empty());
                REQUIRE(resp.timeline_json.empty());
                REQUIRE(resp.notification_count.value_or(0U) == 0U);
                REQUIRE(resp.highlight_count.value_or(0U) == 0U);
            }
        }
    }
}

SCENARIO("Sliding sync room builder populates timeline_json for new events after the pos",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with one message event at ordering=15 and since_event_ordering=10")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$msg", "!room:example.org", R"({"type":"m.room.message","content":{"body":"hello"}})",
                     15U);

        // The fixture writes events straight into the store, so record the state group the
        // room service would have: alice is joined, and the history-visibility filter
        // (CSAZ-3) hides an event that has no state.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.timeline_limit = 20U;

        WHEN("build_room_response is called with is_initial=false and since_event_ordering=10")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 10U, false, store);

            THEN("timeline_json contains the new event")
            {
                REQUIRE(resp.timeline_json.size() == 1U);
                REQUIRE(resp.timeline_json.front().find("m.room.message") != std::string::npos);
            }
        }
    }
}

SCENARIO("Sliding sync room builder wildcard required_state includes all matching changed state",
         "[sync][sliding-sync][room-builder]")
{
    GIVEN("a room with create (ordering=3) and name (ordering=15) — name changed after pos=10")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$create", "!room:example.org", R"({"type":"m.room.create","content":{}})", 3U);
        append_state(store, "!room:example.org", "m.room.create", "", "$create");

        append_event(store, "$name", "!room:example.org", R"({"type":"m.room.name","content":{"name":"New Name"}})",
                     15U);
        append_state(store, "!room:example.org", "m.room.name", "", "$name");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"*", "*"}
        };

        WHEN("build_room_response is called with is_initial=false and since_event_ordering=10")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 10U, false, store);

            THEN("only the name event (ordering=15 > pos=10) appears in required_state")
            {
                REQUIRE(resp.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, resp).front().find("m.room.name") != std::string::npos);
            }
        }
    }
}

// ── required_state sentinels: "$ME" and "$LAZY" (matrix-rust-sdk / Element X) ──
//
// matrix-rust-sdk's RoomListService always requests
// required_state=[..., ["m.room.member","$LAZY"], ["m.room.member","$ME"], ...]
// (crates/matrix-sdk-ui/src/room_list_service/mod.rs, DEFAULT_REQUIRED_STATE).
// Before this, matches_required_state_pair did plain string equality, so
// neither sentinel ever matched a real state_key (always a user ID) —
// Element X never received any m.room.member events from sliding sync.

SCENARIO("Sliding sync room builder resolves required_state \"$ME\" to the requesting user's own member event",
         "[sync][sliding-sync][room-builder][lazy-loading]")
{
    GIVEN("a room where alice (the requester) and bob have both joined")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$alice-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@alice:example.org",)"
                     R"("state_key":"@alice:example.org","content":{"membership":"join"}})",
                     1U);
        append_state(store, "!room:example.org", "m.room.member", "@alice:example.org", "$alice-join");

        append_event(store, "$bob-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@bob:example.org",)"
                     R"("state_key":"@bob:example.org","content":{"membership":"join"}})",
                     2U);
        append_state(store, "!room:example.org", "m.room.member", "@bob:example.org", "$bob-join");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$ME"}
        };

        WHEN("alice's initial sliding sync is built")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("required_state contains only alice's own member event")
            {
                REQUIRE(resp.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, resp).front().find("@alice:example.org") != std::string::npos);
            }
        }
    }
}

SCENARIO("Sliding sync room builder scopes required_state \"$LAZY\" to timeline senders on initial sync",
         "[sync][sliding-sync][room-builder][lazy-loading]")
{
    GIVEN("alice, bob, and carol have joined a room, but only bob has sent a timeline message")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$alice-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@alice:example.org",)"
                     R"("state_key":"@alice:example.org","content":{"membership":"join"}})",
                     1U);
        append_state(store, "!room:example.org", "m.room.member", "@alice:example.org", "$alice-join");

        append_event(store, "$bob-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@bob:example.org",)"
                     R"("state_key":"@bob:example.org","content":{"membership":"join"}})",
                     2U);
        append_state(store, "!room:example.org", "m.room.member", "@bob:example.org", "$bob-join");

        append_event(store, "$carol-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@carol:example.org",)"
                     R"("state_key":"@carol:example.org","content":{"membership":"join"}})",
                     3U);
        append_state(store, "!room:example.org", "m.room.member", "@carol:example.org", "$carol-join");

        append_event(store, "$bob-msg", "!room:example.org",
                     R"({"type":"m.room.message","sender":"@bob:example.org","content":{"body":"hi"}})", 10U);

        // The fixture writes events straight into the store, so record the state group the
        // room service would have: alice is joined, and the history-visibility filter
        // (CSAZ-3) hides an event that has no state.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$LAZY"}
        };
        // Element X's real default (DEFAULT_LIST_TIMELINE_LIMIT = 1). A
        // generous limit would let the join events above (which are
        // themselves timeline events) survive truncation and legitimately
        // make alice/carol lazy-relevant too, since anyone whose own
        // membership event is part of the *delivered* timeline is relevant —
        // this test is specifically about the truncated-timeline case, where
        // only the most recent event (bob's message) is delivered.
        sub.timeline_limit = 1U;

        WHEN("alice's initial sliding sync is built")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("required_state contains only bob's member event — not alice's or carol's")
            {
                REQUIRE(resp.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, resp).front().find("@bob:example.org") != std::string::npos);
            }

            THEN("lazy_members_included records bob as newly delivered")
            {
                REQUIRE(resp.lazy_members_included == std::unordered_set<std::string>{"@bob:example.org"});
            }
        }
    }
}

SCENARIO("Sliding sync room builder's \"$LAZY\" bypasses the delta floor for a member new to the connection",
         "[sync][sliding-sync][room-builder][lazy-loading]")
{
    // dave's own membership event (ordering=2) predates the incremental floor
    // (ordering=40): a plain required_state match would skip it as
    // "unchanged since pos". But dave has never been lazily delivered on this
    // connection and just sent his first message in view (ordering=50), so
    // his membership must be delivered now regardless of the floor.
    GIVEN("dave joined long ago and just sent his first message after the connection's since-floor")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$dave-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@dave:example.org",)"
                     R"("state_key":"@dave:example.org","content":{"membership":"join"}})",
                     2U);
        append_state(store, "!room:example.org", "m.room.member", "@dave:example.org", "$dave-join");

        append_event(store, "$dave-msg", "!room:example.org",
                     R"({"type":"m.room.message","sender":"@dave:example.org","content":{"body":"hello"}})", 50U);

        // The fixture writes events straight into the store, so record the state group the
        // room service would have: alice is joined, and the history-visibility filter
        // (CSAZ-3) hides an event that has no state.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$LAZY"}
        };
        sub.timeline_limit = 20U; // timeline has 1 event — not limited/truncated

        WHEN("dave has never been lazily delivered on this connection")
        {
            auto const already_sent = std::unordered_set<std::string>{};
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 40U, false, store, already_sent);

            THEN("dave's old member event is still included, bypassing the since-floor")
            {
                REQUIRE(resp.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, resp).front().find("@dave:example.org") != std::string::npos);
                REQUIRE(resp.lazy_members_included == std::unordered_set<std::string>{"@dave:example.org"});
            }
        }

        WHEN("dave was already lazily delivered on a prior response on this connection")
        {
            auto const already_sent = std::unordered_set<std::string>{"@dave:example.org"};
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 40U, false, store, already_sent);

            THEN("dave's unchanged member event is not re-sent")
            {
                REQUIRE(resp.required_state.empty());
                REQUIRE(resp.lazy_members_included.empty());
            }
        }
    }
}

SCENARIO("Sliding sync room builder resolves \"$LAZY\" and \"$ME\" together, matching Element X's real request",
         "[sync][sliding-sync][room-builder][lazy-loading][elementx]")
{
    // matrix-rust-sdk's DEFAULT_REQUIRED_STATE requests both sentinels in the
    // same required_state array; they must not interfere with each other.
    GIVEN("alice (the requester) and bob have joined, and bob has sent a timeline message")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        append_event(store, "$alice-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@alice:example.org",)"
                     R"("state_key":"@alice:example.org","content":{"membership":"join"}})",
                     1U);
        append_state(store, "!room:example.org", "m.room.member", "@alice:example.org", "$alice-join");

        append_event(store, "$bob-join", "!room:example.org",
                     R"({"type":"m.room.member","sender":"@bob:example.org",)"
                     R"("state_key":"@bob:example.org","content":{"membership":"join"}})",
                     2U);
        append_state(store, "!room:example.org", "m.room.member", "@bob:example.org", "$bob-join");

        append_event(store, "$bob-msg", "!room:example.org",
                     R"({"type":"m.room.message","sender":"@bob:example.org","content":{"body":"hi"}})", 10U);

        // The fixture writes events straight into the store, so record the state group the
        // room service would have: alice is joined, and the history-visibility filter
        // (CSAZ-3) hides an event that has no state.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$LAZY"},
            {"m.room.member", "$ME"  }
        };
        sub.timeline_limit = 20U;

        WHEN("alice's initial sliding sync is built")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("required_state contains both alice's own member event and bob's lazily-loaded one")
            {
                REQUIRE(resp.required_state.refs().size() == 2U);
                auto const texts = required_state_texts(store, resp);
                auto const has_alice = std::ranges::any_of(texts, [](std::string const& json) {
                    return json.find("@alice:example.org") != std::string::npos;
                });
                auto const has_bob = std::ranges::any_of(texts, [](std::string const& json) {
                    return json.find("@bob:example.org") != std::string::npos;
                });
                REQUIRE(has_alice);
                REQUIRE(has_bob);
            }
        }
    }
}

// ── notification / highlight counts vs read receipts (#417) ──────────────────

SCENARIO("Sliding sync notification counts are baselined on the user's read receipt, not the sync position",
         "[sync][sliding-sync][room-builder][receipts]")
{
    GIVEN("a room with three messages from bob and alice's read receipt on the second")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        auto const message_json = R"({"type":"m.room.message","sender":"@bob:example.org",)"
                                  R"("content":{"body":"hi"}})";
        append_alice_join(store, 5U);
        store.events.push_back({"$m1", "!room:example.org", "@bob:example.org", message_json, 1U, 10U, {}, {}, {}});
        store.events.push_back({"$m2", "!room:example.org", "@bob:example.org", message_json, 1U, 20U, {}, {}, {}});
        store.events.push_back({"$m3", "!room:example.org", "@bob:example.org", message_json, 1U, 30U, {}, {}, {}});

        // Fixture: alice may read the room (CSAZ-3), so its events are hers to count.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto receipt = merovingian::database::PersistentReceipt{};
        receipt.room_id = "!room:example.org";
        receipt.receipt_type = "m.read";
        receipt.user_id = "@alice:example.org";
        receipt.event_id = "$m2";
        receipt.stream_id = 1U;
        store.receipts.push_back(receipt);

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.timeline_limit = 20U;

        WHEN("alice's initial sync response is built (since ordering 0)")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("only the message after the read receipt counts as unread")
            {
                // Regression for #417: the count previously used the sync
                // position, so an initial sync reported every message ever
                // sent in the room as unread.
                REQUIRE(resp.notification_count.value_or(99U) == 1U);
            }
        }

        WHEN("the read-receipt baseline is computed directly")
        {
            auto const ordering =
                merovingian::sync::read_receipt_markers(runtime, store, "!room:example.org", "@alice:example.org")
                    .unthreaded;

            THEN("it is the stream ordering of the receipted event")
            {
                REQUIRE(ordering == 20U);
            }

            THEN("a user with no receipt has a zero baseline")
            {
                REQUIRE(
                    merovingian::sync::read_receipt_markers(runtime, store, "!room:example.org", "@carol:example.org")
                        .unthreaded == 0U);
            }
        }
    }
}

SCENARIO("Sliding sync notification counts exclude the user's own messages",
         "[sync][sliding-sync][room-builder][receipts]")
{
    GIVEN("a room where alice has sent the only message and has no read receipt")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};
        append_alice_join(store, 5U);

        store.events.push_back({"$own",
                                "!room:example.org",
                                "@alice:example.org",
                                R"({"type":"m.room.message","sender":"@alice:example.org",)"
                                R"("content":{"body":"mine"}})",
                                1U,
                                10U,
                                {},
                                {},
                                {}});

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.timeline_limit = 20U;

        WHEN("alice's response is built")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("her own message is not reported as an unread notification")
            {
                REQUIRE(resp.notification_count.value_or(99U) == 0U);
            }
        }
    }
}

SCENARIO("count_notifications counts m.room.message and m.room.encrypted after read_ordering, excluding earlier "
         "events, other event types, and the user's own events",
         "[sync][sliding-sync][room-builder][receipts]")
{
    GIVEN("a room with messages before and after a read baseline, from both bob and alice, plus a state event")
    {
        auto store = merovingian::database::PersistentStore{};

        auto const bob_message = R"({"type":"m.room.message","sender":"@bob:example.org",)"
                                 R"("content":{"body":"before"}})";
        auto const bob_encrypted = R"({"type":"m.room.encrypted","sender":"@bob:example.org",)"
                                   R"("content":{"algorithm":"m.megolm.v1.aes-sha2"}})";
        auto const bob_name_change = R"({"type":"m.room.name","sender":"@bob:example.org",)"
                                     R"("content":{"name":"New name"}})";
        auto const alice_message = R"({"type":"m.room.message","sender":"@alice:example.org",)"
                                   R"("content":{"body":"mine"}})";

        append_alice_join(store, 5U);
        store.events.push_back({"$before", "!room:example.org", "@bob:example.org", bob_message, 1U, 10U, {}, {}, {}});
        store.events.push_back(
            {"$after_message", "!room:example.org", "@bob:example.org", bob_message, 1U, 30U, {}, {}, {}});
        store.events.push_back(
            {"$after_encrypted", "!room:example.org", "@bob:example.org", bob_encrypted, 1U, 40U, {}, {}, {}});
        store.events.push_back(
            {"$after_state", "!room:example.org", "@bob:example.org", bob_name_change, 1U, 50U, {}, {}, {}});
        store.events.push_back(
            {"$after_own", "!room:example.org", "@alice:example.org", alice_message, 1U, 60U, {}, {}, {}});

        // Fixture: alice may read the room (CSAZ-3), so its events are hers to count.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        WHEN("count_notifications is called for alice with read_ordering 20")
        {
            auto rules = merovingian::homeserver::PushRuleUnreadClassifier{store, "@alice:example.org", 200U};
            auto const count = merovingian::sync::count_notifications(store, "!room:example.org", "@alice:example.org",
                                                                      merovingian::sync::ReadMarkers{20U, {}}, rules);

            THEN("only the after-baseline message and encrypted event from bob count")
            {
                // $before is at/before the baseline, no default push rule notifies
                // for $after_state, and $after_own is alice's own event.
                REQUIRE(count == 2U);
            }
        }
    }
}

SCENARIO("count_highlights counts only after-baseline events mentioning the user, excluding the user's own events",
         "[sync][sliding-sync][room-builder][receipts]")
{
    GIVEN("a room with mentions before and after a read baseline, a non-mention, and a self-mention")
    {
        auto store = merovingian::database::PersistentStore{};

        auto const mentions_alice =
            R"({"type":"m.room.message","sender":"@bob:example.org",)"
            R"("content":{"body":"hi alice","m.mentions":{"user_ids":["@alice:example.org"]}}})";
        auto const mentions_carol =
            R"({"type":"m.room.message","sender":"@bob:example.org",)"
            R"("content":{"body":"hi carol","m.mentions":{"user_ids":["@carol:example.org"]}}})";
        auto const no_mention = R"({"type":"m.room.message","sender":"@bob:example.org",)"
                                R"("content":{"body":"no mentions here"}})";
        auto const alice_self_mention =
            R"({"type":"m.room.message","sender":"@alice:example.org",)"
            R"("content":{"body":"noting myself","m.mentions":{"user_ids":["@alice:example.org"]}}})";

        append_alice_join(store, 5U);
        store.events.push_back(
            {"$before_mention", "!room:example.org", "@bob:example.org", mentions_alice, 1U, 10U, {}, {}, {}});
        store.events.push_back(
            {"$after_mention", "!room:example.org", "@bob:example.org", mentions_alice, 1U, 30U, {}, {}, {}});
        store.events.push_back(
            {"$after_other_mention", "!room:example.org", "@bob:example.org", mentions_carol, 1U, 40U, {}, {}, {}});
        store.events.push_back(
            {"$after_no_mention", "!room:example.org", "@bob:example.org", no_mention, 1U, 50U, {}, {}, {}});
        store.events.push_back(
            {"$after_own_mention", "!room:example.org", "@alice:example.org", alice_self_mention, 1U, 60U, {}, {}, {}});

        // Fixture: alice may read the room (CSAZ-3), so its events are hers to count.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        WHEN("count_highlights is called for alice with read_ordering 20")
        {
            auto rules = merovingian::homeserver::PushRuleUnreadClassifier{store, "@alice:example.org", 200U};
            auto const count = merovingian::sync::count_highlights(store, "!room:example.org", "@alice:example.org",
                                                                   merovingian::sync::ReadMarkers{20U, {}}, rules);

            THEN("only the after-baseline event mentioning alice by another sender counts")
            {
                // $before_mention is at/before the baseline, $after_other_mention
                // mentions someone else, $after_no_mention has no m.mentions, and
                // $after_own_mention is alice's own event.
                REQUIRE(count == 1U);
            }
        }
    }
}

SCENARIO("count_unread_by_thread counts what the classifier decides, after its starting position only",
         "[sync][sliding-sync][room-builder][receipts][r15]")
{
    GIVEN("messages from bob at 10, 20 and 30, the last two loud, and a name change at 40")
    {
        auto store = merovingian::database::PersistentStore{};
        auto const quiet = R"({"type":"m.room.message","sender":"@bob:example.org","content":{"body":"quiet"}})";
        auto const loud = R"({"type":"m.room.message","sender":"@bob:example.org","content":{"body":"loud"}})";
        auto const name = R"({"type":"m.room.name","sender":"@bob:example.org","content":{"name":"x"}})";
        store.events.push_back({"$q", "!room:example.org", "@bob:example.org", quiet, 1U, 10U, {}, {}, {}});
        store.events.push_back({"$l1", "!room:example.org", "@bob:example.org", loud, 1U, 20U, {}, {}, {}});
        store.events.push_back({"$l2", "!room:example.org", "@bob:example.org", loud, 1U, 30U, {}, {}, {}});
        store.events.push_back({"$n", "!room:example.org", "@bob:example.org", name, 1U, 40U, {}, {}, {}});

        WHEN("the classifier counts from position 15")
        {
            auto classifier = StubClassifier{15U};
            auto const counts = merovingian::sync::count_unread_by_thread(
                store, "!room:example.org", "@alice:example.org", merovingian::sync::ReadMarkers{0U, {}}, classifier);

            THEN("the two later messages notify and both highlight; the earlier one and the name change do not")
            {
                REQUIRE(counts.total().notification_count == 2U);
                REQUIRE(counts.total().highlight_count == 2U);
            }
        }

        WHEN("the classifier counts nothing (the user is not joined)")
        {
            auto classifier = StubClassifier{std::nullopt};
            auto const counts = merovingian::sync::count_unread_by_thread(
                store, "!room:example.org", "@alice:example.org", merovingian::sync::ReadMarkers{0U, {}}, classifier);

            THEN("nothing is unread")
            {
                REQUIRE(counts.total().notification_count == 0U);
                REQUIRE(counts.threads.empty());
            }
        }
    }
}

// ── duplicate event_id keys in client-facing JSON (#457) ─────────────────────

SCENARIO("Sliding sync timeline events never carry a duplicate event_id key",
         "[sync][sliding-sync][room-builder][canonical-json]")
{
    GIVEN("a stored event whose JSON already contains an event_id field (v1-v3 room format)")
    {
        auto runtime = merovingian::homeserver::HomeserverRuntime{};
        auto store = merovingian::database::PersistentStore{};

        store.events.push_back({"$legacy",
                                "!room:example.org",
                                "@bob:example.org",
                                R"({"event_id":"$legacy","type":"m.room.message",)"
                                R"("content":{"body":"old format"}})",
                                1U,
                                10U,
                                {},
                                {},
                                {}});

        // The fixture writes events straight into the store, so record the state group the
        // room service would have: alice is joined, and the history-visibility filter
        // (CSAZ-3) hides an event that has no state.
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.timeline_limit = 20U;

        WHEN("the room response is built")
        {
            auto const resp = merovingian::sync::build_room_response(runtime, "!room:example.org", "@alice:example.org",
                                                                     sub, 0U, true, store);

            THEN("the timeline event contains exactly one event_id key")
            {
                REQUIRE(resp.timeline_json.size() == 1U);
                auto const& json = resp.timeline_json.front();
                auto count = std::size_t{0U};
                auto pos = json.find("\"event_id\"");
                while (pos != std::string::npos)
                {
                    ++count;
                    pos = json.find("\"event_id\"", pos + 1U);
                }
                REQUIRE(count == 1U);
                REQUIRE(json.find("$legacy") != std::string::npos);
            }
        }
    }
}

// ── MSC4186 list + room_subscription required_state combination ─────────────
// Per MSC4186, when a room matches both a list and a room_subscription the
// room configs combine: required_state is the superset, timeline_limit is the
// maximum, and include_heroes is OR'd.

SCENARIO("MSC4186 combines list and room_subscription required_state into a superset",
         "[sync][sliding-sync][room-config-combine]")
{
    GIVEN("a list and a room_subscription for the same room with disjoint required_state")
    {
        auto list = merovingian::sync::SlidingSyncList{};
        list.required_state = {
            {"m.room.power_levels", ""}
        };
        list.timeline_limit = 1U;
        list.include_heroes = false;

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$ME"}
        };
        sub.timeline_limit = 5U;
        sub.include_heroes = true;

        WHEN("the two room configs are combined per MSC4186")
        {
            auto const combined = merovingian::sync::combine_room_configs(list, sub);

            THEN("required_state is the union of both sets")
            {
                auto const contains = [&](std::string_view t, std::string_view k) {
                    return std::ranges::any_of(combined.required_state, [&](auto const& p) {
                        return p.first == t && p.second == k;
                    });
                };
                REQUIRE(contains("m.room.power_levels", ""));
                REQUIRE(contains("m.room.member", "$ME"));
                REQUIRE(combined.required_state.size() == 2U);
            }
            THEN("timeline_limit is the maximum of the two")
            {
                REQUIRE(combined.timeline_limit == 5U);
            }
            THEN("include_heroes is OR'd")
            {
                REQUIRE(combined.include_heroes == true);
            }
        }
    }
}

SCENARIO("MSC4186 combine prunes required_state pairs subsumed by a wildcard",
         "[sync][sliding-sync][room-config-combine][wildcard]")
{
    GIVEN("a list requesting all members and a subscription requesting $ME")
    {
        auto list = merovingian::sync::SlidingSyncList{};
        list.required_state = {
            {"m.room.member", "*"}
        };
        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$ME"}
        };

        WHEN("combined")
        {
            auto const combined = merovingian::sync::combine_room_configs(list, sub);

            THEN("the wildcard subsumes the specific member pair")
            {
                REQUIRE(combined.required_state.size() == 1U);
                REQUIRE(combined.required_state.front().first == "m.room.member");
                REQUIRE(combined.required_state.front().second == "*");
            }
        }
    }
}

SCENARIO("MSC4186 combine deduplicates exact duplicate required_state pairs",
         "[sync][sliding-sync][room-config-combine][dedup]")
{
    GIVEN("both list and subscription request the same required_state pair")
    {
        auto list = merovingian::sync::SlidingSyncList{};
        list.required_state = {
            {"m.room.create", ""}
        };
        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.create", ""}
        };

        WHEN("combined")
        {
            auto const combined = merovingian::sync::combine_room_configs(list, sub);

            THEN("the duplicate is collapsed to one pair")
            {
                REQUIRE(combined.required_state.size() == 1U);
            }
        }
    }
}

// ── MSC4186 multi-list combination ─────────────────────────────────────────
// Per MSC4186, when a room matches MULTIPLE list windows (and optionally a
// room_subscription) ALL matching list windows combine — not just the first.
// The combination is a left-fold over combine_room_configs, which is
// associative and commutative (union with dedup + wildcard pruning, std::max
// timeline_limit, OR'd include_heroes), so the fold order does not matter.

SCENARIO("MSC4186 multi-list fold combines ALL matching list windows with a room_subscription",
         "[sync][sliding-sync][room-config-combine][multi-list]")
{
    GIVEN("two lists and a room_subscription for the same room with disjoint required_state")
    {
        auto list_a = merovingian::sync::SlidingSyncList{};
        list_a.required_state = {
            {"m.room.power_levels", ""}
        };
        list_a.timeline_limit = 1U;
        list_a.include_heroes = false;

        auto list_b = merovingian::sync::SlidingSyncList{};
        list_b.required_state = {
            {"m.room.topic", ""}
        };
        list_b.timeline_limit = 3U;
        list_b.include_heroes = true;

        auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
        sub.required_state = {
            {"m.room.member", "$ME"}
        };
        sub.timeline_limit = 5U;
        sub.include_heroes = false;

        WHEN("the room configs are folded across both lists and the subscription")
        {
            // The runtime folds list windows over the subscription left-to-right.
            auto const folded =
                merovingian::sync::combine_room_configs(list_b, merovingian::sync::combine_room_configs(list_a, sub));

            THEN("required_state is the union of all three sets")
            {
                auto const contains = [&](std::string_view t, std::string_view k) {
                    return std::ranges::any_of(folded.required_state, [&](auto const& p) {
                        return p.first == t && p.second == k;
                    });
                };
                REQUIRE(contains("m.room.power_levels", ""));
                REQUIRE(contains("m.room.topic", ""));
                REQUIRE(contains("m.room.member", "$ME"));
                REQUIRE(folded.required_state.size() == 3U);
            }
            THEN("timeline_limit is the maximum across all three")
            {
                REQUIRE(folded.timeline_limit == 5U);
            }
            THEN("include_heroes is OR'd across all three")
            {
                REQUIRE(folded.include_heroes == true);
            }
        }
    }
}

SCENARIO("MSC4186 multi-list fold with no room_subscription degenerates to the union of list windows",
         "[sync][sliding-sync][room-config-combine][multi-list]")
{
    GIVEN("two lists for the same room with disjoint required_state and no subscription")
    {
        auto list_a = merovingian::sync::SlidingSyncList{};
        list_a.required_state = {
            {"m.room.power_levels", ""}
        };
        list_a.timeline_limit = 1U;

        auto list_b = merovingian::sync::SlidingSyncList{};
        list_b.required_state = {
            {"m.room.topic", ""}
        };
        list_b.timeline_limit = 4U;

        WHEN("the room configs are folded across both lists with a neutral subscription")
        {
            // The runtime uses a neutral fold start (timeline_limit=0) for rooms
            // with no explicit subscription so the list's own timeline_limit wins.
            auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
            sub.timeline_limit = 0U;
            auto const folded =
                merovingian::sync::combine_room_configs(list_b, merovingian::sync::combine_room_configs(list_a, sub));

            THEN("required_state is the union of both lists")
            {
                REQUIRE(folded.required_state.size() == 2U);
            }
            THEN("timeline_limit is the maximum of the two lists")
            {
                REQUIRE(folded.timeline_limit == 4U);
            }
        }
    }
}

SCENARIO("MSC4186 multi-list fold is associative across three list windows",
         "[sync][sliding-sync][room-config-combine][multi-list]")
{
    GIVEN("three lists with disjoint required_state")
    {
        auto make_list = [](std::string t, std::uint64_t lim) {
            auto l = merovingian::sync::SlidingSyncList{};
            l.required_state = {
                {std::move(t), ""}
            };
            l.timeline_limit = lim;
            return l;
        };
        auto const list_a = make_list("m.room.create", 1U);
        auto const list_b = make_list("m.room.power_levels", 2U);
        auto const list_c = make_list("m.room.topic", 3U);

        WHEN("folded in two different groupings")
        {
            // Neutral fold start (timeline_limit=0) — models a list-only room.
            auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
            sub.timeline_limit = 0U;
            // (c ∘ (b ∘ (a ∘ sub)))
            auto const left_folded = merovingian::sync::combine_room_configs(
                list_c,
                merovingian::sync::combine_room_configs(list_b, merovingian::sync::combine_room_configs(list_a, sub)));
            // (b ∘ (c ∘ (a ∘ sub))) — different order
            auto const reordered = merovingian::sync::combine_room_configs(
                list_b,
                merovingian::sync::combine_room_configs(list_c, merovingian::sync::combine_room_configs(list_a, sub)));

            THEN("both foldings yield the same union and the same timeline_limit")
            {
                REQUIRE(left_folded.required_state.size() == 3U);
                REQUIRE(reordered.required_state.size() == 3U);
                REQUIRE(left_folded.timeline_limit == 3U);
                REQUIRE(reordered.timeline_limit == 3U);
                auto const same_set = [&](auto const& first, auto const& second) {
                    return std::ranges::all_of(first, [&](auto const& p) {
                        return std::ranges::any_of(second, [&](auto const& q) {
                            return q.first == p.first && q.second == p.second;
                        });
                    });
                };
                REQUIRE(same_set(left_folded.required_state, reordered.required_state));
            }
        }
    }
}

SCENARIO("Rejected and soft-failed events never count as unread", "[sync][receipts][r15]")
{
    GIVEN("one accepted, one rejected and one soft-failed message")
    {
        auto store = merovingian::database::PersistentStore{};
        append_bob_messages(store, 3U, 10U);
        store.events.modify(store.events.begin() + 1, [](merovingian::database::PersistentEvent& event) {
            event.status = "rejected";
        });
        store.events.modify(store.events.begin() + 2, [](merovingian::database::PersistentEvent& event) {
            event.status = "soft_failed";
        });
        auto classifier = StubClassifier{0U};

        WHEN("alice's unread count is computed")
        {
            auto const counts = merovingian::sync::count_unread_by_thread(
                store, "!room:example.org", "@alice:example.org", merovingian::sync::ReadMarkers{0U, {}}, classifier);

            THEN("only the accepted message counts, and the others are not even classified")
            {
                REQUIRE(counts.total().notification_count == 1U);
                REQUIRE(classifier.calls() == 1U);
            }
        }
    }
}

SCENARIO("A rejected leave does not end the user's join for unread counting", "[sync][receipts][r15]")
{
    GIVEN("alice joined at 5 and a rejected leave of hers at 8")
    {
        auto store = merovingian::database::PersistentStore{};
        append_alice_join(store, 5U);
        store.events.push_back({"$alice_leave",
                                "!room:example.org",
                                "@alice:example.org",
                                R"({"type":"m.room.member","sender":"@alice:example.org",)"
                                R"("state_key":"@alice:example.org","content":{"membership":"leave"}})",
                                1U,
                                8U,
                                {},
                                {},
                                {}});
        store.events.modify(store.events.find("$alice_leave"), [](merovingian::database::PersistentEvent& event) {
            event.status = "rejected";
        });

        WHEN("the start of her current join is found")
        {
            auto const start =
                merovingian::homeserver::current_join_start(store, "!room:example.org", "@alice:example.org");

            THEN("it is still her join")
            {
                REQUIRE(start.has_value());
                REQUIRE(*start == 5U);
            }
        }
    }
}

SCENARIO("A late event the user may not see is not counted as unread", "[sync][receipts][r15][history-visibility]")
{
    GIVEN("alice joined, one visible message, and a later-stored event from before her join in a joined-only room")
    {
        auto store = merovingian::database::PersistentStore{};
        append_alice_join(store, 5U);
        append_bob_messages(store, 1U, 10U);
        merovingian::tests::record_joined_state_for_room(store, "!room:example.org", "@alice:example.org");

        // Backfilled history: stored after her join, but its state is the room's before she joined.
        store.events.push_back({"$hv",
                                "!fixture-state-holder:example.org",
                                "@bob:example.org",
                                R"({"type":"m.room.history_visibility","state_key":"",)"
                                R"("content":{"history_visibility":"joined"}})",
                                1U,
                                2U,
                                {},
                                {},
                                {}});
        append_bob_messages(store, 1U, 20U, "secret");
        auto const group = merovingian::database::create_or_reuse_state_group(
            store, "!room:example.org", "sg:fixture:before-alice", std::nullopt,
            {
                {std::string{}, "m.room.history_visibility", std::string{}, "$hv"}
        });
        REQUIRE(group.has_value());
        REQUIRE(merovingian::database::set_event_state_group(store, "$m20", *group));

        WHEN("alice's unread count is computed by her push rules")
        {
            auto rules = merovingian::homeserver::PushRuleUnreadClassifier{store, "@alice:example.org", 200U};
            auto const count = merovingian::sync::count_notifications(store, "!room:example.org", "@alice:example.org",
                                                                      merovingian::sync::ReadMarkers{0U, {}}, rules);

            THEN("only the message she may see counts")
            {
                // Fixture: the timeline withholds $m20 from alice (history visibility "joined").
                REQUIRE(merovingian::sync::HistoryVisibility{store, "@alice:example.org"}.can_see(
                            store.events.back()) == false);
                REQUIRE(count == 1U);
            }
        }
    }
}

// Security audit M-08: the state of a room has no byte limit, so a reader that wants a few of its events takes their
// type and state key from the recorded state and leaves the JSON of the others alone.
SCENARIO("A departed room's state is read by its recorded types, and only the events the response uses are parsed",
         "[sync][sliding-sync][room-builder][departed][room-state-bound][security]")
{
    GIVEN("a room alice left, whose recorded state holds a name, a topic and an event of another type")
    {
        constexpr auto room = std::string_view{"!room:example.org"};
        constexpr auto alice = std::string_view{"@alice:example.org"};
        auto store = merovingian::database::PersistentStore{};
        append_event(store, "$name", room, R"({"type":"m.room.name","state_key":"","content":{"name":"Real"}})", 1U);
        append_event(store, "$topic", room, R"({"type":"m.room.topic","state_key":"","content":{"topic":"t"}})", 2U);
        // The JSON of a stored event never differs from its recorded key. Here it does, so that a reader that parses
        // the event to learn its type gives itself away.
        append_event(store, "$pad", room, R"({"type":"m.room.name","state_key":"","content":{"name":"Parsed"}})", 3U);
        append_event(store, "$leave", room,
                     R"({"type":"m.room.member","state_key":"@alice:example.org","content":{"membership":"leave"}})",
                     4U);
        auto const group = merovingian::database::create_or_reuse_state_group(
            store, room, "sg:left", std::nullopt,
            {
                {std::string{}, "m.room.name",   std::string{},      "$name" },
                {std::string{}, "m.room.topic",  std::string{},      "$topic"},
                {std::string{}, "m.room.member", std::string{alice}, "$leave"},
                {std::string{}, "x.pad",         "k",                "$pad"  },
        });
        REQUIRE(
            merovingian::database::set_event_state_group(store, "$leave", merovingian::tests::require_value(group)));
        append_state(store, room, "m.room.member", alice, "$leave");
        auto const access = merovingian::sync::RoomReadAccess{merovingian::sync::RoomReadKind::as_of, "$leave", 4U};
        auto visibility = merovingian::sync::HistoryVisibility{store, alice};

        WHEN("alice asks for the room's name event")
        {
            auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
            sub.required_state = {
                {"m.room.name", ""}
            };
            auto const response =
                merovingian::sync::build_departed_room_response(store, room, alice, sub, access, visibility, "DEVICE");

            THEN("the room's name and the one requested event are those of the m.room.name entry")
            {
                REQUIRE(response.name == std::optional<std::string>{"Real"});
                REQUIRE(response.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, response).front().contains("$name"));
            }
        }

        WHEN("alice asks for the entry of the other type")
        {
            auto sub = merovingian::sync::SlidingSyncRoomSubscription{};
            sub.required_state = {
                {"x.pad", "*"}
            };
            auto const response =
                merovingian::sync::build_departed_room_response(store, room, alice, sub, access, visibility, "DEVICE");

            THEN("that entry comes back, and the name does not change")
            {
                REQUIRE(response.name == std::optional<std::string>{"Real"});
                REQUIRE(response.required_state.refs().size() == 1U);
                REQUIRE(required_state_texts(store, response).front().contains("$pad"));
            }
        }
    }
}
