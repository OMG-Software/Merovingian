// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0917: a state group that rests on a list of state one peer gave is marked by its ID, and so is every group
// derived from it. Against an in-memory PersistentStore; test_peer_asserted_state_flow.cpp proves the same through
// /send, a restart and both databases.

#include "../support/RequireValue.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/database/PersistentStateGroupStateEntry.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/events/StateResolutionLimits.hpp"
#include "merovingian/homeserver/StateBeforeResult.hpp"
#include "merovingian/homeserver/StateBookkeeping.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian;

[[nodiscard]] auto room_id() -> std::string const&
{
    static auto const id = std::string{"!room:example.org"};
    return id;
}

[[nodiscard]] auto admin() -> std::string const&
{
    static auto const id = std::string{"@admin:example.org"};
    return id;
}

class Room final
{
public:
    Room()
    {
        add_event("$create", "m.room.create", "", R"({"creator":"@admin:example.org"})", {}, {});
        add_event("$admin", "m.room.member", admin(), R"({"membership":"join"})", {"$create"}, {"$create"});
        place("$create", {}, false);
        place("$admin", {}, false);
    }

    auto add_event(std::string const& id, std::string const& type, std::optional<std::string> const& state_key,
                   std::string const& content, std::vector<std::string> prev, std::vector<std::string> auth) -> void
    {
        auto listed = std::string{};
        for (auto const& auth_event : auth)
        {
            listed += (listed.empty() ? "\"" : ",\"") + auth_event + "\"";
        }
        auto event = database::PersistentEvent{};
        event.event_id = id;
        event.room_id = room_id();
        event.sender_user_id = admin();
        event.depth = ++m_depth;
        event.json = R"({"type":")" + type + "\"" +
                     (state_key.has_value() ? R"(,"state_key":")" + *state_key + "\"" : std::string{}) +
                     R"(,"sender":")" + admin() + R"(","origin_server_ts":)" + std::to_string(m_depth) +
                     R"(,"content":)" + content + R"(,"auth_events":[)" + listed + "]}";
        event.prev_event_ids = std::move(prev);
        event.auth_event_ids = std::move(auth);
        m_store.events.push_back(std::move(event));
        m_keys.push_back({id, type, state_key});
    }

    // Records the event on the state its prev_events give, or on `listed` as one peer listed it. Its group.
    auto place(std::string const& id, std::vector<database::PersistentStateGroupStateEntry> listed,
               bool asserted) -> std::string
    {
        auto const event = m_store.events.find(id);
        REQUIRE(event != m_store.events.end());
        auto before = homeserver::compute_state_before(m_store, room_id(), m_policy, event->prev_event_ids);
        if (asserted)
        {
            before = homeserver::StateBeforeResult{true, std::move(listed)};
            before.asserted = true;
        }
        REQUIRE(before.ok);
        auto const key = key_of(id);
        auto const after = homeserver::compute_state_after(before.state, id, key.type, key.state_key);
        auto const group =
            homeserver::record_event_state(m_store, room_id(), id, event->prev_event_ids, before, after, true);
        return merovingian::tests::require_value(group);
    }

    [[nodiscard]] auto state_after(std::string const& id) const -> std::vector<database::PersistentStateGroupStateEntry>
    {
        auto const group = database::find_event_state_group(m_store, id);
        auto const state = database::read_state_group_full_state(m_store, merovingian::tests::require_value(group));
        return merovingian::tests::require_value(state);
    }

    auto message(std::string const& id, std::vector<std::string> prev) -> void
    {
        add_event(id, "m.room.message", std::nullopt, R"({"body":"m"})", std::move(prev), {"$create", "$admin"});
    }

    auto topic(std::string const& id, std::vector<std::string> prev) -> void
    {
        add_event(id, "m.room.topic", "", R"({"topic":")" + id + "\"}", std::move(prev), {"$create", "$admin"});
    }

    [[nodiscard]] auto store() -> database::PersistentStore&
    {
        return m_store;
    }

    [[nodiscard]] auto policy() const -> rooms::RoomVersionPolicy const&
    {
        return m_policy;
    }

    struct Key final
    {
        std::string id{};
        std::string type{};
        std::optional<std::string> state_key{};
    };

    [[nodiscard]] auto key_of(std::string const& id) const -> Key
    {
        for (auto const& key : m_keys)
        {
            if (key.id == id)
            {
                return key;
            }
        }
        FAIL("unknown event " << id);
        return {};
    }

private:
    database::PersistentStore m_store{};
    rooms::RoomVersionPolicy const& m_policy{*rooms::find_room_version_policy("11")};
    std::vector<Key> m_keys{};
    std::uint64_t m_depth{0U};
};

} // namespace

SCENARIO("A listed state gets a marked group of its own even when an unmarked group holds the same state",
         "[pdu_ingestion][state_groups][peer_state]")
{
    GIVEN("messages placed on a list that names exactly the state this server holds")
    {
        auto room = Room{};
        auto const unmarked = database::find_event_state_group(room.store(), "$admin");
        auto const& unmarked_group = merovingian::tests::require_value(unmarked);
        room.message("$first", {"$admin"});
        room.message("$second", {"$admin"});
        auto const first = room.place("$first", room.state_after("$admin"), true);
        auto const groups_after_first = room.store().state_groups.size();
        auto const second = room.place("$second", room.state_after("$admin"), true);

        THEN("both share one marked copy and the original stays unmarked")
        {
            CHECK(first != unmarked_group);
            CHECK(homeserver::state_group_is_asserted(room.store(), first));
            CHECK(!homeserver::state_group_is_asserted(room.store(), unmarked_group));
            CHECK(second == first);
            CHECK(room.store().state_groups.size() == groups_after_first);
        }
    }
}

SCENARIO("The mark goes to every state derived from a marked one", "[pdu_ingestion][state_groups][peer_state]")
{
    GIVEN("a fork placed on a listed state and a fork this server computed")
    {
        auto room = Room{};
        room.topic("$listed", {"$admin"});
        std::ignore = room.place("$listed", room.state_after("$admin"), true);
        room.topic("$computed", {"$admin"});
        auto const computed = room.place("$computed", {}, false);
        CHECK(!homeserver::state_group_is_asserted(room.store(), computed));

        WHEN("a message, a state event and two merges follow")
        {
            room.message("$message", {"$listed"});
            auto const message = room.place("$message", {}, false);
            room.topic("$topic", {"$message"});
            auto const topic = room.place("$topic", {}, false);
            room.message("$merge", {"$topic", "$computed"});
            auto const merge = room.place("$merge", {}, false);
            room.message("$same_merge", {"$topic", "$computed"});
            auto const same_merge = room.place("$same_merge", {}, false);

            THEN("each is marked, the merge taken from the memo as well")
            {
                for (auto const& group : {message, topic, merge, same_merge})
                {
                    CHECK(homeserver::state_group_is_asserted(room.store(), group));
                }
                CHECK(
                    homeserver::compute_state_before(room.store(), room_id(), room.policy(), {"$same_merge"}).asserted);
                CHECK(
                    !homeserver::compute_state_before(room.store(), room_id(), room.policy(), {"$computed"}).asserted);
            }
        }

        WHEN("this server builds a new event on both forks")
        {
            auto const basis = homeserver::basis_for_new_event(room.store(), room_id(), room.policy(), {});

            THEN("what it builds on is marked")
            {
                REQUIRE(basis.ok);
                CHECK(basis.asserted);
            }
        }

        WHEN("a release that does not know the mark stored a delta of the marked group")
        {
            auto const marked = database::find_event_state_group(room.store(), "$listed");
            REQUIRE(marked.has_value());
            room.topic("$older_release", {"$listed"});
            auto const after = homeserver::compute_state_after(room.state_after("$listed"), "$older_release",
                                                               "m.room.topic", std::string{});
            auto const group =
                database::create_or_reuse_state_group(room.store(), room_id(), "sg:$older_release", marked, after);

            THEN("the group counts as marked")
            {
                CHECK(homeserver::state_group_is_asserted(room.store(), merovingian::tests::require_value(group)));
            }
        }
    }
}

SCENARIO("An event placed again on another state gets a group of its own", "[pdu_ingestion][state_groups][peer_state]")
{
    GIVEN("a topic placed on a thin list and a message that builds on it")
    {
        auto room = Room{};
        room.topic("$topic", {"$admin"});
        auto const listed = room.place("$topic", room.state_after("$create"), true);
        room.message("$message", {"$topic"});
        auto const message = room.place("$message", {}, false);

        WHEN("it is placed on the computed state")
        {
            auto const computed = room.place("$topic", {}, false);
            auto const once_more = room.place("$topic", {}, false);

            THEN("it has an unmarked group, the old one keeps its state, and placing it once more adds nothing")
            {
                CHECK(computed != listed);
                CHECK(!homeserver::state_group_is_asserted(room.store(), computed));
                CHECK(room.state_after("$topic").size() == 3U);
                CHECK(message == listed);
                CHECK(room.state_after("$message").size() == 2U);
                CHECK(once_more == computed);
            }
        }
    }
}

SCENARIO("A list that is used alone is held to the limit on the state of an event",
         "[pdu_ingestion][state_groups][peer_state][security]")
{
    GIVEN("an event whose prev_events are all unknown here, and a list of two state events")
    {
        auto room = Room{};
        auto const listed = room.state_after("$admin");
        REQUIRE(listed.size() == 2U);
        auto const before = [&](std::size_t most) {
            auto limits = events::StateResolutionLimits{};
            limits.max_events_per_state_group = most;
            return homeserver::compute_state_before_with_list(room.store(), room_id(), room.policy(), {"$unknown"},
                                                              listed, limits);
        };

        THEN("it is used within the limit and refused above it")
        {
            CHECK(before(2U).ok);
            CHECK(before(2U).state.size() == 2U);
            CHECK_FALSE(before(1U).ok);
            CHECK(before(1U).state.empty());
        }
    }
}

SCENARIO("What a list may know that is newer is put on the state held here", "[pdu_ingestion][peer_state][security]")
{
    GIVEN("power levels, memberships and join rules, all known here")
    {
        auto room = Room{};
        auto const alice = std::string{"@alice:example.org"};
        auto const add = [&room](std::string const& id, std::string const& type, std::string const& key,
                                 std::vector<std::string> auth) {
            room.add_event(id, type, key, "{}", {}, std::move(auth));
        };
        add("$levels", "m.room.power_levels", "", {"$create", "$admin"});
        add("$raised", "m.room.power_levels", "", {"$create", "$admin", "$levels"});
        add("$alice", "m.room.member", alice, {"$create", "$levels"});
        add("$renamed", "m.room.member", alice, {"$create", "$levels", "$alice"});
        add("$banned", "m.room.member", alice, {"$create", "$levels", "$admin", "$alice"});
        add("$public", "m.room.join_rules", "", {"$create", "$admin"});
        add("$invite", "m.room.join_rules", "", {"$create", "$admin"});
        add("$topic", "m.room.topic", "", {"$create", "$admin"});
        auto const join =
            canonicaljson::parse_lossless(R"({"type":"m.room.member","state_key":")" + alice + R"(","sender":")" +
                                          alice + R"(","content":{"membership":"join"}})");
        REQUIRE(join.error == canonicaljson::ParseError::none);
        // The state of these events, whose keys are all different.
        auto const state = [&](std::vector<std::string> const& ids) {
            auto entries = std::vector<database::PersistentStateGroupStateEntry>{};
            for (auto const& id : ids)
            {
                auto const& [_, type, key] = room.key_of(id);
                entries.push_back({{}, type, key.value_or(""), id});
            }
            return entries;
        };
        auto const together = [&](std::vector<std::string> const& listed, std::vector<std::string> const& held) {
            auto ids = std::vector<std::string>{};
            for (auto const& entry : homeserver::with_listed_auth_events(room.store(), room.policy(), join.value,
                                                                         state(listed), state(held)))
            {
                ids.push_back(entry.event_id);
            }
            return ids;
        };
        using Ids = std::vector<std::string>;

        THEN("a membership or power levels are put there unless the held ones descend from them")
        {
            CHECK(together({"$raised", "$banned"}, {"$levels", "$alice"}) == Ids{"$raised", "$banned"});
            CHECK(together({"$levels", "$alice"}, {"$raised", "$banned"}) == Ids{"$raised", "$banned"});
        }

        THEN("a ban is put in the place of a change of the same membership that does not descend from it")
        {
            CHECK(together({"$banned"}, {"$renamed"}) == Ids{"$banned"});
        }

        THEN("a join rule is put there whichever came first, since nothing in it tells")
        {
            CHECK(together({"$invite"}, {"$public"}) == Ids{"$invite"});
            CHECK(together({"$public"}, {"$invite"}) == Ids{"$public"});
        }

        THEN("what is not held is added, and what the list lacks or the event is not judged on stays as it is")
        {
            CHECK(together({"$levels"}, {}) == Ids{"$levels"});
            CHECK(together({}, {"$levels", "$banned", "$invite"}) == Ids{"$levels", "$banned", "$invite"});
            CHECK(together({"$topic"}, {"$levels"}) == Ids{"$levels"});
        }
    }

    GIVEN("a membership with an auth chain longer than is looked at")
    {
        auto room = Room{};
        room.add_event("$line0", "m.room.member", admin(), "{}", {}, {});
        for (auto index = 1; index <= 10'002; ++index)
        {
            room.add_event("$line" + std::to_string(index), "m.room.member", admin(), "{}", {},
                           {"$line" + std::to_string(index - 1)});
        }
        auto const message =
            canonicaljson::parse_lossless(R"({"type":"m.room.message","sender":")" + admin() + R"(","content":{}})");
        auto const held = [&](std::string const& id) {
            return std::vector<database::PersistentStateGroupStateEntry>{
                {{}, "m.room.member", admin(), id}
            };
        };
        auto const chosen = [&](std::string const& listed) {
            return homeserver::with_listed_auth_events(room.store(), room.policy(), message.value, held(listed),
                                                       held("$line10002"))
                .front()
                .event_id;
        };

        THEN("a listed one is taken for newer unless it is seen to be older")
        {
            CHECK(chosen("$line9000") == "$line10002");
            CHECK(chosen("$line0") == "$line0");
        }
    }
}

SCENARIO("A listed state is resolved with the states after the prev_events that this server knows",
         "[pdu_ingestion][state_groups][peer_state][rollback]")
{
    GIVEN("two topics, one after the other, and an event on the later one and on an event that is not here")
    {
        auto room = Room{};
        room.topic("$old", {"$admin"});
        std::ignore = room.place("$old", {}, false);
        room.topic("$new", {"$old"});
        std::ignore = room.place("$new", {}, false);
        // A list is what another server says the state was. One that is old or short must not undo what is known here.
        auto const prev = std::vector<std::string>{"$not_here", "$new"};
        auto const before_with = [&](std::vector<std::string> const& prev_event_ids,
                                     std::vector<database::PersistentStateGroupStateEntry> const& listed,
                                     events::StateResolutionLimits const& limits = {}) {
            return homeserver::compute_state_before_with_list(room.store(), room_id(), room.policy(), prev_event_ids,
                                                              listed, limits);
        };
        auto const event_ids = [](std::vector<database::PersistentStateGroupStateEntry> const& state) {
            auto ids = std::set<std::string>{};
            for (auto const& entry : state)
            {
                ids.insert(entry.event_id);
            }
            return ids;
        };
        auto const state_after_new = std::set<std::string>{"$create", "$admin", "$new"};

        WHEN("the list has the old topic")
        {
            auto const before = before_with(prev, room.state_after("$old"));

            THEN("the later topic stays, and the state is marked and not remembered as that of the known events")
            {
                REQUIRE(before.ok);
                CHECK(event_ids(before.state) == state_after_new);
                CHECK(before.asserted);
                // Remembered, the peer's list would be used for later events on the known ones too.
                CHECK(before.resolved_group_ids.empty());
                CHECK_FALSE(before.state_group_id.has_value());
            }
        }

        WHEN("the list leaves out all but the create event")
        {
            auto const before = before_with(prev, room.state_after("$create"));

            THEN("nothing is lost")
            {
                REQUIRE(before.ok);
                CHECK(event_ids(before.state) == state_after_new);
            }
        }

        WHEN("the list has a key that is not known here")
        {
            room.add_event("$name", "m.room.name", "", R"({"name":"n"})", {"$old"}, {"$create", "$admin"});
            auto listed = room.state_after("$old");
            listed.push_back({{}, "m.room.name", "", "$name"});
            auto const before = before_with(prev, listed);

            THEN("it is added")
            {
                REQUIRE(before.ok);
                CHECK(event_ids(before.state) == std::set<std::string>{"$create", "$admin", "$new", "$name"});
            }
        }

        WHEN("every prev_event has a state here")
        {
            auto const before = before_with({"$new"}, room.state_after("$old"));

            THEN("the list is not used")
            {
                REQUIRE(before.ok);
                CHECK(event_ids(before.state) == state_after_new);
                CHECK_FALSE(before.asserted);
            }
        }

        WHEN("no prev_event has a state here")
        {
            auto const before = before_with({"$not_here"}, room.state_after("$old"));

            THEN("the state is the list")
            {
                REQUIRE(before.ok);
                CHECK(event_ids(before.state) == std::set<std::string>{"$create", "$admin", "$old"});
                CHECK(before.asserted);
            }
        }

        WHEN("the prev_event without a state is a forward extremity")
        {
            room.message("$no_state", {"$new"});
            database::apply_forward_extremities_update(room.store(), room_id(), "$no_state", {"$new"});
            auto const before = before_with({"$no_state"}, room.state_after("$old"));

            THEN("the event cannot be placed, since it would take the place of a state nobody can read")
            {
                CHECK_FALSE(before.ok);
            }
        }

        WHEN("the resolution is over its limit")
        {
            // Two groups would have to be resolved: the one after the later topic, and the list.
            auto limits = events::StateResolutionLimits{};
            limits.max_state_groups = 1U;
            auto const before = before_with(prev, room.state_after("$old"), limits);

            THEN("the event cannot be placed, and the list is not used alone")
            {
                CHECK_FALSE(before.ok);
            }
        }
    }
}
