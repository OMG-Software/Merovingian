// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// The turn in which the keys of each event of a send_join answer are asked for: what the join depends on first, then the
// room's settings (ADR-0927). The answer is a resident's and has not been verified: any list, any size.

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/events/EventId.hpp"
#include "merovingian/homeserver/JoinKeyTurn.hpp"
#include "merovingian/homeserver/SendJoinDependencies.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <cstddef>
#include <map>
#include <string>
#include <variant>
#include <vector>

namespace
{

using merovingian::canonicaljson::Array;
using merovingian::canonicaljson::Value;
using merovingian::homeserver::JoinKeyTurn;
using merovingian::homeserver::send_join_key_turns;

[[nodiscard]] auto policy() -> merovingian::rooms::RoomVersionPolicy const&
{
    auto const* found = merovingian::rooms::find_room_version_policy("10");
    REQUIRE(found != nullptr);
    return *found;
}

[[nodiscard]] auto state_event(std::string const& type, std::string const& state_key, std::string const& sender,
                               std::vector<std::string> const& auth_events, int depth = 1) -> Value
{
    auto named = std::string{};
    for (auto const& id : auth_events)
    {
        named += (named.empty() ? "\"" : ",\"") + id + "\"";
    }
    auto parsed = merovingian::canonicaljson::parse_lossless(
        R"({"type":")" + type + R"(","state_key":")" + state_key + R"(","sender":")" + sender +
        R"(","room_id":"!r:a.example","depth":)" + std::to_string(depth) + R"(,"auth_events":[)" + named +
        R"(],"prev_events":[],"content":{},"hashes":{"sha256":"x"},"origin_server_ts":1})");
    REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);
    return parsed.value;
}

[[nodiscard]] auto id_of(Value const& event) -> std::string
{
    auto const id = merovingian::events::make_reference_hash_event_id(event, policy());
    REQUIRE(id.error.empty());
    return id.event_id;
}

// The events the join depends on: those of the first turn.
[[nodiscard]] auto needed_by_join(Array const& state, Array const& auth_chain, Value const& join) -> std::vector<bool>
{
    auto const turns = send_join_key_turns(state, auth_chain, join, policy());
    // A loop: std::vector<bool> takes no output of a ranges algorithm in GCC 12's library, which NetBSD builds with.
    auto needed = std::vector<bool>{};
    for (auto const turn : turns)
    {
        needed.push_back(turn == JoinKeyTurn::needed_by_the_join);
    }
    return needed;
}

auto constexpr creator = "@creator:a.example";
auto constexpr joiner = "@alice:local.example";

} // namespace

SCENARIO("A join depends on what its event names, on the room's rules and on all these name",
         "[join][send_join][m12][adr-0927][security]")
{
    GIVEN("an answer with the room's rules, an old rule only an old event names, and members nothing names")
    {
        auto const create = state_event("m.room.create", "", creator, {});
        auto const creator_join = state_event("m.room.member", creator, creator, {id_of(create)});
        auto const first_power = state_event("m.room.power_levels", "", creator, {id_of(creator_join)}, 2);
        auto const power = state_event("m.room.power_levels", "", creator, {id_of(first_power)}, 3);
        auto const join_rules = state_event("m.room.join_rules", "", creator, {id_of(create)}, 4);
        auto const invite = state_event("m.room.member", joiner, creator, {id_of(create)}, 5);
        auto const name = state_event("m.room.name", "", creator, {id_of(create)}, 6);
        auto const member = state_event("m.room.member", "@m:b.example", "@m:b.example", {id_of(create)}, 7);
        auto const old_member = state_event("m.room.member", "@o:c.example", "@o:c.example", {id_of(create)}, 8);
        auto const state = Array{member, create, name, power, join_rules, invite};
        auto const auth_chain = Array{old_member, first_power, creator_join, create};

        WHEN("the join names only the power levels")
        {
            auto const join = state_event("m.room.member", joiner, joiner, {id_of(power)}, 9);
            auto const needed = needed_by_join(state, auth_chain, join);

            THEN("every other rule, the user's own membership and the whole chain behind them are needed as well")
            {
                CHECK(needed == std::vector<bool>{false, true, false, true, true, true, false, true, true, true});
            }
        }

        WHEN("the join names a member twice, and events the answer does not hold")
        {
            auto const join = state_event("m.room.member", joiner, joiner,
                                          {id_of(old_member), "$not-in-the-answer", "", id_of(old_member)}, 9);
            auto const needed = needed_by_join(state, auth_chain, join);

            THEN("that member is needed and the rest is ignored")
            {
                CHECK(needed == std::vector<bool>{false, true, false, true, true, true, true, true, true, true});
            }
        }
    }
}

// ADR-0942. A join is refused for want of these, so their keys may not wait behind those of any other setting.
SCENARIO("A join depends on the settings that protect the room", "[join][send_join][adr-0942][security]")
{
    GIVEN("a room with each of them and a name, set by a moderator of another server")
    {
        auto const moderator = std::string{"@mod:b.example"};
        auto const create = state_event("m.room.create", "", creator, {});
        auto const joined = state_event("m.room.member", moderator, moderator, {id_of(create)}, 2);
        auto const set = [&](std::string const& type, std::string const& state_key = "") {
            return state_event(type, state_key, moderator, {id_of(create), id_of(joined)}, 3);
        };
        auto const join = state_event("m.room.member", joiner, joiner, {id_of(create)}, 9);
        auto const state = Array{set("m.room.name"),
                                 joined,
                                 set("m.room.server_acl"),
                                 set("m.room.encryption", "other"),
                                 set("m.room.encryption"),
                                 set("m.room.history_visibility"),
                                 create};

        THEN("they and the moderator's membership are needed, and the name is not")
        {
            CHECK(needed_by_join(state, {}, join) == std::vector<bool>{false, true, true, false, true, true, true});
        }

        THEN("they are listed with the moderator's server, and one under another state key is none of them")
        {
            CHECK(merovingian::homeserver::protecting_settings(state) == std::map<std::string, std::string>{
                                                                             {"m.room.encryption",         "b.example"},
                                                                             {"m.room.history_visibility", "b.example"},
                                                                             {"m.room.server_acl",         "b.example"}
            });
        }
    }

    GIVEN("settings whose sender cannot be read, and values that are no events")
    {
        auto const parsed = merovingian::canonicaljson::parse_lossless(
            R"([1,{},{"type":"m.room.encryption"},{"type":"m.room.server_acl","state_key":""},)"
            R"({"type":"m.room.encryption","state_key":"","sender":"nobody"}])");
        REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);

        THEN("a setting is listed without a server, and the rest is ignored")
        {
            CHECK(merovingian::homeserver::protecting_settings(std::get<Array>(parsed.value.storage())) ==
                  std::map<std::string, std::string>{
                      {"m.room.encryption", ""},
                      {"m.room.server_acl", ""}
            });
        }
    }
}

SCENARIO("The dependencies of a join are found in any answer", "[join][send_join][m12][adr-0927][security]")
{
    GIVEN("a join event, and values that are no events")
    {
        auto const create = state_event("m.room.create", "", creator, {});
        auto const join = state_event("m.room.member", joiner, joiner, {id_of(create)}, 9);
        auto const odd =
            GENERATE(as<std::string>{}, R"(1)", R"([])", R"({})", R"({"auth_events":1})", R"({"auth_events":[1,{}]})");
        auto const parsed = merovingian::canonicaljson::parse_lossless(odd);
        REQUIRE(parsed.error == merovingian::canonicaljson::ParseError::none);

        THEN("they are not needed, and one as the join event names nothing")
        {
            CAPTURE(odd);
            CHECK(needed_by_join(Array{parsed.value, create}, Array{parsed.value}, join) ==
                  std::vector<bool>{false, true, false});
            CHECK(needed_by_join(Array{create}, {}, parsed.value) == std::vector<bool>{true});
            CHECK(needed_by_join({}, {}, join).empty());
        }
    }

    GIVEN("an answer that repeats one event many times")
    {
        auto const create = state_event("m.room.create", "", creator, {});
        auto const copies = Array(1'000U, create);
        auto const join = state_event("m.room.member", joiner, joiner, std::vector(100U, id_of(create)), 9);

        THEN("every copy is needed: whichever is read, its key has been asked for")
        {
            CHECK(needed_by_join(copies, copies, join) == std::vector<bool>(2'000U, true));
        }
    }

    GIVEN("a chain of twenty thousand events, each naming the two before it, and as many nothing names")
    {
        auto constexpr length = std::size_t{20'000U};
        auto chain = Array{};
        auto other = Array{};
        auto before = std::vector<std::string>{};
        for (auto index = std::size_t{0U}; index < length; ++index)
        {
            chain.push_back(state_event("m.room.power_levels", "", creator, before, static_cast<int>(index)));
            before.push_back(id_of(chain.back()));
            if (before.size() > 2U)
            {
                before.erase(before.begin());
            }
            other.push_back(state_event("m.room.member", "@m" + std::to_string(index) + ":b.example", creator, {}));
        }
        auto const join = state_event("m.room.member", joiner, joiner, {before.back()}, 9);

        WHEN("the dependencies are collected")
        {
            auto const needed = needed_by_join(other, chain, join);

            THEN("the whole chain is needed and nothing else")
            {
                auto expected = std::vector<bool>(length, false);
                expected.resize(2U * length, true);
                CHECK(needed == expected);
            }
        }
    }
}

SCENARIO("Keys are asked for in the order join, room settings, other state, members",
         "[join][send_join][m12][adr-0927]")
{
    GIVEN("state in the reverse order, a setting whose sender was invited by a member of a third server, and a chain")
    {
        auto const create = state_event("m.room.create", "", creator, {});
        auto const inviter = state_event("m.room.member", "@i:c.example", "@i:c.example", {id_of(create)}, 2);
        auto const invite = state_event("m.room.member", "@s:b.example", "@i:c.example", {id_of(inviter)}, 3);
        auto const setter = state_event("m.room.member", "@s:b.example", "@s:b.example", {id_of(invite)}, 4);
        auto const name = state_event("m.room.name", "", creator, {id_of(create)}, 5);
        auto const avatar = state_event("m.room.avatar", "", "@s:b.example",
                                        {id_of(create), id_of(setter), id_of(name), "$not-here"}, 5);
        auto const call = state_event("org.matrix.msc3401.call.member", "@m:d.example", "@m:d.example", {}, 6);
        auto const member = state_event("m.room.member", "@m:d.example", "@m:d.example", {id_of(create)}, 7);
        // A member event with an empty state key is no setting.
        auto const odd_member = state_event("m.room.member", "", "@m:d.example", {id_of(create)}, 8);
        auto const old_setting = state_event("m.room.topic", "", creator, {id_of(create)}, 9);
        auto const join = state_event("m.room.member", joiner, joiner, {id_of(create)}, 10);

        THEN("a setting comes before what it names, and that before the rest, wherever the copies are")
        {
            using enum JoinKeyTurn;
            CHECK(send_join_key_turns({member, odd_member, call, setter, avatar, create, name},
                                      {old_setting, invite, inviter, setter, avatar, create, name}, join, policy()) ==
                  std::vector{members_and_history, members_and_history, other_state, behind_room_settings,
                              room_settings, needed_by_the_join, room_settings, members_and_history,
                              behind_room_settings, behind_room_settings, behind_room_settings, members_and_history,
                              needed_by_the_join, behind_room_settings});
        }

        THEN("what the join itself needs stays first, also when a setting names it")
        {
            auto const by_setter = state_event("m.room.member", joiner, joiner, {id_of(setter)}, 10);
            using enum JoinKeyTurn;
            CHECK(send_join_key_turns({avatar, setter, create}, {inviter, invite}, by_setter, policy()) ==
                  std::vector{room_settings, needed_by_the_join, needed_by_the_join, needed_by_the_join,
                              needed_by_the_join});
        }
    }
}
