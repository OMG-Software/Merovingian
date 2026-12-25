// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0918: what the auth chain of an event shows to be newer than the state this server holds.

#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/events/AuthChainEvents.hpp"
#include "merovingian/events/AuthChainFact.hpp"
#include "merovingian/events/AuthChainFacts.hpp"
#include "merovingian/events/Authorization.hpp"
#include "merovingian/events/PowerLevelEncoding.hpp"
#include "merovingian/events/StateEventReference.hpp"
#include "merovingian/events/StateKey.hpp"
#include "merovingian/events/StateResolutionRequest.hpp"
#include "merovingian/rooms/RoomVersionPolicy.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace
{

using namespace merovingian;

[[nodiscard]] auto admin() -> std::string const&
{
    static auto const id = std::string{"@admin:example.org"};
    return id;
}

[[nodiscard]] auto carol() -> std::string const&
{
    static auto const id = std::string{"@carol:example.org"};
    return id;
}

[[nodiscard]] auto bob() -> std::string const&
{
    static auto const id = std::string{"@bob:example.org"};
    return id;
}

[[nodiscard]] auto levels_key() -> events::StateKey const&
{
    static auto const key = events::StateKey{"m.room.power_levels", ""};
    return key;
}

[[nodiscard]] auto rules_key() -> events::StateKey const&
{
    static auto const key = events::StateKey{"m.room.join_rules", ""};
    return key;
}

[[nodiscard]] auto member_key(std::string const& user) -> events::StateKey
{
    return {"m.room.member", user};
}

// A room's state events, and the state held for each key.
class Room final
{
public:
    explicit Room(std::string_view version)
        : m_policy{rooms::find_room_version_policy(std::string{version})}
    {
        REQUIRE(m_policy != nullptr);
        std::ignore = add("$create", {"m.room.create", ""}, admin(),
                          R"({"creator":")" + admin() + R"(","room_version":")" + std::string{version} + "\"}", {}, 1U);
        std::ignore = add("$admin", member_key(admin()), admin(), R"({"membership":"join"})", {"$create"}, 2U);
        std::ignore = add("$levels", levels_key(), admin(), levels({}), {"$create", "$admin"}, 3U);
        std::ignore =
            add("$public", rules_key(), admin(), R"({"join_rule":"public"})", {"$create", "$admin", "$levels"}, 4U);
        std::ignore = add("$carol", member_key(carol()), carol(), R"({"membership":"join"})",
                          {"$create", "$levels", "$public"}, 5U);
        std::ignore =
            add("$bob", member_key(bob()), bob(), R"({"membership":"join"})", {"$create", "$levels", "$public"}, 6U);
        m_held = {
            {"m.room.create|",           "$create"},
            {"m.room.member|" + admin(), "$admin" },
            {"m.room.power_levels|",     "$levels"},
            {"m.room.join_rules|",       "$public"},
            {"m.room.member|" + carol(), "$carol" },
            {"m.room.member|" + bob(),   "$bob"   }
        };
    }

    // The room's creator has power by his role from version 12 on, and must not be named there.
    [[nodiscard]] auto levels(std::vector<std::pair<std::string, int>> users) const -> std::string
    {
        if (!m_policy->create_event_is_room_id)
        {
            users.emplace_back(admin(), 100);
        }
        auto entries = std::string{};
        for (auto const& [user, level] : users)
        {
            entries += (entries.empty() ? "\"" : ",\"") + user + "\":" + std::to_string(level);
        }
        return R"({"state_default":50,"ban":50,"users":{)" + entries + "}}";
    }

    auto add(std::string const& id, events::StateKey key, std::string const& sender, std::string const& content,
             std::vector<std::string> const& auth_events, std::uint64_t depth) -> std::string
    {
        auto listed = std::string{};
        for (auto const& auth_event : auth_events)
        {
            if (!(m_policy->create_event_is_room_id && auth_event == "$create"))
            {
                listed += (listed.empty() ? "\"" : ",\"") + auth_event + "\"";
            }
        }
        auto const json = R"({"type":")" + key.event_type + R"(","state_key":")" + key.state_key + R"(","sender":")" +
                          sender + R"(","room_id":"!create","origin_server_ts":)" + std::to_string(depth) +
                          R"(,"content":)" + content + R"(,"auth_events":[)" + listed + "]}";
        auto const parsed = canonicaljson::parse_lossless(json);
        REQUIRE(parsed.error == canonicaljson::ParseError::none);
        auto event = events::StateEventReference{};
        event.key = std::move(key);
        event.event_id = id;
        event.sender = sender;
        event.origin_server_ts = static_cast<std::int64_t>(depth);
        event.depth = depth;
        event.event_json = parsed.value;
        m_stored.insert_or_assign(id, std::move(event));
        return id;
    }

    [[nodiscard]] auto lookup() const -> events::EventLookupFn
    {
        return [this](std::string_view id) -> std::optional<events::StateEventReference> {
            ++m_reads;
            auto const found = m_stored.find(std::string{id});
            return found == m_stored.end() ? std::nullopt : std::optional{found->second};
        };
    }

    // How each event is read: with the limits of a judgement, and with the size it is given in `sizes`.
    [[nodiscard]] auto reader() const -> events::AuthChainEvents
    {
        return {lookup(),
                [this](std::string const& id) {
                    auto const size = m_sizes.find(id);
                    return size == m_sizes.end() ? std::size_t{1000U} : size->second;
                },
                events::power_level_encoding(*m_policy)};
    }

    // The facts of a chain that starts at `auth_events`, in their order.
    [[nodiscard]] auto facts(std::vector<std::string> const& auth_events) const -> std::vector<std::string>
    {
        auto events_read = reader();
        auto ids = std::vector<std::string>{};
        for (auto const& fact : events::newer_facts_of_auth_chain(
                 auth_events,
                 [this](events::StateKey const& key) {
                     auto const entry = m_held.find(key.event_type + "|" + key.state_key);
                     return entry == m_held.end() ? std::nullopt : std::optional{entry->second};
                 },
                 events_read, *m_policy))
        {
            ids.push_back(fact.event_id);
        }
        return ids;
    }

    // `count` power levels by the administrator, each naming the one before it, the first of them `previous`. The last.
    auto change_levels(std::string previous, std::size_t count) -> std::string
    {
        for (auto added = std::size_t{0U}; added < count; ++added)
        {
            ++m_changes;
            previous = add("$change" + std::to_string(m_changes), levels_key(), admin(), levels({}),
                           {"$create", "$admin", previous}, 10U + m_changes);
        }
        return previous;
    }

    [[nodiscard]] auto stored() -> std::map<std::string, events::StateEventReference>&
    {
        return m_stored;
    }

    [[nodiscard]] auto held() -> std::map<std::string, std::string>&
    {
        return m_held;
    }

    [[nodiscard]] auto sizes() -> std::map<std::string, std::size_t>&
    {
        return m_sizes;
    }

    // Events read so far.
    [[nodiscard]] auto reads() -> std::size_t&
    {
        return m_reads;
    }

private:
    std::map<std::string, events::StateEventReference> m_stored{};
    std::map<std::string, std::string> m_held{};
    std::map<std::string, std::size_t> m_sizes{};
    mutable std::size_t m_reads{0U};
    std::size_t m_changes{0U};
    rooms::RoomVersionPolicy const* m_policy;
};

using Ids = std::vector<std::string>;

} // namespace

SCENARIO("The auth chain of an event supplies what the held state has not seen", "[events][auth_chain_facts]")
{
    auto const version = GENERATE("10", "11", "12");
    CAPTURE(version);
    GIVEN("a room and a promotion of carol it does not hold")
    {
        auto room = Room{version};
        std::ignore = room.add("$promoted", levels_key(), admin(),
                               room.levels({
                                   {carol(), 100}
        }),
                               {"$create", "$admin", "$levels"}, 10U);

        WHEN("an event names the promotion")
        {
            THEN("the promotion is a fact")
            {
                CHECK(room.facts({"$create", "$promoted", "$carol"}) == Ids{"$promoted"});
            }
        }

        WHEN("an event names a ban that only the promotion allows")
        {
            std::ignore = room.add("$ban", member_key(bob()), carol(), R"({"membership":"ban"})",
                                   {"$create", "$promoted", "$carol", "$bob"}, 11U);

            THEN("both are facts, the promotion first")
            {
                CHECK(room.facts({"$ban"}) == Ids{"$promoted", "$ban"});
            }
        }

        WHEN("the held state lacks a member whose join the chain names")
        {
            room.held().erase("m.room.member|" + carol());

            THEN("the join is a fact while the room is public, and not when it is invite-only")
            {
                CHECK(room.facts({"$carol"}) == Ids{"$carol"});
                std::ignore = room.add("$invite_only", rules_key(), admin(), R"({"join_rule":"invite"})",
                                       {"$create", "$levels", "$admin"}, 12U);
                room.held()["m.room.join_rules|"] = "$invite_only";
                CHECK(room.facts({"$carol"}) == Ids{});
            }
        }
    }
}

SCENARIO("The auth chain of an event never brings back what the held state has replaced",
         "[events][auth_chain_facts][security]")
{
    auto const version = GENERATE("10", "11", "12");
    CAPTURE(version);
    GIVEN("a room that demoted carol after her promotion")
    {
        auto room = Room{version};
        std::ignore = room.add("$promoted", levels_key(), admin(),
                               room.levels({
                                   {carol(), 100}
        }),
                               {"$create", "$admin", "$levels"}, 10U);
        std::ignore =
            room.add("$demoted", levels_key(), admin(), room.levels({}), {"$create", "$admin", "$promoted"}, 11U);
        room.held()["m.room.power_levels|"] = "$demoted";

        WHEN("an event names the promotion")
        {
            THEN("there is no fact")
            {
                CHECK(room.facts({"$promoted", "$carol"}) == Ids{});
            }
        }

        // Depth and time are written by the sender, so the far greater ones claimed below must not make her levels
        // newer.
        WHEN("an event names levels she made from the promotion, with a greater depth and time")
        {
            std::ignore = room.add("$seized", levels_key(), carol(),
                                   room.levels({
                                       {carol(), 100}
            }),
                                   {"$create", "$carol", "$promoted"}, 1000U);

            THEN("they do not descend from what is held, so there is no fact")
            {
                CHECK(room.facts({"$seized"}) == Ids{});
            }
        }

        WHEN("an event names levels she made from the demotion")
        {
            std::ignore = room.add("$seized", levels_key(), carol(),
                                   room.levels({
                                       {carol(), 100}
            }),
                                   {"$create", "$carol", "$demoted"}, 1000U);

            THEN("the rules do not allow them, so there is no fact")
            {
                CHECK(room.facts({"$seized"}) == Ids{});
            }
        }
    }

    GIVEN("a room that banned bob")
    {
        auto room = Room{version};
        std::ignore = room.add("$ban", member_key(bob()), admin(), R"({"membership":"ban"})",
                               {"$create", "$admin", "$levels", "$bob"}, 10U);
        room.held()["m.room.member|" + bob()] = "$ban";
        // The first new join does not descend from the held ban. The second does, but a banned user may not join.
        std::ignore = room.add("$again", member_key(bob()), bob(), R"({"membership":"join"})",
                               {"$create", "$levels", "$public", "$bob"}, 20U);
        std::ignore = room.add("$over_ban", member_key(bob()), bob(), R"({"membership":"join"})",
                               {"$create", "$levels", "$public", "$ban"}, 21U);

        THEN("neither his old join nor a new one is a fact")
        {
            CHECK(room.facts({"$bob"}) == Ids{});
            CHECK(room.facts({"$again"}) == Ids{});
            CHECK(room.facts({"$over_ban"}) == Ids{});
        }
    }

    GIVEN("a chain with a rejected event and one with an event that is not stored")
    {
        auto room = Room{version};
        std::ignore = room.add("$promoted", levels_key(), admin(),
                               room.levels({
                                   {carol(), 100}
        }),
                               {"$create", "$admin", "$levels"}, 10U);
        room.stored().at("$promoted").rejected = true;

        THEN("neither is a fact")
        {
            CHECK(room.facts({"$promoted"}) == Ids{});
            CHECK(room.facts({"$unknown"}) == Ids{});
        }
    }

    GIVEN("join rules in the chain, with a greater depth and time than the held one")
    {
        auto room = Room{version};
        // Join rules do not name what they replace, so nothing in the events shows which of two rules is newer.
        std::ignore = room.add("$closed", rules_key(), admin(), R"({"join_rule":"invite"})",
                               {"$create", "$admin", "$levels"}, 1U);
        room.held()["m.room.join_rules|"] = "$closed";
        room.held().erase("m.room.member|" + bob());

        THEN("they are no fact, in place of a held rule or of none, and a join only they allow is none")
        {
            CHECK(room.facts({"$public"}) == Ids{});
            CHECK(room.facts({"$public", "$bob"}) == Ids{});
            room.held().erase("m.room.join_rules|");
            CHECK(room.facts({"$public", "$bob"}) == Ids{});
        }
    }
}

SCENARIO("What is read of an auth chain is limited, and what is cut off gives nothing",
         "[events][auth_chain_facts][security]")
{
    GIVEN("a chain of more power levels than are read")
    {
        auto room = Room{"11"};
        // With $create, $levels, $public and $admin, which are held, exactly 1,000 events.
        auto const last = room.change_levels("$levels", 996U);

        THEN("its newest is a fact as long as the line down to what is held is read")
        {
            CHECK(room.facts({last}) == Ids{last});
            CHECK(room.facts({room.change_levels(last, 1U)}) == Ids{});
        }

        THEN("a long line below what is held is not read")
        {
            room.held()["m.room.power_levels|"] = room.change_levels(last, 500U);
            auto const newest = room.change_levels(room.held()["m.room.power_levels|"], 3U);
            room.reads() = 0U;
            CHECK(room.facts({newest}) == Ids{newest});
            // The three changes, what is held for four keys, and nothing else.
            CHECK(room.reads() == 7U);
        }
    }

    GIVEN("a chain of power levels of 40,000 bytes each")
    {
        auto room = Room{"11"};
        auto const few = room.change_levels("$levels", 25U);
        auto const many = room.change_levels(few, 25U);
        for (auto const& [id, event] : room.stored())
        {
            room.sizes()[id] = event.key == levels_key() ? 40'000U : 1000U;
        }

        THEN("it is read up to 1 MiB")
        {
            CHECK(room.facts({few}) == Ids{few});
            CHECK(room.facts({many}) == Ids{});
            room.held()["m.room.power_levels|"] = few;
            CHECK(room.facts({many}) == Ids{many});
        }
    }

    GIVEN("held power levels too large to be read, which take the power of the room's creator away")
    {
        auto room = Room{"11"};
        std::ignore = room.add("$lowered", levels_key(), admin(), R"({"ban":50,"users":{}})",
                               {"$create", "$admin", "$levels"}, 7U);
        room.held()["m.room.power_levels|"] = "$lowered";
        std::ignore = room.add("$ban", member_key(bob()), admin(), R"({"membership":"ban"})",
                               {"$create", "$admin", "$levels", "$bob"}, 8U);
        room.sizes()["$lowered"] = events::AuthChainEvents::max_json_bytes + 1U;

        THEN("nothing is allowed as if there were none")
        {
            CHECK(room.facts({"$ban"}) == Ids{});
        }
    }

    GIVEN("a moderator who was demoted, and a chain she made so long that the demotion is not read")
    {
        auto room = Room{"11"};
        std::ignore = room.add("$promoted", levels_key(), admin(),
                               room.levels({
                                   {carol(), 100}
        }),
                               {"$create", "$admin", "$levels"}, 7U);
        std::ignore = room.add("$carol2", member_key(carol()), carol(), R"({"membership":"join"})",
                               {"$create", "$promoted", "$public", "$carol"}, 8U);
        std::ignore =
            room.add("$demoted", levels_key(), admin(), room.levels({}), {"$create", "$admin", "$promoted"}, 9U);
        auto padding = std::string{"$carol2"};
        for (auto index = 0; index < 1100; ++index)
        {
            padding = room.add("$padding" + std::to_string(index), member_key(carol()), carol(),
                               R"({"membership":"join"})", {"$create", "$demoted", "$public", padding}, 10U);
        }

        THEN("she gains no fact by it that the chain without the padding does not give")
        {
            // Where the demotion is held, nothing brings the promotion back.
            room.held()["m.room.power_levels|"] = "$demoted";
            CHECK(room.facts({"$promoted", padding}) == Ids{});
            CHECK(room.facts({"$promoted", "$carol2"}) == Ids{"$carol2"});
            // Where it is not, she has what this server knows of the room without it: the padding only costs her.
            room.held()["m.room.power_levels|"] = "$levels";
            CHECK(room.facts({"$promoted"}) == Ids{"$promoted"});
            CHECK_FALSE(std::ranges::contains(room.facts({"$promoted", padding}), padding));
        }
    }
}

SCENARIO("An event of an auth chain is read once", "[events][auth_chain_facts]")
{
    GIVEN("a reader over a room")
    {
        auto room = Room{"11"};
        auto reads = 0;
        auto events_read = events::AuthChainEvents{[&](std::string_view id) {
                                                       ++reads;
                                                       return room.lookup()(id);
                                                   },
                                                   [](std::string const&) {
                                                       return std::size_t{500'000U};
                                                   },
                                                   events::PowerLevelEncoding::integers};

        THEN("it is not read again, nor is one past the limit read at all")
        {
            REQUIRE(events_read.find("$levels") != nullptr);
            CHECK(events_read.index("$levels") != nullptr);
            CHECK(events_read.find("$levels") == events_read.find("$levels"));
            CHECK(events_read.find("$bob") != nullptr);
            CHECK(reads == 2);
            CHECK(events_read.find("$carol") == nullptr);
            CHECK(reads == 2);
            CHECK(events_read.find("$bob") != nullptr);
        }
    }
}

SCENARIO("Which of two events was made before the other follows their auth events",
         "[events][auth_chain_facts][security]")
{
    GIVEN("a join, the ban that names it, and another join that names the first")
    {
        auto const named = std::map<std::string, Ids>{
            {"$ban",   {"$admin", "$bob"} },
            {"$again", {"$levels", "$bob"}},
            {"$unban", {"$levels", "$ban"}},
            {"$bob",   {"$levels"}        }
        };
        auto const named_by = [&named](std::string_view id) {
            auto const found = named.find(std::string{id});
            return found == named.end() ? std::span<std::string const>{} : std::span<std::string const>{found->second};
        };

        THEN("an ancestor is found at any distance, and a concurrent event is none")
        {
            CHECK(events::auth_chain_has(named.at("$ban"), "$bob", named_by) == true);
            CHECK(events::auth_chain_has(named.at("$unban"), "$bob", named_by) == true);
            CHECK(events::auth_chain_has(named.at("$bob"), "$ban", named_by) == false);
            CHECK(events::auth_chain_has(named.at("$again"), "$ban", named_by) == false);
        }
    }

    GIVEN("a line of events longer than is looked at")
    {
        auto named = std::map<std::string, Ids>{};
        for (auto index = 0; index < 10'001; ++index)
        {
            named[std::to_string(index)] = {std::to_string(index + 1)};
        }
        auto const named_by = [&named](std::string_view id) {
            auto const found = named.find(std::string{id});
            return found == named.end() ? std::span<std::string const>{} : std::span<std::string const>{found->second};
        };

        THEN("it is not known whether an event is above it")
        {
            CHECK(events::auth_chain_has(named.at("1"), "none", named_by) == false);
            CHECK_FALSE(events::auth_chain_has(named.at("0"), "none", named_by).has_value());
            CHECK(events::auth_chain_has(named.at("0"), "500", named_by) == true);
        }
    }
}
