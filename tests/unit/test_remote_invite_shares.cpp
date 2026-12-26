// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// What the stored invites of other servers share, and who makes room when it is used up (ADR-0965).
//
// Spec: server-server-api.md, PUT /_matrix/federation/v2/invite: 403 M_FORBIDDEN, "The sender is not allowed to send
// invites to the target user/homeserver". The spec states no limit; the bounds are this project's decisions.

#include "merovingian/database/ByteHolders.hpp"
#include "merovingian/database/MembershipProjection.hpp"
#include "merovingian/database/PersistentInvite.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/database/RemoteInviteLedger.hpp"
#include "merovingian/database/TrialByteHolders.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

namespace db = merovingian::database;

[[nodiscard]] auto invite_from(std::string_view server, std::size_t number, std::size_t bytes) -> db::PersistentInvite
{
    return {"!room" + std::to_string(number) + ":" + std::string{server},
            "@user" + std::to_string(number) + ":home.example",
            "@a:" + std::string{server},
            "$invite" + std::to_string(number),
            std::string(bytes, 'x'),
            {},
            number};
}

[[nodiscard]] auto shared_store() -> db::PersistentStore
{
    auto store = db::PersistentStore{};
    store.local_server_name = "home.example";
    store.max_remote_invites_per_user = 0U;
    store.max_remote_invite_bytes_per_user = 0U;
    store.max_remote_invites_per_origin = 0U;
    store.max_remote_invite_bytes_per_origin = 100U;
    store.max_remote_invite_bytes_per_domain = 100U;
    store.max_remote_invite_bytes_total = 400U;
    return store;
}

// What the invite handler does: plan, end what gives way, store.
[[nodiscard]] auto admit(db::PersistentStore& store, db::PersistentInvite invite)
    -> std::optional<std::vector<db::InviteKey>>
{
    auto plan = db::plan_remote_invite(store, invite);
    if (!plan.has_value())
    {
        return std::nullopt;
    }
    REQUIRE(db::end_invites(store, {*plan, {}, 1000U}));
    auto const room = invite.room_id;
    auto const user = invite.user_id;
    auto const stored = db::store_membership_projection(store, room, {user, "invite", 1U, std::move(invite)});
    REQUIRE(stored);
    return plan;
}

[[nodiscard]] auto membership_of(db::PersistentStore const& store, db::InviteKey const& key) -> std::string
{
    auto const* const row = db::find_membership_row(store, key.first, key.second);
    return row == nullptr ? std::string{} : row->membership;
}

} // namespace

SCENARIO("Names under one domain share what one server may store in invites", "[database][invite][security][adr-0965]")
{
    GIVEN("five servers of one registered domain that send as many invites as they can")
    {
        auto store = shared_store();
        auto stored = std::size_t{0U};
        for (auto number = std::size_t{0U}; number < 100U; ++number)
        {
            auto const server = "n" + std::to_string(number % 5U) + ".attacker.net";
            stored += admit(store, invite_from(server, number, 10U)).has_value() ? 1U : 0U;
        }

        THEN("together they hold what one server may, and nothing was ended for them")
        {
            REQUIRE(stored == 10U);
            REQUIRE(store.remote_invite_ledger.total() == 100U);
            REQUIRE(store.invites.size() == 10U);
        }

        WHEN("a server of another domain sends one")
        {
            auto const ended = admit(store, invite_from("honest.org", 200U, 50U));

            THEN("it is stored, and nobody gave way")
            {
                REQUIRE(ended.has_value());
                auto const keys = ended.value_or(std::vector<db::InviteKey>{});
                REQUIRE(keys.empty());
            }
        }

        WHEN("another customer of that domain, who holds nothing, sends one")
        {
            auto const ended = admit(store, invite_from("customer.attacker.net", 200U, 10U));

            THEN("the server that holds the most there gives its oldest")
            {
                REQUIRE(ended.has_value());
                auto const keys = ended.value_or(std::vector<db::InviteKey>{});
                REQUIRE(keys.size() == 1U);
                REQUIRE(membership_of(store, keys.front()) == "leave");
                REQUIRE(store.remote_invite_ledger.total() == 100U);
            }
        }
    }
}

SCENARIO("A server that holds little gets room when others have filled the total",
         "[database][invite][security][adr-0965]")
{
    GIVEN("four domains that hold all there is")
    {
        auto store = shared_store();
        for (auto number = std::size_t{0U}; number < 40U; ++number)
        {
            REQUIRE(admit(store, invite_from("s.attacker" + std::to_string(number % 4U) + ".net", number, 10U))
                        .has_value());
        }
        REQUIRE(store.remote_invite_ledger.total() == 400U);

        WHEN("a server that holds nothing sends an invite of 25 bytes")
        {
            auto const ended = admit(store, invite_from("honest.org", 200U, 25U));

            THEN("it is stored, and the oldest invites of the largest holders have ended, no more than needed")
            {
                REQUIRE(ended.has_value());
                auto const keys = ended.value_or(std::vector<db::InviteKey>{});
                REQUIRE(keys.size() == 3U);
                for (auto const& key : keys)
                {
                    REQUIRE(membership_of(store, key) == "leave");
                    REQUIRE(db::find_invite_row(store, key.first, key.second) == nullptr);
                    // The first four stored are each domain's oldest.
                    REQUIRE((key.second == "@user0:home.example" || key.second == "@user1:home.example" ||
                             key.second == "@user2:home.example" || key.second == "@user3:home.example"));
                }
                REQUIRE(store.remote_invite_ledger.total() == 395U);
                REQUIRE(db::find_invite_row(store, "!room200:honest.org", "@user200:home.example") != nullptr);
            }
        }

        WHEN("a holder that has its share sends one more")
        {
            auto const invite = invite_from("s.attacker1.net", 200U, 10U);

            THEN("it is refused, as is another name of its domain that asks for more than any server there holds")
            {
                REQUIRE_FALSE(db::plan_remote_invite(store, invite).has_value());
                REQUIRE(db::invite_is_over_store_caps(store, invite));
                REQUIRE_FALSE(db::plan_remote_invite(store, invite_from("t.attacker1.net", 200U, 101U)).has_value());
                REQUIRE(store.invites.size() == 40U);
            }
        }

        WHEN("invites arrive from many domains, each of which holds nothing yet")
        {
            auto refused = std::size_t{0U};
            for (auto number = std::size_t{0U}; number < 200U; ++number)
            {
                auto const server = "x.new" + std::to_string(number) + ".org";
                refused += admit(store, invite_from(server, 300U + number, 10U)).has_value() ? 0U : 1U;
            }

            THEN("they get room until nobody holds more than they ask for, and then none pushes another out")
            {
                REQUIRE(refused == 164U);
                REQUIRE(store.remote_invite_ledger.total() == 400U);
                REQUIRE(store.remote_invite_ledger.domains().ranking().size() == 40U);
            }
        }

        WHEN("the largest holder sends an invite again that the user holds already")
        {
            auto const before = store.invites.size();
            auto const ended = admit(store, invite_from("s.attacker0.net", 4U, 10U));

            THEN("the record it replaces is not counted twice, and nothing ends")
            {
                REQUIRE(ended.has_value());
                auto const keys = ended.value_or(std::vector<db::InviteKey>{});
                REQUIRE(keys.empty());
                REQUIRE(store.invites.size() == before);
            }
        }
    }
}

SCENARIO("Room that cannot be made ends nothing", "[database][invite][security][adr-0965]")
{
    GIVEN("a full store in which two domains hold 200 bytes each")
    {
        auto store = shared_store();
        store.max_remote_invite_bytes_per_domain = 200U;
        store.max_remote_invite_bytes_per_origin = 0U;
        for (auto number = std::size_t{0U}; number < 40U; ++number)
        {
            REQUIRE(
                admit(store, invite_from("s.holder" + std::to_string(number % 2U) + ".net", number, 10U)).has_value());
        }

        WHEN("an invite that is larger than what any one holder would keep is planned")
        {
            auto const plan = db::plan_remote_invite(store, invite_from("honest.org", 200U, 150U));

            THEN("it is refused: past a point it would hold more than those who give")
            {
                REQUIRE_FALSE(plan.has_value());
                REQUIRE(store.invites.size() == 40U);
                REQUIRE(store.remote_invite_ledger.total() == 400U);
            }
        }
    }
}

SCENARIO("A user's share is divided between domains, not names", "[database][invite][security][adr-0965]")
{
    GIVEN("a user who may hold eight invites, a quarter of them from one domain")
    {
        auto store = shared_store();
        store.max_remote_invites_per_user = 8U;
        store.remote_invite_origin_share_divisor = 4U;
        auto const to_victim = [](std::string_view server, std::size_t number) {
            auto invite = invite_from(server, number, 1U);
            invite.user_id = "@victim:home.example";
            return invite;
        };
        REQUIRE(admit(store, to_victim("a.attacker.net", 1U)).has_value());
        REQUIRE(admit(store, to_victim("b.attacker.net", 2U)).has_value());

        THEN("a third name of the domain is refused, and another domain is not")
        {
            REQUIRE_FALSE(admit(store, to_victim("c.attacker.net", 3U)).has_value());
            REQUIRE(admit(store, to_victim("honest.org", 4U)).has_value());
        }
    }
}

SCENARIO("What a plan reads does not grow with the stored invites", "[database][invite][security][adr-0965]")
{
    GIVEN("a full store of 4000 invites from 400 servers of 40 domains")
    {
        auto store = shared_store();
        store.max_remote_invite_bytes_total = 40000U;
        store.max_remote_invite_bytes_per_domain = 0U;
        for (auto number = std::size_t{0U}; number < 4000U; ++number)
        {
            auto const server = "s" + std::to_string(number % 400U) + ".holder" + std::to_string(number % 40U) + ".net";
            REQUIRE(admit(store, invite_from(server, number, 10U)).has_value());
        }

        WHEN("an invite that needs one place is planned")
        {
            auto const examined_before = store.invite_rows_examined.value();
            auto const plan = db::plan_remote_invite(store, invite_from("honest.org", 9000U, 10U));

            THEN("it reads the ten invites of the server that gives, and not the others")
            {
                REQUIRE(plan.has_value());
                auto const keys = plan.value_or(std::vector<db::InviteKey>{});
                REQUIRE(keys.size() == 1U);
                REQUIRE(store.invite_rows_examined.value() - examined_before <= 12U);
            }
        }
    }
}

SCENARIO("The oldest invite gives way after a restart too, in whatever order the database gave the rows",
         "[database][invite][security][adr-0965]")
{
    GIVEN("a server that holds four invites, loaded out of order")
    {
        auto store = shared_store();
        for (auto const number : {3U, 1U, 4U, 2U})
        {
            store.invites.push_back(invite_from("big.net", number, 25U));
        }
        db::rebuild_invite_indexes(store);
        store.max_remote_invite_bytes_total = 100U;

        WHEN("a server that holds nothing sends two, one after the other")
        {
            auto const first = admit(store, invite_from("honest.org", 10U, 25U));
            auto const second = admit(store, invite_from("honest.org", 11U, 25U));

            THEN("the two that came first end, in that order")
            {
                REQUIRE(first == std::vector<db::InviteKey>{
                                     {"!room1:big.net", "@user1:home.example"}
                });
                REQUIRE(second == std::vector<db::InviteKey>{
                                      {"!room2:big.net", "@user2:home.example"}
                });
            }
        }
    }
}

SCENARIO("A trial of who holds how much leaves the holders as they are", "[database][invite][adr-0965]")
{
    GIVEN("three holders")
    {
        auto holders = db::ByteHolders{};
        holders.set("a", 30U);
        holders.set("b", 20U);
        holders.set("c", 10U);

        WHEN("the largest is reduced step by step in a trial")
        {
            auto trial = db::TrialByteHolders{holders};
            auto order = std::string{};
            while (auto const largest = trial.largest())
            {
                order += largest->first;
                trial.set(largest->first, largest->second - 10U);
            }

            THEN("each is the largest when it holds the most, and the holders did not change")
            {
                REQUIRE(order == "abacba");
                REQUIRE(trial.bytes_of("a") == 0U);
                REQUIRE(holders.bytes_of("a") == 30U);
                REQUIRE(holders.ranking().size() == 3U);
            }
        }
    }
}
