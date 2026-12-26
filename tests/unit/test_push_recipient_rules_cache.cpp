// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// PushRecipientRulesCache and PushFanoutBudget: what judging one event for the members of its room may cost by what
// they stored (ADR-0979).

#include "merovingian/database/CappedAccountDataStore.hpp"
#include "merovingian/database/PersistentAccountData.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/PushFanoutBudget.hpp"
#include "merovingian/homeserver/PushRecipientRulesCache.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

namespace
{

namespace db = merovingian::database;
using merovingian::homeserver::PushFanoutBudget;
using merovingian::homeserver::PushRecipientRulesCache;

constexpr auto max_rules = std::size_t{200U};
constexpr auto bob = std::string_view{"@bob:example.org"};
constexpr auto alice = std::string_view{"@alice:example.org"};

auto store_global(db::PersistentStore& store, std::string_view user, std::string type, std::string content) -> void
{
    auto const stored = db::store_account_data(
        store, db::PersistentAccountData{std::string{user}, std::string{}, std::move(type), std::move(content), 0U});
    REQUIRE(stored);
}

// An ignore list of about `bytes`, of users who are not alice, and `more`.
[[nodiscard]] auto ignore_list(std::size_t bytes, std::string const& more = {}) -> std::string
{
    auto users = more;
    for (auto number = std::size_t{0U}; users.size() < bytes; ++number)
    {
        users += (users.empty() ? "" : ",") + std::string{"\"@user"} + std::to_string(number) + ":example.net\":{}";
    }
    return R"({"ignored_users":{)" + users + "}}";
}

// A rule that says never to notify, before all of the defaults but the master rule.
constexpr auto silent_rules = std::string_view{
    R"({"global":{"override":[{"rule_id":"silent","enabled":true,"default":false,"conditions":[],"actions":[]}]}})"};

[[nodiscard]] auto has_rule(PushRecipientRulesCache::Found const& found, std::string_view rule_id) -> bool
{
    return std::ranges::any_of(found.rules.get().ruleset.override_rules, [rule_id](auto const& rule) {
        return rule.rule_id == rule_id;
    });
}

} // namespace

SCENARIO("a recipient's push rules and ignore list are parsed once for each change of them",
         "[push][security][adr-0979]")
{
    GIVEN("bob, who stored a push rule, and whose rules were read for an event")
    {
        auto store = db::PersistentStore{};
        store_global(store, bob, "m.push_rules", std::string{silent_rules});
        auto cache = PushRecipientRulesCache{};
        auto budget = PushFanoutBudget{};
        REQUIRE(has_rule(cache.find(store, bob, alice, max_rules, budget), "silent"));
        REQUIRE(cache.users_parsed() == 1U);

        WHEN("they are read again, after another user stored something and bob read a room")
        {
            store_global(store, alice, "m.push_rules", std::string{silent_rules});
            REQUIRE(
                db::store_account_data(store, db::PersistentAccountData{std::string{bob}, "!room:example.org",
                                                                        "m.fully_read", R"({"event_id":"$a"})", 0U}));
            auto const found = cache.find(store, bob, alice, max_rules, budget);

            THEN("nothing is parsed")
            {
                REQUIRE(has_rule(found, "silent"));
                REQUIRE(cache.users_parsed() == 1U);
            }
        }

        WHEN("bob changes his rules")
        {
            store_global(store, bob, "m.push_rules", R"({"global":{}})");

            THEN("the new ones are read")
            {
                REQUIRE_FALSE(has_rule(cache.find(store, bob, alice, max_rules, budget), "silent"));
            }
        }

        WHEN("bob stores his first ignore list, through the route's writer")
        {
            REQUIRE(db::store_global_account_data_within_cap(
                        store,
                        db::PersistentAccountData{std::string{bob}, std::string{}, "m.ignored_user_list",
                                                  R"({"ignored_users":{"@alice:example.org":{}}})", 0U},
                        10U, std::uint64_t{1024U} * 1024U) == db::CappedAccountDataStore::stored);

            THEN("it is read")
            {
                REQUIRE(cache.find(store, bob, alice, max_rules, budget)
                            .rules.get()
                            .ignored_users.contains(std::string{alice}));
            }
        }

        WHEN("the rows are loaded again, with others in their place")
        {
            store.account_data.front().content_json = R"({"global":{}})";
            db::rebuild_account_data_index(store);

            THEN("the new ones are read")
            {
                REQUIRE_FALSE(has_rule(cache.find(store, bob, alice, max_rules, budget), "silent"));
            }
        }

        WHEN("another store takes the place of this one")
        {
            auto other = db::PersistentStore{};
            store_global(other, bob, "m.push_rules", R"({"global":{}})");

            THEN("its rows are read")
            {
                REQUIRE_FALSE(has_rule(cache.find(other, bob, alice, max_rules, budget), "silent"));
            }
        }

        WHEN("a row was added past the writers")
        {
            store.account_data.push_back({std::string{bob}, std::string{}, "m.ignored_user_list",
                                          R"({"ignored_users":{"@alice:example.org":{}}})", 9U});

            THEN("nothing kept is trusted, and nothing is kept")
            {
                REQUIRE(cache.find(store, bob, alice, max_rules, budget)
                            .rules.get()
                            .ignored_users.contains(std::string{alice}));
                REQUIRE(cache.size() == 0U);
            }
        }
    }
}

SCENARIO("the kept push rules take a limited amount of memory", "[push][security][adr-0979]")
{
    GIVEN("a cache that two users' ignore lists fill")
    {
        auto store = db::PersistentStore{};
        auto const users = {std::string_view{"@a:example.org"}, std::string_view{"@b:example.org"},
                            std::string_view{"@c:example.org"}};
        for (auto const user : users)
        {
            store_global(store, user, "m.ignored_user_list", ignore_list(12000U));
        }
        auto measure = PushRecipientRulesCache{};
        auto budget = PushFanoutBudget{};
        std::ignore = measure.find(store, "@a:example.org", alice, max_rules, budget);
        // The parsed list is several times its text.
        REQUIRE(measure.memory() > 24000U);
        auto cache = PushRecipientRulesCache{measure.memory() * 5U / 2U};

        WHEN("a third user's are read")
        {
            for (auto const user : users)
            {
                REQUIRE(cache.find(store, user, alice, max_rules, budget).own);
            }
            auto const parsed = cache.users_parsed();
            std::ignore = cache.find(store, "@b:example.org", alice, max_rules, budget);
            auto const second = cache.users_parsed();
            std::ignore = cache.find(store, "@a:example.org", alice, max_rules, budget);

            THEN("the one used longest ago made room")
            {
                REQUIRE(parsed == 3U);
                REQUIRE(second == 3U);
                REQUIRE(cache.users_parsed() == 4U);
                REQUIRE(cache.size() == 2U);
                REQUIRE(cache.memory() <= measure.memory() * 5U / 2U);
            }
        }
    }
}

SCENARIO("recipients who stored much share what one event may parse", "[push][security][adr-0979]")
{
    GIVEN("two users with ignore lists of 256 KB, two with lists of 200 KB, and one with 12 KB")
    {
        auto store = db::PersistentStore{};
        store_global(store, "@a:example.org", "m.ignored_user_list", ignore_list(260000U));
        store_global(store, "@b:example.org", "m.ignored_user_list", ignore_list(260000U));
        store_global(store, "@c:example.org", "m.ignored_user_list", ignore_list(200000U));
        store_global(store, "@d:example.org", "m.ignored_user_list",
                     ignore_list(200000U, R"("@alice:example.org":{})"));
        store_global(store, "@e:example.org", "m.ignored_user_list", ignore_list(12000U));
        auto cache = PushRecipientRulesCache{};
        auto budget = PushFanoutBudget{};
        REQUIRE(cache.find(store, "@a:example.org", alice, max_rules, budget).own);
        REQUIRE(cache.find(store, "@b:example.org", alice, max_rules, budget).own);

        WHEN("the others' are read for the same event")
        {
            auto const third = cache.find(store, "@c:example.org", alice, max_rules, budget);

            THEN("one that the budget cannot pay for has the default rules, and ignores nobody")
            {
                REQUIRE_FALSE(third.own);
                REQUIRE(has_rule(third, ".m.rule.master"));
                REQUIRE_FALSE(third.rules.get().ruleset.underride_rules.empty());
                REQUIRE(third.rules.get().ignored_users.empty());
            }

            AND_THEN("one that names the sender still ignores them")
            {
                auto const fourth = cache.find(store, "@d:example.org", alice, max_rules, budget);
                REQUIRE_FALSE(fourth.own);
                REQUIRE(fourth.rules.get().ignored_users.contains(std::string{alice}));
            }

            AND_THEN("one who stored little has their own")
            {
                REQUIRE(cache.find(store, "@e:example.org", alice, max_rules, budget).own);
            }

            AND_THEN("the next event reads those that are missing")
            {
                auto next = PushFanoutBudget{};
                REQUIRE(cache.find(store, "@c:example.org", alice, max_rules, next).own);
                REQUIRE(cache.find(store, "@d:example.org", alice, max_rules, next).own);
                REQUIRE(cache.find(store, "@a:example.org", alice, max_rules, next).own);
            }
        }
    }
}

SCENARIO("the matcher steps of one event are shared by its recipients, and each keeps an own share",
         "[push][security][adr-0979]")
{
    GIVEN("the budget of one event")
    {
        auto budget = PushFanoutBudget{};

        WHEN("many recipients spend all that an evaluation may")
        {
            auto total = std::uint64_t{0U};
            for (auto recipient = 0; recipient < 100; ++recipient)
            {
                auto evaluation = budget.evaluation();
                REQUIRE(evaluation.charge(evaluation.remaining));
                total += evaluation.spent;
                budget.settle(evaluation);
            }

            THEN("they spend their own shares and the pool, and the next one still has an own share")
            {
                REQUIRE(total == 100U * PushFanoutBudget::own_glob_steps + PushFanoutBudget::shared_glob_steps);
                REQUIRE(budget.evaluation().remaining == PushFanoutBudget::own_glob_steps);
            }
        }

        WHEN("many recipients spend no more than their own share")
        {
            for (auto recipient = 0; recipient < 1000; ++recipient)
            {
                auto evaluation = budget.evaluation();
                REQUIRE(evaluation.charge(PushFanoutBudget::own_glob_steps));
                budget.settle(evaluation);
            }

            THEN("the next one may spend all that an evaluation may")
            {
                REQUIRE(budget.evaluation().remaining == merovingian::push::max_push_glob_steps_per_evaluation);
            }
        }

        WHEN("members with rules one byte over their own share are judged")
        {
            using Budget = merovingian::homeserver::PushFanoutBudget;
            auto read = 0;
            for (auto member = 0; member < 1000; ++member)
            {
                read += budget.pay_for_rules(Budget::own_rule_bytes + 1U) ? 1 : 0;
            }

            THEN("each takes the one byte from the pool, and the largest row still fits it")
            {
                REQUIRE(read == 1000);
                REQUIRE(budget.pay_for_rules(Budget::own_rule_bytes + Budget::shared_rule_bytes - 1000U));
                REQUIRE_FALSE(budget.pay_for_rules(Budget::own_rule_bytes + 1U));
            }
        }

        WHEN("members with padded member events are named")
        {
            auto read = 0;
            for (auto member = 0; member < 100; ++member)
            {
                read += budget.pay_for_member_event(60000U) ? 1 : 0;
            }

            THEN("only as many as the pool pays for are read, and an ordinary one always is")
            {
                REQUIRE(read == 4);
                REQUIRE(budget.pay_for_member_event(600U));
            }
        }
    }
}
