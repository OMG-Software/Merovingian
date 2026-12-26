// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0949: in what order the key servers that a recovery could not wait for are asked, with a clock of the test's
// own.

#include "../support/RequireValue.hpp"
#include "merovingian/federation/RecoveryKeyQueue.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace
{

using merovingian::federation::RecoveryKeyQueue;
using Clock = RecoveryKeyQueue::Clock;
using Patience = RecoveryKeyQueue::Patience;
using Result = RecoveryKeyQueue::Result;
using namespace std::chrono_literals;

constexpr auto start = Clock::time_point{} + 1000h;
constexpr auto key_id = "ed25519:a";

// Takes the next lookup and ends it; the name asked, or nothing.
[[nodiscard]] auto ask(RecoveryKeyQueue& queue, Clock::time_point now, Result result = Result::finished) -> std::string
{
    auto const item = queue.take(now);
    if (!item.has_value())
    {
        return {};
    }
    queue.done(*item, result, now);
    return item->server_name;
}

// The time at which `honest` is asked first, after it was queued at `start` and then again every 30 seconds, while
// `flood` queues what it likes every second and no other server ever answers; nullopt when that takes more than ten
// minutes. The flood has had `lead` seconds to fill everything before. One second of the clock is one step.
[[nodiscard]] auto asked_after(std::string const& honest, std::string const& deliverer,
                               std::function<void(RecoveryKeyQueue&, int, Clock::time_point)> const& flood,
                               int lead = 300) -> std::optional<std::chrono::seconds>
{
    struct Running final
    {
        RecoveryKeyQueue::Item item{};
        Clock::time_point ends{};
    };
    auto queue = RecoveryKeyQueue{};
    auto running = std::vector<Running>{};
    for (auto second = 0; second < lead + 600; ++second)
    {
        auto const now = start + std::chrono::seconds{second - lead};
        std::erase_if(running, [&](Running const& lookup) {
            if (lookup.ends <= now)
            {
                queue.done(lookup.item, Result::needs_longer, now);
                return true;
            }
            return false;
        });
        std::invoke(flood, queue, second, now);
        if (second >= lead && (second - lead) % 30 == 0)
        {
            queue.push(honest, key_id, deliverer, now);
        }
        while (running.size() < RecoveryKeyQueue::max_lookups)
        {
            auto item = queue.take(now);
            if (!item.has_value())
            {
                break;
            }
            if (item->server_name == honest)
            {
                return std::chrono::duration_cast<std::chrono::seconds>(now - start);
            }
            auto const time =
                item->patience == Patience::brief ? std::chrono::seconds{RecoveryKeyQueue::brief_time} : 60s;
            running.push_back({std::move(*item), now + time});
        }
    }
    return std::nullopt;
}

} // namespace

SCENARIO("A queued key server is asked once, and longer only when it needs it", "[federation][pdu_recovery]")
{
    GIVEN("a queue that tells when a name is added")
    {
        auto queue = RecoveryKeyQueue{};
        auto wakes = 0;
        queue.set_wake([&wakes] {
            ++wakes;
        });

        WHEN("one name is queued under several key IDs and spellings, also while it is asked")
        {
            queue.push("a.example", "ed25519:1", "o.example", start);
            queue.push("A.example", "ed25519:2", "o.example", start);
            auto const item = queue.take(start);
            // The first lookup is still under way, and the name counts as queued until done() is called.
            queue.push("a.example", "ed25519:3", "p.example", start);

            THEN("it is one lookup")
            {
                CHECK(wakes == 1);
                CHECK(queue.size() == 1U);
                auto const& found = merovingian::tests::require_value(item);
                CHECK(found.key_id == "ed25519:1");
                CHECK(found.patience == Patience::brief);
                CHECK(!queue.take(start).has_value());
                CHECK(!queue.waiting());
                CHECK(queue.holds("A.Example"));
                CHECK(!queue.holds("b.example"));
                queue.done(found, Result::finished, start);
                CHECK(queue.size() == 0U);
                CHECK(!queue.holds("a.example"));
            }
        }

        WHEN("a lookup uses up its time, and the longer one after it as well")
        {
            queue.push("a.example", key_id, "o.example", start);
            CHECK(ask(queue, start, Result::needs_longer) == "a.example");
            auto const longer = queue.take(start);
            auto const& taken_longer = merovingian::tests::require_value(longer);
            queue.done(taken_longer, Result::needs_longer, start);

            THEN("there is no third")
            {
                CHECK(taken_longer.patience == Patience::thorough);
                CHECK(queue.size() == 0U);
            }
        }

        WHEN("a lookup could not be made")
        {
            queue.push("a.example", key_id, "o.example", start);
            CHECK(ask(queue, start, Result::not_made) == "a.example");

            THEN("it is made a little later, as the brief one it was")
            {
                // This server's own limits refused it, so it would be refused again if it were tried at once.
                CHECK(queue.waiting());
                CHECK(!queue.take(start).has_value());
                auto const again = queue.take(start + RecoveryKeyQueue::retry_delay);
                auto const& retried = merovingian::tests::require_value(again);
                CHECK(retried.patience == Patience::brief);
            }
        }
    }

    GIVEN("names that need longer, and names that wait for their first lookup")
    {
        auto queue = RecoveryKeyQueue{};
        for (auto number = 0; number < 4; ++number)
        {
            queue.push("slow" + std::to_string(number) + ".example", key_id, "o.example", start);
        }
        auto slow = std::vector<RecoveryKeyQueue::Item>{};
        // All four are taken at once, one for each lookup thread, before any of them uses up its time.
        for (auto item = queue.take(start); item.has_value(); item = queue.take(start))
        {
            slow.push_back(*item);
        }
        REQUIRE(slow.size() == 4U);
        for (auto const& item : slow)
        {
            queue.done(item, Result::needs_longer, start);
        }
        for (auto number = 0; number < 8; ++number)
        {
            queue.push("new" + std::to_string(number) + ".example", key_id, "o.example", start);
        }

        WHEN("every thread takes one")
        {
            auto thorough = 0;
            for (auto count = std::size_t{0U}; count < RecoveryKeyQueue::max_lookups; ++count)
            {
                auto const item = queue.take(start);
                auto const& found = merovingian::tests::require_value(item);
                thorough += found.patience == Patience::thorough ? 1 : 0;
            }

            THEN("one of them is a long one")
            {
                // A second long one waits for as long as a name still waits for its first lookup.
                CHECK(thorough == 1);
            }
        }

        WHEN("lookups are taken until none may start, though names that need longer still wait")
        {
            auto thorough = std::size_t{0U};
            for (auto item = queue.take(start); item.has_value(); item = queue.take(start))
            {
                thorough += item->patience == Patience::thorough ? 1U : 0U;
            }

            THEN("no more than two long ones run at once")
            {
                CHECK(thorough == RecoveryKeyQueue::max_thorough_lookups);
                CHECK(queue.waiting());
            }
        }
    }
}

SCENARIO("Delivering domains take turns with the key lookups, and so do the parts of each",
         "[federation][pdu_recovery][security]")
{
    GIVEN("a server that delivered names of ever new domains, and then another that delivered one name")
    {
        auto queue = RecoveryKeyQueue{};
        for (auto number = 0; number < 5; ++number)
        {
            queue.push("s" + std::to_string(number) + ".example", key_id, "evil.example", start);
        }
        // Its name is queued a second after the other five, so age alone would put it last.
        queue.push("a.example", key_id, "good.example", start + 1s);

        WHEN("three threads take one each at the same time")
        {
            auto taken = std::vector<std::string>{};
            for (auto count = 0; count < 3; ++count)
            {
                auto const item = queue.take(start + 1s);
                auto const& found = merovingian::tests::require_value(item);
                taken.push_back(found.server_name);
            }

            THEN("the second is for the other server's name")
            {
                CHECK(taken == std::vector<std::string>{"s0.example", "a.example", "s1.example"});
            }
        }
    }

    GIVEN("two servers whose names both need the longer lookup, the first one's for longer")
    {
        auto queue = RecoveryKeyQueue{};
        queue.push("x.example", key_id, "other.example", start);
        auto const other = queue.take(start);
        auto const& taken_other = merovingian::tests::require_value(other);
        queue.done(taken_other, Result::needs_longer, start);
        queue.push("g1.example", key_id, "good.example", start);
        queue.push("e1.example", key_id, "evil.example", start + 1s);
        // A third domain's name already needs longer. It runs while the other two finish their brief lookups.
        auto const other_longer = queue.take(start + 1s);
        auto const first = queue.take(start + 1s);
        auto const second = queue.take(start + 1s);
        auto const& running_longer = merovingian::tests::require_value(other_longer);
        REQUIRE(running_longer.patience == Patience::thorough);
        auto const& taken_first = merovingian::tests::require_value(first);
        REQUIRE(taken_first.server_name == "g1.example");
        auto const& taken_second = merovingian::tests::require_value(second);
        REQUIRE(taken_second.server_name == "e1.example");
        // g1 needs longer a second before e1 does, so it has waited longer for a thorough turn.
        queue.done(taken_first, Result::needs_longer, start + 11s);
        queue.done(taken_second, Result::needs_longer, start + 12s);

        WHEN("a brief lookup for the first one runs, or has just ended, when a longer one may start")
        {
            queue.push("g2.example", key_id, "good.example", start + 13s);
            auto const brief = queue.take(start + 13s);
            auto const& taken_brief = merovingian::tests::require_value(brief);
            REQUIRE(taken_brief.patience == Patience::brief);
            // Brief and thorough turns are counted apart, so neither a running nor an ended brief one counts here.
            auto const has_ended = GENERATE(false, true);
            if (has_ended)
            {
                queue.done(taken_brief, Result::finished, start + 14s);
            }
            queue.done(running_longer, Result::finished, start + 14s);
            auto const longer = queue.take(start + 14s);

            THEN("that does not cost the first one its turn")
            {
                auto const& taken_longer = merovingian::tests::require_value(longer);
                CHECK(taken_longer.patience == Patience::thorough);
                CHECK(taken_longer.server_name == "g1.example");
            }
        }
    }

    GIVEN("many names of one domain, and then one of another")
    {
        auto queue = RecoveryKeyQueue{};
        for (auto number = 0; number < 5; ++number)
        {
            queue.push("n" + std::to_string(number) + ".evil.example", key_id, "o.example", start);
        }
        queue.push("a.example", key_id, "o.example", start + 1s);

        WHEN("two threads take one each, then two more")
        {
            auto taken = std::vector<std::string>{};
            for (auto count = 0; count < 4; ++count)
            {
                auto const item = queue.take(start + 2s + std::chrono::seconds{count});
                auto const& found = merovingian::tests::require_value(item);
                taken.push_back(found.server_name);
            }

            THEN("each domain has one, and the rest are for the one that still waits")
            {
                CHECK(taken ==
                      std::vector<std::string>{"n0.evil.example", "a.example", "n1.evil.example", "n2.evil.example"});
            }
        }
    }

    GIVEN("server names of every form")
    {
        WHEN("the part of their domain that they take turns in is worked out")
        {
            THEN("names below it, ports, and addresses of one network share it")
            {
                CHECK(RecoveryKeyQueue::lane_of("x1.Evil.nom.li:9001") == "evil.nom.li");
                CHECK(RecoveryKeyQueue::lane_of("evil.nom.li") == "evil.nom.li");
                CHECK(RecoveryKeyQueue::lane_of("nom.li:8448") == "nom.li");
                CHECK(RecoveryKeyQueue::lane_of("honest.nom.li") == "honest.nom.li");
                CHECK(RecoveryKeyQueue::lane_of("203.0.113.9") == RecoveryKeyQueue::lane_of("203.0.113.10:8448"));
                CHECK(RecoveryKeyQueue::lane_of("203.0.113.9") != RecoveryKeyQueue::lane_of("198.51.100.7"));
                CHECK(RecoveryKeyQueue::lane_of("[2001:db8:1::1]") ==
                      RecoveryKeyQueue::lane_of("[2001:db8:2::1]:8448"));
                CHECK(RecoveryKeyQueue::lane_of("[2001:db8::1]") != RecoveryKeyQueue::lane_of("[2001:db9::1]"));
            }
        }
    }
}

SCENARIO("An honest server is asked within minutes although a neighbour queues ever new silent names",
         "[federation][pdu_recovery][security]")
{
    GIVEN("an attacker that keeps the queue full")
    {
        auto next = 0;

        WHEN("its names lie below one name of the shared domain, and any server delivers its events")
        {
            auto const after = asked_after("honest.nom.li", "o.example", [&next](auto& queue, int, auto now) {
                // Twenty new names a second are far more than four lookup threads can get through.
                for (auto count = 0; count < 20; ++count)
                {
                    queue.push("x" + std::to_string(next++) + ".evil.nom.li", key_id, "o.example", now);
                }
            });

            THEN("the honest server is asked")
            {
                CHECK(merovingian::tests::require_value(after) <= 60s);
            }
        }

        WHEN("each of its names looks like that of a neighbour, and its own servers deliver the events")
        {
            auto const after = asked_after("honest.nom.li", "o.example", [&next](auto& queue, int second, auto now) {
                for (auto count = 0; count < 20; ++count)
                {
                    // A new server of evil.example delivers them each second, yet all count as one delivering domain.
                    queue.push("evil" + std::to_string(next++) + ".nom.li", key_id,
                               "m" + std::to_string(second) + ".evil.example", now);
                }
            });

            THEN("the honest server is asked")
            {
                CHECK(merovingian::tests::require_value(after) <= 60s);
            }
        }

        WHEN("each of its names is an address in a network of its own, and the honest server is named by an address")
        {
            auto const after = asked_after("198.51.100.7", "o.example", [&next](auto& queue, int, auto now) {
                for (auto count = 0; count < 20; ++count)
                {
                    queue.push("[2001:db8:" + std::to_string(next++ % 9999) + "::1]", key_id, "o.example", now);
                }
            });

            THEN("the honest server is asked")
            {
                CHECK(merovingian::tests::require_value(after) <= 60s);
            }
        }

        WHEN("each of its names has a domain of its own, and its own server delivers the events")
        {
            auto const after = asked_after("honest.example", "good.example", [&next](auto& queue, int, auto now) {
                for (auto count = 0; count < 20; ++count)
                {
                    queue.push("s" + std::to_string(next++) + ".example", key_id, "evil.example", now);
                }
            });

            THEN("the honest server is asked")
            {
                CHECK(merovingian::tests::require_value(after) <= 60s);
            }
        }

        WHEN("half of its names lie below the honest server's domain, and the honest server's peer delivers the rest")
        {
            auto const after = asked_after("honest.example", "good.example", [&next](auto& queue, int, auto now) {
                for (auto count = 0; count < 10; ++count)
                {
                    // Names below honest.example from the attacker's server count against that server first.
                    auto const name = "s" + std::to_string(next++);
                    queue.push(name + ".honest.example", key_id, "evil.example", now);
                    queue.push(name + ".m.example", key_id, "good.example", now);
                }
            });

            THEN("the honest server is asked")
            {
                CHECK(merovingian::tests::require_value(after) <= 60s);
            }
        }

        WHEN("a hundred servers of other domains deliver its names, all of one domain, one every two seconds")
        {
            constexpr auto rounds = 40;
            auto asked = 0;
            for (auto round = 0; round < rounds; ++round)
            {
                auto const after = asked_after(
                    "honest.example", "good.example",
                    [&next](auto& queue, int second, auto now) {
                        if (second % 2 == 0)
                        {
                            auto const number = next++;
                            queue.push("s" + std::to_string(number) + ".evil.example", key_id,
                                       "g" + std::to_string(number % 100) + ".example", now);
                        }
                    },
                    // A different lead each round, so that the honest name arrives at another point of the turns.
                    600 + 7 * round);
                asked += after.has_value() ? 1 : 0;
            }

            THEN("the honest server is asked in most rounds: its peer is one of a hundred that take turns")
            {
                CAPTURE(asked);
                CHECK(asked > rounds / 2);
            }
        }

        WHEN("the honest server has a domain of its own, and the attacker has fifty")
        {
            auto const after = asked_after("honest.example", "o.example", [&next](auto& queue, int, auto now) {
                for (auto count = 0; count < 20; ++count)
                {
                    auto const number = next++;
                    queue.push("x" + std::to_string(number) + ".evil" + std::to_string(number % 50) + ".example",
                               key_id, "o.example", now);
                }
            });

            THEN("the honest server is asked after them, 10 seconds for each")
            {
                // One thread is for thorough lookups. The other three need about 170 s for fifty domains of 10 s each.
                CHECK(merovingian::tests::require_value(after) <= 5min);
            }
        }
    }

    GIVEN("a queue that is full of the names of one domain")
    {
        auto queue = RecoveryKeyQueue{};
        // Twice as many as are kept, so the later ones find the queue full and are left out.
        for (auto number = std::size_t{0U}; number < 2U * RecoveryKeyQueue::max_brief; ++number)
        {
            queue.push("n" + std::to_string(number) + ".evil.example", key_id, "o.example", start);
        }

        WHEN("a name of another domain is queued")
        {
            queue.push("a.example", key_id, "o.example", start);
            auto asked = std::set<std::string>{};
            for (auto name = ask(queue, start); !name.empty(); name = ask(queue, start))
            {
                asked.insert(name);
            }

            THEN("the newest of the first gave way")
            {
                CHECK(asked.size() == RecoveryKeyQueue::max_brief);
                CHECK(asked.contains("a.example"));
                CHECK(asked.contains("n0.evil.example"));
                // n127 was the last to find room, so it is the newest its domain holds.
                CHECK(!asked.contains("n" + std::to_string(RecoveryKeyQueue::max_brief - 1U) + ".evil.example"));
            }
        }
    }
}
