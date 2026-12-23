// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// ADR-0910: the memory of costly JSON documents is bounded for the whole process, and ordinary documents never notice.

#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdint>
#include <latch>
#include <limits>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

namespace
{
constexpr auto mib = std::uint64_t{1024U * 1024U};
} // namespace

SCENARIO("Costly documents are admitted up to the budget", "[core][parse-memory]")
{
    GIVEN("a gate of 100 MiB of which a document holds 60")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib};
        auto first = gate.try_acquire(60U * mib);
        REQUIRE(first.has_value());

        WHEN("one that fits exactly and then another arrive")
        {
            auto const second = gate.try_acquire(40U * mib);
            auto const third = gate.try_acquire(17U * mib);

            THEN("the one that fits is admitted and the other is refused at once")
            {
                REQUIRE(second.has_value());
                REQUIRE_FALSE(third.has_value());
                REQUIRE(gate.held_bytes() == 100U * mib);
            }
        }

        WHEN("one that does not fit arrives, before and after the first is gone")
        {
            auto const refused = gate.try_acquire(41U * mib).has_value();
            first.reset();
            auto const admitted = gate.try_acquire(41U * mib).has_value();

            THEN("it is refused first and admitted then")
            {
                REQUIRE_FALSE(refused);
                REQUIRE(admitted);
                REQUIRE(gate.held_bytes() == 0U);
            }
        }

        WHEN("the permit is moved and each object is destroyed")
        {
            {
                auto const target = std::move(first);
                REQUIRE(gate.held_bytes() == 60U * mib);
            }
            first.reset();

            THEN("the bytes are given back once")
            {
                REQUIRE(gate.held_bytes() == 0U);
            }
        }
    }
}

SCENARIO("A document that costs more than the whole budget can still be parsed", "[core][parse-memory]")
{
    GIVEN("a gate of 100 MiB")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib};

        WHEN("such documents arrive while nothing is held and while another is held")
        {
            auto const alone = gate.try_acquire(std::numeric_limits<std::uint64_t>::max());
            auto const beside_it = gate.try_acquire(17U * mib);
            auto const second = gate.try_acquire(std::numeric_limits<std::uint64_t>::max());

            THEN("it is admitted alone and nothing costly is admitted beside it")
            {
                REQUIRE(alone.has_value());
                REQUIRE_FALSE(beside_it.has_value());
                REQUIRE_FALSE(second.has_value());
            }
        }
    }
}

SCENARIO("An ordinary document needs nothing of the budget", "[core][parse-memory]")
{
    GIVEN("a gate whose budget is held in full")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib};
        auto const holder = gate.try_acquire(100U * mib);
        REQUIRE(holder.has_value());

        WHEN("a document at the unmetered cost and one just above it arrive")
        {
            auto const ordinary = gate.try_acquire(merovingian::core::unmetered_parse_cost);
            auto const costly = gate.try_acquire(merovingian::core::unmetered_parse_cost + 1U);

            THEN("the first is admitted and holds nothing, the second is refused")
            {
                REQUIRE(ordinary.has_value());
                REQUIRE(ordinary->held_bytes() == 0U);
                REQUIRE_FALSE(costly.has_value());
                REQUIRE(gate.held_bytes() == 100U * mib);
            }
        }
    }
}

SCENARIO("A thread can tell that it was refused while it did something else", "[core][parse-memory]")
{
    GIVEN("a gate whose budget is held in full")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib};
        auto const holder = gate.try_acquire(100U * mib);
        REQUIRE(holder.has_value());

        WHEN("this thread asks for a small and a costly document, and another thread for a costly one")
        {
            auto const before = merovingian::core::ParseMemoryGate::refusals_on_this_thread();
            auto const small_admitted = gate.try_acquire(1U * mib).has_value();
            auto const after_small = merovingian::core::ParseMemoryGate::refusals_on_this_thread();
            auto const costly_admitted = gate.try_acquire(20U * mib).has_value();
            auto const after_costly = merovingian::core::ParseMemoryGate::refusals_on_this_thread();
            auto refusals_there = std::uint64_t{0U};
            auto other = std::thread{[&] {
                if (!gate.try_acquire(20U * mib).has_value())
                {
                    refusals_there = merovingian::core::ParseMemoryGate::refusals_on_this_thread();
                }
            }};
            other.join();

            THEN("each thread counts its own refusals and nothing else")
            {
                REQUIRE(small_admitted);
                REQUIRE_FALSE(costly_admitted);
                REQUIRE(after_small == before);
                REQUIRE(after_costly == before + 1U);
                REQUIRE(refusals_there == 1U);
                REQUIRE(merovingian::core::ParseMemoryGate::refusals_on_this_thread() == after_costly);
            }
        }
    }
}

SCENARIO("Each gate has its own threshold and its own budget", "[core][parse-memory][adr-0932]")
{
    GIVEN("a gate of 100 MiB that asks for a permit above 2 MiB, and the two gates of the process")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib, 2U * mib};
        auto& answers = merovingian::core::ParseMemoryGate::for_answers();
        auto& parser = merovingian::core::ParseMemoryGate::process_wide();

        WHEN("documents of 2 MiB and of one byte more are admitted, and an answer takes the whole budget for answers")
        {
            auto const small = gate.try_acquire(2U * mib);
            auto const metered = gate.try_acquire((2U * mib) + 1U);
            auto const whole = answers.try_acquire(merovingian::core::answer_memory_budget);
            auto const refused = answers.try_acquire(merovingian::core::unmetered_answer_cost + 1U);
            auto const parsed = parser.try_acquire(17U * mib);

            THEN("only the larger one is counted, and the parser's budget is not touched")
            {
                REQUIRE(small.has_value());
                REQUIRE(small->held_bytes() == 0U);
                REQUIRE(metered.has_value());
                REQUIRE(gate.held_bytes() == (2U * mib) + 1U);
                REQUIRE(whole.has_value());
                REQUIRE_FALSE(refused.has_value());
                REQUIRE(parsed.has_value());
            }
        }
    }
}

SCENARIO("Threads that ask at once never hold more than the budget", "[core][parse-memory]")
{
    GIVEN("a gate with room for three of eight documents")
    {
        auto gate = merovingian::core::ParseMemoryGate{100U * mib};
        auto admitted = std::atomic<unsigned>{0U};
        auto start = std::latch{8};
        auto asked = std::latch{8};

        WHEN("eight threads ask at once and keep what they get until all have asked")
        {
            auto threads = std::vector<std::thread>{};
            for (auto index = 0U; index < 8U; ++index)
            {
                threads.emplace_back([&] {
                    start.arrive_and_wait();
                    auto const permit = gate.try_acquire(30U * mib);
                    admitted += permit.has_value() ? 1U : 0U;
                    asked.arrive_and_wait();
                });
            }
            for (auto& thread : threads)
            {
                thread.join();
            }

            THEN("three are admitted and all bytes come back")
            {
                REQUIRE(admitted == 3U);
                REQUIRE(gate.held_bytes() == 0U);
            }
        }
    }
}
