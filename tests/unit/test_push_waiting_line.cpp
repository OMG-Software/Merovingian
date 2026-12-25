// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
// PushWaitingLine: the push notifications that wait for a delivery slot (ADR-0978).

#include "merovingian/push/PushWaitingLine.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace
{

using merovingian::push::PushWaitingLine;
using merovingian::push::WaitingPushBatch;
using Verdict = PushWaitingLine::Verdict;

constexpr auto least = PushWaitingLine::least_batch_cost;

[[nodiscard]] auto batch(std::string sender, std::string recipient, std::size_t bytes = 0U) -> WaitingPushBatch
{
    auto made = WaitingPushBatch{};
    made.sent_by = std::move(sender);
    made.recipient = std::move(recipient);
    made.bytes = bytes;
    return made;
}

// Every recipient still waiting, in the order they would go.
[[nodiscard]] auto drain(PushWaitingLine& line) -> std::vector<std::string>
{
    auto recipients = std::vector<std::string>{};
    while (auto const taken = line.take([](WaitingPushBatch const&) {
        return Verdict::take;
    }))
    {
        recipients.push_back(taken->recipient);
    }
    return recipients;
}

} // namespace

SCENARIO("Waiting push batches go one sender at a time in turn", "[push][security][adr-0978]")
{
    GIVEN("a line with three batches of one sender and then one each of two others")
    {
        auto line = PushWaitingLine{};
        for (auto const* const recipient : {"loud-1", "loud-2", "loud-3"})
        {
            REQUIRE(line.add(batch("loud", recipient)) == 0U);
        }
        REQUIRE(line.add(batch("quiet", "quiet-1")) == 0U);
        REQUIRE(line.add(batch("calm", "calm-1")) == 0U);

        WHEN("each may go")
        {
            auto const order = drain(line);

            THEN("the senders take turns, and each sender's go in order")
            {
                REQUIRE(order == std::vector<std::string>{"loud-1", "quiet-1", "calm-1", "loud-2", "loud-3"});
                REQUIRE(line.size() == 0U);
            }
        }

        WHEN("the first of a sender may not go yet")
        {
            auto const taken = line.take([](WaitingPushBatch const& waiting) {
                return waiting.recipient == "loud-1" ? Verdict::pass : Verdict::take;
            });

            THEN("the next one goes, and the first keeps its place")
            {
                REQUIRE(taken.has_value());
                REQUIRE(taken.value_or(WaitingPushBatch{}).recipient == "loud-2");
                REQUIRE(drain(line) == std::vector<std::string>{"quiet-1", "calm-1", "loud-1", "loud-3"});
            }
        }

        WHEN("the whole budget is in use")
        {
            auto asked = std::size_t{0U};
            auto const taken = line.take([&asked](WaitingPushBatch const&) {
                ++asked;
                return Verdict::stop;
            });

            THEN("nothing goes, and the rest of the line is not looked at")
            {
                REQUIRE_FALSE(taken.has_value());
                REQUIRE(asked == 1U);
                REQUIRE(line.size() == 5U);
            }
        }

        WHEN("the line is closed")
        {
            auto const dropped = line.close();

            THEN("it is empty and takes nothing more")
            {
                REQUIRE(dropped == 5U);
                REQUIRE(line.add(batch("quiet", "quiet-2")) == 1U);
                REQUIRE(line.size() == 0U);
            }
        }
    }
}

SCENARIO("One sender cannot fill the line of waiting push batches", "[push][security][adr-0978]")
{
    GIVEN("a line for four batches that one sender has filled")
    {
        auto line = PushWaitingLine{4U * least};
        for (auto const* const recipient : {"loud-1", "loud-2", "loud-3", "loud-4"})
        {
            REQUIRE(line.add(batch("loud", recipient)) == 0U);
        }

        WHEN("that sender adds another")
        {
            auto const dropped = line.add(batch("loud", "loud-5"));

            THEN("the new one is dropped")
            {
                REQUIRE(dropped == 1U);
                REQUIRE(drain(line) == std::vector<std::string>{"loud-1", "loud-2", "loud-3", "loud-4"});
            }
        }

        WHEN("another sender adds two")
        {
            REQUIRE(line.add(batch("quiet", "quiet-1")) == 1U);
            REQUIRE(line.add(batch("quiet", "quiet-2")) == 1U);

            THEN("the newest of the one with the most make room")
            {
                REQUIRE(drain(line) == std::vector<std::string>{"loud-1", "quiet-1", "loud-2", "quiet-2"});
            }
        }

        WHEN("another sender adds one that is larger than all that the first could give up for it")
        {
            auto const dropped = line.add(batch("large", "large-1", 3U * least));

            THEN("only that one is dropped")
            {
                REQUIRE(dropped == 1U);
                REQUIRE(line.size() == 4U);
            }
        }
    }
}
